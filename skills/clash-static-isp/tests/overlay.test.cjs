'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const {applyOverlay} = require('../assets/overlay.js');
const {render, runPrior, finalScript} = require('../scripts/render.cjs');

const RULES = {schema_version: 1, domestic_domains: ['+.cn', '+.domestic.test', 'claude.ai'],
  overseas_exceptions: ['scholar.google.cn'], cncidr: ['203.0.113.0/24', '2001:db8:1234::/48']};
const node = name => ({name, type: 'ss', server: name.toLowerCase() + '.example.invalid', port: 443,
  cipher: 'aes-128-gcm', password: 'SYNTHETIC_TEST_VALUE', udp: true});
const source = () => ({proxies: [node('A'), node('Unknown')],
  'proxy-groups': [{name: 'old-auto', type: 'url-test', proxies: ['A', 'DIRECT'], interval: 5}],
  rules: ['MATCH,DIRECT'], dns: {nameserver: ['https://remote.example.invalid/query'],
    'nameserver-policy': {'+.all.example': ['https://remote.example.invalid/query']}}});
const options = extra => ({stage: 'static-chain', preferred_node: 'A',
  static_proxy: {type: 'socks5', server: 'static.example.invalid', port: 443,
                 username: 'SYNTHETIC_USER', password: 'SYNTHETIC_TEST_VALUE'}, ...extra});

function splitTop(value) {
  const values = []; let level = 0, start = 0;
  for (let i = 0; i < value.length; i++) {
    if (value[i] === '(') level++;
    else if (value[i] === ')') level--;
    else if (value[i] === ',' && level === 0) { values.push(value.slice(start, i)); start = i + 1; }
  }
  values.push(value.slice(start)); return values;
}
function ipParts(address) {
  if (!address.includes(':')) return {bits: 32, value: address.split('.').reduce((a, n) => (a << 8n) + BigInt(n), 0n)};
  const [left, right = ''] = address.split('::');
  const l = left ? left.split(':') : [], r = right ? right.split(':') : [];
  const full = address.includes('::') ? [...l, ...Array(8 - l.length - r.length).fill('0'), ...r] : l;
  return {bits: 128, value: full.reduce((a, n) => (a << 16n) + BigInt('0x' + n), 0n)};
}
function inCIDR(address, cidr) {
  if (!address) return false;
  const [base, mask] = cidr.split('/'), ip = ipParts(address), network = ipParts(base);
  if (ip.bits !== network.bits) return false;
  const shift = BigInt(ip.bits - Number(mask)); return (ip.value >> shift) === (network.value >> shift);
}
function domainMatch(host, pattern) {
  return pattern.startsWith('+.') ? host === pattern.slice(2) || host.endsWith('.' + pattern.slice(2)) : host === pattern;
}
function match(parts, packet, config) {
  const [kind, value] = parts;
  if (kind === 'AND' || kind === 'OR' || kind === 'NOT') {
    const operands = splitTop(value.slice(1, -1)).map(term => match(splitTop(term.slice(1, -1)), packet, config));
    return kind === 'AND' ? operands.every(Boolean) : kind === 'OR' ? operands.some(Boolean) : !operands[0];
  }
  if (kind === 'MATCH') return true;
  if (kind === 'NETWORK') return packet.network === value;
  if (kind === 'DOMAIN') return packet.host === value;
  if (kind === 'DOMAIN-SUFFIX') return domainMatch(packet.host || '', '+.' + value);
  if (kind === 'DOMAIN-REGEX') return !!packet.host && new RegExp(value).test(packet.host);
  if (kind === 'IP-CIDR' || kind === 'IP-CIDR6') return inCIDR(packet.ip, value);
  if (kind === 'RULE-SET') {
    const provider = config['rule-providers'][value];
    if (provider.behavior === 'classical') return provider.payload.some(item => match(splitTop(item), packet, config));
    // An HTTP list without a payload is one that has not been downloaded yet.
    return (provider.payload || []).some(item => provider.behavior === 'domain' ? domainMatch(packet.host || '', item) : inCIDR(packet.ip, item));
  }
  throw new Error('Test evaluator does not support rule type: ' + kind);
}
function route(config, packet, terminalSupportsUDP = true) {
  for (const text of config.rules) {
    const parts = splitTop(text), target = parts[parts.length - 1] === 'no-resolve' ? parts[parts.length - 2] : parts[parts.length - 1];
    if (!match(parts, packet, config)) continue;
    // Documented Mihomo behavior: unsupported UDP proxies skip the rule.
    if (packet.network === 'udp' && !terminalSupportsUDP && !['DIRECT', 'REJECT'].includes(target)) continue;
    return target;
  }
  return 'UNEXPECTED-IMPLICIT-DEFAULT';
}

test('preserves every original node and never schedules old health checks', () => {
  const input = source(), original = structuredClone(input);
  const output = applyOverlay(input, options(), RULES);
  assert.deepEqual(input, original);
  assert.deepEqual(output.proxies.slice(0, -1), original.proxies);
  assert.deepEqual(output['proxy-groups'].map(g => g.name), ['UPSTREAM-FAIL-CLOSED', 'STATIC-EXIT-FAIL-CLOSED', 'UPSTREAM-AUTO', 'UPSTREAM-WATCH']);
  assert.deepEqual(output['proxy-groups'].map(g => g.type), ['fallback', 'select', 'url-test', 'url-test']);
  assert.equal(output['proxy-groups'].some(g => g.proxies.includes('DIRECT')), false);
  assert.deepEqual(output['proxy-groups'][2].proxies, ['A', 'Unknown']);
  assert.equal(output.proxies.at(-1)['dialer-proxy'], 'UPSTREAM-FAIL-CLOSED');
});

const manual = extra => options({upstream_failover: false, ...extra});
const group = (output, name) => output['proxy-groups'].find(g => g.name === name);

test('manual mode: independent subscriptions keep their own selected nodes, missing preferred rejects', () => {
  for (const selected of ['One', 'Another']) {
    const output = applyOverlay({proxies: [node(selected), node('Other')]}, manual({preferred_node: selected}), RULES);
    assert.equal(output['proxy-groups'][0]['default-selected'], selected);
  }
  const output = applyOverlay(source(), manual({preferred_node: 'gone'}), RULES);
  assert.deepEqual(output['proxy-groups'][0].proxies, ['REJECT', 'A', 'Unknown']);
  assert.equal(output['proxy-groups'][0]['default-selected'], 'REJECT');
  assert.equal(output['x-clash-static-isp'].preferred_node, null);
  assert.deepEqual([output['proxy-groups'][0].type, output['proxy-groups'][0].interval], ['select', 0]);
  assert.equal(output['x-clash-static-isp'].upstream_failover, null);
});

test('automatic selection: automatic by default, every node listed for a manual pick', () => {
  const output = applyOverlay(source(), options(), RULES);
  const up = group(output, 'UPSTREAM-FAIL-CLOSED'), auto = group(output, 'UPSTREAM-AUTO'), watch = group(output, 'UPSTREAM-WATCH');
  // The automatic group comes first: the default, and where a failed manual pick returns.
  assert.deepEqual([up.type, up.proxies, up.hidden, up['default-selected'], up.interval, up['max-failed-times']], ['fallback', ['UPSTREAM-AUTO', 'A', 'Unknown'], undefined, undefined, 300, 2]);
  assert.deepEqual([watch.type, watch.hidden, watch.proxies, watch.interval], ['url-test', true, ['UPSTREAM-AUTO'], 15]);
  assert.equal(auto.interval, 30);
  assert.deepEqual([auto.type, auto.hidden, auto.proxies], ['url-test', true, ['A', 'Unknown']]);
  assert.deepEqual([auto.tolerance, auto['max-failed-times']], [300, 2]);
  for (const g of [up, auto, watch]) assert.deepEqual([g.url, g['expected-status'], g.timeout, g.lazy, g['empty-fallback']],
    ['http://ec2.us-west-1.amazonaws.com/ping', '200', 5000, false, 'REJECT']);
  for (const unsafe of ['DIRECT', 'REJECT', 'REJECT-DROP', 'COMPATIBLE', 'PASS']) assert.equal([...up.proxies, ...auto.proxies].includes(unsafe), false);
  assert.equal(output.proxies.at(-1)['dialer-proxy'], 'UPSTREAM-FAIL-CLOSED');
  assert.deepEqual([output['proxy-groups'][1].type, output['proxy-groups'][1].proxies], ['select', ['STATIC-ISP']]);
  const meta = output['x-clash-static-isp'];
  assert.deepEqual([meta.upstream_failover.auto_group, meta.upstream_failover.watch_group], ['UPSTREAM-AUTO', 'UPSTREAM-WATCH']);
  for (const name of ['UPSTREAM-AUTO', 'UPSTREAM-WATCH']) assert.ok(meta.owned_groups.includes(name));
  assert.deepEqual(applyOverlay(output, options(), RULES)['proxy-groups'], output['proxy-groups']);
  // The exit is fixed, so no preferred node is needed for automatic selection.
  assert.deepEqual(group(applyOverlay(source(), options({preferred_node: null}), RULES), 'UPSTREAM-AUTO').proxies, ['A', 'Unknown']);
  // Without a static exit, switching nodes would switch the visible exit IP.
  const split = applyOverlay(source(), options({stage: 'split'}), RULES);
  assert.deepEqual([split['proxy-groups'].length, split['proxy-groups'][0].type], [1, 'select']);
  assert.equal(split.rules.at(-1), 'MATCH,UPSTREAM-FAIL-CLOSED');
});

test('notices, placeholders, excluded and expensive nodes stay defined but leave the automatic pool', () => {
  const names = ['剩余流量：10 GB', '12 天后重置流量', '套餐到期：2030-01-01', '🌐官网：example.invalid', '防失联(备用地址)', '请手动更新订阅并重新连接',
    'Website: example.invalid', 'Balance: 1 GiB', '2030-01-01 00:00:00 (UTC+8)', 'N1', 'N2 (0.6x)', 'N3丨1x', 'N4[0.5]', 'N5 0.3x', 'Flaky', 'Costly 2x', 'Costly丨10x', 'Costly[2.0]'];
  const input = {proxies: [...names.map(node), {...node('Local'), server: '127.0.0.1'}]};
  const output = applyOverlay(input, options({upstream_failover: {exclude_nodes: ['Flaky', 'No longer listed']}}), RULES);
  assert.deepEqual(group(output, 'UPSTREAM-AUTO').proxies, ['N1', 'N2 (0.6x)', 'N3丨1x', 'N4[0.5]', 'N5 0.3x']);
  // Pool nodes first, then the other dialable nodes; notices and placeholders cannot be picked.
  assert.deepEqual(group(output, 'UPSTREAM-FAIL-CLOSED').proxies, ['UPSTREAM-AUTO', 'N1', 'N2 (0.6x)', 'N3丨1x', 'N4[0.5]', 'N5 0.3x', 'Flaky', 'Costly 2x', 'Costly丨10x', 'Costly[2.0]']);
  assert.deepEqual(output.proxies.slice(0, -1), input.proxies);
  // With fewer than five cheap nodes, availability matters more than the multiplier.
  const few = applyOverlay({proxies: [node('N1'), node('Costly 2x')]}, options(), RULES);
  assert.deepEqual(group(few, 'UPSTREAM-AUTO').proxies, ['N1', 'Costly 2x']);
  // Nothing usable: fail closed instead of dialing a notice.
  const none = applyOverlay({proxies: [node('套餐到期：2030-01-01')]}, options({preferred_node: null}), RULES);
  assert.deepEqual([none['proxy-groups'][0].type, none['proxy-groups'][0]['default-selected']], ['select', 'REJECT']);
});

test('automatic selection can be disabled or tuned; malformed settings stop rendering', () => {
  for (const off of [false, {enabled: false}]) {
    const output = applyOverlay(source(), options({upstream_failover: off}), RULES);
    assert.deepEqual([output['proxy-groups'][0].type, output['proxy-groups'][0].interval, output['proxy-groups'].length], ['select', 0, 2]);
    assert.equal(output['proxy-groups'][0].url, undefined);
    assert.equal(output['x-clash-static-isp'].upstream_failover, null);
  }
  const tuned = group(applyOverlay(source(), options({group_names: {auto: 'AUTO'}, upstream_failover:
    {url: 'https://probe.example.invalid/ok', expected_status: '200-299', interval: 120, timeout: 3000, max_failed_times: 3, tolerance: 500}}), RULES), 'AUTO');
  assert.deepEqual([tuned.url, tuned['expected-status'], tuned.interval, tuned.timeout, tuned['max-failed-times'], tuned.tolerance],
    ['https://probe.example.invalid/ok', '200-299', 120, 3000, 3, 500]);
  for (const bad of [{interval: 0}, {interval: 10}, {interval: 60.5}, {timeout: '5000'}, {max_failed_times: 0}, {tolerance: 0}, {max_rate: 0},
                     {exclude_nodes: 'A'}, {exclude_nodes: [1]}, {expected_status: 204}, {url: 'ftp://probe.example.invalid'},
                     {url: 'https://probe.example.invalid/#x'}, {intervl: 60}, 'yes', [],
                     {url: 'https://claude.ai/'}, {url: 'https://API.Anthropic.com:443/v1'}, {url: 'https://claude.ai./'},
                     {url: 'https://user@claude.ai/'}, {url: 'https://platform.claude.com/'}, {enabled: 'no'}])
    assert.throws(() => applyOverlay(source(), options({upstream_failover: bad}), RULES), /upstream_failover/, JSON.stringify(bad));
  for (const clash of [{auto: 'STATIC-ISP'}, {watch: 'UPSTREAM-AUTO'}])
    assert.throws(() => applyOverlay(source(), options({group_names: clash}), RULES), /collide/);
});

test('large node pools are probed less often', () => {
  const pool = count => ({proxies: Array.from({length: count}, (_, i) => node('N' + i))});
  assert.equal(group(applyOverlay(pool(60), options(), RULES), 'UPSTREAM-AUTO').interval, 30);
  assert.equal(group(applyOverlay(pool(61), options(), RULES), 'UPSTREAM-AUTO').interval, 60);
  // Listed nodes outside the pool can cost a traffic multiple: probe the full list rarely.
  assert.deepEqual([60, 61].map(n => group(applyOverlay(pool(n), options(), RULES), 'UPSTREAM-FAIL-CLOSED').interval), [300, 1800]);
  assert.equal(group(applyOverlay(pool(5), options({upstream_failover: {interval: 900}}), RULES), 'UPSTREAM-FAIL-CLOSED').interval, 900);
});

test('provider nodes join the automatic pool with the same probes and filters', () => {
  const input = {proxies: [node('A')], 'proxy-providers': {pool: {type: 'inline', payload: [node('P'), node('P (x)'), node('套餐到期：2030-01-01')],
    'health-check': {enable: false, url: 'https://old.example.invalid', interval: 5}}}};
  const output = applyOverlay(input, options({upstream_failover: {exclude_nodes: ['P (x)']}}), RULES);
  const up = group(output, 'UPSTREAM-FAIL-CLOSED'), auto = group(output, 'UPSTREAM-AUTO');
  assert.deepEqual([up.use, up.proxies, auto.use, auto.proxies], [['pool'], ['UPSTREAM-AUTO', 'A'], ['pool'], ['A']]);
  const shown = new RegExp(up['exclude-filter'].replace('(?i)', ''), 'i');
  assert.deepEqual(['P', 'P (x)', '套餐到期：2030-01-01'].map(n => shown.test(n)), [false, false, true]);
  const filter = new RegExp(auto['exclude-filter'].replace('(?i)', ''), 'i');
  assert.deepEqual(['P', 'P (x)', '套餐到期：2030-01-01'].map(n => filter.test(n)), [false, true, true]);
  assert.deepEqual(output['proxy-providers'].pool['health-check'], {enable: true, url: 'http://ec2.us-west-1.amazonaws.com/ping',
    interval: 30, 'expected-status': '200', timeout: 5000, lazy: false});
  const off = applyOverlay(input, manual(), RULES);
  assert.deepEqual([off['proxy-groups'][0].use, off['proxy-providers'].pool['health-check'].enable], [['pool'], false]);
});

test('subscription extras cannot rewrite destinations or fetch data on their own', () => {
  const input = {...source(), sniffer: {enable: true, 'override-destination': true}, 'geo-auto-update': true, 'geo-update-interval': 24,
    'geox-url': {geosite: 'https://data.example.invalid/geosite.dat'}, tun: {enable: true, stack: 'mixed', 'inet6-address': ['fd00::1/126'], 'inet6-route-address': ['::/1']}};
  const output = applyOverlay(input, options(), RULES);
  for (const key of ['sniffer', 'geo-auto-update', 'geo-update-interval', 'geox-url']) assert.equal(key in output, false, key);
  assert.deepEqual(output.tun, {enable: true, stack: 'mixed'});
});

test('foreign domains cannot be reclassified by a CN destination address', () => {
  const config = applyOverlay(source(), options(), RULES);
  assert.equal(route(config, {network: 'tcp', host: 'foreign.test', ip: '203.0.113.8'}), 'STATIC-EXIT-FAIL-CLOSED');
  assert.equal(route(config, {network: 'tcp', host: 'scholar.google.cn', ip: '203.0.113.8'}), 'STATIC-EXIT-FAIL-CLOSED');
  assert.equal(route(config, {network: 'tcp', host: 'claude.ai', ip: '203.0.113.8'}), 'STATIC-EXIT-FAIL-CLOSED');
  assert.equal(route(config, {network: 'tcp', host: 'site.cn', ip: '192.0.2.9'}), 'DIRECT');
  assert.equal(route(config, {network: 'tcp', ip: '203.0.113.8'}), 'DIRECT');
});

test('UDP rejects overseas domains and IPs while domestic UDP is direct', () => {
  const config = applyOverlay(source(), options(), RULES);
  for (const host of ['claude.ai', 'scholar.google.cn', 'foreign.test'])
    assert.equal(route(config, {network: 'udp', host, ip: '203.0.113.8'}, false), 'REJECT');
  assert.equal(route(config, {network: 'udp', ip: '192.0.2.9'}, false), 'REJECT');
  assert.equal(route(config, {network: 'udp', ip: '203.0.113.8'}, false), 'DIRECT');
  assert.equal(route(config, {network: 'udp', host: 'site.cn', ip: '192.0.2.9'}, false), 'DIRECT');
});

test('verified UDP still fails closed if a manually selected node lacks UDP', () => {
  for (const stage of ['split', 'static-chain']) {
    const config = applyOverlay(source(), options({stage, verified_capabilities: {udp: true}}), RULES);
    for (const host of ['claude.ai', 'scholar.google.cn', 'foreign.test'])
      assert.equal(route(config, {network: 'udp', host, ip: '203.0.113.8'}, false), 'REJECT');
    assert.equal(route(config, {network: 'udp', ip: '192.0.2.9'}, false), 'REJECT');
    assert.equal(route(config, {network: 'udp', ip: '192.0.2.9'}), config['x-clash-static-isp'].exit_group);
  }
});

test('foreign literal IPv6 defaults to reject and requires verified capability', () => {
  const config = applyOverlay(source(), options(), RULES);
  assert.equal(route(config, {network: 'tcp', ip: '2001:db8:9999::1'}), 'REJECT');
  assert.equal(route(config, {network: 'tcp', ip: '2001:db8:1234::1'}), 'DIRECT');
  const verified = applyOverlay(source(), options({verified_capabilities: {literal_ipv6: true}}), RULES);
  assert.equal(route(verified, {network: 'tcp', ip: '2001:db8:9999::1'}), 'STATIC-EXIT-FAIL-CLOSED');
});

test('unsupported non-TCP networks cannot fall through a foreign domain to CN IP', () => {
  const config = applyOverlay(source(), options(), RULES);
  for (const host of ['claude.ai', 'scholar.google.cn', 'foreign.test'])
    assert.equal(route(config, {network: 'icmp', host, ip: '203.0.113.8'}), 'REJECT');
  assert.equal(route(config, {network: 'icmp', ip: '192.0.2.9'}), 'REJECT');
});

test('overseas and bootstrap DNS are separate; prior broad policy is not copied', () => {
  const output = applyOverlay(source(), options({approved_node_dns_policy: {
    'node.example.invalid,node2.example.invalid': ['https://bootstrap.example.invalid/query#old']}}), RULES);
  assert.ok(output.dns.nameserver.every(x => x.endsWith('#STATIC-EXIT-FAIL-CLOSED')));
  assert.ok(output.dns['proxy-server-nameserver'].every(x => x.endsWith('#DIRECT')));
  assert.equal(output.dns['nameserver-policy']['+.all.example'], undefined);
  assert.equal(output.dns['nameserver-policy']['claude.ai'], undefined);
  assert.ok(output.dns['nameserver-policy']['+.claude.ai'].every(x => x.endsWith('#STATIC-EXIT-FAIL-CLOSED')));
  assert.ok(output.dns['nameserver-policy']['scholar.google.cn'].every(x => x.endsWith('#STATIC-EXIT-FAIL-CLOSED')));
  assert.deepEqual(Object.keys(output.dns['proxy-server-nameserver-policy']), ['node.example.invalid', 'node2.example.invalid']);
  assert.equal(output.dns.fallback, undefined);
});

test('supplier DNS fields are untrusted and never become approved node bootstrap policy implicitly', () => {
  const input = source();
  const untrustedResolver = 'https://unreviewed-supplier.example.invalid/dns-query';
  input.dns = {
    enable: false,
    nameserver: [untrustedResolver],
    fallback: [untrustedResolver],
    'default-nameserver': [untrustedResolver],
    'direct-nameserver': [untrustedResolver],
    'proxy-server-nameserver': [untrustedResolver],
    'nameserver-policy': {'+.all.example.invalid': [untrustedResolver]},
    'proxy-server-nameserver-policy': {'a.example.invalid': [untrustedResolver]},
    'fallback-filter': {geoip: true},
  };
  const original = structuredClone(input);
  const output = applyOverlay(input, options(), RULES);
  assert.deepEqual(input, original);
  assert.equal(output.dns.enable, true, 'a DNS-disabled transport probe is not a DNS repair');
  assert.deepEqual(output.dns['proxy-server-nameserver-policy'], {});
  assert.equal(JSON.stringify(output.dns).includes('unreviewed-supplier'), false);
  assert.equal(output.dns.fallback, undefined);
  assert.equal(output.dns['fallback-filter'], undefined);
  assert.ok(output.dns.nameserver.every(value => value.endsWith('#STATIC-EXIT-FAIL-CLOSED')));
});

test('a reviewed exact node-DNS repair changes only that host and preserves grouped/wildcard policy', () => {
  const input = source();
  const targetHost = input.proxies[0].server;
  const siblingHost = input.proxies[1].server;
  const supplierResolvers = ['https://reviewed-supplier.example.invalid/dns-query'];
  const ordinaryResolvers = ['https://ordinary-resolver.example.invalid/dns-query#DIRECT'];
  const groupedKey = targetHost + ',' + siblingHost;
  const approved = {[groupedKey]: supplierResolvers, '*.example.invalid': supplierResolvers};
  const baseline = applyOverlay(input, options({approved_node_dns_policy: approved}), RULES);
  const repairedOptions = options({approved_node_dns_policy: {...approved, [targetHost]: ordinaryResolvers}});
  const repaired = applyOverlay(input, repairedOptions, RULES);
  const expected = structuredClone(baseline);
  expected.dns['proxy-server-nameserver-policy'][targetHost] = ordinaryResolvers;
  assert.deepEqual(repaired, expected, 'rules, proxies, groups, static exit and ordinary DNS must stay unchanged');
  assert.deepEqual(repaired.dns['proxy-server-nameserver-policy'][siblingHost],
    ['https://reviewed-supplier.example.invalid/dns-query#DIRECT']);
  assert.deepEqual(repaired.dns['proxy-server-nameserver-policy']['*.example.invalid'],
    ['https://reviewed-supplier.example.invalid/dns-query#DIRECT']);
  assert.equal(repaired.dns.enable, true);
  assert.equal(repaired.dns['nameserver-policy'][targetHost], undefined,
    'the repair must not turn ordinary website DNS into a direct exception');
  assert.deepEqual(applyOverlay(repaired, repairedOptions, RULES), repaired);
});

test('explicit exact node-DNS repairs win over grouped keys regardless of JSON property order', () => {
  const input = source();
  const targetHost = input.proxies[0].server;
  const siblingHost = input.proxies[1].server;
  const groupedKey = targetHost + ',' + siblingHost;
  const supplier = ['https://reviewed-supplier.example.invalid/dns-query'];
  const ordinary = ['https://ordinary-resolver.example.invalid/dns-query#DIRECT'];
  const exactLast = {[groupedKey]: supplier, '*.example.invalid': supplier, [targetHost]: ordinary};
  const exactFirst = {[targetHost]: ordinary, '*.example.invalid': supplier, [groupedKey]: supplier};
  const first = applyOverlay(input, options({approved_node_dns_policy: exactFirst}), RULES);
  const last = applyOverlay(input, options({approved_node_dns_policy: exactLast}), RULES);
  assert.deepEqual(first.dns['proxy-server-nameserver-policy'][targetHost], ordinary);
  assert.deepEqual(first, last);
});

test('repairing one subscription node DNS does not widen DNS policy in another subscription', () => {
  const one = source(), two = source();
  two.proxies[0].name = 'SecondSubscriptionNode';
  two.proxies[0].server = 'second.example.invalid';
  const supplier = ['https://reviewed-supplier.example.invalid/dns-query'];
  const sharedApproval = {'*.example.invalid': supplier};
  const firstOptions = options({approved_node_dns_policy: sharedApproval});
  const secondOptions = options({preferred_node: 'SecondSubscriptionNode', approved_node_dns_policy: sharedApproval});
  const secondBefore = applyOverlay(two, secondOptions, RULES);
  const firstRepaired = applyOverlay(one, {...firstOptions, approved_node_dns_policy: {
    ...sharedApproval, [one.proxies[0].server]: ['https://ordinary-resolver.example.invalid/dns-query#DIRECT']}}, RULES);
  const secondAfter = applyOverlay(two, secondOptions, RULES);
  assert.deepEqual(secondAfter, secondBefore);
  assert.deepEqual(sharedApproval, {'*.example.invalid': supplier});
  assert.equal(secondAfter.dns['proxy-server-nameserver-policy'][one.proxies[0].server], undefined);
  assert.equal(firstRepaired.dns['proxy-server-nameserver-policy'][two.proxies[0].server], undefined);
  assert.deepEqual(firstRepaired.dns.nameserver, secondAfter.dns.nameserver);
  assert.deepEqual(firstRepaired.proxies.slice(0, -1), one.proxies);
  assert.equal(firstRepaired.dns.enable, true);
  assert.equal(secondAfter.dns.enable, true);
});

test('provider-only uses reviewed cached candidates and blocks circular cold boot', () => {
  const input = {'proxy-providers': {pool: {type: 'http', url: 'https://subscriptions.example.invalid/list', path: './pool.yaml'}}};
  const opts = options({preferred_node: 'P', provider_nodes: {pool: ['P']}, provider_bootstrap: {pool: {cached: true}}});
  const output = applyOverlay(input, opts, RULES);
  assert.deepEqual([group(output, 'UPSTREAM-AUTO').use, group(output, 'UPSTREAM-AUTO').proxies], [['pool'], []]);
  assert.equal(output['proxy-providers'].pool.url, input['proxy-providers'].pool.url);
  assert.equal(output['proxy-providers'].pool.proxy, 'STATIC-EXIT-FAIL-CLOSED');
  assert.equal(output['proxy-providers'].pool['health-check'].enable, true);
  const byHand = applyOverlay(input, {...opts, upstream_failover: false}, RULES);
  assert.deepEqual([byHand['proxy-groups'][0]['default-selected'], byHand['proxy-groups'][0].use], ['P', ['pool']]);
  assert.equal(byHand['proxy-providers'].pool['health-check'].enable, false);
  assert.throws(() => applyOverlay(input, options({preferred_node: 'P'}), RULES), /BOOTSTRAP_BLOCKED/);
  assert.throws(() => applyOverlay({...input, proxies: [node('A')]}, options({preferred_node: 'P', provider_nodes: {pool: ['P']}}), RULES), /BOOTSTRAP_BLOCKED/);
  const inline = {'proxy-providers': {pool: {type: 'inline', payload: [node('P')]}}};
  assert.equal(applyOverlay(inline, manual({preferred_node: 'P'}), RULES)['proxy-groups'][0]['default-selected'], 'P');
});

test('reachable simple dialer dependencies survive; cycles and dynamic dependencies stop', () => {
  const input = source(); input.proxies[0]['dialer-proxy'] = 'needed';
  input['proxy-groups'].push({name: 'needed', type: 'select', proxies: ['Unknown']});
  const output = applyOverlay(input, options(), RULES);
  assert.ok(output['proxy-groups'].some(g => g.name === 'needed'));
  input['proxy-groups'].find(g => g.name === 'needed').proxies = ['A'];
  assert.throws(() => applyOverlay(input, options(), RULES), /cycle/);
  input['proxy-groups'].find(g => g.name === 'needed').type = 'url-test';
  assert.throws(() => applyOverlay(input, options(), RULES), /unsupported dynamic/);
});

test('approved customer LAN rules/providers remain and missing refs stop', () => {
  const config = applyOverlay(source(), options({approved_lan_rules: ['RULE-SET,office,DIRECT'],
    approved_lan_providers: {office: {type: 'inline', behavior: 'domain', payload: ['printer.office.example']}}}), RULES);
  assert.equal(route(config, {network: 'tcp', host: 'printer.office.example'}), 'DIRECT');
  assert.throws(() => applyOverlay(source(), options({approved_lan_rules: ['RULE-SET,missing,DIRECT']}), RULES), /missing/);
  assert.throws(() => applyOverlay(source(), options({approved_lan_rules: ['MATCH,DIRECT']}), RULES), /explicit DIRECT/);
});

test('approved LAN rules are auditable and use domestic or reviewed custom DNS', () => {
  const approved = ['DOMAIN,printer.corp.example,DIRECT', 'DOMAIN-SUFFIX,office.example,DIRECT'];
  const config = applyOverlay(source(), options({approved_lan_rules: approved,
    approved_lan_dns_policy: {'printer.corp.example': ['10.0.0.53']}}), RULES);
  assert.deepEqual(config['x-clash-static-isp'].approved_lan_rules, approved);
  assert.deepEqual(config['x-clash-static-isp'].approved_lan_dns_keys, ['printer.corp.example']);
  assert.deepEqual(config.dns['nameserver-policy']['printer.corp.example'], ['10.0.0.53#DIRECT']);
  assert.ok(config.dns['nameserver-policy']['+.office.example'].every(x => x.endsWith('#DIRECT')));
  assert.notEqual(config['x-clash-static-isp'].approved_lan_rules, approved);
});

test('applying twice is idempotent, including providers and stage transitions', () => {
  const opts = options(); const once = applyOverlay(source(), opts, RULES);
  assert.deepEqual(applyOverlay(once, opts, RULES), once);
  const split = applyOverlay(once, options({stage: 'split'}), RULES);
  assert.equal(split.proxies.length, source().proxies.length);
  assert.equal(split['x-clash-static-isp'].exit_group, 'UPSTREAM-FAIL-CLOSED');
  const input = {'proxy-providers': {p: {type: 'inline', payload: [node('P')]}}};
  const opt = options({preferred_node: 'P'}), first = applyOverlay(input, opt, RULES);
  assert.deepEqual(applyOverlay(first, opt, RULES), first);
});

test('final wrapper runs old scripts in order, retains helpers and cannot overwrite final policy', () => {
  const priors = ['function helper(){return 1} function main(c){c.counter=helper();return c}',
    'function applyOverlay(){throw new Error("must remain local")} function main(c){c.counter++;c.rules=["MATCH,DIRECT"];return c}'];
  const result = render(source(), options(), RULES, priors, 'synthetic-profile');
  assert.equal(result.counter, 2);
  assert.equal(result.rules.at(-1), 'MATCH,STATIC-EXIT-FAIL-CLOSED');
  const scripted = runPrior(finalScript(options(), RULES, priors), source(), 'synthetic-profile');
  assert.deepEqual(scripted, result);
});

test('prior scripts fail explicitly and VM exposes no filesystem/process/network', () => {
  assert.throws(() => runPrior('function main(c){while(true){} return c}', source(), '', 10), /timed out/);
  for (const reference of ['process', 'require', 'fetch'])
    assert.throws(() => render(source(), options(), RULES, [`function main(c){${reference}('x');return c}`]), /Prior script 1 failed/);
  assert.throws(() => render(source(), options(), RULES, ['function main(){return Promise.resolve({})}']), /Prior script 1 failed/);
});

const EXIT = 'STATIC-EXIT-FAIL-CLOSED', UPSTREAM = 'UPSTREAM-FAIL-CLOSED';
const loadLists = (config, cn, nonCN) => {
  config['rule-providers']['clash-static-isp-auto-cn'].payload = cn;
  config['rule-providers']['clash-static-isp-auto-non-cn'].payload = nonCN;
  return config;
};

test('Claude domains stay on the static exit whatever the lists say', () => {
  const claude = ['claude.ai', 'api.anthropic.com', 'platform.claude.com', 'x.claudeusercontent.com'];
  const poisoned = {...RULES, domestic_domains: ['+.cn', '+.anthropic.com', '+.claude.com', '+.claudeusercontent.com', 'claude.ai']};
  const config = loadLists(applyOverlay(source(), options({auto_lists: true}), poisoned), claude.map(d => '+.' + d), []);
  for (const host of claude) {
    assert.equal(route(config, {network: 'tcp', host, ip: '203.0.113.8'}), EXIT, host);
    assert.equal(route(config, {network: 'udp', host, ip: '203.0.113.8'}, false), 'REJECT', host);
  }
  for (const rule of ['DOMAIN-SUFFIX,anthropic.com,DIRECT', 'DOMAIN,API.Anthropic.com,DIRECT', 'DOMAIN-SUFFIX,com,DIRECT'])
    assert.throws(() => applyOverlay(source(), options({approved_lan_rules: [rule]}), RULES), /approved LAN rules must not cover/, rule);
  for (const key of ['+.anthropic.com', '+.claude.com', '+.claude.ai'])
    assert.ok(config.dns['nameserver-policy'][key].every(x => x.endsWith('#' + EXIT)), key);
});

test('automatic lists are opt-in, download through the exit and lose to the overseas list', () => {
  const off = applyOverlay(source(), options(), RULES);
  assert.equal(Object.values(off['rule-providers']).some(p => p.type === 'http'), false);
  assert.equal(off.rules.some(r => r.includes('auto-cn')), false);
  const config = applyOverlay(source(), options({auto_lists: true}), RULES);
  for (const id of ['clash-static-isp-auto-cn', 'clash-static-isp-auto-non-cn']) {
    const p = config['rule-providers'][id];
    assert.deepEqual([p.type, p.format, p.proxy, p.interval], ['http', 'mrs', EXIT, 86400]);
  }
  // Before the first download only the pinned list decides.
  assert.equal(route(config, {network: 'tcp', host: 'new-shop.test'}), EXIT);
  assert.equal(route(config, {network: 'tcp', host: 'site.cn'}), 'DIRECT');
  loadLists(config, ['+.new-shop.test', '+.journal.test'], ['+.journal.test']);
  assert.equal(route(config, {network: 'tcp', host: 'img.new-shop.test'}), 'DIRECT');
  assert.equal(route(config, {network: 'tcp', host: 'www.journal.test'}), EXIT);
  assert.equal(route(config, {network: 'tcp', host: 'foreign.test', ip: '203.0.113.8'}), EXIT);
  assert.throws(() => applyOverlay(source(), options({auto_lists: 'yes'}), RULES), /auto_lists/);
});

test('upstream-only sites skip the static exit but never go direct', () => {
  const rules = ['DOMAIN-REGEX,(^|\\.)gov$', 'DOMAIN-REGEX,\\.(gov|go)\\.[a-z]{2}$', 'DOMAIN,files.example.test'];
  const config = applyOverlay(source(), options({upstream_only_rules: rules}), RULES);
  for (const host of ['pubmed.ncbi.nlm.nih.gov', 'www.stat.go.jp', 'files.example.test']) {
    assert.equal(route(config, {network: 'tcp', host}), UPSTREAM, host);
    assert.equal(route(config, {network: 'udp', host}, false), 'REJECT', host);
  }
  // Domestic sites are decided first; other hosts keep the static exit.
  assert.equal(route(config, {network: 'tcp', host: 'www.gov.cn'}), 'DIRECT');
  for (const host of ['www.example.test', 'claude.ai', 'gov.example.test']) assert.equal(route(config, {network: 'tcp', host}), EXIT, host);
  // Verified UDP must not take the other route for these sites either.
  const udp = applyOverlay(source(), options({upstream_only_rules: rules, verified_capabilities: {udp: true}}), RULES);
  assert.equal(route(udp, {network: 'udp', host: 'files.example.test'}), 'REJECT');
  // In the split stage there is no static exit to skip.
  const split = applyOverlay(source(), options({stage: 'split', upstream_only_rules: rules}), RULES);
  assert.equal(split.rules.some(r => r.includes('upstream-only')), false);
  for (const bad of ['DOMAIN,x.test', ['MATCH'], ['DOMAIN-SUFFIX,com'], ['DOMAIN-REGEX,.'], ['DOMAIN-REGEX,('], ['DOMAIN-SUFFIX,claude.ai'],
                     ['DOMAIN,files.claude.com'], ['DOMAIN-REGEX,anthropic'], ['DOMAIN-SUFFIX,x.test,DIRECT'], ['IP-CIDR,192.0.2.0/24'], [1]])
    assert.throws(() => applyOverlay(source(), options({upstream_only_rules: bad}), RULES), /upstream_only_rules/, JSON.stringify(bad));
});

test('nodes likely to be near a US exit lead the pool, otherwise keeping their order', () => {
  const names = ['新加坡 1', '日本 1', '香港 1', '美国 1', '韩国 1'];
  const output = applyOverlay({proxies: names.map(node)}, options(), RULES);
  assert.deepEqual(group(output, 'UPSTREAM-AUTO').proxies, ['日本 1', '美国 1', '新加坡 1', '香港 1', '韩国 1']);
});
