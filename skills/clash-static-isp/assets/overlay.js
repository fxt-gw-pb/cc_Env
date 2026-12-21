/* Pure final-stage Mihomo policy. No filesystem, network, client paths or credentials. */
function applyOverlay(input, options, ruleData) {
  "use strict";
  const copy = value => JSON.parse(JSON.stringify(value));
  const fail = message => { throw new Error("CLASH_POLICY: " + message); };
  const token = (value, label) => {
    if (typeof value !== "string" || !value || /[,\r\n#]/.test(value)) fail("invalid " + label);
    return value;
  };
  const config = copy(input);
  const opts = copy(options || {});
  if (!["split", "static-chain"].includes(opts.stage)) fail("stage must be split or static-chain");
  if (!ruleData || ruleData.schema_version !== 1) fail("rules schema_version must be 1");
  for (const field of ["domestic_domains", "overseas_exceptions", "cncidr"])
    if (!Array.isArray(ruleData[field]) || (field !== "overseas_exceptions" && !ruleData[field].length)) fail("missing rule payload: " + field);
  for (const value of [...ruleData.domestic_domains, ...ruleData.overseas_exceptions])
    if (typeof value !== "string" || !/^(\+\.)?[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*$/.test(value)) fail("invalid domain payload");
  for (const value of ruleData.cncidr)
    if (typeof value !== "string" || !/^[a-fA-F0-9:.]+\/\d+$/.test(value)) fail("invalid IP payload");

  // Claude/Anthropic domains. Matched before every domestic list, so no list
  // update can ever send them DIRECT or around the static exit.
  const protectedDomains = ["anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com", "claudemcpclient.com",
    "claudemcpcontent.com", "claude.site", "claude.app", "claude.dev", "claude.new", "clau.de", "anthropic.team", "ant.dev",
    "antspace.dev", "claudeacademy.com", "claudepages.dev", "claudestudio.com"];
  const under = (host, domain) => host === domain || host.endsWith("." + domain);

  const old = config["x-clash-static-isp"];
  if (old && old.schema_version !== 1) fail("unsupported prior overlay metadata");
  const upstream = token(opts.group_names?.upstream || "UPSTREAM-FAIL-CLOSED", "upstream group");
  const terminal = opts.stage === "static-chain"
    ? token(opts.group_names?.exit || "STATIC-EXIT-FAIL-CLOSED", "exit group") : upstream;
  const staticName = opts.stage === "static-chain" ? token(opts.static_proxy?.name || "STATIC-ISP", "static proxy name") : null;
  // Automatic selection needs the fixed static exit: in the split stage another
  // node would also mean another visible exit IP, so that stage stays manual.
  const autoName = opts.stage === "static-chain" ? token(opts.group_names?.auto || "UPSTREAM-AUTO", "auto group") : null;
  const watchName = opts.stage === "static-chain" ? token(opts.group_names?.watch || "UPSTREAM-WATCH", "watch group") : null;
  if (opts.stage === "static-chain" && new Set([upstream, terminal, staticName, autoName, watchName]).size !== 5) fail("generated names collide");
  const builtins = new Set(["DIRECT", "REJECT", "REJECT-DROP", "COMPATIBLE", "PASS", "GLOBAL"]);
  const nonProxy = new Set(["direct", "reject", "reject-drop", "compatible", "dns", "pass"]);
  for (const name of [upstream, terminal, staticName, autoName, watchName].filter(Boolean)) if (builtins.has(name)) fail("generated name is reserved");
  const originalProxies = (config.proxies || []).filter(p => !(old?.static_proxy_name && p.name === old.static_proxy_name));
  const proxyByName = new Map();
  for (const proxy of originalProxies) {
    if (!proxy.name || proxyByName.has(proxy.name)) fail("missing or duplicate original node name");
    proxyByName.set(proxy.name, proxy);
  }
  const realNodes = originalProxies.filter(p => !builtins.has(p.name) && !nonProxy.has(String(p.type || "").toLowerCase()));
  const names = realNodes.map(p => p.name);
  const ownedGroups = new Set(old?.owned_groups || []);
  const sourceGroups = new Map((config["proxy-groups"] || []).filter(g => !ownedGroups.has(g.name)).map(g => [g.name, g]));
  for (const name of [upstream, terminal, staticName, autoName, watchName].filter(Boolean))
    if (proxyByName.has(name) || sourceGroups.has(name)) fail("generated name collides with existing definition: " + name);

  const providers = copy(config["proxy-providers"] || {});
  const providerNames = Object.keys(providers);
  const providerNodes = opts.provider_nodes || {};
  const providerNodeNames = new Set();
  const bootstrappedProviderNodes = new Set();
  let providerHasBootstrap = false;
  for (const [name, provider] of Object.entries(providers)) {
    if (provider.override?.["dialer-proxy"]) fail("unsupported provider dialer dependency: " + name);
    const snapshot = provider.type === "inline" ? (provider.payload || []).filter(p => !nonProxy.has(String(p.type || "").toLowerCase())).map(p => p.name) : (providerNodes[name] || []);
    if (!Array.isArray(snapshot)) fail("provider_nodes must map names to arrays");
    for (const node of snapshot) if (typeof node === "string" && !builtins.has(node)) providerNodeNames.add(node);
    if ((provider.type === "inline" && snapshot.length) || opts.provider_bootstrap?.[name]?.cached === true) {
      providerHasBootstrap = true;
      for (const node of snapshot) bootstrappedProviderNodes.add(node);
    }
    if (provider.type === "inline" && (provider.payload || []).some(p => p["dialer-proxy"])) fail("unsupported inline-provider dialer dependency: " + name);
    if (provider.type === "http") provider.proxy = terminal;
    provider["health-check"] = {...(provider["health-check"] || {}), enable: false};
    provider["exclude-type"] = [provider["exclude-type"], "direct|reject|reject-drop|compatible|dns|pass"].filter(Boolean).join("|").split("|").filter((x,i,a) => a.indexOf(x) === i).join("|");
  }
  const preferred = typeof opts.preferred_node === "string" ? opts.preferred_node : null;
  const validPreferred = preferred && (names.includes(preferred) || providerNodeNames.has(preferred));
  if (providerNames.length && !names.length && !providerHasBootstrap) fail("BOOTSTRAP_BLOCKED: provider-only chain needs an inline provider or verified readable cache");
  if (validPreferred && !names.includes(preferred) && !bootstrappedProviderNodes.has(preferred))
    fail("BOOTSTRAP_BLOCKED: selected provider node has no verified bootstrap cache");
  if ([staticName, upstream, terminal, autoName, watchName].some(name => providerNodeNames.has(name))) fail("provider snapshot collides with generated names");

  // Keep only reachable dependency groups. Unknown or fail-open dependency graphs stop rendering.
  const visiting = new Set(), visited = new Set(), neededGroups = new Map();
  const visit = name => {
    if (name === "REJECT" || name === "REJECT-DROP") return;
    if (builtins.has(name)) fail("unsafe original dialer dependency: " + name);
    if (visiting.has(name)) fail("cycle in original dialer dependencies");
    if (visited.has(name)) return;
    visiting.add(name);
    if (proxyByName.has(name)) {
      const proxy = proxyByName.get(name);
      if (nonProxy.has(String(proxy.type || "").toLowerCase())) fail("non-proxy dialer dependency");
      if (proxy["dialer-proxy"]) visit(proxy["dialer-proxy"]);
    } else if (sourceGroups.has(name)) {
      const group = copy(sourceGroups.get(name));
      if (group.type !== "select" || group["include-all"] || group["include-all-proxies"] || group["include-all-providers"])
        fail("unsupported dynamic or automatic dialer group: " + name);
      if (group["empty-fallback"] && !["REJECT", "REJECT-DROP"].includes(group["empty-fallback"])) fail("unsafe dependency group empty fallback");
      for (const child of group.proxies || []) visit(child);
      for (const provider of group.use || []) if (!providers[provider]) fail("missing dependency provider");
      group["empty-fallback"] = "REJECT"; group.interval = 0; group.lazy = true;
      neededGroups.set(name, group);
    } else if (!providerNodeNames.has(name)) fail("unresolved original dialer dependency: " + name);
    visiting.delete(name); visited.add(name);
  };
  for (const name of names) visit(name);

  // Automatic first-hop selection: stay on the current node while it works and
  // move to another original node of the same subscription when it fails; never
  // to DIRECT. A fallback group over the nodes is unsuitable: it always returns to
  // the first listed node after one successful probe, so an unstable one flaps.
  const failoverOption = opts.upstream_failover === undefined || opts.upstream_failover === null || opts.upstream_failover === true
    ? {} : opts.upstream_failover;
  if (failoverOption !== false && (typeof failoverOption !== "object" || Array.isArray(failoverOption)))
    fail("upstream_failover must be true, false or an object");
  if (failoverOption !== false && failoverOption.enabled !== undefined && typeof failoverOption.enabled !== "boolean")
    fail("invalid upstream_failover enabled");
  // Subscription notices published as nodes: quota, expiry, website, contact.
  const noticePattern = "剩余流量|流量已用尽|套餐到期|过期时间|距离下次重置|天后重置|防失联|更新订阅|Telegram|群组|Website:|Balance:|官网[:：]|https?://|^\\d{4}-\\d{2}-\\d{2} ";
  let failover = null, pool = [], listed = [];
  if (failoverOption !== false && failoverOption.enabled !== false) {
    for (const key of Object.keys(failoverOption))
      if (!["enabled", "url", "expected_status", "interval", "timeout", "max_failed_times", "tolerance", "max_rate", "exclude_nodes"].includes(key))
        fail("unknown upstream_failover field: " + key);
    const bounded = (key, low, high, fallback) => {
      const value = failoverOption[key] === undefined ? fallback : failoverOption[key];
      if (!Number.isInteger(value) || value < low || value > high) fail("invalid upstream_failover " + key);
      return value;
    };
    // Plain HTTP on purpose: about 0.4 KB per probe instead of about 7 KB for
    // HTTPS, which is what makes frequent probing of every candidate affordable.
    // The target must be a single-region host near the static exit. An anycast
    // host such as gstatic only measures the way to the node's nearest edge and
    // can rank a node first that never reaches the exit. The core probes with
    // HEAD: the target has to answer HEAD, not just GET.
    const url = failoverOption.url === undefined ? "http://ec2.us-west-1.amazonaws.com/ping" : failoverOption.url;
    if (typeof url !== "string" || !/^https?:\/\/[^\s#,]+$/.test(url)) fail("invalid upstream_failover url");
    // Probes leave from every candidate node directly, not via the static exit:
    // never aim them at the protected service itself.
    const authority = url.replace(/^https?:\/\//, "").split(/[/?]/)[0];
    if (authority.includes("@")) fail("invalid upstream_failover url");
    const probeHost = authority.replace(/:\d+$/, "").replace(/\.$/, "").toLowerCase();
    if (protectedDomains.some(domain => under(probeHost, domain))) fail("upstream_failover url must not probe a protected service");
    const expected = failoverOption.expected_status === undefined ? (failoverOption.url === undefined ? "200" : "204") : failoverOption.expected_status;
    if (typeof expected !== "string" || !/^\d{3}(-\d{3})?$/.test(expected)) fail("invalid upstream_failover expected_status");
    const maxRate = failoverOption.max_rate === undefined ? 1 : failoverOption.max_rate;
    if (typeof maxRate !== "number" || !(maxRate > 0)) fail("invalid upstream_failover max_rate");
    const excluded = failoverOption.exclude_nodes === undefined ? [] : failoverOption.exclude_nodes;
    if (!Array.isArray(excluded) || excluded.some(n => typeof n !== "string" || !n)) fail("invalid upstream_failover exclude_nodes");
    const settings = {url, expected_status: expected, timeout: bounded("timeout", 1000, 30000, 5000),
      max_failed_times: bounded("max_failed_times", 1, 20, 2), tolerance: bounded("tolerance", 50, 10000, 300),
      max_rate: maxRate, exclude_nodes: [...excluded], auto_group: autoName, watch_group: watchName};
    const requestedInterval = failoverOption.interval === undefined ? null : bounded("interval", 30, 86400, 30);
    if (opts.stage === "static-chain") {
      const notice = new RegExp(noticePattern, "i"), skipped = new Set(excluded);
      const placeholder = p => /^(127\.|0\.0\.0\.0$|localhost$)/.test(String(p.server || ""));
      // Traffic multiplier written in the node name, such as "2x", "(0.6x)" or "[2.0]".
      const rate = n => {
        const m = n.match(/[丨|(（\[\s](\d+(?:\.\d+)?)\s*[x×倍]/i) || n.match(/\[(\d+(?:\.\d+)?)\]\s*$/);
        return m ? Number(m[1]) : 1;
      };
      const dialable = realNodes.filter(p => !notice.test(p.name) && !placeholder(p)).map(p => p.name);
      const usable = dialable.filter(n => !skipped.has(n));
      const cheap = usable.filter(n => rate(n) <= maxRate);
      // If the probe target itself is down, the core falls back to the first
      // member: list the regions that usually reach a US exit best first.
      const nearUS = n => ["美国", "日本", "🇺🇸", "🇯🇵"].some(k => n.includes(k)) ? 0 : 1;
      pool = [...(cheap.length >= 5 ? cheap : usable)].sort((a, b) => nearUS(a) - nearUS(b));
      listed = [...pool, ...dialable.filter(n => !pool.includes(n))];
      // Each probe tests every candidate node: probe large pools less often.
      const nodeCount = new Set([...pool, ...providerNodeNames]).size;
      settings.interval = requestedInterval ?? (nodeCount > 60 ? 60 : 30);
      if (pool.length || providerNames.length) failover = settings;
    }
  }
  const probe = failover ? {url: failover.url, "expected-status": failover.expected_status, interval: failover.interval,
    timeout: failover.timeout, lazy: false} : null;
  const choices = validPreferred && names.includes(preferred) ? [preferred, ...names.filter(n => n !== preferred)] : ["REJECT", ...names];
  // The visible group offers the automatic group first, then every dialable node
  // for a manual pick. Here fallback is right: its first member is the sticky
  // automatic group, and a manual pick is dropped once that node fails, so it
  // neither strands traffic on a dead node nor pulls it back on recovery.
  // Nodes outside the pool are probed rarely: they may cost a traffic multiple.
  const listedCount = new Set([...listed, ...providerNodeNames]).size;
  const upstreamGroup = failover
    ? {name: upstream, type: "fallback", proxies: [autoName, ...listed], "empty-fallback": "REJECT", ...probe,
       interval: Math.max(failover.interval, listedCount > 60 ? 1800 : 300), "max-failed-times": failover.max_failed_times}
    : {name: upstream, type: "select", proxies: choices, "empty-fallback": "REJECT",
       "default-selected": validPreferred ? preferred : "REJECT", interval: 0, lazy: true};
  const autoGroup = failover
    ? {name: autoName, type: "url-test", hidden: true, proxies: pool, "empty-fallback": "REJECT", ...probe,
       tolerance: failover.tolerance, "max-failed-times": failover.max_failed_times} : null;
  // Rechecks only the automatic group, so the visible group returns to it soon
  // after it has moved to a working node instead of staying on a listed one.
  const watchGroup = failover
    ? {name: watchName, type: "url-test", hidden: true, proxies: [autoName], "empty-fallback": "REJECT", ...probe, interval: 15} : null;
  if (providerNames.length) for (const g of [upstreamGroup, autoGroup].filter(Boolean)) g.use = providerNames;
  if (autoGroup && providerNames.length) {
    const literal = value => value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    upstreamGroup["exclude-filter"] = "(?i)" + noticePattern;
    autoGroup["exclude-filter"] = "(?i)" + [noticePattern, ...failover.exclude_nodes.map(n => "^" + literal(n) + "$")].join("|");
  }
  // Provider nodes in the automatic group need the same probes as listed nodes.
  if (failover) for (const provider of Object.values(providers))
    provider["health-check"] = {...provider["health-check"], enable: true, ...probe};
  // Subscription extras that would change routing or fetch data on their own:
  // sniffing can rewrite a destination after the domain rules were designed.
  for (const key of ["sniffer", "geox-url", "geo-auto-update", "geo-update-interval"]) delete config[key];
  if (config.tun) for (const key of ["inet6-address", "inet6-route-address"]) delete config.tun[key];
  const caps = opts.verified_capabilities || {};
  const udp = caps.udp === true, literal6 = caps.literal_ipv6 === true;
  config.proxies = originalProxies;
  config["proxy-groups"] = [upstreamGroup, ...neededGroups.values()];
  if (opts.stage === "static-chain") {
    const endpoint = copy(opts.static_proxy || {});
    if (!["socks5", "http"].includes(endpoint.type) || typeof endpoint.server !== "string" || !endpoint.server ||
        !Number.isInteger(endpoint.port) || endpoint.port < 1 || endpoint.port > 65535) fail("static_proxy needs supported type, server and port");
    if (endpoint["dialer-proxy"] && endpoint["dialer-proxy"] !== upstream) fail("static proxy has conflicting dialer-proxy");
    if (udp && endpoint.type === "http") fail("HTTP CONNECT cannot enable UDP");
    endpoint.name = staticName; endpoint["dialer-proxy"] = upstream; endpoint.udp = udp;
    config.proxies.push(endpoint);
    config["proxy-groups"].push({name: terminal, type: "select", proxies: [staticName],
      "default-selected": staticName, "empty-fallback": "REJECT", "disable-udp": !udp, interval: 0, lazy: true});
  }
  if (autoGroup) config["proxy-groups"].push(autoGroup, watchGroup);
  if (providerNames.length) config["proxy-providers"] = providers;

  const rp = "clash-static-isp-";
  const ids = {private: rp + "private", lan: rp + "lan", domestic: rp + "domestic", exceptions: rp + "exceptions", cncidr: rp + "cncidr",
    claude: rp + "claude", upstreamOnly: rp + "upstream-only", autoCN: rp + "auto-cn", autoNonCN: rp + "auto-non-cn"};
  if (opts.auto_lists !== undefined && typeof opts.auto_lists !== "boolean") fail("auto_lists must be true or false");
  const autoLists = opts.auto_lists === true;
  // Sites that leave from the airport node instead of the static exit: sites the
  // exit provider blocks, or large downloads that need no fixed address.
  const upstreamOnly = opts.upstream_only_rules === undefined ? [] : opts.upstream_only_rules;
  if (!Array.isArray(upstreamOnly)) fail("upstream_only_rules must be an array");
  for (const rule of upstreamOnly) {
    if (typeof rule !== "string" || !/^(DOMAIN|DOMAIN-SUFFIX|DOMAIN-REGEX),[^,\s]+$/.test(rule))
      fail("upstream_only_rules accepts only DOMAIN, DOMAIN-SUFFIX and DOMAIN-REGEX without commas");
    const [kind, value] = rule.split(",");
    let regex = null;
    if (kind === "DOMAIN-REGEX") { try { regex = new RegExp(value, "i"); } catch { fail("invalid upstream_only_rules expression"); } }
    const hits = host => regex ? regex.test(host) : kind === "DOMAIN" ? host === value.toLowerCase() : under(host, value.toLowerCase());
    if (protectedDomains.some(domain => hits(domain) || hits("api." + domain) || under(value.toLowerCase(), domain)))
      fail("upstream_only_rules must not cover a protected service");
    if (["com", "net", "org", "io", "ai"].some(tld => hits("unlisted-site." + tld) || hits("www.unlisted-site." + tld)))
      fail("upstream_only_rules is too broad");
  }
  // Without a static exit everything already leaves from the node.
  const useUpstreamOnly = upstreamOnly.length > 0 && opts.stage === "static-chain";
  const privateDomains = ["+.lan", "+.local", "+.localhost", "+.localdomain", "+.home.arpa"];
  const privateCIDRs = ["10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
    "192.168.0.0/16", "224.0.0.0/4", "::1/128", "fc00::/7", "fe80::/10", "ff00::/8"];
  const approvedProviders = copy(opts.approved_lan_providers || {});
  for (const [name, provider] of Object.entries(approvedProviders)) {
    if (Object.values(ids).includes(name)) fail("approved LAN provider name collides with generated provider");
    if (provider.type === "http") provider.proxy = terminal;
  }
  config["rule-providers"] = {...approvedProviders,
    [ids.private]: {type: "inline", behavior: "domain", payload: privateDomains},
    [ids.lan]: {type: "inline", behavior: "ipcidr", payload: privateCIDRs},
    [ids.domestic]: {type: "inline", behavior: "domain", payload: copy(ruleData.domestic_domains)},
    [ids.exceptions]: {type: "inline", behavior: "domain", payload: [...new Set(["+.claude.ai", ...ruleData.overseas_exceptions])]},
    [ids.claude]: {type: "inline", behavior: "domain", payload: protectedDomains.map(domain => "+." + domain)},
    [ids.cncidr]: {type: "inline", behavior: "ipcidr", payload: copy(ruleData.cncidr)}};
  if (useUpstreamOnly) config["rule-providers"][ids.upstreamOnly] = {type: "inline", behavior: "classical", payload: copy(upstreamOnly)};
  // Refreshed daily by the core through the exit. Until the first download the
  // sets are empty and the pinned inline list above keeps working on its own.
  if (autoLists) for (const [id, file] of [[ids.autoCN, "cn"], [ids.autoNonCN, "geolocation-!cn"]])
    config["rule-providers"][id] = {type: "http", behavior: "domain", format: "mrs", interval: 86400, proxy: terminal,
      url: "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo/geosite/" + file + ".mrs", path: "./ruleset/" + id + ".mrs"};
  const approvedRules = opts.approved_lan_rules || [];
  if (!Array.isArray(approvedRules)) fail("approved_lan_rules must be an array");
  for (const rule of approvedRules) {
    if (typeof rule !== "string" || /[\r\n]/.test(rule) || !/^((DOMAIN|DOMAIN-SUFFIX|IP-CIDR|IP-CIDR6|RULE-SET),[^,]+,DIRECT(,no-resolve)?|GEOIP,(lan|private),DIRECT,no-resolve)$/.test(rule))
      fail("approved LAN rules must be explicit DIRECT domain, private GEOIP, IP or provider rules");
    if (rule.startsWith("RULE-SET,") && !config["rule-providers"][rule.split(",")[1]]) fail("approved LAN provider is missing");
    if (/^IP-CIDR6?,/.test(rule) && !rule.endsWith(",no-resolve")) fail("approved LAN IP rules must include no-resolve");
    // These rules come first, so they must not reach a protected domain.
    const [kind, value] = rule.toLowerCase().split(",");
    if (/^domain/.test(kind) && protectedDomains.some(domain => under(value, domain) || (kind === "domain-suffix" && under(domain, value))))
      fail("approved LAN rules must not cover a protected service");
  }
  const flow = ["RULE-SET," + ids.private + ",DIRECT", "RULE-SET," + ids.lan + ",DIRECT,no-resolve", ...approvedRules];
  const domainOverseas = ["RULE-SET," + ids.claude, "RULE-SET," + ids.exceptions];
  const unknownNetwork = "NOT,((OR,((NETWORK,tcp),(NETWORK,udp))))";
  for (const match of domainOverseas) {
    flow.push("AND,((" + unknownNetwork + "),(" + match + ")),REJECT");
    if (!udp) flow.push("AND,((NETWORK,udp),(" + match + ")),REJECT");
    flow.push(match + "," + terminal);
    // A later manual node switch can remove UDP support: never let a skipped
    // overseas rule fall through to a domestic parent domain or a CN IP rule.
    if (udp) flow.push("AND,((NETWORK,udp),(" + match + ")),REJECT");
  }
  flow.push("RULE-SET," + ids.domestic + ",DIRECT");
  // UDP is rejected here so that it cannot take the other route.
  if (useUpstreamOnly) flow.push("AND,((NETWORK,udp),(RULE-SET," + ids.upstreamOnly + ")),REJECT",
    "AND,((NETWORK,tcp),(RULE-SET," + ids.upstreamOnly + "))," + upstream);
  // A domain that is on both lists counts as overseas.
  if (autoLists) flow.push("AND,((RULE-SET," + ids.autoCN + "),(NOT,((RULE-SET," + ids.autoNonCN + ")))),DIRECT");
  flow.push("AND,((" + unknownNetwork + "),(DOMAIN-REGEX,.)),REJECT");
  if (!udp) flow.push("AND,((NETWORK,udp),(DOMAIN-REGEX,.)),REJECT");
  flow.push("DOMAIN-REGEX,.," + terminal);
  if (udp) flow.push("AND,((NETWORK,udp),(DOMAIN-REGEX,.)),REJECT");
  flow.push("RULE-SET," + ids.cncidr + ",DIRECT,no-resolve");
  if (!literal6) flow.push("IP-CIDR6,::/0,REJECT,no-resolve");
  if (udp) flow.push("NETWORK,udp," + terminal);
  flow.push("NETWORK,udp,REJECT");
  // Unsupported networks cannot reach an implicit builtin/default route.
  flow.push(udp ? "NOT,((OR,((NETWORK,tcp),(NETWORK,udp)))),REJECT" : "NOT,((NETWORK,tcp)),REJECT");
  flow.push("MATCH," + terminal);
  config.rules = flow;

  const routeDNS = (values, target, encryptedOnly = false) => {
    if (!Array.isArray(values) || !values.length) fail("DNS resolver list is empty");
    return values.map(value => {
      if (typeof value !== "string" || /[\r\n]/.test(value)) fail("invalid DNS resolver");
      if (encryptedOnly && !/^(https|tls):\/\//.test(value)) fail("overseas DNS must use TCP encrypted resolvers");
      const [base, fragment = ""] = value.split("#");
      const parameters = fragment.split("&").filter(p => p.includes("=") && !/^h3=/.test(p));
      return base + "#" + target + (parameters.length ? "&" + parameters.join("&") : "");
    });
  };
  const dnsOptions = opts.dns || {};
  const domesticDNS = routeDNS(dnsOptions.domestic || ["https://223.5.5.5/dns-query", "https://doh.pub/dns-query"], "DIRECT");
  const overseasDNS = routeDNS(dnsOptions.overseas || ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"], terminal, true);
  const nodeDNS = routeDNS(dnsOptions.proxy_bootstrap || ["https://223.5.5.5/dns-query", "https://doh.pub/dns-query"], "DIRECT");
  const nodePolicy = {};
  const approvedNodeEntries = Object.entries(opts.approved_node_dns_policy || {});
  const isGroupedNodeKey = key => key.includes(",") && !key.startsWith("geosite:") && !key.startsWith("rule-set:");
  // Expand old grouped entries first. An explicit single-host repair always
  // wins over the same host in a group, independent of JSON property order.
  for (const grouped of [true, false]) {
    for (const [key, value] of approvedNodeEntries) {
      if (isGroupedNodeKey(key) !== grouped) continue;
      const keys = grouped ? key.split(",") : [key];
      for (const name of keys) nodePolicy[name.trim()] = routeDNS(Array.isArray(value) ? value : [value], "DIRECT");
    }
  }
  const policy = {};
  const protectedKeys = protectedDomains.map(domain => "+." + domain);
  const exceptional = [...protectedKeys, ...ruleData.overseas_exceptions];
  const exceptionCovers = value => exceptional.some(exception => exception.startsWith("+.")
    ? value.replace(/^\+\./, "") === exception.slice(2) || value.replace(/^\+\./, "").endsWith("." + exception.slice(2))
    : value === exception);
  for (const domain of ruleData.domestic_domains) if (!exceptionCovers(domain)) policy[domain] = domesticDNS;
  for (const domain of [...ruleData.overseas_exceptions, ...protectedKeys]) policy[domain] = overseasDNS;
  for (const domain of privateDomains) policy[domain] = domesticDNS;
  for (const rule of approvedRules) {
    const [kind, value] = rule.split(",");
    if (kind === "DOMAIN") policy[value] = domesticDNS;
    if (kind === "DOMAIN-SUFFIX") policy["+." + value] = domesticDNS;
  }
  for (const [key, value] of Object.entries(opts.approved_lan_dns_policy || {})) {
    if (!/^(\+\.)?[a-zA-Z0-9_-]+(?:\.[a-zA-Z0-9_-]+)*$/.test(key)) fail("approved LAN DNS keys must be explicit domain patterns");
    policy[key] = routeDNS(Array.isArray(value) ? value : [value], "DIRECT");
  }
  config.dns = {enable: true, listen: dnsOptions.listen || "127.0.0.1:1053", ipv6: true,
    "prefer-h3": false, "respect-rules": true, "enhanced-mode": "fake-ip", "fake-ip-range": "198.18.0.1/16",
    "fake-ip-range6": "2001:2::0/64", "fake-ip-filter-mode": "blacklist", "fake-ip-filter": privateDomains,
    "use-hosts": true, "use-system-hosts": false, "default-nameserver": dnsOptions.bootstrap_ips || ["223.5.5.5", "119.29.29.29"],
    "proxy-server-nameserver": nodeDNS, "proxy-server-nameserver-policy": nodePolicy,
    "direct-nameserver": domesticDNS, "direct-nameserver-follow-policy": true, "nameserver-policy": policy, nameserver: overseasDNS};
  config.mode = "rule";
  config.profile = {...(config.profile || {}), "store-selected": true, "store-fake-ip": true};
  config["x-clash-static-isp"] = {schema_version: 1, stage: opts.stage, upstream_group: upstream,
    exit_group: terminal, static_proxy_name: staticName, preferred_node: validPreferred ? preferred : null,
    upstream_failover: failover, owned_groups: [...new Set([upstream, terminal, ...(failover ? [autoName, watchName] : [])])], rule_providers: ids,
    approved_lan_rules: copy(approvedRules), auto_lists: autoLists, upstream_only_rules: useUpstreamOnly ? copy(upstreamOnly) : [],
    approved_lan_dns_keys: Object.keys(opts.approved_lan_dns_policy || {}),
    verified_capabilities: {udp, literal_ipv6: literal6}};
  return config;
}

if (typeof module === "object" && module.exports) module.exports = {applyOverlay};
