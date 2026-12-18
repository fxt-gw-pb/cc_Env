#!/usr/bin/env python3
"""Discover, stage, back up, install and undo per-profile Verge final extensions.

No subcommand activates a profile, stops an application or changes the live core.
Apply/restore require the GUI to be stopped; the skill handles UI activation and
audits the real runtime separately. Sensitive state belongs outside the repository.
"""
import argparse
import copy
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
SKILL = HERE.parent
STATE = '.ccenv-static-isp.json'
MARKER = '// ccenv-clash-static-isp:v1\n'
APP_ROOT = Path.home() / 'Library/Application Support/io.github.clash-verge-rev.clash-verge-rev'
BUILTINS = {'DIRECT', 'REJECT', 'REJECT-DROP', 'PASS', 'COMPATIBLE'}
UNCHECKED = object()


class Refusal(ValueError):
    """Value-free, user-facing reason an operation cannot safely proceed."""


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def load(path):
    import yaml
    result = yaml.safe_load(Path(path).read_text())
    return result if result is not None else {}


def dumps(value):
    import yaml
    return yaml.safe_dump(value, allow_unicode=True, sort_keys=False)


def private_write(path, content, exclusive=False, mode=0o600, expected_hash=UNCHECKED):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink():
        raise Refusal('Refusing to replace a symbolic link.')
    if exclusive and path.exists():
        raise Refusal('Output already exists: ' + str(path))
    data = content.encode() if isinstance(content, str) else content
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix='.ccenv-')
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        if expected_hash is not UNCHECKED:
            assert_hash(path, expected_hash)
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def json_write(path, value, exclusive=False):
    private_write(path, json.dumps(value, ensure_ascii=False, indent=2) + '\n', exclusive)


def relative_path(value):
    p = Path(value)
    if p.is_absolute() or '..' in p.parts or not p.parts:
        raise Refusal('Unsafe relative path.')
    return p


def child(root, value):
    p = root / relative_path(value)
    if not p.resolve().is_relative_to(root.resolve()) or p.is_symlink():
        raise Refusal('A configuration path escapes the selected root.')
    return p


def assert_private_dir(path):
    path = Path(path)
    if path.is_symlink():
        raise Refusal('Private working directory cannot be a symlink.')
    path.mkdir(parents=True, exist_ok=True, mode=0o700)
    if stat.S_IMODE(path.stat().st_mode) & 0o077:
        raise Refusal('Working directory must be owner-only (chmod 700).')
    # Credentials and backups must not even be created inside a Git checkout.
    if any((p / '.git').exists() for p in [path, *path.parents]):
        raise Refusal('Use a private working directory OUTSIDE any Git checkout.')


def read_profiles(root):
    profiles = load(root / 'profiles.yaml')
    items = profiles.get('items')
    if not isinstance(items, list):
        raise Refusal('Unsupported profiles.yaml schema.')
    ids = [p.get('uid') for p in items]
    if len(ids) != len(set(ids)) or None in ids:
        raise Refusal('Duplicate/missing profile UIDs.')
    return profiles, {p['uid']: p for p in items}


def item_path(root, items, uid, kind=None):
    item = items.get(uid)
    if not item:
        return None
    if kind and item.get('type') != kind:
        raise Refusal('Unexpected extension item type.')
    return child(root, 'profiles/' + item['file'])


def inventory(root):
    profiles, items = read_profiles(root)
    rows = []
    for p in profiles['items']:
        if p.get('type') not in ('remote', 'local'):
            continue
        source = load(child(root, 'profiles/' + p['file']))
        nodes = [n['name'] for n in source.get('proxies', []) if isinstance(n, dict) and 'name' in n]
        selections = [s.get('now') for s in p.get('selected', []) or []
                      if s.get('now') in nodes and s.get('now') not in BUILTINS]
        selections = list(dict.fromkeys(selections))
        rows.append({'uid': p['uid'], 'name': p.get('name'), 'type': p['type'],
                     'node_names': nodes, 'node_count': len(nodes),
                     'provider_names': list(source.get('proxy-providers', {})),
                     'unambiguous_previous_selection': selections[0] if len(selections) == 1 else None,
                     'previous_selection_candidates': selections,
                     'original_lan_review_required': True,
                     'source_sha256': digest(child(root, 'profiles/' + p['file']))})
    return {'root': str(root), 'current_profile': profiles.get('current'), 'profiles': rows,
            'runtime_candidates': [str(Path('/Library/Application Support/clash-verge-service/users') /
                                       str(os.getuid()) / 'runtime')],
            'socket_candidates': [str(Path('/var/run/clash-verge-service/users') /
                                      str(os.getuid()) / 'verge-mihomo.sock')],
            'saved_settings': {k: load(root / 'verge.yaml').get(k)
                               for k in ['enable_tun_mode', 'enable_system_proxy']}}


def snapshot_tree(root):
    value = {}
    for p in sorted(root.rglob('*')):
        if p.is_file() and not p.is_symlink() and not str(p.relative_to(root)).startswith(('logs/', 'service-logs/')):
            value[str(p.relative_to(root))] = {'sha256': digest(p), 'mode': stat.S_IMODE(p.stat().st_mode)}
    return value


def backup(root, destination, runtime=None):
    if destination.resolve().is_relative_to(root.resolve()):
        raise Refusal('Backup destination must be outside the client data directory.')
    if destination.exists():
        raise Refusal('Use a new backup directory for every transaction.')
    assert_private_dir(destination)
    before = snapshot_tree(root)
    archive = destination / 'client.tar.gz'
    with tarfile.open(archive, 'w:gz', dereference=False) as t:
        t.add(root, arcname='client')
    if snapshot_tree(root) != before:
        raise Refusal('Client files changed during backup. Retry from a stable snapshot.')
    value = {'schema_version': 1, 'created': dt.datetime.now().astimezone().isoformat(),
             'root': str(root), 'root_mode': stat.S_IMODE(root.stat().st_mode),
             'client_archive_sha256': digest(archive), 'files': before,
             'runtime_backup': 'not-requested'}
    if runtime:
        if not runtime.is_dir():
            raise Refusal('Runtime directory not found; do not claim a full service backup.')
        runtime_before = snapshot_tree(runtime)
        with tarfile.open(destination / 'service-runtime.tar.gz', 'w:gz', dereference=False) as t:
            t.add(runtime, arcname='runtime')
        if snapshot_tree(runtime) != runtime_before:
            raise Refusal('Service runtime changed during backup; repeat this backup.')
        value.update(runtime_backup='complete', runtime_path=str(runtime),
                     runtime_archive_sha256=digest(destination / 'service-runtime.tar.gz'))
    json_write(destination / 'manifest.json', value)
    helper = destination / 'restore_verge.py'
    private_write(helper, Path(__file__).read_bytes())
    command = '#!/bin/zsh\nset -eu\n' + shlex.quote(sys.executable) + ' ' + shlex.quote(str(helper))
    command += ' restore --backup ' + shlex.quote(str(destination)) + ' --apply\n'
    private_write(destination / 'restore.command', command, mode=0o700)
    return value


def deep_merge(old, new):
    if not isinstance(old, dict) or not isinstance(new, dict):
        return copy.deepcopy(new)
    result = copy.deepcopy(old)
    for k, v in new.items():
        result[k] = deep_merge(result.get(k), v)
    return result


def verge_merge(old, overlay):
    result = copy.deepcopy(old)
    for raw_key, v in overlay.items():
        k = raw_key.lower()
        if k == 'hosts':
            result[k] = copy.deepcopy(v)
        elif k == 'dns' and isinstance(v, dict) and isinstance(result.get(k), dict):
            result[k].update(copy.deepcopy(v))
        else:
            result[k] = deep_merge(result.get(k), v)
    return result


def seq_apply(config, field, seq):
    delete = set(seq.get('delete', []))
    kept = [x for x in config.get(field, []) if (x.get('name') if isinstance(x, dict) else x) not in delete]
    config[field] = seq.get('prepend', []) + kept + seq.get('append', [])
    if field == 'proxies':
        added = [x['name'] for x in seq.get('prepend', []) + seq.get('append', []) if isinstance(x, dict)]
        first = True
        for group in config.get('proxy-groups', []):
            if 'proxies' in group:
                group['proxies'] = [v for v in group['proxies'] if v not in delete]
            if first and added and group.get('type', '').lower() in ('select', 'selector'):
                group['proxies'] = list(dict.fromkeys(added + group.get('proxies', [])))
                first = False


def evaluate_script(config, script, name, folder, counter):
    if not script.strip():
        return config
    inp, out = folder / f'compose-{counter}.json', folder / f'composed-{counter}.json'
    json_write(inp, {'source': config, 'scripts': [script], 'profile_name': name})
    proc = subprocess.run(['node', str(HERE / 'compose.cjs'), str(inp), str(out)],
                          capture_output=True, timeout=10)
    if proc.returncode:
        # JS errors may interpolate secrets. Keep diagnostics in protected local files only.
        private_write(folder / f'compose-{counter}.error.log', proc.stderr)
        raise Refusal('An existing extension failed offline evaluation; inspect private diagnostics.')
    return json.loads(out.read_text())


def compose_source(root, items, profile, original_script_uid, app_config, folder):
    source = load(child(root, 'profiles/' + profile['file']))
    config = copy.deepcopy(source)
    opt = profile.get('option') or {}
    for field, kind in [('rules', 'rules'), ('proxies', 'proxies'), ('proxy-groups', 'groups')]:
        path = item_path(root, items, opt.get(kind, kind.title()), kind)
        if path:
            seq_apply(config, field, load(path))
    config = verge_merge(config, app_config)
    for uid, kind, step in [('Merge', 'merge', 'global-merge'), ('Script', 'script', 'global-script'),
                             (opt.get('merge'), 'merge', 'local-merge'),
                             (original_script_uid, 'script', 'local-script')]:
        if not uid or (step.startswith('local') and uid in ('Merge', 'Script')):
            continue
        path = item_path(root, items, uid, kind)
        if not path:
            raise Refusal('A referenced extension file is missing.')
        if kind == 'merge':
            config = verge_merge(config, load(path))
        else:
            config = evaluate_script(config, path.read_text(), profile.get('name', ''), folder, step)
    # The user's raw node list must not disappear due to an existing script/sequence edit.
    by_name = {p.get('name'): p for p in config.get('proxies', [])}
    for proxy in source.get('proxies', []):
        if by_name.get(proxy.get('name')) != proxy:
            raise Refusal('An existing extension removes/changes a subscription node; review before proceeding.')
    return config


def wrap_script(original, options, rules):
    overlay = (SKILL / 'assets/overlay.js').read_text()
    # IIFE isolates the old main and helper identifiers; no textual renaming of JavaScript.
    return (MARKER + 'const ccenvPrevious = (() => {\n' + original +
            '\n; return typeof main === "function" ? main : ((config) => config);\n})();\n' +
            'const ccenvTransform = (() => {\n' + overlay + '\n; return applyOverlay; })();\n' +
            'const ccenvOptions = ' + json.dumps(options, ensure_ascii=False) + ';\n' +
            'const ccenvRules = ' + json.dumps(rules, ensure_ascii=False) + ';\n' +
            'function main(config, profileName) {\n' +
            '  return ccenvTransform(ccenvPrevious(config, profileName), ccenvOptions, ccenvRules);\n}\n')


def build_stage(root, plan_path, rules_path, folder, credentials_path=None):
    if folder.resolve().is_relative_to(root.resolve()):
        raise Refusal('Staging destination must be outside the client data directory.')
    if folder.exists():
        raise Refusal('Stage output must be a new directory.')
    assert_private_dir(folder)
    plan = json.loads(plan_path.read_text())
    if plan.get('verified_verge_version') != '2.5.5':
        raise Refusal('Adapter reviewed for Verge 2.5.5 only. Review a new version before adapting.')
    rules = json.loads(rules_path.read_text())
    profiles, items = read_profiles(root)
    state = load(root / STATE) if (root / STATE).exists() else {'profiles': {}}
    app = load(root / 'config.yaml')
    verge = load(root / 'verge.yaml')
    app['mode'] = 'rule'
    app['tun'] = {**app.get('tun', {}), 'enable': True, 'auto-route': True,
                  'auto-detect-interface': True, 'strict-route': True,
                  'dns-hijack': ['any:53', 'tcp://any:53']}
    # Keep existing stack, MTU and ports; permissions/stack health are verified live.
    verge.update(enable_tun_mode=True, enable_system_proxy=False, enable_proxy_guard=False,
                 enable_dns_settings=False)
    for settings in (verge.get('profile_dns_settings') or {}).values():
        if isinstance(settings, dict):
            settings['enabled'] = False
    credentials = json.loads(credentials_path.read_text()) if credentials_path else {}
    entries, outputs, checks = [], {}, {}
    sources = snapshot_tree(root)
    all_profiles = [p for p in profiles['items'] if p.get('type') in ('remote', 'local')]
    if not all_profiles:
        raise Refusal('No subscription/local profiles found.')
    if set(plan.get('profiles', {})) != {p['uid'] for p in all_profiles}:
        raise Refusal('The plan must cover EVERY current remote/local profile exactly once.')
    for p in all_profiles:
        uid = p['uid']
        if not re.fullmatch(r'[A-Za-z0-9_-]+', uid):
            raise Refusal('Unsupported profile UID.')
        opts = copy.deepcopy(plan['profiles'][uid])
        if opts.pop('reviewed', False) is not True:
            raise Refusal('Review each profile LAN rules, selection and bootstrap DNS first.')
        opts['stage'] = plan['stage']
        if plan['stage'] == 'static-chain':
            from credentials import validate
            try:
                opts['static_proxy'] = validate(copy.deepcopy(credentials.get('static_proxy', {})))
            except ValueError:
                raise Refusal('Missing or invalid static ISP credentials; use credentials.py first.') from None
        current_uid = (p.get('option') or {}).get('script')
        prior = state.get('profiles', {}).get(uid)
        if prior:
            existing = child(root, prior['managed_file'])
            if current_uid != prior['managed_uid'] or digest(existing) != prior['managed_sha256']:
                raise Refusal('Managed script was changed; reconcile it before updating.')
            original_uid = prior['original_script_uid']
        else:
            original_uid = current_uid
        original_path = item_path(root, items, original_uid, 'script') if original_uid != 'Script' else None
        original = original_path.read_text() if original_path else 'function main(config) { return config; }'
        if original.startswith(MARKER):
            raise Refusal('Managed script without matching state; refuse wrapper stacking.')
        local = folder / uid
        local.mkdir(mode=0o700)
        composed = compose_source(root, items, p, original_uid, app, local)
        for filename, value in [('source.json', composed), ('options.json', opts), ('rules.json', rules)]:
            json_write(local / filename, value)
        proc = subprocess.run(['node', str(HERE / 'render.cjs'), '--source', str(local / 'source.json'),
                               '--options', str(local / 'options.json'), '--rules', str(local / 'rules.json'),
                               '--output', str(local / 'effective.json')], capture_output=True, timeout=20)
        if proc.returncode:
            private_write(local / 'render.error.log', proc.stderr)
            raise Refusal('Overlay validation failed; inspect private render.error.log.')
        effective = json.loads((local / 'effective.json').read_text())
        raw = load(child(root, 'profiles/' + p['file']))
        rendered_nodes = {node.get('name'): node for node in effective.get('proxies', [])}
        if any(rendered_nodes.get(node.get('name')) != node for node in raw.get('proxies', [])):
            raise Refusal('The final overlay removed or changed an original subscription node.')
        # Settings write-back: DNS GUI override is disabled; only app-owned fields return.
        for key in ['mode', 'allow-lan', 'log-level', 'ipv6', 'unified-delay', 'mixed-port',
                    'port', 'socks-port', 'redir-port', 'external-controller', 'external-controller-unix',
                    'external-controller-cors', 'secret']:
            if key in app:
                effective[key] = copy.deepcopy(app[key])
            else:
                effective.pop(key, None)
        effective['tun'] = deep_merge(effective.get('tun', {}), app['tun'])
        private_write(local / 'effective.yaml', dumps(effective))
        managed_uid = 'ccenv_' + uid
        name = 'profiles/' + managed_uid + '.js'
        text = wrap_script(original, opts, rules)
        outputs[name] = text
        if managed_uid not in items:
            new_item = {'uid': managed_uid, 'type': 'script', 'name': 'cc_Env final policy',
                        'file': managed_uid + '.js'}
            profiles['items'].append(new_item)
            items[managed_uid] = new_item
        elif not prior:
            raise Refusal('Generated extension UID collides with an existing extension.')
        p.setdefault('option', {})['script'] = managed_uid
        meta = effective['x-clash-static-isp']
        automatic = (meta.get('upstream_failover') or {}).get('auto_group')
        managed_selection = {meta['upstream_group']: automatic or meta.get('preferred_node') or 'REJECT'}
        if meta.get('static_proxy_name'):
            managed_selection[meta['exit_group']] = meta['static_proxy_name']
        old_selections = [v for v in p.get('selected', []) or [] if v.get('name') not in managed_selection]
        p['selected'] = old_selections + [{'name': k, 'now': v} for k, v in managed_selection.items()]
        # cache.db can still contain core-level selections: verify/reset through API after activation.
        checks[uid] = {'original_script_uid': original_uid, 'managed_uid': managed_uid,
                       'managed_file': name, 'managed_sha256': hashlib.sha256(text.encode()).hexdigest()}
        entries.append({'uid': uid, 'name': p.get('name'), 'preferred_node': opts.get('preferred_node'),
                        'node_count': len(composed.get('proxies', [])),
                        'effective': str(local / 'effective.yaml'), 'runtime_status': 'not-tested'})
    outputs['config.yaml'] = dumps(app)
    outputs['verge.yaml'] = dumps(verge)
    outputs['profiles.yaml'] = dumps(profiles)
    outputs[STATE] = json.dumps({'schema_version': 1, 'profiles': checks}, ensure_ascii=False, indent=2)
    writes = {}
    for name, data in outputs.items():
        target = folder / 'files' / name
        private_write(target, data)
        writes[name] = {'before': sources.get(name), 'after_sha256': digest(target)}
    value = {'schema_version': 1, 'root': str(root), 'stage': plan['stage'], 'profiles': entries,
             'writes': writes, 'inputs': sources, 'status': 'staged-not-installed'}
    json_write(folder / 'stage.json', value)
    return value


def app_running():
    if sys.platform != 'darwin':
        return False
    return subprocess.run(['pgrep', '-x', 'clash-verge'], stdout=subprocess.DEVNULL).returncode == 0


def assert_hash(path, expected):
    if path.is_symlink():
        raise Refusal('Refusing a symlink target.')
    actual = digest(path) if path.exists() else None
    if actual != expected:
        raise Refusal('Configuration changed concurrently. No automatic overwrite: ' + str(path))


def apply_stage(folder, backup_dir):
    if app_running():
        raise Refusal('Quit Clash Verge through its UI first; do not edit files behind the running client.')
    stage = json.loads((folder / 'stage.json').read_text())
    root = Path(stage['root'])
    manifest = json.loads((backup_dir / 'manifest.json').read_text())
    if manifest['root'] != str(root) or digest(backup_dir / 'client.tar.gz') != manifest['client_archive_sha256']:
        raise Refusal('Backup is missing, corrupt or for a different client.')
    if (backup_dir / 'applied.json').exists():
        raise Refusal('This backup already belongs to another installation.')
    # Validate every input and every write before the first mutation.
    for name, value in stage['inputs'].items():
        if name.startswith(('logs/', 'service-logs/')):
            continue
        assert_hash(child(root, name), value['sha256'])
    for name, value in stage['writes'].items():
        expected = (value['before'] or {}).get('sha256')
        assert_hash(child(root, name), expected)
        if (manifest['files'].get(name) or {}).get('sha256') != expected:
            raise Refusal('Backup and stage baselines differ. Make a new stable backup and stage.')
        assert_hash(child(folder / 'files', name), value['after_sha256'])
    applied = {'root': str(root), 'stage': stage['stage'], 'writes': stage['writes'],
               'status': 'applying', 'written': []}
    json_write(backup_dir / 'applied.json', applied)
    os.chmod(root, 0o700)
    try:
        for name in stage['writes']:
            private_write(child(root, name), child(folder / 'files', name).read_bytes(),
                          expected_hash=(stage['writes'][name]['before'] or {}).get('sha256'))
            applied['written'].append(name)
            json_write(backup_dir / 'applied.json', applied)
        applied['status'] = 'installed-awaiting-live-verification'
        json_write(backup_dir / 'applied.json', applied)
    except BaseException:
        # Restore synchronously after partial failure. Persisted journal also permits retry after a crash.
        applied['status'] = 'incomplete'
        json_write(backup_dir / 'applied.json', applied)
        restore(backup_dir, only_written=True)
        raise
    return {'status': applied['status'], 'profiles': len(stage['profiles']),
            'restore_command': str(backup_dir / 'restore.command')}


def restore(backup_dir, check=False, only_written=False):
    manifest = json.loads((backup_dir / 'manifest.json').read_text())
    archive = backup_dir / 'client.tar.gz'
    if digest(archive) != manifest['client_archive_sha256']:
        raise Refusal('Backup checksum mismatch.')
    applied_path = backup_dir / 'applied.json'
    if not applied_path.exists():
        return {'status': 'backup-valid-no-install-to-restore'}
    applied = json.loads(applied_path.read_text())
    root = Path(manifest['root'])
    if applied['root'] != str(root):
        raise Refusal('Restore metadata points to different roots.')
    if applied['status'] == 'restored':
        return {'status': 'already-restored'}
    originals, observed = {}, {}
    with tarfile.open(archive) as t:
        for name, value in applied['writes'].items():
            if only_written and name not in applied.get('written', []):
                continue
            path = child(root, name)
            # A crash may happen after writing a file and before updating the journal.
            actual = digest(path) if path.exists() and not path.is_symlink() else None
            before = (value['before'] or {}).get('sha256')
            if actual not in (value['after_sha256'], before):
                raise Refusal('File edited since install; reconcile before restoring: ' + name)
            observed[name] = actual
            if before is not None:
                member = t.getmember('client/' + str(relative_path(name)))
                if not member.isfile():
                    raise Refusal('Refusing non-file archive member.')
                data = t.extractfile(member).read()
                if hashlib.sha256(data).hexdigest() != before:
                    raise Refusal('Archive member does not match the installation baseline.')
                originals[name] = data
            else:
                originals[name] = None
    if check:
        return {'status': 'restore-preflight-passed', 'files': len(originals)}
    if app_running():
        raise Refusal('Quit Clash Verge first, then run this restore command; reopen it afterwards.')
    for name, data in originals.items():
        path = child(root, name)
        if data is None:
            if path.exists():
                assert_hash(path, observed[name])
                path.unlink()
        else:
            private_write(path, data, mode=manifest['files'][name]['mode'], expected_hash=observed[name])
    os.chmod(root, manifest['root_mode'])
    applied['status'] = 'rolled-back-written-files-review-external-edits' if only_written else 'restored'
    json_write(applied_path, applied)
    return {'status': 'restored-reopen-client-and-verify', 'files': len(originals)}


def main():
    os.umask(0o077)
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest='command', required=True)
    inv = sub.add_parser('inventory'); inv.add_argument('--root', type=Path, default=APP_ROOT)
    inv.add_argument('--out', type=Path, required=True)
    bak = sub.add_parser('backup'); bak.add_argument('--root', type=Path, default=APP_ROOT)
    bak.add_argument('--out', type=Path, required=True); bak.add_argument('--runtime-dir', type=Path)
    st = sub.add_parser('stage'); st.add_argument('--root', type=Path, default=APP_ROOT)
    st.add_argument('--plan', type=Path, required=True); st.add_argument('--rules', type=Path, required=True)
    st.add_argument('--credentials', type=Path); st.add_argument('--out', type=Path, required=True)
    ap = sub.add_parser('apply'); ap.add_argument('--stage', type=Path, required=True)
    ap.add_argument('--backup', type=Path, required=True); ap.add_argument('--apply', action='store_true', required=True)
    re_ = sub.add_parser('restore'); re_.add_argument('--backup', type=Path, required=True)
    mode = re_.add_mutually_exclusive_group(required=True)
    mode.add_argument('--check', action='store_true'); mode.add_argument('--apply', action='store_true')
    args = p.parse_args()
    if args.command == 'inventory':
        assert_private_dir(args.out.parent)
        result = inventory(args.root.resolve()); json_write(args.out, result)
        result = {'profiles': len(result['profiles']), 'inventory': str(args.out)}
    elif args.command == 'backup':
        result = backup(args.root.resolve(), args.out.resolve(), args.runtime_dir)
        result = {'backup': str(args.out), 'runtime_backup': result['runtime_backup']}
    elif args.command == 'stage':
        value = build_stage(args.root.resolve(), args.plan, args.rules, args.out.resolve(), args.credentials)
        result = {'status': value['status'], 'profiles': len(value['profiles']), 'path': str(args.out)}
    elif args.command == 'apply':
        result = apply_stage(args.stage.resolve(), args.backup.resolve())
    else:
        result = restore(args.backup.resolve(), args.check)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    try:
        main()
    except Exception as e:
        # Never print parser snippets or exceptions from secret-bearing JSON/YAML.
        message = str(e) if isinstance(e, Refusal) else 'Review inputs and private diagnostics; no secrets printed.'
        print('Operation stopped (' + type(e).__name__ + '): ' + message, file=sys.stderr)
        sys.exit(1)
