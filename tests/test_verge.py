import copy
import importlib.util
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / 'skills/clash-static-isp/scripts'
sys.path.insert(0, str(SCRIPTS))
import verge


class VergeTransactionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='skill-verge-')
        self.base = Path(self.tmp.name)
        self.root = self.base / 'client'
        self.root.mkdir(mode=0o700)
        (self.root / 'profiles').mkdir()
        self.raw = {'proxies': [{'name': 'Existing A', 'type': 'socks5', 'server': '192.0.2.30', 'port': 1080}],
                    'proxy-groups': [{'name': 'Original', 'type': 'select', 'proxies': ['Existing A', 'DIRECT']}],
                    'rules': ['MATCH,DIRECT']}
        verge.private_write(self.root / 'profiles/sub.yaml', verge.dumps(self.raw))
        verge.private_write(self.root / 'profiles/Script.js', 'function main(c) {c.phase="global"; return c;}')
        verge.private_write(self.root / 'profiles/Merge.yaml', 'dns: {enable: false}\n')
        verge.private_write(self.root / 'profiles/local.js', 'function main(c) { if(c.phase!=="global") throw Error("order"); c.phase="local"; return c;}')
        profiles = {'current': 'sub', 'items': [
            {'uid': 'Merge', 'type': 'merge', 'file': 'Merge.yaml'},
            {'uid': 'Script', 'type': 'script', 'file': 'Script.js'},
            {'uid': 'local', 'type': 'script', 'file': 'local.js'},
            {'uid': 'sub', 'type': 'remote', 'name': 'Test', 'file': 'sub.yaml', 'url': 'https://example.invalid/private-subscription',
             'option': {'script': 'local'}, 'selected': [{'name': 'Original', 'now': 'Existing A'}]}]}
        verge.private_write(self.root / 'profiles.yaml', verge.dumps(profiles))
        verge.private_write(self.root / 'config.yaml', 'mixed-port: 17897\nmode: global\ntun: {enable: false, stack: mixed}\n')
        verge.private_write(self.root / 'verge.yaml', 'enable_tun_mode: false\nenable_system_proxy: true\nprofile_dns_settings: {sub: {enabled: true}}\n')
        self.plan = {'verified_verge_version': '2.5.5', 'stage': 'split', 'profiles': {
            'sub': {'reviewed': True, 'preferred_node': 'Existing A', 'approved_lan_rules': [],
                    'approved_lan_providers': {}, 'approved_node_dns_policy': {}}}}
        self.rules = {'schema_version': 1, 'domestic_domains': ['+.baidu.com', '+.cn'],
                      'overseas_exceptions': ['scholar.google.cn'], 'cncidr': ['1.0.1.0/24']}
        verge.json_write(self.base / 'plan.json', self.plan)
        verge.json_write(self.base / 'rules.json', self.rules)

    def tearDown(self):
        self.tmp.cleanup()

    def stage(self, name='stage'):
        return verge.build_stage(self.root, self.base / 'plan.json', self.base / 'rules.json', self.base / name)

    def test_roundtrip_keeps_raw_subscription_and_original_extensions(self):
        baseline = verge.snapshot_tree(self.root)
        verge.backup(self.root, self.base / 'backup')
        stage = self.stage()
        self.assertEqual(verge.snapshot_tree(self.root), baseline)
        effective = verge.load(Path(stage['profiles'][0]['effective']))
        self.assertEqual(effective['phase'], 'local')
        self.assertEqual(effective['mode'], 'rule')
        self.assertTrue(effective['tun']['enable'])
        with patch.object(verge, 'app_running', return_value=False):
            verge.apply_stage(self.base / 'stage', self.base / 'backup')
            self.assertEqual(verge.load(self.root / 'profiles/sub.yaml'), self.raw)
            self.assertEqual(verge.digest(self.root / 'profiles/local.js'), baseline['profiles/local.js']['sha256'])
            current = verge.load(self.root / 'profiles.yaml')['items']
            self.assertEqual(next(p for p in current if p['uid'] == 'sub')['url'], 'https://example.invalid/private-subscription')
            self.assertFalse(verge.load(self.root / 'verge.yaml')['profile_dns_settings']['sub']['enabled'])
            self.assertEqual(verge.restore(self.base / 'backup', check=True)['status'], 'restore-preflight-passed')
            verge.restore(self.base / 'backup')
        self.assertEqual(verge.snapshot_tree(self.root), baseline)

    def test_second_stage_does_not_stack_wrappers(self):
        verge.backup(self.root, self.base / 'backup')
        self.stage()
        with patch.object(verge, 'app_running', return_value=False):
            verge.apply_stage(self.base / 'stage', self.base / 'backup')
        self.stage('second')
        text = (self.base / 'second/files/profiles/ccenv_sub.js').read_text()
        self.assertEqual(text.count(verge.MARKER), 1)
        self.assertEqual(text.count('const ccenvPrevious'), 1)

    def test_must_cover_all_profiles(self):
        self.plan['profiles'] = {}
        verge.json_write(self.base / 'plan.json', self.plan)
        with self.assertRaisesRegex(ValueError, 'EVERY'):
            self.stage()

    def test_unreviewed_version_stops(self):
        self.plan['verified_verge_version'] = '9.0.0'
        verge.json_write(self.base / 'plan.json', self.plan)
        with self.assertRaises(ValueError):
            self.stage()

    def test_late_conflict_stops_before_any_mutation(self):
        verge.backup(self.root, self.base / 'backup')
        self.stage()
        verge.private_write(self.root / 'verge.yaml', 'user-later-setting: true\n')
        before = verge.snapshot_tree(self.root)
        with patch.object(verge, 'app_running', return_value=False), self.assertRaises(ValueError):
            verge.apply_stage(self.base / 'stage', self.base / 'backup')
        self.assertEqual(verge.snapshot_tree(self.root), before)

    def test_restore_preserves_later_edit_by_refusing_whole_operation(self):
        verge.backup(self.root, self.base / 'backup')
        self.stage()
        with patch.object(verge, 'app_running', return_value=False):
            verge.apply_stage(self.base / 'stage', self.base / 'backup')
            verge.private_write(self.root / 'config.yaml', 'mixed-port: 17898\n')
            before = verge.snapshot_tree(self.root)
            with self.assertRaises(ValueError):
                verge.restore(self.base / 'backup')
            self.assertEqual(verge.snapshot_tree(self.root), before)

    def test_edit_after_preflight_is_not_lost_and_written_files_rollback(self):
        verge.backup(self.root, self.base / 'backup')
        self.stage()
        original_write = verge.private_write
        injected = False

        def race(path, content, *args, **kwargs):
            nonlocal injected
            if Path(path) == self.root / 'config.yaml' and not injected:
                injected = True
                original_write(path, 'user-edit-during-apply: true\n')
            return original_write(path, content, *args, **kwargs)

        with patch.object(verge, 'app_running', return_value=False), patch.object(verge, 'private_write', side_effect=race):
            with self.assertRaises(ValueError):
                verge.apply_stage(self.base / 'stage', self.base / 'backup')
        self.assertEqual((self.root / 'config.yaml').read_text(), 'user-edit-during-apply: true\n')
        self.assertFalse((self.root / 'profiles/ccenv_sub.js').exists())
        self.assertEqual(verge.load(self.root / 'profiles.yaml')['current'], 'sub')

    def test_path_escape_and_git_private_directory_rejected(self):
        with self.assertRaises(ValueError):
            verge.child(self.root, '../secret')
        (self.base / '.git').mkdir()
        with self.assertRaises(ValueError):
            verge.assert_private_dir(self.base / 'private')

    def test_merge_matches_dns_atomic_subfields_and_hosts(self):
        source = {'dns': {'nameserver': ['1.1.1.1'], 'nameserver-policy': {'old': 'a'}},
                  'hosts': {'old': 'a'}, 'tun': {'stack': 'mixed', 'enable': False}}
        result = verge.verge_merge(source, {'dns': {'nameserver-policy': {'new': 'b'}},
                                           'hosts': {}, 'tun': {'enable': True}})
        self.assertEqual(result['dns']['nameserver'], ['1.1.1.1'])
        self.assertEqual(result['dns']['nameserver-policy'], {'new': 'b'})
        self.assertEqual(result['hosts'], {})
        self.assertEqual(result['tun'], {'stack': 'mixed', 'enable': True})


if __name__ == '__main__':
    unittest.main()
