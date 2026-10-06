"""Synthetic-home tests only: never read or mutate the user's configuration."""
import importlib.util
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "skills/clash-static-isp/scripts/hardening.py"
SPEC = importlib.util.spec_from_file_location("hardening_under_test", SCRIPT)
h = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(h)


class HardeningTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="clash-hardening-test-")
        self.root = Path(self.tmp.name).resolve()
        self.home = self.root / "synthetic-home"
        self.home.mkdir()
        self.backup = self.root / "backup"
        self.report_path = self.root / "audit.json"

    def tearDown(self):
        self.tmp.cleanup()

    def put(self, name, value):
        path = self.home / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(value)
        return path

    def audit(self, **kwargs):
        report = h.build_audit(self.home, external=False, **kwargs)
        h.private_json(self.report_path, report)
        return report

    def test_simple_cleanup_preserves_auth_aliases_and_other_settings(self):
        original = (
            "# account and model preferences\n"
            "export http_proxy='http://private-user:SECRET_PROXY_PASSWORD@127.0.0.1:7897'\n"
            "HTTPS_PROXY=http://127.0.0.1:7897\n"
            "export ALL_PROXY=''\n"
            "no_proxy=localhost,127.0.0.1\n"
            "export ANTHROPIC_BASE_URL=https://example.invalid/api\n"
            "export ANTHROPIC_API_KEY=SECRET_API_KEY\n"
            "export ANTHROPIC_AUTH_TOKEN=SECRET_AUTH_TOKEN\n"
            "export CLAUDE_CODE_MAX_OUTPUT_TOKENS=12345\n"
            "alias claude-b='CLAUDE_CONFIG_DIR=$HOME/.claude-b claude'\n"
        )
        shell = self.put(".zshrc", original)
        config = {"env": {"HTTP_PROXY": "SECRET_PROXY_PASSWORD", "ANTHROPIC_BASE_URL": "https://example.invalid/SECRET_PATH", "ANTHROPIC_API_KEY": "SECRET_API_KEY", "ANTHROPIC_AUTH_TOKEN": "SECRET_AUTH_TOKEN", "CLAUDE_CODE_MAX_OUTPUT_TOKENS": "12345"}, "hooks": {"keep": True}, "model": "keep-model", "enabledPlugins": {"keep": True}}
        settings = self.put(".claude/settings.json", json.dumps(config))
        report = self.audit()
        serialized = json.dumps(report)
        for value in ("SECRET_PROXY_PASSWORD", "SECRET_API_KEY", "SECRET_AUTH_TOKEN", "SECRET_PATH", "private-user", "example.invalid"):
            self.assertNotIn(value, serialized)
        result = h.clean(self.home, self.report_path, self.backup, apply=True)
        self.assertEqual(result["changed_files"], 2)
        self.assertIn("ANTHROPIC_API_KEY=SECRET_API_KEY", shell.read_text())
        self.assertIn("ANTHROPIC_AUTH_TOKEN=SECRET_AUTH_TOKEN", shell.read_text())
        self.assertIn("alias claude-b=", shell.read_text())
        self.assertNotIn("ANTHROPIC_BASE_URL", shell.read_text())
        after = json.loads(settings.read_text())
        self.assertEqual(after["env"]["ANTHROPIC_API_KEY"], "SECRET_API_KEY")
        self.assertEqual(after["env"]["ANTHROPIC_AUTH_TOKEN"], "SECRET_AUTH_TOKEN")
        self.assertEqual(after["hooks"], config["hooks"])
        self.assertEqual(after["model"], config["model"])
        self.assertEqual(after["enabledPlugins"], config["enabledPlugins"])
        self.assertNotIn("HTTP_PROXY", after["env"])
        self.assertNotIn("ANTHROPIC_BASE_URL", after["env"])
        self.assertEqual(stat.S_IMODE(self.backup.stat().st_mode), 0o700)
        for p in self.backup.iterdir():
            self.assertEqual(stat.S_IMODE(p.stat().st_mode), 0o600)
        restored = h.restore(self.backup, apply=True)
        self.assertEqual(restored["restored_files"], 2)
        self.assertEqual(shell.read_text(), original)
        self.assertEqual(settings.read_text(), json.dumps(config))

    def test_complex_shell_is_reported_without_being_changed(self):
        complex_text = (
            "if true; then\n export HTTP_PROXY=http://conditional.invalid\nfi\n"
            "f() {\n export HTTPS_PROXY=http://function.invalid\n}\n"
            "export ALL_PROXY=$(get_proxy)\n"
            "export http_proxy=http://example.invalid; do_other_work\n"
            "alias routed='ANTHROPIC_BASE_URL=https://example.invalid claude'\n"
            "export no_proxy=$OTHER\n"
            "cat <<'BLOCK'\nexport HTTPS_PROXY=http://heredoc.invalid\nBLOCK\n"
            "echo prefix &&\nHTTP_PROXY=http://conditional-continuation.invalid\n"
            "export HTTPS_PROXY=http://standalone.invalid\n"
        )
        p = self.put(".zshrc", complex_text)
        report = self.audit()
        entry = next(f for f in report["files"] if f["path"] == str(p))
        self.assertEqual([c["line"] for c in entry["candidates"]], [16])
        self.assertGreaterEqual(len(entry["manual"]), 8)
        h.clean(self.home, self.report_path, self.backup, apply=True)
        self.assertEqual(p.read_text(), complex_text.replace("export HTTPS_PROXY=http://standalone.invalid\n", ""))

    def test_exact_npm_git_keys_preserve_auth_registry_and_url_sections(self):
        npm = self.put(".npmrc", "registry=https://registry.npmjs.org/\n//registry.npmjs.org/:_authToken=TOP_SECRET_TOKEN\nproxy=http://example.invalid\nhttps-proxy=http://example.invalid\nstrict-ssl=true\n")
        git = self.put(".gitconfig", '[user]\n name = Keep Me\n email = keep@example.invalid\n[http]\n proxy = http://example.invalid\n sslVerify = true\n[http "https://secret-user:SECRET_PASSWORD@example.invalid"]\n proxy = http://example.invalid\n extraHeader = Authorization: SECRET_AUTH\n[https]\n proxy = socks5://example.invalid\n[core]\n gitproxy = proxy-command\n editor = vim\n')
        report = self.audit()
        self.assertNotIn("SECRET_PASSWORD", json.dumps(report))
        self.assertNotIn("TOP_SECRET_TOKEN", json.dumps(report))
        self.assertNotIn("SECRET_AUTH", json.dumps(report))
        self.assertTrue(any(c["key"] == "http.<url-scope>.proxy" for f in report["files"] for c in f["candidates"]))
        h.clean(self.home, self.report_path, self.backup, apply=True)
        self.assertNotIn("proxy=", npm.read_text())
        self.assertIn("_authToken=TOP_SECRET_TOKEN", npm.read_text())
        self.assertIn("registry=https://registry.npmjs.org/", npm.read_text())
        self.assertNotIn(" proxy =", git.read_text())
        self.assertNotIn(" gitproxy =", git.read_text())
        self.assertIn("sslVerify = true", git.read_text())
        self.assertIn("extraHeader = Authorization: SECRET_AUTH", git.read_text())

    def test_one_hop_literal_sources_and_claude_account_directory(self):
        self.put(".zshrc", 'source "$HOME/known.zsh"\nalias claude-b=\'CLAUDE_CONFIG_DIR=$HOME/.claude-b claude\'\n')
        known = self.put("known.zsh", 'source "$HOME/second-hop.zsh"\nexport http_proxy=http://example.invalid\n')
        second = self.put("second-hop.zsh", 'export ALL_PROXY=http://example.invalid\n')
        account = self.put(".claude-b/settings.json", json.dumps({"env": {"ANTHROPIC_BASE_URL": "SECRET_RELAY", "ANTHROPIC_API_KEY": "SECRET_API_KEY"}}))
        report = self.audit()
        audited = {f["path"] for f in report["files"]}
        self.assertIn(str(known), audited)
        self.assertIn(str(account), audited)
        self.assertNotIn(str(second), audited)
        self.assertNotIn("SECRET_RELAY", json.dumps(report))
        h.clean(self.home, self.report_path, self.backup, apply=True)
        self.assertNotIn("http_proxy", known.read_text())
        self.assertIn("ALL_PROXY", second.read_text())
        self.assertEqual(json.loads(account.read_text())["env"], {"ANTHROPIC_API_KEY": "SECRET_API_KEY"})

    def test_out_of_home_source_is_manual_only(self):
        source = self.root / "shared-source.zsh"
        source.write_text("export http_proxy=http://example.invalid\n")
        self.put(".zshrc", f'source "{source}"\n')
        report = self.audit()
        entry = next(f for f in report["files"] if f["path"] == str(source))
        self.assertEqual(entry["candidates"], [])
        self.assertEqual(entry["manual"][0]["reason"], "outside-requested-home")
        h.clean(self.home, self.report_path, self.backup, apply=True)
        self.assertIn("http_proxy", source.read_text())
        self.assertFalse(self.backup.exists())

    def test_symlink_and_hardlink_targets_are_not_eligible(self):
        target = self.put("target", "export http_proxy=http://example.invalid\n")
        (self.home / ".zshrc").symlink_to(target)
        os.link(target, self.home / ".bashrc")
        report = self.audit()
        self.assertEqual(report["candidate_count"], 0)
        entries = {Path(f["path"]).name: f for f in report["files"]}
        self.assertEqual(entries[".zshrc"]["error"], "Refusal")
        self.assertEqual(entries[".bashrc"]["error"], "Refusal")

    def test_clean_requires_apply_and_refuses_stale_or_tampered_report(self):
        path = self.put(".zshrc", "export http_proxy=http://example.invalid\n")
        report = self.audit()
        with self.assertRaises(h.Refusal):
            h.clean(self.home, self.report_path, self.backup)
        path.write_text(path.read_text() + "export KEEP=changed\n")
        with self.assertRaises(h.Refusal):
            h.clean(self.home, self.report_path, self.backup, apply=True)
        self.assertFalse(self.backup.exists())
        report = self.audit()
        next(f for f in report["files"] if f["candidates"])["candidates"][0]["line"] = 2
        h.private_json(self.report_path, report)
        with self.assertRaises(h.Refusal):
            h.clean(self.home, self.report_path, self.backup, apply=True)
        self.assertIn("KEEP=changed", path.read_text())

    def test_restore_preflights_all_files_and_refuses_later_edits(self):
        first = self.put(".zshrc", "export http_proxy=http://example.invalid\n")
        second = self.put(".bashrc", "export HTTPS_PROXY=http://example.invalid\n")
        self.audit()
        h.clean(self.home, self.report_path, self.backup, apply=True)
        first.write_text("new-user-edit\n")
        with self.assertRaises(h.Refusal):
            h.restore(self.backup, apply=True)
        self.assertEqual(first.read_text(), "new-user-edit\n")
        self.assertEqual(second.read_text(), "")

    def test_restore_refuses_corrupted_backup(self):
        self.put(".zshrc", "export http_proxy=http://example.invalid\n")
        self.audit()
        h.clean(self.home, self.report_path, self.backup, apply=True)
        next(self.backup.glob("*.original")).write_text("corrupted\n")
        with self.assertRaises(h.Refusal):
            h.restore(self.backup, apply=True)

    def test_all_backups_exist_before_first_write_and_incomplete_is_recorded(self):
        first = self.put(".bashrc", "export http_proxy=http://example.invalid\n")
        second = self.put(".zshrc", "export HTTPS_PROXY=http://example.invalid\n")
        self.audit()
        original_change = h.atomic_change
        calls = []

        def concurrent_change(path, expected, data, mode):
            manifest = json.loads((self.backup / "manifest.json").read_text())
            self.assertEqual(len(manifest["files"]), 2)
            self.assertEqual(len(list(self.backup.glob("*.original"))), 2)
            result = original_change(path, expected, data, mode)
            calls.append(path)
            if len(calls) == 1:
                second.write_text("concurrent-user-edit\n")
            return result

        with mock.patch.object(h, "atomic_change", side_effect=concurrent_change):
            with self.assertRaises(h.Refusal):
                h.clean(self.home, self.report_path, self.backup, apply=True)
        manifest = json.loads((self.backup / "manifest.json").read_text())
        self.assertEqual(manifest["state"], "incomplete-review-before-restore")
        self.assertEqual(first.read_text(), "")
        self.assertEqual(second.read_text(), "concurrent-user-edit\n")

    def test_duplicate_json_keys_are_manual_error_not_silent_rewrite(self):
        self.put(".claude/settings.json", '{"env":{"HTTP_PROXY":"one","HTTP_PROXY":"two"}}')
        report = self.audit()
        self.assertEqual(report["candidate_count"], 0)
        self.assertTrue(any(f.get("error") == "ValueError" for f in report["files"]))

    def test_continued_git_value_is_not_deleted(self):
        self.put(".gitconfig", '[http]\n proxy = "http://example.invalid\\\n continued"\n sslVerify = true\n')
        report = self.audit()
        entry = next(f for f in report["files"] if f["kind"] == "git")
        self.assertEqual(entry["candidates"], [])
        self.assertEqual(entry["manual"][0]["reason"], "continued-config-line")

    @unittest.skipUnless(shutil.which("zsh"), "fresh-shell requires zsh")
    def test_fresh_shell_isolates_inheritance_but_detects_persistent_proxy(self):
        path = self.put(".zshrc", "export KEEP=1\n")
        with mock.patch.dict(os.environ, {"http_proxy": "SECRET_INHERITED_URL", "ANTHROPIC_BASE_URL": "SECRET_RELAY", "ANTHROPIC_API_KEY": "SECRET_API_KEY"}):
            result = h.fresh_shell(self.home)
            self.assertTrue(result["passed"])
            self.assertIn("http_proxy", result["inherited_keys_removed_for_test"])
            self.assertNotIn("SECRET_", json.dumps(result))
            self.assertEqual(os.environ["http_proxy"], "SECRET_INHERITED_URL")
            path.write_text("export HTTPS_PROXY=http://example.invalid\n")
            result = h.fresh_shell(self.home)
            self.assertFalse(result["passed"])
            self.assertEqual(result["proxy_or_relay_keys_in_new_shell"], ["HTTPS_PROXY"])

    def test_audit_output_refuses_to_overwrite_configuration(self):
        path = self.put(".zshrc", "export http_proxy=http://example.invalid\n")
        result = subprocess.run([sys.executable, str(SCRIPT), "audit", "--home", str(self.home), "--out", str(path), "--files-only"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertEqual(path.read_text(), "export http_proxy=http://example.invalid\n")


if __name__ == "__main__":
    unittest.main()
