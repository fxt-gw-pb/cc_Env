"""Synthetic stages plus mocked subprocesses; never starts a core or network."""
import argparse
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("batch_verify", Path(__file__).resolve().parents[1] / "scripts/batch_verify.py")
batch = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(batch)


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value))


def fixture(root, stage="static-chain"):
    folder = root / "stage"
    profiles = []
    for uid, names in [("one", ["A", "Unreachable"]), ("two", ["B"])]:
        source = {"proxies": [{"name": name, "type": "ss"} for name in names]}
        options = {"stage": stage, "provider_nodes": {}}
        effective = {**source, "x-clash-static-isp": {"stage": stage,
            "static_proxy_name": "STATIC-TEST" if stage == "static-chain" else None}}
        if stage == "static-chain":
            effective["proxies"] = source["proxies"] + [{"name": "STATIC-TEST", "type": "socks5"}]
        local = folder / uid
        for name, obj in [("source.json", source), ("options.json", options), ("effective.json", effective)]:
            write(local / name, obj)
        profiles.append({"uid": uid, "name": uid, "effective": str(local / "effective.json")})
    write(folder / "stage.json", {"schema_version": 1, "stage": stage, "root": str(root / "assets"), "profiles": profiles})
    return folder


def args(root, stage="static-chain", expected="192.0.2.77", limit=None):
    return argparse.Namespace(stage=str(fixture(root, stage)), core="/synthetic/mihomo", interface="eth9",
                              expected_exit_ip=expected, out=str(root / "reports"), limit=limit)


class BatchTests(unittest.TestCase):
    def mock_verifier(self, statuses, calls):
        def run(command, **kwargs):
            self.assertEqual(command[2], "isolated-node")
            calls.append(command)
            path = Path(command[command.index("--report") + 1])
            name = command[command.index("--node") + 1]
            status = statuses.get(name, "passed")
            write(path, {"status": status})
            return subprocess.CompletedProcess(command, 0 if status == "passed" else 2)
        return run

    def test_sequential_full_coverage_keeps_unavailable_node(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); command_args = args(root); calls = []
            with patch.object(batch.subprocess, "run", side_effect=self.mock_verifier({"Unreachable": "unavailable"}, calls)):
                result, report = batch.run(command_args)
            self.assertEqual([c[c.index("--node") + 1] for c in calls], ["A", "Unreachable", "B"])
            self.assertEqual(result["status"], "unavailable")
            self.assertEqual(len(result["results"]), 3)
            self.assertNotIn("STATIC-TEST", [row["node"] for row in result["results"]])
            self.assertTrue(all("--expected-exit-ip" in command and "--asset-base" in command for command in calls))
            self.assertEqual(report.stat().st_mode & 0o777, 0o600)
            self.assertEqual(report.parent.stat().st_mode & 0o777, 0o700)
            self.assertEqual(len(json.loads((root / "stage/one/source.json").read_text())["proxies"]), 2)

    def test_static_without_expected_runs_nothing_and_never_claims_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); command_args = args(root, expected=None)
            with patch.object(batch.subprocess, "run") as verifier:
                result, _ = batch.run(command_args)
            verifier.assert_not_called()
            self.assertEqual(result["status"], "not-tested")
            self.assertEqual({r["reason"] for r in result["results"]}, {"static_exit_ip_not_confirmed"})

    def test_split_can_omit_expected_and_retains_verifier_limitations(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); command_args = args(root, stage="split", expected=None); calls = []
            with patch.object(batch.subprocess, "run", side_effect=self.mock_verifier({"A": "not-tested"}, calls)):
                result, _ = batch.run(command_args)
            self.assertEqual(len(calls), 3)
            self.assertTrue(all("--expected-exit-ip" not in command for command in calls))
            self.assertEqual(result["status"], "not-tested")

    def test_limit_retains_remaining_nodes_as_not_tested(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); command_args = args(root, limit=1); calls = []
            with patch.object(batch.subprocess, "run", side_effect=self.mock_verifier({}, calls)):
                result, _ = batch.run(command_args)
            self.assertEqual(len(calls), 1)
            self.assertEqual(len(result["results"]), 3)
            self.assertEqual([r["status"] for r in result["results"]], ["passed", "not-tested", "not-tested"])
            self.assertEqual(result["results"][1]["reason"], "batch_limit_reached")

    def test_provider_snapshot_and_missing_coverage_are_explicit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); command_args = args(root); local = root / "stage/one"
            effective = json.loads((local / "effective.json").read_text())
            effective["proxy-providers"] = {"known": {"type": "http"}, "missing": {"type": "http"},
                "embedded": {"type": "inline", "payload": [{"name": "Inline", "type": "ss"}]}}
            write(local / "effective.json", effective)
            write(local / "options.json", {"stage": "static-chain", "provider_nodes": {"known": ["FromProvider"]}})
            calls = []
            with patch.object(batch.subprocess, "run", side_effect=self.mock_verifier({}, calls)):
                result, _ = batch.run(command_args)
            self.assertIn("FromProvider", [c[c.index("--node") + 1] for c in calls])
            self.assertIn("Inline", [c[c.index("--node") + 1] for c in calls])
            missing = next(row for row in result["results"] if row.get("provider") == "missing")
            self.assertEqual(missing["status"], "not-tested")
            self.assertIsNone(missing["node"])
            self.assertEqual(result["status"], "not-tested")

    def test_reports_reject_git_worktree_and_existing_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); (root / ".git").write_text("gitdir: elsewhere")
            with self.assertRaisesRegex(ValueError, "Git worktree"):
                batch.report_directory(root / "ignored/reports")
            (root / ".git").unlink()
            out = root / "existing"; out.mkdir()
            with self.assertRaisesRegex(ValueError, "new directory"):
                batch.report_directory(out)

    def test_interruption_marks_current_and_remaining_not_tested(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); command_args = args(root)
            with patch.object(batch.subprocess, "run", side_effect=KeyboardInterrupt):
                result, report = batch.run(command_args)
            self.assertTrue(result["interrupted"])
            self.assertEqual({r["status"] for r in result["results"]}, {"not-tested"})
            self.assertTrue(report.exists())

    def test_missing_report_and_conflicting_exit_status_cannot_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory); command_args = args(root, limit=1)
            with patch.object(batch.subprocess, "run", return_value=subprocess.CompletedProcess([], 0)):
                result, _ = batch.run(command_args)
            self.assertEqual(result["results"][0]["status"], "failed")
            self.assertEqual(result["results"][0]["reason"], "verifier_report_missing")


if __name__ == "__main__":
    unittest.main()
