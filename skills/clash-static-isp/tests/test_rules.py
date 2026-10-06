"""Offline synthetic tests; these fixtures are not a bundled upstream ruleset."""
import hashlib
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

SPEC = importlib.util.spec_from_file_location("rules", Path(__file__).resolve().parents[1] / "scripts/rules.py")
rules = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(rules)


def synthetic_sources():
    return {
        "allowlist": "[SwitchyOmega Conditions]\n*.cn\n*.example.test\nunknown.test\n192.0.*.*\nexact.test\n",
        "cn": "+.cn\n+.domestic.example.test\nexact.test\n",
        "non_cn": "scholar.google.cn\n+.foreign.cn\nexact.test\n",
        "cncidr": "payload:\n  - '203.0.113.0/24'\n  - '2001:db8:1234::/48'\n",
    }


class RuleBuilderTests(unittest.TestCase):
    def test_intersection_with_descendants_and_foreign_exceptions(self):
        result = rules.build_rules(synthetic_sources())
        self.assertEqual(result["domestic_domains"], ["+.cn", "+.domestic.example.test"])
        self.assertIn("scholar.google.cn", result["overseas_exceptions"])
        self.assertIn("+.foreign.cn", result["overseas_exceptions"])
        self.assertIn("+.claude.ai", result["overseas_exceptions"])
        self.assertNotIn("unknown.test", result["domestic_domains"])
        self.assertEqual(result["cncidr"], ["2001:db8:1234::/48", "203.0.113.0/24"])

    def test_foreign_ancestor_removes_domestic_children(self):
        data = synthetic_sources()
        data["non_cn"] += "\n+.example.test\n"
        self.assertNotIn("+.domestic.example.test", rules.build_rules(data)["domestic_domains"])

    def test_unrecognized_classification_and_invalid_cidr_stop(self):
        data = synthetic_sources()
        data["cn"] += "\nregexp:.*\n"
        with self.assertRaises(ValueError):
            rules.build_rules(data)
        data = synthetic_sources()
        data["cncidr"] = "payload: ['203.0.113.9/24']"
        with self.assertRaises(ValueError):
            rules.build_rules(data)

    def test_offline_cache_is_pinned_and_tampering_stops(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            commit = "a" * 40
            lock = {"schema_version": 1, "sources": {}}
            for name, text in synthetic_sources().items():
                raw = text.encode()
                lock["sources"][name] = {**rules.SOURCES[name], "commit": commit,
                                         "sha256": hashlib.sha256(raw).hexdigest()}
                (root / (name + "-" + commit + ".txt")).write_bytes(raw)
            lock_path = root / "lock.json"
            lock_path.write_text(json.dumps(lock))
            with patch.object(rules, "download", side_effect=AssertionError("Network must not run")):
                loaded, restored_lock = rules.load_sources(root, lock_path, offline=True)
                self.assertEqual(loaded, synthetic_sources())
                self.assertEqual(restored_lock, lock)
                (root / ("cn-" + commit + ".txt")).write_text("tampered")
                with self.assertRaisesRegex(ValueError, "SHA256 mismatch"):
                    rules.load_sources(root, lock_path, offline=True)

    def test_first_fetch_resolves_one_commit_per_repository_and_writes_lock(self):
        sources = synthetic_sources()
        calls = []
        def fetch(url):
            calls.append(url)
            if url.startswith("https://api.github.com/"):
                return json.dumps({"sha": "b" * 40}).encode()
            source = next(name for name, item in rules.SOURCES.items()
                          if url.endswith(item["path"].replace("!", "%21")))
            return sources[source].encode()
        with tempfile.TemporaryDirectory() as directory, patch.object(rules, "download", side_effect=fetch):
            root = Path(directory)
            loaded, lock = rules.load_sources(root / "cache", root / "lock.json")
            self.assertEqual(loaded, sources)
            self.assertEqual(sum("api.github.com" in url for url in calls), 3)
            self.assertTrue(all("/" + "b" * 40 + "/" in url for url in calls if "raw.githubusercontent" in url))
            self.assertEqual((root / "lock.json").stat().st_mode & 0o777, 0o600)
            self.assertEqual(len(lock["sources"]), 4)

    def test_missing_offline_lock_and_partial_lock_stop(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with self.assertRaisesRegex(ValueError, "existing source lock"):
                rules.load_sources(root, root / "missing.json", offline=True)
        with self.assertRaises(ValueError):
            rules.validate_lock({"schema_version": 1, "sources": {}})


if __name__ == "__main__":
    unittest.main()
