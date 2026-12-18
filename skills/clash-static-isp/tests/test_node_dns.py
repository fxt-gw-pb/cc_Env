import copy
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(SCRIPTS))
import node_dns


def fixture():
    return {"mode": "rule", "ipv6": True, "tun": {"enable": True},
            "dns": {"enable": True, "ipv6": True, "listen": "127.0.0.1:1053", "enhanced-mode": "fake-ip",
                    "nameserver": ["https://resolver.example.test/dns-query#EXIT"],
                    "nameserver-policy": {"+.example.cn": ["https://domestic.example.test/dns-query#DIRECT"]},
                    "proxy-server-nameserver": ["https://bootstrap.example.test/dns-query#DIRECT"],
                    "proxy-server-nameserver-policy": {"node.example.test": ["https://old.example.test/dns-query#DIRECT"],
                                                       "other.example.test": ["https://other-resolver.example.test/dns-query#DIRECT"]}},
            "proxies": [{"name": "original-node", "type": "socks5", "server": "node.example.test", "port": 12345,
                         "password": "fixture-secret-never-output"},
                        {"name": "STATIC", "type": "socks5", "server": "192.0.2.10", "port": 443, "dialer-proxy": "UP"}],
            "proxy-groups": [{"name": "UP", "type": "select", "proxies": ["original-node"], "empty-fallback": "REJECT"},
                             {"name": "EXIT", "type": "select", "proxies": ["STATIC"], "empty-fallback": "REJECT"}],
            "rules": ["DOMAIN-SUFFIX,example.cn,DIRECT", "MATCH,EXIT"]}


NAMES = {"stage": "static-chain", "upstream_group": "UP", "exit_group": "EXIT", "static_proxy_name": "STATIC"}
REPLACEMENT = ["https://replacement.example.test/dns-query#DIRECT"]


def args_for(folder):
    return SimpleNamespace(node="original-node", interface="test-ethernet", asset_base=str(folder),
                           config=str(folder / "source.json"), core="fixture-core", expected_exit_ip="203.0.113.10", timeout=1)


def comparison_row(status="passed", first_hop_failure=False, code=None):
    foreign_status = "unavailable" if first_hop_failure else status
    rows = [{"name": "domestic", "host": "www.baidu.com", "status": "passed"}]
    for name, host in (("exit", "www.cloudflare.com"), ("claude", "claude.ai")):
        rows.append({"name": name, "host": host, "status": foreign_status,
                     "http_code": code or ("000" if first_hop_failure else "200"),
                     "exit_code": 35 if first_hop_failure and not code else 0})
    return {"status": foreign_status, "core_stopped": True, "temporary_files_removed": True,
            "network": {"results": rows}, "node_dns": {"correlated_first_hop_failures": ["exit", "claude"] if first_hop_failure else []}}


class NodeDNSTests(unittest.TestCase):
    def setUp(self):
        # Pure unit fixtures never bind sockets; no core uses this synthetic port.
        ports = patch.object(node_dns.verify, "unused_port", return_value=41001)
        ports.start()
        self.addCleanup(ports.stop)

    def test_dns_ipv6_nodes_and_ordinary_policy_stay_identical(self):
        original = fixture()
        saved = copy.deepcopy(original)
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            args = args_for(folder)
            baseline, host = node_dns.prepare(original, folder, args, NAMES)
            replacement, _ = node_dns.prepare(original, folder, args, NAMES, REPLACEMENT)
            self.assertEqual(original, saved)
            self.assertEqual(host, "node.example.test")
            self.assertFalse(baseline["tun"]["enable"])
            self.assertTrue(baseline["dns"]["enable"])
            self.assertEqual(baseline["ipv6"], original["ipv6"])
            self.assertEqual(replacement["dns"]["ipv6"], original["dns"]["ipv6"])
            self.assertEqual(replacement["proxies"], original["proxies"])
            self.assertEqual(replacement["rules"], original["rules"])
            self.assertEqual(replacement["proxy-groups"], original["proxy-groups"])
            expected = copy.deepcopy(baseline["dns"])
            expected["proxy-server-nameserver-policy"][host] = REPLACEMENT
            self.assertEqual(replacement["dns"], expected)
            original["ipv6"] = False
            original["dns"]["ipv6"] = False
            unchanged, _ = node_dns.prepare(original, folder, args, NAMES, REPLACEMENT)
            self.assertFalse(unchanged["ipv6"])
            self.assertFalse(unchanged["dns"]["ipv6"])

    def test_only_exact_server_policy_added_without_touching_wildcard(self):
        source = fixture()
        source["dns"]["proxy-server-nameserver-policy"] = {"+.example.test": ["https://old.example.test/dns-query#DIRECT"]}
        with tempfile.TemporaryDirectory() as temp:
            result, host = node_dns.prepare(source, Path(temp), args_for(Path(temp)), NAMES, REPLACEMENT)
            self.assertEqual(result["dns"]["proxy-server-nameserver-policy"]["+.example.test"], source["dns"]["proxy-server-nameserver-policy"]["+.example.test"])
            self.assertEqual(result["dns"]["proxy-server-nameserver-policy"][host], REPLACEMENT)

    def test_automatic_upstream_is_pinned_to_the_compared_node(self):
        source = fixture()
        probe = {"url": "http://probe.example.test/generate_204", "interval": 30, "timeout": 5000, "lazy": False, "empty-fallback": "REJECT"}
        source["proxy-groups"][0] = {"name": "UP", "type": "fallback", "proxies": ["AUTO", "original-node"], **probe}
        source["proxy-groups"].append({"name": "AUTO", "type": "url-test", "hidden": True, "proxies": ["original-node"], "tolerance": 300, **probe})
        source["proxy-groups"].append({"name": "WATCH", "type": "url-test", "hidden": True, "proxies": ["AUTO"], **probe})
        with tempfile.TemporaryDirectory() as temp:
            result, host = node_dns.prepare(source, Path(temp), args_for(Path(temp)), NAMES)
        self.assertEqual(host, "node.example.test")
        group = result["proxy-groups"][0]
        self.assertEqual((group["type"], group["proxies"], group["interval"]), ("select", ["original-node"], 0))
        self.assertFalse({"AUTO", "WATCH"} & {g["name"] for g in result["proxy-groups"]})
        self.assertEqual(source["proxy-groups"][0]["type"], "fallback")
        with self.assertRaises(node_dns.DiagnosticInputError):
            node_dns.scope_guard(source, NAMES, "STATIC")

    def test_comma_policy_is_normalized_equally_for_all_three_variants(self):
        source = fixture()
        old = ["https://old.example.test/dns-query#DIRECT"]
        source["dns"]["proxy-server-nameserver-policy"] = {
            "node.example.test,other.example.test": old,
            "third.example.test,node.example.test": old,
            "geosite:cn,node.example.test": old,
            "rule-set:custom,node.example.test": old}
        saved = copy.deepcopy(source)
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            variants = [node_dns.prepare(source, folder, args_for(folder), NAMES, value)[0]
                        for value in (None, REPLACEMENT, None)]
        self.assertEqual(source, saved)
        for index, result in enumerate(variants):
            policy = result["dns"]["proxy-server-nameserver-policy"]
            self.assertNotIn("node.example.test,other.example.test", policy)
            self.assertNotIn("third.example.test,node.example.test", policy)
            self.assertEqual(policy["other.example.test"], old)
            self.assertEqual(policy["third.example.test"], old)
            self.assertEqual(policy["geosite:cn,node.example.test"], old)
            self.assertEqual(policy["rule-set:custom,node.example.test"], old)
            self.assertEqual(policy["node.example.test"], REPLACEMENT if index == 1 else old)
            self.assertEqual(result["dns"]["nameserver-policy"], source["dns"]["nameserver-policy"])
        self.assertEqual(variants[0]["dns"], variants[2]["dns"])

    def test_ambiguous_comma_exact_or_remaining_host_policy_stops(self):
        old, different = ["https://old.example.test#DIRECT"], ["https://different.example.test#DIRECT"]
        policies = [{"node.example.test,other.example.test": old, "node.example.test": different},
                    {"node.example.test,other.example.test": old, "third.example.test,node.example.test": different},
                    {"node.example.test,other.example.test": old, "other.example.test": different}]
        for policy in policies:
            source = fixture()
            source["dns"]["proxy-server-nameserver-policy"] = policy
            with tempfile.TemporaryDirectory() as temp:
                with patch.object(node_dns.verify, "isolated_config") as isolate:
                    with self.assertRaises(node_dns.DiagnosticInputError):
                        node_dns.prepare(source, Path(temp), args_for(Path(temp)), NAMES, REPLACEMENT)
                    isolate.assert_not_called()
        unambiguous = {"node.example.test,other.example.test": old, "node.example.test": old}
        self.assertEqual(node_dns.normalize_node_policy(unambiguous, "node.example.test"),
                         {"node.example.test": old, "other.example.test": old})

    def test_missing_metadata_can_use_explicit_names_but_bad_scope_fails(self):
        source = fixture()
        self.assertEqual(node_dns.scope_guard(source, NAMES, "original-node"), "node.example.test")
        variants = []
        value = copy.deepcopy(source); value["dns"]["enable"] = False; variants.append(value)
        value = copy.deepcopy(source); value["proxy-groups"][0]["proxies"].append("DIRECT"); variants.append(value)
        value = copy.deepcopy(source); value["proxies"][0]["server"] = "192.0.2.2"; variants.append(value)
        value = copy.deepcopy(source); value["proxies"][0]["dialer-proxy"] = "UP"; variants.append(value)
        value = copy.deepcopy(source); value["tuic-server"] = {"listen": ":1234"}; variants.append(value)
        for value in variants:
            with self.assertRaises(ValueError):
                node_dns.scope_guard(value, NAMES, "original-node")
        with self.assertRaises(ValueError):
            node_dns.scope_guard(source, {**NAMES, "upstream_group": "unknown"}, "original-node")

    def test_replacement_resolvers_reject_insecure_and_secret_urls(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "replacement.json"
            for value in ([], ["http://resolver.example.test#DIRECT"], ["https://user:password@resolver.example.test#DIRECT"],
                          ["https://resolver.example.test#EXIT"], "not-an-array", ["system"], ["https://resolver.example.test#DIRECT&skip-cert-verify=true"]):
                node_dns.verify.private_write(path, value)
                with self.assertRaises(ValueError):
                    node_dns.read_resolvers(path)
            node_dns.verify.private_write(path, REPLACEMENT)
            self.assertEqual(node_dns.read_resolvers(path), REPLACEMENT)
            path.chmod(0o644)
            with self.assertRaises(ValueError):
                node_dns.read_resolvers(path)

    def test_resolver_direct_normalization_preserves_private_query(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / "resolvers.json"
            plain = "https://resolver.example.test/dns-query?token=fixture%2Btoken&tenant=example"
            explicit = plain + "#DIRECT"
            node_dns.verify.private_write(path, [plain, explicit, "tls://resolver.example.test:853"])
            self.assertEqual(node_dns.read_resolvers(path), [explicit, explicit, "tls://resolver.example.test:853#DIRECT"])
            for value in (plain + "#OTHER-GROUP", plain + "#DIRECT&h3=true", "https://resolver.example.test?skip-cert-verify=true",
                          "https://resolver.example.test?h3=true", "https://resolver.example.test?prefer_h3=true#DIRECT"):
                node_dns.verify.private_write(path, [value])
                with self.assertRaises(ValueError):
                    node_dns.read_resolvers(path)

    def test_causality_requires_a_b_a_and_correlated_transport_failures(self):
        failed, healthy = comparison_row(first_hop_failure=True), comparison_row()
        self.assertEqual(node_dns.conclude([failed, healthy, failed])["finding"], "exact-node-dns-change-reproduced")
        self.assertEqual(node_dns.conclude([failed, healthy, healthy])["finding"], "inconclusive")
        self.assertEqual(node_dns.conclude([healthy, healthy, healthy])["finding"], "failure-not-reproduced")
        auth = comparison_row(first_hop_failure=True, code="401")
        self.assertEqual(node_dns.conclude([auth, healthy, auth])["finding"], "inconclusive")
        unavailable = {"status": "unavailable", "core_stopped": True, "temporary_files_removed": True, "error_type": "RuntimeError"}
        self.assertEqual(node_dns.conclude([unavailable, healthy, unavailable])["finding"], "inconclusive")
        no_evidence = copy.deepcopy(failed); no_evidence["node_dns"]["correlated_first_hop_failures"] = []
        self.assertEqual(node_dns.conclude([no_evidence, healthy, no_evidence])["finding"], "inconclusive")

    def test_evidence_keeps_only_ips_and_exact_request_correlation(self):
        network = {"results": [{"name": "exit", "host": "www.cloudflare.com", "local_port": 12345}]}
        text = "[DNS] node.example.test --> [192.0.2.11 2001:db8::1] A from private-url\n"
        text += "[TCP] dial EXIT 127.0.0.1:12345 --> www.cloudflare.com:443 error: node.example.test:1234 dial timeout fixture-private-token\n"
        text += "[TCP] dial EXIT 127.0.0.1:54321 --> www.cloudflare.com:443 error: node.example.test dial timeout\n"
        result = node_dns.node_evidence(text, "node.example.test", network)
        self.assertEqual(result["candidate_node_ips"], ["192.0.2.11", "2001:db8::1"])
        self.assertEqual(result["correlated_first_hop_failures"], ["exit"])
        self.assertNotIn("fixture-private-token", json.dumps(result))
        self.assertNotIn("private-url", json.dumps(result))

    def test_static_endpoint_with_node_suffix_is_not_first_hop_evidence(self):
        network = {"results": [{"name": "exit", "host": "www.cloudflare.com", "local_port": 12345},
                               {"name": "claude", "host": "claude.ai", "local_port": 12346}]}
        for failed_host in ("exit.node.example.test", "node.example.test.evil", "othernode.example.test"):
            text = "\n".join("[TCP] via node.example.test 127.0.0.1:" + str(row["local_port"]) + " --> " + row["host"]
                             + ":443 error: " + failed_host + ":443 connect error: dial tcp timeout" for row in network["results"])
            evidence = node_dns.node_evidence(text, "node.example.test", network)
            self.assertEqual(evidence["correlated_first_hop_failures"], [])
            baseline = comparison_row(first_hop_failure=True)
            baseline["node_dns"] = evidence
            self.assertEqual(node_dns.conclude([baseline, comparison_row(), baseline])["finding"], "inconclusive")

    def test_only_exact_dial_or_lookup_context_counts_not_tls_auth_or_mentions(self):
        network = {"results": [{"name": "exit", "host": "www.cloudflare.com", "local_port": 12345}]}
        prefix = "[TCP] 127.0.0.1:12345 --> www.cloudflare.com:443 error: "
        for error in ("node.example.test:1234 connect error: tls: bad certificate", "node.example.test:1234 connect error: authentication failed",
                      "node.example.test:1234 connect error: x509 unknown issuer", "via node.example.test; static endpoint connect timeout"):
            self.assertEqual(node_dns.node_evidence(prefix + error, "node.example.test", network)["correlated_first_hop_failures"], [])
        for error in ("node.example.test:1234 connect error: dial tcp timeout", "lookup node.example.test: no such host",
                      "node.example.test lookup error: resolver unavailable"):
            self.assertEqual(node_dns.node_evidence(prefix + error, "node.example.test", network)["correlated_first_hop_failures"], ["exit"])

    def test_exception_stops_only_created_core_and_removes_private_config(self):
        processes = []
        class Process:
            def __init__(self, command, **kwargs):
                self.folder = Path(command[2]); self.running = True; self.terminated = False
                processes.append(self)
            def poll(self): return None if self.running else 0
            def terminate(self): self.terminated = True; self.running = False
            def wait(self, timeout): return 0
        client = SimpleNamespace(request=lambda *args, **kwargs: {})
        with tempfile.TemporaryDirectory() as temp:
            with patch.object(node_dns.subprocess, "Popen", Process), patch.object(node_dns.verify, "Controller", return_value=client), \
                    patch.object(node_dns.verify, "network_check", side_effect=RuntimeError("fixture-secret-never-output")):
                result = node_dns.run_variant(fixture(), args_for(Path(temp)), NAMES, "baseline")
        self.assertTrue(processes[0].terminated)
        self.assertFalse(processes[0].folder.exists())
        self.assertTrue(result["temporary_files_removed"])
        self.assertTrue(result["core_stopped"])
        self.assertEqual(result["status"], "unavailable")
        self.assertNotIn("fixture-secret-never-output", json.dumps(result))

    def test_cli_rejects_secret_arguments_without_echo(self):
        process = subprocess.run([sys.executable, str(SCRIPTS / "node_dns.py"), "compare", "--password", "fixture-not-for-output"],
                                 capture_output=True, text=True)
        self.assertEqual(process.returncode, 2)
        self.assertNotIn("fixture-not-for-output", process.stdout + process.stderr)

    def test_complete_cli_preserves_a_b_a_order_and_private_report(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            config, resolvers, report = root / "config.json", root / "resolvers.json", root / "report.json"
            node_dns.verify.private_write(config, fixture())
            node_dns.verify.private_write(resolvers, REPLACEMENT)
            args = args_for(root)
            args.config = str(config)
            args.core = sys.executable
            args.report = str(report)
            args.replacement_resolvers = str(resolvers)
            args.upstream_group, args.exit_group, args.static_proxy_name = "UP", "EXIT", "STATIC"
            calls = []
            def run(source, arguments, names, label, replacement):
                calls.append((label, replacement))
                return comparison_row(first_hop_failure=label != "replacement")
            with patch.object(node_dns, "parser", return_value=SimpleNamespace(parse_args=lambda: args)), \
                    patch.object(node_dns.socket, "if_nameindex", return_value=[(1, "test-ethernet")]), \
                    patch.object(node_dns, "run_variant", side_effect=run), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(node_dns.main(), 0)
            self.assertEqual(calls, [("baseline", None), ("replacement", REPLACEMENT), ("baseline-again", None)])
            result = json.loads(report.read_text())
            self.assertEqual(result["finding"], "exact-node-dns-change-reproduced")
            self.assertEqual(result["live_validation"]["status"], "not-tested")
            self.assertEqual(report.stat().st_mode & 0o777, 0o600)
            self.assertNotIn("fixture-secret-never-output", report.read_text())
            args.report = str(config)
            before = config.read_text()
            with patch.object(node_dns, "parser", return_value=SimpleNamespace(parse_args=lambda: args)), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(node_dns.main(), 2)
            self.assertEqual(config.read_text(), before)

    def test_output_inside_git_is_rejected_without_starting_core(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / ".git").mkdir()
            args = SimpleNamespace(report=str(root / "report.json"), config=str(root / "source.json"), replacement_resolvers=str(root / "resolvers.json"))
            with patch.object(node_dns, "parser", return_value=SimpleNamespace(parse_args=lambda: args)), \
                    patch.object(node_dns, "run_variant") as run, contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(node_dns.main(), 2)
                run.assert_not_called()
            self.assertFalse((root / "report.json").exists())


if __name__ == "__main__":
    unittest.main()
