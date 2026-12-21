import copy
import importlib.util
import http.server
import json
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

SCRIPTS = Path(__file__).resolve().parents[1] / "scripts"
SPEC = importlib.util.spec_from_file_location("clash_verify", SCRIPTS / "verify.py")
verify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(verify)


def fixture():
    return {
        "mode": "rule",
        "tun": {"enable": True, "auto-route": True, "strict-route": True,
                "dns-hijack": ["any:53", "tcp://any:53"]},
        "dns": {"enable": True, "enhanced-mode": "fake-ip", "respect-rules": True,
                "nameserver": ["https://1.1.1.1/dns-query#STATIC-EXIT-FAIL-CLOSED"],
                "nameserver-policy": {"+.example.cn": ["https://223.5.5.5/dns-query#DIRECT"],
                                      **{"+." + domain: ["https://1.1.1.1/dns-query#STATIC-EXIT-FAIL-CLOSED"] for domain in verify.protected_domains()}}},
        "proxies": [{"name": "node original", "type": "socks5", "server": "192.0.2.1", "port": 10000},
                    {"name": "STATIC-ISP", "type": "socks5", "server": "198.51.100.1", "port": 443,
                     "username": "fixture-user", "password": "fixture-secret", "udp": False,
                     "dialer-proxy": "UPSTREAM-FAIL-CLOSED"}],
        "proxy-groups": [{"name": "UPSTREAM-FAIL-CLOSED", "type": "select", "proxies": ["node original"], "empty-fallback": "REJECT"},
                         {"name": "STATIC-EXIT-FAIL-CLOSED", "type": "select", "proxies": ["STATIC-ISP"], "empty-fallback": "REJECT"}],
        "rule-providers": {"clash-static-isp-claude": {"payload": ["+." + domain for domain in verify.protected_domains()]},
                           "clash-static-isp-domestic": {"payload": ["+.example.cn"]},
                           "clash-static-isp-private": {"payload": ["+.local"]}},
        "rules": ["RULE-SET,clash-static-isp-lan,DIRECT,no-resolve", "RULE-SET,clash-static-isp-claude,STATIC-EXIT-FAIL-CLOSED",
                  "RULE-SET,clash-static-isp-domestic,DIRECT", "DOMAIN-REGEX,.,STATIC-EXIT-FAIL-CLOSED",
                  "RULE-SET,clash-static-isp-cncidr,DIRECT,no-resolve", "IP-CIDR6,::/0,REJECT,no-resolve",
                  "NETWORK,udp,REJECT", "MATCH,STATIC-EXIT-FAIL-CLOSED"],
        "x-clash-static-isp": {"schema_version": 1, "stage": "static-chain", "upstream_group": "UPSTREAM-FAIL-CLOSED",
                              "exit_group": "STATIC-EXIT-FAIL-CLOSED", "static_proxy_name": "STATIC-ISP",
                              "verified_capabilities": {"udp": False, "literal_ipv6": False}}}


def failover_fixture():
    config = fixture()
    config["proxies"].insert(1, {"name": "node second", "type": "socks5", "server": "192.0.2.2", "port": 10000})
    config["proxies"].insert(2, {"name": "node excluded", "type": "socks5", "server": "192.0.2.3", "port": 10000})
    probe = {"url": "http://probe.example.test/generate_204", "expected-status": "204", "interval": 30, "timeout": 5000,
             "lazy": False, "empty-fallback": "REJECT"}
    config["proxy-groups"][0] = {"name": "UPSTREAM-FAIL-CLOSED", "type": "fallback", **probe, "interval": 300, "max-failed-times": 2,
                                 "proxies": ["UPSTREAM-AUTO", "node original", "node second", "node excluded"]}
    config["proxy-groups"].append({"name": "UPSTREAM-AUTO", "type": "url-test", "hidden": True, **probe,
                                   "proxies": ["node original", "node second"], "tolerance": 300, "max-failed-times": 2})
    config["proxy-groups"].append({"name": "UPSTREAM-WATCH", "type": "url-test", "hidden": True, **probe, "interval": 15, "proxies": ["UPSTREAM-AUTO"]})
    config["x-clash-static-isp"]["upstream_failover"] = {"url": probe["url"], "auto_group": "UPSTREAM-AUTO",
                                                         "watch_group": "UPSTREAM-WATCH", "exclude_nodes": ["node excluded"]}
    return config


def api_rules(config):
    result = []
    for rule in config["rules"]:
        parts = rule.split(",")
        kind = parts[0].replace("-", "")
        if kind == "IPCIDR6":
            kind = "IPCIDR"
        result.append({"type": kind, "proxy": parts[-2] if parts[-1] == "no-resolve" else parts[-1],
                       "payload": "" if parts[0] == "MATCH" else parts[1]})
    return result


class VerificationTests(unittest.TestCase):
    def setUp(self):
        # These probes and controllers are mocked; port allocation stays offline.
        ports = patch.object(verify, "unused_port", return_value=41002)
        ports.start()
        self.addCleanup(ports.stop)

    def test_clean_env_case_insensitive_does_not_remove_auth(self):
        env = {"http_proxy": "x", "HTTPS_PROXY": "y", "ALL_PROXY": "z", "no_proxy": "*", "ANTHROPIC_API_KEY": "retain", "PATH": "/bin"}
        self.assertEqual(verify.clean_env(env), {"ANTHROPIC_API_KEY": "retain", "PATH": "/bin"})

    def test_status_never_treats_incomplete_as_success(self):
        for status in ("failed", "unavailable", "not-tested"):
            self.assertEqual(verify.aggregate([{"status": "passed"}, {"status": status}]), status)
        self.assertEqual(verify.aggregate([]), "not-tested")

    def test_audit_known_good_and_no_secrets_in_report(self):
        config = fixture()
        report = verify.audit_config(config, verify.names_from(config))
        self.assertEqual(report["status"], "passed", report)
        self.assertNotIn("fixture-secret", json.dumps(report))
        self.assertNotIn("fixture-user", json.dumps(report))

    def test_group_direct_and_dialer_cycle_fail(self):
        config = fixture()
        config["proxy-groups"][0]["proxies"].extend(["DIRECT", "STATIC-ISP"])
        report = verify.audit_config(config, verify.names_from(config))
        failed = [row["check"] for row in report["checks"] if row["status"] == "failed"]
        self.assertIn("no_group_direct", failed)
        self.assertIn("no_dialer_cycles", failed)
        self.assertIn("static_not_in_upstream", failed)

    def test_all_fail_open_names_types_and_empty_fallback_rejected(self):
        for unsafe in verify.UNSAFE_MEMBERS:
            config = fixture()
            config["proxy-groups"][0]["proxies"].append(unsafe)
            self.assertEqual(verify.audit_config(config, verify.names_from(config))["status"], "failed", unsafe)
        for kind in verify.UNSAFE_TYPES:
            config = fixture()
            config["proxies"][0]["type"] = kind
            self.assertEqual(verify.audit_config(config, verify.names_from(config))["status"], "failed", kind)
        config = fixture()
        config["proxy-groups"][0]["empty-fallback"] = "DIRECT"
        self.assertEqual(verify.audit_config(config, verify.names_from(config))["status"], "failed")

    def test_broad_direct_rules_and_early_match_are_rejected(self):
        for rule in ("MATCH,DIRECT", "IP-CIDR,0.0.0.0/0,DIRECT,no-resolve", "DOMAIN-REGEX,.,DIRECT", "NETWORK,udp,DIRECT", "GEOIP,CN,DIRECT"):
            config = fixture()
            config["rules"].insert(0, rule)
            self.assertEqual(verify.audit_config(config, verify.names_from(config))["status"], "failed", rule)
        config = fixture()
        config["rules"][0] = "IP-CIDR,10.30.0.0/16,DIRECT,no-resolve"
        config["rules"].insert(0, "RULE-SET,clash-static-isp-lan,DIRECT,no-resolve")
        config["x-clash-static-isp"]["approved_lan_rules"] = ["IP-CIDR,10.30.0.0/16,DIRECT,no-resolve"]
        self.assertEqual(verify.audit_config(config, verify.names_from(config))["status"], "passed")

    def test_foreign_domain_before_cidr_and_scoped_dns(self):
        config = fixture()
        config["rules"][3], config["rules"][4] = config["rules"][4], config["rules"][3]
        config["dns"]["nameserver-policy"]["+.com"] = ["https://223.5.5.5/dns-query#DIRECT"]
        failed = [r["check"] for r in verify.audit_config(config, verify.names_from(config))["checks"] if r["status"] == "failed"]
        self.assertIn("domain_guard_before_cncidr", failed)
        self.assertIn("dns_direct_policy_scoped", failed)

    def test_auto_lists_and_upstream_only_sites_are_audited(self):
        auto = "AND,((RULE-SET,clash-static-isp-auto-cn),(NOT,((RULE-SET,clash-static-isp-auto-non-cn)))),DIRECT"
        upstream_only = "AND,((NETWORK,tcp),(RULE-SET,clash-static-isp-upstream-only)),UPSTREAM-FAIL-CLOSED"

        def extended():
            config = fixture()
            config["rules"][3:3] = [upstream_only, auto]
            for name in ("cn", "non-cn"):
                config["rule-providers"]["clash-static-isp-auto-" + name] = {
                    "type": "http", "behavior": "domain", "format": "mrs", "url": "https://lists.example.test/" + name,
                    "path": "./ruleset/" + name + ".mrs", "proxy": "STATIC-EXIT-FAIL-CLOSED"}
            return config

        def failed(config):
            return [r["check"] for r in verify.audit_config(config, verify.names_from(config))["checks"] if r["status"] == "failed"]

        self.assertEqual(failed(extended()), [])
        config = extended()
        config["rules"].insert(4, config["rules"].pop(1))  # Claude after the lists
        self.assertIn("claude_before_other_lists", failed(config))
        # The old rule covers claude.ai only: a domestic list could still take the API.
        config = extended()
        config["rules"][1] = "DOMAIN-SUFFIX,claude.ai,STATIC-EXIT-FAIL-CLOSED"
        config["rule-providers"]["clash-static-isp-domestic"]["payload"].append("+.anthropic.com")
        self.assertIn("claude_before_other_lists", failed(config))
        config = extended()
        config["rule-providers"]["clash-static-isp-claude"]["payload"].remove("+.anthropic.com")
        self.assertIn("claude_domains_covered", failed(config))
        config = extended()
        config["dns"]["nameserver-policy"]["+.anthropic.com"] = ["https://223.5.5.5/dns-query#DIRECT"]
        self.assertIn("claude_dns_uses_exit", failed(config))
        config = extended()
        config["rule-providers"]["clash-static-isp-auto-cn"]["proxy"] = "DIRECT"
        self.assertIn("auto_lists_download_through_exit", failed(config))
        config = extended()
        config["rules"][3] = "DOMAIN-SUFFIX,example.test,UPSTREAM-FAIL-CLOSED"  # only the reviewed rule may skip the exit
        self.assertIn("only_terminal_rule_targets", failed(config))
        with tempfile.TemporaryDirectory() as temp:
            isolated = verify.isolated_config(extended(), Path(temp), "lo0", temp)
        self.assertEqual({p["type"] for n, p in isolated["rule-providers"].items() if "-auto-" in n}, {"inline"})

    def test_live_ignores_only_builtin_global_direct(self):
        config = fixture()
        runtime = {"mode": "rule", "tun": config["tun"]}
        proxies = {g["name"]: {"type": "Selector", "all": g["proxies"]} for g in config["proxy-groups"]}
        proxies["STATIC-ISP"] = {"dialer-proxy": "UPSTREAM-FAIL-CLOSED"}
        proxies["GLOBAL"] = {"type": "Selector", "all": ["DIRECT", "STATIC-ISP"]}
        rules = api_rules(config)
        values = {"/configs": runtime, "/proxies": {"proxies": proxies}, "/rules": {"rules": rules}}
        client = SimpleNamespace(request=lambda method, path: values[path])
        self.assertEqual(verify.audit_live(client, config, verify.names_from(config))["status"], "passed")
        rules[1]["proxy"] = "DIRECT"  # same count, unchanged final MATCH
        self.assertEqual(verify.audit_live(client, config, verify.names_from(config))["status"], "failed")
        rules[1]["proxy"] = "STATIC-EXIT-FAIL-CLOSED"
        proxies["UPSTREAM-FAIL-CLOSED"]["all"] += ["DIRECT"]
        self.assertEqual(verify.audit_live(client, config, verify.names_from(config))["status"], "failed")

    def test_automatic_selection_audit_requires_recorded_original_node_policy(self):
        config = failover_fixture()
        self.assertEqual(verify.audit_config(config, verify.names_from(config))["status"], "passed")
        def broken(change):
            value = failover_fixture()
            change(value["proxy-groups"][0], value["proxy-groups"][2], value)
            rows = verify.audit_config(value, verify.names_from(value))["checks"]
            return "upstream_policy" in [r["check"] for r in rows if r["status"] == "failed"]
        self.assertFalse(broken(lambda up, auto, c: None))
        self.assertTrue(broken(lambda up, auto, c: c["x-clash-static-isp"].pop("upstream_failover")))
        # fallback over nodes always returns to the first one, so the pool must be url-test,
        # and the visible fallback group must start with the automatic group.
        self.assertTrue(broken(lambda up, auto, c: auto.update(type="fallback")))
        self.assertTrue(broken(lambda up, auto, c: up.update(type="url-test")))
        self.assertTrue(broken(lambda up, auto, c: up["proxies"].reverse()))
        self.assertTrue(broken(lambda up, auto, c: up["proxies"].remove("node second")))
        self.assertTrue(broken(lambda up, auto, c: up["proxies"].append("REJECT")))
        self.assertTrue(broken(lambda up, auto, c: up["proxies"].append("STATIC-EXIT-FAIL-CLOSED")))
        self.assertTrue(broken(lambda up, auto, c: c["proxy-groups"].pop()))
        self.assertTrue(broken(lambda up, auto, c: c["proxy-groups"][-1].update(interval=600)))
        self.assertTrue(broken(lambda up, auto, c: c["proxy-groups"][-1]["proxies"].append("node original")))
        self.assertTrue(broken(lambda up, auto, c: auto["proxies"].insert(0, "REJECT")))
        self.assertTrue(broken(lambda up, auto, c: auto["proxies"].insert(0, "STATIC-EXIT-FAIL-CLOSED")))
        self.assertTrue(broken(lambda up, auto, c: auto.update(url="https://other.example.test/204")))
        self.assertTrue(broken(lambda up, auto, c: auto.pop("tolerance")))
        self.assertTrue(broken(lambda up, auto, c: auto.update(hidden=False)))
        self.assertTrue(broken(lambda up, auto, c: auto.update(interval=0)))
        self.assertTrue(broken(lambda up, auto, c: up.update(timeout=True)))
        # A select group cannot silently replace recorded automatic selection, and vice versa.
        self.assertTrue(broken(lambda up, auto, c: up.update(type="select")))
        plain = fixture()
        plain["x-clash-static-isp"]["upstream_failover"] = None
        self.assertEqual(verify.audit_config(plain, verify.names_from(plain))["status"], "passed")

    def test_automatic_selection_is_pinned_for_per_node_tests_and_all_first_hops_fail(self):
        config = failover_fixture()
        pinned = copy.deepcopy(config)
        self.assertTrue(verify.pin_upstream(pinned, "UPSTREAM-FAIL-CLOSED"))
        group = pinned["proxy-groups"][0]
        # Nodes outside the automatic pool must stay testable; the static proxy is never a first hop.
        self.assertEqual((group["type"], group["interval"], group["proxies"]), ("select", 0, ["node original", "node second", "node excluded"]))
        self.assertNotIn("url", group)
        self.assertEqual([g["name"] for g in pinned["proxy-groups"]], ["UPSTREAM-FAIL-CLOSED", "STATIC-EXIT-FAIL-CLOSED"])
        self.assertEqual(pinned["proxies"], config["proxies"])
        self.assertFalse(verify.pin_upstream(fixture(), "UPSTREAM-FAIL-CLOSED"))
        raw = {p["name"] for p in config["proxies"]}
        self.assertEqual(verify.automatic_group(config, "UPSTREAM-FAIL-CLOSED")["name"], "UPSTREAM-AUTO")
        visible = config["proxy-groups"][0]
        self.assertEqual(verify.fault_targets("first-hop", "node original", visible, raw), {"node original", "node second", "node excluded"})
        self.assertEqual(verify.fault_targets("static-endpoint", "STATIC-ISP", visible, raw), {"STATIC-ISP"})
        self.assertIsNone(verify.automatic_group(fixture(), "UPSTREAM-FAIL-CLOSED"))
        self.assertEqual(verify.fault_targets("first-hop", "node original", None, raw), {"node original"})

    def test_live_automatic_groups_are_checked_and_only_manual_picks_recorded(self):
        config = failover_fixture()
        types = {"url-test": "URLTest", "select": "Selector", "fallback": "Fallback"}
        proxies = {g["name"]: {"type": types[g["type"]], "all": g["proxies"], "now": g["proxies"][-1]} for g in config["proxy-groups"]}
        proxies["UPSTREAM-FAIL-CLOSED"].update(now="UPSTREAM-AUTO", fixed="")
        proxies["STATIC-ISP"] = {"dialer-proxy": "UPSTREAM-FAIL-CLOSED"}
        values = {"/configs": {"mode": "rule", "tun": config["tun"]}, "/proxies": {"proxies": proxies}, "/rules": {"rules": api_rules(config)}}
        client = SimpleNamespace(request=lambda method, path: values[path])
        self.assertEqual(verify.audit_live(client, config, verify.names_from(config))["status"], "passed")
        self.assertEqual(verify.selected_nodes(client), {"STATIC-EXIT-FAIL-CLOSED": "STATIC-ISP"})
        self.assertEqual(verify.current_first_hop(proxies, "UPSTREAM-FAIL-CLOSED"), "node second")
        proxies["UPSTREAM-FAIL-CLOSED"].update(now="node excluded", fixed="node excluded")
        self.assertEqual(verify.selected_nodes(client), {"UPSTREAM-FAIL-CLOSED": "node excluded", "STATIC-EXIT-FAIL-CLOSED": "STATIC-ISP"})
        self.assertEqual(verify.current_first_hop(proxies, "UPSTREAM-FAIL-CLOSED"), "node excluded")
        proxies["UPSTREAM-AUTO"]["type"] = "Fallback"
        failed = [r["check"] for r in verify.audit_live(client, config, verify.names_from(config))["checks"] if r["status"] == "failed"]
        self.assertEqual(failed, ["live_automatic_group"])

    def test_fault_requires_explicit_reject_and_healthy_domestic(self):
        result = {"results": [{"name": "domestic", "status": "passed"},
                               {"name": "claude", "exit_code": 56, "http_code": "000", "timed_out": False,
                                "route_evidence": [{"rejected": True}]}]}
        self.assertEqual(verify.fault_verdict(result, True)["status"], "passed")
        timeout = copy.deepcopy(result)
        timeout["results"][1].update(exit_code=28, timed_out=True)
        self.assertEqual(verify.fault_verdict(timeout, True)["status"], "failed")
        missing = copy.deepcopy(result)
        missing["results"][1]["route_evidence"] = []
        self.assertEqual(verify.fault_verdict(missing, True)["status"], "failed")
        self.assertEqual(verify.fault_verdict(result, False)["status"], "failed")
        result["results"][0]["status"] = "unavailable"
        self.assertEqual(verify.fault_verdict(result, True)["status"], "failed")

    def test_network_requires_expected_ip_and_correlated_route(self):
        config = fixture()
        names = verify.names_from(config)
        client = SimpleNamespace(request=lambda method, path: {"connections": []})
        class Capture:
            records = []
            def __init__(self, *args):
                self.records = []
                Capture.current = self
            def close(self):
                pass
        def curl(url, timeout, proxy_url, ipv6, port):
            host = verify.urlsplit(url).hostname
            domestic = host == "www.baidu.com"
            Capture.current.records.append({"host": host, "direct": domestic, "source_port": port,
                                            "groups": [] if domestic else [names["exit_group"]]})
            return {"exit_code": 0, "http_code": "200", "tls_verify": "0", "trace": {} if domestic else {"ip": "203.0.113.100"}, "timed_out": False}
        with patch.object(verify, "RouteCapture", Capture), patch.object(verify, "curl_result", side_effect=curl), patch.object(verify.time, "sleep"):
            passed = verify.network_check(client, names, "203.0.113.100")
            self.assertEqual(passed["status"], "passed")
            self.assertEqual(verify.network_check(client, names, "203.0.113.101")["status"], "failed")
            self.assertEqual(verify.network_check(client, names)["status"], "not-tested")
        def wrong_port(*args):
            value = curl(*args)
            Capture.current.records[-1]["source_port"] += 1
            return value
        with patch.object(verify, "RouteCapture", Capture), patch.object(verify, "curl_result", side_effect=wrong_port), patch.object(verify.time, "sleep"):
            self.assertEqual(verify.network_check(client, names, "203.0.113.100")["status"], "unavailable")

    def test_claude_403_is_unavailable_not_service_success(self):
        names = verify.names_from(fixture())
        client = SimpleNamespace(request=lambda method, path: {"connections": []})
        def curl(*args):
            return {"exit_code": 0, "http_code": "403", "tls_verify": "0", "trace": {}, "timed_out": False}
        with patch.object(verify, "RouteCapture", side_effect=RuntimeError("no capture")), patch.object(verify, "curl_result", side_effect=curl), patch.object(verify.time, "sleep"):
            result = verify.network_check(client, names, "203.0.113.100")
            self.assertEqual(result["status"], "unavailable")
            self.assertTrue(all(row["status"] == "unavailable" for row in result["results"]))

    def test_controller_restricts_remote_and_commandline_passwords(self):
        for url in ("https://127.0.0.1:9090", "http://example.com:9090", "http://user:pass@127.0.0.1:9090", "http://localhost:9090/?token=x"):
            with self.assertRaises(ValueError):
                verify.Controller(controller=url)
        self.assertEqual(verify.Controller(controller="http://127.0.0.1:9090").port, 9090)
        with tempfile.TemporaryDirectory() as folder:
            secret = Path(folder) / "secret"
            secret.write_text("value")
            secret.chmod(0o644)
            with self.assertRaises(ValueError):
                verify.Controller(controller="http://localhost:9090", secret_file=secret)

    def test_private_output_rejects_git_existing_symlink_and_inputs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / "source.json"
            source.write_text("original")
            args = SimpleNamespace(report=str(source), config=str(source), command="audit", secret_file=None)
            with self.assertRaises(ValueError):
                verify.validate_outputs(args)
            self.assertEqual(source.read_text(), "original")
            link = root / "report-link.json"
            link.symlink_to(source)
            with self.assertRaises(ValueError):
                verify.private_write(link, {"changed": True})
            self.assertEqual(source.read_text(), "original")
            repo = root / "repository"
            repo.mkdir()
            (repo / ".git").write_text("gitdir: ../managed-worktree")
            with self.assertRaises(ValueError):
                verify.private_destination(repo / "nested" / "report.json")
            output = root / "new.json"
            verify.private_write(output, {"version": 1}, replace=False)
            self.assertEqual(output.stat().st_mode & 0o777, 0o600)
            with self.assertRaises(ValueError):
                verify.private_write(output, {"version": 2}, replace=False)
            verify.private_write(output, {"version": 3})
            self.assertEqual(json.loads(output.read_text()), {"version": 3})

    def test_parser_error_does_not_echo_accidental_secret(self):
        result = subprocess.run([verify.sys.executable, str(SCRIPTS / "verify.py"), "audit", "--config", "unused", "--report", "unused",
                                 "--password", "fixture-do-not-print-this"], capture_output=True, text=True)
        self.assertEqual(result.returncode, 2)
        self.assertNotIn("fixture-do-not-print-this", result.stdout + result.stderr)

    def test_isolation_keeps_original_and_private_caches(self):
        original = fixture()
        original.update({"port": 7890, "external-controller": "0.0.0.0:9090", "external-ui": "/private/ui",
                         "listeners": [{"name": "old-listener", "port": 23456}], "tunnels": [{"address": ["127.0.0.1:12345"]}]})
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            (base / "rules.yaml").write_text("payload: []")
            original["rule-providers"]["cache"] = {"type": "file", "path": "rules.yaml"}
            folder = base / "isolated"
            folder.mkdir()
            current = verify.isolated_config(original, folder, "test-interface", base)
            self.assertTrue(original["tun"]["enable"])
            self.assertFalse(current["tun"]["enable"])
            self.assertNotIn("port", current)
            self.assertNotIn("external-controller", current)
            self.assertNotIn("external-ui", current)
            self.assertNotIn("listeners", current)
            self.assertNotIn("tunnels", current)
            self.assertEqual(current["interface-name"], "test-interface")
            self.assertEqual(current["bind-address"], "127.0.0.1")
            self.assertNotEqual(current["rule-providers"]["cache"]["path"], str(base / "rules.yaml"))
            self.assertTrue(Path(current["rule-providers"]["cache"]["path"]).is_file())
            self.assertEqual(current["proxies"], original["proxies"])

    def test_watchdog_arms_before_restore_and_stops_only_owned_core(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            verify.private_write(folder / "selections.json", {"group": "node"})
            reader, writer = os.pipe()
            os.close(writer)
            def restored(client, snapshot, selections):
                self.assertEqual(json.loads((folder / "watchdog.json").read_text())["state"], "armed")
                self.assertEqual(selections, {"group": "node"})
            with patch.object(verify, "restore_isolated", side_effect=restored) as restore, patch.object(verify.os, "kill") as kill:
                verify.watchdog_main(SimpleNamespace(folder=temp, fd=reader, deadline=1, core_pid=12345))
                restore.assert_called_once()
                kill.assert_called_once_with(12345, verify.signal.SIGTERM)
            self.assertEqual(json.loads((folder / "watchdog.json").read_text()), {"state": "triggered", "restored": True})
            os.close(reader)


@unittest.skipUnless(os.environ.get("MIHOMO_TEST_BINARY"), "Set MIHOMO_TEST_BINARY for isolated localhost integration")
class IsolatedCoreIntegration(unittest.TestCase):
    def test_recovered_node_is_not_switched_back_to(self):
        """No return to a flapping node, and a manual pick holds only while it works."""
        up = {"fast": True, "slow": True}
        delay = {"fast": 0.0, "slow": 0.1}
        def serve(name):
            class Handler(http.server.BaseHTTPRequestHandler):
                # Answers as an HTTP proxy would, for both forwarded and tunneled probes.
                protocol_version = "HTTP/1.1"
                def reply(self, code):
                    if not up[name]:
                        self.close_connection = True
                        return
                    time.sleep(delay[name])
                    self.send_response(code)
                    if code != 200:
                        self.send_header("Content-Length", "0")
                    self.end_headers()
                def do_CONNECT(self):
                    self.reply(200)
                def do_HEAD(self):
                    self.reply(204)
                do_GET = do_HEAD
                def log_message(self, *args):
                    pass
            server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
            server.daemon_threads = True
            threading.Thread(target=server.serve_forever, daemon=True).start()
            return server
        servers = {name: serve(name) for name in up}
        probe = {"url": "http://probe.example.test/generate_204", "expected-status": "204", "interval": 3600, "timeout": 2000,
                 "lazy": False, "empty-fallback": "REJECT"}
        source = {"mode": "rule", "dns": {"enable": False}, "rules": ["MATCH,REJECT"],
                  "proxies": [{"name": name, "type": "http", "server": "127.0.0.1", "port": server.server_port} for name, server in servers.items()],
                  "proxy-groups": [{"name": "UP", "type": "fallback", "proxies": ["AUTO", "fast", "slow"], **probe},
                                   {"name": "WATCH", "type": "url-test", "hidden": True, "proxies": ["AUTO"], **probe},
                                   {"name": "AUTO", "type": "url-test", "hidden": True, "proxies": ["fast", "slow"], "tolerance": 300, **probe}]}
        try:
            with tempfile.TemporaryDirectory(prefix="csi-test-", dir="/tmp") as temp:
                folder = Path(temp)
                config = verify.isolated_config(source, folder, "lo0" if verify.sys.platform == "darwin" else "lo", folder)
                verify.private_write(folder / "config.json", config)
                with (folder / "core.log").open("wb") as log:
                    core = subprocess.Popen([os.environ["MIHOMO_TEST_BINARY"], "-d", str(folder), "-f", str(folder / "config.json")],
                                            stdout=log, stderr=subprocess.STDOUT, env=verify.clean_env())
                    try:
                        client = verify.Controller(unix=str(folder / "controller.sock"), timeout=10)
                        def node():
                            return verify.current_first_hop(client.request("GET", "/proxies")["proxies"], "UP")
                        def measured():
                            live = client.request("GET", "/proxies")["proxies"]
                            return all(live[name].get("history") for name in up)
                        for _ in range(100):
                            try:
                                if measured():
                                    break
                            except OSError:
                                pass
                            time.sleep(0.1)
                        else:
                            self.fail("Startup probes did not finish")
                        def reprobe():
                            for name in ("AUTO", "WATCH"):  # nodes first, then the automatic group itself
                                try:
                                    client.request("GET", "/group/" + name + "/delay?timeout=2000&url=" + verify.quote(probe["url"], safe=""))
                                except Exception:  # a fully failed round is reported as an HTTP error
                                    pass
                            return node()
                        self.assertEqual(reprobe(), "fast")
                        up["fast"] = False
                        self.assertEqual(reprobe(), "slow")
                        up["fast"] = True
                        self.assertEqual([reprobe() for _ in range(3)], ["slow"] * 3)
                        self.assertTrue(client.request("GET", "/proxies")["proxies"]["fast"]["alive"])
                        def shown():
                            return client.request("GET", "/proxies/UP")["now"]
                        self.assertEqual(shown(), "AUTO")
                        client.request("PUT", "/proxies/UP", {"name": "fast"})
                        self.assertEqual([reprobe() for _ in range(2)], ["fast"] * 2)
                        self.assertEqual(verify.selected_nodes(client).get("UP"), "fast")
                        up["fast"] = False
                        reprobe()
                        self.assertEqual((reprobe(), shown()), ("slow", "AUTO"))
                        up["fast"] = True
                        self.assertEqual([reprobe() for _ in range(3)], ["slow"] * 3)
                        self.assertEqual((shown(), verify.selected_nodes(client).get("UP")), ("AUTO", None))
                        # The group latency test clears a manual pick; documented for users.
                        client.request("PUT", "/proxies/UP", {"name": "fast"})
                        client.request("GET", "/group/UP/delay?timeout=2000&url=" + verify.quote(probe["url"], safe=""))
                        self.assertEqual(shown(), "AUTO")
                    finally:
                        core.terminate()
                        core.wait(timeout=5)
        finally:
            for server in servers.values():
                server.shutdown()
                server.server_close()

    def test_live_fault_control_path_on_dummy_core_only(self):
        """Exercise live machinery on our no-TUN core with synthetic probes.

        Only audit_config's TUN requirement and network probes are mocked;
        preflight, payload reload, independent watchdog, EOF restore and API
        selection verification run against the real isolated Mihomo process.
        """
        source = fixture()
        source["dns"] = {"enable": False}
        source["tun"] = {"enable": False}
        for provider in source["rule-providers"].values():
            provider.update(type="inline", behavior="domain")
        source["rule-providers"]["clash-static-isp-lan"] = {"type": "inline", "behavior": "ipcidr", "payload": ["127.0.0.0/8"]}
        source["rule-providers"]["clash-static-isp-cncidr"] = {"type": "inline", "behavior": "ipcidr", "payload": ["10.0.0.0/8"]}
        source["proxies"][0]["server"] = "127.0.0.1"
        source["proxies"][1]["server"] = "127.0.0.1"
        names = verify.names_from(source)
        with tempfile.TemporaryDirectory(prefix="csi-test-", dir="/tmp") as temp:
            folder = Path(temp)
            config = verify.isolated_config(source, folder, "lo0" if verify.sys.platform == "darwin" else "lo", folder)
            snapshot = folder / "source.json"
            verify.private_write(snapshot, config)
            with (folder / "core.log").open("wb") as log:
                core = subprocess.Popen([os.environ["MIHOMO_TEST_BINARY"], "-d", str(folder), "-f", str(snapshot)],
                                        stdout=log, stderr=subprocess.STDOUT, env=verify.clean_env())
                try:
                    client = verify.Controller(unix=str(folder / "controller.sock"), timeout=2)
                    for _ in range(60):
                        try:
                            client.request("GET", "/version")
                            break
                        except OSError:
                            time.sleep(0.1)
                    else:
                        self.fail("Temporary dummy core did not start")
                    self.assertEqual(verify.live_preflight(client, config, names)["status"], "passed")
                    args = SimpleNamespace(allow_live_fault=True, expected_exit_ip="203.0.113.100", config=str(snapshot),
                                           timeout=2, recovery_dir=str(folder / "live-recovery-success"))
                    def probes(api, *args, **kwargs):
                        current = api.request("GET", "/proxies")["proxies"]
                        blocked = any(current[p]["dialer-proxy"] == "REJECT" for p in ("node original", "STATIC-ISP") if "dialer-proxy" in current[p])
                        rows = [{"name": "domestic", "host": "www.baidu.com", "status": "passed"}]
                        for name, host in (("exit", "www.cloudflare.com"), ("claude", "claude.ai")):
                            rows.append({"name": name, "host": host, "status": "unavailable" if blocked else "passed",
                                         "http_code": "000" if blocked else "200", "exit_code": 56 if blocked else 0,
                                         "timed_out": False, "route_evidence": [{"rejected": blocked}]})
                        return {"status": "unavailable" if blocked else "passed", "results": rows}
                    with patch.object(verify, "audit_config", return_value={"status": "passed", "test_only": "no-TUN fixture"}), patch.object(verify, "network_check", side_effect=probes):
                        success = verify.live_fault_check(args, config, names, client)
                    self.assertEqual(success["status"], "passed", success)
                    self.assertEqual(len(success["faults"]), 2)
                    self.assertEqual(success["watchdog"]["state"], "disarmed")
                    self.assertIsNone(core.poll(), "Live-mode watchdog must not kill a service core")
                    self.assertEqual(verify.live_preflight(client, config, names)["status"], "passed")
                    args.recovery_dir = str(folder / "live-recovery-error")
                    calls = [0]
                    def broken_probe(api, *args, **kwargs):
                        calls[0] += 1
                        if calls[0] == 2:
                            raise RuntimeError("synthetic parent error during injection")
                        return probes(api, *args, **kwargs)
                    with patch.object(verify, "audit_config", return_value={"status": "passed", "test_only": "no-TUN fixture"}), patch.object(verify, "network_check", side_effect=broken_probe):
                        failure = verify.live_fault_check(args, config, names, client)
                    self.assertEqual(failure["status"], "failed")
                    self.assertEqual(failure["watchdog"], {"state": "triggered", "restored": True})
                    self.assertEqual(calls[0], 2, "No second fault after an exception")
                    self.assertIsNone(core.poll(), "Live-mode recovery must leave the service core running")
                    self.assertEqual(verify.live_preflight(client, config, names)["status"], "passed")
                finally:
                    core.terminate()
                    core.wait(timeout=5)

    def test_route_capture_and_in_memory_restore(self):
        """No real subscription, credential, DNS query, external URL, or TUN."""
        source = {"mode": "rule", "dns": {"enable": False},
                  "proxies": [{"name": "NODE", "type": "socks5", "server": "127.0.0.1", "port": 9},
                              {"name": "STATIC", "type": "socks5", "server": "127.0.0.1", "port": 9, "dialer-proxy": "UP"}],
                  "proxy-groups": [{"name": "UP", "type": "select", "proxies": ["NODE"]},
                                   {"name": "EXIT", "type": "select", "proxies": ["STATIC"]}],
                  "rules": ["IP-CIDR,127.0.0.0/8,DIRECT,no-resolve", "MATCH,EXIT"]}
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"fixture only")
            def log_message(self, *args):
                pass
        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory(prefix="csi-test-", dir="/tmp") as temp:
                folder = Path(temp)
                # Linux commonly names loopback lo; macOS names it lo0.
                interface = "lo0" if verify.sys.platform == "darwin" else "lo"
                config = verify.isolated_config(source, folder, interface, folder)
                verify.private_write(folder / "healthy.json", config)
                with (folder / "core.log").open("wb") as log:
                    core = subprocess.Popen([os.environ["MIHOMO_TEST_BINARY"], "-d", str(folder), "-f", str(folder / "healthy.json")],
                                            stdout=log, stderr=subprocess.STDOUT, env=verify.clean_env())
                    try:
                        client = verify.Controller(unix=str(folder / "controller.sock"), timeout=2)
                        for _ in range(60):
                            try:
                                client.request("GET", "/version")
                                break
                            except OSError:
                                time.sleep(0.1)
                        else:
                            self.fail("Temporary core did not start")
                        capture = verify.RouteCapture(client, ["127.0.0.1"])
                        try:
                            port = verify.unused_port()
                            result = verify.curl_result("http://127.0.0.1:" + str(server.server_port) + "/", 5,
                                                       "http://127.0.0.1:" + str(config["mixed-port"]), local_port=port)
                            time.sleep(0.2)
                        finally:
                            capture.close()
                        self.assertEqual(result["http_code"], "200")
                        self.assertTrue(any(r["direct"] and r["source_port"] == port for r in capture.records))
                        fault = copy.deepcopy(config)
                        fault["proxies"][0]["dialer-proxy"] = "REJECT"
                        client.request("PUT", "/configs?force=true", {"payload": json.dumps(fault)})
                        self.assertEqual(client.request("GET", "/proxies")["proxies"]["NODE"]["dialer-proxy"], "REJECT")
                        verify.restore_isolated(client, folder / "healthy.json", {"UP": "NODE", "EXIT": "STATIC"})
                        self.assertNotEqual(client.request("GET", "/proxies")["proxies"]["NODE"].get("dialer-proxy"), "REJECT")
                        verify.private_write(folder / "selections.json", {"UP": "NODE", "EXIT": "STATIC"})
                        reader, writer = os.pipe()
                        watcher = subprocess.Popen([verify.sys.executable, str(SCRIPTS / "verify.py"), "_watchdog",
                                                    "--folder", str(folder), "--fd", str(reader), "--core-pid", str(core.pid), "--deadline", "15"],
                                                   pass_fds=(reader,), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                        os.close(reader)
                        try:
                            for _ in range(50):
                                if (folder / "watchdog.json").exists():
                                    break
                                time.sleep(0.1)
                            self.assertEqual(json.loads((folder / "watchdog.json").read_text())["state"], "armed")
                            client.request("PUT", "/configs?force=true", {"payload": json.dumps(fault)})
                        finally:
                            os.close(writer)  # Simulate parent loss; no normal C disarm.
                            watcher.wait(timeout=15)
                        self.assertEqual(json.loads((folder / "watchdog.json").read_text()), {"state": "triggered", "restored": True})
                        core.wait(timeout=5)
                    finally:
                        core.terminate()
                        core.wait(timeout=5)
        finally:
            server.shutdown()
            server.server_close()

class WatchdogNormalDisarmTests(unittest.TestCase):
    def test_watchdog_normal_disarm_does_not_restore(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            verify.private_write(folder / "selections.json", {})
            reader, writer = os.pipe()
            os.write(writer, b"C")
            os.close(writer)
            with patch.object(verify, "restore_isolated") as restore, patch.object(verify.os, "kill") as kill:
                verify.watchdog_main(SimpleNamespace(folder=temp, fd=reader, deadline=1, core_pid=12345))
                restore.assert_not_called()
                kill.assert_not_called()
            self.assertEqual(json.loads((folder / "watchdog.json").read_text())["state"], "disarmed")
            os.close(reader)


if __name__ == "__main__":
    unittest.main()
