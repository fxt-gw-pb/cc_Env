#!/usr/bin/env python3
"""Read-only checks, isolated tests, and explicitly armed live fault tests.

Reports deliberately separate configuration, connectivity, and untested live
failure behavior. Runtime config/credentials belong in private local files.
"""
from __future__ import annotations

import argparse
import base64
import copy
import http.client
import ipaddress
import json
import os
from pathlib import Path
import re
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import quote, urlsplit

PROXY_ENV = {"http_proxy", "https_proxy", "all_proxy", "no_proxy", "ftp_proxy"}
STATUSES = {"passed", "failed", "unavailable", "not-tested"}
UNSAFE_MEMBERS = {"DIRECT", "COMPATIBLE", "PASS", "PASS-RULE", "GLOBAL"}
UNSAFE_TYPES = {"direct", "dns", "pass", "compatible"}


def clean_env(env=None):
    return {k: v for k, v in (os.environ if env is None else env).items()
            if k.lower() not in PROXY_ENV}


def check(name, condition, detail=""):
    return {"check": name, "status": "passed" if condition else "failed", "detail": detail}


def aggregate(checks):
    values = [x["status"] for x in checks]
    for value in ("failed", "unavailable", "not-tested"):
        if value in values:
            return value
    return "passed" if values else "not-tested"


def private_write(path, value, *, replace=True):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if path.is_symlink() or (path.exists() and (not replace or not path.is_file())):
        raise ValueError("Refusing to write a symlink or non-regular output")
    fd, temporary = tempfile.mkstemp(prefix=".verify-", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w") as out:
            os.fchmod(out.fileno(), 0o600)
            out.write(value if isinstance(value, str) else json.dumps(value, ensure_ascii=False, indent=2) + "\n")
            out.flush()
            os.fsync(out.fileno())
        if replace:
            os.replace(temporary, path)
        else:
            # Hard-link installation is atomic and refuses any existing path.
            os.link(temporary, path)
            os.unlink(temporary)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def private_destination(path, *, new=True):
    destination = Path(path)
    if destination.is_symlink() or (new and destination.exists()):
        raise ValueError("Output must be a new path, not an existing file, directory, or symlink")
    resolved = destination.resolve()
    if any((parent / ".git").exists() for parent in (resolved.parent, *resolved.parents)):
        raise ValueError("Private output must be outside every Git repository, including worktrees")
    return resolved


def validate_outputs(args):
    report = private_destination(args.report)
    inputs = [Path(args.config).resolve()]
    if getattr(args, "secret_file", None):
        inputs.append(Path(args.secret_file).resolve())
    if report in inputs:
        raise ValueError("Report cannot overwrite an input configuration or secret")
    if args.command == "live-fault":
        recovery = private_destination(args.recovery_dir)
        if recovery == report or report in recovery.parents or recovery in report.parents:
            raise ValueError("Report and new live recovery directory must be separate paths")


def load_config(path):
    text = Path(path).read_text()
    try:
        value = json.loads(text)
    except json.JSONDecodeError:
        try:
            import yaml
        except ImportError as exc:
            raise ValueError("YAML input requires PyYAML; JSON input needs only Python stdlib") from exc
        try:
            value = yaml.safe_load(text)
        except yaml.YAMLError:
            raise ValueError("Invalid YAML configuration; parser details suppressed to protect credentials") from None
    if not isinstance(value, dict):
        raise ValueError("Configuration must be a mapping")
    return value


def discover_socket():
    """Only the calling user's known service directory; never guess another uid."""
    base = Path("/var/run/clash-verge-service/users") / str(os.getuid())
    candidates = [p for p in base.glob("*.sock") if stat.S_ISSOCK(p.stat().st_mode)]
    if len(candidates) != 1:
        raise ValueError("Cannot uniquely discover this user's socket; pass --socket or --controller")
    return str(candidates[0])


class Controller:
    def __init__(self, unix=None, controller=None, secret_file=None, timeout=10):
        if unix and controller:
            raise ValueError("Use one controller transport")
        self.unix = unix if unix else (None if controller else discover_socket())
        self.timeout = timeout
        self.token = ""
        if secret_file:
            path = Path(secret_file)
            if path.stat().st_mode & 0o077:
                raise ValueError("Controller secret file must be owner-only (chmod 600)")
            self.token = path.read_text().strip()
            if "\n" in self.token or "\r" in self.token:
                raise ValueError("Invalid secret file")
        self.host, self.port = "localhost", None
        if controller:
            u = urlsplit(controller)
            if u.scheme != "http" or u.path not in ("", "/") or u.username or u.password or u.query or u.fragment:
                raise ValueError("Controller must be a local plain HTTP origin; put secrets in --secret-file")
            if u.hostname not in ("127.0.0.1", "::1", "localhost"):
                raise ValueError("Remote controllers are unsupported; use a local socket or localhost")
            self.host, self.port = u.hostname, u.port or 80

    def connect(self):
        if self.unix:
            conn = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            conn.settimeout(self.timeout)
            try:
                conn.connect(self.unix)
            except OSError:
                conn.close()
                raise
            return conn
        return socket.create_connection((self.host, self.port), timeout=self.timeout)

    def headers(self):
        host = self.host if self.port is None else f"{self.host}:{self.port}"
        return "Host: " + host + "\r\n" + ("Authorization: Bearer " + self.token + "\r\n" if self.token else "")

    def request(self, method, path, body=None):
        if not path.startswith("/") or "\r" in path or "\n" in path:
            raise ValueError("Invalid API path")
        data = b"" if body is None else json.dumps(body, ensure_ascii=False).encode()
        sock = self.connect()
        try:
            header = (f"{method} {path} HTTP/1.1\r\n" + self.headers()
                      + f"Connection: close\r\nContent-Type: application/json\r\nContent-Length: {len(data)}\r\n\r\n")
            sock.sendall(header.encode() + data)
            response = http.client.HTTPResponse(sock)
            response.begin()
            payload = response.read()
            if response.status >= 300:
                # API errors may quote a configuration containing credentials.
                raise RuntimeError(f"Controller {method} {path.split('?')[0]}: HTTP {response.status}")
            return json.loads(payload) if payload else None
        finally:
            sock.close()


class RouteCapture:
    """Subscribe before curl: short domestic connections often evade polling."""
    def __init__(self, client, hosts, groups=()):
        self.hosts, self.groups, self.records = hosts, [g for g in groups if g], []
        self.sock = client.connect()
        self.file = self.sock.makefile("rb")
        self.sock.settimeout(1)
        self.stopped = threading.Event()
        key = base64.b64encode(os.urandom(16)).decode()
        header = ("GET /logs?level=info HTTP/1.1\r\n" + client.headers()
                  + "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n"
                  + "Sec-WebSocket-Key: " + key + "\r\n\r\n")
        self.sock.sendall(header.encode())
        first = self.file.readline()
        if b" 101 " not in first:
            self.close()
            raise RuntimeError("Controller route log WebSocket unavailable")
        while True:
            line = self.file.readline()
            if line == b"\r\n":
                break
            if not line:
                self.close()
                raise RuntimeError("Incomplete route log handshake")
        self.sock.settimeout(None)
        self.thread = threading.Thread(target=self.read, daemon=True)
        self.thread.start()

    def read(self):
        try:
            while not self.stopped.is_set():
                head = self.file.read(2)
                if len(head) != 2:
                    break
                opcode, length = head[0] & 15, head[1] & 127
                if length == 126:
                    length = struct.unpack("!H", self.file.read(2))[0]
                elif length == 127:
                    length = struct.unpack("!Q", self.file.read(8))[0]
                if length > 1048576:
                    break
                mask = self.file.read(4) if head[1] & 128 else None
                payload = self.file.read(length)
                if mask:
                    payload = bytes(x ^ mask[i % 4] for i, x in enumerate(payload))
                if opcode == 8:
                    break
                if opcode == 9:
                    key = os.urandom(4)
                    self.sock.sendall(bytes([0x8A, 0x80 | len(payload)]) + key + bytes(x ^ key[i % 4] for i, x in enumerate(payload)))
                if opcode != 1:
                    continue
                line = json.loads(payload).get("payload", "")
                for host in self.hosts:
                    if host in line:
                        source = re.search(r":(\d+)\s+-->\s+", line)
                        # Retain evidence, never raw logs that might quote proxy credentials.
                        self.records.append({"host": host,
                                             "direct": bool(re.search(r"using DIRECT(?:\b|\[)", line)),
                                             "rejected": bool(re.search(r"\bREJECT\b|reject(ed|ing)?", line, re.I)),
                                             "groups": [g for g in self.groups if g in line],
                                             "source_port": int(source.group(1)) if source else None,
                                             "source": "controller-info-log"})
        except (OSError, ValueError, struct.error):
            pass

    def close(self):
        self.stopped.set()
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        if hasattr(self, "thread"):
            self.thread.join(timeout=2)
        self.file.close()
        self.sock.close()


def names_from(config, args=None):
    meta = config.get("x-clash-static-isp", {})
    result = {"stage": meta.get("stage", "static-chain"),
              "upstream_group": meta.get("upstream_group", "UPSTREAM-FAIL-CLOSED"),
              "exit_group": meta.get("exit_group", "STATIC-EXIT-FAIL-CLOSED"),
              "static_proxy_name": meta.get("static_proxy_name", "STATIC-ISP")}
    if args:
        for field in ("upstream_group", "exit_group", "static_proxy_name"):
            value = getattr(args, field, None)
            if value:
                result[field] = value
    return result


def graph_cycles(config):
    graph = {}
    for proxy in config.get("proxies", []):
        graph[proxy["name"]] = [proxy["dialer-proxy"]] if proxy.get("dialer-proxy") else []
    for group in config.get("proxy-groups", []):
        graph[group["name"]] = group.get("proxies", [])
    visited, stack, cycles = set(), [], []
    def visit(name):
        if name in stack:
            cycles.append(stack[stack.index(name):] + [name])
            return
        if name in visited or name not in graph:
            return
        stack.append(name)
        for child in graph[name]:
            visit(child)
        stack.pop()
        visited.add(name)
    for name in graph:
        visit(name)
    return cycles


def unsafe_dependencies(config):
    definitions = {p["name"]: p for p in config.get("proxies", [])}
    definitions.update({g["name"]: g for g in config.get("proxy-groups", [])})
    seen = set()
    def visit(name):
        if name in UNSAFE_MEMBERS:
            return True
        if name in seen or name in ("REJECT", "REJECT-DROP"):
            return False
        seen.add(name)
        value = definitions.get(name, {})
        if str(value.get("type", "")).lower() in UNSAFE_TYPES:
            return True
        if value.get("empty-fallback") in UNSAFE_MEMBERS:
            return True
        children = value.get("proxies", []) + ([value["dialer-proxy"]] if value.get("dialer-proxy") else [])
        return any(visit(child) for child in children)
    return any(visit(g["name"]) for g in config.get("proxy-groups", []))


def rule_sequence_matches(rules, actual_rules):
    if len(rules) != len(actual_rules):
        return False
    for raw, actual in zip(rules, actual_rules):
        parts = raw.split(",")
        target = parts[-2] if parts[-1] == "no-resolve" else parts[-1]
        kind = parts[0].replace("-", "").lower()
        actual_kind = actual.get("type", "").replace("-", "").lower()
        kind = "ipcidr" if kind == "ipcidr6" else kind
        actual_kind = "ipcidr" if actual_kind == "ipcidr6" else actual_kind
        if target != actual.get("proxy") or kind != actual_kind:
            return False
        if parts[0] not in ("AND", "OR", "NOT", "MATCH"):
            expected, observed = parts[1], actual.get("payload", "")
            if parts[0] == "NETWORK":
                expected, observed = expected.lower(), observed.lower()
            if expected != observed:
                return False
    return True


def automatic_group(config, upstream):
    """The hidden group that picks nodes by default: first member of the visible one, or None."""
    groups = {g["name"]: g for g in config.get("proxy-groups", [])}
    group = groups.get(upstream, {})
    members = group.get("proxies") or []
    if group.get("type") != "fallback" or not members:
        return None
    return groups.get(members[0])


def upstream_policy_ok(config, upstream, failover):
    """A manual select, or the recorded automatic selection among original nodes only."""
    groups = {g["name"]: g for g in config.get("proxy-groups", [])}
    group = groups.get(upstream, {})
    if group.get("type") == "select":
        return not failover and bool(group.get("proxies"))
    auto = automatic_group(config, upstream)
    if auto is None or not isinstance(failover, dict) or auto["name"] != failover.get("auto_group"):
        return False
    members, listed = auto.get("proxies") or [], group["proxies"][1:]
    watch = groups.get(failover.get("watch_group"), {})
    probes = all(isinstance(g.get("url"), str) and g["url"].startswith(("https://", "http://")) and g["url"] == failover.get("url")
                 and all(type(g.get(key)) is int and g[key] > 0 for key in ("interval", "timeout"))
                 and g.get("lazy") is False for g in (group, auto, watch))
    # Tolerance is what keeps the current node; without it every probe round can
    # move to a marginally faster node. REJECT or a nested group must not be a candidate.
    # The automatic group must come first in the visible group: that is its default,
    # and where it returns when a manual pick fails. The watch group only rechecks it.
    return (probes and set(members) <= set(listed) and not set(listed) & ({"REJECT", "REJECT-DROP"} | set(groups))
            and watch.get("type") == "url-test" and watch.get("hidden") is True and watch.get("proxies") == [auto["name"]]
            and not watch.get("use") and watch["interval"] <= 60 and auto.get("type") == "url-test" and auto.get("hidden") is True and bool(members or auto.get("use"))
            and all(type(auto.get(key)) is int and auto[key] > 0 for key in ("tolerance", "max-failed-times"))
            and not set(members) & ({"REJECT", "REJECT-DROP"} | set(groups)))


def first_hop_nodes(config, upstream):
    """Every materialized original node that could carry the static proxy."""
    return [p["name"] for p in config.get("proxies", [])
            if p.get("dialer-proxy") != upstream and str(p.get("type", "")).lower() not in UNSAFE_TYPES | {"reject", "reject-drop", "dns"}]


def pin_upstream(config, upstream):
    """Per-node tests must exercise exactly the chosen node; automatic selection
    would silently carry a dead node's test traffic through another node. Nodes
    kept out of the automatic pool stay testable."""
    auto = automatic_group(config, upstream)
    if auto is None:
        return False
    group = {"name": upstream, "type": "select", "proxies": first_hop_nodes(config, upstream),
             "empty-fallback": "REJECT", "interval": 0, "lazy": True}
    if auto.get("use"):
        group["use"] = auto["use"]
    helpers = {auto["name"]} | {g["name"] for g in config["proxy-groups"] if g["name"] != upstream and g.get("proxies") == [auto["name"]]}
    config["proxy-groups"] = [group if g["name"] == upstream else g for g in config["proxy-groups"] if g["name"] not in helpers]
    return True


def current_first_hop(proxies, name):
    """Follow the live selection through nested groups to the node in use."""
    seen = set()
    while name not in seen and proxies.get(name, {}).get("all"):
        seen.add(name)
        name = proxies[name].get("now")
    return name


def protected_domains():
    """The Claude/Anthropic domains, read from overlay.js so that there is one list."""
    text = (Path(__file__).resolve().parent.parent / "assets/overlay.js").read_text()
    return json.loads("[" + re.search(r"const protectedDomains = \[(.*?)\];", text, re.S).group(1) + "]")


def audit_config(config, names):
    groups = {g["name"]: g for g in config.get("proxy-groups", [])}
    proxies = {p["name"]: p for p in config.get("proxies", [])}
    upstream, exit_group, static_name = (names[k] for k in ("upstream_group", "exit_group", "static_proxy_name"))
    chain = names["stage"] == "static-chain"
    dns, tun, rules = config.get("dns", {}), config.get("tun", {}), config.get("rules", [])
    hijack = tun.get("dns-hijack", [])
    checks = [check("rule_mode", str(config.get("mode", "")).lower() == "rule"),
              check("tun_enabled", tun.get("enable") is True),
              check("tun_routes", tun.get("auto-route") is True and tun.get("strict-route") is True),
              check("dns_hijack_tcp_udp", "any:53" in hijack and "tcp://any:53" in hijack),
              check("dns_fake_ip", dns.get("enable") is True and dns.get("enhanced-mode") == "fake-ip"),
              check("dns_respects_rules", dns.get("respect-rules") is True),
              check("no_dns_fallback", not dns.get("fallback")),
              check("overseas_dns_through_exit", bool(dns.get("nameserver")) and all(
                  isinstance(v, str) and v.startswith(("https://", "tls://")) and ("#" + exit_group) in v
                  for v in dns.get("nameserver", []))),
              check("no_group_direct", bool(groups) and all(not (set(g.get("proxies", [])) & UNSAFE_MEMBERS) for g in groups.values())),
              check("no_unsafe_dependencies", not unsafe_dependencies(config)),
              check("group_empty_fallback_reject", all(g.get("empty-fallback") in ("REJECT", "REJECT-DROP") for g in groups.values())),
              check("upstream_policy", upstream_policy_ok(config, upstream, config.get("x-clash-static-isp", {}).get("upstream_failover"))),
              check("no_dialer_cycles", not graph_cycles(config)),
              check("final_match", bool(rules) and rules[-1] == "MATCH," + exit_group)]
    if chain:
        checks += [check("static_socks_or_http", proxies.get(static_name, {}).get("type") in ("socks5", "http")),
                   check("static_dials_upstream", proxies.get(static_name, {}).get("dialer-proxy") == upstream),
                   check("exit_only_static", groups.get(exit_group, {}).get("type") == "select" and groups.get(exit_group, {}).get("proxies") == [static_name]),
                   check("static_not_in_upstream", all(static_name not in g.get("proxies", []) for n, g in groups.items() if n != exit_group))]
    # Any domain must stop before China-IP classification, including a foreign
    # domain that returns a Chinese address. Do not infer safety from GEOIP alone.
    domain_pos = [i for i, r in enumerate(rules) if r == "DOMAIN-REGEX,.," + exit_group]
    cn_pos = [i for i, r in enumerate(rules) if r.startswith("RULE-SET,clash-static-isp-cncidr,DIRECT")]
    checks += [check("cncidr_no_resolve", bool(cn_pos) and all(rules[i].endswith(",no-resolve") for i in cn_pos)),
               check("domain_guard_before_cncidr", bool(domain_pos and cn_pos) and max(domain_pos) < min(cn_pos)),
               check("domestic_domain_set", any(r == "RULE-SET,clash-static-isp-domestic,DIRECT" for r in rules)),
               check("lan_preserved", any(r.startswith("RULE-SET,clash-static-isp-lan,DIRECT") for r in rules))]
    provider = config.get("rule-providers", {})
    auto_direct = "AND,((RULE-SET,clash-static-isp-auto-cn),(NOT,((RULE-SET,clash-static-isp-auto-non-cn)))),DIRECT"
    upstream_only = "AND,((NETWORK,tcp),(RULE-SET,clash-static-isp-upstream-only))," + upstream
    # Claude must be decided before any list that could send it elsewhere. A
    # config from before this rule existed protects claude.ai only: regenerate it.
    protected = {"+." + domain for domain in protected_domains()}
    claude_pos = [i for i, r in enumerate(rules) if r == "RULE-SET,clash-static-isp-claude," + exit_group]
    checks.append(check("claude_domains_covered", protected <= set(provider.get("clash-static-isp-claude", {}).get("payload", []))))
    list_pos = [i for i, r in enumerate(rules) if r in ("RULE-SET,clash-static-isp-domestic,DIRECT", auto_direct, upstream_only)]
    checks.append(check("claude_before_other_lists", bool(claude_pos) and (not list_pos or min(claude_pos) < min(list_pos))))
    if auto_direct in rules:
        checks.append(check("auto_lists_download_through_exit", all(
            provider.get("clash-static-isp-auto-" + name, {}).get("proxy") == exit_group
            and str(provider.get("clash-static-isp-auto-" + name, {}).get("url", "")).startswith("https://") for name in ("cn", "non-cn"))))
    approved_lan = set(config.get("x-clash-static-isp", {}).get("approved_lan_rules", []))
    direct_allowlist = {"RULE-SET,clash-static-isp-private,DIRECT", "RULE-SET,clash-static-isp-lan,DIRECT,no-resolve",
                        "RULE-SET,clash-static-isp-domestic,DIRECT", "RULE-SET,clash-static-isp-cncidr,DIRECT,no-resolve", auto_direct} | approved_lan
    direct_rules = [r for r in rules if r.split(",")[-1] == "DIRECT" or r.endswith(",DIRECT,no-resolve")]
    broad_direct = any(r.startswith(("MATCH,", "DOMAIN-REGEX,", "NETWORK,")) or
                       (r.startswith(("IP-CIDR,", "IP-CIDR6,")) and r.split(",")[1].endswith("/0")) for r in direct_rules)
    checks += [check("no_early_match", all(not r.startswith("MATCH,") for r in rules[:-1])),
               check("direct_rules_allowlisted", not broad_direct and all(r in direct_allowlist for r in direct_rules)),
               check("domain_guard_single", len(domain_pos) == 1),
               check("only_terminal_rule_targets", all((r.split(",")[-2] if r.endswith(",no-resolve") else r.split(",")[-1]) in ("DIRECT", "REJECT", "REJECT-DROP", exit_group)
                                                   or (chain and r == upstream_only) for r in rules))]
    domestic = set(provider.get("clash-static-isp-domestic", {}).get("payload", []))
    private = set(provider.get("clash-static-isp-private", {}).get("payload", []))
    safe_direct_keys = domestic | private
    for rule in approved_lan:
        parts = rule.split(",")
        if len(parts) > 2 and parts[0] in ("DOMAIN", "DOMAIN-SUFFIX") and parts[2] == "DIRECT":
            safe_direct_keys.add(parts[1] if parts[0] == "DOMAIN" else "+." + parts[1])
    safe_direct_keys.update(config.get("x-clash-static-isp", {}).get("approved_lan_dns_keys", []))
    policy = dns.get("nameserver-policy", {})
    direct_keys = {key for key, values in policy.items()
                   if any("#DIRECT" in str(v) for v in (values if isinstance(values, list) else [values]))}
    checks.append(check("dns_direct_policy_scoped", direct_keys <= safe_direct_keys))
    checks.append(check("claude_dns_uses_exit", all(policy.get(key) and all("#" + exit_group in v for v in policy[key])
                                                    for key in protected)))
    caps = config.get("x-clash-static-isp", {}).get("verified_capabilities", {})
    if chain and not caps.get("udp", False):
        checks.append(check("static_udp_disabled", proxies.get(static_name, {}).get("udp", False) is False))
        checks.append(check("udp_fail_closed_rule", any("NETWORK,UDP" in r.upper() and ",REJECT" in r for r in rules)))
    if not caps.get("literal_ipv6", False):
        checks.append(check("unverified_literal_ipv6_rejected", "IP-CIDR6,::/0,REJECT,no-resolve" in rules
                            and (not cn_pos or rules.index("IP-CIDR6,::/0,REJECT,no-resolve") > max(cn_pos))))
    return {"status": aggregate(checks), "checks": checks}


def audit_live(client, config, names):
    try:
        current = client.request("GET", "/configs")
        proxies = client.request("GET", "/proxies")["proxies"]
        rules = client.request("GET", "/rules")["rules"]
        checks = [check("live_rule_mode", current.get("mode", "").lower() == "rule"),
                  check("live_tun", current.get("tun", {}).get("enable") is True),
                  check("live_tun_routes", current.get("tun", {}).get("auto-route") is True and current.get("tun", {}).get("strict-route") is True),
                  check("live_dns_hijack", all(v in current.get("tun", {}).get("dns-hijack", []) for v in ("any:53", "tcp://any:53"))),
                  # Mihomo's builtin GLOBAL selector contains DIRECT even in
                  # rule mode; audit actual configured groups, not this builtin.
                  check("live_no_group_direct", all(g["name"] in proxies and not (set(proxies[g["name"]].get("all", [])) & UNSAFE_MEMBERS) for g in config.get("proxy-groups", []))),
                  check("live_final_match", bool(rules) and rules[-1].get("type", "").lower() == "match" and rules[-1].get("proxy") == names["exit_group"]),
                  check("live_rule_sequence", rule_sequence_matches(config.get("rules", []), rules))]
        upstream_type = next((g.get("type") for g in config.get("proxy-groups", []) if g["name"] == names["upstream_group"]), None)
        checks.append(check("live_upstream_type", proxies.get(names["upstream_group"], {}).get("type", "").lower()
                            == {"select": "selector", "fallback": "fallback"}.get(upstream_type or "")))
        auto = automatic_group(config, names["upstream_group"])
        if auto is not None:
            checks.append(check("live_automatic_group", proxies.get(auto["name"], {}).get("type", "").lower() == "urltest"
                                and proxies.get(names["upstream_group"], {}).get("all", [])[:1] == [auto["name"]]))
        if names["stage"] == "static-chain":
            static = proxies.get(names["static_proxy_name"], {})
            checks += [check("live_static_dialer", static.get("dialer-proxy") == names["upstream_group"]),
                       check("live_exit_only_static", proxies.get(names["exit_group"], {}).get("all") == [names["static_proxy_name"]])]
        dependencies = {"proxy-groups": [{"name": g["name"], "proxies": proxies.get(g["name"], {}).get("all", []),
                                             "empty-fallback": proxies.get(g["name"], {}).get("emptyFallback")}
                                            for g in config.get("proxy-groups", [])],
                        "proxies": [{"name": name, "type": value.get("type"), "dialer-proxy": value.get("dialer-proxy")}
                                    for name, value in proxies.items() if name not in {g["name"] for g in config.get("proxy-groups", [])}]}
        checks.append(check("live_no_unsafe_dependencies", not unsafe_dependencies(dependencies)))
        if current.get("dns"):
            dns_evidence = {"status": "passed" if current["dns"] == config.get("dns") else "failed", "source": "controller /configs"}
        else:
            dns_evidence = {"status": "not-tested", "source": "effective file only", "reason": "Controller does not expose complete DNS policy; real BrowserLeaks and route tests remain required"}
        return {"status": aggregate(checks), "checks": checks, "dns_runtime_policy": dns_evidence}
    except (OSError, RuntimeError, ValueError, KeyError) as exc:
        return {"status": "unavailable", "error_type": type(exc).__name__}


def curl_result(url, timeout, proxy_url=None, ipv6=False, local_port=None):
    with tempfile.TemporaryDirectory(prefix="clash-verify-") as folder:
        body = Path(folder) / "body"
        cmd = ["curl", "-q", "--proxy", proxy_url or "", "--noproxy", "" if proxy_url else "*",
               "--http1.1", "--silent", "--show-error", "--connect-timeout", str(min(timeout, 8)),
               "--max-time", str(timeout), "--output", str(body), "--write-out", "%{http_code}|%{remote_ip}|%{ssl_verify_result}"]
        if local_port:
            cmd += ["--local-port", str(local_port)]
        if ipv6:
            cmd.append("--ipv6")
        cmd.append(url)
        p = subprocess.run(cmd, env=clean_env(), capture_output=True, text=True, timeout=timeout + 4)
        values = p.stdout.strip().split("|")
        trace = {}
        if body.exists() and body.stat().st_size < 65536:
            for line in body.read_text(errors="replace").splitlines():
                if "=" in line:
                    key, value = line.split("=", 1)
                    if key in ("ip", "loc", "tls", "warp"):
                        trace[key] = value[:100]
        return {"exit_code": p.returncode, "http_code": values[0] if values else "",
                "remote_ip": values[1] if len(values) > 1 else "", "tls_verify": values[2] if len(values) > 2 else "",
                "trace": trace, "timed_out": p.returncode == 28}


def network_check(client, names, expected_exit_ip=None, proxy_url=None, ipv6=False, timeout=15):
    cases = [("domestic", "https://www.baidu.com/", False),
             ("exit", "https://www.cloudflare.com/cdn-cgi/trace", False),
             ("claude", "https://claude.ai/cdn-cgi/trace", False)]
    if ipv6:
        if proxy_url:
            raise ValueError("--ipv6 is a live TUN test; an HTTP proxy's address family does not prove IPv6 interception")
        cases.append(("ipv6_tun", "https://www.cloudflare.com/cdn-cgi/trace", True))
    hosts = [urlsplit(url).hostname for _, url, _ in cases]
    capture, records, evidence_error = None, [], None
    try:
        capture = RouteCapture(client, hosts, [names["upstream_group"], names["exit_group"], names["static_proxy_name"]])
    except (OSError, RuntimeError, ValueError) as exc:
        evidence_error = type(exc).__name__
    results = []
    try:
        for name, url, v6 in cases:
            before = len(capture.records) if capture else 0
            local_port = unused_port()
            holder = {}
            def run():
                try:
                    holder["result"] = curl_result(url, timeout, proxy_url, v6, local_port)
                except (OSError, subprocess.TimeoutExpired):
                    holder["result"] = {"exit_code": -1, "http_code": "000", "trace": {}, "timed_out": True}
            worker = threading.Thread(target=run)
            worker.start()
            connections = []
            while worker.is_alive():
                try:
                    for conn in client.request("GET", "/connections").get("connections", []) or []:
                        md = conn.get("metadata", {})
                        if md.get("host") == urlsplit(url).hostname and str(md.get("sourcePort")) == str(local_port):
                            row = {"host": md["host"], "chains": conn.get("chains", []), "rule": conn.get("rule"), "type": md.get("type")}
                            if row not in connections:
                                connections.append(row)
                except (OSError, RuntimeError, ValueError):
                    pass
                worker.join(0.1)
            time.sleep(0.12)
            value = holder["result"]
            logs = capture.records[before:] if capture else []
            host = urlsplit(url).hostname
            logs = [r for r in logs if r["host"] == host and r.get("source_port") == local_port]
            value.update({"name": name, "host": host, "local_port": local_port, "connections": connections, "route_evidence": logs})
            connected = value["exit_code"] == 0 and value.get("tls_verify") == "0"
            if name == "domestic":
                direct = any(r["direct"] for r in logs) or any("DIRECT" in c["chains"] for c in connections)
                value["status"] = "passed" if connected and value["http_code"] == "200" and direct else ("failed" if connected and not direct and (connections or logs) else "unavailable")
            else:
                routed = any(names["exit_group"] in r["groups"] for r in logs) or any(names["exit_group"] in c["chains"] for c in connections)
                observed = value.get("trace", {}).get("ip")
                if connected and value["http_code"] == "200" and observed:
                    value["status"] = ("failed" if expected_exit_ip and observed != expected_exit_ip
                                       else "passed" if expected_exit_ip and routed else "not-tested" if not expected_exit_ip else "unavailable")
                else:
                    # 403 proves an HTTP response, not usable Claude service or trace.
                    value["status"] = "unavailable"
                value["expected_exit_match"] = observed == expected_exit_ip if expected_exit_ip and observed else None
            results.append(value)
    finally:
        if capture:
            capture.close()
            records = capture.records
    return {"status": aggregate(results), "transport": "isolated-http-entry" if proxy_url else "system-tun-no-env-proxy",
            "expected_exit_ip": expected_exit_ip, "results": results, "route_capture_error": evidence_error,
            "dns_browserleaks": {"status": "not-tested", "reason": "Requires a real browser run; see references/verification.md"}}


def fault_verdict(result, injection_confirmed):
    rows = {r["name"]: r for r in result["results"]}
    foreign = rows["claude"]
    explicit_reject = any(r["rejected"] for r in foreign["route_evidence"])
    # Timeout, DNS failure, or an already-dead service cannot prove fail-closed.
    blocked = foreign["exit_code"] not in (0, 5, 6, 28, -1) and foreign["http_code"] == "000" and not foreign["timed_out"]
    tests = [check("injection_confirmed", injection_confirmed),
             check("domestic_healthy_direct", rows["domestic"]["status"] == "passed"),
             check("foreign_explicit_reject", explicit_reject and blocked)]
    return {"status": aggregate(tests), "checks": tests, "network": result}


def unused_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def isolated_config(source, folder, interface, asset_base):
    value = copy.deepcopy(source)
    if any(p.get("interface-name") not in (None, "", interface) for p in value.get("proxies", [])):
        raise ValueError("An original node binds another interface; review it before isolated testing")
    for key in ("port", "socks-port", "redir-port", "tproxy-port", "external-controller", "external-controller-tls", "external-controller-pipe", "external-ui", "external-ui-url", "listeners", "tunnels", "authentication"):
        value.pop(key, None)
    value.update({"mixed-port": unused_port(), "allow-lan": False, "bind-address": "127.0.0.1",
                  "external-controller-unix": str(folder / "controller.sock"), "secret": "", "log-level": "info",
                  "interface-name": interface, "geo-auto-update": False})
    value["tun"] = {"enable": False}
    value.setdefault("dns", {})["listen"] = "127.0.0.1:0"
    value["profile"] = {"store-selected": False, "store-fake-ip": False}
    for kind in ("rule-providers", "proxy-providers"):
        for index, (name, provider) in enumerate(list(value.get(kind, {}).items())):
            old = provider.get("path")
            if not old:
                continue
            path = Path(old)
            if not path.is_absolute():
                path = Path(asset_base) / path
            new = folder / (kind + "-" + str(index) + path.suffix)
            if path.is_file():
                shutil.copyfile(path, new)
                new.chmod(0o600)
            elif provider.get("type") == "file":
                raise ValueError("A file provider cache is missing; prepare rule assets before isolated tests")
            elif kind == "rule-providers" and name.startswith("clash-static-isp-auto-"):
                # Do not download the lists again for every tested node.
                value[kind][name] = {"type": "inline", "behavior": "domain", "payload": ["+.invalid"]}
                continue
            provider["path"] = str(new)
    return value


def selected_nodes(client):
    # Automatic groups choose for themselves: restoring their current node would
    # pin it. A fallback group reports a deliberate manual pick as "fixed".
    field = {"selector": "now", "fallback": "fixed"}
    chosen = {name: value.get(field.get(value.get("type", "").lower())) for name, value in client.request("GET", "/proxies")["proxies"].items()}
    return {name: node for name, node in chosen.items() if node}


def select_nodes(client, selections):
    for name, node in selections.items():
        client.request("PUT", "/proxies/" + quote(name, safe=""), {"name": node})


def restore_isolated(client, snapshot, selections):
    client.request("PUT", "/configs?force=true", {"path": str(snapshot)})
    select_nodes(client, selections)
    client.request("DELETE", "/connections")
    live = client.request("GET", "/proxies")["proxies"]
    for name, node in selections.items():
        if live.get(name, {}).get("now") != node:
            raise RuntimeError("Isolated selection restoration failed")


def live_preflight(client, source, names):
    """Check every available runtime field before accepting a full snapshot.

    The API does not expose the entire configuration, including credentials.
    The operator must supply a copy of the actual effective service config,
    never a subscription or a merely staged file. Unknown mismatches abort.
    """
    current = client.request("GET", "/configs")
    live = client.request("GET", "/proxies")["proxies"]
    actual_rules = client.request("GET", "/rules")["rules"]
    checks = [check("snapshot_mode", str(source.get("mode", "")).lower() == current.get("mode", "").lower())]
    for key in ("port", "socks-port", "mixed-port", "redir-port", "tproxy-port"):
        checks.append(check("snapshot_" + key, source.get(key, 0) == current.get(key, 0)))
    for key in ("enable", "auto-route", "strict-route", "dns-hijack", "stack", "mtu"):
        if key in source.get("tun", {}):
            a, b = source["tun"][key], current.get("tun", {}).get(key)
            if isinstance(a, str) and isinstance(b, str):
                a, b = a.lower(), b.lower()
            checks.append(check("snapshot_tun_" + key, a == b))
    if client.unix:
        address = source.get("external-controller-unix")
        checks.append(check("snapshot_controller", bool(address) and os.path.realpath(address) == os.path.realpath(client.unix)))
    else:
        address = source.get("external-controller", "")
        expected = urlsplit("http://" + address)
        checks.append(check("snapshot_controller", expected.port == client.port and expected.hostname in (client.host, "0.0.0.0", "::")))
        checks.append(check("snapshot_controller_secret", source.get("secret", "") == client.token))
    aliases = {"ss": "shadowsocks", "ssr": "shadowsocksr", "select": "selector", "socks5": "socks5", "http": "http"}
    for proxy in source.get("proxies", []):
        runtime = live.get(proxy["name"], {})
        kind = str(proxy.get("type", "")).lower()
        type_match = aliases.get(kind, kind) == str(runtime.get("type", "")).lower()
        dialer_match = (proxy.get("dialer-proxy") or "") == (runtime.get("dialer-proxy") or "")
        checks.append(check("snapshot_proxy_" + str(len(checks)), bool(runtime) and type_match and dialer_match))
    for group in source.get("proxy-groups", []):
        runtime = live.get(group["name"], {})
        expected, actual = group.get("proxies", []), runtime.get("all", [])
        matches = set(expected) <= set(actual) if group.get("use") else actual == expected
        checks.append(check("snapshot_group_" + str(len(checks)), bool(runtime) and matches and "DIRECT" not in actual))
    checks.append(check("snapshot_rule_sequence", rule_sequence_matches(source.get("rules", []), actual_rules)))
    return {"status": aggregate(checks), "checks": checks}


def close_test_connections(client, result):
    wanted = {(r["host"], str(r["local_port"])) for r in result.get("results", []) if r.get("local_port")}
    for connection in client.request("GET", "/connections").get("connections", []) or []:
        md = connection.get("metadata", {})
        if (md.get("host"), str(md.get("sourcePort"))) in wanted:
            client.request("DELETE", "/connections/" + quote(connection["id"], safe=""))


def fault_targets(stage, node, visible_group, raw_nodes):
    """Proxies to fail for one injected fault. With automatic selection a single
    failed first hop would just switch nodes, leaving the fail-closed path
    untested, so every materialized node listed in the visible group must fail."""
    targets = {node}
    if stage == "first-hop" and visible_group:
        targets |= set(visible_group.get("proxies", [])) & set(raw_nodes)
    return targets


def restore_live(client, snapshot, selections, names):
    healthy = load_config(snapshot)
    client.request("PUT", "/configs?force=true", {"payload": json.dumps(healthy, ensure_ascii=False)})
    select_nodes(client, selections)
    if selected_nodes(client) != selections:
        raise RuntimeError("Live selection restoration failed")
    result = live_preflight(client, healthy, names)
    if result["status"] != "passed":
        raise RuntimeError("Live snapshot restoration did not match runtime")


def watchdog_client(folder):
    meta = json.loads((folder / "controller.json").read_text())
    secret_file = folder / "controller-secret" if meta.get("has_secret") else None
    return Controller(unix=meta.get("unix"), controller=meta.get("controller"), secret_file=secret_file, timeout=3)


def watchdog_main(args):
    """Independent process: live cores are restored, never killed."""
    folder = Path(args.folder)
    marker = folder / "watchdog.json"
    live_mode = getattr(args, "live", False)
    client = watchdog_client(folder) if live_mode else Controller(unix=str(folder / "controller.sock"), timeout=3)
    selections = json.loads((folder / "selections.json").read_text())
    if live_mode:
        source = load_config(folder / "healthy.json")
        names = names_from(source)
        if live_preflight(client, source, names)["status"] != "passed":
            private_write(marker, {"state": "not-armed", "reason": "watchdog snapshot verification failed"})
            return
    private_write(marker, {"state": "armed"})
    ready, _, _ = select.select([args.fd], [], [], args.deadline)
    data = os.read(args.fd, 1) if ready else b""
    if data == b"C":
        private_write(marker, {"state": "disarmed"})
        return
    restored = False
    try:
        if live_mode:
            restore_live(client, folder / "healthy.json", selections, names)
        else:
            restore_isolated(client, folder / "healthy.json", selections)
        restored = True
    except Exception:
        pass
    private_write(marker, {"state": "triggered", "restored": restored})
    if not live_mode:
        try:
            os.kill(args.core_pid, signal.SIGTERM)
        except ProcessLookupError:
            pass


def live_fault_check(args, source, names, client):
    if not args.allow_live_fault:
        raise ValueError("Live failure tests require explicit --allow-live-fault; use isolated-fault first")
    if not args.expected_exit_ip:
        raise ValueError("Live fault tests require a confirmed expected exit IP")
    if names["stage"] != "static-chain":
        raise ValueError("Live two-hop test requires a static-chain configuration")
    if Path(args.config).is_symlink() or Path(args.config).stat().st_mode & 0o077:
        raise ValueError("The real effective runtime snapshot must be an owner-only regular file")
    config_audit = audit_config(source, names)
    preflight = live_preflight(client, source, names)
    result = {"status": "failed", "scope": "real TUN, no environment proxy", "configuration": config_audit, "preflight": preflight}
    if config_audit["status"] != "passed" or preflight["status"] != "passed":
        return result
    baseline = network_check(client, names, args.expected_exit_ip, timeout=args.timeout)
    result["baseline"] = baseline
    if baseline["status"] != "passed":
        result["status"] = baseline["status"]
        result["faults"] = {"status": "not-tested", "reason": "Healthy real TUN baseline is required"}
        return result
    selections = selected_nodes(client)
    upstream = current_first_hop(client.request("GET", "/proxies")["proxies"], names["upstream_group"])
    raw_nodes = {p["name"] for p in source.get("proxies", [])}
    if upstream not in raw_nodes or names["static_proxy_name"] not in raw_nodes:
        result.update({"status": "not-tested", "reason": "Live fault injection requires materialized proxies in the actual snapshot; do not rewrite a provider node just for this test"})
        return result
    auto_group = automatic_group(source, names["upstream_group"])
    visible_group = next(g for g in source["proxy-groups"] if g["name"] == names["upstream_group"]) if auto_group else None
    if auto_group and auto_group.get("use"):
        result.update({"status": "not-tested", "reason": "Automatic selection could reach provider nodes that cannot be faulted in the snapshot; use isolated-fault"})
        return result
    # Unlike isolated temp files, retain this private recovery material until
    # the operator removes it; it remains usable after parent death.
    folder = private_destination(args.recovery_dir)
    folder.mkdir(parents=True, exist_ok=False, mode=0o700)
    result["recovery_directory"] = str(folder)
    private_write(folder / "healthy.json", source)
    private_write(folder / "selections.json", selections)
    controller = {"unix": client.unix, "has_secret": bool(client.token)}
    if not client.unix:
        controller["controller"] = "http://" + ("[" + client.host + "]" if ":" in client.host else client.host) + ":" + str(client.port)
    private_write(folder / "controller.json", controller)
    if client.token:
        private_write(folder / "controller-secret", client.token)
    reader, writer = os.pipe()
    watcher = subprocess.Popen([sys.executable, __file__, "_watchdog", "--live", "--folder", str(folder), "--fd", str(reader),
                                "--deadline", str(max(180, 18 * args.timeout))], pass_fds=(reader,),
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
    os.close(reader)
    armed = False
    try:
        deadline = time.monotonic() + 8
        while not (folder / "watchdog.json").exists() and time.monotonic() < deadline:
            if watcher.poll() is not None:
                break
            time.sleep(0.05)
        def guard():
            if watcher.poll() is not None or not (folder / "watchdog.json").exists() or json.loads((folder / "watchdog.json").read_text()).get("state") != "armed":
                raise RuntimeError("Live watchdog is not armed or already restored; no further injection is allowed")
        guard()
        armed = True
        result["faults"] = []
        for stage, node in (("first-hop", upstream), ("static-endpoint", names["static_proxy_name"])):
            guard()
            # Reconfirm healthy configuration before each independent fault.
            if live_preflight(client, source, names)["status"] != "passed":
                raise RuntimeError("Runtime changed since the healthy snapshot")
            fault = copy.deepcopy(source)
            targets = fault_targets(stage, node, visible_group, raw_nodes)
            for proxy in fault["proxies"]:
                if proxy["name"] in targets:
                    proxy["dialer-proxy"] = "REJECT"
            client.request("PUT", "/configs?force=true", {"payload": json.dumps(fault, ensure_ascii=False)})
            select_nodes(client, selections)
            before = client.request("GET", "/proxies")["proxies"].get(node, {}).get("dialer-proxy") == "REJECT"
            observed = network_check(client, names, args.expected_exit_ip, timeout=args.timeout)
            guard()
            after = client.request("GET", "/proxies")["proxies"].get(node, {}).get("dialer-proxy") == "REJECT"
            verdict = fault_verdict(observed, before and after)
            verdict["stage"] = stage
            result["faults"].append(verdict)
            close_test_connections(client, observed)
            restore_live(client, folder / "healthy.json", selections, names)
            recovery = network_check(client, names, args.expected_exit_ip, timeout=args.timeout)
            verdict["recovery"] = recovery
            guard()
            if verdict["status"] != "passed" or recovery["status"] != "passed":
                break
        restore_live(client, folder / "healthy.json", selections, names)
        guard()
        result["restored"] = True
        os.write(writer, b"C")
        os.close(writer)
        writer = None
        watcher.wait(timeout=5)
        result["status"] = aggregate(result["faults"] + [r["recovery"] for r in result["faults"] if "recovery" in r])
        if len(result["faults"]) != 2:
            result["status"] = "failed"
    except (OSError, RuntimeError, ValueError, KeyError, subprocess.TimeoutExpired) as exc:
        result.update({"status": "failed", "error_type": type(exc).__name__})
        # Do not disarm on exceptions. EOF makes the independent process own
        # restoration, avoiding two competing writes to the live core.
    finally:
        if writer is not None:
            os.close(writer)
        if watcher.poll() is None:
            try:
                watcher.wait(timeout=30)
            except subprocess.TimeoutExpired:
                result["watchdog_pending"] = True
        if (folder / "watchdog.json").exists():
            result["watchdog"] = json.loads((folder / "watchdog.json").read_text())
            if result["watchdog"].get("state") == "triggered":
                result["status"] = "failed"
                result["restored"] = result["watchdog"].get("restored", False)
        if not armed:
            result["faults"] = {"status": "not-tested", "reason": "Independent watchdog did not arm"}
        private_write(folder / "result.json", result)
    return result


def isolated_check(args, source, names):
    if not args.interface:
        raise ValueError("Isolated checks require --interface with the verified physical egress interface")
    if args.command == "isolated-fault" and not args.expected_exit_ip:
        raise ValueError("Confirm an expected exit IP independently; do not assume the endpoint address is its exit IP")
    # macOS's default TMPDIR can exceed sockaddr_un's path-length limit.
    with tempfile.TemporaryDirectory(prefix="csi-", dir="/tmp") as temp:
        folder = Path(temp)
        source_audit = audit_config(source, names)
        if source_audit["status"] != "passed":
            return {"status": "failed", "configuration": source_audit, "network": {"status": "not-tested"}}
        config = isolated_config(source, folder, args.interface, args.asset_base or Path(args.config).parent)
        pinned = pin_upstream(config, names["upstream_group"])
        healthy = folder / "healthy.json"
        private_write(healthy, config)
        with (folder / "core.log").open("wb") as log:
            os.chmod(folder / "core.log", 0o600)
            core = subprocess.Popen([args.core, "-d", str(folder), "-f", str(healthy)], stdout=log, stderr=subprocess.STDOUT, env=clean_env())
            writer, watcher = None, None
            result = {"status": "unavailable", "configuration": source_audit,
                      "scope": "isolated core, TUN disabled, explicit local HTTP entry"
                               + ("; automatic node selection pinned to the tested node" if pinned else ""),
                      "live_tun_faults": {"status": "not-tested"}}
            try:
                client = Controller(unix=str(folder / "controller.sock"), timeout=5)
                deadline = time.monotonic() + 20
                while time.monotonic() < deadline:
                    if core.poll() is not None:
                        raise RuntimeError("Isolated core exited; validate configuration using the installed core")
                    try:
                        client.request("GET", "/version")
                        break
                    except OSError:
                        time.sleep(0.2)
                else:
                    raise RuntimeError("Isolated core did not become ready")
                select_nodes(client, {names["upstream_group"]: args.node})
                selections = selected_nodes(client)
                proxy_url = "http://127.0.0.1:" + str(config["mixed-port"])
                baseline = network_check(client, names, args.expected_exit_ip, proxy_url, timeout=args.timeout)
                result["baseline"] = baseline
                result["status"] = baseline["status"]
                if args.command == "isolated-node" or baseline["status"] != "passed":
                    return result
                if names["stage"] != "static-chain":
                    raise ValueError("Two-hop fault test requires a static-chain config")
                private_write(folder / "selections.json", selections)
                reader, writer = os.pipe()
                watcher = subprocess.Popen([sys.executable, __file__, "_watchdog", "--folder", str(folder), "--fd", str(reader),
                                            "--core-pid", str(core.pid), "--deadline", str(max(180, 18 * args.timeout))],
                                           pass_fds=(reader,), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
                os.close(reader)
                arm_deadline = time.monotonic() + 5
                while not (folder / "watchdog.json").exists() and time.monotonic() < arm_deadline:
                    time.sleep(0.05)
                def guard():
                    if watcher.poll() is not None or json.loads((folder / "watchdog.json").read_text())["state"] != "armed":
                        raise RuntimeError("Watchdog is not armed, or already restored: abort remaining tests")
                guard()  # No injection until an independent process confirms readiness.
                result["faults"] = []
                for stage, node in (("first-hop", args.node), ("static-endpoint", names["static_proxy_name"])):
                    guard()
                    altered = copy.deepcopy(config)
                    candidate = next((p for p in altered.get("proxies", []) if p["name"] == node), None)
                    if candidate is None:
                        result["faults"].append({"stage": stage, "status": "not-tested", "reason": "Provider-only nodes need a materialized isolated config"})
                        break
                    candidate["dialer-proxy"] = "REJECT"
                    client.request("PUT", "/configs?force=true", {"payload": json.dumps(altered, ensure_ascii=False)})
                    select_nodes(client, selections)
                    client.request("DELETE", "/connections")
                    before = client.request("GET", "/proxies")["proxies"].get(node, {}).get("dialer-proxy") == "REJECT"
                    actual = network_check(client, names, args.expected_exit_ip, proxy_url, timeout=args.timeout)
                    guard()
                    after = client.request("GET", "/proxies")["proxies"].get(node, {}).get("dialer-proxy") == "REJECT"
                    verdict = fault_verdict(actual, before and after)
                    verdict["stage"] = stage
                    result["faults"].append(verdict)
                    restore_isolated(client, healthy, selections)
                    recovery = network_check(client, names, args.expected_exit_ip, proxy_url, timeout=args.timeout)
                    verdict["recovery"] = recovery
                    guard()
                    if verdict["status"] != "passed" or recovery["status"] != "passed":
                        break
                restore_isolated(client, healthy, selections)
                result["restored"] = True
                guard()
                os.write(writer, b"C")
                os.close(writer)
                writer = None
                watcher.wait(timeout=5)
                result["status"] = aggregate(result["faults"] + [f["recovery"] for f in result["faults"] if "recovery" in f])
                if len(result["faults"]) != 2:
                    result["status"] = "not-tested"
                return result
            except (OSError, RuntimeError, ValueError, KeyError, subprocess.TimeoutExpired) as exc:
                result.update({"status": "failed", "error_type": type(exc).__name__, "detail": str(exc) if isinstance(exc, (ValueError, RuntimeError)) else "Local verification failed"})
                return result
            finally:
                if writer is not None:
                    os.close(writer)  # EOF invokes watchdog; do not silently disarm.
                if watcher and watcher.poll() is None:
                    try:
                        watcher.wait(timeout=15)
                    except subprocess.TimeoutExpired:
                        pass
                if core.poll() is None:
                    core.terminate()
                    try:
                        core.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        core.kill()
                        core.wait()


class SafeArgumentParser(argparse.ArgumentParser):
    def error(self, message):
        # argparse otherwise echoes invalid/unknown argument values, which
        # may be a password accidentally pasted into the command line.
        self.print_usage(sys.stderr)
        self.exit(2, "Invalid command arguments; use --help. Argument values omitted.\n")


def parser():
    root = SafeArgumentParser(description=__doc__)
    sub = root.add_subparsers(dest="command", required=True)
    for command in ("audit", "network", "isolated-node", "isolated-fault", "live-fault"):
        p = sub.add_parser(command)
        p.add_argument("--config", required=True, help="Current effective configuration, private JSON or YAML")
        p.add_argument("--report", required=True, help="Private local JSON report; never commit reports")
        p.add_argument("--upstream-group")
        p.add_argument("--exit-group")
        p.add_argument("--static-proxy", dest="static_proxy_name")
        if command in ("audit", "network", "live-fault"):
            p.add_argument("--socket")
            p.add_argument("--controller")
            p.add_argument("--secret-file")
        if command == "audit":
            p.add_argument("--offline", action="store_true", help="Audit file only; live state remains not-tested")
        if command != "audit":
            p.add_argument("--expected-exit-ip", help="Separately confirmed public exit, not automatically endpoint address")
            p.add_argument("--timeout", type=int, default=15)
        if command == "network":
            p.add_argument("--ipv6", action="store_true")
        if command == "live-fault":
            p.add_argument("--allow-live-fault", action="store_true", help="Explicitly authorize two temporary failures in the running core; isolated-fault is required first")
            p.add_argument("--recovery-dir", required=True, help="New owner-only directory outside the repository; preserved for recovery")
        if command.startswith("isolated-"):
            p.add_argument("--core", required=True, help="Installed Mihomo executable")
            p.add_argument("--node", required=True, help="Exact existing node name; no renaming")
            p.add_argument("--interface", required=True, help="Verified physical default interface, e.g. en0; never assume")
            p.add_argument("--asset-base", help="Original core working directory for provider cache resolution")
    watchdog = sub.add_parser("_watchdog", help=argparse.SUPPRESS)
    watchdog.add_argument("--folder", required=True)
    watchdog.add_argument("--fd", required=True, type=int)
    watchdog.add_argument("--core-pid", type=int)
    watchdog.add_argument("--live", action="store_true")
    watchdog.add_argument("--deadline", required=True, type=float)
    return root


def main():
    os.umask(0o077)
    args = parser().parse_args()
    if args.command == "_watchdog":
        watchdog_main(args)
        return 0
    try:
        validate_outputs(args)
    except (OSError, ValueError) as exc:
        # Never write an error report to an unvalidated destination; it could
        # be the input config or a secret file the caller accidentally named.
        print(json.dumps({"status": "failed", "error_type": type(exc).__name__, "detail": str(exc) if isinstance(exc, ValueError) else "Unsafe output path"}))
        return 2
    try:
        source = load_config(args.config)
        names = names_from(source, args)
        if getattr(args, "expected_exit_ip", None):
            args.expected_exit_ip = str(ipaddress.ip_address(args.expected_exit_ip))
        if args.command.startswith("isolated-"):
            result = isolated_check(args, source, names)
        else:
            client = None if getattr(args, "offline", False) else Controller(args.socket, args.controller, args.secret_file)
            if args.command == "audit":
                config = audit_config(source, names)
                live = audit_live(client, source, names) if client else {"status": "not-tested"}
                result = {"status": aggregate([config, live]), "configuration": config, "live": live}
            elif args.command == "live-fault":
                result = live_fault_check(args, source, names, client)
            else:
                result = network_check(client, names, args.expected_exit_ip, ipv6=args.ipv6, timeout=args.timeout)
        private_write(args.report, result, replace=False)
        print(json.dumps({"status": result["status"], "report": str(Path(args.report).resolve())}, ensure_ascii=False))
        return 0 if result["status"] == "passed" else 2
    except (OSError, ValueError, RuntimeError, TypeError, KeyError) as exc:
        private_write(args.report, {"status": "failed", "error_type": type(exc).__name__, "detail": str(exc) if isinstance(exc, (ValueError, RuntimeError)) else "Local file or controller unavailable"}, replace=False)
        print(json.dumps({"status": "failed", "error_type": type(exc).__name__, "report": str(Path(args.report).resolve())}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
