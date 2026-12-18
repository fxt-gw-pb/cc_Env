#!/usr/bin/env python3
"""Compare one node's exact DNS policy in three fresh, isolated cores.

This helper never connects to the live controller or installs a repair. A
baseline / replacement / baseline-again sequence tests a hypothesis; transient
recovery, HTTP authorization responses, or incomplete evidence are inconclusive.
"""
from __future__ import annotations

import copy
import ipaddress
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import tempfile
import time
from urllib.parse import parse_qsl, urlsplit, urlunsplit

import verify


class DiagnosticInputError(ValueError):
    """Messages are fixed guidance only, never input values or config excerpts."""


def private_input(path):
    value = Path(path)
    if value.is_symlink() or not value.is_file() or value.stat().st_mode & 0o077:
        raise DiagnosticInputError("Input must be an owner-only regular file, not a symlink")
    return value


def read_resolvers(path):
    try:
        values = json.loads(private_input(path).read_text())
    except json.JSONDecodeError:
        raise DiagnosticInputError("Replacement resolvers must be a private JSON array; contents omitted") from None
    if not isinstance(values, list) or not values or len(values) > 8:
        raise DiagnosticInputError("Provide between one and eight encrypted resolver URLs")
    normalized = []
    for value in values:
        if not isinstance(value, str) or any(c.isspace() for c in value):
            raise DiagnosticInputError("Invalid replacement resolver; contents omitted")
        try:
            parsed = urlsplit(value)
            parameters = {key.lower().replace("_", "-") for key, _ in parse_qsl(parsed.query, keep_blank_values=True)}
            valid = (parsed.scheme in ("https", "tls") and parsed.hostname and not parsed.username
                     and not parsed.password and parsed.fragment in ("", "DIRECT") and parsed.port != 0
                     and not (parameters & {"skip-cert-verify", "insecure", "allow-insecure", "h3", "prefer-h3"}))
        except ValueError:
            valid = False
        if not valid:
            raise DiagnosticInputError("Use HTTPS/TLS with no fragment or #DIRECT; URL credentials, other routes, TLS bypass, and H3 options are unsupported")
        # Preserve private query parameters byte-for-byte; normalize only the
        # transport scheme and explicit direct routing for this node's DNS.
        normalized.append(urlunsplit((parsed.scheme, parsed.netloc, parsed.path, parsed.query, "DIRECT")))
    return normalized


def scope_guard(source, names, node):
    dns = source.get("dns", {})
    if dns.get("enable") is not True:
        raise DiagnosticInputError("DNS must already be enabled; disabling DNS invalidates the comparison")
    if str(source.get("mode", "")).lower() != "rule":
        raise DiagnosticInputError("Use a rule-mode effective configuration")
    proxies = {p["name"]: p for p in source.get("proxies", [])}
    groups = {g["name"]: g for g in source.get("proxy-groups", [])}
    up, out, static = (names[k] for k in ("upstream_group", "exit_group", "static_proxy_name"))
    candidates = (verify.first_hop_nodes(source, up) if verify.automatic_group(source, up)
                  else groups.get(up, {}).get("proxies", []) if groups.get(up, {}).get("type") == "select" else [])
    if (node not in proxies or up not in groups or out not in groups or static not in proxies
            or node not in candidates
            or groups[out].get("type") != "select" or groups[out].get("proxies") != [static]
            or proxies[static].get("type") not in ("socks5", "http")
            or proxies[static].get("dialer-proxy") != up):
        raise DiagnosticInputError("Cannot verify this materialized node/static-chain scope; provide exact group overrides or a supported effective snapshot")
    if verify.graph_cycles(source) or verify.unsafe_dependencies(source):
        raise DiagnosticInputError("Unsafe or cyclic chain dependencies; no comparison started")
    # Another selector in the chosen node's dependency path would need its
    # actual saved choice. Do not silently test its first/default member.
    cursor, seen = node, set()
    while cursor in proxies and cursor not in seen:
        seen.add(cursor)
        cursor = proxies[cursor].get("dialer-proxy")
        if cursor in groups:
            raise DiagnosticInputError("Selected node has an additional selector dependency; its exact choice is not available to this helper")
    host = proxies[node].get("server")
    if not isinstance(host, str) or not re.fullmatch(r"[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*\.?", host):
        raise DiagnosticInputError("Selected node does not have a supported DNS hostname")
    try:
        ipaddress.ip_address(host.rstrip("."))
    except ValueError:
        pass
    else:
        raise DiagnosticInputError("Selected node uses an IP literal; there is no node-host DNS policy to compare")
    if any(source.get(key) for key in ("ss-config", "vmess-config", "tuic-server")):
        raise DiagnosticInputError("Additional server listeners are unsupported in this isolated diagnostic")
    if source.get("ntp", {}).get("enable") and source["ntp"].get("write-to-system"):
        raise DiagnosticInputError("Disable clock-writing in a separately reviewed diagnostic snapshot first")
    if not isinstance(dns.get("proxy-server-nameserver-policy", {}), dict):
        raise DiagnosticInputError("Unsupported node DNS policy format")
    return host


def normalize_node_policy(policy, host):
    """Extract only a literal target from comma lists, equally for A/B/A.

    An ambiguous original value is not a safe baseline. Never guess which
    expanded key the core used, or split geosite/rule-set group expressions.
    """
    result, originals = {}, []
    canonical = host.rstrip(".").lower()
    for key, value in policy.items():
        if not isinstance(key, str):
            raise DiagnosticInputError("Unsupported non-text node DNS policy key")
        output_key = key
        if not key.strip().lower().startswith(("geosite:", "rule-set:")):
            parts = [part.strip() for part in key.split(",")]
            matches = [part.rstrip(".").lower() == canonical for part in parts]
            if any(matches):
                originals.append(value)
                remaining = [part for part, matched in zip(parts, matches) if not matched]
                if not remaining:
                    continue
                output_key = ",".join(remaining)
        if output_key in result and result[output_key] != value:
            raise DiagnosticInputError("Node DNS normalization would conflict with another host policy; comparison stopped")
        result[output_key] = copy.deepcopy(value)
    if originals:
        if any(value != originals[0] for value in originals[1:]):
            raise DiagnosticInputError("Ambiguous original node DNS values across exact/comma keys; comparison stopped")
        result[host] = copy.deepcopy(originals[0])
    return result


def prepare(source, folder, args, names, replacement=None):
    host = scope_guard(source, names, args.node)
    normalized = copy.deepcopy(source)
    if "proxy-server-nameserver-policy" in normalized["dns"]:
        normalized["dns"]["proxy-server-nameserver-policy"] = normalize_node_policy(normalized["dns"]["proxy-server-nameserver-policy"], host)
    result = verify.isolated_config(normalized, folder, args.interface, args.asset_base or Path(args.config).parent)
    # Compare one exact node: automatic selection must not answer for it.
    verify.pin_upstream(result, names["upstream_group"])
    if replacement is not None:
        result["dns"].setdefault("proxy-server-nameserver-policy", {})[host] = copy.deepcopy(replacement)
    # Assertions document the experiment's controlled variables. Only the
    # private listener and one exact policy may differ from normalized DNS.
    # The identical literal/comma normalization applies to all three runs.
    expected_dns = copy.deepcopy(normalized["dns"])
    expected_dns["listen"] = "127.0.0.1:0"
    if replacement is not None:
        expected_dns.setdefault("proxy-server-nameserver-policy", {})[host] = copy.deepcopy(replacement)
    if result["dns"] != expected_dns or result.get("ipv6") != source.get("ipv6") or result.get("proxies") != source.get("proxies"):
        raise DiagnosticInputError("Isolation changed DNS, IPv6, or original node definitions unexpectedly")
    if result["tun"].get("enable") or result["allow-lan"] or result["bind-address"] != "127.0.0.1":
        raise DiagnosticInputError("Isolation safety checks failed")
    result["log-level"] = "debug"
    return result, host


def node_evidence(log_text, host, network):
    answers, failures = set(), []
    exact = r"(?<![A-Za-z0-9_.-])" + re.escape(host.rstrip(".")) + r"\.?(?![A-Za-z0-9_.-])"
    for line in log_text.splitlines():
        if not re.search(exact, line, re.I):
            continue
        if "[DNS]" in line:
            match = re.search(r"-->\s*\[([^]]*)\]", line)
            if match:
                for word in re.split(r"[\s,]+", match.group(1)):
                    try:
                        answers.add(str(ipaddress.ip_address(word.strip("\"'"))))
                    except ValueError:
                        pass
        for row in network.get("results", []):
            port = row.get("local_port")
            if row.get("name") not in ("exit", "claude") or not port:
                continue
            request = re.search(r":" + str(port) + r"\s+-->\s+" + re.escape(row["host"]) + r":\d+\s+(.*)", line)
            if not request:
                continue
            error = request.group(1)
            # Authentication/TLS failures have other causes; a node name in
            # such an error cannot be counted as evidence of a DNS repair.
            if re.search(r"\b(?:auth(?:entication)?|password|certificate|x509|handshake)\b|\b(?:tls|ssl)\s*:", error, re.I):
                continue
            endpoint_error = re.search(exact + r":\d+\s+(?:connect|dial)\s+(?:error|failed|timeout)\b", error, re.I)
            lookup_error = (re.search(r"\b(?:lookup|resolve|resolving)\s+" + exact, error, re.I)
                            or re.search(exact + r"\s+(?:lookup|resolve)\s+(?:error|failed)\b", error, re.I))
            error_marker = re.search(r"\b(?:error|failed|timeout|nxdomain)\b|no such host|couldn't resolve", error, re.I)
            if endpoint_error or (lookup_error and error_marker):
                failures.append(row["name"])
    return {"candidate_node_ips": sorted(answers), "correlated_first_hop_failures": sorted(set(failures))}


def run_variant(source, args, names, label, replacement=None):
    row = {"variant": label, "status": "unavailable"}
    with tempfile.TemporaryDirectory(prefix="csi-dns-", dir="/tmp") as temporary:
        folder = Path(temporary)
        config, host = prepare(source, folder, args, names, replacement)
        verify.private_write(folder / "config.json", config)
        core = None
        try:
            with (folder / "core.log").open("w") as log:
                os.chmod(folder / "core.log", 0o600)
                core = subprocess.Popen([args.core, "-d", str(folder), "-f", str(folder / "config.json")],
                                        stdout=log, stderr=subprocess.STDOUT, env=verify.clean_env())
                client = verify.Controller(unix=config["external-controller-unix"], timeout=3)
                deadline = time.monotonic() + 15
                while True:
                    if core.poll() is not None or time.monotonic() >= deadline:
                        raise RuntimeError("Isolated core did not become ready")
                    try:
                        client.request("GET", "/version")
                        break
                    except OSError:
                        time.sleep(0.1)
                verify.select_nodes(client, {names["upstream_group"]: args.node, names["exit_group"]: names["static_proxy_name"]})
                row["network"] = verify.network_check(client, names, args.expected_exit_ip,
                                                      "http://127.0.0.1:" + str(config["mixed-port"]), timeout=args.timeout)
                row["status"] = row["network"]["status"]
        except (OSError, RuntimeError, ValueError, KeyError, TypeError, subprocess.TimeoutExpired) as exc:
            row["error_type"] = type(exc).__name__  # No raw config/credential-bearing errors.
        finally:
            if core is not None and core.poll() is None:
                core.terminate()
                try:
                    core.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    core.kill()
                    core.wait(timeout=5)
            row["core_stopped"] = core is None or core.poll() is not None
            row["node_dns"] = node_evidence((folder / "core.log").read_text(errors="replace") if (folder / "core.log").exists() else "", host, row.get("network", {}))
    row["temporary_files_removed"] = not folder.exists()
    return row


def failure_observed(row):
    values = {v["name"]: v for v in row.get("network", {}).get("results", [])}
    failures = row.get("node_dns", {}).get("correlated_first_hop_failures", [])
    return (values.get("domestic", {}).get("status") == "passed"
            and all(values.get(name, {}).get("http_code") == "000"
                    and values[name].get("exit_code") not in (0, None)
                    and name in failures for name in ("exit", "claude")))


def conclude(rows):
    if len(rows) != 3 or not all(r.get("core_stopped") and r.get("temporary_files_removed") for r in rows):
        return {"status": "unavailable", "finding": "incomplete-comparison"}
    if failure_observed(rows[0]) and rows[1]["status"] == "passed" and failure_observed(rows[2]):
        return {"status": "passed", "finding": "exact-node-dns-change-reproduced",
                "meaning": "A/B/A supports this exact replacement for this node in isolation; no live repair or general DNS correctness is claimed"}
    if rows[0]["status"] == rows[1]["status"] == rows[2]["status"] == "passed":
        return {"status": "not-tested", "finding": "failure-not-reproduced"}
    return {"status": "not-tested", "finding": "inconclusive",
            "meaning": "Baseline recovery, HTTP authorization errors, wrong exits, startup errors, or missing correlated evidence cannot establish DNS causality"}


def parser():
    root = verify.SafeArgumentParser(description=__doc__)
    sub = root.add_subparsers(dest="command", required=True)
    p = sub.add_parser("compare")
    for flag in ("config", "core", "node", "interface", "replacement-resolvers", "expected-exit-ip", "report"):
        p.add_argument("--" + flag, required=True)
    p.add_argument("--asset-base")
    p.add_argument("--upstream-group")
    p.add_argument("--exit-group")
    p.add_argument("--static-proxy", dest="static_proxy_name")
    p.add_argument("--timeout", type=int, default=15)
    return root


def main():
    os.umask(0o077)
    args = parser().parse_args()
    try:
        report = verify.private_destination(args.report)
        if report in (Path(args.config).resolve(), Path(args.replacement_resolvers).resolve()):
            raise DiagnosticInputError("Report cannot overwrite an input")
    except (OSError, ValueError):
        print(json.dumps({"status": "failed", "reason": "report must be a new private path outside Git, distinct from inputs"}))
        return 2
    try:
        if not 1 <= args.timeout <= 60 or not Path(args.core).is_file() or not os.access(args.core, os.X_OK):
            raise DiagnosticInputError("Use an installed executable core and a timeout from 1 to 60 seconds")
        if args.interface not in {name for _, name in socket.if_nameindex()} or args.interface.startswith(("utun", "tun", "tap", "lo")):
            raise DiagnosticInputError("Supply the verified physical egress interface")
        args.expected_exit_ip = str(ipaddress.ip_address(args.expected_exit_ip))
        source = verify.load_config(private_input(args.config))
        replacements = read_resolvers(args.replacement_resolvers)
        names = verify.names_from(source, args)
        host = scope_guard(source, names, args.node)
        rows = [run_variant(source, args, names, label, replacement) for label, replacement in
                (("baseline", None), ("replacement", replacements), ("baseline-again", None))]
        result = {**conclude(rows), "scope": "three isolated cores; live configuration untouched",
                  "exact_node_hostname": host, "dns_enabled_throughout": True,
                  "global_ipv6_unchanged": source.get("ipv6"), "dns_ipv6_unchanged": source["dns"].get("ipv6"),
                  "variants": rows, "live_validation": {"status": "not-tested"}}
    except (OSError, ValueError, RuntimeError, KeyError, TypeError) as exc:
        result = {"status": "unavailable", "finding": "comparison-not-run-or-incomplete", "error_type": type(exc).__name__,
                  "reason": str(exc) if isinstance(exc, DiagnosticInputError) else "Input parsing, scope validation, or isolated execution was unavailable; contents omitted"}
    verify.private_write(report, result, replace=False)
    print(json.dumps({"status": result["status"], "finding": result["finding"], "report": str(report)}))
    return 0 if result["status"] == "passed" else 2


if __name__ == "__main__":
    raise SystemExit(main())
