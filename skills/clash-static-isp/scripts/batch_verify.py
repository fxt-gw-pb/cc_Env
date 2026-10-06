#!/usr/bin/env python3
"""Sequential isolated-node coverage of a private staged Clash policy.

Reports and stages can contain private node names. Reports must be stored outside
every Git worktree. Missing providers, untested nodes, and failures stay in the
coverage table; this command never edits subscriptions or deletes nodes.
"""
from __future__ import annotations

import argparse
from collections import Counter
import datetime
import ipaddress
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile

import yaml

HERE = Path(__file__).resolve().parent
STATUS = {"passed", "failed", "unavailable", "not-tested"}
BUILTINS = {"DIRECT", "REJECT", "REJECT-DROP", "COMPATIBLE", "PASS", "GLOBAL"}
NON_PROXY = {"direct", "reject", "reject-drop", "compatible", "dns", "pass"}


def load(path: Path):
    with path.open() as stream:
        value = json.load(stream) if path.suffix == ".json" else yaml.safe_load(stream)
    if not isinstance(value, dict):
        raise ValueError("Expected a configuration object")
    return value


def child(root: Path, value: str) -> Path:
    path = Path(value)
    path = path.resolve() if path.is_absolute() else (root / path).resolve()
    if not path.is_relative_to(root.resolve()):
        raise ValueError("A staged configuration path escapes the stage directory")
    return path


def private_json(path: Path, value):
    fd, temporary = tempfile.mkstemp(prefix="." + path.name + "-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(value, stream, ensure_ascii=False, indent=2)
            stream.write("\n")
        os.replace(temporary, path)
        path.chmod(0o600)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def report_directory(path: Path) -> Path:
    # Resolve symlinks before checking ancestry. A .git file is a worktree marker,
    # just as a .git directory is a repository marker; ignored dirs also count.
    path = path.expanduser().resolve()
    if path.exists():
        raise ValueError("--out must be a new directory")
    if any((ancestor / ".git").exists() for ancestor in (path, *path.parents)):
        raise ValueError("Reports cannot be created inside a Git worktree")
    path.mkdir(parents=True, mode=0o700)
    path.chmod(0o700)
    return path


def enumerate_nodes(stage_dir: Path, manifest: dict):
    if manifest.get("schema_version") != 1 or not isinstance(manifest.get("profiles"), list):
        raise ValueError("Unsupported stage manifest")
    rows, coverage = [], []
    seen_uids = set()
    for profile in manifest["profiles"]:
        uid = profile.get("uid")
        if not isinstance(uid, str) or not uid or uid in seen_uids or Path(uid).name != uid:
            raise ValueError("Stage profile UID is missing, duplicated, or invalid")
        seen_uids.add(uid)
        directory = child(stage_dir, uid)
        effective_path = child(stage_dir, profile.get("effective") or str(directory / "effective.yaml"))
        effective = load(effective_path)
        source = load(directory / "source.json")
        options = load(directory / "options.json")
        metadata = effective.get("x-clash-static-isp", {})
        stage = metadata.get("stage", options.get("stage", manifest.get("stage")))
        if stage not in ("split", "static-chain"):
            raise ValueError("Staged profile has no supported policy stage")
        generated_static = metadata.get("static_proxy_name")
        candidates = {}

        def add(name, origin, type_name=None, present=True):
            if not isinstance(name, str) or not name:
                raise ValueError("A node snapshot contains an invalid name")
            if name == generated_static:
                return
            row = candidates.setdefault(name, {"uid": uid, "profile": profile.get("name"), "node": name,
                "stage": stage, "config": str(effective_path), "origins": [], "status": "not-tested",
                "reason": "pending", "report": None, "present_in_effective": False})
            if origin not in row["origins"]:
                row["origins"].append(origin)
            row["present_in_effective"] |= present
            if name in BUILTINS or str(type_name or "").lower() in NON_PROXY:
                row["reason"] = "not_a_proxy_node"

        effective_names = {p.get("name") for p in effective.get("proxies", [])}
        for proxy in source.get("proxies", []):
            add(proxy.get("name"), "original-proxy", proxy.get("type"), proxy.get("name") in effective_names)
        for proxy in effective.get("proxies", []):
            add(proxy.get("name"), "effective-proxy", proxy.get("type"))
        providers = {**source.get("proxy-providers", {}), **effective.get("proxy-providers", {})}
        snapshots = options.get("provider_nodes", {})
        for provider, definition in providers.items():
            inline = definition.get("type") == "inline"
            raw = definition.get("payload", []) if inline else snapshots.get(provider)
            known = isinstance(raw, list) and bool(raw)
            coverage.append({"uid": uid, "provider": provider, "source": "inline" if inline else "snapshot" if known else "missing",
                             "known_nodes": len(raw) if isinstance(raw, list) else 0,
                             "status": "covered" if known else "not-tested"})
            if not known:
                rows.append({"uid": uid, "profile": profile.get("name"), "node": None, "provider": provider,
                    "stage": stage, "config": str(effective_path), "origins": ["provider:" + provider],
                    "status": "not-tested", "reason": "provider_snapshot_missing_or_empty", "report": None})
                continue
            for value in raw:
                name = value.get("name") if isinstance(value, dict) else value
                add(name, "provider:" + provider, value.get("type") if isinstance(value, dict) else None,
                    provider in effective.get("proxy-providers", {}))
        for row in candidates.values():
            if not row["present_in_effective"] and row["reason"] == "pending":
                row["reason"] = "original_node_missing_from_effective"
            provider_origins = [value for value in row["origins"] if value.startswith("provider:")]
            if len(provider_origins) > 1 or provider_origins and "effective-proxy" in row["origins"]:
                row["reason"] = "ambiguous_duplicate_provider_node_name"
            rows.append(row)
    return rows, coverage


def aggregate(rows):
    values = [row["status"] for row in rows]
    if not values:
        return "not-tested"
    for status in ("failed", "unavailable", "not-tested"):
        if status in values:
            return status
    return "passed"


def run(args):
    os.umask(0o077)
    stage_dir = Path(args.stage).expanduser().resolve()
    manifest = load(stage_dir / "stage.json")
    rows, coverage = enumerate_nodes(stage_dir, manifest)
    expected = str(ipaddress.ip_address(args.expected_exit_ip)) if args.expected_exit_ip else None
    if args.limit is not None and args.limit < 0:
        raise ValueError("--limit cannot be negative")
    if not args.interface or args.interface.startswith(("utun", "tun", "tap", "lo")):
        raise ValueError("Supply the verified physical egress interface")
    out = report_directory(Path(args.out))
    report = out / "summary.json"
    result = {"schema_version": 1, "started": datetime.datetime.now(datetime.timezone.utc).isoformat(),
              "stage": str(stage_dir), "scope": "sequential isolated-node tests; live client unchanged",
              "interface": args.interface, "expected_exit_ip": expected, "limit": args.limit,
              "attempted": 0, "status": "not-tested", "provider_coverage": coverage, "results": rows}

    def save():
        result["status"] = aggregate(rows)
        result["counts"] = dict(Counter(row["status"] for row in rows))
        private_json(report, result)

    save()
    try:
        for index, row in enumerate(rows):
            if row["reason"] != "pending":
                continue
            if row["stage"] == "static-chain" and expected is None:
                row["reason"] = "static_exit_ip_not_confirmed"
                continue
            if args.limit is not None and result["attempted"] >= args.limit:
                row["reason"] = "batch_limit_reached"
                continue
            node_report = out / (f"node-{index + 1:05d}.json")
            command = [sys.executable, str(HERE / "verify.py"), "isolated-node", "--config", row["config"],
                       "--core", str(args.core), "--interface", args.interface, "--node", row["node"],
                       "--report", str(node_report)]
            if manifest.get("root"):
                command += ["--asset-base", str(manifest["root"])]
            if expected:
                command += ["--expected-exit-ip", expected]
            row["report"] = str(node_report)
            row["reason"] = "verification_in_progress"
            result["attempted"] += 1
            save()
            try:
                # Child verifier owns bounded network timeouts and core cleanup.
                # Do not use a blanket subprocess timeout that could kill that
                # cleanup while leaving its isolated Mihomo process behind.
                completed = subprocess.run(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, check=False)
                if not node_report.is_file():
                    row.update(status="failed", reason="verifier_report_missing", exit_code=completed.returncode)
                else:
                    node_report.chmod(0o600)
                    child_result = load(node_report)
                    status = child_result.get("status")
                    if status not in STATUS or status == "passed" and completed.returncode != 0:
                        row.update(status="failed", reason="verifier_status_inconsistent", exit_code=completed.returncode)
                    else:
                        row.update(status=status, reason="isolated_verifier_result", exit_code=completed.returncode)
            except (OSError, ValueError, json.JSONDecodeError):
                row.update(status="failed", reason="verifier_launch_or_report_error")
            save()
    except KeyboardInterrupt:
        result["interrupted"] = True
        for row in rows:
            if row["reason"] in ("pending", "verification_in_progress"):
                row.update(status="not-tested", reason="batch_interrupted")
    finally:
        save()
    return result, report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--stage", required=True)
    parser.add_argument("--core", required=True)
    parser.add_argument("--interface", required=True, help="Actually verified physical default interface; never assume")
    parser.add_argument("--expected-exit-ip")
    parser.add_argument("--out", required=True, help="New private directory outside all Git worktrees")
    parser.add_argument("--limit", type=int, help="Maximum verifier calls; all remaining nodes stay not-tested")
    args = parser.parse_args(argv)
    try:
        result, report = run(args)
        print(json.dumps({"status": result["status"], "attempted": result["attempted"],
                          "counts": result["counts"], "report": str(report)}, ensure_ascii=False))
        return 0 if result["status"] == "passed" else 2
    except (OSError, ValueError, KeyError, TypeError, yaml.YAMLError) as exc:
        # A parser exception can quote credentials. No raw exception text/stdout
        # from child verifiers or source configuration is printed.
        print(json.dumps({"status": "failed", "error_type": type(exc).__name__,
                          "reason": "Batch inputs/output location invalid; no raw configuration printed"}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
