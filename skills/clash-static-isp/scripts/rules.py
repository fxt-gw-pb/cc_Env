#!/usr/bin/env python3
"""Fetch commit-pinned public rule sources into a private cache and build rules.json.

No downloaded rule data is distributed with the skill. Existing locks are immutable
unless --refresh-lock is explicitly requested; --offline performs no network I/O.
"""
from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import tempfile
import urllib.parse
import urllib.request

import yaml

SOURCES = {
    "allowlist": {"repo": "pluwen/china-domain-allowlist", "ref": "main", "path": "allow-list.sorl"},
    "cn": {"repo": "MetaCubeX/meta-rules-dat", "ref": "meta", "path": "geo/geosite/cn.list"},
    "non_cn": {"repo": "MetaCubeX/meta-rules-dat", "ref": "meta", "path": "geo/geosite/geolocation-!cn.list"},
    "cncidr": {"repo": "Loyalsoldier/clash-rules", "ref": "release", "path": "cncidr.txt"},
}
MAX_BYTES = 32 * 1024 * 1024


def private_write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix="." + path.name + "-", dir=path.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)
    path.chmod(0o600)


def download(url: str) -> bytes:
    request = urllib.request.Request(url, headers={"User-Agent": "clash-static-isp-rule-builder/1"})
    with urllib.request.urlopen(request, timeout=25) as response:
        data = response.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("Rule source exceeds download size limit")
    return data


def resolve_sources() -> dict:
    commits = {}
    entries = {}
    for name, source in SOURCES.items():
        key = (source["repo"], source["ref"])
        if key not in commits:
            endpoint = "https://api.github.com/repos/" + source["repo"] + "/commits/" + urllib.parse.quote(source["ref"], safe="")
            commit = json.loads(download(endpoint))["sha"]
            if not re.fullmatch(r"[0-9a-f]{40}", commit):
                raise ValueError("GitHub did not return a full immutable commit")
            commits[key] = commit
        entries[name] = {**source, "commit": commits[key]}
    return entries


def validate_lock(lock: dict) -> dict:
    if lock.get("schema_version") != 1 or set(lock.get("sources", {})) != set(SOURCES):
        raise ValueError("Unsupported source lock schema")
    for name, item in lock["sources"].items():
        if any(item.get(k) != SOURCES[name][k] for k in ["repo", "path"]):
            raise ValueError("Source lock contains an unexpected repository or path")
        if not re.fullmatch(r"[0-9a-f]{40}", item.get("commit", "")):
            raise ValueError("Source lock is missing a full Git commit")
        if not re.fullmatch(r"[0-9a-f]{64}", item.get("sha256", "")):
            raise ValueError("Source lock is missing a SHA256")
    return lock["sources"]


def load_sources(cache: Path, lock_path: Path, *, offline: bool = False, refresh: bool = False) -> tuple[dict, dict]:
    if offline and refresh:
        raise ValueError("--offline and --refresh-lock cannot be combined")
    new_lock = refresh or not lock_path.exists()
    if new_lock:
        if offline:
            raise ValueError("Offline fetch requires an existing source lock")
        entries = resolve_sources()
    else:
        entries = validate_lock(json.loads(lock_path.read_text()))
    contents = {}
    for name, item in entries.items():
        cached = cache / (name + "-" + item["commit"] + ".txt")
        if cached.exists():
            data = cached.read_bytes()
        elif offline:
            raise ValueError("Offline source cache is incomplete: " + name)
        else:
            url = "https://raw.githubusercontent.com/" + item["repo"] + "/" + item["commit"] + "/" + urllib.parse.quote(item["path"], safe="/")
            data = download(url)
            if "sha256" in item and hashlib.sha256(data).hexdigest() != item["sha256"]:
                raise ValueError("Downloaded source SHA256 mismatch: " + name)
            private_write(cached, data)
        actual = hashlib.sha256(data).hexdigest()
        if "sha256" in item and actual != item["sha256"]:
            raise ValueError("Cached source SHA256 mismatch: " + name)
        item["sha256"] = actual
        contents[name] = data.decode("utf-8-sig")
    lock = {"schema_version": 1, "sources": entries}
    if new_lock:
        private_write(lock_path, json.dumps(lock, ensure_ascii=False, indent=2).encode())
    return contents, lock


def domain(value: str) -> str:
    value = value.rstrip(".").lower().encode("idna").decode("ascii")
    if not value or not re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*", value):
        raise ValueError("Unsupported domain syntax")
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return value
    raise ValueError("An IP literal is not a domain rule")


def parents(value: str):
    labels = value.split(".")
    return (".".join(labels[index:]) for index in range(len(labels)))


def matches(value: str, suffix: set, exact=()) -> bool:
    return value in exact or any(parent in suffix for parent in parents(value))


def classification(text: str) -> tuple[set, set]:
    suffix, exact = set(), set()
    for raw in text.splitlines():
        value = raw.strip()
        if not value or value.startswith("#"):
            continue
        if value.startswith("+."):
            suffix.add(domain(value[2:]))
        else:
            exact.add(domain(value))
    return suffix, exact


def build_rules(contents: dict, provenance: dict | None = None) -> dict:
    cn_s, cn_e = classification(contents["cn"])
    non_s, non_e = classification(contents["non_cn"])
    included_s, included_e = set(), set()
    omitted = 0
    for raw in contents["allowlist"].splitlines():
        value = raw.strip().lower()
        if not value or value.startswith((";", "#", "[")):
            continue
        try:
            if value.startswith("*.") and "*" not in value[2:]:
                candidate = domain(value[2:])
                if matches(candidate, cn_s):
                    included_s.add(candidate)
                else:
                    descendants = {x for x in cn_s if x.endswith("." + candidate)}
                    exact = {x for x in cn_e if x == candidate or x.endswith("." + candidate)}
                    included_s.update(descendants)
                    included_e.update(exact)
                    if not descendants and not exact:
                        omitted += 1
            elif "*" not in value:
                candidate = domain(value)
                if matches(candidate, cn_s, cn_e):
                    included_e.add(candidate)
                else:
                    omitted += 1
            else:
                omitted += 1
        except (ValueError, UnicodeError):
            omitted += 1
    included_s = {x for x in included_s if not matches(x, non_s)}
    included_e = {x for x in included_e if not matches(x, non_s, non_e)}
    included_s = {x for x in included_s if not any(p in included_s for p in list(parents(x))[1:])}
    included_e = {x for x in included_e if not matches(x, included_s)}
    exception_s = {x for x in non_s if matches(x, included_s, included_e)}
    exception_e = {x for x in non_e if matches(x, included_s, included_e) and not matches(x, exception_s)}
    # Forced overseas domains remain exceptions even if a source later misclassifies them.
    exception_s.add("claude.ai")
    cidr_source = yaml.safe_load(contents["cncidr"])
    if not isinstance(cidr_source, dict) or not isinstance(cidr_source.get("payload"), list):
        raise ValueError("cncidr must contain a YAML payload list")
    networks = sorted({str(ipaddress.ip_network(value, strict=True)) for value in cidr_source["payload"]})
    domestic = sorted(["+." + x for x in included_s] + list(included_e))
    if not domestic or not networks:
        raise ValueError("Rule sources produced an empty domestic domain or IP set")
    return {"schema_version": 1, "domestic_domains": domestic,
            "overseas_exceptions": sorted(["+." + x for x in exception_s] + list(exception_e)),
            "cncidr": networks, "provenance": provenance or {},
            "audit": {"method": "pluwen intersect MetaCubeX cn, subtract non-cn; unclassified domains use proxy",
                      "omitted_allowlist_patterns": omitted}}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    fetch = sub.add_parser("fetch")
    fetch.add_argument("--cache", required=True, type=Path)
    fetch.add_argument("--lock", required=True, type=Path)
    fetch.add_argument("--output", required=True, type=Path)
    fetch.add_argument("--offline", action="store_true")
    fetch.add_argument("--refresh-lock", action="store_true")
    args = parser.parse_args(argv)
    os.umask(0o077)
    contents, lock = load_sources(args.cache, args.lock, offline=args.offline, refresh=args.refresh_lock)
    result = build_rules(contents, lock)
    private_write(args.output, json.dumps(result, ensure_ascii=False, indent=2).encode())
    print(json.dumps({"output": str(args.output), "domains": len(result["domestic_domains"]),
                      "exceptions": len(result["overseas_exceptions"]), "cidrs": len(result["cncidr"])}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
