#!/usr/bin/env python3
"""Conservative macOS proxy/Anthropic relay audit and opt-in cleanup.

Only literal, standalone assignments and exact configuration keys are removed.
Reports never contain configuration values. Backups contain secrets and are private.
No system proxy or launchctl setting is changed. Use the skill's UI procedure for
those settings. Audit never executes shell startup files; fresh-shell does so only
when explicitly requested. Existing processes are never modified.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
from datetime import datetime, timezone

SCHEMA = "clash-hardening-audit-v1"
MANIFEST_SCHEMA = "clash-hardening-backup-v1"
PROXY_KEYS = {"http_proxy", "https_proxy", "all_proxy", "no_proxy", "socks_proxy", "ftp_proxy"}
RELAY_KEYS = {
    "ANTHROPIC_BASE_URL", "ANTHROPIC_API_BASE", "ANTHROPIC_API_BASE_URL",
    "CLAUDE_BASE_URL", "CLAUDE_CODE_BASE_URL", "CLAUDE_CODE_ROUTER_URL",
}
SHELL_FILES = (".zshrc", ".zprofile", ".zshenv", ".zlogin", ".bashrc", ".bash_profile", ".profile")
MAX_FILE_SIZE = 4 * 1024 * 1024


class Refusal(Exception):
    """A safe, value-free explanation suitable for a report."""


def relevant_key(key):
    return key.lower() in PROXY_KEYS or key in RELAY_KEYS


def now():
    return datetime.now(timezone.utc).isoformat()


def digest(data):
    return hashlib.sha256(data).hexdigest()


def inside(path, home):
    return path == home or home in path.parents


def absolute(path):
    return Path(os.path.abspath(os.fspath(path)))


def read_regular(path):
    """Reject symlinks, including parent-directory symlinks, before any edit."""
    path = absolute(path)
    if path.resolve() != path:
        raise Refusal(f"Symlink path is not eligible: {path}")
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode):
        raise Refusal(f"Not a regular file: {path}")
    if st.st_nlink != 1:
        raise Refusal(f"Hard-linked file is not eligible: {path}")
    if st.st_size > MAX_FILE_SIZE:
        raise Refusal(f"File exceeds audit size limit: {path}")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if (opened.st_ino, opened.st_dev) != (st.st_ino, st.st_dev):
            raise Refusal(f"File changed while opening: {path}")
        data = stream.read(MAX_FILE_SIZE + 1)
    if len(data) > MAX_FILE_SIZE:
        raise Refusal(f"File exceeds audit size limit: {path}")
    return data, st


def candidate(kind, path, key, line=None, **extra):
    identity = json.dumps([kind, str(path), key, line], ensure_ascii=False).encode()
    return {"id": digest(identity)[:20], "kind": kind, "key": key, **({"line": line} if line else {}), **extra}


def unquoted_syntax(line, quote=None):
    """Track quotes/continuations without evaluating shell text."""
    result = []
    escaped = False
    for c in line.rstrip("\r\n"):
        if escaped:
            escaped = False
            continue
        if c == "\\" and quote != "'":
            escaped = True
            continue
        if quote:
            if c == quote:
                quote = None
            continue
        if c in "'\"":
            quote = c
        elif c == "#":
            break
        else:
            result.append(c)
    return "".join(result), quote, escaped


def shell_candidates(path, text):
    edits, manual = [], []
    scopes, quote, continued = [], None, False
    heredocs = []
    assignment = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$")
    for number, line in enumerate(text.splitlines(keepends=True), 1):
        stripped = line.strip()
        if not stripped or (stripped.startswith("#") and quote is None):
            continue
        if heredocs:
            delimiter, strip_tabs = heredocs[0]
            body = line.rstrip("\r\n")
            if (body.lstrip("\t") if strip_tabs else body) == delimiter:
                heredocs.pop(0)
            elif re.search(r"proxy|ANTHROPIC|CLAUDE", line, re.I):
                manual.append({"line": number, "reason": "heredoc-body-not-shell-assignment"})
            continue
        prior_complex = bool(scopes or quote or continued)
        syntax, next_quote, next_continued = unquoted_syntax(line, quote)
        # This deliberately over-reports complex lines. It never executes them.
        names = set(re.findall(r"\b(?:ANTHROPIC_[A-Z_]+|CLAUDE_[A-Z_]+|[A-Za-z_]*[Pp][Rr][Oo][Xx][Yy])\b", line))
        names = sorted(name for name in names if relevant_key(name))
        match = assignment.match(line.rstrip("\r\n"))
        safe = False
        if match and relevant_key(match[1]) and not prior_complex and not next_quote and not next_continued:
            rhs = match[2]
            # No expansion, command separator, redirect, substitution or escapes.
            # Even quoted expansion is conservatively left for manual handling.
            no_dynamic = not re.search(r"[$`\\]", rhs)
            no_operators = not re.search(r"[;&|<>(){}]", syntax)
            try:
                tokens = shlex.split(line, comments=True, posix=True)
            except ValueError:
                tokens = []
            if tokens and tokens[0] == "export":
                tokens = tokens[1:]
            safe = no_dynamic and no_operators and len(tokens) == 1 and tokens[0].startswith(match[1] + "=")
            if safe:
                edits.append(candidate("shell-assignment", path, match[1], number))
        if names and not safe:
            manual.append({"line": number, "keys": names, "reason": "complex-shell-expression-or-context"})
        # Conservative lexical scope tracking. Mismatched closing words leave
        # the context blocked instead of guessing that subsequent lines are safe.
        tokens = re.findall(r"\b(?:if|fi|for|while|until|select|done|case|esac)\b|\[\[|\]\]|[{}()]", syntax)
        for token in tokens:
            if token in ("if", "for", "while", "until", "select", "case", "{", "(", "[["):
                scopes.append(token)
            else:
                allowed = {"fi": {"if"}, "done": {"for", "while", "until", "select"}, "esac": {"case"}, "}": {"{"}, ")": {"("}, "]]": {"[["}}[token]
                if scopes and scopes[-1] in allowed:
                    scopes.pop()
                elif token != ")":
                    scopes.append("unknown-context")
        # Here-document bodies can contain assignment-looking text. Treat them
        # as opaque data until each literal delimiter. Unsupported dynamic
        # delimiters block the remainder of the file instead of guessing.
        if "<<" in syntax and "<<<" not in syntax:
            matches = list(re.finditer(r"<<(-)?\s*(?:'([^']+)'|\"([^\"]+)\"|([A-Za-z_][A-Za-z0-9_]*))", line))
            if matches:
                heredocs.extend((next(v for v in m.groups()[1:] if v is not None), bool(m[1])) for m in matches)
            else:
                scopes.append("unknown-heredoc")
        quote = next_quote
        continued = next_continued or bool(re.search(r"(?:&&|\|\||\|)\s*$", syntax))
    return edits, manual


def ini_candidates(path, text, kind):
    edits, manual = [], []
    section = ""
    scoped = False
    continued = False
    quote = None
    for number, line in enumerate(text.splitlines(keepends=True), 1):
        s = line.strip()
        if not s or s.startswith(("#", ";")):
            continue
        if kind == "git" and not continued and quote is None:
            m = re.fullmatch(r'\[\s*(http|https|core)(?:\s+"(?:[^"\\]|\\.)*")?\s*\]', s, re.I)
            if s.startswith("["):
                section = m[1].lower() if m else ""
                scoped = bool(m and '"' in s)
                continued = False
                continue
        m = re.match(r"\s*([A-Za-z][A-Za-z0-9_-]*)\s*=", line)
        key = m[1].lower() if m else ""
        relevant = (kind == "npm" and key in {"proxy", "https-proxy", "noproxy"}) or (kind == "git" and ((section in {"http", "https"} and key == "proxy") or (section == "core" and key == "gitproxy")))
        _, next_quote, escaped = unquoted_syntax(line, quote)
        next_continued = escaped
        if relevant:
            safe_key = key if kind == "npm" else section + (".<url-scope>" if scoped else "") + "." + key
            if continued or next_continued or quote or next_quote:
                manual.append({"line": number, "keys": [safe_key], "reason": "continued-config-line"})
            else:
                edits.append(candidate(kind + "-key", path, safe_key, number))
        continued = next_continued
        quote = next_quote
    return edits, manual


def strict_json(data):
    def unique_pairs(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = value
        return result
    return json.loads(data, object_pairs_hook=unique_pairs)


def expand_known_path(raw, home):
    raw = raw.strip().strip("\"'")
    raw = raw.replace("${HOME}", str(home)).replace("$HOME", str(home))
    if raw == "~" or raw.startswith("~/"):
        raw = str(home) + raw[1:]
    if re.search(r"[$`\n\r]", raw):
        return None
    p = Path(raw)
    return absolute(p) if p.is_absolute() else None


def discover_references(text, home):
    sources, claude_dirs = set(), set()
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        # Only a single, literal source operand; no command chains or substitution.
        m = re.match(r"^\s*(?:source|\.)\s+(.+?)\s*$", line)
        if m:
            try:
                words = shlex.split(m[1], comments=True)
            except ValueError:
                words = []
            if len(words) == 1 and not re.search(r"[;&|<>]", words[0]):
                p = expand_known_path(words[0], home)
                if p:
                    sources.add(p)
        # Handles literal config directories inside account-switching aliases.
        for m in re.finditer(r"\bCLAUDE_CONFIG_DIR\s*=\s*(?:\"([^\"]+)\"|'([^']+)'|([^\s;'\"`]+))", line):
            p = expand_known_path(next(v for v in m.groups() if v is not None), home)
            if p:
                claude_dirs.add(p)
    return sources, claude_dirs


def run_readonly(argv, env=None):
    try:
        r = subprocess.run(argv, env=env, capture_output=True, text=True, timeout=15)
        return r.returncode, r.stdout
    except (OSError, subprocess.TimeoutExpired):
        return None, ""


def environment_report():
    return [{"key": key, "configured": bool(value)} for key, value in sorted(os.environ.items()) if relevant_key(key)]


def effective_tools():
    result = {"npm": {}, "git": {}, "launchctl": []}
    npm = shutil.which("npm")
    for key in ("proxy", "https-proxy"):
        code, value = run_readonly([npm, "config", "get", key]) if npm else (None, "")
        result["npm"][key] = {"available": code is not None, "exit_code": code, "configured": value.strip() not in ("", "null", "undefined") if code == 0 else None}
    git = shutil.which("git")
    code, value = run_readonly([git, "config", "--global", "--includes", "--get-regexp", r"^(http|https|core)\..*(proxy|gitproxy)$"]) if git else (None, "")
    result["git"] = {"available": code is not None, "exit_code": code, "proxy_entry_count": len(value.splitlines()) if code in (0, 1) else None}
    if sys.platform == "darwin" and shutil.which("launchctl"):
        for key in sorted(RELAY_KEYS | PROXY_KEYS | {k.upper() for k in PROXY_KEYS}):
            code, value = run_readonly(["launchctl", "getenv", key])
            result["launchctl"].append({"key": key, "configured": bool(value.strip()), "exit_code": code})
    return result


def build_audit(home, source_files=(), claude_dirs=(), external=True):
    home = absolute(home)
    if home.resolve() != home:
        raise Refusal("Home path must not traverse a symlink")
    paths = {home / name: "shell" for name in SHELL_FILES}
    paths.update({home / ".npmrc": "npm", home / ".gitconfig": "git", home / ".config/git/config": "git"})
    explicit_sources = {absolute(p) for p in source_files}
    found_sources = set(explicit_sources)
    dirs = {home / ".claude"} | {absolute(p) for p in claude_dirs}
    for path in list(paths):
        if paths[path] != "shell" or not path.exists():
            continue
        try:
            data, _ = read_regular(path)
            sources, found_dirs = discover_references(data.decode("utf-8"), home)
            found_sources.update(sources)
            dirs.update(found_dirs)
        except (OSError, UnicodeError, Refusal):
            pass
    for path in found_sources:
        paths.setdefault(path, "shell-source")
    for directory in dirs:
        for name in ("settings.json", "settings.local.json"):
            paths[directory / name] = "claude"
    report = {"schema": SCHEMA, "created_at": now(), "home": str(home), "options": {"source_files": sorted(map(str, explicit_sources)), "claude_dirs": sorted(map(str, map(absolute, claude_dirs)))}, "files": [], "missing_paths": [], "notes": ["Values, tokens, credentials and config contents are omitted.", "Complex shell expressions require manual exact edits.", "System proxy and launchctl settings are audit-only; existing processes are unchanged."]}
    for path, kind in sorted(paths.items(), key=lambda x: str(x[0])):
        if not path.exists() and not path.is_symlink():
            report["missing_paths"].append(str(path))
            continue
        entry = {"path": str(path), "kind": kind, "candidates": [], "manual": []}
        try:
            data, st = read_regular(path)
            text = data.decode("utf-8")
            entry.update(sha256=digest(data), mode=stat.S_IMODE(st.st_mode))
            if kind in ("shell", "shell-source"):
                entry["candidates"], entry["manual"] = shell_candidates(path, text)
            elif kind in ("npm", "git"):
                entry["candidates"], entry["manual"] = ini_candidates(path, text, kind)
                if kind == "git" and re.search(r"^\s*\[include(?:If)?\b", text, re.I | re.M):
                    entry["manual"].append({"reason": "git-include-present-review-effective-global-config"})
            elif kind == "claude":
                doc = strict_json(text)
                env = doc.get("env", {}) if isinstance(doc, dict) else None
                if not isinstance(env, dict):
                    raise Refusal("Claude env is not an object")
                entry["env_keys"] = sorted(env)
                entry["candidates"] = [candidate("claude-env-key", path, key) for key in sorted(env) if relevant_key(key)]
            if not inside(path, home):
                entry["manual"].extend({"keys": [c["key"]], **({"line": c["line"]} if "line" in c else {}), "reason": "outside-requested-home"} for c in entry["candidates"])
                entry["candidates"] = []
        except (OSError, UnicodeError, ValueError, Refusal) as exc:
            entry["error"] = type(exc).__name__
            entry["candidates"] = []
        report["files"].append(entry)
    actual_home = absolute(Path.home()) == home
    report["process_environment"] = environment_report() if external and actual_home else []
    report["effective_tools"] = effective_tools() if external and actual_home else {"skipped": "Synthetic home or file-only audit; host tools/environment not queried"}
    report["candidate_count"] = sum(len(f["candidates"]) for f in report["files"])
    return report


def encode_json(data):
    return (json.dumps(data, ensure_ascii=False, indent=2) + "\n").encode()


def private_json(path, obj):
    path = absolute(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.parent.resolve() != path.parent or path.is_symlink():
        raise Refusal("Refusing symlink report/manifest destination")
    fd, tmp = tempfile.mkstemp(prefix=".hardening-", dir=path.parent)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(encode_json(obj))
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def new_report(path, obj):
    if path.exists() or path.is_symlink():
        raise Refusal("Report destination already exists; choose a new output path")
    private_json(path, obj)


def atomic_change(path, expected_hash, data, mode):
    existing, st = read_regular(path)
    if digest(existing) != expected_hash:
        raise Refusal(f"Concurrent modification detected: {path}")
    fd, tmp = tempfile.mkstemp(prefix=".hardening-", dir=path.parent)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        current, cur_st = read_regular(path)
        if digest(current) != expected_hash or (cur_st.st_ino, cur_st.st_dev, cur_st.st_mode) != (st.st_ino, st.st_dev, st.st_mode):
            raise Refusal(f"Concurrent modification detected: {path}")
        os.replace(tmp, path)
        dir_fd = os.open(path.parent, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


def replacement(data, entry):
    if entry["kind"] == "claude":
        doc = strict_json(data.decode("utf-8"))
        for item in entry["candidates"]:
            del doc["env"][item["key"]]
        return encode_json(doc)
    lines = data.decode("utf-8").splitlines(keepends=True)
    remove = {c["line"] for c in entry["candidates"]}
    return "".join(line for n, line in enumerate(lines, 1) if n not in remove).encode("utf-8")


def clean(home, report_path, backup_dir, apply=False):
    if not apply:
        raise Refusal("clean requires explicit --apply; run audit and review its candidates first")
    home, backup_dir = absolute(home), absolute(backup_dir)
    report = strict_json(read_regular(absolute(report_path))[0])
    if report.get("schema") != SCHEMA or report.get("home") != str(home):
        raise Refusal("Report schema/home does not match")
    options = report.get("options", {})
    fresh = build_audit(home, options.get("source_files", ()), options.get("claude_dirs", ()), external=False)
    current = {f["path"]: f for f in fresh["files"]}
    plan = []
    seen = set()
    for entry in report["files"]:
        if not entry.get("candidates"):
            continue
        path = absolute(entry["path"])
        if str(path) in seen or not inside(path, home):
            raise Refusal("Duplicate or out-of-home cleanup target")
        seen.add(str(path))
        if current.get(str(path)) != entry:
            raise Refusal(f"Audit is stale or changed; rerun audit: {path}")
        data, st = read_regular(path)
        if digest(data) != entry["sha256"]:
            raise Refusal(f"Concurrent modification detected: {path}")
        new = replacement(data, entry)
        if new != data:
            plan.append((path, data, new, stat.S_IMODE(st.st_mode), entry))
    if not plan:
        return {"changed_files": 0, "backup": None}
    if backup_dir.exists() or backup_dir.is_symlink():
        raise Refusal("Backup destination must not already exist")
    if backup_dir.parent.resolve() != backup_dir.parent:
        raise Refusal("Backup parent must not traverse a symlink")
    backup_dir.mkdir(mode=0o700, parents=False)
    os.chmod(backup_dir, 0o700)
    manifest = {"schema": MANIFEST_SCHEMA, "created_at": now(), "home": str(home), "state": "backed-up-not-yet-applied", "files": []}
    # Finish and fsync every full-file backup before changing any user file.
    for index, (path, old, new, mode, entry) in enumerate(plan):
        name = f"{index:03d}-{digest(str(path).encode())[:16]}.original"
        fd = os.open(backup_dir / name, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(old)
            f.flush()
            os.fsync(f.fileno())
        manifest["files"].append({"path": str(path), "backup_file": name, "before_sha256": digest(old), "after_sha256": digest(new), "mode": mode, "candidate_ids": [c["id"] for c in entry["candidates"]], "applied": False})
    private_json(backup_dir / "manifest.json", manifest)
    # Whole-plan preflight avoids predictable partial application.
    for path, old, _, _, _ in plan:
        if digest(read_regular(path)[0]) != digest(old):
            raise Refusal(f"Concurrent modification detected before apply: {path}")
    try:
        for item, (path, old, new, mode, _) in zip(manifest["files"], plan):
            atomic_change(path, digest(old), new, mode)
            item["applied"] = True
            private_json(backup_dir / "manifest.json", manifest)
        manifest["state"] = "applied"
        private_json(backup_dir / "manifest.json", manifest)
    except Exception:
        manifest["state"] = "incomplete-review-before-restore"
        private_json(backup_dir / "manifest.json", manifest)
        raise
    return {"changed_files": len(plan), "backup": str(backup_dir), "manifest": str(backup_dir / "manifest.json"), "existing_processes_changed": False}


def restore(backup_dir, apply=False):
    if not apply:
        raise Refusal("restore requires explicit --apply")
    backup_dir = absolute(backup_dir)
    manifest_path = backup_dir / "manifest.json"
    manifest = strict_json(read_regular(manifest_path)[0])
    if manifest.get("schema") != MANIFEST_SCHEMA:
        raise Refusal("Unsupported backup manifest")
    home = absolute(manifest["home"])
    plan, seen = [], set()
    for entry in manifest["files"]:
        path, name = absolute(entry["path"]), entry["backup_file"]
        if not inside(path, home) or path in seen or Path(name).name != name:
            raise Refusal("Invalid target or backup path in manifest")
        seen.add(path)
        original, _ = read_regular(backup_dir / name)
        current, _ = read_regular(path)
        if digest(original) != entry["before_sha256"]:
            raise Refusal(f"Backup integrity check failed: {path}")
        if digest(current) == entry["before_sha256"]:
            continue
        if digest(current) != entry["after_sha256"]:
            raise Refusal(f"Restore conflict: file changed after cleanup: {path}")
        plan.append((path, original, entry))
    for path, original, entry in plan:
        atomic_change(path, entry["after_sha256"], original, entry["mode"])
    manifest["state"] = "restored"
    manifest["restored_at"] = now()
    private_json(manifest_path, manifest)
    return {"restored_files": len(plan), "existing_processes_changed": False}


def fresh_shell(home, shell=None):
    home = absolute(home)
    shell = shell or shutil.which("zsh")
    if not shell:
        raise Refusal("zsh is not installed")
    env = os.environ.copy()
    removed = sorted(key for key in env if relevant_key(key))
    for key in removed:
        del env[key]
    env["HOME"] = str(home)
    env["ZDOTDIR"] = str(home)
    code, output = run_readonly([shell, "-l", "-i", "-c", "/usr/bin/env"], env)
    keys = sorted({line.split("=", 1)[0] for line in output.splitlines() if "=" in line and relevant_key(line.split("=", 1)[0])})
    return {"created_at": now(), "home": str(home), "exit_code": code, "inherited_keys_removed_for_test": removed, "proxy_or_relay_keys_in_new_shell": keys, "passed": code == 0 and not keys, "existing_processes_changed": False, "note": "Explicitly executes the requested home's zsh startup files. Existing shells and parent app environments are unchanged."}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("audit", help="Read-only redacted audit")
    p.add_argument("--home", type=Path, default=Path.home())
    p.add_argument("--out", type=Path, required=True)
    p.add_argument("--source-file", action="append", type=Path, default=[])
    p.add_argument("--claude-dir", action="append", type=Path, default=[])
    p.add_argument("--files-only", action="store_true")
    p = sub.add_parser("clean", help="Apply only reviewed safe candidates")
    p.add_argument("--home", type=Path, default=Path.home())
    p.add_argument("--report", type=Path, required=True)
    p.add_argument("--backup", type=Path, required=True)
    p.add_argument("--apply", action="store_true")
    p = sub.add_parser("restore", help="Restore full backups, refusing later changes")
    p.add_argument("--backup", type=Path, required=True)
    p.add_argument("--apply", action="store_true")
    p = sub.add_parser("fresh-shell", help="Explicitly run fresh login/interactive zsh with inherited proxy/relay variables removed")
    p.add_argument("--home", type=Path, default=Path.home())
    p.add_argument("--out", type=Path, required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "audit":
            report = build_audit(args.home, args.source_file, args.claude_dir, not args.files_only)
            new_report(args.out, report)
            result = {"report": str(absolute(args.out)), "candidate_count": report["candidate_count"], "mode": "read-only"}
        elif args.command == "clean":
            result = clean(args.home, args.report, args.backup, args.apply)
        elif args.command == "restore":
            result = restore(args.backup, args.apply)
        else:
            result = fresh_shell(args.home)
            new_report(args.out, result)
        print(json.dumps(result, ensure_ascii=False))
        return 0
    except (Refusal, OSError, ValueError, KeyError, TypeError) as exc:
        # Never render arbitrary parsing/command errors that might quote secrets.
        message = str(exc) if isinstance(exc, Refusal) else type(exc).__name__
        print(json.dumps({"error": message, "action": "stopped; review report/backups before retrying"}, ensure_ascii=False), file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
