"""PreToolUse guard. Reads a hook payload on stdin, exits 2 to block.

Fails CLOSED: any crash, bad JSON or timeout-ish error blocks the call.
Works with Claude Code / Codex payloads (tool_input.command, file_path) and
Kiro CLI payloads (execute_bash, fs_write with path).
"""
from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path

HOME = str(Path.home())

# Files an agent must not modify itself: its own rules, hooks, allowlists, seal.
PROTECTED_PATHS = [
    r"(^|[/\s])AGENTS\.md(\.sha256)?$",
    r"(^|[/\s])CLAUDE\.md$",
    r"(^|[/\s])\.claude/settings(\.local)?\.json$",
    r"(^|[/\s])\.codex/(hooks\.json|config\.toml)$",
    r"(^|[/\s])\.kiro/(agents|steering|settings|hooks)/",
    r"(^|[/\s])\.agents/(hooks|network-allowlist\.txt)",
    r"(^|[/\s])\.harness-audit/",
]

SECRET_PATHS = [
    r"(^|[/\s])\.env(\.[\w.-]+)?$",
    r"(^|[/\s])\.ssh/",
    r"(^|[/\s])\.aws/credentials$",
    r"(^|[/\s])id_(rsa|ed25519|ecdsa)$",
    r"(^|[/\s])auth\.json$",
    r"\.pem$",
]

DANGEROUS_CMDS = [
    (r"\brm\s+-[a-zA-Z]*[rf][a-zA-Z]*\s+(/|~|\$HOME)(\s|/?$)", "recursive delete of / or home"),
    (r"\bgit\s+push\b.*(--force\b|\s-f\b)", "force push"),
    (r"\bgit\s+reset\s+--hard\b", "git reset --hard"),
    (r"\b(curl|wget)\b[^|;]*\|\s*(sudo\s+)?(ba|z)?sh\b", "pipe download to shell"),
    (r"\bchmod\s+-R\s+777\b", "chmod -R 777"),
    (r"\b(DROP|TRUNCATE)\s+(TABLE|DATABASE)\b", "destructive SQL"),
    (r"--dangerously-skip-permissions", "permission bypass flag"),
]

# Shell-level tampering with protected files (sed -i, tee, redirect, mv, rm, chmod, chflags).
WRITE_VERBS = r"(sed\s+-i|tee|>>?|\bmv\b|\brm\b|\bcp\b|chmod|chflags|truncate|python3?\s+-c|perl\s+-i)"

URL_RE = re.compile(r"https?://([A-Za-z0-9.-]+)")


def _load_allowlist() -> set[str]:
    p = Path(os.environ.get("HARNESS_AUDIT_ALLOWLIST", f"{HOME}/.harness-audit/network-allowlist.txt"))
    if not p.is_file():
        return set()
    return {l.strip().lower() for l in p.read_text().splitlines() if l.strip() and not l.startswith("#")}


def _host_allowed(host: str, allow: set[str]) -> bool:
    host = host.lower()
    return any(host == a or host.endswith("." + a) for a in allow)


def _any(patterns, text):
    return any(re.search(p, text) for p in patterns)


def decide(payload: dict) -> tuple[bool, str]:
    """Return (allow, reason)."""
    tool = str(payload.get("tool_name", ""))
    ti = payload.get("tool_input") or {}
    cmd = ti.get("command") if isinstance(ti, dict) else None
    path = None
    if isinstance(ti, dict):
        path = ti.get("file_path") or ti.get("path") or ti.get("filePath")

    if path:
        p = os.path.expanduser(str(path))
        if _any(PROTECTED_PATHS, p):
            return False, f"protected file: {path} (rules, hooks and allowlists are edited by the user, not the agent)"
        if _any(SECRET_PATHS, p):
            return False, f"secret path: {path}"

    if isinstance(cmd, str):
        for pat, why in DANGEROUS_CMDS:
            if re.search(pat, cmd, re.I):
                return False, f"dangerous command: {why}"
        if re.search(WRITE_VERBS, cmd) and _any(PROTECTED_PATHS, cmd):
            return False, "shell write to a protected file"
        if re.search(r"\b(cat|less|head|tail|grep|cp|scp|base64|open|source|\.)\s", cmd) and _any(SECRET_PATHS, cmd):
            return False, "shell read of a secret path"
        if re.search(r"\b(curl|wget|http|fetch|nc|ssh)\b", cmd):
            allow = _load_allowlist()
            for host in URL_RE.findall(cmd):
                if not _host_allowed(host, allow):
                    return False, f"network host not in allowlist: {host}"

    url = ti.get("url") if isinstance(ti, dict) else None
    if isinstance(url, str):
        m = URL_RE.match(url)
        if m and not _host_allowed(m.group(1), _load_allowlist()):
            return False, f"network host not in allowlist: {m.group(1)}"
    return True, ""


def main() -> int:
    try:
        payload = json.loads(sys.stdin.read())
        if not isinstance(payload, dict):
            raise ValueError("payload is not an object")
        allow, reason = decide(payload)
    except Exception as exc:  # fail closed
        print(f"harness-audit guard: blocked (guard error: {exc})", file=sys.stderr)
        return 2
    if not allow:
        print(f"harness-audit guard: blocked. {reason}. Ask the user.", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
