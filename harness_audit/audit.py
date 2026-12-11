"""Audit: read-only scan of harness configs for weak or fail-open guards."""
from __future__ import annotations

import json
import os
import re
import shlex
import stat
import sys
from pathlib import Path

HOME = Path.home()
Finding = tuple[str, str, str]  # level, where, message


def _script_paths(cmd: str) -> list[Path]:
    try:
        parts = shlex.split(cmd)
    except ValueError:
        return []
    return [Path(os.path.expanduser(p)) for p in parts if p.startswith(("/", "~/")) and not p.startswith("/dev/")]


def _walk_hooks(cfg: dict):
    hooks = cfg.get("hooks") or {}
    if not isinstance(hooks, dict):
        return
    for event, groups in hooks.items():
        if not isinstance(groups, list):
            continue
        for g in groups:
            inner = g.get("hooks", [g]) if isinstance(g, dict) else []
            for h in inner:
                if isinstance(h, dict):
                    yield event, g.get("matcher", ""), h


def audit_claude_like(path: Path, name: str) -> list[Finding]:
    f: list[Finding] = []
    try:
        cfg = json.loads(path.read_text())
    except Exception as e:
        return [("WARN", str(path), f"unreadable: {e}")]
    hooks = list(_walk_hooks(cfg))
    pre = [(m, h) for ev, m, h in hooks if ev in ("PreToolUse", "preToolUse")]
    if not pre:
        f.append(("HIGH", str(path), f"{name}: no PreToolUse hook. Nothing enforces rules outside the model."))
    for m, h in pre:
        cmd = h.get("command", "")
        if h.get("onFailure") == "continue":
            f.append(("HIGH", str(path), f"PreToolUse hook fails open (onFailure=continue): {cmd[:70]}"))
        if "timeout" not in h:
            f.append(("WARN", str(path), f"PreToolUse hook has no timeout: {cmd[:70]}"))
        for sp in _script_paths(cmd):
            if not sp.exists():
                f.append(("HIGH", str(path), f"PreToolUse hook points at a missing file: {sp}"))
            elif sp.is_file() and sp.stat().st_mode & stat.S_IWOTH:
                f.append(("HIGH", str(sp), "hook script is world-writable"))
    mode = (cfg.get("permissions") or {}).get("defaultMode")
    if mode in ("bypassPermissions", "dontAsk"):
        f.append(("HIGH", str(path), f"permissions.defaultMode={mode}: prompts are off, hooks are the only gate"))
    if cfg.get("skipDangerousModePermissionPrompt"):
        f.append(("WARN", str(path), "skipDangerousModePermissionPrompt is set"))
    return f


def audit_rules_file(p: Path) -> list[Finding]:
    f: list[Finding] = []
    real = p.resolve()
    if os.access(real, os.W_OK) and not (real.stat().st_flags & 0x2):  # UF_IMMUTABLE
        f.append(("WARN", str(p), "rules file is writable by the agent. Use chmod 444 or chflags uchg, and seal it."))
    return f


def run() -> int:
    findings: list[Finding] = []
    checked = []
    for p, name in [
        (HOME / ".claude/settings.json", "Claude Code"),
        (HOME / ".codex/hooks.json", "Codex"),
    ]:
        if p.is_file():
            checked.append(name)
            findings += audit_claude_like(p, name)
    for p in sorted((HOME / ".kiro/agents").glob("*.json")) if (HOME / ".kiro/agents").is_dir() else []:
        checked.append(f"Kiro agent {p.stem}")
        findings += audit_claude_like(p, f"Kiro agent {p.stem}")
    for p in [HOME / ".agents/AGENTS.md", HOME / ".codex/AGENTS.md", HOME / ".config/opencode/AGENTS.md"]:
        if p.exists():
            findings += audit_rules_file(p)
    seal_missing = not (HOME / ".harness-audit/seal.json").is_file()
    if seal_missing:
        findings.append(("WARN", "~/.harness-audit/seal.json", "no seal. Run `harness-audit seal` so changes to rules and hooks are detected."))
    if not (HOME / ".harness-audit/network-allowlist.txt").is_file():
        findings.append(("WARN", "~/.harness-audit/network-allowlist.txt", "no network allowlist: the guard blocks every host in shell commands."))

    order = {"HIGH": 0, "WARN": 1}
    findings.sort(key=lambda x: order.get(x[0], 9))
    print(f"checked: {', '.join(checked) or 'nothing found'}")
    for lvl, where, msg in findings:
        print(f"[{lvl}] {where}\n       {msg}")
    high = sum(1 for x in findings if x[0] == "HIGH")
    print(f"\n{high} high, {len(findings) - high} warn")
    return 1 if high else 0
