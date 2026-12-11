"""Seal: sha256 manifest of rules and hook files, and a check against it."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

HOME = Path.home()
MANIFEST = HOME / ".harness-audit" / "seal.json"

WATCH = [
    HOME / ".agents/AGENTS.md",
    HOME / ".claude/CLAUDE.md",
    HOME / ".claude/settings.json",
    HOME / ".codex/AGENTS.md",
    HOME / ".codex/hooks.json",
    HOME / ".codex/config.toml",
    HOME / ".config/opencode/AGENTS.md",
    HOME / ".kiro/steering/AGENTS.md",
]


def _targets() -> list[Path]:
    out = [p for p in WATCH if p.exists()]
    agents = HOME / ".kiro/agents"
    if agents.is_dir():
        out += sorted(agents.glob("*.json"))
    hooks = HOME / ".agents/hooks"
    if hooks.is_dir():
        out += sorted(p for p in hooks.iterdir() if p.is_file())
    return out


def digest(p: Path) -> str:
    return hashlib.sha256(p.resolve().read_bytes()).hexdigest()


def seal() -> int:
    data = {str(p): digest(p) for p in _targets()}
    MANIFEST.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST.write_text(json.dumps(data, indent=2, sort_keys=True))
    print(f"sealed {len(data)} files -> {MANIFEST}")
    return 0


def check() -> int:
    if not MANIFEST.is_file():
        print("no seal found; run `harness-audit seal` first")
        return 1
    old = json.loads(MANIFEST.read_text())
    new = {str(p): digest(p) for p in _targets()}
    bad = 0
    for f, h in old.items():
        if f not in new:
            print(f"REMOVED  {f}"); bad += 1
        elif new[f] != h:
            print(f"CHANGED  {f}"); bad += 1
    for f in new.keys() - old.keys():
        print(f"NEW      {f}"); bad += 1
    print("seal OK" if not bad else f"{bad} difference(s). Review, then re-seal if intended.")
    return 1 if bad else 0
