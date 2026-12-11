# harness-audit

Hardening for AI coding harnesses (Claude Code, Codex, Kiro CLI, OpenCode) using their own hooks. Python 3, standard library only.

A rules file is a request to the model. A hook is enforcement. This tool checks that the enforcement is really there.

| Command | What it does |
|---|---|
| `python3 -m harness_audit audit` | Read-only scan of harness configs. Flags PreToolUse hooks that fail open, missing hook files, missing PreToolUse hooks, permission-bypass modes, writable rules files. |
| `python3 -m harness_audit seal` | Records sha256 of rules, hook scripts and harness configs in `~/.harness-audit/seal.json`. |
| `python3 -m harness_audit check` | Compares files to the seal. Use it from a SessionStart hook to catch edits to rules or hooks. |
| `python3 -m harness_audit guard` | PreToolUse hook. Fails closed (crash, bad JSON, unknown payload all block). |

## What the guard blocks

- Edits to rules, hook, host-list and seal files (the agent cannot rewrite its own guardrails).
- Reads of `.env`, `.ssh`, `.aws/credentials`, private keys, `auth.json`.
- Destructive commands: `rm -rf ~`, force push, `git reset --hard`, pipe-to-shell, `chmod -R 777`, destructive SQL, permission-bypass flags.
- Network hosts not listed in `~/.harness-audit/` (one domain per line; subdomains match). See `guard.py` for the file name.

## Install the guard (Claude Code / Codex)

```json
{"hooks":{"PreToolUse":[{"matcher":"Bash|Write|Edit|MultiEdit",
  "hooks":[{"type":"command","command":"cd /path/to/harness-audit && python3 -m harness_audit guard","timeout":5}]}]}}
```

Kiro CLI: same command in an agent's `hooks.preToolUse` with matcher `*`. Keep the hook config itself read-only (`chmod 444`) and sealed.

## Limits

Pattern matching is defense in depth, not a sandbox. A hook sees one tool call at a time and cannot unread a secret already in context. Keep the harness sandbox on.

## One line for AGENTS.md / CLAUDE.md

See [RULE.md](RULE.md).
