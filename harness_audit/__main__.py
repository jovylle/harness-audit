import sys

from . import audit, guard, seal

USAGE = """harness-audit <command>
  audit    scan harness configs for weak or fail-open guards (read-only)
  seal     record sha256 of rules and hook files
  check    compare current files against the seal
  guard    PreToolUse hook: reads payload on stdin, exit 2 blocks (fails closed)
"""


def main() -> int:
    cmd = sys.argv[1] if len(sys.argv) > 1 else ""
    table = {"audit": audit.run, "seal": seal.seal, "check": seal.check, "guard": guard.main}
    if cmd not in table:
        print(USAGE)
        return 2
    return table[cmd]()


sys.exit(main())
