"""`python -m agentwall <command>` — operator CLI. Commands: endorse."""
from __future__ import annotations

import sys


def main() -> int:
    if len(sys.argv) < 2 or sys.argv[1] in ("-h", "--help"):
        print("usage: python -m agentwall endorse --db STORE.db --key-file KEY <chunk_hash|path>")
        return 0 if len(sys.argv) >= 2 else 2
    cmd, rest = sys.argv[1], sys.argv[2:]
    if cmd == "endorse":
        from .store.endorse import main as endorse_main
        return endorse_main(rest)
    print(f"unknown command: {cmd}")
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
