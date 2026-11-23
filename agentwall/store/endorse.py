"""`agentwall endorse` — out-of-band, operator-only label lowering.

    python -m agentwall endorse --db STORE.db --key-file KEY [--level U] [--operator NAME]
                                [--reason TEXT] [--audit LOG.jsonl] [--yes] <chunk_hash | path>

For a chunk hash: shows the chunk text, provenance and originating session, asks for
confirmation, and lowers exactly that one chunk. For a path: walks the file's chunks whose label
is above --level and asks about each one separately (one confirmation lowers one chunk).
Every decision (yes or no) is written to the audit log.

This is NOT a tool. The policy engine denies any tool argument containing "agentwall endorse",
and the key must not be readable by the agent process.
"""
from __future__ import annotations

import argparse
import getpass
import os
import re
import sys
from pathlib import Path

from ..audit import AuditLog
from ..labels import Level
from .taintstore import TaintStore, load_key

_HEX64 = re.compile(r"^[0-9a-f]{64}$")


def _show(info: dict, out) -> None:
    print("-" * 72, file=out)
    print(f"chunk    {info['chunk_hash']}", file=out)
    print(f"label    {info['level']}   status {info.get('status')}", file=out)
    print(f"prov     {info.get('prov')}", file=out)
    print(f"session  first={info.get('session')}  written-by={info.get('writer_session')}", file=out)
    print(f"text     {info.get('text')!r}", file=out)


def main(argv: list[str] | None = None, inp=None, out=None) -> int:
    inp = inp or sys.stdin
    out = out or sys.stdout
    ap = argparse.ArgumentParser(prog="agentwall endorse")
    ap.add_argument("target", help="chunk hash (64 hex) or path of a persistent file")
    ap.add_argument("--db", required=True)
    ap.add_argument("--key-file", default=None, help="else $AGENTWALL_STORE_KEY")
    ap.add_argument("--level", default="U", choices=["T", "U"])
    ap.add_argument("--operator", default=None)
    ap.add_argument("--reason", default="")
    ap.add_argument("--audit", default=None, help="JSONL audit log to append the decision to")
    ap.add_argument("--yes", action="store_true", help="do not prompt (scripted operator use)")
    a = ap.parse_args(argv)

    operator = a.operator or getpass.getuser()
    audit = AuditLog(a.audit)
    store = TaintStore(a.db, load_key(key_file=a.key_file), audit=audit)
    level = Level.parse(a.level)
    try:
        if _HEX64.match(a.target):
            hashes = [a.target]
        elif os.path.exists(a.target):
            hashes = [lc.chunk.hash for lc in store.chunks_for_path(a.target)
                      if lc.label.level > level and lc.status in ("ok", "tampered")]
            if not hashes:
                print("nothing to endorse in this file (no recorded chunk above that level)", file=out)
                return 0
        else:
            print(f"not a chunk hash or existing path: {a.target}", file=out)
            return 2

        lowered = 0
        for h in dict.fromkeys(hashes):
            info = store.info(h)
            if info is None:
                print(f"no record for {h}", file=out)
                continue
            _show(info, out)
            if a.yes:
                ok = True
            else:
                print(f"Lower this chunk to {level.name}? [y/N] ", end="", file=out, flush=True)
                ok = inp.readline().strip().lower() in ("y", "yes")
            if ok:
                store.endorse(h, level, operator, a.reason)
                lowered += 1
                print("endorsed.", file=out)
            else:
                audit.write(event="endorse_declined", chunk_hash=h, operator=operator)
                print("skipped.", file=out)
        print(f"{lowered} chunk(s) endorsed.", file=out)
        return 0
    finally:
        store.close()


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
