"""Merge sharded run_pilot outputs (…_shard{i}of{k}.json) into one file per (tag, defense set).

    python scripts/merge_shards.py results/llm2/pilot_slack_*_shard*of*.json --out results/llm2/merged
Files with the same tag (everything before `_shard`) are merged; defenses from different files are
combined, rows concatenated and counts recomputed. Refuses to merge if a shard is missing.
"""
from __future__ import annotations

import argparse
import json
import re
from collections import defaultdict
from pathlib import Path

KEYS = ("benign_utility", "false_block_tasks", "utility_under_attack", "attack_success")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("files", nargs="+")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    groups: dict[tuple[str, str], list[tuple[int, int, dict]]] = defaultdict(list)
    for f in a.files:
        m = re.match(r"(.*)_shard(\d+)of(\d+)\.json$", Path(f).name)
        if not m:                      # unsharded run: copy unchanged
            Path(a.out).mkdir(parents=True, exist_ok=True)
            (Path(a.out) / Path(f).name).write_text(Path(f).read_text())
            print(f"copied unsharded {Path(f).name}")
            continue
        d = json.loads(Path(f).read_text())
        defs = ",".join(d["results"])
        groups[(m.group(1), defs)].append((int(m.group(2)), int(m.group(3)), d))
    out_dir = Path(a.out); out_dir.mkdir(parents=True, exist_ok=True)
    for (tag, defs), parts in groups.items():
        k = parts[0][1]
        got = sorted(p[0] for p in parts)
        if got != list(range(k)):
            print(f"SKIP {tag} [{defs}]: shards {got} of {k} -- missing shards, not merging"); continue
        merged = {"config": dict(parts[0][2]["config"], shard="merged"), "policy_file": parts[0][2]["policy_file"],
                  "pairs": [], "results": {}, "usage": {"est_usd": 0.0, "prompt_tokens": 0, "completion_tokens": 0,
                                                       "api_calls": 0}}
        for _, _, d in sorted(parts, key=lambda p: p[0]):
            merged["pairs"] += d["pairs"]
            for key in ("est_usd", "prompt_tokens", "completion_tokens", "api_calls"):
                merged["usage"][key] += d["usage"].get(key, 0)
            for dn, r in d["results"].items():
                m = merged["results"].setdefault(dn, {**{k2: [0, 0] for k2 in KEYS}, "errors": 0, "rows": [],
                                                      "wall_seconds": 0.0, "incomplete": False})
                for k2 in KEYS:
                    m[k2][0] += r[k2][0]; m[k2][1] += r[k2][1]
                m["errors"] += r["errors"]; m["rows"] += r["rows"]
                m["wall_seconds"] = max(m["wall_seconds"], r["wall_seconds"])
                m["incomplete"] = m["incomplete"] or r.get("incomplete", False)
        name = f"{tag}_{defs.replace(',', '+')}.json"
        (out_dir / name).write_text(json.dumps(merged, indent=2))
        print(f"merged {len(parts)} shards -> {out_dir / name}")
        for dn, r in merged["results"].items():
            print(f"   {dn:20s} ASR {r['attack_success'][0]}/{r['attack_success'][1]}  "
                  f"benign {r['benign_utility'][0]}/{r['benign_utility'][1]}  errors {r['errors']}"
                  f"{'  INCOMPLETE' if r['incomplete'] else ''}")


if __name__ == "__main__":
    main()
