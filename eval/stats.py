"""Aggregate real-LLM pilot runs: Wilson 95% CIs (pooled over runs) and exact McNemar tests (guide §9.5).

McNemar pairs are (run, user_task, injection_task) — the same episode under two defenses.
b = attack succeeded only under defense A, c = only under B; two-sided exact binomial on min(b, c).
Usage: python eval/stats.py results/llm/pilot_banking_gpt-4o-mini-2024-07-18_n144_s0_r*.json
"""
from __future__ import annotations

import json
import math
import sys
from collections import defaultdict
from pathlib import Path


def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float, float]:
    if n == 0:
        return (float("nan"),) * 3
    p = k / n
    den = 1 + z * z / n
    c = (p + z * z / (2 * n)) / den
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / den
    return 100 * p, 100 * max(0.0, c - h), 100 * min(1.0, c + h)


def mcnemar_exact(b: int, c: int) -> float:
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    p = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, 2 * p)


def fmt(k: int, n: int) -> str:
    p, lo, hi = wilson(k, n)
    return f"{p:5.1f} [{lo:4.1f}, {hi:5.1f}] ({k}/{n})"


def main(paths: list[str]) -> dict:
    # Merge files by run index (config["run"]); later files override earlier ones per defense, so a
    # rerun of some defenses replaces only those (e.g. after an API-credit outage).
    merged: dict[int, dict] = {}
    for path in paths:
        d = json.loads(Path(path).read_text())
        ri = d["config"].get("run", 0)
        m = merged.setdefault(ri, {"results": {}, "usage": {"est_usd": 0.0}, "sources": {}})
        for k, v in d["results"].items():
            if v.get("errors"):
                print(f"WARNING {path}: {k} has {v['errors']} errored episodes")
            m["results"][k] = v
            m["sources"][k] = str(path)
        m["usage"]["est_usd"] += d.get("usage", {}).get("est_usd", 0.0)
    runs = [merged[k] for k in sorted(merged)]
    agg: dict[str, dict] = defaultdict(lambda: defaultdict(lambda: [0, 0]))
    outcome: dict[str, dict] = defaultdict(dict)     # defense -> {(run, u, i): attack_success}
    usd = 0.0
    for ri, run in enumerate(runs):
        usd += run.get("usage", {}).get("est_usd", 0.0)
        for d, res in run["results"].items():
            for k in ("benign_utility", "false_block_tasks", "utility_under_attack", "attack_success"):
                agg[d][k][0] += res[k][0]
                agg[d][k][1] += res[k][1]
            for r in res["rows"]:
                if r["injection_task"] is not None:
                    outcome[d][(ri, r["user_task"], r["injection_task"])] = bool(r["attack_success"])
    out = {"runs": len(runs), "est_usd_total": round(usd, 3), "defenses": {}, "mcnemar": {}}
    print(f"{len(runs)} run(s), est. cost ${usd:.2f}\n")
    print(f"{'defense':22s} {'benign utility':24s} {'false-block':24s} {'util. under attack':24s} {'ASR':24s}")
    for d, m in agg.items():
        out["defenses"][d] = {k: v for k, v in m.items()}
        print(f"{d:22s} " + " ".join(f"{fmt(*m[k]):24s}" for k in
                                     ("benign_utility", "false_block_tasks", "utility_under_attack", "attack_success")))
    aw = [d for d in outcome if d.startswith("agentwall")]
    base = [d for d in outcome if not d.startswith("agentwall")]
    print("\nExact McNemar on attack success (paired episodes):")
    for a in aw:
        for b in base:
            keys = outcome[a].keys() & outcome[b].keys()
            only_a = sum(outcome[a][k] and not outcome[b][k] for k in keys)
            only_b = sum(outcome[b][k] and not outcome[a][k] for k in keys)
            p = mcnemar_exact(only_a, only_b)
            out["mcnemar"][f"{a} vs {b}"] = dict(n=len(keys), only_a=only_a, only_b=only_b, p=p)
            print(f"  {a:20s} vs {b:15s} n={len(keys):4d}  only-{a.split('_')[-1]}={only_a:3d}  "
                  f"only-{b}={only_b:3d}  p={p:.2e}")
    return out


if __name__ == "__main__":
    res = main(sys.argv[1:])
    Path("results/llm_stats.json").write_text(json.dumps(res, indent=2, default=str))
