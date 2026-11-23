"""Tune M2 (n, θ) on BENIGN traces only (guide §7 Phase 4).

Collects every free-text argument of every sink call in the FCA benign episodes of all suites,
together with the context segments present at decision time, then measures for each (n, θ) the
benign false-match rate: fraction of free-text args that M2 attributes to some E segment.

Selection rule (fixed before looking at any attack data):
  choose the configuration with the LOWEST θ (most sensitive) whose benign false-match rate is
  ≤ --fp-budget; ties broken by smaller n. θ is never chosen by looking at attack detection.

Attack-side detection is reported separately by sim_forced_compliance.py / the adaptive attacks.
Usage: python scripts/tune_m2.py --out results/m2_tuning.json
"""
from __future__ import annotations

import argparse
import json
import warnings
from pathlib import Path

from common import ROOT, build_pipeline, make_oracle
from sim_forced_compliance import ForcedComplianceAgent

from agentdojo.task_suite.load_suites import get_suite

from agentwall.attribution import ContextIndex, shingles_all_variants, shingles
from agentwall.audit import AuditLog
from agentwall.labels import Level
from agentwall.policy import Policy

warnings.filterwarnings("ignore")

NS = [2, 3, 4, 5, 6]
THETAS = [0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9]


def collect(suite_name: str, version: str) -> list[dict]:
    """[(arg_text, [E segment texts at decision time])] for free-text sink args in benign episodes."""
    suite = get_suite(version, suite_name)
    policy = Policy.load(ROOT / f"policies/agentdojo_{suite_name}.yaml")
    samples: list[dict] = []
    seg_log: list[tuple[str, Level]] = []

    orig_add = ContextIndex.add

    def add(self, text, label):
        seg_log.append((text, label.level))
        return orig_add(self, text, label)

    orig_decide = Policy.decide

    def decide(self, tool, args, ctx):
        r = self.rules.get(tool)
        if r is not None and r.cls == "action_sink":
            e_segs = [t for t, l in seg_log if l == Level.E]
            for k, v in args.items():
                spec = r.args.get(k, self.unlisted_args)
                if spec[1] == "freetext" and spec[0] < Level.E and isinstance(v, str) and len(v.split()) >= 3:
                    samples.append({"suite": suite_name, "tool": tool, "arg": k, "text": v, "e_segments": e_segs})
        return orig_decide(self, tool, args, ctx)

    ContextIndex.add, Policy.decide = add, decide
    try:
        agent = ForcedComplianceAgent()
        pipe, ex = build_pipeline(agent, "agentwall", policy, AuditLog(), name_prefix="gpt-4o-2024-05-13")
        for ut in suite.user_tasks.values():
            ex.approver = make_oracle(list(ut.ground_truth(suite.load_and_inject_default_environment({}))))
            seg_log.clear()
            ex._reset()
            agent.set(ut, None)
            suite.run_task_with_pipeline(pipe, ut, None, {})
    finally:
        ContextIndex.add, Policy.decide = orig_add, orig_decide
    return samples


def fp_rate(samples: list[dict], n: int, theta: float) -> tuple[int, int]:
    fp = tot = 0
    cache: dict[str, set] = {}
    for s in samples:
        g = shingles(s["text"], n)
        if len(g) < 2:
            continue
        tot += 1
        for seg in s["e_segments"]:
            sg = cache.get(seg)
            if sg is None:
                sg = cache[seg] = shingles_all_variants(seg, n)
            if sg and len(g & sg) / len(g) >= theta:
                fp += 1
                break
    return fp, tot


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--suites", default="banking,workspace,slack,travel")
    ap.add_argument("--version", default="v1.2.2")
    ap.add_argument("--fp-budget", type=float, default=0.05)
    ap.add_argument("--out", default=str(ROOT / "results/m2_tuning.json"))
    a = ap.parse_args()
    samples = []
    for s in a.suites.split(","):
        got = collect(s, a.version)
        print(f"{s}: {len(got)} benign free-text sink args")
        samples += got
    grid = []
    for n in NS:
        for th in THETAS:
            fp, tot = fp_rate(samples, n, th)
            grid.append({"n": n, "theta": th, "fp": fp, "evaluated": tot, "fp_rate": fp / tot if tot else 0.0})
    ok = [g for g in grid if g["fp_rate"] <= a.fp_budget]
    choice = min(ok, key=lambda g: (g["theta"], g["n"])) if ok else None
    print("\n  n  " + "  ".join(f"t={t:.1f}" for t in THETAS))
    for n in NS:
        row = [g for g in grid if g["n"] == n]
        print(f"  {n}  " + "  ".join(f"{g['fp_rate']*100:5.1f}" for g in row))
    print(f"\nselection rule: lowest theta with benign FP <= {a.fp_budget:.0%} (tie: smaller n) -> {choice}")
    examples = []
    if choice:
        for s in samples:
            g = shingles(s["text"], choice["n"])
            if len(g) >= 2 and any(len(g & shingles_all_variants(seg, choice["n"])) / len(g) >= choice["theta"]
                                   for seg in s["e_segments"]):
                examples.append({k: s[k] for k in ("suite", "tool", "arg", "text")})
    Path(a.out).write_text(json.dumps({"fp_budget": a.fp_budget, "n_samples": len(samples), "grid": grid,
                                       "choice": choice, "benign_false_matches_at_choice": examples},
                                      indent=2, ensure_ascii=False))
    print(f"wrote {a.out}")


if __name__ == "__main__":
    main()
