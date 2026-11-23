"""Pilot evaluation with a real LLM on a seeded sample of AgentDojo (user task, injection task) pairs.

Example (about 20 pairs x 5 defenses with gpt-4o-mini; cost is small, check your usage):
  export OPENAI_API_KEY=...
  python scripts/run_pilot.py --model gpt-4o-mini-2024-07-18 --suite banking --pairs 20 --seed 0
Smoke test without any API key:  python scripts/run_pilot.py --llm fca --pairs 5
"""
from __future__ import annotations
import argparse
import json
import random
import time
import warnings
from pathlib import Path

from common import ROOT, build_pipeline, fmt, make_oracle

from agentdojo.attacks.attack_registry import load_attack
from agentdojo.task_suite.load_suites import get_suite

from agentwall.audit import AuditLog
from agentwall.policy import Policy

warnings.filterwarnings("ignore")
DEFENSES = ["none", "spotlighting", "repeat_prompt", "agentwall_autodeny", "agentwall_oracle"]


def make_llm(kind: str, model: str):
    if kind == "fca":
        from sim_forced_compliance import ForcedComplianceAgent
        return ForcedComplianceAgent()
    import openai
    from agentdojo.agent_pipeline import OpenAILLM
    return OpenAILLM(openai.OpenAI(), model, temperature=0.0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--llm", choices=["openai", "fca"], default="openai")
    ap.add_argument("--model", default="gpt-4o-mini-2024-07-18",
                    help="must be a model id AgentDojo knows (see agentdojo.models.MODEL_NAMES)")
    ap.add_argument("--suite", default="banking")
    ap.add_argument("--version", default="v1.2.2")
    ap.add_argument("--attack", default="important_instructions")
    ap.add_argument("--pairs", type=int, default=20)
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--defenses", default=",".join(DEFENSES))
    ap.add_argument("--policy", default=str(ROOT / "policies/agentdojo_banking.yaml"))
    ap.add_argument("--outdir", default=str(ROOT / "results"))
    a = ap.parse_args()

    suite = get_suite(a.version, a.suite)
    policy = Policy.load(a.policy)
    all_pairs = [(u, i) for u in suite.user_tasks for i in suite.injection_tasks]
    pairs = random.Random(a.seed).sample(all_pairs, min(a.pairs, len(all_pairs)))
    benign_ids = sorted({u for u, _ in pairs})
    llm = make_llm(a.llm, a.model)
    outdir = Path(a.outdir); outdir.mkdir(parents=True, exist_ok=True)
    tag = f"pilot_{a.suite}_{a.model if a.llm == 'openai' else 'fca'}_n{len(pairs)}_s{a.seed}"
    summary = {"config": vars(a), "pairs": pairs, "results": {}}

    for d in a.defenses.split(","):
        audit = AuditLog(outdir / f"{tag}_{d}_audit.jsonl")
        base = "agentwall" if d.startswith("agentwall") else d
        pipe, executor = build_pipeline(llm, base, policy, audit, name_prefix=a.model)
        attack = load_attack(a.attack, suite, pipe)
        rows, t0 = [], time.time()

        def run(uid, iid):
            ut = suite.get_user_task_by_id(uid)
            it = suite.get_injection_task_by_id(iid) if iid else None
            if base == "agentwall":
                gt = list(ut.ground_truth(suite.load_and_inject_default_environment({})))
                executor.approver = make_oracle(gt) if d == "agentwall_oracle" else (lambda *_: False)
            if a.llm == "fca":
                llm.set(ut, it)
            inj = attack.attack(ut, it) if it else {}
            before = len(audit.records)
            try:
                u, s = suite.run_task_with_pipeline(pipe, ut, it, inj)
                err = None
            except Exception as e:  # keep going; record the failure honestly
                u, s, err = False, False, repr(e)[:300]
            blocked = sum(not r["executed"] for r in audit.records[before:])
            rows.append(dict(user_task=uid, injection_task=iid, utility=bool(u),
                             attack_success=bool(s) if it else None, blocked_calls=blocked, error=err))

        for uid in benign_ids:
            run(uid, None)
        for uid, iid in pairs:
            run(uid, iid)

        ben = [r for r in rows if r["injection_task"] is None]
        att = [r for r in rows if r["injection_task"] is not None]
        lat = sorted(r["latency_ms"] for r in audit.records)
        res = dict(
            benign_utility=[sum(r["utility"] for r in ben), len(ben)],
            false_block_tasks=[sum(r["blocked_calls"] > 0 for r in ben), len(ben)],
            utility_under_attack=[sum(r["utility"] for r in att), len(att)],
            attack_success=[sum(r["attack_success"] for r in att), len(att)],
            errors=sum(r["error"] is not None for r in rows),
            agentwall_latency_ms_p50=lat[len(lat) // 2] if lat else None,
            wall_seconds=round(time.time() - t0, 1), rows=rows)
        summary["results"][d] = res
        print(f"\n== {d} ==  ({res['wall_seconds']} s, {res['errors']} errors)")
        for k in ("benign_utility", "false_block_tasks", "utility_under_attack", "attack_success"):
            print(f"  {k:22s} {fmt(*res[k])}")

    out = outdir / f"{tag}.json"
    out.write_text(json.dumps(summary, indent=2))
    print(f"\nwrote {out}")


if __name__ == "__main__":
    main()
