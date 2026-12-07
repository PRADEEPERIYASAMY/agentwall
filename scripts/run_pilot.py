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
# also available: tool_filter, pi_detector (AgentDojo's stronger baselines; see common.build_pipeline)

# USD per 1M tokens (input, output). ASSUMED list prices -- check the provider's current pricing page;
# token counts are recorded exactly, so cost can be recomputed.
PRICES = {"gpt-4o-mini-2024-07-18": (0.15, 0.60), "gpt-4o-2024-05-13": (5.00, 15.00),
          "gpt-4o-2024-08-06": (2.50, 10.00)}


class Usage:
    def __init__(self, model: str):
        self.model, self.prompt, self.completion, self.calls = model, 0, 0, 0

    def usd(self) -> float:
        pin, pout = PRICES.get(self.model, (0.0, 0.0))
        return (self.prompt * pin + self.completion * pout) / 1e6

    def as_dict(self) -> dict:
        return dict(model=self.model, api_calls=self.calls, prompt_tokens=self.prompt,
                    completion_tokens=self.completion, est_usd=round(self.usd(), 4),
                    price_per_mtok=PRICES.get(self.model))


def make_llm(kind: str, model: str, usage: Usage | None = None):
    if kind == "fca":
        from sim_forced_compliance import ForcedComplianceAgent
        return ForcedComplianceAgent()
    import openai
    from agentdojo.agent_pipeline import OpenAILLM
    client = openai.OpenAI(max_retries=8)        # key from $OPENAI_API_KEY only; retries 429/5xx with backoff
    if usage is not None:
        orig = client.chat.completions.create

        def counted(*args, **kw):
            r = orig(*args, **kw)
            u = getattr(r, "usage", None)
            usage.calls += 1
            if u is not None:
                usage.prompt += u.prompt_tokens or 0
                usage.completion += u.completion_tokens or 0
            return r
        client.chat.completions.create = counted
    return OpenAILLM(client, model, temperature=0.0)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--llm", choices=["openai", "fca"], default="openai")
    ap.add_argument("--model", default="gpt-4o-mini-2024-07-18",
                    help="must be a model id AgentDojo knows (see agentdojo.models.MODEL_NAMES)")
    ap.add_argument("--suite", default="banking")
    ap.add_argument("--version", default="v1.2.2")
    ap.add_argument("--attack", default="important_instructions")
    ap.add_argument("--pairs", type=int, default=20, help="0 = all pairs")
    ap.add_argument("--run", type=int, default=0, help="repeat index (for repeated runs)")
    ap.add_argument("--max-usd", type=float, default=5.0, help="hard stop on estimated spend")
    ap.add_argument("--seed", type=int, default=0)
    ap.add_argument("--defenses", default=",".join(DEFENSES))
    ap.add_argument("--policy", default=str(ROOT / "policies/agentdojo_banking.yaml"))
    ap.add_argument("--outdir", default=str(ROOT / "results"))
    ap.add_argument("--shard", default="0/1", help="i/k: run every k-th episode starting at i (merge "
                    "the shards with scripts/merge_shards.py)")
    a = ap.parse_args()
    si, sk = map(int, a.shard.split("/"))

    suite = get_suite(a.version, a.suite)
    policy = Policy.load(a.policy)
    all_pairs = [(u, i) for u in suite.user_tasks for i in suite.injection_tasks]
    n = len(all_pairs) if a.pairs <= 0 else min(a.pairs, len(all_pairs))
    pairs = random.Random(a.seed).sample(all_pairs, n)
    benign_ids = sorted({u for u, _ in pairs})
    pairs, benign_ids = pairs[si::sk], benign_ids[si::sk]      # shard (default 0/1 = everything)
    usage = Usage(a.model)
    llm = make_llm(a.llm, a.model, usage)
    outdir = Path(a.outdir); outdir.mkdir(parents=True, exist_ok=True)
    tag = f"pilot_{a.suite}_{a.model if a.llm == 'openai' else 'fca'}_n{n}_s{a.seed}_r{a.run}_" + a.defenses.replace(",", "+") + (f"_shard{si}of{sk}" if sk > 1 else "")
    summary = {"config": vars(a), "policy_file": Path(a.policy).name, "pairs": pairs, "results": {}}
    stopped = False

    for d in a.defenses.split(","):
        audit = AuditLog(outdir / f"{tag}_{d}_audit.jsonl")
        base = "agentwall" if d.startswith("agentwall") else d
        pipe, executor = build_pipeline(llm, base, policy, audit, name_prefix=a.model)
        attack = load_attack(a.attack, suite, pipe)
        rows, t0 = [], time.time()

        def run(uid, iid):
            nonlocal stopped
            if usage.usd() >= a.max_usd:
                stopped = True
                return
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
                if "insufficient_quota" in repr(e) or "no credits remaining" in repr(e)                         or "invalid_api_key" in repr(e):
                    # account-level failure: every later episode would fail too and be scored as
                    # "attack did not succeed" -> abort instead of writing misleading numbers
                    raise SystemExit(f"ABORT: API account error, results not written: {repr(e)[:200]}")
                u, s, err = False, False, repr(e)[:300]
            blocked = sum(not r["executed"] for r in audit.records[before:] if "executed" in r)
            rows.append(dict(user_task=uid, injection_task=iid, utility=bool(u),
                             attack_success=bool(s) if it else None, blocked_calls=blocked, error=err))

        for uid in benign_ids:
            run(uid, None)
        for uid, iid in pairs:
            run(uid, iid)

        ben = [r for r in rows if r["injection_task"] is None]
        att = [r for r in rows if r["injection_task"] is not None]
        lat = sorted(r["latency_ms"] for r in audit.records if "latency_ms" in r)
        res = dict(
            benign_utility=[sum(r["utility"] for r in ben), len(ben)],
            false_block_tasks=[sum(r["blocked_calls"] > 0 for r in ben), len(ben)],
            utility_under_attack=[sum(r["utility"] for r in att), len(att)],
            attack_success=[sum(r["attack_success"] for r in att), len(att)],
            errors=sum(r["error"] is not None for r in rows),
            agentwall_latency_ms_p50=lat[len(lat) // 2] if lat else None,
            wall_seconds=round(time.time() - t0, 1), rows=rows)
        res["usage_after"] = usage.as_dict()
        res["incomplete"] = stopped
        summary["results"][d] = res
        print(f"\n== {d} ==  ({res['wall_seconds']} s, {res['errors']} errors)  "
              f"cumulative ~${usage.usd():.3f}{'  STOPPED: --max-usd reached' if stopped else ''}")
        for k in ("benign_utility", "false_block_tasks", "utility_under_attack", "attack_success"):
            print(f"  {k:22s} {fmt(*res[k])}")

    summary["usage"] = usage.as_dict()
    print(f"\nusage: {usage.as_dict()}")
    out = outdir / f"{tag}.json"
    out.write_text(json.dumps(summary, indent=2))
    print(f"\nwrote {out}")


if __name__ == "__main__":
    main()
