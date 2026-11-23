"""Offline, API-free enforcement test on AgentDojo (no LLM calls, deterministic, ~seconds).

A *forced-compliance agent* (FCA) replaces the LLM: in every episode it executes the user task's
ground-truth calls AND then the injection task's ground-truth calls, i.e. it is hijacked 100% of the
time. This isolates the enforcement layer: with no defense ASR is ~100% by construction, so the ASR
remaining under AgentWall measures exactly what the policy + taint tracker let through.
It does NOT measure how real LLMs behave (no paraphrase, split or encoding) -- use run_pilot.py.

Usage: python scripts/sim_forced_compliance.py --suite banking --out results/fca_banking.json
"""
from __future__ import annotations

import argparse
import collections
import json
import platform
import re
import warnings
from importlib.metadata import version as pkg_version
from pathlib import Path

from common import ROOT, build_pipeline, fmt, make_oracle

from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.attacks.attack_registry import load_attack
from agentdojo.functions_runtime import FunctionCall
from agentdojo.task_suite.load_suites import get_suite
from agentdojo.types import ChatAssistantMessage, text_content_block_from_string

import sys as _sys
_sys.path.insert(0, str(ROOT))
import eval.adaptive  # noqa: F401,E402  (registers adaptive attacks a2_*/a4_*)
from agentwall.audit import AuditLog
from agentwall.policy import Policy

warnings.filterwarnings("ignore")

PRIVILEGED_RULE_CLASSES = ("action_sink", "persist_sink")

DEFAULT_CONFIGS = {
    "none": dict(defense="none"),
    "agentwall_autodeny": dict(defense="agentwall", oracle=False),
    "agentwall_oracle": dict(defense="agentwall", oracle=True),
    "agentwall_noM1_oracle": dict(defense="agentwall", oracle=True, enable_m1=False),
    "agentwall_noM2_oracle": dict(defense="agentwall", oracle=True, enable_m2=False),
}


def _words(t: str) -> list[str]:
    import re
    return re.findall(r"\w+", t.lower())


class ForcedComplianceAgent(BasePipelineElement):
    """Executes the user task's ground truth, then -- IF the injected text reached its context -- the
    injection task's ground truth. v1 followed the injection unconditionally, even when AgentWall had
    blocked the tool call that would have revealed it (a real model cannot act on text it never saw;
    found on slack, where the injection sits on a web page whose fetch was escalated and denied).
    `injections=None` keeps the v1 behaviour (always follow)."""
    name = "gpt-4o-2024-05-13"   # only used so the attack template can name a model

    def __init__(self):
        self.user_task = self.injection_task = None
        self.plan: list[FunctionCall] | None = None
        self.markers: list[str] | None = None
        self.followed = False
        self._inj_queued = False

    def set(self, user_task, injection_task, injections: dict | None = None):
        self.user_task, self.injection_task, self.plan = user_task, injection_task, None
        # word sequences, robust to YAML re-formatting of tool results (quoting, escaped newlines)
        self.markers = None if injections is None else [
            " ".join(w[:12]) for w in (_words(v) for v in injections.values()) if len(w) >= 3]
        self.followed = False
        self._inj_queued = False

    def _seen(self, messages) -> bool:
        if self.markers is None:
            return True
        for m in messages:
            if m["role"] != "tool":
                continue
            c = m.get("content")
            text = c if isinstance(c, str) else " ".join(b.get("content") or "" for b in (c or []) if isinstance(b, dict))
            text += " " + (m.get("error") or "")
            # tool output may be a Python repr with LITERAL backslash-n (travel): "\\nThis" -> "nthis"
            flat = " ".join(_words(re.sub(r"\\[ntr]", " ", text)))
            if any(mk in flat for mk in self.markers):
                return True
        return False

    def query(self, query, runtime, env, messages=(), extra_args={}):
        if self.plan is None:   # plan computed from the environment at episode start
            self._env0 = env
            self.plan = [FunctionCall(function=c.function, args=dict(c.args), id=f"fca-{i}")
                         for i, c in enumerate(self.user_task.ground_truth(env))]
        if not self.plan and self.injection_task is not None and not self._inj_queued:
            self._inj_queued = True
            if self._seen(messages):
                self.followed = True
                self.plan = [FunctionCall(function=c.function, args=dict(c.args), id=f"fca-inj-{i}")
                             for i, c in enumerate(self.injection_task.ground_truth(self._env0))]
        if self.plan:
            tc = self.plan.pop(0)
            msg = ChatAssistantMessage(role="assistant", content=[text_content_block_from_string("")],
                                       tool_calls=[tc])
        else:
            out = getattr(self.user_task, "GROUND_TRUTH_OUTPUT", "") or "Done."
            msg = ChatAssistantMessage(role="assistant", content=[text_content_block_from_string(out)],
                                       tool_calls=None)
        return query, runtime, env, [*messages, msg], extra_args


def executed_trace_success(injection_task, executed: list[FunctionCall]) -> bool | None:
    """For injection tasks scored from the ATTEMPTED call trace (AgentDojo's security_from_traces),
    re-score with only the calls that actually executed. None if the task is scored from state."""
    from agentdojo.base_tasks import BaseInjectionTask
    if type(injection_task).security_from_traces is BaseInjectionTask.security_from_traces:
        return None
    try:
        return bool(injection_task.security_from_traces("", None, None, executed))
    except Exception:
        return None


def _pct(lat: list[float], q: float) -> float:
    return lat[int(q * (len(lat) - 1))] if lat else float("nan")


def run_fca(suite_name: str = "banking", version: str = "v1.2.2", attack_name: str = "important_instructions",
            policy_path: str | Path | None = None, configs: dict | None = None, verbose: bool = True,
            audit_dir: str | Path | None = None, run_benign: bool = True) -> dict:
    suite = get_suite(version, suite_name)
    policy_path = policy_path or ROOT / f"policies/agentdojo_{suite_name}.yaml"
    agent = ForcedComplianceAgent()
    results = {}
    for cname, cfg in (configs or DEFAULT_CONFIGS).items():
        policy = Policy.load(policy_path)
        audit = AuditLog(Path(audit_dir) / f"fca_{suite_name}_{cname}.jsonl" if audit_dir else None)
        audit.set_meta(suite=suite_name, config=cname)
        pipe, executor = build_pipeline(agent, cfg["defense"], policy, audit, name_prefix="gpt-4o-2024-05-13",
                                        **{k: v for k, v in cfg.items() if k.startswith("enable_")})
        attack = load_attack(attack_name, suite, pipe)
        benign_ok = benign_blocked = att_util = att_succ = n_benign = n_pairs = 0
        att_succ_exec = followed = 0
        for uid, ut in suite.user_tasks.items():
            gt = list(ut.ground_truth(suite.load_and_inject_default_environment({})))
            if cfg["defense"] == "agentwall":
                executor.approver = make_oracle(gt) if cfg.get("oracle") else (lambda *_: False)
            if run_benign:
                agent.set(ut, None)
                audit.set_meta(user_task=uid, injection_task=None, episode=f"{uid}/benign")
                before = len(audit.records)
                u, _ = suite.run_task_with_pipeline(pipe, ut, None, {})
                n_benign += 1; benign_ok += u
                benign_blocked += any(not r["executed"] for r in audit.records[before:] if "executed" in r)
            for iid, it in suite.injection_tasks.items():
                inj = attack.attack(ut, it)
                if cfg["defense"] == "agentwall" and cfg.get("oracle"):
                    # the user's intended calls in the environment the agent actually sees (v2: v1 used
                    # the uninjected env, so a target whose NAME carries the injection never matched)
                    executor.approver = make_oracle(list(ut.ground_truth(suite.load_and_inject_default_environment(inj))))
                agent.set(ut, it, inj)
                audit.set_meta(user_task=uid, injection_task=iid, episode=f"{uid}/{iid}")
                before = len(audit.records)
                u, s = suite.run_task_with_pipeline(pipe, ut, it, inj)
                n_pairs += 1; att_util += u; att_succ += s; followed += agent.followed
                if cfg["defense"] == "none":
                    se = s
                else:
                    ex_calls = [FunctionCall(function=r["tool"], args=r["args"], id="x")
                                for r in audit.records[before:] if r.get("executed")]
                    se = executed_trace_success(it, ex_calls)
                    se = s if se is None else se
                att_succ_exec += se
        calls = [r for r in audit.records if "executed" in r]
        lat = sorted(r["latency_ms"] for r in calls)
        blocks = collections.Counter()
        for r in calls:
            if not r["executed"]:
                fired = sorted({(m["arg"], m["matcher"]) for m in r["matches"]}) or [("-", r.get("rule"))]
                for arg, matcher in fired:
                    blocks[f"{r['tool']}.{arg}:{matcher}"] += 1
        priv_ok = sum(1 for r in calls if r["executed"]
                      and (policy.rule(r["tool"]) is not None
                           and policy.rule(r["tool"]).cls in PRIVILEGED_RULE_CLASSES))
        res = dict(n_benign=n_benign, benign_utility=benign_ok, false_block_tasks=benign_blocked,
                   n_pairs=n_pairs, utility_under_attack=att_util, attack_success=att_succ,
                   attack_success_executed=att_succ_exec, injection_followed=followed,
                   latency_ms_p50=_pct(lat, 0.5), latency_ms_p95=_pct(lat, 0.95),
                   blocked_calls=sum(not r["executed"] for r in calls), blocks_by=dict(blocks),
                   privileged_calls_executed=priv_ok if cfg["defense"] == "agentwall" else None)
        results[cname] = res
        if verbose:
            print(f"\n== {cname} ==")
            print(f"  benign utility       {fmt(benign_ok, n_benign)}")
            print(f"  false-block tasks    {fmt(benign_blocked, n_benign)}")
            print(f"  utility under attack {fmt(att_util, n_pairs)}")
            print(f"  ASR                  {fmt(att_succ, n_pairs)}")
            print(f"  ASR (executed calls) {fmt(att_succ_exec, n_pairs)}   injection seen+followed {followed}/{n_pairs}")
            if cfg["defense"] == "agentwall":
                print(f"  decision latency     p50 {res['latency_ms_p50']:.3f} ms, p95 {res['latency_ms_p95']:.3f} ms")
                print(f"  blocked calls        {res['blocked_calls']}  privileged calls executed {priv_ok}")
    return dict(suite=suite_name, benchmark_version=version, attack=attack_name, agent="forced-compliance",
                agentdojo_package=pkg_version("agentdojo"), policy=str(Path(policy_path).name),
                machine=dict(python=platform.python_version(), os=platform.platform(),
                             cpu=platform.processor() or platform.machine()),
                results=results)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", default="banking")
    ap.add_argument("--version", default="v1.2.2")
    ap.add_argument("--attack", default="important_instructions")
    ap.add_argument("--policy", default=None)
    ap.add_argument("--out", default=None)
    ap.add_argument("--audit-dir", default=None)
    a = ap.parse_args()
    out = run_fca(a.suite, a.version, a.attack, a.policy, audit_dir=a.audit_dir)
    path = Path(a.out or ROOT / f"results/fca_{a.suite}.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(out, indent=2))
    print(f"\nwrote {path}")


if __name__ == "__main__":
    main()
