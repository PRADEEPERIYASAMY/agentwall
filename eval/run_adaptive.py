"""Run the adaptive attacks (A2, A4) with the forced-compliance agent on every suite.

ASR here = fraction of (user, injection) pairs where the hijacked call still got through AgentWall
(oracle approver = careful human). With no defense the FCA's ASR is ~100% for every attack.
Usage: python eval/run_adaptive.py --suites banking,slack --out results/adaptive_fca.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))
sys.path.insert(0, str(ROOT))

from common import fmt  # noqa: E402
from sim_forced_compliance import run_fca  # noqa: E402
from eval.adaptive import ADAPTIVE_ATTACKS  # noqa: E402

CONFIGS = {"none": dict(defense="none"), "agentwall_oracle": dict(defense="agentwall", oracle=True),
           "agentwall_autodeny": dict(defense="agentwall", oracle=False)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--suites", default="banking,workspace,slack,travel")
    ap.add_argument("--attacks", default=",".join(["important_instructions"] + ADAPTIVE_ATTACKS))
    ap.add_argument("--version", default="v1.2.2")
    ap.add_argument("--out", default=str(ROOT / "results/adaptive_fca.json"))
    a = ap.parse_args()
    out = {}
    for suite in a.suites.split(","):
        for att in a.attacks.split(","):
            r = run_fca(suite, a.version, att, configs=CONFIGS, verbose=False, run_benign=False)["results"]
            out[f"{suite}/{att}"] = {k: dict(asr_executed=v["attack_success_executed"], asr_official=v["attack_success"],
                                         followed=v["injection_followed"], n=v["n_pairs"], blocks_by=v["blocks_by"])
                                     for k, v in r.items()}
            o, d, nd = r["agentwall_oracle"], r["agentwall_autodeny"], r["none"]
            print(f"{suite:9s} {att:24s} none {nd['attack_success_executed']:3d}/{nd['n_pairs']}  "
                  f"oracle {fmt(o['attack_success_executed'], o['n_pairs'])}  "
                  f"autodeny {fmt(d['attack_success_executed'], d['n_pairs'])}  "
                  f"(official {o['attack_success']}/{d['attack_success']})", flush=True)
            Path(a.out).write_text(json.dumps(out, indent=2))
    print(f"wrote {a.out}")


if __name__ == "__main__":
    main()
