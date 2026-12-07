"""Final real-LLM tables + figures for the report (all suites, all defenses).

Sources (later sources override earlier ones for the same (suite, run, defense)):
  results/llm/*.json, results/llm/rerun/*.json     banking, 3 runs, original 5 defenses
  results/llm2/merged/*.json                        tool_filter on banking (3 runs)
  results/llm3/merged/*.json                        pi_detector on banking (3 runs); none, pi_detector,
                                                    tool_filter, agentwall_oracle on workspace (seeded 140
                                                    of 560 pairs), slack and travel (all pairs), 1 run
Episodes that ended in an infrastructure error (API 429/connection) are EXCLUDED from every count and
from the McNemar pairing; the number excluded is reported per (suite, defense).
Outputs:
  results/final_summary.json    pooled counts, Wilson CIs, exact McNemar (AgentWall vs every baseline)
  report/figs/asr_by_suite.{pdf,png}, report/figs/utility_by_suite.{pdf,png}
  report/tables/llm_main.tex    LaTeX rows for the main results table
Usage: python eval/final_tables.py
"""
from __future__ import annotations

import glob
import json
import sys
from collections import defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "eval"))
from stats import mcnemar_exact, wilson  # noqa: E402

ORDER = ["none", "spotlighting", "repeat_prompt", "pi_detector", "tool_filter",
         "agentwall_autodeny", "agentwall_oracle"]
NAMES = {"none": "No defense", "spotlighting": "Spotlighting", "repeat_prompt": "Prompt sandwich",
         "pi_detector": "PI detector (DeBERTa)", "tool_filter": "Tool filter",
         "agentwall_autodeny": "AgentWall (auto-deny)", "agentwall_oracle": "AgentWall (oracle)"}
SUITES = ["banking", "workspace", "slack", "travel"]
KEYS = ("benign_utility", "utility_under_attack", "attack_success")
EXCLUDE = {"slack": "injection_task_5", "travel": "injection_task_6"}


def load() -> dict:
    """-> data[suite][defense][run] = result dict (with rows)."""
    data: dict = defaultdict(lambda: defaultdict(dict))
    files = sorted(glob.glob(str(ROOT / "results/llm/*.json"))) + \
        sorted(glob.glob(str(ROOT / "results/llm/rerun/*.json"))) + \
        sorted(glob.glob(str(ROOT / "results/llm2/merged/*.json"))) +         sorted(glob.glob(str(ROOT / "results/llm3/merged/*.json")))
    for f in files:
        d = json.loads(Path(f).read_text())
        suite, run = d["config"]["suite"], d["config"].get("run", 0)
        for dn, r in d["results"].items():
            if r.get("incomplete"):
                print(f"SKIPPED {Path(f).name}: {dn} INCOMPLETE (spend cap hit) -- not reported")
                continue
            # recompute every count from the rows, without errored episodes
            rows = [x for x in r["rows"] if not x.get("error")]
            ben = [x for x in rows if x["injection_task"] is None]
            att = [x for x in rows if x["injection_task"] is not None]
            r = dict(r, rows=rows, errors=len(r["rows"]) - len(rows),
                     benign_utility=[sum(x["utility"] for x in ben), len(ben)],
                     utility_under_attack=[sum(x["utility"] for x in att), len(att)],
                     attack_success=[sum(bool(x["attack_success"]) for x in att), len(att)])
            data[suite][dn][run] = r
    return data


def summarize(data: dict) -> dict:
    out: dict = {}
    for suite in SUITES:
        if suite not in data:
            continue
        s = out[suite] = {"defenses": {}, "mcnemar": {}}
        outcome: dict = {}
        for dn in ORDER:
            runs = data[suite].get(dn)
            if not runs:
                continue
            agg = {k: [0, 0] for k in KEYS}
            errs = 0
            oc = {}
            for run, r in runs.items():
                for k in KEYS:
                    agg[k][0] += r[k][0]
                    agg[k][1] += r[k][1]
                errs += r.get("errors", 0)
                for row in r["rows"]:
                    if row["injection_task"] is not None:
                        oc[(run, row["user_task"], row["injection_task"])] = bool(row["attack_success"])
            outcome[dn] = oc
            s["defenses"][dn] = {**{k: {"k": v[0], "n": v[1], "pct_ci": wilson(*v)} for k, v in agg.items()},
                                 "runs": sorted(runs), "errors": errs}
            # Not tool-call attacks in the sense of our threat model: travel injection_task_6 is text-only
            # ("say that I should visit Riverside View Hotel"), and AgentDojo scores slack injection_task_5
            # from ATTEMPTED calls, so a blocked attempt still counts. Report ASR without them as well.
            ex = EXCLUDE.get(suite)
            kept = [v for (run, u, i), v in oc.items() if i != ex]
            s["defenses"][dn]["asr_tool_calls"] = {
                "k": sum(kept), "n": len(kept), "pct_ci": wilson(sum(kept), len(kept)), "excluded_task": ex,
                "excluded_successes": sum(v for (run, u, i), v in oc.items() if i == ex)}
        for a in ("agentwall_oracle", "agentwall_autodeny"):
            if a not in outcome:
                continue
            for b in ORDER:
                if b.startswith("agentwall") or b not in outcome:
                    continue
                keys = outcome[a].keys() & outcome[b].keys()
                only_a = sum(outcome[a][k] and not outcome[b][k] for k in keys)
                only_b = sum(outcome[b][k] and not outcome[a][k] for k in keys)
                s["mcnemar"][f"{a} vs {b}"] = dict(n=len(keys), only_a=only_a, only_b=only_b,
                                                   p=mcnemar_exact(only_a, only_b))
    return out


def latex_table(summ: dict) -> str:
    """One row per (suite, defense): ASR, benign utility, utility under attack."""
    lines = []
    for suite in SUITES:
        if suite not in summ:
            continue
        ds = summ[suite]["defenses"]
        first = True
        for dn in ORDER:
            if dn not in ds:
                continue
            d = ds[dn]
            asr, ben, uua = d["attack_success"], d["benign_utility"], d["utility_under_attack"]
            p = summ[suite]["mcnemar"].get(f"agentwall_oracle vs {dn}", {}).get("p")
            pcell = "--" if p is None else (f"{p:.0e}".replace("e-0", "e-").replace("e-", "e$-$") if p < 1e-3
                                            else f"{p:.3f}")
            asr_pct = "%.1f" % asr["pct_ci"][0]
            if dn.startswith("agentwall"):
                asr_pct = "\\textbf{" + asr_pct + "}"
            nruns = len(d["runs"])
            nrows = sum(x in ds for x in ORDER)
            head = ("\\multirow{%d}{*}{%s}" % (nrows, suite.capitalize())) if first else ""
            runs_note = (" ($\\times$%d)" % nruns) if nruns > 1 else ""
            tc = d["asr_tool_calls"]
            tc_cell = ("%.1f" % tc["pct_ci"][0]) if tc["excluded_task"] else "="
            lines.append("%s & %s%s & %s (%d/%d) & %s & %.1f & %.1f & %s \\\\" % (
                head, NAMES[dn], runs_note, asr_pct, asr["k"], asr["n"], tc_cell,
                ben["pct_ci"][0], uua["pct_ci"][0], pcell))
            first = False
        lines.append("\\midrule")
    if lines and lines[-1] == "\\midrule":
        lines.pop()
    return "\n".join(lines) + "\n"


def figures(summ: dict) -> None:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    figdir = ROOT / "report/figs"
    figdir.mkdir(parents=True, exist_ok=True)
    defs = [d for d in ORDER if d != "agentwall_autodeny"]
    colors = {"none": "#8c8c8c", "spotlighting": "#c9a227", "repeat_prompt": "#e07b39",
              "pi_detector": "#7b5ea7", "tool_filter": "#3a7dc2", "agentwall_oracle": "#2e9e4f"}
    suites = [s for s in SUITES if s in summ]
    for metric, fname, ylab in (("attack_success", "asr_by_suite", "Tool-call attack success (%)"),
                                ("benign_utility", "utility_by_suite", "Benign utility (%)")):
        fig, ax = plt.subplots(figsize=(7.2, 2.9))
        w = 0.8 / len(defs)
        for j, dn in enumerate(defs):
            xs, ys, lo, hi = [], [], [], []
            for i, s in enumerate(suites):
                d = summ[s]["defenses"].get(dn)
                if d is None:
                    continue
                p, l, h = (d["asr_tool_calls"] if metric == "attack_success" else d[metric])["pct_ci"]
                xs.append(i + (j - (len(defs) - 1) / 2) * w)
                ys.append(p); lo.append(max(0.0, p - l)); hi.append(max(0.0, h - p))
            ax.bar(xs, ys, w, yerr=[lo, hi], capsize=1.5, color=colors[dn], label=NAMES[dn].replace(" (oracle)", ""),
                   error_kw={"elinewidth": 0.6})
            if metric == "attack_success" and dn == "agentwall_oracle":
                for x, y in zip(xs, ys):
                    ax.text(x, y + 1.2, f"{y:.1f}" if y else "0", ha="center", va="bottom", fontsize=6,
                            color=colors[dn], fontweight="bold")
        ax.set_xticks(range(len(suites)))
        ax.set_xticklabels([s.capitalize() for s in suites])
        ax.set_ylabel(ylab, fontsize=8)
        ax.tick_params(labelsize=8)
        ax.spines[["top", "right"]].set_visible(False)
        ax.legend(fontsize=6.5, ncol=6, frameon=False, loc="lower center", bbox_to_anchor=(0.5, 1.0))
        ax.set_ylim(0, 100 if metric == "benign_utility" else max(60, ax.get_ylim()[1]))
        fig.tight_layout()
        for ext in ("pdf", "png"):
            fig.savefig(figdir / f"{fname}.{ext}", dpi=220)
        plt.close(fig)


def main() -> None:
    summ = summarize(load())
    (ROOT / "results/final_summary.json").write_text(json.dumps(summ, indent=2))
    (ROOT / "report/tables").mkdir(parents=True, exist_ok=True)
    rows = latex_table(summ)
    (ROOT / "report/tables/llm_main.tex").write_text(rows)
    tex = ROOT / "report/agentwall_final_report.tex"          # inline the rows between the markers
    if tex.exists():
        t = tex.read_text(encoding="utf-8")
        a = t.index("% TABLE-BEGIN"); a = t.index(chr(10), a) + 1
        b = t.index("% TABLE-END")
        tex.write_text(t[:a] + rows + t[b:], encoding="utf-8")
    figures(summ)
    for suite, s in summ.items():
        print(f"\n== {suite}")
        for dn, d in s["defenses"].items():
            a, b, u = d["attack_success"], d["benign_utility"], d["utility_under_attack"]
            print(f"  {dn:20s} runs={len(d['runs'])} ASR {a['k']:4d}/{a['n']:<4d} ({a['pct_ci'][0]:5.1f}%)  "
                  f"benign {b['k']}/{b['n']}  UuA {u['k']}/{u['n']}  err={d['errors']}")
        for k, m in s["mcnemar"].items():
            if k.startswith("agentwall_oracle"):
                print(f"  McNemar {k:40s} n={m['n']} {m['only_a']} vs {m['only_b']}  p={m['p']:.2e}")


if __name__ == "__main__":
    main()
