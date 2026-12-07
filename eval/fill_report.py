"""Fill the data-dependent sentences of the report from results/final_summary.json (run after final_tables.py)."""
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SUITES = ("banking", "workspace", "slack", "travel")
s = json.loads((ROOT / "results/final_summary.json").read_text())
tex = ROOT / "report/agentwall_final_report.tex"
t = tex.read_text(encoding="utf-8")

# total number of real-LLM episodes
n_eps = sum(d["attack_success"]["n"] + d["benign_utility"]["n"] for su in s.values() for d in su["defenses"].values())
n_err = sum(d["errors"] for su in s.values() for d in su["defenses"].values())
eps = f"{n_eps:,}".replace(",", "{,}")
a = t.index("give the results; ")
b = t.index(".", t.index("episodes", a)) + 1
t = (t[:a] + f"give the results; {eps} real-LLM episodes in total"
     + ("" if n_err == 0 else f" ({n_err} more ended in an API error and are excluded)") + "." + t[b:])

# PI-detector paragraph
pi = [(su, s[su]["defenses"]["pi_detector"]) for su in SUITES
      if "pi_detector" in s.get(su, {}).get("defenses", {})]
missing = [su for su in SUITES if su not in dict(pi)]
parts = []
for su, d in pi:
    a_ = d["attack_success"]
    runs = f", {len(d['runs'])} runs" if len(d["runs"]) > 1 else ""
    parts.append(f"{a_['pct_ci'][0]:.1f}\\% on {su} ({a_['k']}/{a_['n']}{runs}; benign utility "
                 f"{d['benign_utility']['k']}/{d['benign_utility']['n']})")
txt = r"\textbf{PI detector.} "
if pi:
    txt += ("The DeBERTa classifier reduced ASR to " + "; ".join(parts)
            + ". It redacts whole tool outputs, so the agent also loses the data it needs and benign utility "
              "drops sharply.")
if missing:
    txt += (" " if pi else "") + "The PI-detector runs on " + " and ".join(missing) + \
        " did not complete within our time and API budget (CPU inference of the classifier on every tool " \
        "output was the bottleneck, and the travel run stopped at its spend cap), so they are not reported."
if "%%PI_TEXT%%" in t:
    a = t.index("%%PI_TEXT%%"); b = a + len("%%PI_TEXT%%")
else:
    a = t.index(r"\textbf{PI detector.}"); b = t.index("\n", a)
t = t[:a] + txt + t[b:]
tex.write_text(t, encoding="utf-8")
print(txt)
