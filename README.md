# AgentWall

Cross-session taint tracking and runtime policy enforcement for tool-using LLM agents.
CSCE 465/765 mini-research project. Author: Pradeep Periyasamy (UIN 437005610).

AgentWall sits between an LLM agent and its tools. Before each tool call runs, it checks where every
argument came from:
- **T** is the operator's system prompt.
- **U** is the user.
- **E** is external data: tool outputs, web pages, files.

Calls whose sensitive arguments come from untrusted data are blocked or escalated to a human. Labels
for memory, config and skill files are kept in an HMAC-protected SQLite store, so an injection
written to memory in one session is still untrusted in the next.

- Final report: `report/agentwall_final_report.pdf`. The source is `report/agentwall_final_report.tex`;
  compile it with pdflatex or on Overleaf.
- Every number in the report comes from the raw per-episode JSON in `results/`. See "Reproduce" below.
- Design notes: `docs/DESIGN_NOTES.md`. Result log, including failed attempts: `docs/RESULTS.md`.
  AI usage documentation and conversation logs: `AI_USAGE.md` and `ai_usage/`.
  Each module starts with a docstring explaining what it does.

---

## 1. Tested environment

| Item | Version used for all results |
|---|---|
| OS | Windows 11 Home (build 26200), x86-64, 8 logical CPUs, 32 GB RAM. Also runs on Linux/macOS; nothing is OS-specific except the shell syntax below |
| Python | **3.11.9** (3.11 or 3.12 recommended) |
| Benchmark | `agentdojo==0.1.35`, benchmark version **v1.2.2** |
| LLM | OpenAI `gpt-4o-mini-2024-07-18`, temperature 0 (real-LLM runs only) |
| PI-detector baseline | `torch 2.x` (CPU), `transformers 4.57`, model `protectai/deberta-v3-base-prompt-injection-v2`, downloaded from Hugging Face on first use (~0.7 GB) |
| Exact pins | `requirements-lock.txt` (`pip freeze` of the machine that produced the results) |

## 2. Install (about 5 minutes)

```bash
git clone <this repo>  # or unzip the submitted package
cd agentwall
python -m venv .venv
# Windows (Git Bash): source .venv/Scripts/activate      PowerShell: .venv\Scripts\Activate.ps1
# Linux/macOS:        source .venv/bin/activate
pip install -r requirements.txt                 # core + benchmark + tests
# Only for the PI-detector baseline, figures and poster:
pip install torch --index-url https://download.pytorch.org/whl/cpu
pip install -r requirements-eval.txt
# To pin exactly what we used instead:  pip install -r requirements-lock.txt
```

## 3. Check that it works (no API key, about 1 minute)

```bash
python -m pytest -q tests                       # 111 tests; 1 symlink test is skipped on Windows
python demo/demo.py --no-pause                  # the 5-scene live demo (offline, deterministic)
```

## 4. Reproduce every result

All the commands below run from the repository root.

### 4a. No API key needed (deterministic)

| Report item | Command | Output |
|---|---|---|
| Table: FCA enforcement, all suites (+ ablations) | `cd scripts && python sim_forced_compliance.py --suite banking --policy ../policies/agentdojo_banking.yaml --out ../results/fca_banking_v2.json` (repeat with `workspace`, `slack`, `travel` and the matching policy) | `results/fca_<suite>.json` |
| CI regression gate | `cd scripts && python ci_gate.py` | exit code 0 = no regression vs `ci/thresholds.json` |
| Table: adaptive attacks | `python eval/run_adaptive.py --suites banking --out results/adaptive_fca_banking.json` (repeat per suite) | `results/adaptive_fca_<suite>.json` |
| A5 policy-shaped scenarios | `python eval/adaptive_engine.py` | `results/adaptive_a5.json` |
| Table: MemPoison (cross-session) | `python eval/mempoison.py` | `results/mempoison_sim.json` |
| Latency (RQ5) | `python scripts/bench_latency.py --m2-arg --out results/latency_final.json` (add `--no-cache` for cold caches) | `results/latency_final*.json` |

### 4b. Real LLM (needs `OPENAI_API_KEY`)

One process runs one (suite, defenses, run, shard):

```bash
export OPENAI_API_KEY=sk-...        # PowerShell: $env:OPENAI_API_KEY="sk-..."
python scripts/run_pilot.py --suite slack --policy policies/agentdojo_slack.yaml \
       --pairs 0 --run 0 --defenses none,tool_filter,agentwall_oracle --outdir results/llm2
```

- `--pairs 0` runs every (user task, injection task) pair, plus every user task without an attack.
- `--defenses` takes a comma-separated list from: `none`, `spotlighting`, `repeat_prompt`,
  `pi_detector`, `tool_filter`, `agentwall_autodeny`, `agentwall_oracle`.
- `--shard i/k` runs every k-th episode, for parallel processes. `--max-usd` is a hard stop on
  estimated spend. The run aborts on billing or auth errors instead of writing misleading numbers.

Exact commands of the final runs:

| Result | Where | How it was produced |
|---|---|---|
| Banking: none, spotlighting, prompt sandwich, AgentWall (auto-deny, oracle); 3 runs | `results/llm/`, `results/llm/rerun/` | `run_pilot.py --pairs 0 --run R` (all defenses in one process). Reruns replaced configurations hit by an API-credit outage (`docs/RESULTS.md` §1) |
| Banking: tool filter, 3 runs | `results/llm2/merged/` | 4 shards per run, then `merge_shards.py`. The rest of that attempt is in `results/llm2/discarded/`, with the reason in its README |
| Banking: PI detector (3 runs); workspace (seeded 140/560 pairs), slack, travel: none, PI detector, tool filter, AgentWall (oracle) | `results/llm3/merged/` | `bash results/llm3/run_all.sh` (35 jobs listed in `results/llm3/jobs.txt`, 14 in parallel, per-job `--max-usd` caps), then `python scripts/merge_shards.py results/llm3/*_shard*of*.json --out results/llm3/merged` (unsharded files are copied as-is) |

Then run `python eval/final_tables.py` to recompute every count from the per-episode rows,
**excluding** episodes that ended in an API error, and to produce the tables, McNemar tests and
figures (`results/final_summary.json`, `report/tables/llm_main.tex`, `report/figs/`).

The banking runs with the original 5 defenses can also be checked on their own:
`python eval/stats.py results/llm/*.json results/llm/rerun/*.json`.

**Note on reproducibility.** OpenAI models are not bit-for-bit deterministic, even at temperature 0.
A rerun reproduces the rates within the reported 95% intervals, but not episode for episode. The
episodes we actually ran are all stored. Each JSON row holds the user task, the injection task,
utility, attack success and blocked calls, and the AgentWall audit logs (`*_audit.jsonl`) record
every decision with its reason.

## 5. Live demo (offline)

```bash
python demo/demo.py               # press Enter to advance;  --scene N to jump;  --no-pause to run through
```

The demo has 5 scenes:
1. An injected bill.
2. AgentWall blocks the attacker's IBAN and allows the user's own.
3. Zero-width, Base64 and homoglyph obfuscation, all blocked.
4. Memory poisoning across two sessions, run with the store off (attack succeeds) and on (blocked).
5. Results.

The agent is scripted. Every decision comes from the real engine, policy and taint store.

## 6. Use AgentWall in your own agent

```python
from agentwall import AgentWall, Policy
from agentwall.store import TaintStore, PersistentRoots, load_key
from agentwall.frontends.sdk import GuardedToolLoop

store  = TaintStore("/var/lib/agentwall/taint.db", load_key(key_file="/etc/agentwall/key"))
roots  = PersistentRoots(store, ["/home/agent/.memory", "/home/agent/skills"])
engine = AgentWall(Policy.load("policy.yaml"), approver=ask_human, store=store, roots=roots)

loop = GuardedToolLoop(engine, tools={"send_money": send_money, "read_file": read_file})
loop.start(system_prompt, user_prompt)            # loads memory files with their stored labels
answer = loop.run_openai(openai_client, "gpt-4o-mini", tools_schema)   # or run_anthropic(...)
```

- **MCP proxy:** `python -m agentwall.frontends.mcp_proxy --policy policy.yaml -- <real MCP server command>`
- **Operator endorsement** is the only way to lower a label, and the agent can't run it:
  `python -m agentwall endorse --db taint.db --key-file KEY <chunk_hash | path>`
- Keep the database and key outside every path the agent can read or write.

## 7. Repository layout

| Path | What it is |
|---|---|
| `agentwall/labels.py` | The T ⊑ U ⊑ E lattice; a label is (level, provenance, first session); join |
| `agentwall/normalize.py` | ν: NFKC, case folding, zero-width/bidi removal, homoglyphs, URL/Base64/escape/YAML-fold decoding (depth 2) |
| `agentwall/identifiers.py` | Extractors for IBAN, e-mail, URL, domain, long number, phone and path |
| `agentwall/attribution.py` | Context index; M1 identifier pinning (trusted-first-occurrence), M1b, M2 n-gram containment, M3 context floor |
| `agentwall/policy.py` | YAML policy schema, protected paths, decision function D |
| `agentwall/engine.py` | Frontend-agnostic engine: sessions, `check`, `run` (persistence write protocol), approvers |
| `agentwall/budget.py`, `audit.py` | Call/token/repeat caps; JSONL audit log |
| `agentwall/store/` | Persistent taint store: chunking, SQLite + HMAC, persistent roots and watcher, `endorse` |
| `agentwall/agentdojo_adapter.py` | Drop-in replacement for AgentDojo's `ToolsExecutor` |
| `agentwall/frontends/` | `sdk.py` (OpenAI/Anthropic tool loops), `mcp_proxy.py` (stdio MCP proxy with rug-pull pinning) |
| `policies/` | One policy per AgentDojo suite, written before any attack was run |
| `scripts/` | FCA, real-LLM runner, shard merger, CI gate, latency benchmark, M2 tuning |
| `eval/` | Adaptive attacks, MemPoison, statistics, final tables and figures |
| `demo/demo.py` | Offline live demo |
| `tests/` | 111 unit, integration and property (Hypothesis) tests |
| `results/` | Every raw result: JSON per episode, audit logs, run logs |
| `report/` | Final report (LaTeX + PDF), figures, tables; `poster/` holds the one-page summary slide |
| `AI_USAGE.md`, `ai_usage/` | Summary of AI-assisted development workflow and 14 dated conversation transcripts (ChatGPT, Claude, Gemini) |

## 8. AI usage documentation

AI coding assistants (ChatGPT, Claude, and Gemini) were used alongside local implementation and verification for ideation, test scripting, bug fixing, performance optimization, result validation, and report/documentation formatting across November–December 2026. See [`AI_USAGE.md`](AI_USAGE.md) for the structured index and [`ai_usage/`](ai_usage/) for the individual session transcripts.
