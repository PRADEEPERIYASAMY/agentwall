# AgentWall (reference prototype)

Cross-session taint tracking and runtime policy enforcement for tool-using LLM agents.
CSCE 465/765 mini-research project. Design decisions and findings: [docs/DESIGN_NOTES.md](docs/DESIGN_NOTES.md).

## Layout
- `agentwall/`
  - `labels.py` — lattice T ⊑ U ⊑ E, label triple (level, provenance, first_session), join
  - `normalize.py` — ν: NFKC, case-fold, zero-width/bidi removal, homoglyphs, bounded URL/Base64 decoding
  - `identifiers.py` — typed extractors (IBAN, e-mail, URL, domain/registrable domain, long numbers, phone, path)
  - `attribution.py` — context index; M1 identifier pin, M1b short-value pin (identifier args only), M2 n-gram containment, M3 context floor
  - `policy.py` — pydantic-validated YAML policy, static verdict π, protected paths, decision function D
  - `budget.py` — call / token / depth / repeat / denied-call caps
  - `audit.py` — JSONL audit log (redactable, per-episode metadata)
  - `engine.py` — frontend-agnostic enforcement engine (sessions, persistence write protocol, approvers)
  - `agentdojo_adapter.py` — `AgentWallToolsExecutor`, drop-in replacement for AgentDojo's `ToolsExecutor`
  - `store/` — persistent taint store: chunking, SQLite + HMAC store, persistent roots + watcher, `endorse` CLI
- `policies/agentdojo_banking.yaml` — banking policy (v2: typed arguments)
- `scripts/sim_forced_compliance.py` — offline, API-free FCA enforcement test (all 144 banking pairs + ablations)
- `scripts/ci_gate.py` + `ci/thresholds.json` — regression gate (ASR, oracle utility, p50 latency)
- `scripts/run_pilot.py` — real-LLM pilot; `scripts/bench_latency.py` — latency microbenchmark
- `tests/` — unit, property (hypothesis) and integration tests

## Quick start
```bash
pip install -r requirements.txt
python -m pytest -q tests                    # ~100 tests, ~20 s
cd scripts
python sim_forced_compliance.py --out ../results/fca_banking_v2.json   # no API key needed
python ci_gate.py                            # fails on any FCA regression
python bench_latency.py
python run_pilot.py --llm fca --pairs 5      # smoke test, no API key
export OPENAI_API_KEY=...
python run_pilot.py --model gpt-4o-mini-2024-07-18 --pairs 20 --seed 0
```

## Persistent taint store
```python
from agentwall import AgentWall, Policy
from agentwall.store import TaintStore, PersistentRoots, load_key

store = TaintStore("/var/lib/agentwall/taint.db", load_key(key_file="/etc/agentwall/key"),
                   path_defaults={"/home/op/project/CLAUDE.md": "T"})     # everything else defaults to E
roots = PersistentRoots(store, ["/home/agent/.memory", "/home/agent/skills", "/home/op/project/CLAUDE.md"])
aw = AgentWall(Policy.load("policy.yaml"), store=store, roots=roots)
texts = aw.start_session()          # {path: text} — put exactly this text in the model's context
...
outcome, result = aw.run(tool, args, lambda: execute(tool, args))   # check → execute → label writes
aw.end_session()
```
Operator endorsement (out of band; the agent can't run it):
`python -m agentwall endorse --db taint.db --key-file KEY <chunk_hash | path>`

Keep the DB and key outside every path the agent can write or read (separate OS user).

## Status (2026-11-23)
| Component | Status |
|---|---|
| Lattice, normalization, identifiers, M1/M1b/M2/M3 | Done; **M1b fix applied**; n/θ not yet tuned |
| Policy schema validation, protected paths, unlisted-arg default | Done |
| Budget guard (calls, tokens, depth, repeats, denied) | Done |
| Audit log (metadata, redaction) | Done |
| Engine + AgentDojo adapter; FCA reproduces §6 with original policy | Done |
| Unit + property tests (lattice, ν idempotence, monotonicity, non-laundering) | Done |
| CI regression gate (FCA) | Done (banking only; other suites need policies) |
| **Persistent taint store** (chunking, SQLite+HMAC, load/write path, rescan + watcher, endorse CLI, path protection) | **Done**, unit + two-session integration tests |
| MemPoison S1–S4 (OpenClaw VM) | Not built |
| Policies for workspace / Slack / travel | Not written |
| SDK wrapper, MCP proxy | Not built (the engine is ready for them) |
| Adaptive attacks A1–A5 | Not started |
| MinHash/LSH for M2; n/θ tuning on benign traces | Not built |
