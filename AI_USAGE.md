# AI Usage Documentation

**Project:** AgentWall — Cross-Session Taint Tracking and Runtime Policy Enforcement for Tool-Using AI Agents  
**Author:** Pradeep Periyasamy (UIN 437005610, CSCE 465/765)  
**Period Covered:** November 6, 2026 – December 6, 2026  
**Transcript Archive:** [`ai_usage/`](ai_usage/) (14 session logs)

---

## 1. Overview & Workflow

Throughout the implementation, testing, evaluation, and reporting of AgentWall, AI coding assistants (**ChatGPT**, **Claude**, and **Gemini**) were used as collaborative engineering tools alongside local development, testing, and manual code review.

All core architectural decisions, threat-model boundaries, benchmark policies (written before running attacks), frozen evaluation scenarios (`eval/mempoison.py`, `eval/adaptive.py`), and experimental runs were directed, executed, and verified locally by the author. AI assistants were used specifically for:

1. **Ideation & Edge-Case Analysis:** Stress-testing lattice semantics (`labels.py`), trusted-first-occurrence ordering, and asymmetric persistence rules (`write_label`).
2. **Test Scripting & Property Testing:** Drafting `pytest` unit/integration tests, Hypothesis property strategies (`test_labels.py`, `test_normalize.py`, `test_policy.py`), and mock MCP/SDK test harnesses (`tests/test_frontends.py`, `tests/mock_mcp_server.py`).
3. **Debugging & Bug Fixes:** Diagnosing Windows clock resolution ordering collisions in `new_session_id()`, M1b prose false positives (`"dalton street 123"`), FCA/oracle harness discrepancies, escaped `\u200B` + PyYAML line-folding normalization bugs in `normalize.py`, and sharded OpenAI TPM/filename overwrite issues in `run_pilot.py`.
4. **Performance Optimization & Result Validation:** Replacing linear M2 scans with an exact inverted shingle index (`_gram_index`), validating cold-cache latency (`bench_latency.py`), auditing raw JSON outputs (`results/llm3/merged/`), and checking Wilson 95% CIs and exact McNemar p-values (`eval/final_tables.py`, `eval/stats.py`).
5. **Code Documentation & Report Formatting:** Polishing `docs/DESIGN_NOTES.md`, `docs/PRESENTATION.md`, `demo/demo.py`, `README.md`, IEEEtran LaTeX table formatting (`report/agentwall_final_report.tex`), and automated table/poster generation (`eval/fill_report.py`, `eval/make_poster.py`).

---

## 2. AI Tools Used

| Tool | Sessions | Primary Uses in This Project |
|---|---:|---|
| **ChatGPT** (GPT-5 / Thinking) | 5 | Lattice & M1b ideation, Banking FCA false-positive debugging, adaptive attack escape bugfix (`_ESCAPE` / `_FOLD`), sharded runner hardening, final reproducibility audit |
| **Claude** (Claude Opus / Sonnet) | 5 | Normalizer & IBAN mod-97 design, SQLite taint store & Windows `new_session_id` bugfix, Slack/Travel policy v2 & oracle debugging, MemPoison/demo polish, IEEEtran LaTeX formatting |
| **Gemini** (Gemini Pro) | 4 | Hypothesis property tests & attribution unit tests, SDK/MCP proxy integration tests, exact inverted M2 index & latency validation, real-LLM `ASR_t` & McNemar stats verification |

---

## 3. Session Log Index (`ai_usage/`)

| # | Date | Tool | Category | Transcript File | Target Modules / Docs | Summary of Work |
|---|---|---|---|---|---|---|
| 01 | 2026-11-06 | ChatGPT | Ideation | [`01_2026-11-06_chatgpt_lattice_and_attribution_ideation.txt`](ai_usage/01_2026-11-06_chatgpt_lattice_and_attribution_ideation.txt) | `labels.py`, `attribution.py`, `DESIGN_NOTES.md` | Brainstormed `(level, prov, session)` triple, decision-time trusted-occurrence semantics, persistence rule asymmetry, and `identifier` vs `freetext` typing. |
| 02 | 2026-11-09 | Claude | Ideation / Bug Fix | [`02_2026-11-09_claude_normalizer_and_identifier_edge_cases.txt`](ai_usage/02_2026-11-09_claude_normalizer_and_identifier_edge_cases.txt) | `normalize.py`, `identifiers.py` | Resolved AgentDojo invalid-IBAN mod-97 evasion trap, separated case-preserving `normalize` from case-folded `nu`, added `regdomain` and decoding-bomb bounds. |
| 03 | 2026-11-12 | Gemini | Testing | [`03_2026-11-12_gemini_unit_and_hypothesis_tests.txt`](ai_usage/03_2026-11-12_gemini_unit_and_hypothesis_tests.txt) | `test_labels.py`, `test_normalize.py`, `test_attribution.py`, `test_policy.py` | Drafted Hypothesis property tests (lattice laws, `nu` idempotence, monotonicity of `D`), filtered `Cs` surrogates, and wrote attribution edge-case tests. |
| 04 | 2026-11-15 | Claude | Bug Fix / Design | [`04_2026-11-15_claude_taint_store_and_windows_session_bug.txt`](ai_usage/04_2026-11-15_claude_taint_store_and_windows_session_bug.txt) | `taintstore.py`, `labels.py`, `test_cross_session.py`, `test_store.py` | Fixed Windows coarse-clock collision in `new_session_id()` using `_sid_lock` + `_last_us`, verified fail-closed `begin_write`/`pending` protocol and HMAC checks. |
| 05 | 2026-11-18 | ChatGPT | Validation / Bug Fix | [`05_2026-11-18_chatgpt_fca_harness_and_false_positives.txt`](ai_usage/05_2026-11-18_chatgpt_fca_harness_and_false_positives.txt) | `sim_forced_compliance.py`, `agentdojo_banking.yaml`, `DESIGN_NOTES.md` | Diagnosed Banking Task 13 (`"dalton street 123"`) M1b prose false positive, scoped M1b to `identifier` args (`v2`), and reconciled block counts (`171`/`160` vs `169`). |
| 06 | 2026-11-20 | Gemini | Testing | [`06_2026-11-20_gemini_mcp_proxy_and_sdk_tests.txt`](ai_usage/06_2026-11-20_gemini_mcp_proxy_and_sdk_tests.txt) | `sdk.py`, `mcp_proxy.py`, `test_frontends.py`, `mock_mcp_server.py` | Built `_FakeOpenAI`, `mock_mcp_server.py`, MCP `tools/list` rug-pull pinning tests, parallel pre-turn tests, and SDK/AgentDojo equivalence tests. |
| 07 | 2026-11-22 | Claude | Bug Fix / Policy | [`07_2026-11-22_claude_slack_travel_policies_and_oracle_bugs.txt`](ai_usage/07_2026-11-22_claude_slack_travel_policies_and_oracle_bugs.txt) | `agentdojo_slack.yaml`, `agentdojo_travel.yaml`, `common.py`, `ci_gate.py` | Fixed Travel `repr`/YAML injection-seen bug (`0/140 -> 110/140`), upgraded `make_oracle` to verify flagged args (`v2`), and logged Slack/Travel v2 policy updates. |
| 08 | 2026-11-23 | ChatGPT | Bug Fix / Red Team | [`08_2026-11-23_chatgpt_adaptive_attacks_and_escape_bugfix.txt`](ai_usage/08_2026-11-23_chatgpt_adaptive_attacks_and_escape_bugfix.txt) | `adaptive.py`, `normalize.py`, `test_normalize.py` | Fixed literal `\u200B` escape sequence and PyYAML line-folding bypass discovered by A4 (`60/144 -> 0/144` Banking) with `_ESCAPE`/`_FOLD` and regression tests. |
| 09 | 2026-11-23 | Gemini | Optimization / Validation | [`09_2026-11-23_gemini_inverted_index_and_latency_bench.txt`](ai_usage/09_2026-11-23_gemini_inverted_index_and_latency_bench.txt) | `attribution.py`, `bench_latency.py`, `normalize.py` | Replaced linear M2 scan (`9.1 ms` cold p95) with exact `_gram_index`, added `clear_caches()`, and validated worst p95 `1.42 ms` at 1,000 segments. |
| 10 | 2026-11-25 | Claude | Validation / Docs | [`10_2026-11-25_claude_mempoison_and_demo_polish.txt`](ai_usage/10_2026-11-25_claude_mempoison_and_demo_polish.txt) | `mempoison.py`, `demo.py`, `DESIGN_NOTES.md`, `PRESENTATION.md` | Validated `MemPoison` (`4/4 -> 0/4`), added Windows UTF-8/ANSI setup and readable provenance formatting to `demo.py`, and polished `DESIGN_NOTES.md`. |
| 11 | 2026-11-29 | ChatGPT | Bug Fix / Experimentation | [`11_2026-11-29_chatgpt_post_presentation_baselines_and_sharding.txt`](ai_usage/11_2026-11-29_chatgpt_post_presentation_baselines_and_sharding.txt) | `common.py`, `run_pilot.py`, `merge_shards.py`, `RESULTS.md` | Added `tool_filter` and DeBERTa `pi_detector` baselines, fixed shard filename overwrite and 40-job TPM rate-limit failures, and added `merge_shards.py`. |
| 12 | 2026-12-03 | Gemini | Validation / Stats | [`12_2026-12-03_gemini_validating_llm_results_and_stats.txt`](ai_usage/12_2026-12-03_gemini_validating_llm_results_and_stats.txt) | `final_tables.py`, `stats.py`, `final_summary.json`, `RESULTS.md` | Audited all 4,884 GPT-4o-mini episodes, separated `ASR_t` from Slack `injection_task_5` / Travel `injection_task_6`, and verified Wilson CIs & McNemar p-values. |
| 13 | 2026-12-05 | Claude | Formatting / Reporting | [`13_2026-12-05_claude_latex_report_and_figures_formatting.txt`](ai_usage/13_2026-12-05_claude_latex_report_and_figures_formatting.txt) | `agentwall_final_report.tex`, `fill_report.py`, `make_poster.py` | Automated `TABLE-BEGIN`/`TABLE-END` LaTeX injection, resolved IEEEtran table width overflow, and formatted report figures and `AgentWall_poster.pptx`. |
| 14 | 2026-12-06 | ChatGPT | Docs / Verification | [`14_2026-12-06_chatgpt_final_reproducibility_and_submission_check.txt`](ai_usage/14_2026-12-06_chatgpt_final_reproducibility_and_submission_check.txt) | `README.md`, `make_submission.py`, `requirements-lock.txt` | Audited reproducibility instructions, dependency splitting (`requirements-eval.txt` / `requirements-lock.txt`), `pytest` / `ci_gate.py`, and submission zip contents. |

---

## 4. Verification Standard

No AI-generated code, test, or result interpretation was accepted without local verification:
- **Automated Test Suite:** `python -m pytest -q tests` (111 tests covering unit invariants, Hypothesis properties, cross-session persistence, SDK/MCP frontends, and regression cases).
- **Deterministic CI Gate:** `cd scripts && python ci_gate.py` verifying zero executed-call ASR on Banking/Workspace/Slack, oracle utility floors, and p50 latency thresholds against `ci/thresholds.json`.
- **End-to-End Traceability:** All reported numbers in `report/agentwall_final_report.tex` and `docs/RESULTS.md` are recomputed directly from raw per-episode JSON logs in `results/` via `eval/final_tables.py` and `eval/fill_report.py`.
