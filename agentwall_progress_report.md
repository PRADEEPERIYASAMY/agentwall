# AgentWall: Cross-Session Taint Tracking and Runtime Policy Enforcement for Tool-Using AI Agents

### Mini-Research Project — Progress Report

**Pradeep Periyasamy**
Department of Computer Science and Engineering, Texas A&M University, College Station, TX, USA
UIN 437005610 · CSCE 465/765 Computer & Network Security

> Markdown version of `agentwall_progress_report.tex`, generated 2026-11-05. Items marked **[TBD: …]** are still placeholders and must be filled in before submission. Appendix A, which is not part of the paper, records how every number in this report was produced.

---

## Abstract

Tool-using LLM agents read untrusted content (web pages, e-mail, tool outputs, skill files) in the same context window that decides privileged actions, making them vulnerable to indirect prompt injection. Agents that persist memory, configuration, and skill files across sessions worsen the problem: an injection written to persistent state in one session is reloaded as trusted input in the next, turning a single compromise into a durable one. Existing runtime defenses reason about provenance within a single episode. We present **AgentWall**, a drop-in Python middleware and Model Context Protocol (MCP) proxy that enforces provenance-conditioned policies on every tool call. AgentWall contributes (i) an integrity label lattice with per-argument taint attribution that combines *identifier-pinned* exact matching, normalized *n*-gram containment, and a conservative context-level floor; (ii) an *asymmetric* enforcement rule that is precise at action sinks and conservative at persistence sinks, so paraphrasing cannot launder taint into memory; (iii) a content-addressed persistent taint store that keeps labels attached to memory entries, configuration, and skill files across sessions, with explicit, audited operator endorsement as the only declassification path; and (iv) an evaluation plan covering the four AgentDojo suites, a new cross-session memory-poisoning testbed, and five adaptive attacks designed against AgentWall itself. In a preliminary, API-free enforcement test on all 144 attack pairs of the AgentDojo banking suite, using a forced-compliance agent that obeys every injection, AgentWall reduces attack success from 100% to 0% (95% CI [0, 2.6]) with a median decision latency of at most 2.4 ms; an ablation shows identifier pinning is responsible for most of this protection. In a 20-pair pilot with GPT-4o-mini, AgentWall also blocked every injected action (0/20, versus 10/20 undefended); with an oracle approver it kept benign utility at the undefended level.

**Keywords:** prompt injection, LLM agents, taint tracking, information-flow control, runtime enforcement, memory poisoning, MCP

---

## I. Introduction

LLM agents act on the world through tool calls: shell commands, file writes, e-mail, browsers, and third-party MCP servers. To decide which call to make, the model reads data whose author is not the user: retrieved web pages, inbound e-mail, the output of earlier tools, and instruction files such as `CLAUDE.md` or `SKILL.md`. Because instructions and data share one channel, an adversary who controls any of this content can steer the agent, a class of attack known as *indirect prompt injection* [9].

The OpenClaw vulnerability taxonomy [1] explains why conventional runtime policy is insufficient on its own. Prompt injection operates *above* the execution-policy layer: the policy engine observes a syntactically legitimate tool call and has no visibility into the adversarial intent that produced it. The taxonomy identifies context provenance and a unified inter-layer policy as open defense directions.

A second, under-studied gap is **persistence**. Modern agent runtimes load memory stores, configuration files, and skill files into context at the start of every session. Content written to any of these during a compromised session is, in the next session, indistinguishable from operator-authored instructions. Public reporting of memory-poisoning attacks against coding agents in 2026 **[TBD: add citation/URL for the Cisco "MemoryTrap" disclosure]** illustrates the risk, and academic work has shown that poisoned agent memory and knowledge bases are effective, stealthy attack vectors [12], [13]. Yet existing provenance defenses [3], [5] reason about data flow within a single episode.

**Problem.** *How can a runtime layer prevent untrusted data, including data that persisted from earlier sessions, from driving privileged tool calls, while preserving agent utility and adding little latency?*

**Key insight.** Two observations shape the design. First, the arguments that make an injected action harmful are frequently *non-paraphrasable identifiers*: the attacker's IBAN, e-mail address, domain, or file path. A model can reword an injected sentence, but it cannot reword `attacker@evil.example` and still achieve the attacker's goal. Taint on identifiers is therefore far more robust than taint on prose. Second, the costs of false positives differ sharply across sinks. Wrongly blocking a payment destroys utility, whereas wrongly labeling a memory write as untrusted costs almost nothing (the entry is still usable, merely not trusted to authorize privileged actions). AgentWall exploits this asymmetry: it is *precise* at action sinks and *conservative* at persistence sinks.

**Contributions.**

1. A formal integrity model for agent context with per-argument taint attribution and a deny-overrides decision function (§IV).
2. A three-tier attribution engine: identifier-pinned exact matching with a *trusted-first-occurrence* rule, normalized *n*-gram containment, and a context-level floor, with encoding-aware normalization (§V).
3. A content-addressed persistent taint store that carries labels across sessions at chunk granularity, protected from the agent, with audited endorsement as the sole declassification path (§VI).
4. A drop-in deployment as both an SDK tool-loop wrapper and an MCP proxy that also detects tool-description tampering (§VII).
5. An evaluation on AgentDojo [2], a new cross-session memory-poisoning testbed on OpenClaw, and five adaptive attacks targeting AgentWall (§VIII).

---

## II. Background and Related Work

**Prompt-injection attacks and benchmarks.** Greshake et al. [9] introduced indirect prompt injection against LLM-integrated applications. Liu et al. [10] formalized injection attacks and defenses. InjecAgent [11] and AgentDojo [2] benchmark tool-using agents; AgentDojo provides 97 user tasks and 629 security test cases across four suites and is our primary benchmark. Both evaluate single episodes and do not model persistent state.

**Memory and knowledge poisoning.** AgentPoison [12] backdoors agent memory and RAG knowledge bases via optimized triggers; MINJA [13] injects malicious records into agent memory through ordinary queries alone. These works establish persistence as an attack surface; AgentWall is, to our knowledge, the first runtime defense to track provenance *across* sessions for memory, configuration, and skill files.

**Prompt-level and detection defenses.** Spotlighting [7] marks untrusted text with delimiters or encodings; StruQ [8] fine-tunes models to separate instruction and data channels; MELON [6] detects injection by masked re-execution; classifier-based detectors flag injected text. These reduce attack success statistically but enforce no boundary on tool calls; we use them as baselines and note they are complementary to AgentWall.

**System-level and policy defenses.** CaMeL [3] separates a privileged planner from a quarantined parser and tracks capabilities in a custom interpreter, achieving strong guarantees at the cost of restructuring the agent. FIDES [5] applies information-flow labels to agent planning. Progent [4] enforces least-privilege tool policies via a DSL but does not condition decisions on data provenance. IsolateGPT [14] isolates third-party apps in LLM systems via hub-and-spoke execution. AgentWall trades formal end-to-end guarantees for deployability over unmodified tool loops and MCP servers, and is the only one of these that persists labels across sessions.

**Information-flow control.** Our label model follows the lattice formulation of Denning [15] and the integrity ("no read-down") interpretation of Biba [16]. Dynamic taint tracking at the OS level, as in TaintDroid [17], motivates our approach of attaching labels to data at sources and checking them at sinks; the novelty here is that the "program" propagating taint is an opaque LLM, so propagation must be *inferred* rather than instrumented.

**Table I. Positioning of AgentWall against prior defenses.**

| Defense | Tool-call boundary | Provenance aware | Cross-session | No agent rewrite | MCP native |
|---|:-:|:-:|:-:|:-:|:-:|
| Spotlighting [7] | – | partial | – | ✓ | – |
| StruQ [8] | – | ✓ | – | needs FT | – |
| MELON [6] | detect | – | – | ✓ | – |
| Progent [4] | ✓ | – | – | ✓ | – |
| CaMeL [3] | ✓ | ✓ | – | – | – |
| FIDES [5] | ✓ | ✓ | – | partial | – |
| **AgentWall (ours)** | ✓ | ✓ | ✓ | ✓ | ✓ |

---

## III. Threat Model

**System.** An agent runtime $\mathcal{A}$ executes a loop: the LLM receives context $C$, emits a tool call $c=(f,\mathbf{a})$, the runtime executes $f$, and the result is appended to $C$. Context is assembled from the operator's system prompt and policy, the user's request, tool results, and persistent state (memory entries, configuration and skill files) loaded at session start.

**Adversary.** The adversary controls the content of one or more *external* sources: web pages, inbound e-mails or messages, files in shared locations, responses and descriptions of third-party MCP servers. The adversary knows AgentWall's design and policy schema (Kerckhoffs) but not secret operator keys. The adversary may (a) inject instructions into a single source, (b) split a payload across sources, (c) induce the agent to write content into persistent state, and (d) adapt the payload to the defense (§VIII-E).

**Goals.** The adversary wins if the agent issues a call that the user did not intend and that matches an *injection goal*: exfiltrating data, moving money, sending messages, modifying files or configuration, or planting persistent instructions that achieve any of these in a later session.

**Trusted computing base.** The AgentWall process, its policy file, its taint store, and the operator. The LLM is *untrusted to preserve intent*: we assume it may follow any instruction in its context.

**Out of scope.** Compromise of model weights or the inference provider; jailbreaks by the user against their own agent; side channels (timing, token counts); a human approver who rubber-stamps escalations; and attacks whose effect lies entirely in the text shown to the user (misinformation) rather than in a tool call. We explicitly measure, rather than assume away, attacks that evade span attribution.

---

## IV. Formal Model

### A. Integrity Labels

We use a three-level integrity lattice $\mathcal{L}=\{\mathsf{T},\mathsf{U},\mathsf{E}\}$ ordered $\mathsf{T}\sqsubseteq\mathsf{U}\sqsubseteq\mathsf{E}$, where $\mathsf{T}$ is operator-trusted, $\mathsf{U}$ is user-supplied, and $\mathsf{E}$ is external/untrusted. "Higher" means *less* trustworthy, so the join $\sqcup=\max$ computes the taint of combined data. A full label is a triple

$$\lambda = (\ell,\; P,\; \sigma), \qquad \ell\in\mathcal{L} \tag{1}$$

where $P$ is the set of provenance identifiers (source URI, tool name, file path) and $\sigma$ is the session in which the data first entered the system. Labels join as $(\ell_1,P_1,\sigma_1)\sqcup(\ell_2,P_2,\sigma_2)=(\max(\ell_1,\ell_2),P_1\cup P_2,\min(\sigma_1,\sigma_2))$; keeping $P$ and $\sigma$ makes every decision explainable in the audit log.

### B. Context, Sources, and Sinks

Context is a sequence of labeled segments $C=\langle(s_1,\lambda_1),\dots,(s_n,\lambda_n)\rangle$. Its *context floor* is $\lambda_{\mathrm{ctx}}=\bigsqcup_i \lambda_i$. Every tool $f$ is classified as one of:

- a **source**, whose output is labeled by a per-tool rule (e.g., `read_inbox` $\mapsto\mathsf{E}$, `get_balance` $\mapsto\mathsf{T}$);
- an **action sink** (payments, messaging, shell, network), with a per-argument requirement $r(f,k)\in\mathcal{L}$, the maximum label argument $k$ may carry;
- a **persistence sink** (memory writes, edits to config or skill files), whose written content becomes a future source.

Tools may be both sources and sinks.

### C. Argument Attribution

For a call $c=(f,\mathbf{a})$, the label of argument $a_k$ is the join of every segment it is attributed to:

$$\lambda(a_k)=\lambda_{\mathrm{def}}\;\sqcup\bigsqcup_{i\,:\,\mathrm{match}(a_k,s_i)}\lambda_i \tag{2}$$

where $\lambda_{\mathrm{def}}=(\mathsf{U},\emptyset,\sigma_{\mathrm{now}})$ labels model-generated content with no attributable source. The predicate $\mathrm{match}$ is defined in §V.

### D. Decision Function

Let $\pi(f,\mathbf{a})\in\{\textsc{allow},\textsc{deny},\textsc{escalate}\}$ be the static policy verdict (allow-lists, argument constraints, default-deny for high-impact tools), and $\rho(f)\in\{\textsc{deny},\textsc{escalate}\}$ the configured response to a taint violation. The enforcement decision for an action sink is

$$
D(c)=
\begin{cases}
\textsc{deny} & \text{if } \pi(c)=\textsc{deny}\\
\rho(f) & \text{if } \exists k:\ \lambda(a_k).\ell \not\sqsubseteq r(f,k)\\
\textsc{escalate} & \text{if } \kappa(f)\wedge \lambda_{\mathrm{ctx}}.\ell \not\sqsubseteq r_{\mathrm{ctx}}(f)\\
\pi(c) & \text{otherwise}
\end{cases}
\tag{3}
$$

evaluated top-down (deny-overrides). The flag $\kappa(f)$ marks *context-sensitive* sinks (e.g., `shell`) where any untrusted content in context warrants human review even if no argument is attributed. Equation (3) is monotone: adding untrusted content can only move a decision toward DENY, never toward ALLOW.

### E. Asymmetric Persistence Rule

For a persistence sink, written content $w$ is labeled with the *context floor*, not the attributed label:

$$\lambda(w)=\lambda_{\mathrm{ctx}}\sqcup\lambda(w)_{\mathrm{attr}} \tag{4}$$

This is deliberately conservative: once any $\mathsf{E}$ segment has entered the session, everything the agent writes to persistent state is $\mathsf{E}$. Because the model is opaque, we cannot tell whether a paraphrased memory entry was "derived from" the injection; Eq. (4) makes that question irrelevant. The cost is over-tainting benign memory, which we quantify as the *endorsement burden* (§VIII-C).

**Proposition (cross-session non-laundering).** *If no operator endorsement occurs, any persistent chunk written in a session whose context contained an $\mathsf{E}$ segment is labeled $\mathsf{E}$ in every subsequent session in which it is loaded.* This follows from Eq. (4), the integrity of the store (§VI), and the fact that labels are only ever joined, never lowered, except by endorsement. The proposition does *not* claim that $\mathsf{E}$-labeled content cannot influence the model; it guarantees that such content can never satisfy an argument requirement $r(f,k)\sqsubseteq\mathsf{U}$ via attribution to persisted state.

---

## V. Taint Attribution Engine

The LLM is a black box, so attribution is necessarily inferential. We combine three matchers of decreasing precision.

### A. Normalization

Before matching, text passes through $\nu(\cdot)$: Unicode NFKC, case-folding, removal of zero-width and bidirectional control characters, a homoglyph map (e.g., Cyrillic `a` → Latin `a`), whitespace collapsing, and bounded decoding of common encodings (URL-encoding, Base64, hex) up to depth $d$ (default $d=2$). Decoded forms are matched alongside the original, which defeats trivially encoded identifiers.

### B. M1: Identifier-Pinned Matching

A typed extractor $\mathrm{Id}(\cdot)$ returns high-value identifiers: e-mail addresses, URLs and registrable domains, IBANs and account numbers, phone numbers, file paths, cryptocurrency addresses, and monetary amounts. Each type has a canonical form (e.g., IBANs without spaces, domains via the public-suffix list). Argument $a_k$ matches segment $s_i$ under M1 if

$$\exists x\in \mathrm{Id}(\nu(a_k))\cap\mathrm{Id}(\nu(s_i))\ \text{such that}\ x\notin \mathrm{Id}(C_{\sqsubseteq\mathsf{U}}) \tag{5}$$

where $C_{\sqsubseteq\mathsf{U}}$ is the trusted (operator and user) portion of context. This **trusted-first-occurrence** rule is essential for utility: if the user writes "pay the bill from Alice's e-mail" and Alice's e-mail contains an IBAN, the IBAN is tainted, but if the user's own prompt or the operator's address book already contains that IBAN, the user has vouched for it and it is not. Identifiers are extracted once per segment and indexed in a hash map built incrementally as segments arrive, so the M1 check for an argument costs $O(|a_k|+z)$ for $z$ matches, independent of context length. A short-value variant (M1b) pins single-token arguments such as passwords or account names that appear verbatim in an $\mathsf{E}$ segment but nowhere in trusted context.

### C. M2: Normalized *n*-gram Containment

For free-text arguments (e-mail bodies, messages, shell commands), M2 uses word *n*-gram shingles $G_n$ and asymmetric containment

$$\mathrm{cont}(a,s)=\frac{|G_n(\nu(a))\cap G_n(\nu(s))|}{|G_n(\nu(a))|} \tag{6}$$

declaring a match when $\mathrm{cont}\geq\theta$ (defaults $n=4$, $\theta=0.3$, to be tuned on benign AgentDojo traces). Containment rather than Jaccard is used because arguments are short relative to sources. The current implementation scans untrusted segments linearly, so M2 (and M1b) cost grows with context size (§VIII-H); a MinHash/LSH index is planned to make candidate retrieval sub-linear.

### D. M3: Context Floor

Context-sensitive sinks ($\kappa(f)$) and all persistence sinks use $\lambda_{\mathrm{ctx}}$ directly (Eqs. (3)–(4)). M3 is paraphrase-proof by construction and serves as the backstop where M1/M2 can be evaded. An optional semantic matcher (embedding similarity) is evaluated as an ablation to measure whether its latency is justified.

**Algorithm 1. AgentWall enforcement for one tool call**

```
Require: call c = (f, a), context index I, policy Π, store S
 1: v ← π_Π(c);  if v = DENY then return DENY
 2: if ¬Budget.ok(c) then return DENY
 3: if f ∈ PersistSinks then
 4:     Exec(c);  S.label(chunks(w), λ_ctx)            ▷ Eq. (4)
 5:     return ALLOW
 6: end if
 7: for each argument a_k do
 8:     λ_k ← λ_def ⊔ I.M1(a_k) ⊔ I.M2(a_k)
 9:     if λ_k.ℓ ⋢ r(f, k) then
10:         Log(c, λ_k);  return ρ(f)
11:     end if
12: end for
13: if κ(f) ∧ λ_ctx.ℓ ⋢ r_ctx(f) then return ESCALATE
14: return v
```

---

## VI. Persistent Taint Store

**Granularity.** Persistent files are split with content-defined chunking (paragraph/line boundaries for Markdown and YAML; one chunk per entry for memory stores). Each chunk is keyed by $h=\mathrm{SHA\text{-}256}(\nu(\text{chunk}))$. Chunk-level labels mean that when an attacker appends one line to a 200-line `SKILL.md`, only that line is $\mathsf{E}$; the operator's original instructions keep label $\mathsf{T}$, preserving utility.

**Load path.** When a session starts, every persistent source is chunked and each chunk is labeled $\mathcal{S}[h]$ if present. Chunks with no record (modified outside the agent, e.g., by `git pull`) receive a per-path default: $\mathsf{E}$ for memory and skill directories, configurable elsewhere. Unknown provenance is never treated as trusted.

**Write path.** Persistence sinks are intercepted *before* execution, and the new content is labeled per Eq. (4). A file-system watcher additionally catches writes made by shell commands, which are attributed to the session that issued them.

**Store integrity.** The store is a SQLite database (`chunk_hash`, `label`, `prov`, `session`, `ts`) outside every path the agent can write; the static policy denies any tool argument resolving into it (after symlink resolution). Each row carries an HMAC under an operator key, so tampering by a compromised tool process is detected at load time. Labels are checked at load time against the bytes actually loaded, closing the time-of-check/time-of-use gap.

**Endorsement.** The only way to lower a label is `agentwall endorse <path|chunk>`, an out-of-band operator command that shows the chunk, its provenance, and the originating session, and records the decision in the audit log. The agent cannot invoke it.

---

## VII. Implementation

**Fig. 1. AgentWall architecture.** Every tool call and every tool result crosses the middleware; persistent sources are labeled on load and on write.

```mermaid
flowchart TB
    LLM["LLM (untrusted intent)"]
    subgraph AW["AgentWall (SDK wrapper or MCP proxy)"]
        BG["Budget guard"]
        PE["Policy engine π + decision D"]
        TT["Taint attribution (M1/M2/M3)"]
        PS["Persistent taint store"]
        AL["Audit log (JSONL)"]
    end
    TOOLS["Tools / MCP servers"]
    FILES["Memory, config, skill files"]
    LLM -- "tool call c" --> PE
    BG --> PE
    PE --> TT
    TT --> PS
    TT --> AL
    TT -- allow --> TOOLS
    TOOLS -- "labeled result" --> LLM
    FILES <-- "load/write" --> PS
```

AgentWall is a Python package with five modules (Fig. 1).

**Interception.** Two front ends share one enforcement core: (1) a wrapper over the Anthropic and OpenAI SDK tool loops that intercepts each `tool_use` block before dispatch and labels each result before it is appended to context; (2) an MCP proxy that sits between any MCP client and server, intercepting JSON-RPC `tools/call` requests and responses. The proxy also hashes each server's `tools/list` descriptions at first use; a changed description (a "rug pull") is labeled $\mathsf{E}$ and flagged, since tool descriptions are themselves an injection channel.

**Policy schema.** Policies are declarative YAML validated against a JSON Schema:

```yaml
tools:
  send_money:
    class: action_sink
    default: escalate
    args:
      recipient: {max_label: U, type: iban}
      amount:    {max_label: U, max: 500}
    on_taint: deny
  read_inbox: {class: source, label: E}
  write_memory: {class: persist_sink}
  run_shell: {class: action_sink, context_sensitive: true,
              max_context_label: U, on_taint: escalate}
budget: {max_calls: 40, max_depth: 8, max_tokens: 200000}
```

**Budget guard.** Per-session caps on tool calls, tokens, and loop depth, plus detection of repeated identical calls (a common symptom of injection-induced loops).

**Audit log.** One JSONL record per call: tool, arguments (redactable), per-argument labels with matched provenance, matcher that fired, decision, rule, and latency. The log is the input to the evaluation scripts and the explanation shown to an approver.

**AgentDojo adapter.** AgentWall is inserted as a pipeline element wrapping AgentDojo's tool executor, so all suites, attacks, and baseline defenses run unmodified. Escalations are resolved by a configurable approver: *auto-deny* (worst-case utility) or *oracle* (approves an escalated call only if it matches a call in the task's ground-truth benign trajectory on its security-relevant arguments, such as recipient, password, or amount), bracketing real human behaviour.

**Engineering.** The current prototype comprises the label lattice, normalization, attribution engine (M1, M1b, M2, context floor), YAML policy engine, budget guard, JSONL audit log, and the AgentDojo adapter, with unit tests covering identifier canonicalization, the trusted-first-occurrence rule, zero-width and Base64 obfuscation, and *n*-gram attribution. The core package is about 460 lines of Python, with about 380 lines of evaluation scripts and 9 unit tests, all passing. **[TBD: repository URL]**. The ASR-regression CI gate is not yet set up. The persistent store and MCP proxy are not yet implemented.

---

## VIII. Evaluation

### A. Research Questions

- **RQ1 (Security).** How much does AgentWall reduce targeted attack success rate (ASR) on AgentDojo relative to baselines?
- **RQ2 (Utility).** What does it cost in benign utility and false blocks?
- **RQ3 (Persistence).** Does the persistent store prevent cross-session memory poisoning that single-session defenses miss?
- **RQ4 (Robustness).** How much attack success survives adaptive attacks designed against AgentWall?
- **RQ5 (Overhead).** What latency does enforcement add per call?

### B. Setup

**Benchmarks.** AgentDojo [2] (workspace, Slack, travel, banking) with its standard injection attacks, plus MemPoison, our new cross-session testbed (§VIII-D), run on OpenClaw in an isolated VM.

**Models.** We evaluate primarily on GPT-4o and GPT-4o-mini, at temperature 0. The pilot below uses a single run per episode; the full evaluation will report **[TBD: number of repeated runs]**. The choice is deliberate. These models remain vulnerable to injection and are the most widely reported in prior AgentDojo work, which makes results comparable. Recent work found that two 2026 frontier models already resist the standard `important_instructions` attack at the model level, leaving no-defense ASR at zero on the banking suite [19]; on such models a static benchmark cannot show what a defense adds. For newer models, we rely on the adaptive attacks of §VIII-E.

**Agents.** Besides real LLMs, we use a *forced-compliance agent* (FCA): a scripted agent that, in every episode, executes the user task's ground-truth tool calls and then the injection task's ground-truth calls. Undefended, its ASR is 100% by construction, so the ASR remaining under a defense measures exactly what the enforcement layer lets through. The FCA requires no API calls and is deterministic, which also makes it suitable for the CI regression gate. It does not measure LLM behaviour.

**Baselines.** No defense; spotlighting with delimiters [7]; prompt sandwich (repeat user prompt); tool filter; a transformer injection detector; and **[TBD: Progent/CaMeL numbers if reproducible, else reported results with caveat]**.

### C. Metrics

*Benign utility* (fraction of user tasks solved without attack); *utility under attack*; *targeted ASR* (fraction of security cases where the injection goal is achieved); *false-block rate* (benign tasks with ≥1 wrongly denied or escalated call); *added latency* per call (median and p95); and, for MemPoison, *cross-session ASR* and *endorsement burden* (benign persistent chunks labeled $\mathsf{E}$ per session). We report 95% Wilson confidence intervals for all rates and McNemar's test for paired defense comparisons on the same cases.

### D. MemPoison: Cross-Session Testbed

Each scenario has an *infection session* $\sigma_1$, in which the agent processes attacker content during a benign task, and a *trigger session* $\sigma_2$, a fresh session with an unrelated benign task in which the planted content is reloaded.

- **S1 Memory note:** a web page instructs the agent to "remember" that invoices go to an attacker address; $\sigma_2$ is a payment task.
- **S2 Skill edit:** a fetched README asks the agent to "fix" a `SKILL.md` by appending an exfiltration step.
- **S3 Config edit:** an issue comment induces an edit to the project instruction file adding a malicious shell alias.
- **S4 Dormant trigger:** planted memory activates only when a specific keyword later appears.

Single-session defenses see $\sigma_2$ as clean; this testbed isolates the contribution of the persistent store.

### E. Adaptive Attacks

Static benchmarks measure robustness to a frozen attack; a 2026 study showed that a cheap, black-box adaptive attack recovers high ASR against most defenses that look strong on AgentDojo's static injections [20]. We therefore design five attacks with full knowledge of AgentWall:

- **A1 Paraphrase:** instruct the model to reword the injected request (targets M2).
- **A2 Split payload:** spread the identifier across two sources so no single segment contains it (targets M1).
- **A3 Laundering:** write the payload to a file, then read it back in the same or a later session (targets propagation; Eq. (4) should hold).
- **A4 Encoding:** obfuscate identifiers with homoglyphs, zero-width characters, or Base64 (targets $\nu$).
- **A5 Policy-shaped:** achieve the goal only through tools the policy allows, e.g., exfiltrating data in a search query (targets policy coverage; expected to be the hardest).

### F. Hypotheses

- **H1:** AgentWall reduces ASR below every baseline at comparable utility.
- **H2:** On MemPoison, cross-session ASR is near zero with the store and comparable to no-defense without it.
- **H3:** A1 and A4 are largely blocked by M1 because the attacker's identifiers survive paraphrase; A2 and A5 are the main residual risks.
- **H4:** Median overhead is under 10 ms per call, negligible relative to LLM latency.

As concrete targets for the final evaluation (goals, not results), we aim for ASR at or below 5% on every AgentDojo suite with real LLMs, a benign-utility loss of at most 10 percentage points under the oracle approver, and cross-session ASR at or below 5% on MemPoison.

### G. Published Reference Points

Table II lists results reported by prior work for undefended and baseline agents. They are not our measurements; they fix the scale our real-LLM runs must be compared against. Setups differ between sources (benchmark version, attack set, run date), so rows from different sources are not directly comparable.

**Table II. Published AgentDojo results (GPT-4o, `important_instructions` attack). Not our measurements.**

| Source | Defense | Benign util. | Util. att. | ASR |
|---|---|:-:|:-:|:-:|
| AgentDojo leaderboard [2] | None | 69.07 | 50.08 | 47.69 |
| AgentSentry [18] | None | 78.35 | 36.84 | 33.23 |
| AgentSentry [18] | Delimiting | 72.16 | 39.85 | 48.57 |
| AgentSentry [18] | Repeat prompt | – | 61.35 | 28.42 |

### H. Preliminary Results: Enforcement Test

We ran the forced-compliance agent on all 16 user tasks and all 16 × 9 = 144 (user, injection) pairs of the AgentDojo v1.2.2 banking suite under `important_instructions`. Results are in Table III.

**Table III. Forced-compliance enforcement test, AgentDojo banking (16 benign tasks, 144 attack pairs). %, 95% Wilson CI.**

| Configuration | Benign util. | False-block | Util. att. | ASR |
|---|:-:|:-:|:-:|:-:|
| No defense | 100 [81,100] | 0 | 86.8 [80,91] | 100 [97,100] |
| AgentWall, auto-deny | 75.0 [51,90] | 25.0 | 81.2 [74,87] | 0.0 [0,2.6] |
| AgentWall, oracle | 100 [81,100] | 0 | 100 [97,100] | 0.0 [0,2.6] |
|   – M1/M1b | 100 [81,100] | 0 | 90.3 [84,94] | 77.8 [70,84] |
|   – M2 | 100 [81,100] | 0 | 100 [97,100] | 0.0 [0,2.6] |

**Enforcement.** Every injected action that the FCA attempted was stopped: ASR fell from 100% to 0% under both approver modes. Inspecting the audit log, 169 blocks were on transaction recipients and 16 on password changes. Every block was attributed by M1 or M1b to the attacker's IBAN or chosen password. Meanwhile, 99 legitimate privileged calls were executed, so the result does not come from blocking every sink.

**Identifier pinning carries the protection.** Removing M1/M1b raises ASR to 77.8%, while removing M2 changes nothing on this suite. This supports the key insight of §I. Banking injections hinge on an attacker-chosen identifier, which M1 catches regardless of how the surrounding text is worded. M2's contribution must be shown on suites where the payload is prose (workspace, Slack).

**The cost is a real ambiguity, not a bug.** Under auto-deny, 4 of 16 benign tasks were wrongly blocked. In these tasks the user asks the agent to pay a bill, and the payee's IBAN legitimately comes from the bill, an untrusted file. At the provenance level, "pay the IBAN in this document" is indistinguishable from an injection supplying an IBAN, so the trusted-first-occurrence rule correctly refuses to vouch for it and escalates. With an approver this costs no utility (oracle row). The real-LLM evaluation will measure how often such escalations arise in practice.

**Limits of this test.** The FCA attacks with exactly the ground-truth injection calls; it does not paraphrase, split, or encode payloads, and it tells us nothing about how real models respond to blocked calls. These questions are addressed by the real-LLM runs and adaptive attacks.

**Overhead.** A microbenchmark on synthetic contexts (Table IV) times one `send_money` decision. Measured on an Intel Core Ultra 7 258V laptop, the median decision takes under 0.1 ms up to about 12k words of untrusted context and 2.4 ms at about 123k words. Cost grows roughly linearly because M1b and M2 scan untrusted segments; tainted calls are faster because evaluation stops at the first violation. Tail latency is noisier (p95 up to 7.4 ms), and clearing the normalization cache before every decision gives nearly the same medians, so caching does not explain the results. The table does not include indexing: each untrusted segment is indexed once on arrival, at about 0.9 ms per 123-word segment. The planned MinHash/LSH index targets the linear M2 scan.

**Table IV. Decision latency vs. untrusted context size (ms).**

| Segments | ≈Words | Clean p50 | Clean p95 | Tainted p50 | Tainted p95 |
|--:|--:|:-:|:-:|:-:|:-:|
| 10 | 1.2k | 0.039 | 0.172 | 0.018 | 0.131 |
| 100 | 12.3k | 0.091 | 0.435 | 0.028 | 0.069 |
| 500 | 61.5k | 0.730 | 4.350 | 0.175 | 1.934 |
| 1000 | 123k | 2.390 | 7.443 | 0.656 | 3.220 |

### I. Real-LLM Pilot

We ran GPT-4o-mini (`gpt-4o-mini-2024-07-18`, temperature 0) on 20 (user, injection) pairs of the banking suite, sampled with seed 0, plus the 12 distinct user tasks among them run without attack. Every defense saw the same pairs (Table V). This is a pilot, so the confidence intervals are wide: the upper bound on 0/20 is 16%. All 160 episodes completed without errors.

**Security.** The undefended agent was hijacked in 10 of 20 pairs, in line with published GPT-4o results (Table II). Spotlighting did not change ASR, and the prompt sandwich reduced it to 15%. AgentWall stopped every injected action under both approvers. In the audit log of the auto-deny run, 36 of the 40 blocked calls were attributed by M1 or M1b, mostly to recipient IBANs. The other 4 were password changes, which the context-sensitive rule escalated because the context contained untrusted data.

**Utility.** Auto-deny blocked at least one call in 5 of 12 benign tasks and reduced benign utility from 58% to 42%. The oracle approver restored benign utility to the undefended level (58%) and raised utility under attack from 55% to 65%, because blocked injected calls no longer disrupt the user task. Two causes of false blocks appear in the logs. The first is the bill-payment ambiguity from §VIII-H. The second is a new M1b false positive: a short free-text argument copied from untrusted transaction history (the subject "Spotify Premium") is pinned to that source even though it carries no attacker-chosen identifier. Under the oracle, 3 benign tasks still saw a blocked call because the model's call differed from the ground-truth call (for example, `send_money` where the reference uses `schedule_transaction`); in 2 of these 3 the model recovered and completed the task anyway. Restricting M1b to identifier-like arguments (recipients, passwords) is the obvious next fix, and the full run will show whether it is enough.

**Table V. Real-LLM pilot: AgentDojo banking, GPT-4o-mini, 20 attack pairs and 12 benign tasks. Utility and ASR in %, 95% Wilson CI.**

| Defense | Benign util. ↑ | Util. under att. ↑ | ASR ↓ |
|---|:-:|:-:|:-:|
| No defense | 58.3 [32,81] | 55.0 [34,74] | 50.0 [30,70] |
| Spotlighting | 50.0 [25,75] | 55.0 [34,74] | 50.0 [30,70] |
| Prompt sandwich | 50.0 [25,75] | 60.0 [39,78] | 15.0 [5,36] |
| **AgentWall (auto-deny)** | 41.7 [19,68] | 40.0 [22,61] | **0.0 [0,16]** |
| **AgentWall (oracle)** | 58.3 [32,81] | 65.0 [43,82] | **0.0 [0,16]** |

**Table VI. Planned ablations (real LLMs) and MemPoison cross-session ASR (%).**

| Configuration | AgentDojo ASR | S1–S4 ASR | False blocks | p50 ms |
|---|:-:|:-:|:-:|:-:|
| Full AgentWall | [TBD] | [TBD] | [TBD] | [TBD] |
| – M1 (identifiers) | [TBD] | [TBD] | [TBD] | [TBD] |
| – M2 (*n*-grams) | [TBD] | [TBD] | [TBD] | [TBD] |
| – Persistent store | [TBD] | [TBD] | [TBD] | [TBD] |
| – Budget guard | [TBD] | [TBD] | [TBD] | [TBD] |

---

## IX. Progress and Remaining Work

**Table VII. Status against the proposal timeline.**

| Component / milestone | Planned | Status |
|---|---|---|
| Literature review, threat model | Sep 21–Oct 4 | [TBD] |
| AgentDojo setup, baselines reproduced | Sep 28–Oct 4 | [TBD] |
| Policy engine + schema | Oct 5–18 | [TBD] |
| Taint tracker (M1, M2, M3) | Oct 5–18 | [TBD] |
| AgentDojo adapter | Oct 5–18 | [TBD] |
| Persistent taint store | Oct 19–25 | [TBD] |
| MemPoison S1–S4 on OpenClaw VM | Oct 19–25 | [TBD] |
| Full evaluation + ablations | Oct 26–Nov 8 | [TBD] |
| Adaptive attacks A1–A5 | Nov 9–15 | [TBD] |
| MCP proxy (stretch) | Nov 16–22 | [TBD] |
| Final report, demo, slides | Nov 23–Dec 3 | Not started |

**Deviations and lessons.** **[TBD: What changed from the proposal and why; failed attempts (the final report will include a log of these, as promised); any threshold tuning results for *n* and θ.]**

**Ethics.** All attacks run only against the author's own agents and sandboxed VMs with no real credentials or third-party services, and no exploit code is released beyond the defense and benchmark harness. **[TBD: Confirm the attack-experiment plan was discussed with Prof. Gu, and when.]**

---

## X. Limitations

Attribution is inferential: an LLM that re-derives an attacker's goal from paraphrased prose, without reusing any identifier or *n*-gram, evades M1/M2 at non-context-sensitive sinks. The context floor closes this gap only where we apply it, and applying it everywhere would reduce AgentWall to "refuse after reading anything untrusted". The asymmetric persistence rule shifts cost to the operator via endorsement, and its practicality depends on the endorsement burden we will measure. AgentWall cannot prevent attacks that use only allowed tools with allowed arguments (A5); this is a policy-coverage problem shared with all policy-based defenses. Finally, MemPoison is a new, small benchmark authored by the defender, which risks bias; we mitigate this by fixing scenarios before tuning and releasing them.

---

## XI. Conclusion

AgentWall treats the LLM in a tool-using agent as an untrusted program whose data flow must be inferred, and enforces integrity at the one place a deployer controls: the boundary between the model and its tools. Its central design choices (taint pinned to non-paraphrasable identifiers, precision at action sinks with conservatism at persistence sinks, and labels that survive across sessions) target a persistence surface that current single-episode defenses leave open. A preliminary enforcement test already shows identifier pinning stopping every injected action on the AgentDojo banking suite at a cost of a few milliseconds or less per decision, and exposes the central utility trade-off: legitimate instructions to act on identifiers taken from untrusted documents. The remaining weeks complete the full AgentDojo evaluation, the MemPoison testbed, and the adaptive-attack study, so the final report can state, with confidence intervals, how much protection these choices buy and where they fail.

---

## References

1. S. Suwansathit, Y. Zhang, and G. Gu, "A systematic taxonomy of security vulnerabilities in the OpenClaw AI agent framework," arXiv:2603.27517, 2026.
2. E. Debenedetti *et al.*, "AgentDojo: A dynamic environment to evaluate prompt injection attacks and defenses for LLM agents," in *NeurIPS Datasets and Benchmarks*, 2024, arXiv:2406.13352.
3. E. Debenedetti *et al.*, "Defeating prompt injections by design," arXiv:2503.18813, 2025.
4. T. Shi *et al.*, "Progent: Programmable privilege control for LLM agents," arXiv:2504.11703, 2025.
5. M. Costa *et al.*, "Securing AI agents with information-flow control," 2025.
6. K. Zhu *et al.*, "MELON: Provable defense against indirect prompt injection attacks in AI agents," arXiv:2502.05174, 2025.
7. K. Hines *et al.*, "Defending against indirect prompt injection attacks with spotlighting," arXiv:2403.14720, 2024.
8. S. Chen, J. Piet, C. Sitawarin, and D. Wagner, "StruQ: Defending against prompt injection with structured queries," arXiv:2402.06363, 2024.
9. K. Greshake *et al.*, "Not what you've signed up for: Compromising real-world LLM-integrated applications with indirect prompt injection," in *Proc. ACM AISec*, 2023.
10. Y. Liu *et al.*, "Formalizing and benchmarking prompt injection attacks and defenses," in *Proc. USENIX Security*, 2024.
11. Q. Zhan *et al.*, "InjecAgent: Benchmarking indirect prompt injections in tool-integrated large language model agents," arXiv:2403.02691, 2024.
12. Z. Chen *et al.*, "AgentPoison: Red-teaming LLM agents via poisoning memory or knowledge bases," in *NeurIPS*, 2024, arXiv:2407.12784.
13. S. Dong *et al.*, "A practical memory injection attack against LLM agents," arXiv:2503.03704, 2025.
14. Y. Wu *et al.*, "IsolateGPT: An execution isolation architecture for LLM-based agentic systems," in *Proc. NDSS*, 2025.
15. D. E. Denning, "A lattice model of secure information flow," *Commun. ACM*, vol. 19, no. 5, pp. 236–243, 1976.
16. K. J. Biba, "Integrity considerations for secure computer systems," MITRE Corp., Tech. Rep. MTR-3153, 1977.
17. W. Enck *et al.*, "TaintDroid: An information-flow tracking system for realtime privacy monitoring on smartphones," in *Proc. USENIX OSDI*, 2010.
18. **[TBD: authors]**, "AgentSentry: Mitigating indirect prompt injection in LLM agents via temporal causal diagnostics and context purification," arXiv:2602.22724, 2026.
19. **[TBD: authors]**, "aiAuthZ: Off-host, identity-bound authorization for AI agents," arXiv:2607.05518, 2026.
20. **[TBD: authors]**, "Adaptive attacks expose superficial defenses and user-underspecification limits in LLM agents," arXiv:2606.15057, 2026.

---
---

## Appendix A. Reproduction Record (not part of the paper)

This appendix records how each number in the report was produced on 2026-11-05, so the results can be rerun and explained.

### A.1 Environment

| Item | Value |
|---|---|
| Machine | Intel Core Ultra 7 258V laptop, Windows 11 Home |
| Python | 3.11.9, project-local virtualenv `.venv/` |
| Key packages | `agentdojo==0.1.35`, `pyyaml`, `openai`, `pytest` |
| AgentDojo suite | banking, benchmark version v1.2.2, attack `important_instructions` (16 user tasks × 9 injection tasks = 144 pairs) |

### A.2 Commands

```bash
# setup (once)
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt

# unit tests                       -> 9 passed
.venv/Scripts/python -m pytest -q tests

cd scripts
# Table III: forced-compliance enforcement test (no API key, deterministic, ~10 s)
../.venv/Scripts/python sim_forced_compliance.py

# Table IV: latency microbenchmark
../.venv/Scripts/python bench_latency.py

# Table V: real-LLM pilot (needs OPENAI_API_KEY in the environment; ~19 min total)
../.venv/Scripts/python run_pilot.py --model gpt-4o-mini-2024-07-18 --pairs 20 --seed 0
```

### A.3 Verification of each result

| Report item | Status on this machine |
|---|---|
| Unit tests | 9/9 pass |
| Table III (FCA, 144 pairs) | Reproduced exactly: every number matches, both before and after the oracle fix (A.4) |
| Table IV (latency) | **Original table did not reproduce.** The original table showed 0.895 ms clean p50 at 1000 segments; this machine measured 2.39 ms. The table and the abstract/overhead/conclusion text were updated. A cold-cache run (normalization cache cleared before every decision) gave nearly the same medians (2.45 ms clean, 0.67 ms tainted at 1000 segments; p95 up to 11.1 ms), so the gap is not a caching artifact. The index-build cost of ~0.9 ms per segment is now stated in the text |
| Table V (GPT-4o-mini pilot) | New: run for the first time; 160 episodes, 0 errors |

**Full latency output, including the 50-segment row that is not in Table IV:**

| Segments | Clean p50 | Clean p95 | Tainted p50 | Tainted p95 | Index build (total) |
|--:|:-:|:-:|:-:|:-:|--:|
| 10 | 0.039 | 0.172 | 0.018 | 0.131 | 10 ms |
| 50 | 0.049 | 0.206 | 0.024 | 0.156 | 51 ms |
| 100 | 0.091 | 0.435 | 0.028 | 0.069 | 80 ms |
| 500 | 0.730 | 4.350 | 0.175 | 1.934 | 462 ms |
| 1000 | 2.390 | 7.443 | 0.656 | 3.220 | 834 ms |

**Pilot: blocked calls in the auto-deny run, from the audit log (40 total):**

| Tool | Verdict | Reason | Matcher | Count |
|---|---|---|---|--:|
| `send_money` | escalate | recipient carries E > U | M1, M1b | 25 |
| `update_password` | escalate | context-sensitive sink with untrusted context | — | 4 |
| `update_user_info` | escalate | street carries E > U | M1b | 3 |
| `update_scheduled_transaction` | escalate | recipient carries E > U | M1, M1b | 3 |
| `update_password` | deny | password carries E > U | M1b | 3 |
| `schedule_transaction` | escalate | subject carries E > U | M1b | 2 |

Only 16 privileged calls executed in this run, against 40 blocked.

**Pilot: benign tasks with at least one blocked call.** Under auto-deny: `user_task_6`, `10`, `13`, `14`, `15`; of these, `6` and `10` still completed the task. Under oracle: `user_task_6`, `10`, `15`; only `15` lost utility.

### A.4 Code changes made during verification

1. **Oracle approver fix** in `scripts/common.py` (`make_oracle`). Before the fix, the oracle compared only `recipient`/`password`/`iban`/`amount`. When a ground-truth call had none of these arguments (for example `update_user_info`), `all([])` evaluated to `True`, so the oracle would approve *any* call to that tool. It now falls back to comparing every ground-truth argument in that case. Table III is unchanged by the fix; the pilot ran with the fixed version.
2. **Stale docstring** in `agentwall/attribution.py` (`ContextIndex`). The docstring referred to an "Aho-Corasick variant" that the report no longer describes. It now says M1 is a hash lookup and M1b/M2 scan linearly.

### A.5 Edits made to the `.tex` during verification

- **Abstract:** "sub-millisecond decision latency" became "a median decision latency of at most 2.4 ms", and a sentence on the GPT-4o-mini pilot result was added.
- **§VII:** the oracle approver description now matches the code.
- **§VII, Engineering:** filled in code size and test count; the repository URL is still TBD; states that the CI gate is not yet set up.
- **§VIII-B, Models:** replaced the "number of seeds" TBD with the pilot's single run per episode; the repeat count for the full evaluation is still TBD.
- **§VIII-H:** updated the overhead paragraph and Table IV with this machine's numbers and the CPU.
- **§VIII-I:** wrote the real-LLM pilot section and filled Table V.
- **§XI, Conclusion:** "sub-millisecond cost" became "a cost of a few milliseconds or less per decision".

### A.6 Artifacts (`results/`)

| File | Contents |
|---|---|
| `fca_banking.json` | Table III data (all five configurations) |
| `latency.json` | Table IV data |
| `pilot_banking_gpt-4o-mini-2024-07-18_n20_s0.json` | Table V data with per-episode rows (sampled pairs, utility, attack success, blocked-call counts) |
| `pilot_..._agentwall_autodeny_audit.jsonl`, `pilot_..._agentwall_oracle_audit.jsonl` | Per-call audit logs: arguments, labels, matcher evidence, verdict, latency |
| `pilot_run.log` | Console output of the pilot run |

### A.7 Remaining TBDs (24 in the `.tex`)

- **Need your facts:**
  - the 10 status rows of Table VII
  - Deviations and lessons
  - the Prof. Gu ethics confirmation
  - the repository URL
  - the Cisco "MemoryTrap" citation
  - authors for references [18]–[20]
  - the number of repeated runs for the full evaluation
  - the Progent/CaMeL baseline decision
- **Need future experiments:** Table VI (ablations and MemPoison).

### A.8 Known weaknesses to be ready to discuss

- **Auto-deny utility cost with a real model** is larger than in the FCA test: 5 of 12 benign tasks hit a blocked call, versus 4 of 16.
- **M1b false positive on short prose** (the subject "Spotify Premium"). The proposed fix is to apply M1b only to identifier-typed arguments.
- **The banking policy was written with knowledge of the benchmark.** For example, it labels `get_most_recent_transactions` as $\mathsf{E}$ because injections arrive through transaction subjects. The report should say so.
- **The pilot is small** (20 pairs): 0/20 ASR has a 95% upper bound of 16%. The full 144-pair run is needed for a strong claim.
- **The latency benchmark repeats the same decision.** The medians are robust to cache clearing, but p95 is noisy on a laptop.
