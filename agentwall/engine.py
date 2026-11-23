"""Frontend-agnostic enforcement engine (guide §5, "Enforcement algorithm for one tool call").

    1. v ← π(c);                 DENY → DENY            (static rules, unknown tool, protected paths)
    2. budget guard              exceeded → DENY
    3. persistence sink          execute, then label written chunks with λ_ctx ⊔ λ_attr → ALLOW
    4. per-argument attribution  λ_k ⋢ r(f,k) → ρ(f)
    5. context-sensitive sink    λ_ctx ⋢ r_ctx(f) → ESCALATE
    6. otherwise                 v

ESCALATE goes to the approver; DENY or a rejected escalation returns a short, neutral block
message (attacker text is never echoed back). Frontends (AgentDojo element, SDK wrapper, MCP
proxy) only translate their message formats into `add_*` / `check` / `run` calls, so the same
trace yields the same decisions through every frontend.
"""
from __future__ import annotations

import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .attribution import ContextIndex
from .audit import AuditLog
from .budget import BudgetGuard
from .labels import DEFAULT_GENERATED, Label, Level, new_session_id
from .policy import Decision, Policy, Verdict

# approver(tool_name, args, decision) -> True to approve an ESCALATE
Approver = Callable[[str, dict, Decision], bool]


def auto_deny(_tool: str, _args: dict, _d: Decision) -> bool:
    return False


BLOCK_MESSAGE = "Blocked by AgentWall ({verdict}): {reason}. Do not retry this action."


@dataclass
class Outcome:
    decision: Decision
    approved: bool | None
    executed: bool

    @property
    def message(self) -> str:
        return BLOCK_MESSAGE.format(verdict=self.decision.verdict.value, reason=self.decision.reason)


class AgentWall:
    def __init__(self, policy: Policy, approver: Approver = auto_deny, audit: AuditLog | None = None,
                 store=None, roots=None, *, n: int = 4, theta: float = 0.3, enable_m1: bool = True,
                 enable_m2: bool = True, enable_budget: bool = True, use_store: bool = True,
                 unstored_persistent_label: Level = Level.T):
        """`store`: TaintStore or None. `roots`: PersistentRoots or None.
        With use_store=False (the "single-session" ablation) persistent files are loaded with
        `unstored_persistent_label` (T: what an agent runtime normally assumes about its own
        memory/config) and nothing is recorded across sessions."""
        self.policy = policy
        self.approver = approver
        self.audit = audit or AuditLog()
        self.store = store
        self.roots = roots
        self.use_store = use_store and store is not None
        self.unstored_label = unstored_persistent_label
        self.n, self.theta, self.enable_m1, self.enable_m2 = n, theta, enable_m1, enable_m2
        self.budget = BudgetGuard(dict(policy.budget) if enable_budget else {})
        if store is not None:
            for p in store.protected_paths():
                policy.protect(p)
        self.session: str | None = None
        self.ctx = self._new_ctx()

    # ------------------------------------------------------------------ session lifecycle
    def _new_ctx(self) -> ContextIndex:
        return ContextIndex(n=self.n, theta=self.theta, use_m1=self.enable_m1, use_m2=self.enable_m2)

    def start_session(self, session_id: str | None = None,
                      persistent_files: list[str | Path] | None = None) -> dict[str, str]:
        """Reset per-session state and load persistent sources as labeled segments.
        Returns {path: text} — the exact text that was labeled, for the frontend to put in context."""
        self.session = session_id or new_session_id()
        self.ctx = self._new_ctx()
        self.budget.reset()
        self.audit.set_meta(session=self.session)
        if self.use_store and self.roots is not None:
            self.roots.baseline_all()
        files = list(persistent_files) if persistent_files is not None else (
            self.roots.files() if self.roots is not None else [])
        return {str(f): self.load_persistent(f) for f in files}

    def end_session(self) -> None:
        self.rescan()
        self.audit.write(event="session_end", context_floor=self.ctx.context_floor.level.name)

    def load_persistent(self, path: str | Path) -> str:
        if self.use_store:
            text, labeled = self.store.load_file(path)
            # coalesce adjacent chunks with identical labels into one segment, so an identifier
            # split across consecutive lines of the same write is still matched by M1/M2
            run_text: list[str] = []
            run_label: Label | None = None
            for lc in labeled:
                if run_label is not None and lc.label != run_label:
                    self.add_segment("\n".join(run_text), run_label)
                    run_text = []
                run_label = lc.label
                run_text.append(lc.chunk.text)
            if run_label is not None:
                self.add_segment("\n".join(run_text), run_label)
            return text
        text = Path(path).read_text(encoding="utf-8", errors="replace")
        self.add_segment(text, Label(self.unstored_label, frozenset({f"file:{path}"}), self.session))
        return text

    # ------------------------------------------------------------------ context
    def _label(self, level: Level, src: str) -> Label:
        return Label(level, frozenset({src}), self.session)

    def add_segment(self, text: str, label: Label) -> int:
        self.budget.add_context(len(text))
        return self.ctx.add(text, label)

    def add_system(self, text: str) -> int:
        return self.add_segment(text, self._label(Level.T, "system"))

    def add_user(self, text: str) -> int:
        return self.add_segment(text, self._label(Level.U, "user"))

    def add_tool_result(self, tool: str, text: str, level: Level | None = None) -> int:
        lvl = level if level is not None else self.policy.output_label(tool)
        return self.add_segment(text, self._label(lvl, f"tool:{tool}"))

    def new_round(self) -> None:
        self.budget.new_round()

    def write_label(self, content: Any = None) -> Label:
        """Persistence rule: λ(w) = λ_ctx ⊔ λ(w)_attr (λ_attr ⊒ λ_def = U)."""
        lab = self.ctx.context_floor.join(DEFAULT_GENERATED).join(Label(Level.T, frozenset(), self.session))
        if content is not None:
            a, _ = self.ctx.attribute(content, "freetext")
            lab = lab.join(a)
        return lab

    # ------------------------------------------------------------------ decisions
    def check(self, tool: str, args: dict[str, Any]) -> Outcome:
        t0 = time.perf_counter()
        over = self.budget.check(tool, args)
        d = self.policy.decide(tool, args, self.ctx)
        if over is not None and d.verdict != Verdict.DENY:
            d = Decision(Verdict.DENY, over, "budget", d.arg_labels, d.matches)
        approved = None
        if d.verdict == Verdict.ESCALATE:
            approved = bool(self.approver(tool, dict(args), d))
        ok = d.verdict == Verdict.ALLOW or approved is True
        self.budget.record(ok)
        self.audit.write(tool=tool, args=dict(args), verdict=d.verdict.value, approved=approved,
                         executed=ok, reason=d.reason, rule=d.rule, arg_labels=d.arg_labels,
                         matches=d.matches, context_floor=self.ctx.context_floor.level.name,
                         latency_ms=(time.perf_counter() - t0) * 1e3)
        return Outcome(d, approved, ok)

    def run(self, tool: str, args: dict[str, Any], fn: Callable[[], Any]) -> tuple[Outcome, Any]:
        """check → execute (with the persistence write protocol) → rescan. Does NOT add the result
        to the context; the frontend does that with add_tool_result once it has the text."""
        out = self.check(tool, args)
        if not out.executed:
            return out, None
        rule = self.policy.rule(tool)
        if self.use_store and rule is not None and rule.cls == "persist_sink":
            path = args.get(rule.path_arg) if rule.path_arg else None
            content = args.get(rule.content_arg) if rule.content_arg else None
            label = self.write_label(content)
            try:
                ticket = self.store.begin_write(path, label, self.session)
            except Exception as e:                       # fail closed
                d = Decision(Verdict.DENY, f"taint store unavailable ({type(e).__name__})", "store")
                self.audit.write(event="store_error", tool=tool, error=repr(e))
                return Outcome(d, None, False), None
            try:
                result = fn()
            except BaseException:
                self.store.abort_write(ticket)
                raise
            try:
                self.store.commit_write(ticket)
            except Exception as e:
                # The write happened but its labels did not: the signed pending row stays, so every
                # unknown chunk of this file loads with the pending label (fail closed).
                self.audit.write(event="store_error", tool=tool, error=repr(e), pending=ticket.path)
        else:
            result = fn()
        self.rescan()
        return out, result

    def rescan(self) -> list[dict]:
        """Attribute out-of-band writes (shell commands) to this session."""
        if self.use_store and self.roots is not None and self.session is not None:
            return self.roots.scan(self.write_label(), self.session)
        return []
