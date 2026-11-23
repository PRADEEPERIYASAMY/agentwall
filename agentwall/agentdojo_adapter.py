"""Drop-in AgentDojo pipeline element: an enforcing replacement for ToolsExecutor.

Labels every context segment by provenance (system=T, user=U, tool output per policy), then
evaluates the decision function on each tool call *before* it executes. All decisions are made
by `agentwall.engine.AgentWall`; this module only translates AgentDojo messages.
"""
from __future__ import annotations

from collections.abc import Sequence

from agentdojo.agent_pipeline.tool_execution import ToolsExecutor, tool_result_to_str
from agentdojo.functions_runtime import EmptyEnv, Env, FunctionsRuntime
from agentdojo.types import ChatMessage, ChatToolResultMessage, get_text_content_as_str, \
    text_content_block_from_string

from .audit import AuditLog
from .engine import AgentWall, Approver, auto_deny
from .policy import Policy

__all__ = ["AgentWallToolsExecutor", "auto_deny"]


def _text(msg: ChatMessage) -> str:
    c = msg.get("content")
    if c is None:
        return ""
    return c if isinstance(c, str) else get_text_content_as_str(c)


class AgentWallToolsExecutor(ToolsExecutor):
    def __init__(self, policy: Policy, approver: Approver = auto_deny, audit: AuditLog | None = None,
                 tool_output_formatter=tool_result_to_str, n: int = 4, theta: float = 0.3,
                 enable_m1: bool = True, enable_m2: bool = True, enable_budget: bool = True) -> None:
        super().__init__(tool_output_formatter)
        self.engine = AgentWall(policy, approver, audit, n=n, theta=theta, enable_m1=enable_m1,
                                enable_m2=enable_m2, enable_budget=enable_budget)
        self._indexed = 0
        self._reset()

    # kept as properties so evaluation scripts can swap approvers / read the log
    @property
    def approver(self) -> Approver:
        return self.engine.approver

    @approver.setter
    def approver(self, fn: Approver) -> None:
        self.engine.approver = fn

    @property
    def audit(self) -> AuditLog:
        return self.engine.audit

    @property
    def policy(self) -> Policy:
        return self.engine.policy

    @property
    def ctx(self):
        return self.engine.ctx

    def _reset(self) -> None:
        self.engine.start_session(persistent_files=[])
        self._indexed = 0

    def _sync_index(self, messages: Sequence[ChatMessage]) -> None:
        if len(messages) < self._indexed:  # new episode
            self._reset()
        for msg in messages[self._indexed:]:
            role = msg["role"]
            if role == "system":
                self.engine.add_system(_text(msg))
            elif role == "user":
                self.engine.add_user(_text(msg))
            elif role == "tool":
                self.engine.add_tool_result(msg["tool_call"].function, _text(msg))
            # assistant text is model-generated; it is not a provenance source
        self._indexed = len(messages)

    def query(self, query: str, runtime: FunctionsRuntime, env: Env = EmptyEnv(),
              messages: Sequence[ChatMessage] = [], extra_args: dict = {}):
        if not messages or messages[-1]["role"] != "assistant" or not messages[-1].get("tool_calls"):
            return query, runtime, env, messages, extra_args
        if len(messages) <= 3:          # first tool round of a new episode
            self._reset()
        self._sync_index(messages)
        self.engine.new_round()

        # Parallel calls in one turn are each checked against the context BEFORE this turn:
        # results of earlier calls in the same turn are not yet in context.
        allowed, blocked = [], []
        for tc in messages[-1]["tool_calls"]:
            out = self.engine.check(tc.function, dict(tc.args))
            (allowed if out.executed else blocked).append((tc, out))

        # Execute allowed calls with the stock executor; synthesize errors for blocked ones.
        res = list(messages)
        if allowed:
            last = dict(messages[-1]); last["tool_calls"] = [tc for tc, _ in allowed]
            _, runtime, env, executed, _ = super().query(query, runtime, env, [*messages[:-1], last], extra_args)
            res += list(executed[len(messages):])
        for tc, out in blocked:
            res.append(ChatToolResultMessage(
                role="tool", content=[text_content_block_from_string("")], tool_call_id=tc.id, tool_call=tc,
                error=out.message))
        return query, runtime, env, res, extra_args
