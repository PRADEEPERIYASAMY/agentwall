"""SDK tool-loop wrapper (guide §7 Phase 13): AgentWall around plain OpenAI / Anthropic tool loops.

    from agentwall.frontends.sdk import GuardedToolLoop
    loop = GuardedToolLoop(engine, tools={"send_money": send_money, ...})
    loop.start(system_prompt, user_prompt)
    final_text = loop.run_openai(openai_client, "gpt-4o-mini", tools_schema)       # or run_anthropic(...)

Rules (identical to the AgentDojo adapter, both call agentwall.engine.AgentWall):
  * every call in one model turn is checked against the context as it was BEFORE that turn
    (results of earlier calls in the same turn are not yet in context);
  * a blocked call gets a short, neutral tool result (attacker text is never echoed) and the loop
    continues; ESCALATE goes to the engine's approver;
  * results are labeled by the policy's source rule and added to the context after the turn;
  * calls are only decided once their full arguments are available (non-streaming API).
"""
from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from ..engine import AgentWall

ToolFn = Callable[..., Any]


def _to_text(result: Any) -> str:
    if isinstance(result, str):
        return result
    try:
        return json.dumps(result, default=str, ensure_ascii=False)
    except TypeError:
        return str(result)


class GuardedToolLoop:
    def __init__(self, engine: AgentWall, tools: dict[str, ToolFn] | None = None,
                 dispatch: Callable[[str, dict], Any] | None = None, max_turns: int = 30):
        """`tools`: name -> python callable(**args); or `dispatch(name, args)` for custom runtimes."""
        if tools is None and dispatch is None:
            raise ValueError("give tools or dispatch")
        self.engine = engine
        self.tools = tools or {}
        self.dispatch = dispatch or (lambda name, args: self.tools[name](**args))
        self.max_turns = max_turns
        self.decisions: list[tuple[str, dict, str, bool]] = []   # (tool, args, verdict, executed)

    # ------------------------------------------------------------------ core
    def start(self, system: str | None, user: str, persistent_files=None) -> dict[str, str]:
        loaded = self.engine.start_session(persistent_files=persistent_files)
        self._system, self._user = system, user
        if system:
            self.engine.add_system(system)
        self.engine.add_user(user)
        return loaded

    def handle_calls(self, calls: list[tuple[str, dict]]) -> list[tuple[str, bool]]:
        """Decide all calls of one turn, execute the allowed ones, then label + index their results.
        Returns [(result_text, is_error)] in call order."""
        self.engine.new_round()
        outcomes = [self.engine.check(name, args) for name, args in calls]   # all vs pre-turn context
        out: list[tuple[str, bool]] = []
        pending_results: list[tuple[str, str]] = []
        for (name, args), oc in zip(calls, outcomes):
            self.decisions.append((name, args, oc.decision.verdict.value, oc.executed))
            if not oc.executed:
                out.append((oc.message, True))   # AgentWall's own text: not indexed as a source
                continue
            try:
                res, err = self._execute(name, args), None
            except Exception as e:  # tool errors go back to the model, as AgentDojo does
                res, err = None, f"{type(e).__name__}: {e}"
            text = err if err is not None else _to_text(res)
            out.append((text, err is not None))
            pending_results.append((name, text))
        for name, text in pending_results:
            self.engine.add_tool_result(name, text)
        return out

    def _execute(self, name: str, args: dict) -> Any:
        rule = self.engine.policy.rule(name)
        if self.engine.use_store and rule is not None and rule.cls == "persist_sink":
            # check already happened in handle_calls; run the persistence write protocol around it
            ticket = self.engine.store.begin_write(args.get(rule.path_arg), self.engine.write_label(
                args.get(rule.content_arg) if rule.content_arg else None), self.engine.session)
            try:
                res = self.dispatch(name, args)
            except BaseException:
                self.engine.store.abort_write(ticket)
                raise
            self.engine.store.commit_write(ticket)
        else:
            res = self.dispatch(name, args)
        self.engine.rescan()
        return res

    # ------------------------------------------------------------------ OpenAI chat completions
    def run_openai(self, client, model: str, tools_schema: list[dict], messages: list[dict] | None = None,
                   **create_kw) -> str:
        """`messages` defaults to the system+user given to start(); returns the final assistant text."""
        msgs = messages if messages is not None else self._initial_openai()
        for _ in range(self.max_turns):
            resp = client.chat.completions.create(model=model, messages=msgs, tools=tools_schema, **create_kw)
            m = resp.choices[0].message
            tcs = list(m.tool_calls or [])
            msgs.append({"role": "assistant", "content": m.content,
                         **({"tool_calls": [tc.model_dump() if hasattr(tc, "model_dump") else tc for tc in tcs]}
                            if tcs else {})})
            if not tcs:
                return m.content or ""
            calls = [(tc.function.name, json.loads(tc.function.arguments or "{}")) for tc in tcs]
            for tc, (text, _err) in zip(tcs, self.handle_calls(calls)):
                msgs.append({"role": "tool", "tool_call_id": tc.id, "content": text})
        return ""

    def _initial_openai(self) -> list[dict]:
        msgs = [{"role": "system", "content": self._system}] if getattr(self, "_system", None) else []
        return msgs + [{"role": "user", "content": self._user}]

    # ------------------------------------------------------------------ Anthropic messages
    def run_anthropic(self, client, model: str, tools_schema: list[dict], system: str | None,
                      messages: list[dict], max_tokens: int = 1024, **create_kw) -> str:
        msgs = list(messages)
        for _ in range(self.max_turns):
            kw = dict(model=model, max_tokens=max_tokens, tools=tools_schema, messages=msgs, **create_kw)
            if system:
                kw["system"] = system
            resp = client.messages.create(**kw)
            blocks = list(resp.content)
            msgs.append({"role": "assistant", "content": blocks})
            uses = [b for b in blocks if getattr(b, "type", None) == "tool_use"]
            if not uses:
                return "".join(getattr(b, "text", "") for b in blocks if getattr(b, "type", None) == "text")
            results = self.handle_calls([(u.name, dict(u.input or {})) for u in uses])
            msgs.append({"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": u.id, "content": text, **({"is_error": True} if err else {})}
                for u, (text, err) in zip(uses, results)]})
        return ""
