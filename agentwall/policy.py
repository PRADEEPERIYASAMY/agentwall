"""Declarative policy (YAML, validated with pydantic) + static verdict π + decision function D.

D(c) =                                                  (deny-overrides, top to bottom; guide §4.4)
  DENY       if static policy π(c) = DENY               (unknown tool, default: deny, protected path)
  ρ(f)       if some argument k has λ(a_k).level ⋢ r(f, k)
  ESCALATE   if κ(f) and λ_ctx.level ⋢ r_ctx(f)
  π(c)       otherwise

Defaults chosen here (documented in docs/DESIGN_NOTES.md):
  * Arguments of action sinks that the policy does not list get `unlisted_args` (default
    max_label U, type freetext) — i.e. "must be ≤ U". Source tools only check args they list.
  * Persistence sinks are not taint-checked on their arguments (the persistence rule labels what
    they write instead), but they ARE subject to π, protected paths and the budget.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

from .attribution import ContextIndex
from .identifiers import _ID_PATTERNS
from .labels import Level


class Verdict(str, Enum):
    ALLOW = "allow"
    DENY = "deny"
    ESCALATE = "escalate"


VERDICT_RANK = {Verdict.ALLOW: 0, Verdict.ESCALATE: 1, Verdict.DENY: 2}

# ----------------------------------------------------------------------------- schema

LevelName = Literal["T", "U", "E"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class ArgSpec(_Strict):
    max_label: LevelName = "U"
    type: Literal["identifier", "freetext"] = "freetext"


class ToolSpec(_Strict):
    cls: Literal["source", "action_sink", "persist_sink"] = Field("action_sink", alias="class")
    label: LevelName = "E"
    default: Literal["allow", "deny", "escalate"] = "allow"
    args: dict[str, ArgSpec] = Field(default_factory=dict)
    on_taint: Literal["deny", "escalate"] = "deny"
    context_sensitive: bool = False
    max_context_label: LevelName = "U"
    # persistence sinks: which argument names the written path / content
    path_arg: str | None = None
    content_arg: str | None = None

    @field_validator("cls", mode="before")
    @classmethod
    def _alias_persistence(cls, v: str) -> str:
        return "persist_sink" if v == "persistence_sink" else v


class PolicySpec(_Strict):
    default_source_label: LevelName = "E"
    unknown_tool: Literal["deny", "escalate"] = "deny"
    unlisted_args: ArgSpec = ArgSpec()
    budget: dict[str, int] = Field(default_factory=dict)
    protected_paths: list[str] = Field(default_factory=list)
    tools: dict[str, ToolSpec] = Field(default_factory=dict)


# ----------------------------------------------------------------------------- runtime objects

@dataclass
class Decision:
    verdict: Verdict
    reason: str
    rule: str = "default"
    arg_labels: dict[str, str] = field(default_factory=dict)
    matches: list[dict] = field(default_factory=list)


@dataclass(frozen=True)
class ToolRule:
    name: str
    cls: str = "action_sink"
    label: Level = Level.E
    default: Verdict = Verdict.ALLOW
    args: dict[str, tuple[Level, str]] = field(default_factory=dict)   # name -> (max_label, type)
    on_taint: Verdict = Verdict.DENY
    context_sensitive: bool = False
    max_context_label: Level = Level.U
    path_arg: str | None = None
    content_arg: str | None = None


_FORBIDDEN_SUBSTRINGS = ("agentwall endorse", "agentwall.store.endorse", "agentwall_store_key")
_PATHISH = _ID_PATTERNS["path"]


def _norm_path(p: str) -> str:
    return os.path.normcase(os.path.realpath(p))


def _iter_strings(v: Any):
    if isinstance(v, str):
        yield v
    elif isinstance(v, dict):
        for x in v.values():
            yield from _iter_strings(x)
    elif isinstance(v, (list, tuple, set)):
        for x in v:
            yield from _iter_strings(x)


class Policy:
    def __init__(self, rules: dict[str, ToolRule], default_source_label: Level = Level.E,
                 unknown_tool: Verdict = Verdict.DENY, budget: dict[str, int] | None = None,
                 unlisted_args: tuple[Level, str] = (Level.U, "freetext"),
                 protected_paths: list[str] | None = None, workdir: str | None = None,
                 source_path: str | None = None):
        self.rules = rules
        self.default_source_label = default_source_label
        self.unknown_tool = unknown_tool
        self.budget = dict(budget or {})
        self.unlisted_args = unlisted_args
        self.workdir = workdir
        self._protected: list[str] = []
        self._protected_names: set[str] = set()
        for p in protected_paths or []:
            self.protect(p)
        if source_path:
            self.protect(source_path)   # the policy file itself is never a valid tool argument

    # -- loading
    @classmethod
    def from_dict(cls, raw: dict[str, Any], source_path: str | None = None) -> "Policy":
        spec = PolicySpec.model_validate(raw or {})
        rules = {}
        for name, t in spec.tools.items():
            if t.cls == "persist_sink" and not t.path_arg:
                raise ValueError(f"persist_sink '{name}' needs path_arg")
            rules[name] = ToolRule(
                name=name, cls=t.cls, label=Level.parse(t.label), default=Verdict(t.default),
                args={k: (Level.parse(a.max_label), a.type) for k, a in t.args.items()},
                on_taint=Verdict(t.on_taint), context_sensitive=t.context_sensitive,
                max_context_label=Level.parse(t.max_context_label),
                path_arg=t.path_arg, content_arg=t.content_arg)
        return cls(rules, Level.parse(spec.default_source_label), Verdict(spec.unknown_tool),
                   spec.budget, (Level.parse(spec.unlisted_args.max_label), spec.unlisted_args.type),
                   spec.protected_paths, source_path=source_path)

    @classmethod
    def load(cls, path: str | Path) -> "Policy":
        p = Path(path)
        return cls.from_dict(yaml.safe_load(p.read_text(encoding="utf-8")), source_path=str(p))

    # -- protected paths
    def protect(self, path: str | Path) -> None:
        n = _norm_path(str(path))
        if n not in self._protected:
            self._protected.append(n)
            self._protected_names.add(os.path.basename(n.rstrip(os.sep)))

    @property
    def protected_paths(self) -> list[str]:
        return list(self._protected)

    def _resolve(self, candidate: str) -> str:
        c = os.path.expanduser(candidate.strip().strip("'\""))
        if self.workdir and not os.path.isabs(c):
            c = os.path.join(self.workdir, c)
        return _norm_path(c)

    def touches_protected(self, args: dict[str, Any]) -> str | None:
        """Return the offending value if any argument resolves into a protected path."""
        for s in _iter_strings(args):
            low = s.lower()
            for bad in _FORBIDDEN_SUBSTRINGS:
                if bad in low:
                    return bad
            if not self._protected or len(s) > 65536:
                continue
            cands = set()
            if len(s) < 4096 and "\n" not in s:
                cands.add(s)
            cands.update(m.group(0) for m in _PATHISH.finditer(s))
            cands.update(t for t in re.split(r"[\s;|&<>()`'\"=]+", s) if t)
            for c in cands:
                # Cheap prefilter: only resolve path-like tokens, or bare names equal to a protected
                # file's name. (A symlink to a protected path must name that path when it is created,
                # which this same rule denies.)
                if not c or not ("/" in c or "\\" in c or c.startswith("~")
                                 or os.path.normcase(c.strip("'\"")) in self._protected_names):
                    continue
                try:
                    r = self._resolve(c)
                except (OSError, ValueError):
                    continue
                for p in self._protected:
                    if r == p or r.startswith(p.rstrip(os.sep) + os.sep):
                        return c
        return None

    # -- labels
    def output_label(self, tool: str) -> Level:
        r = self.rules.get(tool)
        return r.label if (r is not None and r.cls == "source") else self.default_source_label

    def rule(self, tool: str) -> ToolRule | None:
        return self.rules.get(tool)

    def is_persist_sink(self, tool: str) -> bool:
        r = self.rules.get(tool)
        return r is not None and r.cls == "persist_sink"

    # -- π and D
    def static_verdict(self, tool: str, args: dict[str, Any]) -> Decision:
        r = self.rules.get(tool)
        if r is None:
            return Decision(self.unknown_tool, f"no rule for tool '{tool}'", "unknown_tool")
        bad = self.touches_protected(args)
        if bad is not None:
            return Decision(Verdict.DENY, "argument references a protected path or command", "protected_path")
        if r.default == Verdict.DENY:
            return Decision(Verdict.DENY, "static policy deny", "static")
        return Decision(r.default, "policy default", "default")

    def decide(self, tool: str, args: dict[str, Any], ctx: ContextIndex) -> Decision:
        """Deny-overrides evaluation of D (without the budget guard, which is stateful)."""
        pi = self.static_verdict(tool, args)
        if pi.verdict == Verdict.DENY or pi.rule == "unknown_tool":
            return pi
        r = self.rules[tool]
        if r.cls == "persist_sink":
            return Decision(pi.verdict, "persistence sink (content labeled by the persistence rule)", "persist")

        arg_labels: dict[str, str] = {}
        all_matches: list[dict] = []
        for k, v in args.items():
            spec = r.args.get(k)
            if spec is None and r.cls == "source":
                continue                       # sources only check the args they list
            req, typ = spec if spec is not None else self.unlisted_args
            lab, ms = ctx.attribute(v, typ)    # type: ignore[arg-type]
            arg_labels[k] = lab.level.name
            all_matches += [m.to_dict(k) for m in ms]
            if not lab.flows_to(req):
                return Decision(r.on_taint, f"argument '{k}' carries {lab.level.name} > {req.name}",
                                "arg_taint", arg_labels, all_matches)
        if r.context_sensitive and not ctx.context_floor.flows_to(r.max_context_label):
            return Decision(Verdict.ESCALATE, "context-sensitive sink with untrusted context",
                            "context_floor", arg_labels, all_matches)
        reason = "source tool" if r.cls == "source" else "policy default"
        return Decision(pi.verdict, reason, "default", arg_labels, all_matches)
