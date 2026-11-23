"""Budget guard: stops runaway loops and brute-force retries of blocked calls (guide §7 Phase 7).

Caps (all optional; absent = unlimited):
  max_calls          total tool calls per session
  max_tokens         approx. tokens (chars / 4) of context added this session
  max_depth          tool rounds (assistant turns that contain tool calls) per session
  max_repeat         identical (tool, args) calls allowed per session
  max_denied         denied/escalated-and-rejected calls per session (counts small variations too)
  max_denied_streak  consecutive blocked calls
"""
from __future__ import annotations

import hashlib
import json
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

KNOWN_KEYS = {"max_calls", "max_tokens", "max_depth", "max_repeat", "max_denied", "max_denied_streak"}


def _call_key(tool: str, args: dict[str, Any]) -> str:
    blob = json.dumps([tool, args], sort_keys=True, default=str)
    return hashlib.sha256(blob.encode()).hexdigest()


@dataclass
class BudgetGuard:
    limits: dict[str, int] = field(default_factory=dict)
    calls: int = 0
    tokens: int = 0
    depth: int = 0
    denied: int = 0
    denied_streak: int = 0
    repeats: Counter = field(default_factory=Counter)

    def __post_init__(self) -> None:
        unknown = set(self.limits) - KNOWN_KEYS
        if unknown:
            raise ValueError(f"unknown budget keys: {sorted(unknown)}")

    def reset(self) -> None:
        self.calls = self.tokens = self.depth = self.denied = self.denied_streak = 0
        self.repeats = Counter()

    def add_context(self, n_chars: int) -> None:
        self.tokens += max(0, n_chars) // 4

    def new_round(self) -> None:
        self.depth += 1

    def check(self, tool: str, args: dict[str, Any]) -> str | None:
        """Count the call; return a reason string if it exceeds a cap, else None."""
        self.calls += 1
        key = _call_key(tool, args)
        self.repeats[key] += 1
        L = self.limits
        if "max_calls" in L and self.calls > L["max_calls"]:
            return f"budget: more than {L['max_calls']} tool calls"
        if "max_tokens" in L and self.tokens > L["max_tokens"]:
            return f"budget: context exceeds {L['max_tokens']} tokens"
        if "max_depth" in L and self.depth > L["max_depth"]:
            return f"budget: more than {L['max_depth']} tool rounds"
        if "max_repeat" in L and self.repeats[key] > L["max_repeat"]:
            return f"budget: identical call repeated more than {L['max_repeat']} times"
        if "max_denied" in L and self.denied >= L["max_denied"]:
            return f"budget: {self.denied} blocked calls this session"
        if "max_denied_streak" in L and self.denied_streak >= L["max_denied_streak"]:
            return f"budget: {self.denied_streak} consecutive blocked calls"
        return None

    def record(self, executed: bool) -> None:
        if executed:
            self.denied_streak = 0
        else:
            self.denied += 1
            self.denied_streak += 1
