"""Integrity label lattice: T (operator) ⊑ U (user) ⊑ E (external). Higher = less trusted.

A label is the triple (level, provenance_set, first_session) of the project guide, §4.1:

    (l1, P1, s1) ⊔ (l2, P2, s2) = (max(l1, l2), P1 ∪ P2, min(s1, s2))

`first_session` is None when unknown; None is the identity for `min`. Session ids must sort in
creation order (see `new_session_id`). There is deliberately NO operation here that lowers a label:
the only lowering path is `agentwall.store.endorse`, which writes a new, HMAC-signed store row.
"""
from __future__ import annotations

import os
import threading
import time
from dataclasses import dataclass, field
from enum import IntEnum


class Level(IntEnum):
    T = 0  # trusted operator
    U = 1  # user / model-generated with no attributable source
    E = 2  # external, untrusted

    @classmethod
    def parse(cls, s: "str | Level") -> "Level":
        if isinstance(s, Level):
            return s
        return cls[s.strip().upper()]


def leq(a: Level, b: Level) -> bool:
    """a ⊑ b on levels."""
    return a <= b


def _min_session(a: str | None, b: str | None) -> str | None:
    if a is None:
        return b
    if b is None:
        return a
    return min(a, b)


@dataclass(frozen=True)
class Label:
    level: Level
    prov: frozenset[str] = field(default_factory=frozenset)
    session: str | None = None   # first session in which the data entered the system

    def join(self, other: "Label") -> "Label":
        return Label(max(self.level, other.level), self.prov | other.prov,
                     _min_session(self.session, other.session))

    __or__ = join

    def flows_to(self, req: Level) -> bool:
        """True if data with this label may satisfy requirement `req` (self.level ⊑ req)."""
        return leq(self.level, req)

    def to_dict(self) -> dict:
        return {"level": self.level.name, "prov": sorted(self.prov), "session": self.session}


BOTTOM = Label(Level.T)
DEFAULT_GENERATED = Label(Level.U, frozenset({"<model>"}))


_last_us = 0
_sid_lock = threading.Lock()


def new_session_id() -> str:
    """Sortable, unique session id: UTC timestamp (µs, strictly increasing within this process,
    since clock resolution can be coarse, e.g. on Windows) + random suffix."""
    global _last_us
    with _sid_lock:
        us = max(int(time.time() * 1e6), _last_us + 1)
        _last_us = us
    sec, frac = divmod(us, 1_000_000)
    return time.strftime("%Y%m%dT%H%M%S", time.gmtime(sec)) + f".{frac:06d}-{os.urandom(3).hex()}"
