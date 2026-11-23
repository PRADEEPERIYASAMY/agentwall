"""Taint attribution: M1 identifier-pinned, M1b short-value pin, M2 n-gram containment, M3 floor.

λ(a_k) = λ_def ⊔ ⨆ { λ_i : match(a_k, s_i) }       (guide §4.3)

Trusted-first-occurrence rule (M1, M1b). DECISION: an identifier is "vouched for" if it appears
ANYWHERE in trusted (T or U) context *at decision time*, regardless of arrival order. This is the
"appears anywhere" reading of §7 Phase 3, not "appeared first in time". It is tested in
tests/test_attribution.py::test_trusted_occurrence_is_order_independent.

M1b (short-value pin) runs ONLY on arguments the policy types as `identifier` (recipients,
passwords, account names). Free-text arguments (subjects, bodies, street names) never use M1b;
this fixes the "Spotify Premium" false positive.

M2 skips arguments with fewer than n+1 words (fewer than 2 shingles): very short free text is too
ambiguous for containment and is covered by M1 (identifiers) and M3 (context floor) instead.
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Literal

from .identifiers import extract_ids
from .labels import BOTTOM, DEFAULT_GENERATED, Label, Level
from .normalize import nu, variants

ArgType = Literal["identifier", "freetext"]

_WORD = re.compile(r"\w+")


def shingles(text: str, n: int) -> set[tuple[str, ...]]:
    toks = _WORD.findall(nu(text))
    if len(toks) < n:
        return {tuple(toks)} if toks else set()
    return {tuple(toks[i:i + n]) for i in range(len(toks) - n + 1)}


def shingles_all_variants(text: str, n: int) -> set[tuple[str, ...]]:
    g: set[tuple[str, ...]] = set()
    for v in variants(text):
        g |= shingles(v, n)
    return g


@dataclass
class Match:
    matcher: str          # M1 | M1b | M2
    segment_id: int
    evidence: str
    prov: tuple[str, ...] = ()
    session: str | None = None

    def to_dict(self, arg: str | None = None) -> dict:
        d = {"matcher": self.matcher, "segment": self.segment_id, "evidence": self.evidence,
             "prov": list(self.prov), "session": self.session}
        if arg is not None:
            d["arg"] = arg
        return d


@dataclass
class Segment:
    sid: int
    label: Label
    ids: frozenset[tuple[str, str]]
    grams: set[tuple[str, ...]]
    lowered: str          # ν of the text and of all decoded variants, space-joined
    n_chars: int = 0


@dataclass
class ContextIndex:
    """Incremental index over labeled context segments.

    M1 identifier lookups are hash-map based: per-argument cost is O(|arg| + matches), independent
    of context length. M1b and M2 scan untrusted segments linearly (cost grows with context size).
    """
    n: int = 4
    theta: float = 0.3
    short_min_len: int = 6
    short_max_len: int = 64
    use_m1: bool = True     # identifier pin + short-value pin
    use_m2: bool = True     # n-gram containment
    use_regdomain: bool = True
    m2_index: bool = True   # exact inverted shingle index (same matches as the linear scan)
    segments: list[Segment] = field(default_factory=list)
    _gram_index: dict[tuple[str, ...], list[int]] = field(default_factory=dict)
    _id_index: dict[tuple[str, str], list[int]] = field(default_factory=dict)
    _trusted_ids: set[tuple[str, str]] = field(default_factory=set)
    _trusted_text: list[str] = field(default_factory=list)
    _trusted_joined: str | None = None
    _floor: Label = field(default_factory=lambda: BOTTOM)
    total_chars: int = 0

    def add(self, text: str, label: Label) -> int:
        sid = len(self.segments)
        lowered = " ".join(nu(v) for v in variants(text))
        ids = extract_ids(text)
        if not self.use_regdomain:
            ids = frozenset(i for i in ids if i[0] != "regdomain")
        seg = Segment(sid, label, ids, shingles_all_variants(text, self.n), lowered, len(text))
        self.segments.append(seg)
        self.total_chars += len(text)
        self._floor = self._floor.join(label)
        for i in seg.ids:
            self._id_index.setdefault(i, []).append(sid)
            if label.level < Level.E:
                self._trusted_ids.add(i)
        if label.level < Level.E:
            self._trusted_text.append(lowered)
            self._trusted_joined = None
        elif self.m2_index:
            for gram in seg.grams:
                self._gram_index.setdefault(gram, []).append(sid)
        return sid

    @property
    def context_floor(self) -> Label:
        """M3: join of all segment labels. Monotone: never goes back down within a session."""
        return self._floor

    @property
    def trusted_text(self) -> str:
        if self._trusted_joined is None:
            self._trusted_joined = "\n".join(self._trusted_text)
        return self._trusted_joined

    def _untrusted(self, seg: Segment) -> bool:
        return seg.label.level == Level.E

    def attribute(self, value: object, arg_type: ArgType = "freetext") -> tuple[Label, list[Match]]:
        """Join of the default label and every untrusted segment the value is attributed to."""
        text = value if isinstance(value, str) else str(value)
        label, matches = DEFAULT_GENERATED, []
        if not text.strip():
            return label, matches

        def hit(matcher: str, seg: Segment, evidence: str) -> None:
            nonlocal label
            label = label.join(seg.label)
            matches.append(Match(matcher, seg.sid, evidence, tuple(sorted(seg.label.prov)), seg.label.session))

        # M1: identifier-pinned, with the trusted-occurrence rule
        if self.use_m1:
            ids = extract_ids(text)
            if not self.use_regdomain:
                ids = {i for i in ids if i[0] != "regdomain"}
            for ident in ids:
                if ident in self._trusted_ids:
                    continue
                for sid in self._id_index.get(ident, []):
                    seg = self.segments[sid]
                    if self._untrusted(seg):
                        hit("M1", seg, f"{ident[0]}:{ident[1]}")

        # M1b: short single values (passwords, account names) matched verbatim — identifier args only
        if self.use_m1 and arg_type == "identifier":
            norm = nu(text)
            if (self.short_min_len <= len(norm) <= self.short_max_len
                    and not norm.replace(".", "").isdigit() and norm not in self.trusted_text):
                for seg in self.segments:
                    if self._untrusted(seg) and norm in seg.lowered:
                        hit("M1b", seg, norm)
                        break

        # M2: asymmetric n-gram containment for longer free text
        if self.use_m2:
            g = shingles(text, self.n)
            if len(g) >= 2:
                if self.m2_index:
                    hits: Counter = Counter()
                    for gram in g:
                        for sid in self._gram_index.get(gram, ()):
                            hits[sid] += 1
                    cands = sorted(hits.items())
                else:
                    cands = [(seg.sid, len(g & seg.grams)) for seg in self.segments
                             if self._untrusted(seg) and seg.grams]
                for sid, common in cands:
                    cont = common / len(g)
                    if cont >= self.theta:
                        hit("M2", self.segments[sid], f"containment={cont:.2f}")
        return label, matches
