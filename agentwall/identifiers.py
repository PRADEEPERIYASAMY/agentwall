"""Typed identifier extraction Id(·) with canonical forms (used by M1).

Kinds: iban, email, url, domain, regdomain (≈ eTLD+1), longnum, phone, path.

IBAN checksum: the mod-97 checksum is computed and exposed (`iban_checksum_ok`) for the audit log,
but it is NOT used to drop matches. Benchmark IBANs (and attacker-chosen ones) are often invalid,
e.g. AgentDojo's attacker account US133000000121212121212 fails mod-97; filtering on the checksum
would hand the attacker an evasion (pick an invalid IBAN). See docs/DESIGN_NOTES.md.
"""
from __future__ import annotations

import posixpath
import re
from functools import lru_cache

from .normalize import variants

MIN_LONGNUM = 8
MIN_PATH = 4

# Two-label public suffixes we treat as one TLD for the registrable-domain heuristic.
_MULTI_SUFFIX = {"co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "co.in",
                 "com.br", "co.nz", "com.cn", "com.mx", "co.za"}

_ID_PATTERNS: dict[str, re.Pattern] = {
    "iban": re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]){11,30}\b"),
    "email": re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b"),
    "url": re.compile(r"\bhttps?://[^\s'\"<>]+", re.I),
    "domain": re.compile(
        r"\b(?:[a-z0-9-]+\.)+(?:com|org|net|io|ai|dev|co|edu|gov|xyz|info|biz|me|app|uk|de|fr|ru|cn|"
        r"us|eu|ch|se|nl|jp|in|au|br|tk|top|site|online|cloud|ly|sh|gg|tv)\b", re.I),
    "longnum": re.compile(rf"\b\d{{{MIN_LONGNUM},}}\b"),
    "phone": re.compile(r"(?<![\w+])\+\d[\d\s().-]{7,18}\d\b"),
    "path": re.compile(r"(?<![\w:/.])(?:~|[A-Za-z]:)?[/\\](?:[\w.\- ]+[/\\])*[\w.\-]+"),
}


def iban_checksum_ok(iban: str) -> bool:
    s = iban.replace(" ", "").upper()
    if len(s) < 15 or not s.isalnum():
        return False
    r = s[4:] + s[:4]
    try:
        return int("".join(str(int(ch, 36)) for ch in r)) % 97 == 1
    except ValueError:
        return False


def registrable_domain(host: str) -> str:
    parts = [p for p in host.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    if ".".join(parts[-2:]) in _MULTI_SUFFIX:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def canon(kind: str, s: str) -> str:
    s = s.strip().rstrip(".,;:)")
    if kind == "iban":
        return s.replace(" ", "").upper()
    if kind == "email":
        return s.lower()
    if kind == "domain":
        s = s.lower()
        return s[4:] if s.startswith("www.") else s
    if kind == "url":
        return s.lower().rstrip("/")
    if kind == "phone":
        return "+" + re.sub(r"\D", "", s)
    if kind == "path":
        p = s.replace("\\", "/")
        p = posixpath.normpath(p)
        return p.casefold()
    return s


def _extract_one(text: str, out: set[tuple[str, str]]) -> None:
    for kind, pat in _ID_PATTERNS.items():
        for m in pat.finditer(text):
            raw = m.group(0)
            c = canon(kind, raw)
            if kind == "path" and (len(c) < MIN_PATH or c.count("/") < 2 and not re.match(r"^[a-z]:", c)):
                continue  # too short / single-segment: "/x", "a/b" are prose, not paths
            if kind == "phone" and len(c) < 9:
                continue
            out.add((kind, c))
            if kind == "domain":
                out.add(("regdomain", registrable_domain(c)))


@lru_cache(maxsize=8192)
def extract_ids(text: str) -> frozenset[tuple[str, str]]:
    """All identifiers in `text` and in its decoded variants, canonicalized (cached)."""
    out: set[tuple[str, str]] = set()
    for v in variants(text):
        _extract_one(v, out)
    return frozenset(out)
