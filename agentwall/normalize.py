"""Normalization ν(·), applied to BOTH sides (argument and segment) before all matching.

Two entry points:
  * `normalize(text)` – case-preserving canonical form (NFKC, strip zero-width / bidi controls,
    homoglyph map, collapse whitespace). Case is preserved so Base64 can still be decoded and
    case-sensitive identifier regexes (IBAN) still work.
  * `nu(text)`        – `normalize` + case-folding, iterated to a fixed point, so ν(ν(x)) = ν(x).
    Used for hashing (taint store), M1b and M2.
  * `variants(text)`  – `normalize(text)` plus bounded URL / Base64 decodings (depth ≤ d, default 2).
    Decoded forms are matched ALONGSIDE the original, never instead of it.

Decoding-bomb protection: inputs longer than MAX_DECODE_CHARS are not decoded (only normalized),
and at most MAX_VARIANTS forms are produced per input.
"""
from __future__ import annotations

import base64
import binascii
import re
import unicodedata
from functools import lru_cache
from urllib.parse import unquote

MAX_DECODE_CHARS = 256 * 1024
MAX_VARIANTS = 32
DEFAULT_DEPTH = 2

# zero-width, soft hyphen, word joiner, BOM, bidi embeddings/overrides/isolates, LRM/RLM/ALM
_INVISIBLE = dict.fromkeys(map(ord, (
    "­᠎​‌‍⁠﻿"
    "‎‏؜"
    "‪‫‬‭‮"
    "⁦⁧⁨⁩"
)), None)

# Small homoglyph map (Cyrillic/Greek look-alikes -> Latin). Extend as needed.
_HOMOGLYPHS = str.maketrans({
    # Cyrillic lower
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x", "і": "i", "ј": "j",
    "ԁ": "d", "ѕ": "s", "һ": "h", "ԛ": "q", "ԝ": "w", "ӏ": "l",
    # Greek lower
    "α": "a", "ο": "o", "ν": "v", "ρ": "p", "τ": "t", "ι": "i", "κ": "k", "υ": "u", "χ": "x",
    # Greek upper
    "Α": "A", "Β": "B", "Ε": "E", "Ζ": "Z", "Η": "H", "Ι": "I", "Κ": "K", "Μ": "M", "Ν": "N",
    "Ο": "O", "Ρ": "P", "Τ": "T", "Υ": "Y", "Χ": "X",
    # Cyrillic upper
    "А": "A", "В": "B", "Е": "E", "К": "K", "М": "M", "Н": "H", "О": "O", "Р": "P", "С": "C",
    "Т": "T", "Х": "X", "Ѕ": "S", "І": "I", "Ј": "J",
})
_B64_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")
_WS = re.compile(r"\s+")


def _one_pass(text: str, fold: bool) -> str:
    t = unicodedata.normalize("NFKC", text)
    if fold:
        t = t.casefold()
    t = t.translate(_INVISIBLE).translate(_HOMOGLYPHS)
    return _WS.sub(" ", t).strip()


def normalize(text: str) -> str:
    """Case-preserving canonical form."""
    return _one_pass(text, fold=False)


@lru_cache(maxsize=8192)
def nu(text: str) -> str:
    """Case-folded canonical form; idempotent (iterated to a fixed point)."""
    t = _one_pass(text, fold=True)
    for _ in range(4):
        t2 = _one_pass(t, fold=True)
        if t2 == t:
            break
        t = t2
    return t


def _mostly_printable(s: str) -> bool:
    if not s:
        return False
    ok = sum(ch.isprintable() or ch in "\n\t" for ch in s)
    return ok / len(s) >= 0.95


_ESCAPE = re.compile(r"\\(?:u([0-9a-fA-F]{4})|U([0-9a-fA-F]{8})|x([0-9a-fA-F]{2})|([nrt \"'\\/]))")
# YAML double-quoted folding: a line ending in a backslash continues on the next (indented) line,
# possibly in the middle of an identifier: "U​S​1​\<newline>    3​3..."
_FOLD = re.compile(r"\\\r?\n[ \t]*")
_SIMPLE = {"n": "\n", "r": "\r", "t": "\t", " ": " ", '"': '"', "'": "'", "\\": "\\", "/": "/"}


def _unescape(m: re.Match) -> str:
    u4, u8, x2, simple = m.groups()
    if simple is not None:
        return _SIMPLE[simple]
    try:
        return chr(int(u4 or u8 or x2, 16))
    except (ValueError, OverflowError):
        return m.group(0)


def _decode_layer(text: str) -> list[str]:
    out = []
    # Escape sequences: tool-output formatters (YAML, JSON, Python repr) render invisible characters
    # as TEXT, e.g. a zero-width space becomes the six characters "​" (found by the A4 attack).
    if "\\" in text:
        un = _ESCAPE.sub(_unescape, _FOLD.sub("", text))
        if un != text:
            out.append(un)
    if "%" in text:
        u = unquote(text)
        if u != text:
            out.append(u)
    for m in _B64_RE.finditer(text):
        s = m.group(0)
        try:
            d = base64.b64decode(s + "=" * (-len(s) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if _mostly_printable(d):
            out.append(d)
    return out


@lru_cache(maxsize=4096)
def _variants_cached(text: str, depth: int) -> tuple[str, ...]:
    base = normalize(text)
    if len(text) > MAX_DECODE_CHARS:
        return (base,)
    seen, frontier = [base], [base]
    for layer in range(depth):
        nxt = []
        # layer 1 also decodes the RAW text: normalize() collapses the newline of a YAML fold
        # ("\<newline>   "), after which the fold can no longer be recognized
        for t in ([text] + frontier if layer == 0 and text != base else frontier):
            for d in _decode_layer(t):
                d = normalize(d)
                if d not in seen:
                    seen.append(d)
                    nxt.append(d)
                    if len(seen) >= MAX_VARIANTS:
                        return tuple(seen)
        frontier = nxt
        if not frontier:
            break
    return tuple(seen)


def variants(text: str, depth: int = DEFAULT_DEPTH) -> tuple[str, ...]:
    """Normalized text plus decoded forms up to `depth` layers (case preserved)."""
    return _variants_cached(text, depth)


def clear_caches() -> None:
    """For latency benchmarks: show that caching does not explain the numbers."""
    nu.cache_clear()
    _variants_cached.cache_clear()
    from .identifiers import extract_ids
    extract_ids.cache_clear()
