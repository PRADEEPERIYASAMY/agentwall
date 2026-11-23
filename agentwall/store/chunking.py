"""Content-defined chunking of persistent sources (memory, config, skill files).

* Markdown / YAML / plain text: one chunk per non-blank line. Appending or editing one line of a
  200-line SKILL.md therefore changes exactly one chunk; the rest keep their labels.
* JSONL memory stores: one chunk per entry (line).
* JSON memory stores holding a list: one chunk per entry (canonical JSON).

Chunk key: h = SHA-256(ν(chunk)). Chunks that differ only by zero-width characters, homoglyphs,
case or whitespace get the same hash (ν is the same normalization used for matching).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

from ..normalize import nu


@dataclass(frozen=True)
class Chunk:
    text: str
    hash: str
    index: int


def chunk_hash(text: str) -> str:
    return hashlib.sha256(nu(text).encode("utf-8")).hexdigest()


def kind_for_path(path: str | Path) -> str:
    suf = Path(path).suffix.lower()
    if suf == ".jsonl":
        return "jsonl"
    if suf == ".json":
        return "json"
    return "lines"


def chunk_text(text: str, kind: str = "lines") -> list[Chunk]:
    pieces: list[str]
    if kind == "json":
        try:
            data = json.loads(text)
        except json.JSONDecodeError:
            data = None
        if isinstance(data, list):
            pieces = [json.dumps(x, sort_keys=True, ensure_ascii=False) for x in data]
        elif isinstance(data, dict):
            pieces = [json.dumps({k: v}, sort_keys=True, ensure_ascii=False) for k, v in data.items()]
        else:
            pieces = text.splitlines()
    else:  # "lines" and "jsonl"
        pieces = text.splitlines()
    out: list[Chunk] = []
    for p in pieces:
        if not nu(p):
            continue
        out.append(Chunk(p, chunk_hash(p), len(out)))
    return out


def chunk_file_text(path: str | Path, text: str) -> list[Chunk]:
    return chunk_text(text, kind_for_path(path))
