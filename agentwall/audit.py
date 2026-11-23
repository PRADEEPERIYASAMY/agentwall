"""Append-only JSONL audit log (one record per tool call / store event).

Per-call fields: tool, args (redactable), verdict, approved, executed, reason, rule, arg_labels,
matches (matcher, segment, evidence, prov, session), latency_ms, plus everything in `meta`
(episode, suite, user_task, injection_task, config, session). Evaluation scripts compute all
metrics from these records alone.

Redaction: with redact=True, argument values and match evidence are replaced by
"sha256:<first 16 hex>" so logs can be shared without leaking values.
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
from pathlib import Path
from typing import Any


def _h(v: Any) -> str:
    return "sha256:" + hashlib.sha256(json.dumps(v, sort_keys=True, default=str).encode()).hexdigest()[:16]


def _redact(v: Any) -> Any:
    if isinstance(v, dict):
        return {k: _redact(x) for k, x in v.items()}
    if isinstance(v, (list, tuple)):
        return [_redact(x) for x in v]
    return _h(v)


class AuditLog:
    """Kept in memory for evaluation scripts; optionally mirrored to a JSONL file (flushed per line)."""

    def __init__(self, path: str | Path | None = None, redact: bool = False, keep_in_memory: bool = True):
        self.path = Path(path) if path else None
        self.redact = redact
        self.keep = keep_in_memory
        self.meta: dict[str, Any] = {}
        self.records: list[dict] = []
        self._lock = threading.Lock()

    def set_meta(self, **meta: Any) -> None:
        self.meta.update({k: v for k, v in meta.items()})

    def write(self, **rec: Any) -> dict:
        rec = {**self.meta, **rec, "ts": time.time()}
        if self.redact:
            if "args" in rec:
                rec["args"] = _redact(rec["args"])
            for m in rec.get("matches") or []:
                if "evidence" in m:
                    m["evidence"] = _h(m["evidence"])
        with self._lock:
            if self.keep:
                self.records.append(rec)
            if self.path:
                with self.path.open("a", encoding="utf-8") as f:
                    f.write(json.dumps(rec, default=str, ensure_ascii=False) + "\n")
                    f.flush()
        return rec
