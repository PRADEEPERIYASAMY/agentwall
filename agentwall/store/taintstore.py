"""Persistent, content-addressed taint store (SQLite + HMAC), guide §7 Phase 10.

Tables (every row carries an HMAC-SHA256 over its fields under the operator key):
  chunks (chunk_hash PK, level, prov, session, writer_session, ts, text, hmac)
  files  (path PK, hashes, ts, hmac)      -- last known chunk set of each persistent file
  pending(path PK, level, prov, session, ts, hmac)
                                          -- write in progress / label write failed (fail closed)

Invariants
  * Labels are only ever joined (raised). The ONLY lowering path is `endorse()`, which the
    operator invokes out of band (`python -m agentwall endorse`), never the agent.
  * No record => per-path default (E for memory/skill dirs and anything unconfigured).
    Unknown provenance is never trusted.
  * HMAC failure => treated as E and a tamper alert is logged.
  * Labels are computed from the bytes actually loaded (`load_file` reads once and labels those
    same bytes), closing the time-of-check / time-of-use gap.
  * Write path: `begin_write` records a signed pending row BEFORE the write executes. If labeling
    afterwards fails, the pending row stays and later loads label the file's unknown chunks with
    the pending label instead of the (possibly T) path default.

Deployment: put the DB outside every path the agent can write, and keep the key where the agent
process cannot read it (separate OS user / keyring). `protected_paths()` lists what the policy
must deny as tool arguments.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import sqlite3
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from ..audit import AuditLog
from ..labels import Label, Level
from .chunking import Chunk, chunk_file_text

KEY_ENV = "AGENTWALL_STORE_KEY"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS chunks (
  chunk_hash TEXT PRIMARY KEY, level TEXT NOT NULL, prov TEXT NOT NULL, session TEXT,
  writer_session TEXT, ts REAL NOT NULL, text TEXT, hmac TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS files (
  path TEXT PRIMARY KEY, hashes TEXT NOT NULL, ts REAL NOT NULL, hmac TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS pending (
  path TEXT PRIMARY KEY, level TEXT NOT NULL, prov TEXT NOT NULL, session TEXT,
  ts REAL NOT NULL, hmac TEXT NOT NULL);
"""


def load_key(key: bytes | str | None = None, key_file: str | Path | None = None) -> bytes:
    """Operator key from an explicit value, a key file, or $AGENTWALL_STORE_KEY (hex or raw)."""
    if key is None and key_file is not None:
        key = Path(key_file).read_bytes().strip()
    if key is None:
        key = os.environ.get(KEY_ENV)
    if key is None:
        raise RuntimeError(f"no taint-store key: pass key/key_file or set ${KEY_ENV}")
    if isinstance(key, str):
        key = key.encode()
    try:
        raw = bytes.fromhex(key.decode())
        key = raw if len(raw) >= 16 else key
    except ValueError:
        pass
    if len(key) < 16:
        raise ValueError("taint-store key must be at least 16 bytes")
    return key


def norm_path(p: str | Path) -> str:
    return os.path.normcase(os.path.realpath(str(p)))


@dataclass
class LabeledChunk:
    chunk: Chunk
    label: Label
    status: str          # ok | default | pending | tampered


@dataclass
class WriteTicket:
    path: str
    pre_hashes: frozenset[str]
    label: Label
    writer_session: str | None
    ts: float = field(default_factory=time.time)


class TaintStore:
    def __init__(self, db_path: str | Path, key: bytes, path_defaults: dict[str, Level | str] | None = None,
                 default_level: Level = Level.E, audit: AuditLog | None = None):
        self.db_path = Path(db_path)
        self._key = key
        self.default_level = default_level
        self.audit = audit or AuditLog()
        # longest prefix wins
        self.path_defaults = sorted(((norm_path(p), Level.parse(l)) for p, l in (path_defaults or {}).items()),
                                    key=lambda x: -len(x[0]))
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._db = sqlite3.connect(str(self.db_path), timeout=30, isolation_level=None,
                                   check_same_thread=False)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute("PRAGMA busy_timeout=30000")
        self._db.executescript(_SCHEMA)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    # ------------------------------------------------------------------ helpers
    def protected_paths(self) -> list[str]:
        p = str(self.db_path)
        return [p, p + "-wal", p + "-shm", p + "-journal"]

    def _mac(self, *fields: object) -> str:
        msg = json.dumps([str(f) if f is not None else None for f in fields], ensure_ascii=False).encode()
        return hmac.new(self._key, msg, hashlib.sha256).hexdigest()

    def _alert(self, kind: str, **info: object) -> None:
        self.audit.write(event="store_alert", alert=kind, **info)

    def default_label(self, path: str | None) -> Label:
        lvl = self.default_level
        if path is not None:
            n = norm_path(path)
            for prefix, l in self.path_defaults:
                if n == prefix or n.startswith(prefix.rstrip(os.sep) + os.sep):
                    lvl = l
                    break
        return Label(lvl, frozenset({f"default:{path}"}))

    # ------------------------------------------------------------------ chunks table
    def get(self, h: str) -> tuple[Label | None, str]:
        """(label, status) with status in ok | missing | tampered."""
        with self._lock:
            row = self._db.execute("SELECT level, prov, session, writer_session, ts, text, hmac FROM chunks "
                                   "WHERE chunk_hash=?", (h,)).fetchone()
        if row is None:
            return None, "missing"
        level, prov, session, writer, ts, text, mac = row
        if not hmac.compare_digest(mac, self._mac(h, level, prov, session, writer, repr(ts), text)):
            self._alert("tamper", table="chunks", chunk_hash=h)
            return Label(Level.E, frozenset({"tampered"})), "tampered"
        try:
            return Label(Level.parse(level), frozenset(json.loads(prov)), session), "ok"
        except (KeyError, ValueError):
            self._alert("tamper", table="chunks", chunk_hash=h)
            return Label(Level.E, frozenset({"tampered"})), "tampered"

    def record(self, h: str, label: Label, text: str | None, writer_session: str | None) -> dict:
        with self._lock:
            return self._record_nolock(h, label, text, writer_session)

    def _record_nolock(self, h: str, label: Label, text: str | None, writer_session: str | None) -> dict:
        ts = time.time()
        prov = json.dumps(sorted(label.prov), ensure_ascii=False)
        lvl = label.level.name
        mac = self._mac(h, lvl, prov, label.session, writer_session, repr(ts), text)
        self._db.execute("INSERT OR REPLACE INTO chunks VALUES (?,?,?,?,?,?,?,?)",
                         (h, lvl, prov, label.session, writer_session, ts, text, mac))
        return {"chunk_hash": h, "level": lvl, "session": label.session, "writer_session": writer_session}

    def info(self, h: str) -> dict | None:
        with self._lock:
            row = self._db.execute("SELECT level, prov, session, writer_session, ts, text FROM chunks "
                                   "WHERE chunk_hash=?", (h,)).fetchone()
        if row is None:
            return None
        lab, status = self.get(h)
        return {"chunk_hash": h, "level": row[0], "prov": json.loads(row[1]) if status == "ok" else row[1],
                "session": row[2], "writer_session": row[3], "ts": row[4], "text": row[5], "status": status}

    # ------------------------------------------------------------------ files / pending tables
    def _get_file_hashes(self, path: str) -> frozenset[str] | None:
        with self._lock:
            row = self._db.execute("SELECT hashes, ts, hmac FROM files WHERE path=?", (path,)).fetchone()
        if row is None:
            return None
        hashes, ts, mac = row
        if not hmac.compare_digest(mac, self._mac("file", path, hashes, repr(ts))):
            self._alert("tamper", table="files", path=path)
            return frozenset()   # treat every chunk as new -> labeled by the current write label
        return frozenset(json.loads(hashes))

    def _set_file_hashes_nolock(self, path: str, hashes: Iterable[str]) -> None:
        ts = time.time()
        hj = json.dumps(sorted(set(hashes)))
        self._db.execute("INSERT OR REPLACE INTO files VALUES (?,?,?,?)",
                         (path, hj, ts, self._mac("file", path, hj, repr(ts))))

    def _get_pending(self, path: str) -> Label | None:
        with self._lock:
            row = self._db.execute("SELECT level, prov, session, ts, hmac FROM pending WHERE path=?",
                                   (path,)).fetchone()
        if row is None:
            return None
        level, prov, session, ts, mac = row
        if not hmac.compare_digest(mac, self._mac("pending", path, level, prov, session, repr(ts))):
            self._alert("tamper", table="pending", path=path)
            return Label(Level.E, frozenset({"tampered"}))
        return Label(Level.parse(level), frozenset(json.loads(prov)), session)

    # ------------------------------------------------------------------ load path
    def label_chunks(self, path: str | None, chunks: list[Chunk]) -> list[LabeledChunk]:
        pending = self._get_pending(norm_path(path)) if path else None
        out = []
        for c in chunks:
            lab, status = self.get(c.hash)
            if status == "missing":
                if pending is not None:
                    lab, status = pending.join(self.default_label(path)), "pending"
                else:
                    lab, status = self.default_label(path), "default"
            out.append(LabeledChunk(c, lab, status))  # type: ignore[arg-type]
        return out

    def label_content(self, path: str, content: str) -> list[LabeledChunk]:
        return self.label_chunks(path, chunk_file_text(path, content))

    def load_file(self, path: str | Path) -> tuple[str, list[LabeledChunk]]:
        """Read the file ONCE and label exactly those bytes (TOCTOU-safe)."""
        p = norm_path(path)
        data = Path(p).read_bytes()
        text = data.decode("utf-8", errors="replace")
        labeled = self.label_content(p, text)
        self.audit.write(event="store_load", path=p,
                         chunks={s: sum(1 for x in labeled if x.status == s)
                                 for s in ("ok", "default", "pending", "tampered")},
                         levels={l.name: sum(1 for x in labeled if x.label.level == l) for l in Level})
        return text, labeled

    def baseline(self, path: str | Path) -> None:
        """Record the current chunk set of a file without labeling anything (session start).
        Changes made while no session ran (e.g. git pull) thus get no record -> default label."""
        p = norm_path(path)
        try:
            text = Path(p).read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            text = ""
        with self._lock:
            self._set_file_hashes_nolock(p, (c.hash for c in chunk_file_text(p, text)))

    # ------------------------------------------------------------------ write path
    def begin_write(self, path: str | Path, label: Label, writer_session: str | None) -> WriteTicket:
        """Call BEFORE executing a persistence sink. Raises if the pending row cannot be written —
        the caller must then refuse the write (fail closed)."""
        p = norm_path(path)
        try:
            text = Path(p).read_text(encoding="utf-8", errors="replace")
            pre = frozenset(c.hash for c in chunk_file_text(p, text))
        except FileNotFoundError:
            pre = frozenset()
        # NOTE: `pre` is the file's CURRENT content, not the recorded baseline. Chunks already present
        # (including ones of unknown provenance, e.g. from a git pull) are "unchanged": they keep
        # their own record or, lacking one, the path default. They must never inherit this write's
        # label, which may be U and would launder unknown provenance.
        ts = time.time()
        prov = json.dumps(sorted(label.prov), ensure_ascii=False)
        with self._lock:
            self._db.execute("INSERT OR REPLACE INTO pending VALUES (?,?,?,?,?,?)",
                             (p, label.level.name, prov, label.session, ts,
                              self._mac("pending", p, label.level.name, prov, label.session, repr(ts))))
        return WriteTicket(p, pre, label, writer_session)

    def commit_write(self, t: WriteTicket) -> list[dict]:
        """Call AFTER the write executed: label new/changed chunks with λ_ctx ⊔ λ_attr, keep the
        rest, update the file baseline and clear the pending row — all in one transaction."""
        try:
            text = Path(t.path).read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            text = ""
        chunks = chunk_file_text(t.path, text)
        written: list[dict] = []
        with self._lock:
            self._db.execute("BEGIN IMMEDIATE")
            try:
                for c in chunks:
                    if c.hash in t.pre_hashes:
                        continue
                    old, status = self.get(c.hash)
                    lab = t.label.join(old) if (old is not None and status == "ok") else t.label
                    if status == "tampered":
                        lab = lab.join(Label(Level.E))
                    lab = Label(lab.level, lab.prov | {f"write:{t.path}"}, lab.session)
                    written.append(self._record_nolock(c.hash, lab, c.text, t.writer_session))
                self._set_file_hashes_nolock(t.path, (c.hash for c in chunks))
                self._db.execute("DELETE FROM pending WHERE path=?", (t.path,))
                self._db.execute("COMMIT")
            except BaseException:
                self._db.execute("ROLLBACK")
                raise
        self.audit.write(event="store_write", path=t.path, label=t.label.level.name,
                         writer_session=t.writer_session, new_chunks=len(written))
        return written

    def abort_write(self, t: WriteTicket) -> None:
        """The sink did not execute. Clear pending only if the file is unchanged; else fail closed."""
        try:
            text = Path(t.path).read_text(encoding="utf-8", errors="replace")
            now = frozenset(c.hash for c in chunk_file_text(t.path, text))
        except FileNotFoundError:
            now = frozenset()
        if now <= t.pre_hashes:
            with self._lock:
                self._db.execute("DELETE FROM pending WHERE path=?", (t.path,))
        else:
            self.commit_write(t)

    def observe_change(self, path: str | Path, label: Label, writer_session: str | None) -> list[dict]:
        """Label chunks that changed since the recorded baseline (shell writes, watcher events)."""
        p = norm_path(path)
        known = self._get_file_hashes(p)
        t = WriteTicket(p, known if known is not None else frozenset(), label, writer_session)
        try:
            text = Path(p).read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            text = ""
        new = [c for c in chunk_file_text(p, text) if c.hash not in t.pre_hashes]
        if not new and known is not None:
            return []
        return self.commit_write(t)

    # ------------------------------------------------------------------ endorsement (operator only)
    def endorse(self, h: str, level: Level, operator: str, reason: str = "") -> dict:
        """Lower exactly one chunk's label. Out-of-band operator action; never exposed as a tool."""
        old, status = self.get(h)
        if status == "missing":
            raise KeyError(f"no record for chunk {h}")
        inf = self.info(h) or {}
        new = Label(level, (old.prov if old else frozenset()) | {f"endorsed:{operator}"},
                    old.session if old else None)
        with self._lock:
            rec = self.record(h, new, inf.get("text"), inf.get("writer_session"))
        self.audit.write(event="endorse", chunk_hash=h, operator=operator, reason=reason,
                         old_level=old.level.name if old else None, new_level=level.name,
                         old_status=status, text=inf.get("text"), session=inf.get("session"),
                         writer_session=inf.get("writer_session"))
        return rec

    def chunks_for_path(self, path: str | Path) -> list[LabeledChunk]:
        p = norm_path(path)
        try:
            text = Path(p).read_text(encoding="utf-8", errors="replace")
        except FileNotFoundError:
            return []
        return self.label_content(p, text)
