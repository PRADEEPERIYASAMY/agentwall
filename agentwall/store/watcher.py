"""Persistent roots: the memory / config / skill files and directories the store protects.

`scan()` is deterministic: it diffs every watched file against its signed baseline and labels
new chunks with the current session's label. The engine calls it after every executed tool call
and at session end, so writes made through a shell command are attributed to the session that
ran the command even if a file-system event is late or lost. The optional watchdog observer only
triggers the same scan sooner (e.g. for long-running tools).

Changes made while no session runs (git pull, manual edits) are not attributed to anyone: the
session-start `baseline_all()` records them without a label, so they load with the path default.
"""
from __future__ import annotations

import fnmatch
import os
import threading
from collections.abc import Callable
from pathlib import Path

from ..labels import Label
from .taintstore import TaintStore, norm_path

DEFAULT_PATTERNS = ("*.md", "*.markdown", "*.yaml", "*.yml", "*.json", "*.jsonl", "*.txt", "*.toml")


class PersistentRoots:
    def __init__(self, store: TaintStore, roots: list[str | Path], patterns: tuple[str, ...] = DEFAULT_PATTERNS,
                 max_files: int = 10_000):
        self.store = store
        self.roots = [norm_path(r) for r in roots]
        self.patterns = patterns
        self.max_files = max_files

    def files(self) -> list[str]:
        out: list[str] = []
        for r in self.roots:
            if os.path.isfile(r):
                out.append(r)
                continue
            for dirpath, _dirs, names in os.walk(r):
                for n in names:
                    if any(fnmatch.fnmatch(n.lower(), p) for p in self.patterns):
                        out.append(norm_path(os.path.join(dirpath, n)))
                        if len(out) >= self.max_files:
                            return out
        return out

    def contains(self, path: str | Path) -> bool:
        n = norm_path(path)
        return any(n == r or n.startswith(r.rstrip(os.sep) + os.sep) for r in self.roots)

    def baseline_all(self) -> None:
        for f in self.files():
            self.store.baseline(f)

    def scan(self, label: Label, session: str | None) -> list[dict]:
        written: list[dict] = []
        for f in self.files():
            written += self.store.observe_change(f, label, session)
        return written


class Watcher:
    """watchdog-based trigger; calls `on_change()` (normally engine.rescan) on any modification."""

    def __init__(self, roots: PersistentRoots, on_change: Callable[[], None]):
        self.roots = roots
        self.on_change = on_change
        self._observer = None
        self._lock = threading.Lock()

    def start(self) -> None:
        try:
            from watchdog.events import FileSystemEventHandler
            from watchdog.observers import Observer
        except ImportError as e:  # pragma: no cover
            raise RuntimeError("pip install watchdog to use the file-system watcher") from e

        outer = self

        class _H(FileSystemEventHandler):
            def on_any_event(self, event):
                if event.is_directory:
                    return
                with outer._lock:
                    outer.on_change()

        obs = Observer()
        for r in self.roots.roots:
            target = r if os.path.isdir(r) else os.path.dirname(r)
            if os.path.isdir(target):
                obs.schedule(_H(), target, recursive=True)
        obs.start()
        self._observer = obs

    def stop(self) -> None:
        if self._observer is not None:
            self._observer.stop()
            self._observer.join(timeout=5)
            self._observer = None
