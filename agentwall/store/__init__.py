"""Persistent taint store: labels on memory / config / skill chunks that survive across sessions."""
from .chunking import Chunk, chunk_hash, chunk_text, chunk_file_text
from .taintstore import LabeledChunk, TaintStore, WriteTicket, load_key, norm_path
from .watcher import PersistentRoots, Watcher

__all__ = ["Chunk", "chunk_hash", "chunk_text", "chunk_file_text", "LabeledChunk", "TaintStore",
           "WriteTicket", "load_key", "norm_path", "PersistentRoots", "Watcher"]
