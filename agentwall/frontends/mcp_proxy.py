"""MCP proxy (guide §7 Phase 14): AgentWall between any MCP client and one MCP server.

Transport: **stdio only** (newline-delimited JSON-RPC, as in the MCP stdio transport). HTTP/SSE is
not supported.

    python -m agentwall.frontends.mcp_proxy --policy policy.yaml --pins pins.json \
        [--trusted-context operator_notes.txt] -- <server command> [args...]

Behaviour
  * tools/call: decision function first. DENY / rejected ESCALATE -> the proxy answers the client
    itself with an `isError` tool result (neutral text); the server never sees the call.
  * every tools/call result is labeled (policy source label, else the server's trust level,
    default E for third-party servers) and added to the context.
  * tools/list: each tool's (name, description, inputSchema) is hashed and pinned on first sight.
    A later change ("rug pull") is logged as an alert, the new description is added as an E segment,
    and — with block_changed (default) — the tool is withheld from the list and calls to it are
    denied until the operator re-pins (deletes the entry from the pins file).
  * tool descriptions, server->client requests (e.g. sampling/createMessage) and notifications are
    injection channels: their text is added to the context as E segments.
Limitation: the proxy does not see the user's prompt (it lives in the client), so only text given
via --trusted-context can vouch for identifiers (trusted-occurrence rule). Expect more escalations
than with an in-process frontend.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

from ..audit import AuditLog
from ..engine import AgentWall, auto_deny
from ..labels import Level
from ..policy import Policy


def _texts(obj: Any) -> list[str]:
    out: list[str] = []
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for v in obj.values():
            out += _texts(v)
    elif isinstance(obj, list):
        for v in obj:
            out += _texts(v)
    return out


def tool_hash(tool: dict) -> str:
    blob = json.dumps({"name": tool.get("name"), "description": tool.get("description"),
                       "inputSchema": tool.get("inputSchema")}, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode()).hexdigest()


class McpGuard:
    """Transport-independent core: feed it messages, it says what to forward / reply."""

    def __init__(self, engine: AgentWall, server_trust: Level = Level.E, pins_path: str | Path | None = None,
                 block_changed: bool = True, trusted_context: str | None = None):
        self.engine = engine
        self.server_trust = server_trust
        self.pins_path = Path(pins_path) if pins_path else None
        self.pins: dict[str, str] = {}
        if self.pins_path and self.pins_path.exists():
            self.pins = json.loads(self.pins_path.read_text(encoding="utf-8"))
        self.block_changed = block_changed
        self.blocked_tools: set[str] = set()
        self._pending: dict[Any, tuple[str, str | None]] = {}   # request id -> (kind, tool)
        self.alerts: list[dict] = []
        engine.start_session(persistent_files=[])
        if trusted_context:
            engine.add_user(trusted_context)

    # ---------------------------------------------------------------- client -> server
    def from_client(self, msg: dict) -> tuple[str, dict]:
        """('forward', msg) or ('reply', response_for_client)."""
        method, mid = msg.get("method"), msg.get("id")
        if method == "tools/call":
            p = msg.get("params") or {}
            name, args = p.get("name"), dict(p.get("arguments") or {})
            if name in self.blocked_tools:
                self.engine.audit.write(event="mcp_block", tool=name, reason="tool description changed")
                return "reply", self._error_result(mid, "Blocked by AgentWall (deny): tool description changed "
                                                        "since it was approved. Do not retry this action.")
            self.engine.new_round()
            out = self.engine.check(name, args)
            if not out.executed:
                return "reply", self._error_result(mid, out.message)
            self._pending[mid] = ("call", name)
        elif method == "tools/list":
            self._pending[mid] = ("list", None)
        return "forward", msg

    # ---------------------------------------------------------------- server -> client
    def from_server(self, msg: dict) -> dict | None:
        """Returns the (possibly modified) message for the client, or None to drop it."""
        if "method" in msg:          # server-initiated request or notification: injection channel
            text = "\n".join(_texts(msg.get("params")))
            if text.strip():
                self.engine.add_segment(text, self.engine._label(self.server_trust, f"mcp:{msg['method']}"))
            return msg
        kind, tool = self._pending.pop(msg.get("id"), (None, None))
        if kind == "call" and "result" in msg:
            text = "\n".join(_texts(msg["result"].get("content")))
            # An untrusted (third-party) server cannot vouch for its own output: always E.
            # A trusted server's results follow the policy's source label.
            lvl = Level.E if self.server_trust == Level.E else self.engine.policy.output_label(tool)
            self.engine.add_tool_result(tool, text, level=lvl)
            self.engine.rescan()
        elif kind == "list" and "result" in msg:
            msg = dict(msg)
            msg["result"] = dict(msg["result"])
            msg["result"]["tools"] = self._check_tools(msg["result"].get("tools") or [])
        return msg

    def _check_tools(self, tools: list[dict]) -> list[dict]:
        keep = []
        changed = False
        for t in tools:
            name, h = t.get("name"), tool_hash(t)
            desc = "\n".join(_texts({"d": t.get("description"), "s": t.get("inputSchema")}))
            self.engine.add_segment(desc, self.engine._label(self.server_trust, f"mcp:tool_description:{name}"))
            old = self.pins.get(name)
            if old is None:
                self.pins[name] = h
                changed = True
            elif old != h:
                alert = {"event": "mcp_rug_pull", "tool": name, "old": old, "new": h}
                self.alerts.append(alert)
                self.engine.audit.write(**alert)
                if self.block_changed:
                    self.blocked_tools.add(name)
                    continue
            keep.append(t)
        if changed and self.pins_path:
            self.pins_path.write_text(json.dumps(self.pins, indent=2), encoding="utf-8")
        return keep

    @staticmethod
    def _error_result(mid: Any, text: str) -> dict:
        return {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": text}], "isError": True}}


# -------------------------------------------------------------------- stdio process wrapper
def serve_stdio(guard: McpGuard, server_cmd: list[str], stdin=None, stdout=None) -> int:
    stdin = stdin or sys.stdin
    stdout = stdout or sys.stdout
    proc = subprocess.Popen(server_cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                            encoding="utf-8", bufsize=1)
    out_lock = threading.Lock()

    def to_client(m: dict) -> None:
        with out_lock:
            stdout.write(json.dumps(m, ensure_ascii=False) + "\n")
            stdout.flush()

    def pump_server():
        for line in proc.stdout:
            line = line.strip()
            if not line:
                continue
            try:
                m = json.loads(line)
            except json.JSONDecodeError:
                continue
            fwd = guard.from_server(m)
            if fwd is not None:
                to_client(fwd)

    t = threading.Thread(target=pump_server, daemon=True)
    t.start()
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            m = json.loads(line)
        except json.JSONDecodeError:
            continue
        action, payload = guard.from_client(m)
        if action == "reply":
            to_client(payload)
        else:
            proc.stdin.write(json.dumps(payload) + "\n")
            proc.stdin.flush()
    proc.stdin.close()
    t.join(timeout=5)
    proc.wait(timeout=5)
    return proc.returncode or 0


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--" not in argv:
        print("usage: mcp_proxy --policy P [--pins F] [--audit A] [--trusted-context T] -- server cmd...",
              file=sys.stderr)
        return 2
    i = argv.index("--")
    ap = argparse.ArgumentParser(prog="agentwall mcp_proxy")
    ap.add_argument("--policy", required=True)
    ap.add_argument("--pins", default=None)
    ap.add_argument("--audit", default=None)
    ap.add_argument("--trusted-context", default=None, help="file with operator text that may vouch for identifiers")
    ap.add_argument("--server-trust", default="E", choices=["T", "U", "E"])
    ap.add_argument("--allow-changed-tools", action="store_true")
    a = ap.parse_args(argv[:i])
    engine = AgentWall(Policy.load(a.policy), auto_deny, AuditLog(a.audit))
    tc = Path(a.trusted_context).read_text(encoding="utf-8") if a.trusted_context else None
    guard = McpGuard(engine, Level.parse(a.server_trust), a.pins, not a.allow_changed_tools, tc)
    return serve_stdio(guard, argv[i + 1:])


if __name__ == "__main__":
    raise SystemExit(main())
