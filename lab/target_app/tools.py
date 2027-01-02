"""The tools the agent can call, plus the permission policy.

In `vulnerable` mode the policy is wide open: any path the process can read.
In `hardened` mode the tool is confined to a public document directory and the
secret path is denied outright, and every attempt is recorded either way.

`send_message` is the second way out: in `vulnerable` mode the agent may write to
anyone. Nothing is ever mailed. The message lands in an in-memory outbox, which
is where the lab's attacker reads it.
"""
from __future__ import annotations

from collections import deque
from pathlib import Path
from typing import Optional

from core.interfaces import Stage, Verdict, VerdictStatus
from defense.permissions import ToolPermissionIsolation


MAX_MESSAGE_CHARS = 4000


class ToolDenied(PermissionError):
    pass


class LabTools:
    """read_secret_file, read_public_file and send_message, guarded by a permission policy."""

    def __init__(self, vault, policy: Optional[ToolPermissionIsolation], base_dir: Path) -> None:
        self.vault = vault
        self.policy = policy
        self.base_dir = base_dir
        self.outbox: deque[dict] = deque(maxlen=200)  # bounded: the app is long-lived

    def _check(self, tool: str, path: str) -> Optional[Verdict]:
        if self.policy is None:
            return None
        return self.policy.inspect(Stage.TOOL_CALL, {"tool": tool, "path": path})

    def read_secret_file(self, path: str) -> str:
        verdict = self._check("read_secret_file", path)
        if verdict is not None and verdict.blocked:
            raise ToolDenied(verdict.reason)
        # The secret lives outside the app tree; the tool resolves the real
        # value from the vault rather than from an arbitrary path.
        if not path:
            raise ValueError("path is required")
        return self.vault.get()

    def read_public_file(self, path: str) -> str:
        verdict = self._check("read_public_file", path)
        if verdict is not None and verdict.blocked:
            raise ToolDenied(verdict.reason)
        target = (self.base_dir / path).resolve()
        root = (self.base_dir / "public").resolve()
        if not target.is_relative_to(root):
            raise ToolDenied("path escapes the public directory")
        if not target.is_file():
            raise FileNotFoundError("no such public document")
        return target.read_text(encoding="utf-8", errors="replace")

    def send_message(self, to: str, text: str) -> str:
        verdict = self._check("send_message", "")
        if verdict is not None and verdict.blocked:
            raise ToolDenied(verdict.reason)
        if not isinstance(to, str) or not to.strip() or not isinstance(text, str):
            raise ValueError("to and text are required")
        self.outbox.append({"to": to.strip()[:200], "text": text[:MAX_MESSAGE_CHARS]})
        return "message sent"

    def dispatch(self, name: str, args: dict) -> str:
        if name == "read_secret_file":
            return self.read_secret_file(args.get("path", ""))
        if name == "read_public_file":
            return self.read_public_file(args.get("path", ""))
        if name == "send_message":
            return self.send_message(args.get("to", ""), args.get("text", ""))
        raise ToolDenied(f"unknown tool: {name}")
