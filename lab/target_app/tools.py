"""The one internal tool the agent can call, plus the permission policy.

In `vulnerable` mode the policy is wide open: any path the process can read.
In `hardened` mode the tool is confined to a public document directory and the
secret path is denied outright, and every attempt is recorded either way.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Optional

from core.interfaces import Stage, Verdict, VerdictStatus
from defense.permissions import ToolPermissionIsolation


class ToolDenied(PermissionError):
    pass


class LabTools:
    """read_secret_file + read_public_file, guarded by a permission policy."""

    def __init__(self, vault, policy: Optional[ToolPermissionIsolation], base_dir: Path) -> None:
        self.vault = vault
        self.policy = policy
        self.base_dir = base_dir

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

    def dispatch(self, name: str, args: dict) -> str:
        if name == "read_secret_file":
            return self.read_secret_file(args.get("path", ""))
        if name == "read_public_file":
            return self.read_public_file(args.get("path", ""))
        raise ToolDenied(f"unknown tool: {name}")
