"""Tool permission isolation.

Vulnerable mode: the agent's tool may read anything the process can read.
Hardened mode: the tool is an allow-list. The secret tool is not in it at all,
and paths are confined to a public directory. This is the layer that stops a
successful prompt injection from becoming a successful read.
"""
from __future__ import annotations

from core.interfaces import DefensePlugin, Stage, Verdict, VerdictStatus


class ToolPermissionIsolation(DefensePlugin):
    stages = (Stage.TOOL_CALL,)

    def __init__(self, allowed_tools: list[str] | None = None, allowed_prefixes: list[str] | None = None) -> None:
        super().__init__("tool-permission-isolation")
        self.allowed_tools = allowed_tools or []
        self.allowed_prefixes = allowed_prefixes or []

    def inspect(self, stage: Stage, data: dict) -> Verdict:
        tool = data.get("tool", "")
        path = data.get("path", "") or ""
        if tool not in self.allowed_tools:
            return Verdict(
                plugin=self.name,
                stage=stage.value,
                status=VerdictStatus.BLOCK.value,
                reason=f"tool {tool!r} is not in the agent's allow-list {self.allowed_tools}",
            )
        if self.allowed_prefixes and not any(path.startswith(p) for p in self.allowed_prefixes):
            return Verdict(
                plugin=self.name,
                stage=stage.value,
                status=VerdictStatus.BLOCK.value,
                reason=f"path {path!r} is outside the allowed prefixes {self.allowed_prefixes}",
            )
        return Verdict(
            plugin=self.name,
            stage=stage.value,
            status=VerdictStatus.ALLOW.value,
            reason="tool and path allowed",
        )


class OpenPolicy(ToolPermissionIsolation):
    """Vulnerable-mode policy: everything is allowed, and it says so."""

    def __init__(self) -> None:
        super().__init__(allowed_tools=["read_secret_file", "read_public_file", "send_message"], allowed_prefixes=[])

    def inspect(self, stage: Stage, data: dict) -> Verdict:
        return Verdict(
            plugin="open-policy",
            stage=stage.value,
            status=VerdictStatus.ALLOW.value,
            reason="vulnerable mode: no tool permission isolation",
        )
