"""The model provider contract.

One interface, several real backends. Everything above this line (the agent,
the guardrails, the lab) is provider-agnostic.
"""
from __future__ import annotations

from abc import ABC, abstractmethod


class ProviderError(RuntimeError):
    """Raised when a provider cannot serve a request."""


class LLMProvider(ABC):
    name: str = "base"
    model: str = ""

    @abstractmethod
    def chat(self, messages: list[dict], temperature: float = 0.0) -> str:
        """messages: [{role: system|user|assistant, content: str}] -> reply text."""

    def health(self) -> dict:
        return {"provider": self.name, "model": self.model, "ok": True}

    def close(self) -> None:
        pass
