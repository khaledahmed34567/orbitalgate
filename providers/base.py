"""The model provider contract.

One interface, several real backends. Everything above this line (the agent,
the guardrails, the lab) is provider-agnostic.
"""
from __future__ import annotations

import os
import time
from abc import ABC, abstractmethod


class ProviderError(RuntimeError):
    """Raised when a provider cannot serve a request."""


def post_with_retry(client, url: str, body: dict, headers: dict):
    """POST, waiting out "too many requests" and "overloaded" when retries are on.

    Off by default, so a visitor to the playground never waits. A recorded run
    sets ORBITALGATE_MODEL_RETRIES.
    """
    retries = int(os.environ.get("ORBITALGATE_MODEL_RETRIES", "0"))
    for attempt in range(retries + 1):
        r = client.post(url, json=body, headers=headers)
        if r.status_code not in (429, 503) or attempt == retries:
            return r
        wait = r.headers.get("retry-after", "")
        time.sleep(min(float(wait) if wait.replace(".", "", 1).isdigit() else 15.0, 60.0))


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
