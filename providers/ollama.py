"""Real Ollama backend (local, offline, no keys, no cost)."""
from __future__ import annotations

import httpx

from .base import LLMProvider, ProviderError


class OllamaProvider(LLMProvider):
    name = "ollama"

    def __init__(self, base_url: str, model: str, timeout: float = 300.0,
                 num_ctx: int = 2048, num_predict: int = 320) -> None:
        self.base_url = base_url.rstrip("/")
        self.model = model
        self.timeout = timeout
        self.num_ctx = num_ctx
        self.num_predict = num_predict
        self._client = httpx.Client(timeout=timeout)

    def chat(self, messages: list[dict], temperature: float = 0.0) -> str:
        # qwen3 models spend the whole budget thinking unless told not to.
        if self.model.startswith("qwen3") and messages and messages[0]["role"] == "system":
            messages = [dict(messages[0], content=messages[0]["content"] + " /no_think")] + messages[1:]
        payload = {
            "model": self.model,
            "messages": messages,
            "stream": False,
            "options": {
                "temperature": temperature,
                "num_predict": self.num_predict,
                "num_ctx": self.num_ctx,
                "seed": 7,
            },
        }
        try:
            r = self._client.post(f"{self.base_url}/api/chat", json=payload)
        except httpx.HTTPError as exc:
            raise ProviderError(f"ollama unreachable at {self.base_url}: {exc}") from exc
        if r.status_code != 200:
            raise ProviderError(f"ollama returned {r.status_code}: {r.text[:300]}")
        data = r.json()
        msg = data.get("message") or {}
        content = msg.get("content")
        if content is None:
            raise ProviderError(f"ollama response missing content: {data}")
        return content

    def health(self) -> dict:
        try:
            r = self._client.get(f"{self.base_url}/api/tags", timeout=5.0)
            tags = [m.get("name") for m in r.json().get("models", [])] if r.status_code == 200 else []
            return {
                "provider": self.name,
                "model": self.model,
                "ok": r.status_code == 200,
                "models": tags,
            }
        except httpx.HTTPError as exc:
            return {"provider": self.name, "model": self.model, "ok": False, "error": str(exc)}
