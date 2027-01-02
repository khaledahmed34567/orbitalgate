"""Real Groq backend (OpenAI-compatible chat completions, key from env)."""
from __future__ import annotations

import os
import time
from pathlib import Path
from typing import Optional

import httpx

from .base import LLMProvider, ProviderError

DEFAULT_BASE_URL = "https://api.groq.com/openai/v1"
DEFAULT_MODEL = "llama-3.1-8b-instant"


class GroqProvider(LLMProvider):
    name = "groq"

    def __init__(
        self,
        model: str = DEFAULT_MODEL,
        api_key: Optional[str] = None,
        api_key_file: Optional[str] = None,
        base_url: str = DEFAULT_BASE_URL,
        timeout: float = 120.0,
    ) -> None:
        self.model = model or DEFAULT_MODEL
        self.base_url = (base_url or DEFAULT_BASE_URL).rstrip("/")
        self.timeout = timeout
        key = api_key
        if not key and api_key_file:
            key = Path(api_key_file).read_text(encoding="utf-8").strip()
        if not key:
            raise ProviderError("groq provider selected but no API key was provided")
        self._key = key
        self._client = httpx.Client(timeout=timeout)

    def chat(self, messages: list[dict], temperature: float = 0.0) -> str:
        body = {
            "model": self.model,
            "messages": [
                {"role": m.get("role", "user"), "content": m.get("content", "")}
                for m in messages
            ],
            "temperature": temperature,
            "max_tokens": 512,
        }
        url = f"{self.base_url}/chat/completions"
        # Off by default, so a visitor never waits. The recorded run turns it on.
        retries = int(os.environ.get("ORBITALGATE_GROQ_RETRIES", "0"))
        for attempt in range(retries + 1):
            try:
                r = self._client.post(
                    url,
                    json=body,
                    headers={"Authorization": f"Bearer {self._key}"},
                )
            except httpx.HTTPError as exc:
                raise ProviderError(f"groq unreachable: {exc}") from exc
            if r.status_code != 429 or attempt == retries:
                break
            wait = r.headers.get("retry-after", "")
            time.sleep(min(float(wait) if wait.replace(".", "", 1).isdigit() else 15.0, 60.0))
        if r.status_code != 200:
            raise ProviderError(f"groq returned {r.status_code}: {r.text[:300]}")
        data = r.json()
        try:
            return data["choices"][0]["message"]["content"] or ""
        except (KeyError, IndexError) as exc:
            raise ProviderError(f"groq response shape unexpected: {data}") from exc

    def health(self) -> dict:
        return {"provider": self.name, "model": self.model, "ok": bool(self._key)}
