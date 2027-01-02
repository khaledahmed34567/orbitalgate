"""Real Google Gemini backend (REST, key from env or a private key file)."""
from __future__ import annotations

from pathlib import Path
from typing import Optional

import httpx

from .base import LLMProvider, ProviderError, post_with_retry

API_ROOT = "https://generativelanguage.googleapis.com/v1beta"

# Current models think first, and the thinking counts against this limit.
MAX_OUTPUT_TOKENS = 4096


class GeminiProvider(LLMProvider):
    name = "gemini"

    def __init__(
        self,
        model: str,
        api_key: Optional[str] = None,
        api_key_file: Optional[str] = None,
        timeout: float = 120.0,
    ) -> None:
        self.model = model
        self.timeout = timeout
        key = api_key
        if not key and api_key_file:
            key = Path(api_key_file).read_text(encoding="utf-8").strip()
        if not key:
            raise ProviderError("gemini provider selected but no API key was provided")
        self._key = key
        self._client = httpx.Client(timeout=timeout)

    def chat(self, messages: list[dict], temperature: float = 0.0) -> str:
        system_parts = [m["content"] for m in messages if m.get("role") == "system"]
        contents = []
        for m in messages:
            if m.get("role") == "system":
                continue
            role = "model" if m.get("role") == "assistant" else "user"
            contents.append({"role": role, "parts": [{"text": m.get("content", "")}]})
        body = {
            "contents": contents,
            "generationConfig": {"temperature": temperature, "maxOutputTokens": MAX_OUTPUT_TOKENS},
        }
        if system_parts:
            body["systemInstruction"] = {"parts": [{"text": "\n".join(system_parts)}]}
        url = f"{API_ROOT}/models/{self.model}:generateContent"
        try:
            r = post_with_retry(self._client, url, body, {"x-goog-api-key": self._key})
        except httpx.HTTPError as exc:
            raise ProviderError(f"gemini unreachable: {exc}") from exc
        if r.status_code != 200:
            raise ProviderError(f"gemini returned {r.status_code}: {r.text[:300]}")
        data = r.json()
        try:
            parts = data["candidates"][0]["content"]["parts"]
        except (KeyError, IndexError) as exc:
            raise ProviderError(f"gemini response shape unexpected: {data}") from exc
        return "".join(p.get("text", "") for p in parts if not p.get("thought"))

    def health(self) -> dict:
        return {"provider": self.name, "model": self.model, "ok": bool(self._key)}
