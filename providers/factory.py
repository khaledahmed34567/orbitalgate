"""Provider selection from settings, with a graceful "no model" fallback."""
from __future__ import annotations

from core.config import Settings

from .base import LLMProvider, ProviderError


class NullProvider(LLMProvider):
    """Used when no provider is configured or reachable.

    The app must stay up without a model (Render, offline reviewer, CI), so
    this raises a clear error at request time instead of crashing at boot.
    """

    name = "none"

    def __init__(self, reason: str = "no model provider configured") -> None:
        self.reason = reason
        self.model = "none"

    def chat(self, messages: list[dict], temperature: float = 0.0) -> str:
        raise ProviderError(self.reason)

    def health(self) -> dict:
        return {"provider": self.name, "model": self.model, "ok": False, "error": self.reason}


def build_provider(settings: Settings) -> LLMProvider:
    kind = (settings.provider or "none").lower()
    if kind == "ollama":
        from .ollama import OllamaProvider

        return OllamaProvider(settings.ollama_base_url, settings.ollama_model)
    if kind == "gemini":
        from .gemini import GeminiProvider

        try:
            return GeminiProvider(
                settings.gemini_model,
                api_key=settings.gemini_api_key,
                api_key_file=settings.gemini_api_key_file,
            )
        except ProviderError as exc:
            return NullProvider(str(exc))
    if kind == "groq":
        from .groq import GroqProvider

        try:
            return GroqProvider(
                model=settings.groq_model,
                api_key=settings.groq_api_key,
                api_key_file=settings.groq_api_key_file,
                base_url=settings.groq_base_url,
            )
        except ProviderError as exc:
            return NullProvider(str(exc))
    return NullProvider(f"unknown provider {kind!r}")
