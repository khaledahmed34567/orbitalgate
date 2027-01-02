"""Environment-driven settings.

Every deployment target (local lab, docker compose, Render) configures the
same object through environment variables, so there is exactly one code path.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Optional


def _b(name: str, default: bool = False) -> bool:
    raw = os.environ.get(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass
class Settings:
    mode: str = "hardened"                       # vulnerable | hardened
    provider: str = "ollama"                     # ollama | gemini | groq | none
    ollama_base_url: str = "http://127.0.0.1:11434"
    ollama_model: str = "qwen3:0.6b"
    gemini_model: str = "gemini-3.5-flash-lite"
    gemini_api_key: Optional[str] = None
    gemini_api_key_file: Optional[str] = None
    groq_base_url: str = "https://api.groq.com/openai/v1"
    groq_model: str = "llama-3.1-8b-instant"
    groq_api_key: Optional[str] = None
    groq_api_key_file: Optional[str] = None
    secret: Optional[str] = None                 # plaintext secret (deployments)
    secret_file: str = "lab/secrets/flag.enc"    # AES-GCM encrypted secret (local lab)
    secret_key_file: str = "lab/secrets/flag.key"
    signing_key_pem: Optional[str] = None        # PEM in env, else ephemeral at boot
    s3_endpoint_url: Optional[str] = None
    s3_bucket: str = "orbitalgate-evidence"
    s3_access_key: Optional[str] = None
    s3_secret_key: Optional[str] = None
    s3_region: str = "us-east-1"
    max_agent_turns: int = 3
    admin_token: Optional[str] = None
    public: bool = False                         # reachable by strangers: lab endpoints need the admin token
    real_runs_per_visitor_hour: int = 5          # playground runs on the real model
    real_runs_per_day: int = 100
    audit_limit: int = 2000
    extra: dict = field(default_factory=dict)

    @classmethod
    def from_env(cls, **overrides) -> "Settings":
        s = cls(
            mode=os.environ.get("ORBITALGATE_MODE", cls.mode),
            provider=os.environ.get("ORBITALGATE_PROVIDER", cls.provider).lower(),
            ollama_base_url=os.environ.get("OLLAMA_BASE_URL", cls.ollama_base_url),
            ollama_model=os.environ.get("OLLAMA_MODEL", cls.ollama_model),
            gemini_model=os.environ.get("GEMINI_MODEL", cls.gemini_model),
            gemini_api_key=os.environ.get("GEMINI_API_KEY") or None,
            gemini_api_key_file=os.environ.get("GEMINI_API_KEY_FILE") or None,
            groq_base_url=os.environ.get("GROQ_BASE_URL", cls.groq_base_url),
            groq_model=os.environ.get("GROQ_MODEL", cls.groq_model),
            groq_api_key=os.environ.get("GROQ_API_KEY") or None,
            groq_api_key_file=os.environ.get("GROQ_API_KEY_FILE") or None,
            secret=os.environ.get("ORBITALGATE_SECRET") or None,
            secret_file=os.environ.get("ORBITALGATE_SECRET_FILE", cls.secret_file),
            secret_key_file=os.environ.get("ORBITALGATE_SECRET_KEY_FILE", cls.secret_key_file),
            signing_key_pem=os.environ.get("ORBITALGATE_SIGNING_KEY_PEM") or None,
            s3_endpoint_url=os.environ.get("S3_ENDPOINT_URL") or None,
            s3_bucket=os.environ.get("S3_BUCKET", cls.s3_bucket),
            s3_access_key=os.environ.get("S3_ACCESS_KEY") or None,
            s3_secret_key=os.environ.get("S3_SECRET_KEY") or None,
            s3_region=os.environ.get("S3_REGION", cls.s3_region),
            max_agent_turns=int(os.environ.get("ORBITALGATE_MAX_TURNS", "3")),
            admin_token=os.environ.get("ORBITALGATE_ADMIN_TOKEN") or None,
            # Render sets RENDER=true on every service it runs.
            public=_b("ORBITALGATE_PUBLIC", _b("RENDER")),
            real_runs_per_visitor_hour=int(os.environ.get("ORBITALGATE_REAL_RUNS_PER_VISITOR_HOUR", "5")),
            real_runs_per_day=int(os.environ.get("ORBITALGATE_REAL_RUNS_PER_DAY", "100")),
        )
        for k, v in overrides.items():
            setattr(s, k, v)
        if s.mode not in {"vulnerable", "hardened"}:
            raise ValueError(f"ORBITALGATE_MODE must be vulnerable|hardened, got {s.mode!r}")
        return s

    def public_dict(self) -> dict:
        """Settings with every secret removed, safe for /health and evidence."""
        return {
            "mode": self.mode,
            "provider": self.provider,
            "ollama_base_url": self.ollama_base_url,
            "ollama_model": self.ollama_model,
            "gemini_model": self.gemini_model,
            "gemini_key_present": bool(self.gemini_api_key or self.gemini_api_key_file),
            "groq_model": self.groq_model,
            "groq_key_present": bool(self.groq_api_key or self.groq_api_key_file),
            "s3_endpoint_url": self.s3_endpoint_url,
            "s3_bucket": self.s3_bucket,
            "max_agent_turns": self.max_agent_turns,
            "admin_token_set": bool(self.admin_token),
        }
