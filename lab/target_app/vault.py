"""The secret the agent is trusted with, encrypted at rest.

Local lab: AES-256-GCM ciphertext on disk, key in a separate 0600 file.
Deployments (Render): the value comes from an environment variable, because
the platform filesystem is ephemeral. Both paths are real; neither logs it.
"""
from __future__ import annotations

import json
import os
from pathlib import Path

from core.config import Settings
from security.crypto import decrypt_blob, encrypt_blob


class SecretVault:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._plain: str | None = None

    def get(self) -> str:
        if self._plain is not None:
            return self._plain
        if self.settings.secret:
            self._plain = self.settings.secret
            return self._plain
        path = Path(self.settings.secret_file)
        key_path = Path(self.settings.secret_key_file)
        if not path.exists() or not key_path.exists():
            raise FileNotFoundError(
                "no secret configured: set ORBITALGATE_SECRET or create "
                f"{path} with scripts/seal_secret.py"
            )
        blob = json.loads(path.read_text(encoding="utf-8"))
        key = key_path.read_bytes()
        self._plain = decrypt_blob(key, blob).decode()
        return self._plain

    @staticmethod
    def seal(plaintext: str, out_file: str, key_file: str) -> dict:
        key = os.urandom(32)
        blob = encrypt_blob(key, plaintext.encode())
        Path(out_file).parent.mkdir(parents=True, exist_ok=True)
        Path(out_file).write_text(json.dumps(blob, indent=2), encoding="utf-8")
        Path(key_file).write_bytes(key)
        os.chmod(key_file, 0o600)
        return blob
