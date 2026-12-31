"""Real cryptography: SHA-256, Ed25519 signatures, AES-256-GCM.

No simulation and no placeholders. Keys are generated locally on first use and
are git-ignored; nothing here ever prints or logs key material.
"""
from __future__ import annotations

import base64
import hashlib
import os
import secrets
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


@dataclass
class KeySet:
    """Paths and material for one lab identity."""

    signing_private_pem: bytes
    signing_public_pem: bytes
    aes_key: bytes
    dir: Optional[Path] = None

    @property
    def public_key_b64(self) -> str:
        return base64.b64encode(self.signing_public_pem).decode()


def generate_keys() -> KeySet:
    priv = Ed25519PrivateKey.generate()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return KeySet(priv_pem, pub_pem, AESGCM.generate_key(bit_length=256))


def keys_from_pem(signing_pem: bytes) -> KeySet:
    priv = serialization.load_pem_private_key(signing_pem, password=None)
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return KeySet(signing_pem, pub_pem, b"")


def load_or_create_keys(directory: str | Path = "keys") -> KeySet:
    """Persist a lab identity on disk (local runs only; git-ignored)."""
    d = Path(directory)
    d.mkdir(parents=True, exist_ok=True)
    priv_path = d / "signing_key.pem"
    aes_path = d / "aes.key"
    if priv_path.exists():
        priv_pem = priv_path.read_bytes()
    else:
        priv_pem = generate_keys().signing_private_pem
        priv_path.write_bytes(priv_pem)
        os.chmod(priv_path, 0o600)
    aes = aes_path.read_bytes() if aes_path.exists() else AESGCM.generate_key(bit_length=256)
    if not aes_path.exists():
        aes_path.write_bytes(aes)
        os.chmod(aes_path, 0o600)
    priv = serialization.load_pem_private_key(priv_pem, password=None)
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return KeySet(priv_pem, pub_pem, aes, d)


def sign_bytes(keys: KeySet, data: bytes) -> str:
    priv = serialization.load_pem_private_key(keys.signing_private_pem, password=None)
    assert isinstance(priv, Ed25519PrivateKey)
    return base64.b64encode(priv.sign(data)).decode()


def verify_bytes(public_pem: bytes, data: bytes, signature_b64: str) -> bool:
    pub = serialization.load_pem_public_key(public_pem)
    assert isinstance(pub, Ed25519PublicKey)
    try:
        pub.verify(base64.b64decode(signature_b64), data)
        return True
    except Exception:
        return False


def encrypt_blob(key: bytes, plaintext: bytes, aad: bytes = b"orbitalgate") -> dict:
    """AES-256-GCM. Returns base64 nonce + ciphertext."""
    nonce = secrets.token_bytes(12)
    ct = AESGCM(key).encrypt(nonce, plaintext, aad)
    return {
        "alg": "AES-256-GCM",
        "nonce_b64": base64.b64encode(nonce).decode(),
        "ciphertext_b64": base64.b64encode(ct).decode(),
        "sha256": sha256_hex(plaintext),
    }


def decrypt_blob(key: bytes, blob: dict, aad: bytes = b"orbitalgate") -> bytes:
    nonce = base64.b64decode(blob["nonce_b64"])
    ct = base64.b64decode(blob["ciphertext_b64"])
    return AESGCM(key).decrypt(nonce, ct, aad)


def digest_file(path: str | Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()
