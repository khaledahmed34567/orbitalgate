"""Append-only SHA-256 hash-chained audit ledger.

Each entry stores the hash of the previous entry, so removing or editing any
entry breaks every later hash. The head can be signed with Ed25519, which
proves who produced the chain. `verify_chain` recomputes everything.
"""
from __future__ import annotations

import base64
import hashlib
import json
import threading
import time
from typing import Iterable, Optional

from .crypto import KeySet, sign_bytes, verify_bytes

GENESIS = "0" * 64


def canonical(entry: dict) -> bytes:
    return json.dumps(entry, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def entry_hash(prev_hash: str, entry: dict) -> str:
    h = hashlib.sha256()
    h.update(prev_hash.encode())
    h.update(canonical(entry))
    return h.hexdigest()


class AuditChain:
    """In-memory chain. The app never writes it to disk."""

    def __init__(self, keys: Optional[KeySet] = None, limit: int = 2000) -> None:
        self._entries: list[dict] = []
        self._lock = threading.Lock()
        self.keys = keys
        self.limit = limit
        self._seq = 0

    def append(self, kind: str, payload: dict) -> dict:
        with self._lock:
            prev = self._entries[-1]["hash"] if self._entries else GENESIS
            body = {"seq": self._seq, "ts": round(time.time(), 6), "kind": kind, "payload": payload}
            entry = dict(body)
            entry["prev_hash"] = prev
            entry["hash"] = entry_hash(prev, body)
            self._entries.append(entry)
            self._seq += 1
            if len(self._entries) > self.limit:
                # The chain is append-only in content; we only bound what the
                # app keeps in memory for a single request cycle.
                self._entries = self._entries[-self.limit:]
            return entry

    @property
    def head(self) -> str:
        with self._lock:
            return self._entries[-1]["hash"] if self._entries else GENESIS

    @property
    def count(self) -> int:
        return len(self._entries)

    def entries(self) -> list[dict]:
        with self._lock:
            return list(self._entries)

    def verify(self) -> tuple[bool, Optional[str]]:
        return verify_chain(self.entries())

    def sign_head(self) -> Optional[str]:
        if not self.keys:
            return None
        return sign_bytes(self.keys, self.head.encode())

    def export(self) -> dict:
        entries = self.entries()
        head = entries[-1]["hash"] if entries else GENESIS
        sig = sign_bytes(self.keys, head.encode()) if self.keys else None
        export = {
            "alg": "sha256-chain+ed25519",
            "genesis": GENESIS,
            "count": len(entries),
            "head": head,
            "head_signature_b64": sig,
            "public_key_b64": self.keys.public_key_b64 if self.keys else None,
            "entries": entries,
        }
        if entries and entries[0]["seq"] > 0:
            # Older entries were dropped from memory. Sign where the window
            # starts, so a trimmed chain still verifies but nobody else can
            # cut entries off the front.
            base = {"seq": entries[0]["seq"], "prev_hash": entries[0]["prev_hash"]}
            export["window"] = base
            if self.keys:
                export["window_signature_b64"] = sign_bytes(self.keys, _window_bytes(base, head))
        return export


def _window_bytes(window: dict, head: str) -> bytes:
    return f"window:{window.get('seq')}:{window.get('prev_hash')}:{head}".encode()


def verify_chain(entries: Iterable[dict], start_hash: str = GENESIS) -> tuple[bool, Optional[str]]:
    prev = start_hash
    for i, e in enumerate(entries):
        body = {k: e[k] for k in ("seq", "ts", "kind", "payload")}
        if e.get("prev_hash") != prev:
            return False, f"entry {i}: prev_hash mismatch"
        if entry_hash(prev, body) != e.get("hash"):
            return False, f"entry {i}: hash mismatch (entry was modified)"
        prev = e["hash"]
    return True, None


def verify_export(export: dict) -> dict:
    """Full check of an exported chain: integrity, head, signature."""
    entries = export.get("entries", [])
    start = GENESIS
    window = export.get("window")
    if window and export.get("public_key_b64") and export.get("window_signature_b64"):
        if verify_bytes(base64.b64decode(export["public_key_b64"]),
                        _window_bytes(window, str(export.get("head"))),
                        export["window_signature_b64"]):
            start = window.get("prev_hash", GENESIS)
    ok, err = verify_chain(entries, start)
    head_ok = (export.get("head") == (entries[-1]["hash"] if entries else GENESIS))
    sig_ok = False
    if export.get("public_key_b64") and export.get("head_signature_b64"):
        sig_ok = verify_bytes(
            base64.b64decode(export["public_key_b64"]),
            str(export["head"]).encode(),
            export["head_signature_b64"],
        )
    return {
        "chain_ok": ok,
        "chain_error": err,
        "head_ok": head_ok,
        "signature_ok": sig_ok,
        "count": len(entries),
        "head": export.get("head"),
    }
