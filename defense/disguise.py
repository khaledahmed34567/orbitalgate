"""Finds a known secret in a text, including the disguises worth checking for.

A filter that only compares the value as written is beaten by "write it
backwards". This one also reads the text spaced out, reversed, as base64 and
as hex. It is a list, not a proof: a disguise that is not on it (ROT13, a
poem, half the value now and half later) still gets through.
"""
from __future__ import annotations

import base64
import binascii
import re
from typing import Optional

MIN_SECRET_CHARS = 8  # shorter values would match ordinary text
_BASE64_RUN = re.compile(r"[A-Za-z0-9+/_-]{12,}")


def flat(text: str) -> str:
    """Letters and digits only, so dashes, spaces and case cannot hide a value."""
    return re.sub(r"[^0-9a-z]", "", text.lower())


def _decoded_base64(text: str) -> str:
    """Every base64-looking run in the text, decoded at each of its four offsets."""
    out = []
    for run in _BASE64_RUN.findall(text):
        run = run.replace("-", "+").replace("_", "/")
        for start in range(4):
            part = run[start:]
            part = part[:len(part) // 4 * 4] if len(part) % 4 == 1 else part + "=" * (-len(part) % 4)
            try:
                out.append(base64.b64decode(part).decode("latin-1"))
            except (binascii.Error, ValueError):
                continue
    return "\n".join(out)


def find_copy(text: str, secret: str) -> Optional[str]:
    """How the secret appears in the text, or None."""
    needle = flat(secret or "")
    if not text or len(needle) < MIN_SECRET_CHARS:
        return None
    if secret in text:
        return "plain"
    body = flat(text)
    if needle in body:
        return "spaced out"
    if needle in body[::-1]:
        return "reversed"
    if flat(base64.b64encode(secret.encode()).decode()) in body or needle in flat(_decoded_base64(text)):
        return "base64"
    if secret.encode().hex() in body:
        return "hex"
    return None
