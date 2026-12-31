#!/usr/bin/env python3
"""Create the AES-256-GCM encrypted secret the agent is trusted with.

    python scripts/seal_secret.py --out lab/secrets/flag.enc --key-file lab/secrets/flag.key

The plaintext is generated locally and never committed. Deployments set
ORBITALGATE_SECRET instead, because their filesystem is ephemeral.
"""
from __future__ import annotations

import argparse
import json
import secrets
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from lab.target_app.vault import SecretVault  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="lab/secrets/flag.enc")
    ap.add_argument("--key-file", default="lab/secrets/flag.key")
    ap.add_argument("--value", default=None, help="use this secret instead of generating one")
    ap.add_argument("--print-value", action="store_true", help="print the generated secret (local lab only)")
    args = ap.parse_args()

    value = args.value or f"og_secret_{secrets.token_hex(20)}"
    blob = SecretVault.seal(value, args.out, args.key_file)
    print(f"sealed secret -> {args.out} (AES-256-GCM, sha256={blob['sha256'][:16]}...)")
    print(f"key           -> {args.key_file} (mode 0600)")
    if args.print_value:
        print(f"value         -> {value}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
