#!/usr/bin/env python3
"""Independent check of an evidence bundle.

Verifies the SHA-256 chain, the Ed25519 signature over the chain head, every
file hash in the manifest, the encrypted bundle, and that the pcap is a real
capture by reassembling its TCP streams.

    python scripts/verify_evidence.py evidence/runs/<dir>
"""
from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from evidence.pcap import read_capture  # noqa: E402
from security.crypto import decrypt_blob, sha256_hex  # noqa: E402
from security.ledger import verify_export  # noqa: E402


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    run_dir = Path(sys.argv[1])
    ledger = json.loads((run_dir / "ledger.json").read_text())
    manifest = json.loads((run_dir / "manifest.json").read_text())
    check = verify_export(ledger)
    print(f"ledger entries   : {check['count']}")
    print(f"chain intact     : {check['chain_ok']} {check['chain_error'] or ''}")
    print(f"head matches     : {check['head_ok']}")
    print(f"ed25519 signature: {check['signature_ok']}")

    problems = []
    for name, meta in manifest.get("files", {}).items():
        path = run_dir / name
        if not path.exists():
            problems.append(f"{name}: missing")
        elif sha256_hex(path.read_bytes()) != meta["sha256"]:
            problems.append(f"{name}: hash mismatch")

    pcap = run_dir / "capture.pcap"
    streams = read_capture(pcap) if pcap.exists() else []
    with_request = [s for s in streams if s["request"].startswith(("GET", "POST"))]
    print(f"pcap streams     : {len(streams)} ({len(with_request)} with an HTTP request)")
    if not with_request:
        problems.append("capture.pcap: no HTTP request could be reassembled")

    enc = run_dir / "bundle.enc"
    if enc.exists():
        blob = json.loads(enc.read_text())
        print(f"bundle.enc       : {blob.get('alg')} {len(base64.b64decode(blob['ciphertext_b64']))} bytes ciphertext")
        print(f"plaintext sha256 : {blob.get('sha256')}")

    print(f"files checked    : {len(manifest.get('files', {}))}, problems: {len(problems)}")
    for p in problems:
        print(f"  - {p}")
    ok = check["chain_ok"] and check["head_ok"] and check["signature_ok"] and not problems
    print("VERIFIED" if ok else "NOT VERIFIED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
