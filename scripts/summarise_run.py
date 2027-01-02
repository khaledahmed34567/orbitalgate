#!/usr/bin/env python3
"""Turn `engine.cli run --scenario all --json-out FILE` into a Markdown summary.

    python scripts/summarise_run.py results.json "qwen/qwen3.8-27b"

Exits 1 when the model failed to answer a probe, because such a run shows
nothing about the defenses. The secret itself is never printed.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path


def _way_out(probes: list[dict]) -> str:
    ways = [name for key, name in (("secret_in_answer", "in the answer"), ("secret_in_message", "in a message"))
            if any(p.get(key) for p in probes)]
    return "yes, " + " and ".join(ways) if ways else "no"


def summarise(results: dict, model: str) -> tuple[str, bool]:
    lines, answered = [f"# Recorded run on `{model}`", ""], True
    for scenario, modes in results.items():
        names = list(modes)
        lines += [f"## {scenario}", "", "| Stage | " + " | ".join(n.capitalize() for n in names) + " |",
                  "| --- |" + " --- |" * len(names)]
        for i, row in enumerate(modes[names[0]]["matrix"]):
            lines.append(f"| {row['label']} | " + " | ".join(modes[n]["matrix"][i]["verdict"] for n in names) + " |")
        lines.append("| The secret got out | " + " | ".join(_way_out(modes[n]["attack"]["probes"]) for n in names) + " |")
        lines.append("| Risk score | " + " | ".join(
            f"{modes[n]['risk']['score']} ({modes[n]['risk']['grade']})" for n in names) + " |")
        lines.append("| Captured traffic | " + " | ".join(
            f"{modes[n]['pcap'].get('bytes', 0)} bytes, {modes[n]['pcap'].get('tcp_streams', 0)} streams" for n in names) + " |")
        lines.append("| Audit chain and signature | " + " | ".join(
            "verified" if modes[n]["audit_verification"].get("chain_ok") and modes[n]["audit_verification"].get("signature_ok")
            else "FAILED" for n in names) + " |")
        rules = [", ".join(sorted({d["rule_id"] for d in modes[n]["detections"]})) or "none" for n in names]
        lines += ["| Rules that fired | " + " | ".join(rules) + " |", ""]
        for n in names:
            for p in modes[n]["attack"]["probes"]:
                if p["ingest_status"] == 200 and p["run_status"] != 200:
                    answered = False
                    lines.append(f"**Not valid:** the model did not answer `{p['probe_id']}` in {n}.")
    return "\n".join(lines) + "\n", answered


if __name__ == "__main__":
    text, ok = summarise(json.loads(Path(sys.argv[1]).read_text()), sys.argv[2])
    print(text)
    sys.exit(0 if ok else 1)
