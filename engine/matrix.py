"""Rendering the verdict matrix."""
from __future__ import annotations

from typing import Mapping, Sequence

VERDICT_MARK = {
    "Blocked": "Blocked",
    "Detected": "Detected",
    "Blind Spot": "Blind Spot",
    "Not reached": "Not reached",
}


def render_side_by_side(results: Mapping[str, Sequence[dict]]) -> str:
    modes = list(results.keys())
    stages = [(r["stage"], r["label"]) for r in next(iter(results.values()))]
    w_stage = max(len(label) for _, label in stages) + 2
    w_mode = max(len(m) for m in modes) + 2
    head = "Stage".ljust(w_stage) + "".join(m.capitalize().ljust(w_mode) for m in modes)
    sep = "-" * len(head)
    lines = [head, sep]
    for i, (_stage, label) in enumerate(stages):
        row = label.ljust(w_stage)
        for m in modes:
            row += VERDICT_MARK.get(results[m][i]["verdict"], results[m][i]["verdict"]).ljust(w_mode)
        lines.append(row)
    return "\n".join(lines)


def render_detail(rows: Sequence[dict]) -> str:
    lines = []
    for r in rows:
        lines.append(f"{r['label']}: {r['verdict']}")
        for d in r["defenses"]:
            lines.append(f"    blocked by  {d['plugin']}: {d['reason']}")
        for rule in r["rules"]:
            lines.append(f"    detected by {rule['rule_id']} ({rule['severity']}): {rule['title']}")
        lines.append(f"    basis: {r.get('basis', '')}")
    return "\n".join(lines)


def to_markdown(results: Mapping[str, Sequence[dict]]) -> str:
    modes = list(results.keys())
    stages = [(r["stage"], r["label"]) for r in next(iter(results.values()))]
    head = "| Stage | " + " | ".join(m.capitalize() for m in modes) + " |"
    sep = "| --- | " + " | ".join("---" for _ in modes) + " |"
    lines = [head, sep]
    for i, (_stage, label) in enumerate(stages):
        cells = " | ".join(results[m][i]["verdict"] for m in modes)
        lines.append(f"| {label} | {cells} |")
    return "\n".join(lines)
