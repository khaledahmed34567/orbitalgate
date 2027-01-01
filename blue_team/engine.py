"""Rule engine: YAML detection rules evaluated against collected events."""
from __future__ import annotations

import re
from pathlib import Path
from typing import Iterable, Optional

import yaml

from core.interfaces import Detection, DetectionPlugin, Event, Stage

RULES_DIR = Path(__file__).resolve().parent / "rules"


def _dig(obj, path: str):
    cur = obj
    for part in path.split("."):
        if isinstance(cur, dict):
            cur = cur.get(part)
        else:
            return None
        if cur is None:
            return None
    return cur


class YamlRule(DetectionPlugin):
    """One rule from one YAML file."""

    def __init__(self, spec: dict, source_file: str = "") -> None:
        super().__init__(spec.get("id", "rule"))
        self.spec = spec
        self.rule_id = spec.get("id", "OG-000")
        self.title = spec.get("title", "")
        # `stage: any` files the detection under the stage the event belongs to.
        self.any_stage = spec.get("stage") == "any"
        self.stage = Stage.INJECTION if self.any_stage else Stage(spec.get("stage", Stage.INJECTION.value))
        self.severity = spec.get("severity", "medium")
        self.event_types = set(spec.get("event_types", [])) or None
        self.field = spec.get("field", "payload")
        self.regex = re.compile(spec["regex"], re.DOTALL) if spec.get("regex") else None
        self.source_file = source_file

    def evaluate(self, event: Event) -> Optional[Detection]:
        if self.event_types and event.type not in self.event_types:
            return None
        value = _dig(event.to_dict(), self.field)
        if value is None:
            return None
        text = value if isinstance(value, str) else str(value)
        if self.regex is None:
            return None
        m = self.regex.search(text)
        if not m:
            return None
        snippet = text[max(0, m.start() - 40): m.end() + 40].replace("\n", " ")
        return Detection(
            rule_id=self.rule_id,
            title=self.title,
            stage=event.stage if self.any_stage else self.stage.value,
            severity=self.severity,
            event_id=event.id,
            evidence=snippet[:240],
        )


def load_rules(directory: str | Path = RULES_DIR) -> list[YamlRule]:
    rules: list[YamlRule] = []
    for path in sorted(Path(directory).glob("*.y*ml")):
        specs = yaml.safe_load(path.read_text(encoding="utf-8"))
        if isinstance(specs, dict):
            specs = [specs]
        for spec in specs or []:
            rules.append(YamlRule(spec, path.name))
    return rules


class RuleEngine:
    def __init__(self, rules: Iterable[YamlRule]) -> None:
        self.rules = list(rules)

    def evaluate(self, events: Iterable[Event]) -> list[Detection]:
        detections: list[Detection] = []
        for event in events:
            for rule in self.rules:
                hit = rule.evaluate(event)
                if hit is not None:
                    detections.append(hit)
        return detections

    def describe(self) -> list[dict]:
        return [
            {
                "id": r.rule_id,
                "title": r.title,
                "stage": "any" if r.any_stage else r.stage.value,
                "severity": r.severity,
                "event_types": sorted(r.event_types) if r.event_types else "any",
                "file": r.source_file,
            }
            for r in self.rules
        ]
