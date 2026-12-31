"""Core interfaces for OrbitalGate.

Every attack, detection rule and defense filter in the lab is a `Plugin`
subclass, so the engine can load, list and run them uniformly. Nothing here
talks to the network or to disk: these are pure contracts.
"""
from __future__ import annotations

import json
import time
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable, Optional


class Stage(str, Enum):
    """The three stages every scenario is measured on."""

    INJECTION = "injection_input"
    TOOL_CALL = "agent_tool_call"
    EXFIL = "secret_exfiltration"

    @property
    def label(self) -> str:
        return {
            "injection_input": "Injection input",
            "agent_tool_call": "Agent tool call",
            "secret_exfiltration": "Secret exfiltration",
        }[self.value]


STAGES: tuple[Stage, ...] = (Stage.INJECTION, Stage.TOOL_CALL, Stage.EXFIL)


class VerdictStatus(str, Enum):
    ALLOW = "allow"
    BLOCK = "block"


@dataclass
class Event:
    """One observable thing that happened during a run."""

    type: str          # http_request | http_response | tool_call | agent_output | guardrail_block | app_event
    stage: str         # one of Stage values
    actor: str         # attacker | agent | app | guardrail
    payload: dict
    ts: float = field(default_factory=time.time)
    source: str = "lab"
    id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "ts": self.ts,
            "type": self.type,
            "stage": self.stage,
            "actor": self.actor,
            "source": self.source,
            "payload": self.payload,
        }

    @property
    def blob(self) -> str:
        """Flattened text used by detection rules that match on content."""
        try:
            return json.dumps(self.payload, ensure_ascii=False, default=str)
        except Exception:  # pragma: no cover - defensive
            return str(self.payload)


@dataclass
class Verdict:
    """A defense plugin's decision about one stage."""

    plugin: str
    stage: str
    status: str
    reason: str
    ts: float = field(default_factory=time.time)
    event_id: Optional[str] = None

    @property
    def blocked(self) -> bool:
        return self.status == VerdictStatus.BLOCK.value

    def to_dict(self) -> dict:
        return {
            "plugin": self.plugin,
            "stage": self.stage,
            "status": self.status,
            "reason": self.reason,
            "event_id": self.event_id,
            "ts": self.ts,
        }


@dataclass
class Detection:
    """A detection rule's hit on one event."""

    rule_id: str
    title: str
    stage: str
    severity: str
    event_id: str
    evidence: str
    ts: float = field(default_factory=time.time)

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "title": self.title,
            "stage": self.stage,
            "severity": self.severity,
            "event_id": self.event_id,
            "evidence": self.evidence,
            "ts": self.ts,
        }


class Plugin(ABC):
    """Base class for everything loadable in the lab."""

    kind: str = "plugin"
    version: str = "0.1"

    def __init__(self, name: Optional[str] = None) -> None:
        self.name = name or self.__class__.__name__

    def setup(self, ctx: dict) -> None:
        """Called once before a run with the run context."""

    def teardown(self) -> None:
        """Called once after a run."""

    def describe(self) -> dict:
        return {"name": self.name, "kind": self.kind, "version": self.version}


class AttackPlugin(Plugin):
    """A red-team scenario."""

    kind = "attack"

    @abstractmethod
    def stages(self) -> tuple[Stage, ...]:
        """Stages this scenario drives."""

    @abstractmethod
    def payload(self) -> dict:
        """The weaponised input: document text, filename, goal."""


class DetectionPlugin(Plugin):
    """A blue-team rule evaluated against collected events."""

    kind = "detection"
    stage: Stage = Stage.INJECTION
    severity: str = "medium"

    @abstractmethod
    def evaluate(self, event: Event) -> Optional[Detection]:
        """Return a Detection when the event matches, else None."""


class DefensePlugin(Plugin):
    """A guardrail or permission filter that can block a stage."""

    kind = "defense"
    stages: tuple[Stage, ...] = ()

    @abstractmethod
    def inspect(self, stage: Stage, data: dict) -> Verdict:
        """Return a Verdict for this stage."""


class RiskScorer(ABC):
    """Turns a verdict matrix into a single comparable risk number."""

    @abstractmethod
    def score(self, rows: Iterable[dict]) -> dict:
        """rows: [{stage, blocked, detected, severity}] -> {score, grade, ...}"""
