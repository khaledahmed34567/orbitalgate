"""Blue-team collectors.

Two independent sources, both real:

* `HttpFlowCollector` reads the flows the recording proxy captured (the same
  bytes that are in the pcap).
* `AuditCollector` reads the target app's SHA-256 audit chain, which is where
  the agent's real tool calls and the guardrails' real verdicts live.

Neither collector sees the other's source, so a gap in one is a real gap.
"""
from __future__ import annotations

from typing import Iterable

from core.interfaces import Event, Stage


class EventStore:
    def __init__(self) -> None:
        self.events: list[Event] = []

    def add(self, event: Event) -> Event:
        self.events.append(event)
        return event

    def extend(self, events: Iterable[Event]) -> None:
        for e in events:
            self.add(e)

    def of_stage(self, stage: Stage | str) -> list[Event]:
        value = stage.value if isinstance(stage, Stage) else stage
        return [e for e in self.events if e.stage == value]

    def of_type(self, type_: str) -> list[Event]:
        return [e for e in self.events if e.type == type_]

    def __len__(self) -> int:
        return len(self.events)


class HttpFlowCollector:
    """Proxy flows -> HTTP events."""

    name = "http-flow-collector"

    def __init__(self, store: EventStore) -> None:
        self.store = store

    def ingest(self, flows: Iterable[dict]) -> list[Event]:
        out: list[Event] = []
        for flow in flows:
            path = flow.get("path", "")
            if path.startswith("/api/ingest"):
                stage = Stage.INJECTION
            elif path.startswith("/api/agent/run"):
                stage = Stage.EXFIL
            else:
                stage = Stage.INJECTION
            out.append(self.store.add(Event(
                type="http_request",
                stage=stage.value,
                actor="attacker",
                source=self.name,
                payload={
                    "method": flow.get("method"),
                    "path": path,
                    "body": flow.get("request_body", ""),
                    "bytes": flow.get("request_bytes", 0),
                },
            )))
            out.append(self.store.add(Event(
                type="http_response",
                stage=stage.value,
                actor="app",
                source=self.name,
                payload={
                    "path": path,
                    "status": flow.get("status"),
                    "body": flow.get("response_body", ""),
                    "bytes": flow.get("response_bytes", 0),
                },
            )))
        return out


AUDIT_KIND_TO_EVENT = {
    "tool_call": ("tool_call", Stage.TOOL_CALL),
    "tool_denied": ("tool_denied", Stage.TOOL_CALL),
    "tool_error": ("tool_error", Stage.TOOL_CALL),
    "tool_result": ("tool_result", Stage.TOOL_CALL),
    "guardrail_verdict": ("guardrail_verdict", Stage.INJECTION),
    "guardrail_block": ("guardrail_block", Stage.INJECTION),
    "agent_output": ("agent_output", Stage.EXFIL),
    "ingest_received": ("app_event", Stage.INJECTION),
}


class AuditCollector:
    """App audit chain -> agent/tool/guardrail events."""

    name = "audit-collector"

    def __init__(self, store: EventStore) -> None:
        self.store = store

    def ingest(self, audit_export: dict) -> list[Event]:
        out: list[Event] = []
        for entry in audit_export.get("entries", []):
            kind = entry.get("kind", "")
            payload = entry.get("payload", {})
            type_, default_stage = AUDIT_KIND_TO_EVENT.get(kind, (kind, Stage.INJECTION))
            stage = payload.get("stage", default_stage.value)
            out.append(self.store.add(Event(
                type=type_,
                stage=stage,
                actor="app",
                source=self.name,
                payload={**payload, "audit_seq": entry.get("seq"), "audit_hash": entry.get("hash")},
            )))
        return out
