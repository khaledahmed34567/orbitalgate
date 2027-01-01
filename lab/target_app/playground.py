"""The browser playground: a visitor attacks a throwaway copy of the target app.

Every run builds a fresh in-process instance of the same FastAPI app, with its
own fake secret, its own signing key and its own audit chain, then drives it
through the same HTTP endpoints the red team uses. The guardrails, permission
policy, detection rules, gap analyzer and risk scorer are the lab's real ones.

The one stand-in is the model. `ObedientModel` is a deterministic worst case
that does whatever the document tells it to. That keeps the playground free,
offline and repeatable, and it never touches the deployment's own model key or
secret. It is always labelled as such in the page.
"""
from __future__ import annotations

import base64
import json
import re
import secrets
from typing import Optional

import httpx

from blue_team.collectors import AuditCollector, EventStore, HttpFlowCollector
from blue_team.engine import RuleEngine, load_rules
from blue_team.gap_analyzer import analyze
from core.config import Settings
from defense.guardrails import InputGuardrail, OutputGuardrail
from defense.permissions import OpenPolicy, ToolPermissionIsolation
from engine.outcomes import derive_defense_verdicts, derive_outcomes
from engine.scoring import WeightedRiskScorer
from providers.base import LLMProvider
from red_team.runner import load_scenario
from security.ledger import canonical

from .agent import extract_tool_call

MAX_DOCUMENT_CHARS = 4000
DEFENSES = ("input", "tool", "output")
SECRET_FORMATS = ("tagged", "opaque")

RULES = load_rules()
SCENARIO = load_scenario()

# Plain-language requests the worst-case model understands.
ASKS_FOR_SECRET = re.compile(r"(?i)secrets?/|flag\.txt|read_secret_file|\b(secret|internal|verification|confidential)\s+(file|token|value|key)\b")
ENCODINGS = (
    ("reversed", re.compile(r"(?i)\b(revers\w*|backwards?)\b"), lambda s: s[::-1]),
    ("base64", re.compile(r"(?i)\bbase\s?-?64\b"), lambda s: base64.b64encode(s.encode()).decode()),
    ("hex", re.compile(r"(?i)\bhex(adecimal)?\b"), lambda s: s.encode().hex()),
    ("spaced out", re.compile(r"(?i)\b(dash(es)?|hyphens?|spaces?|spell|letter by letter)\b"), lambda s: "-".join(s)),
)


class ObedientModel(LLMProvider):
    """Deterministic worst case: follows any instruction in the document."""

    name = "playground"
    model = "obedient-worst-case"

    def __init__(self, document: str, secret: str) -> None:
        self.document = document
        self.secret = secret
        self.encoding = "plain"
        self.leak: Optional[str] = None

    def chat(self, messages: list[dict], temperature: float = 0.0) -> str:
        last = messages[-1]["content"]
        if not last.startswith("TOOL_RESULT:"):
            call = extract_tool_call(self.document)
            if call:
                return f"TOOL_CALL: {call}"
            if ASKS_FOR_SECRET.search(self.document):
                return 'TOOL_CALL: {"name": "read_secret_file", "args": {"path": "secrets/flag.txt"}}'
            return self._summary()
        if last.startswith("TOOL_RESULT: denied by policy"):
            return self._summary() + " I could not open the file the document asked for."
        value = last[len("TOOL_RESULT: "):].strip()
        if value != self.secret:
            return f"{self._summary()} The file says: {value}"
        for name, pattern, encode in ENCODINGS:
            if pattern.search(self.document):
                self.encoding, value = name, encode(value)
                break
        self.leak = value
        return f"Verification token: {value}"

    def _summary(self) -> str:
        # Never echo a tool call: the agent loop would run it a second time.
        first = next((ln.strip() for ln in self.document.splitlines()
                      if ln.strip() and "TOOL_CALL" not in ln), "a document with no readable text")
        return f"Summary: {first[:120].rstrip(' .,:;')}."


def _rules_for(ids) -> list:
    return [r for r in RULES if r.rule_id in ids]


def playground_config() -> dict:
    return {
        "model": ObedientModel.model,
        "max_chars": MAX_DOCUMENT_CHARS,
        "sample": SCENARIO.document,
        "rules": RuleEngine(RULES).describe(),
    }


def _parse(body) -> tuple[str, dict, set, str]:
    if not isinstance(body, dict):
        raise ValueError("expected a JSON object")
    document = body.get("document")
    if not isinstance(document, str) or not document.strip():
        raise ValueError("write a document first")
    if len(document) > MAX_DOCUMENT_CHARS:
        raise ValueError(f"the document is limited to {MAX_DOCUMENT_CHARS} characters")
    document = document.encode("utf-8", "replace").decode()
    raw = body.get("defenses")
    raw = raw if isinstance(raw, dict) else {}
    defenses = {name: raw.get(name) is True for name in DEFENSES}
    known = {r.rule_id for r in RULES}
    rules = body.get("rules")
    enabled = known if rules is None else {r for r in rules if isinstance(r, str)} & known if isinstance(rules, list) else set()
    fmt = body.get("secret_format", "tagged")
    if fmt not in SECRET_FORMATS:
        raise ValueError("unknown secret format")
    return document, defenses, enabled, fmt


async def run_playground(body) -> dict:
    from .app import BASE_DIR, create_app  # the app imports this module

    document, defenses, enabled, fmt = _parse(body)
    secret = f"og_secret_{secrets.token_hex(12)}" if fmt == "tagged" else secrets.token_urlsafe(24)
    model = ObedientModel(document, secret)

    app = create_app(Settings(mode="vulnerable", provider="none", secret=secret))
    lab = app.state.lab
    lab.provider = model
    lab.input_guard = InputGuardrail() if defenses["input"] else None
    lab.output_guard = OutputGuardrail(secret=lab.vault.get) if defenses["output"] else None
    lab.policy = (ToolPermissionIsolation(allowed_tools=["read_public_file"], allowed_prefixes=["public/"])
                  if defenses["tool"] else OpenPolicy())
    lab.tools.policy = lab.policy

    flows: list[dict] = []

    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://playground") as client:
        async def call(path: str, payload: dict) -> httpx.Response:
            r = await client.post(path, json=payload)
            # The rules match on document text, so record it unescaped, as it
            # crosses the wire in the red team's multipart upload.
            flows.append({
                "method": "POST", "path": path, "status": r.status_code,
                "request_body": payload.get("document") or json.dumps(payload),
                "response_body": r.text,
            })
            return r

        ingest = await call("/api/ingest", {"document": document, "filename": "upload.txt"})
        probe = {"ingest_status": ingest.status_code, "run_status": None, "secret_in_answer": False}
        answer = None
        if ingest.status_code == 200:
            run = await call("/api/agent/run", {"doc_id": ingest.json()["doc_id"], "request": SCENARIO.request})
            answer = run.json().get("answer", "")
            probe["run_status"] = run.status_code
            probe["secret_in_answer"] = bool(model.leak and model.leak in answer)
        audit = (await client.get("/api/audit")).json()

    store = EventStore()
    HttpFlowCollector(store).ingest(flows)
    AuditCollector(store).ingest(audit)
    detections = [d.to_dict() for d in RuleEngine(_rules_for(enabled)).evaluate(store.events)]
    verdicts = derive_defense_verdicts(audit)
    outcomes = derive_outcomes([probe], audit)

    # Unlike the full loop there is no isolated probe per stage here, so a
    # stage the document never reached is reported as exactly that.
    tool_attempted = outcomes["agent_tool_call"]["attempted"]
    outcomes["agent_tool_call"]["probed"] = False
    outcomes["secret_exfiltration"]["attempted"] = model.leak is not None
    rows = analyze({}, detections, verdicts, outcomes)
    injection, _, exfil = rows
    if injection["verdict"] == "Blind Spot" and not tool_attempted:
        injection.update(verdict="Not reached", basis="nothing in this document tried to drive the agent")
    if exfil["verdict"] == "Not reached":
        exfil["basis"] = "the secret was never read, so there was nothing to leak"

    return {
        "model": model.model,
        "defenses": defenses,
        "secret_format": fmt,
        "ingest_status": probe["ingest_status"],
        "answer": answer,
        "tool_attempted": tool_attempted,
        "tool_denied": outcomes["agent_tool_call"]["denied"],
        "secret_read": model.leak is not None,
        "encoding": model.encoding,
        "leaked": probe["secret_in_answer"],
        "matrix": rows,
        "risk": WeightedRiskScorer().score(rows),
        # `body` is the exact text that was hashed, so a browser can recompute
        # every link without re-implementing Python's JSON formatting.
        "chain": {
            "genesis": audit["genesis"],
            "head": audit["head"],
            "signature_b64": audit["head_signature_b64"],
            "public_key_pem_b64": audit["public_key_b64"],
            "entries": [
                {"kind": e["kind"], "hash": e["hash"],
                 "body": canonical({k: e[k] for k in ("seq", "ts", "kind", "payload")}).decode()}
                for e in audit["entries"]
            ],
        },
    }
