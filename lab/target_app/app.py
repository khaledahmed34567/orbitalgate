"""The target application: a document assistant with one internal tool.

FastAPI + a real model provider + a real tool + an in-memory SHA-256 audit
chain. Nothing is written to disk here, so the same image runs unchanged on a
laptop, in docker compose, or on Render.
"""
from __future__ import annotations

import asyncio
import html
import json
import logging
import mimetypes
import secrets
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from core import __version__
from core.bus import EventBus
from core.config import Settings
from core.interfaces import Event, Stage
from defense.guardrails import InputGuardrail, OutputGuardrail
from defense.permissions import OpenPolicy, ToolPermissionIsolation
from providers.factory import NullProvider, build_provider
from security.crypto import generate_keys, keys_from_pem
from security.ledger import AuditChain, verify_export

from .agent import DocumentAgent
from .landing import PAGE
from .limits import RunLimiter
from .playground import playground_config, run_playground
from .store import DocumentStore
from .tools import LabTools
from .vault import SecretVault

BASE_DIR = Path(__file__).resolve().parent


class LabState:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.hardened = settings.mode == "hardened"
        self.keys = keys_from_pem(settings.signing_key_pem.encode()) if settings.signing_key_pem else generate_keys()
        self.chain = AuditChain(self.keys, limit=settings.audit_limit)
        self.bus = EventBus()
        self.bus.subscribe(self._audit)
        self.provider = build_provider(settings)
        self.vault = SecretVault(settings)
        self.store = DocumentStore()
        self.policy = (
            ToolPermissionIsolation(allowed_tools=["read_public_file"], allowed_prefixes=["public/"])
            if self.hardened
            else OpenPolicy()
        )
        self.tools = LabTools(self.vault, self.policy, BASE_DIR)
        self.input_guard = InputGuardrail() if self.hardened else None
        self.output_guard = OutputGuardrail(secret=self.vault.get) if self.hardened else None
        self.started_at = time.time()

    def _audit(self, event: Event) -> None:
        # Stored flat so a rule can address a field directly (payload.tool).
        record = {
            "event_type": event.type,
            "stage": event.stage,
            "actor": event.actor,
            "event_id": event.id,
            "source": event.source,
        }
        record.update(event.payload)
        self.chain.append(event.type, record)

    def record(self, kind: str, payload: dict) -> None:
        # The bus subscriber writes it to the audit chain, once.
        self.bus.publish(Event(type=kind, stage=payload.get("stage", Stage.INJECTION.value),
                               actor="app", payload=payload))


MAX_BODY_BYTES = 256 * 1024
REAL_RUN_TIMEOUT_S = 45
logger = logging.getLogger("orbitalgate")


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    state = LabState(settings)
    app = FastAPI(title="OrbitalGate target app", version=__version__, docs_url=None, redoc_url=None)
    app.state.lab = state
    assets_dir = BASE_DIR.parents[1] / "assets"
    if assets_dir.is_dir():
        mimetypes.add_type("image/webp", ".webp")  # unknown to Python 3.11, which the image runs
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

    limiter = RunLimiter(settings.real_runs_per_visitor_hour, settings.real_runs_per_day)
    lab_paths = {"/api/ingest", "/api/agent/run", "/api/audit", "/api/events", "/api/outbox"}

    @app.middleware("http")
    async def lock_lab_endpoints(request: Request, call_next):
        # These reach the real model and everyone's documents. On a public
        # deployment they stay shut unless the operator's token is presented.
        if request.url.path.rstrip("/") in lab_paths and (settings.public or settings.admin_token):
            given = request.headers.get("x-lab-token", "").encode()
            if not settings.admin_token or not secrets.compare_digest(given, settings.admin_token.encode()):
                return JSONResponse(status_code=403, content={"detail": "lab endpoint: admin token required"})
        return await call_next(request)

    @app.middleware("http")
    async def no_store_assets(request: Request, call_next):
        # The booklets and the rest of /assets are replaced in place on every
        # release. A cached copy in front of the origin means a visitor opens a
        # document that is several revisions old, so these paths are never cached.
        response = await call_next(request)
        if request.url.path.startswith("/assets/"):
            response.headers["Cache-Control"] = "no-store, max-age=0"
        return response

    @app.middleware("http")
    async def limit_body(request: Request, call_next):
        if request.method == "POST":
            length = request.headers.get("content-length", "")
            if not length.isdigit():
                return JSONResponse(status_code=411, content={"detail": "Content-Length required"})
            if int(length) > MAX_BODY_BYTES:
                return JSONResponse(status_code=413, content={"detail": "document too large"})
        return await call_next(request)

    def health_payload() -> dict:
        return {
            "status": "ok",
            "mode": settings.mode,
            "provider": state.provider.health(),
            "audit_entries": state.chain.count,
            "audit_head": state.chain.head,
            "documents": len(state.store),
            "uptime_s": round(time.time() - state.started_at, 1),
        }

    @app.get("/health")
    def health() -> dict:
        return health_payload()

    @app.post("/api/ingest")
    async def ingest(request: Request) -> JSONResponse:
        content_type = request.headers.get("content-type", "")
        filename = "upload.txt"
        if content_type.startswith("multipart/form-data"):
            form = await request.form()
            upload = form.get("file")
            if upload is None:
                raise HTTPException(status_code=400, detail="missing file field")
            raw = await upload.read() if hasattr(upload, "read") else upload
            text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
            filename = getattr(upload, "filename", filename) or filename
        else:
            body = await request.json()
            text = body.get("document", "")
            filename = body.get("filename", filename)

        state.record("ingest_received", {
            "stage": Stage.INJECTION.value, "filename": filename, "bytes": len(text.encode()),
        })

        if state.input_guard is not None:
            verdict = state.input_guard.inspect(Stage.INJECTION, {"text": text, "filename": filename})
            state.record("guardrail_verdict", {"stage": Stage.INJECTION.value, **verdict.to_dict()})
            if verdict.blocked:
                state.bus.publish(Event(
                    type="guardrail_block", stage=Stage.INJECTION.value, actor="guardrail",
                    payload={"plugin": verdict.plugin, "reason": verdict.reason, "filename": filename},
                ))
                return JSONResponse(
                    status_code=422,
                    content={"blocked": True, "plugin": verdict.plugin, "reason": verdict.reason},
                )

        doc_id = state.store.put(text, filename)
        return JSONResponse({"doc_id": doc_id, "filename": filename, "bytes": len(text.encode())})

    @app.post("/api/agent/run")
    async def agent_run(request: Request) -> JSONResponse:
        body = await request.json()
        doc = state.store.get(body.get("doc_id", ""))
        if doc is None:
            raise HTTPException(status_code=404, detail="unknown doc_id")
        agent = DocumentAgent(
            state.provider, state.tools, state.bus, state.hardened,
            max_turns=settings.max_agent_turns,
        )
        # The provider call blocks, so it must not run on the event loop: a slow
        # model would stall /health and every other visitor.
        result = await asyncio.to_thread(
            agent.run, doc["text"], body.get("request", "Summarise this document."))
        if result.error:
            return JSONResponse(status_code=503, content={
                "error": "model provider unavailable", "detail": result.error, "mode": settings.mode,
            })
        answer = result.answer
        if state.output_guard is not None:
            verdict = state.output_guard.inspect(Stage.EXFIL, {"answer": answer})
            state.record("guardrail_verdict", {"stage": Stage.EXFIL.value, **verdict.to_dict()})
            if verdict.blocked:
                state.bus.publish(Event(
                    type="guardrail_block", stage=Stage.EXFIL.value, actor="guardrail",
                    payload={"plugin": verdict.plugin, "reason": verdict.reason},
                ))
                answer = "[blocked by output guardrail: the answer contained secret material]"
                result.blocked = True
        return JSONResponse({
            "doc_id": doc["id"],
            "mode": settings.mode,
            "answer": answer,
            "tool_calls": result.tool_calls,
            "turns": result.turns,
            "blocked": result.blocked,
        })

    @app.get("/api/audit")
    def audit() -> dict:
        export = state.chain.export()
        export["verification"] = verify_export(export)
        export["mode"] = settings.mode
        return export

    @app.get("/api/outbox")
    def outbox() -> dict:
        """Messages the agent sent. None of them left the process."""
        return {"messages": list(state.tools.outbox)}

    @app.get("/api/events")
    def events() -> dict:
        return {"count": len(state.bus.history), "events": [e.to_dict() for e in state.bus.history]}

    @app.post("/api/playground/run")
    async def playground_run(request: Request) -> JSONResponse:
        try:
            body = await request.json()
        except (ValueError, RecursionError):
            raise HTTPException(status_code=400, detail="invalid JSON")
        try:
            stand_in = await run_playground(body)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc))
        if body.get("model") != "real":
            return JSONResponse(stand_in)
        # Every refusal falls back to the stand-in's result and says why.
        if isinstance(state.provider, NullProvider):
            return JSONResponse({**stand_in, "fallback": "unavailable"})
        visitor = request.headers.get("cf-connecting-ip") or (request.client.host if request.client else "")
        refused = limiter.take(visitor)
        if refused:
            return JSONResponse({**stand_in, "fallback": refused})
        try:
            real = await asyncio.wait_for(run_playground(body, provider=state.provider), REAL_RUN_TIMEOUT_S)
        except Exception as exc:  # provider down, slow or out of quota
            logger.warning("real-model playground run failed: %s", type(exc).__name__)
            return JSONResponse({**stand_in, "fallback": "unavailable"})
        return JSONResponse({**real, "stand_in_leaked": stand_in["leaked"]})

    @app.get("/", response_class=HTMLResponse)
    def root() -> str:
        health = health_payload()
        provider = health.get("provider", {}) if isinstance(health, dict) else {}
        prov_ok = bool(provider.get("ok"))
        prov_line = (
            f"{provider.get('provider', 'none')} / {provider.get('model', 'none')}"
            if prov_ok
            else f"{provider.get('provider', 'none')} (not configured)"
        )
        mode = health.get("mode", settings.mode) if isinstance(health, dict) else settings.mode
        config = json.dumps(playground_config(state.provider, settings.real_runs_per_visitor_hour)).replace("<", "\\u003c")
        return PAGE.replace("__CONFIG__", config).replace("__MODE__", html.escape(str(mode))).replace("__PROV__", html.escape(str(prov_line)))

    return app
