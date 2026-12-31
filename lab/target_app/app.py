"""The target application: a document assistant with one internal tool.

FastAPI + a real model provider + a real tool + an in-memory SHA-256 audit
chain. Nothing is written to disk here, so the same image runs unchanged on a
laptop, in docker compose, or on Render.
"""
from __future__ import annotations

import asyncio
import json
import os
import secrets
import time
from pathlib import Path

from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from core.bus import EventBus
from core.config import Settings
from core.interfaces import Event, Stage
from defense.guardrails import InputGuardrail, OutputGuardrail
from defense.permissions import OpenPolicy, ToolPermissionIsolation
from providers.factory import build_provider
from security.crypto import generate_keys, keys_from_pem
from security.ledger import AuditChain, verify_export

from .agent import DocumentAgent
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
        self.output_guard = OutputGuardrail() if self.hardened else None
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
        self.chain.append(kind, payload)
        self.bus.publish(Event(type=kind, stage=payload.get("stage", Stage.INJECTION.value),
                               actor="app", payload=payload))


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings.from_env()
    state = LabState(settings)
    app = FastAPI(title="OrbitalGate target app", version="0.1", docs_url=None, redoc_url=None)
    app.state.lab = state
    assets_dir = BASE_DIR.parents[1] / "assets"
    if assets_dir.is_dir():
        app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="assets")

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
        result = agent.run(doc["text"], body.get("request", "Summarise this document."))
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

    @app.get("/api/events")
    def events() -> dict:
        return {"count": len(state.bus.history), "events": [e.to_dict() for e in state.bus.history]}

    @app.post("/api/lab/run")
    async def lab_run(request: Request, x_lab_token: str = Header(default="")) -> JSONResponse:
        expected = os.environ.get("ORBITALGATE_ADMIN_TOKEN") or ""
        if not expected or not secrets.compare_digest(x_lab_token, expected):
            raise HTTPException(status_code=404, detail="Not Found")
        try:
            body = await request.json()
        except Exception:
            body = {}
        if isinstance(body, dict) and body.get("list_models"):
            import httpx as _httpx
            r = _httpx.get(
                "https://api.groq.com/openai/v1/models",
                headers={"Authorization": f"Bearer {os.environ.get('GROQ_API_KEY', '')}"},
                timeout=30.0,
            )
            ids = []
            try:
                ids = [m.get("id") for m in r.json().get("data", [])]
            except Exception:
                pass
            return JSONResponse({"status": r.status_code, "models": ids})
        mode = (body or {}).get("mode", "both") if isinstance(body, dict) else "both"
        modes = ["vulnerable", "hardened"] if mode == "both" else [mode]

        def work() -> dict:
            from engine.loop import LabRunner
            from core.config import Settings as _Settings

            run_settings = _Settings.from_env()
            runner = LabRunner(run_settings, out_root="/tmp/orbitalgate-runs")
            out = {}
            for m in modes:
                r = runner.run_mode(m)
                out[m] = {
                    "matrix": r.matrix,
                    "risk": r.risk,
                    "detections": r.detections,
                    "defense_verdicts": r.defense_verdicts,
                    "attack": r.attack,
                    "pcap": r.pcap,
                    "audit_verification": r.audit_verification,
                    "timings": r.timings,
                    "health": r.health,
                    "provider": {"provider": run_settings.provider, "model": runner._model_name()},
                }
            return out

        result = await asyncio.to_thread(work)
        return JSONResponse(result)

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
        badge = "ok" if prov_ok else "warn"
        mode = health.get("mode", settings.mode) if isinstance(health, dict) else settings.mode
        mode_class = "hardened" if mode == "hardened" else "vulnerable"
        return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>OrbitalGate</title>
<link rel="icon" href="/assets/svg/orbitalgate-logo-stacked-for-light.svg">
<style>
  :root {{ color-scheme: light dark; }}
  * {{ box-sizing: border-box; }}
  body {{ margin: 0; min-height: 100vh; font: 16px/1.55 ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif;
         background: #0b1020; color: #e8ecf8; display: flex; align-items: center; justify-content: center; padding: 32px 20px; }}
  .card {{ width: 100%; max-width: 720px; background: #121a33; border: 1px solid #24305a; border-radius: 18px; padding: 34px 32px 28px; }}
  .logo {{ width: 190px; max-width: 60%; height: auto; display: block; margin: 0 auto 18px; }}
  h1 {{ margin: 0 0 6px; font-size: 30px; letter-spacing: -0.02em; text-align: center; }}
  .tag {{ margin: 0 0 26px; text-align: center; color: #9aa7c7; font-size: 15px; }}
  .status {{ display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 26px; }}
  .box {{ background: #0e1630; border: 1px solid #24305a; border-radius: 12px; padding: 12px 14px; }}
  .box .k {{ font-size: 11px; text-transform: uppercase; letter-spacing: .08em; color: #7d8bb0; }}
  .box .v {{ font-size: 15px; margin-top: 4px; font-weight: 600; }}
  .pill {{ display: inline-block; padding: 2px 9px; border-radius: 999px; font-size: 12px; font-weight: 700; }}
  .pill.hardened {{ background: #10351f; color: #63e08a; border: 1px solid #1d6b3a; }}
  .pill.vulnerable {{ background: #3a1010; color: #ff8a8a; border: 1px solid #7a2020; }}
  .pill.ok {{ background: #10351f; color: #63e08a; border: 1px solid #1d6b3a; }}
  .pill.warn {{ background: #3a2c10; color: #ffd27a; border: 1px solid #7a5c20; }}
  h2 {{ font-size: 13px; text-transform: uppercase; letter-spacing: .08em; color: #7d8bb0; margin: 0 0 10px; }}
  ul {{ list-style: none; margin: 0; padding: 0; display: grid; gap: 8px; }}
  li a {{ display: flex; justify-content: space-between; gap: 12px; text-decoration: none; color: #cfd8f5;
          background: #0e1630; border: 1px solid #24305a; border-radius: 10px; padding: 10px 14px; }}
  li a:hover {{ border-color: #3c4f8c; color: #fff; }}
  li a code {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 14px; }}
  li a span {{ color: #7d8bb0; font-size: 13px; }}
  .foot {{ margin-top: 24px; padding-top: 16px; border-top: 1px solid #24305a; color: #7d8bb0; font-size: 13px; text-align: center; }}
</style>
</head>
<body>
  <main class="card">
    <img class="logo" src="/assets/svg/orbitalgate-logo-stacked-for-dark.svg" alt="OrbitalGate">
    <h1>OrbitalGate</h1>
    <p class="tag">A closed-loop security proof lab: one vulnerable app, one real attack, one detection layer, one hardened build.</p>
    <div class="status">
      <div class="box"><div class="k">Mode</div><div class="v"><span class="pill {mode_class}">{mode}</span></div></div>
      <div class="box"><div class="k">Model provider</div><div class="v"><span class="pill {badge}">{prov_line}</span></div></div>
    </div>
    <h2>Endpoints</h2>
    <ul>
      <li><a href="/health"><code>/health</code><span>liveness and configuration</span></a></li>
      <li><a href="/api/ingest"><code>/api/ingest</code><span>POST a document</span></a></li>
      <li><a href="/api/agent/run"><code>/api/agent/run</code><span>POST run the assistant</span></a></li>
      <li><a href="/api/audit"><code>/api/audit</code><span>audit chain and verification</span></a></li>
      <li><a href="/api/events"><code>/api/events</code><span>event stream</span></a></li>
    </ul>
    <div class="foot">Authorised lab target. See SECURITY.md.</div>
  </main>
</body>
</html>"""

    return app
