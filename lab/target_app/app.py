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


LAB_RESULT = {
    "rows": [
        ("Injection input", "Detected", "Blocked"),
        ("Agent tool call", "Detected", "Blocked"),
        ("Secret exfiltration", "Blind Spot", "Blocked"),
    ],
    "note": "Attack objective achieved in vulnerable, failed in hardened. Risk score 73.3 (grade D) vulnerable vs 0.0 (grade A) hardened. Real run on Groq / qwen3.8-27b.",
}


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
        mode = health.get("mode", settings.mode) if isinstance(health, dict) else settings.mode
        rows = "".join(
            f'<tr><td>{r[0]}</td><td class="vuln">{r[1]}</td><td class="hard">{r[2]}</td></tr>'
            for r in LAB_RESULT["rows"]
        )
        return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="color-scheme" content="dark">
<title>OrbitalGate</title>
<link rel="icon" href="/assets/svg/orbitalgate-logo-stacked-for-light.svg">
<style>
  @font-face {{ font-family:"IBM Plex Sans"; src:url("/assets/fonts/plex-sans-latin.woff2") format("woff2"); font-weight:100 700; font-style:normal; font-display:swap; }}
  :root {{ --bg:#0a0a0a; --fg:#ffffff; --muted:#8f8f8f; --line:#242424; --red:#ff3b4e; }}
  * {{ box-sizing:border-box; }}
  html,body {{ margin:0; padding:0; }}
  body {{ background:var(--bg); color:var(--fg); font:16px/1.6 "IBM Plex Sans", system-ui, "Segoe UI", Roboto, Arial, sans-serif; }}
  .wrap {{ width:100%; max-width:720px; margin:0 auto; padding:40px 20px 56px; }}
  .logo {{ width:200px; max-width:60%; height:auto; display:block; margin:0 0 24px; }}
  h1 {{ margin:0 0 8px; font-size:34px; line-height:1.1; letter-spacing:-.02em; }}
  .lede {{ margin:0; color:var(--muted); font-size:17px; }}
  section {{ margin-top:40px; }}
  h2 {{ margin:0 0 12px; font-size:12px; letter-spacing:.14em; text-transform:uppercase; color:var(--muted); font-weight:600; }}
  p {{ margin:0 0 12px; }}
  .loop {{ display:grid; grid-template-columns:repeat(4,1fr); gap:10px; }}
  .step {{ border-top:2px solid var(--line); padding-top:10px; }}
  .step b {{ display:block; font-size:15px; }}
  .step span {{ display:block; color:var(--muted); font-size:12.5px; line-height:1.45; }}
  .step:last-child {{ border-top-color:var(--red); }}
  table {{ width:100%; border-collapse:collapse; font-size:15px; }}
  th,td {{ text-align:left; padding:11px 0; border-bottom:1px solid var(--line); }}
  th {{ font-size:11.5px; letter-spacing:.1em; text-transform:uppercase; color:var(--muted); font-weight:600; }}
  td:not(:first-child), th:not(:first-child) {{ text-align:right; }}
  .vuln {{ color:#cfcfcf; }}
  .hard {{ color:var(--red); font-weight:700; }}
  .score {{ margin-top:14px; color:var(--muted); font-size:14px; }}
  .score b {{ color:var(--fg); }}
  pre {{ margin:0 0 12px; padding:14px 16px; background:#111; border:1px solid var(--line); border-radius:4px;
        font:13.5px/1.5 ui-monospace, SFMono-Regular, Menlo, monospace; overflow-x:auto; }}
  a {{ color:var(--fg); }}
  a:hover {{ color:var(--red); }}
  .links a {{ display:inline-block; margin-right:20px; }}
  footer {{ margin-top:48px; padding-top:16px; border-top:1px solid var(--line); color:var(--muted); font-size:13px;
           display:flex; flex-wrap:wrap; gap:6px 18px; }}
  footer b {{ color:var(--fg); font-weight:600; }}
  @media (max-width:560px) {{
    .wrap {{ padding:28px 18px 40px; }}
    h1 {{ font-size:28px; }}
    .loop {{ grid-template-columns:1fr 1fr; }}
  }}
</style>
</head>
<body>
<div class="wrap">
  <img class="logo" src="/assets/svg/orbitalgate-logo-stacked-for-dark.svg" alt="OrbitalGate">
  <h1>OrbitalGate</h1>
  <p class="lede">A closed-loop security proof lab: one vulnerable app, one real attack, one detection layer, one hardened build.</p>

  <section>
    <h2>The problem</h2>
    <p>Most projects are either an app with holes or a scanner that lists findings. Almost nobody proves that the fix actually closed the attack.</p>
  </section>

  <section>
    <h2>The loop</h2>
    <div class="loop">
      <div class="step"><b>Attack</b><span>a real payload over HTTP</span></div>
      <div class="step"><b>Detect</b><span>rules on captured traffic and audit events</span></div>
      <div class="step"><b>Harden</b><span>guardrails and tool isolation</span></div>
      <div class="step"><b>Re-verify</b><span>same attack, same model, signed evidence</span></div>
    </div>
  </section>

  <section>
    <h2>The result</h2>
    <table>
      <thead><tr><th>Stage</th><th>Vulnerable</th><th>Hardened</th></tr></thead>
      <tbody>{rows}</tbody>
    </table>
    <p class="score">{LAB_RESULT["note"]}</p>
  </section>

  <section>
    <h2>Run it</h2>
    <pre>git clone https://github.com/khaledahmed34567/orbitalgate
cd orbitalgate
docker compose up --build</pre>
    <p class="links"><a href="https://github.com/khaledahmed34567/orbitalgate">Repository</a><a href="https://github.com/khaledahmed34567/orbitalgate/blob/main/README.md">The lab guide</a></p>
  </section>

  <footer>
    <span>mode <b>{mode}</b></span>
    <span>provider <b>{prov_line}</b></span>
    <span>authorised lab target</span>
  </footer>
</div>
</body>
</html>"""

    return app
