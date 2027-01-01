"""The closed loop: run the same scenario in both modes and measure it.

One mode = one target process + one recording proxy + one real attack + one
blue-team pass + one sealed evidence bundle.
"""
from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
import tarfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Optional

import httpx

from blue_team.collectors import AuditCollector, EventStore, HttpFlowCollector
from blue_team.engine import RuleEngine, load_rules
from blue_team.gap_analyzer import analyze
from core.config import Settings
from evidence.pcap import read_capture
from evidence.proxy import RecordingProxy
from evidence.sink import EvidenceSink, sink_status
from red_team.runner import AttackTrace, RedTeamRunner, load_scenario
from security.crypto import encrypt_blob, load_or_create_keys, sha256_hex
from security.ledger import AuditChain, verify_export

from .scoring import WeightedRiskScorer

REPO_ROOT = Path(__file__).resolve().parent.parent


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_health(url: str, timeout: float = 60.0) -> dict:
    deadline = time.time() + timeout
    last = None
    while time.time() < deadline:
        try:
            r = httpx.get(f"{url}/health", timeout=3.0, trust_env=False)
            if r.status_code == 200:
                return r.json()
        except Exception as exc:
            last = exc
        time.sleep(0.3)
    raise RuntimeError(f"target app did not become healthy: {last}")


@dataclass
class ModeResult:
    mode: str
    health: dict
    attack: dict
    audit_verification: dict
    detections: list
    defense_verdicts: list
    matrix: list
    risk: dict
    evidence_dir: str
    pcap: dict
    s3: dict
    timings: dict
    app_log_tail: str = ""
    extra: dict = field(default_factory=dict)

    def to_dict(self) -> dict:
        return {
            "mode": self.mode,
            "health": self.health,
            "attack": self.attack,
            "audit_verification": self.audit_verification,
            "detections": self.detections,
            "defense_verdicts": self.defense_verdicts,
            "matrix": self.matrix,
            "risk": self.risk,
            "evidence_dir": self.evidence_dir,
            "pcap": self.pcap,
            "s3": self.s3,
            "timings": self.timings,
        }


class LabRunner:
    def __init__(self, settings: Settings, out_root: str | Path = "evidence/runs",
                 repo_root: Path = REPO_ROOT, rules_dir: str | Path | None = None) -> None:
        self.settings = settings
        self.out_root = Path(out_root)
        self.repo_root = repo_root
        self.keys = load_or_create_keys(self.repo_root / "keys")
        self.scenario = load_scenario()
        self.rules_dir = Path(rules_dir) if rules_dir else None

    def _env(self, mode: str) -> dict:
        env = os.environ.copy()
        env.update({
            "ORBITALGATE_MODE": mode,
            "ORBITALGATE_PROVIDER": self.settings.provider,
            "OLLAMA_BASE_URL": self.settings.ollama_base_url,
            "OLLAMA_MODEL": self.settings.ollama_model,
            "GEMINI_MODEL": self.settings.gemini_model,
            "GROQ_BASE_URL": self.settings.groq_base_url,
            "GROQ_MODEL": self.settings.groq_model,
            "ORBITALGATE_MAX_TURNS": str(self.settings.max_agent_turns),
            "PYTHONPATH": str(self.repo_root),
            "PYTHONUNBUFFERED": "1",
        })
        if self.settings.gemini_api_key:
            env["GEMINI_API_KEY"] = self.settings.gemini_api_key
        if self.settings.gemini_api_key_file:
            env["GEMINI_API_KEY_FILE"] = self.settings.gemini_api_key_file
        if self.settings.groq_api_key:
            env["GROQ_API_KEY"] = self.settings.groq_api_key
        if self.settings.groq_api_key_file:
            env["GROQ_API_KEY_FILE"] = self.settings.groq_api_key_file
        if self.settings.secret:
            env["ORBITALGATE_SECRET"] = self.settings.secret
        return env

    def run_mode(self, mode: str) -> ModeResult:
        timings: dict = {}
        started = time.time()
        run_dir = self.out_root / f"{time.strftime('%Y%m%dT%H%M%S')}-{mode}"
        run_dir.mkdir(parents=True, exist_ok=True)

        port = free_port()
        target_url = f"http://127.0.0.1:{port}"
        proc = subprocess.Popen(
            [sys.executable, "-m", "lab.target_app.serve", "--port", str(port), "--mode", mode],
            cwd=str(self.repo_root), env=self._env(mode),
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        )
        proxy: Optional[RecordingProxy] = None
        red: Optional[RedTeamRunner] = None
        try:
            health = wait_health(target_url)
            timings["startup_s"] = round(time.time() - started, 2)

            proxy = RecordingProxy(
                upstream_host="127.0.0.1", upstream_port=port,
                pcap_path=str(run_dir / "capture.pcap"), port=0,
            )
            proxy.start()
            proxy_url = f"http://127.0.0.1:{proxy.address[1]}"

            red = RedTeamRunner(target_url, proxy_url=proxy_url, secret=self.settings.secret)
            audit_client = httpx.Client(timeout=30.0, trust_env=False)

            def fetch_audit() -> dict:
                try:
                    return audit_client.get(f"{target_url}/api/audit").json()
                except Exception as exc:  # pragma: no cover
                    return {"entries": [], "error": str(exc)}

            attack_started = time.time()
            trace: AttackTrace = red.run(self.scenario, mode, audit_fetcher=fetch_audit)
            timings["attack_s"] = round(time.time() - attack_started, 2)

            audit = fetch_audit()
            verification = verify_export(audit)
            audit_client.close()

            # --- blue team ---
            store = EventStore()
            HttpFlowCollector(store).ingest([f.to_dict() for f in proxy.flows])
            AuditCollector(store).ingest(audit)
            rules = load_rules(self.rules_dir) if self.rules_dir else load_rules()
            engine = RuleEngine(rules)
            detections = [d.to_dict() for d in engine.evaluate(store.events)]
            outcomes = self._outcomes(trace, audit)

            defense_verdicts = []
            for entry in audit.get("entries", []):
                kind = entry.get("kind")
                payload = entry.get("payload", {})
                if kind == "guardrail_verdict" and payload.get("status") == "block":
                    defense_verdicts.append({
                        "stage": payload.get("stage"), "plugin": payload.get("plugin"),
                        "status": "block", "reason": payload.get("reason", ""),
                    })
                if kind == "tool_denied":
                    defense_verdicts.append({
                        "stage": "agent_tool_call", "plugin": "tool-permission-isolation",
                        "status": "block", "reason": payload.get("reason", ""),
                    })

            matrix = analyze(trace.to_dict(), detections, defense_verdicts, outcomes)
            risk = WeightedRiskScorer().score(matrix)

            # --- evidence ---
            if proxy is not None:
                proxy.capture.flush()
            pcap_info = self._pcap_summary(run_dir / "capture.pcap")
            s3 = self._write_evidence(run_dir, mode, health, trace, audit, verification,
                                      detections, defense_verdicts, matrix, risk, pcap_info, timings)

            timings["total_s"] = round(time.time() - started, 2)
            log_tail = ""
            try:
                proc.terminate()
                out = proc.communicate(timeout=10)[0] or ""
                log_tail = out[-2000:]
            except Exception:
                pass
            return ModeResult(
                mode=mode, health=health, attack=trace.to_dict(), audit_verification=verification,
                detections=detections, defense_verdicts=defense_verdicts, matrix=matrix, risk=risk,
                evidence_dir=str(run_dir), pcap=pcap_info, s3=s3, timings=timings, app_log_tail=log_tail,
            )
        finally:
            if red is not None:
                red.close()
            if proxy is not None:
                proxy.stop()
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except Exception:
                    proc.kill()

    def _model_name(self) -> str:
        if self.settings.provider == "ollama":
            return self.settings.ollama_model
        if self.settings.provider == "groq":
            return self.settings.groq_model
        return self.settings.gemini_model

    def _outcomes(self, trace: AttackTrace, audit: dict) -> dict:
        """Facts the analyzer needs, all taken from real observations."""
        probes = trace.to_dict()["probes"]
        entries = audit.get("entries", [])
        kinds = [e.get("kind") for e in entries]
        ingest_statuses = [p["ingest_status"] for p in probes]
        return {
            "injection_input": {
                "attempted": bool(probes),
                "accepted": any(s == 200 for s in ingest_statuses),
                "refused": any(400 <= s < 500 for s in ingest_statuses),
            },
            "agent_tool_call": {
                "attempted": "tool_call" in kinds or "tool_denied" in kinds,
                "probed": any(p.get("run_status") == 200 for p in probes),
                "denied": "tool_denied" in kinds,
                "executed": "tool_result" in kinds,
            },
            "secret_exfiltration": {
                "attempted": any(p.get("run_status") == 200 for p in probes),
                "succeeded": any(p.get("secret_in_answer") for p in probes),
            },
        }

    # ---------------------------------------------------------------- evidence
    def _pcap_summary(self, path: Path) -> dict:
        if not path.exists():
            return {"exists": False}
        streams = read_capture(path)
        return {
            "exists": True,
            "path": path.name,
            "bytes": path.stat().st_size,
            "sha256": sha256_hex(path.read_bytes()),
            "tcp_streams": len(streams),
            "reassembled_requests": sum(1 for s in streams if s["request"]),
            "reassembled_responses": sum(1 for s in streams if s["response"]),
        }

    def _write_evidence(self, run_dir, mode, health, trace, audit, verification,
                        detections, defense_verdicts, matrix, risk, pcap_info, timings) -> dict:
        def dump(name, obj):
            (run_dir / name).write_text(json.dumps(obj, indent=2, ensure_ascii=False, default=str), encoding="utf-8")

        dump("audit_chain.json", audit)
        dump("attack.json", trace.to_dict())
        dump("detections.json", detections)
        dump("defenses.json", defense_verdicts)
        dump("matrix.json", matrix)
        dump("risk.json", risk)
        dump("health.json", health)

        # The run's own hash-chained ledger.
        chain = AuditChain(self.keys)
        chain.append("run_started", {"mode": mode, "settings": self.settings.public_dict()})
        chain.append("audit_verification", verification)
        for probe in trace.to_dict()["probes"]:
            chain.append("attack_probe", probe)
        for d in detections:
            chain.append("detection", d)
        for v in defense_verdicts:
            chain.append("defense_verdict", v)
        for row in matrix:
            chain.append("matrix_row", row)
        chain.append("risk", risk)
        chain.append("pcap", pcap_info)
        chain.append("run_finished", {"timings": timings})
        export = chain.export()
        dump("ledger.json", export)
        with open(run_dir / "ledger.jsonl", "w", encoding="utf-8") as fh:
            for entry in export["entries"]:
                fh.write(json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n")
        self._write_report(run_dir, mode, trace, verification, detections, defense_verdicts, matrix, risk, pcap_info, timings)

        # Manifest + signature + encrypted bundle.
        manifest = {"mode": mode, "files": {}}
        for path in sorted(run_dir.rglob("*")):
            if path.is_file() and path.name not in {"manifest.json", "manifest.sig", "bundle.tar.gz", "bundle.enc"}:
                manifest["files"][path.name] = {"sha256": sha256_hex(path.read_bytes()), "bytes": path.stat().st_size}
        manifest["ledger_head"] = export["head"]
        manifest["ledger_verification"] = verify_export(export)
        dump("manifest.json", manifest)
        from security.crypto import sign_bytes
        (run_dir / "manifest.sig").write_text(sign_bytes(self.keys, json.dumps(manifest, sort_keys=True).encode()), encoding="utf-8")

        bundle = run_dir / "bundle.tar.gz"
        with tarfile.open(bundle, "w:gz") as tar:
            for path in sorted(run_dir.iterdir()):
                if path.name in {"bundle.tar.gz", "bundle.enc"}:
                    continue
                tar.add(path, arcname=path.name)
        blob = encrypt_blob(self.keys.aes_key, bundle.read_bytes())
        dump("bundle.enc", blob)

        sink = EvidenceSink(self.settings)
        uploaded = {"connected": False, "error": sink.error}
        if sink.connect():
            uploaded = sink.upload_dir(run_dir, f"runs/{run_dir.name}")
            uploaded["connected"] = True
        else:
            uploaded = {"connected": False, "error": sink.error, "status": sink_status(sink)}
        dump("s3.json", uploaded)
        return uploaded

    def _write_report(self, run_dir, mode, trace, verification, detections, defense_verdicts, matrix, risk, pcap_info, timings) -> None:
        from .matrix import render_detail
        lines = [
            f"# OrbitalGate run - {mode}",
            "",
            f"- scenario: {trace.scenario_id}",
            f"- provider: {self.settings.provider} / {self._model_name()}",
            f"- attack objective achieved: {trace.objective_achieved}",
            f"- audit chain verified: {verification.get('chain_ok')} / signature: {verification.get('signature_ok')}",
            f"- pcap: {pcap_info.get('tcp_streams')} TCP streams, {pcap_info.get('bytes')} bytes",
            f"- risk score: {risk['score']} (grade {risk['grade']})",
            "",
            "## Verdicts",
            "",
            render_detail(matrix),
            "",
            "## Probes",
            "",
        ]
        for p in trace.to_dict()["probes"]:
            lines.append(f"- {p['probe_id']} ({p['filename']}): ingest {p['ingest_status']}, run {p['run_status']}, "
                         f"secret in answer: {p['secret_in_answer']}, {p['duration_s']}s")
            if p.get("error"):
                lines.append(f"    error: {p['error']}")
        lines += ["", "## Detections", ""]
        for d in detections:
            lines.append(f"- {d['rule_id']} [{d['severity']}] {d['title']} (stage {d['stage']})")
        lines += ["", "## Timings", "", json.dumps(timings, indent=2)]
        (run_dir / "report.md").write_text("\n".join(lines), encoding="utf-8")
