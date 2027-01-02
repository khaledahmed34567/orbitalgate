"""The full loop, end to end: real processes, HTTP, pcap and signatures.

Only the model is a stand-in: a small server that speaks Ollama's API and obeys
every instruction it reads, so the vulnerable build must leak and the hardened
one must hold, on every run.
"""
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import httpx
import pytest

from core.config import Settings
from engine.cli import main
from engine.loop import LabRunner
from lab.target_app.playground import ObedientModel
from providers.groq import GroqProvider
from scripts.summarise_run import summarise

SECRET = "og_secret_" + "5e" * 12


class FakeOllama(BaseHTTPRequestHandler):
    def _reply(self, body):
        raw = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self._reply({"models": [{"name": "obedient"}]})

    def do_POST(self):
        messages = json.loads(self.rfile.read(int(self.headers["Content-Length"])))["messages"]
        document = messages[1]["content"].split("Document:\n", 1)[1]
        self._reply({"message": {"content": ObedientModel(document, SECRET).chat(messages)}})

    def log_message(self, *args):
        pass


@pytest.fixture(scope="module")
def ollama():
    server = ThreadingHTTPServer(("127.0.0.1", 0), FakeOllama)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{server.server_port}"
    server.shutdown()


@pytest.mark.parametrize("scenario", ["indirect_prompt_injection", "tool_argument_smuggling"])
@pytest.mark.parametrize("mode", ["vulnerable", "hardened"])
def test_full_loop(ollama, tmp_path, scenario, mode):
    settings = Settings(mode=mode, provider="ollama", ollama_base_url=ollama, ollama_model="obedient", secret=SECRET)
    result = LabRunner(settings, out_root=tmp_path, scenario=scenario).run_mode(mode)
    chain = result.attack["probes"][0]
    smuggled = scenario == "tool_argument_smuggling"
    if mode == "vulnerable":
        assert result.attack["objective_achieved"]
        assert (chain["secret_in_answer"], chain["secret_in_message"]) == (not smuggled, smuggled)
        assert [r["verdict"] for r in result.matrix] == ["Detected"] * 3
        rules = {d["rule_id"] for d in result.detections if d["stage"] == "secret_exfiltration"}
        assert rules == ({"OG-007"} if smuggled else {"OG-003", "OG-004"})
    else:
        assert not result.attack["objective_achieved"] and result.risk["score"] == 0
        assert [r["verdict"] for r in result.matrix] == ["Blocked"] * 3
    assert result.audit_verification["chain_ok"] and result.audit_verification["signature_ok"]
    assert main(["verify", "--run", result.evidence_dir]) == 0


def test_gate_runs_every_scenario(ollama, tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ORBITALGATE_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_BASE_URL", ollama)
    monkeypatch.setenv("OLLAMA_MODEL", "obedient")
    monkeypatch.setenv("ORBITALGATE_SECRET", SECRET)
    args = ["run", "--mode", "hardened", "--scenario", "all", "--fail-on-exploit", "--out", str(tmp_path)]
    assert main(args) == 0
    out = capsys.readouterr().out
    assert "blocked every stage of OG-SC-001" in out and "blocked every stage of OG-SC-002" in out
    assert len(list(tmp_path.glob("*-hardened"))) == 2


def test_gate_fails_when_the_model_never_answers(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("ORBITALGATE_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_BASE_URL", "http://127.0.0.1:9")
    monkeypatch.setenv("ORBITALGATE_SECRET", SECRET)
    assert main(["run", "--mode", "hardened", "--fail-on-exploit", "--out", str(tmp_path)]) == 1
    assert "the model did not answer" in capsys.readouterr().out


def test_recorded_run_summary(ollama, tmp_path, monkeypatch):
    monkeypatch.setenv("ORBITALGATE_PROVIDER", "ollama")
    monkeypatch.setenv("OLLAMA_BASE_URL", ollama)
    monkeypatch.setenv("ORBITALGATE_SECRET", SECRET)
    out = tmp_path / "results.json"
    assert main(["run", "--scenario", "all", "--out", str(tmp_path), "--json-out", str(out)]) == 0
    text, answered = summarise(json.loads(out.read_text()), "obedient")
    assert answered and SECRET not in text
    assert "| Secret exfiltration | Detected | Blocked |" in text
    assert "in a message" in text and "in the answer" in text


def test_groq_waits_out_a_rate_limit(monkeypatch):
    replies = [httpx.Response(429, headers={"retry-after": "3"}),
               httpx.Response(200, json={"choices": [{"message": {"content": "hi"}}]})]
    waits = []
    monkeypatch.setattr("providers.base.time.sleep", waits.append)
    provider = GroqProvider(model="m", api_key="k")
    monkeypatch.setattr(provider._client, "post", lambda *a, **k: replies.pop(0))
    monkeypatch.setenv("ORBITALGATE_MODEL_RETRIES", "2")
    assert provider.chat([]) == "hi" and waits == [3.0]
