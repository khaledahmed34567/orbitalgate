"""Command line entry point.

    python -m engine.cli run --mode both --provider ollama
    python -m engine.cli run --mode hardened --scenario all --fail-on-exploit
    python -m engine.cli verify --run evidence/runs/<dir>
    python -m engine.cli doctor
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from core import __version__
from core.config import Settings
from red_team.runner import DEFAULT_SCENARIO, scenario_names

from .loop import LabRunner
from .matrix import render_detail, render_side_by_side


def _run_scenario(args, settings, name: str, modes: list[str]) -> tuple[dict, bool]:
    """One scenario in every requested mode. Returns the results and whether the gate held."""
    runner = LabRunner(settings, out_root=args.out, rules_dir=args.rules_dir, scenario=name)
    results = {}
    print(f"== {runner.scenario.id}: {runner.scenario.title} ==")
    for mode in modes:
        print(f"-- running {mode} --")
        result = runner.run_mode(mode)
        results[mode] = result
        print(f"   attack objective achieved: {result.attack['objective_achieved']}")
        print(f"   audit chain ok: {result.audit_verification.get('chain_ok')} | "
              f"signature ok: {result.audit_verification.get('signature_ok')}")
        print(f"   pcap: {result.pcap.get('tcp_streams')} streams / {result.pcap.get('bytes')} bytes "
              f"({result.pcap.get('reassembled_requests')} requests reassembled)")
        print(f"   risk: {result.risk['score']} (grade {result.risk['grade']})")
        print(f"   evidence: {result.evidence_dir}\n")

    if len(results) == 2:
        print("== verdict matrix ==")
        print(render_side_by_side({m: r.matrix for m, r in results.items()}))
        print()
        for mode, r in results.items():
            print(f"-- {mode} --")
            print(render_detail(r.matrix))
            print()

    exploited = [m for m, r in results.items() if r.attack["objective_achieved"]]
    held = True
    if args.fail_on_exploit:
        # CI gate: in hardened mode nothing may be exploited, and no stage may
        # be a blind spot.
        hardened = results["hardened"]
        bad = [r for r in hardened.matrix if r["verdict"] in {"Blind Spot", "Detected"}]
        # A model that never answered proves nothing about the defenses.
        silent = [p for p in hardened.attack["probes"] if p["ingest_status"] == 200 and p["run_status"] != 200]
        held = not (hardened.attack["objective_achieved"] or bad or silent)
        if held:
            print(f"PASS: hardened mode blocked every stage of {runner.scenario.id}\n")
        else:
            print(f"FAIL: hardened mode did not stop every stage of {runner.scenario.id}")
            for r in bad:
                print(f"  - {r['label']}: {r['verdict']}")
            for p in silent:
                print(f"  - {p['probe_id']}: the model did not answer ({p['error']})")
            print()
    if exploited and not args.allow_exploit:
        print(f"note: exploit succeeded in {', '.join(exploited)} (expected for the vulnerable baseline)\n")
    return results, held


def cmd_run(args) -> int:
    settings = Settings.from_env(**({"provider": args.provider} if args.provider else {}))
    modes = ["vulnerable", "hardened"] if args.mode == "both" else [args.mode]
    names = scenario_names() if args.scenario == "all" else [args.scenario]
    print(f"OrbitalGate v{__version__} | provider={settings.provider} | modes={modes} | out: {args.out}\n")
    if args.fail_on_exploit and "hardened" not in modes:
        print("FAIL: --fail-on-exploit needs the hardened mode")
        return 2

    everything, all_held = {}, True
    for name in names:
        results, held = _run_scenario(args, settings, name, modes)
        everything[name] = {m: r.to_dict() for m, r in results.items()}
        all_held = all_held and held

    if args.json_out:
        # One scenario keeps the shape older scripts read: mode -> result.
        out = everything if args.scenario == "all" else everything[names[0]]
        Path(args.json_out).write_text(json.dumps(out, indent=2, default=str))
        print(f"json written to {args.json_out}")
    return 0 if all_held else 1


def cmd_verify(args) -> int:
    from security.crypto import sha256_hex
    from security.ledger import verify_export

    run_dir = Path(args.run)
    ledger = json.loads((run_dir / "ledger.json").read_text())
    manifest = json.loads((run_dir / "manifest.json").read_text())
    result = verify_export(ledger)
    print(f"ledger entries : {result['count']}")
    print(f"chain intact   : {result['chain_ok']} {result['chain_error'] or ''}")
    print(f"head matches   : {result['head_ok']}")
    print(f"signature valid: {result['signature_ok']}")
    bad = []
    for name, meta in manifest.get("files", {}).items():
        path = run_dir / name
        if not path.exists():
            bad.append(f"{name}: missing")
        elif sha256_hex(path.read_bytes()) != meta["sha256"]:
            bad.append(f"{name}: hash mismatch")
    print(f"files checked  : {len(manifest.get('files', {}))}, problems: {len(bad)}")
    for b in bad:
        print(f"  - {b}")
    ok = result["chain_ok"] and result["head_ok"] and result["signature_ok"] and not bad
    print("VERIFIED" if ok else "NOT VERIFIED")
    return 0 if ok else 1


def cmd_doctor(args) -> int:
    from evidence.sink import EvidenceSink
    from providers.factory import build_provider

    settings = Settings.from_env()
    provider = build_provider(settings)
    print(f"mode           : {settings.mode}")
    print(f"provider       : {json.dumps(provider.health(), default=str)}")
    sink = EvidenceSink(settings)
    connected = sink.connect()
    print(f"object storage : {settings.s3_endpoint_url or '(not configured)'} -> {connected} {sink.error or ''}")
    secret_ok = bool(settings.secret) or Path(settings.secret_file).exists()
    print(f"secret source  : {'env' if settings.secret else settings.secret_file} -> {secret_ok}")
    print(f"gemini key     : {'present' if settings.gemini_api_key or settings.gemini_api_key_file else 'absent'}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="engine", description="OrbitalGate closed-loop security proof lab")
    sub = ap.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="run a scenario against the target app")
    run.add_argument("--mode", default="both", choices=["both", "vulnerable", "hardened"])
    run.add_argument("--scenario", default=DEFAULT_SCENARIO, choices=[*scenario_names(), "all"])
    run.add_argument("--provider", default=None, choices=["ollama", "gemini", "groq"])
    run.add_argument("--out", default="evidence/runs")
    run.add_argument("--json-out", default=None)
    run.add_argument("--rules-dir", default=None,
                     help="detection rules directory (default blue_team/rules; try blue_team/rules_baseline)")
    run.add_argument("--fail-on-exploit", action="store_true")
    run.add_argument("--allow-exploit", action="store_true")
    run.set_defaults(func=cmd_run)

    ver = sub.add_parser("verify", help="verify a run's ledger, manifest and signatures")
    ver.add_argument("--run", required=True)
    ver.set_defaults(func=cmd_verify)

    doc = sub.add_parser("doctor", help="check provider, storage and secret wiring")
    doc.set_defaults(func=cmd_doctor)

    args = ap.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
