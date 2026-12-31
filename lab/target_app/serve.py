"""Entrypoint for one target app process (one mode per process)."""
from __future__ import annotations

import argparse

import uvicorn

from core.config import Settings

from .app import create_app


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--mode", default=None, help="vulnerable|hardened (overrides env)")
    args = ap.parse_args()
    settings = Settings.from_env(**({"mode": args.mode} if args.mode else {}))
    app = create_app(settings)
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
