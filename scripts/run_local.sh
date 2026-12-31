#!/usr/bin/env bash
# Run the whole lab on one machine, no Docker.
#
#   ./scripts/run_local.sh            # both modes, Ollama
#   PROVIDER=gemini ./scripts/run_local.sh
#
# Needs: a local Ollama (ollama serve) with the model pulled, and optionally
# MinIO for evidence upload (S3_ENDPOINT_URL=http://127.0.0.1:9000).
set -euo pipefail
cd "$(dirname "$0")/.."

export ORBITALGATE_PROVIDER="${PROVIDER:-ollama}"
export OLLAMA_BASE_URL="${OLLAMA_BASE_URL:-http://127.0.0.1:11434}"
export OLLAMA_MODEL="${OLLAMA_MODEL:-qwen3:0.6b}"

if [ ! -f lab/secrets/flag.enc ]; then
  echo "sealing a lab secret first"
  python3 scripts/seal_secret.py
fi

python3 -m engine.cli doctor
python3 -m engine.cli run --mode both --out evidence/runs "$@"
