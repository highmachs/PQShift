#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [ ! -f "${PROJECT_DIR}/.env" ]; then
  echo "Missing .env configuration file. Copy .env.example to .env and configure local paths." >&2
  exit 1
fi

set -a
source <(sed 's/\r$//' "${PROJECT_DIR}/.env")
set +a

: "${PQSHIFT_CARGO_BIN:?PQSHIFT_CARGO_BIN must be set in .env}"
: "${PQSHIFT_FOUNDRY_BIN:?PQSHIFT_FOUNDRY_BIN must be set in .env}"
: "${PQSHIFT_CUDA_BIN:?PQSHIFT_CUDA_BIN must be set in .env}"
: "${PQSHIFT_CUDA_LIB:?PQSHIFT_CUDA_LIB must be set in .env}"
: "${PQSHIFT_BIN:?PQSHIFT_BIN must be set in .env}"
: "${PQSHIFT_GPU_BIN:?PQSHIFT_GPU_BIN must be set in .env}"
: "${PQSHIFT_RPC_PORT:?PQSHIFT_RPC_PORT must be set in .env}"

export PATH="${PQSHIFT_CARGO_BIN}:${PQSHIFT_FOUNDRY_BIN}:${PQSHIFT_CUDA_BIN}:${PATH}"
export LD_LIBRARY_PATH="${PQSHIFT_CUDA_LIB}:${LD_LIBRARY_PATH:-}"

bash "${SCRIPT_DIR}/ensure_services.sh" "${PQSHIFT_RPC_PORT}" >/dev/null 2>&1 || true

cd "${PROJECT_DIR}"
exec python3 -u scripts/pqshift_walkthrough.py
