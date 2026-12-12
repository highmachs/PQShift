#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
if [ -f "${PROJECT_DIR}/.env" ]; then
  set -a
  source <(sed 's/\r$//' "${PROJECT_DIR}/.env")
  set +a
fi

: "${PQSHIFT_CARGO_BIN:?PQSHIFT_CARGO_BIN must be set in .env}"
: "${PQSHIFT_FOUNDRY_BIN:?PQSHIFT_FOUNDRY_BIN must be set in .env}"
: "${PQSHIFT_CUDA_BIN:?PQSHIFT_CUDA_BIN must be set in .env}"

export PATH="${PQSHIFT_CARGO_BIN}:${PQSHIFT_FOUNDRY_BIN}:${PQSHIFT_CUDA_BIN}:${PATH}"
RPC_PORT="${1:-${PQSHIFT_RPC_PORT:?PQSHIFT_RPC_PORT must be set in .env}}"
RPC_URL="http://127.0.0.1:${RPC_PORT}"

rpc_ready() {
  python3 - "$RPC_URL" <<'PY' >/dev/null 2>&1
import json, sys, urllib.request
req = urllib.request.Request(
    sys.argv[1],
    data=json.dumps({"jsonrpc":"2.0","method":"eth_chainId","params":[],"id":1}).encode(),
    headers={"Content-Type":"application/json"},
)
with urllib.request.urlopen(req, timeout=1.5) as r:
    d = json.loads(r.read().decode())
    assert "result" in d
PY
}

if ! rpc_ready; then
  ANVIL_BIN="${PQSHIFT_ANVIL_BIN:-anvil}"
  nohup "${ANVIL_BIN}" --hardfork amsterdam --gas-limit 300000000 --port "${RPC_PORT}" \
    >/tmp/pqshift_anvil_${RPC_PORT}.log 2>&1 </dev/null &
  for _ in $(seq 1 40); do
    if rpc_ready; then
      break
    fi
    sleep 0.5
  done
fi

rpc_ready
