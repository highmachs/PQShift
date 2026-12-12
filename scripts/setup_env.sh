#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_DIR="$(cd "${SCRIPT_DIR}/.." && pwd)"
cd "${PROJECT_DIR}"

if [ ! -f ".env" ]; then
  cp .env.example .env
  echo "[INFO] Created .env from .env.example. Edit .env with your local dependency paths and re-run."
  exit 0
fi

set -a
source <(sed 's/\r$//' .env)
set +a

: "${PQSHIFT_DEPS_DIR:?PQSHIFT_DEPS_DIR must be set in .env}"
: "${PQSHIFT_CARGO_BIN:?PQSHIFT_CARGO_BIN must be set in .env}"
: "${PQSHIFT_FOUNDRY_BIN:?PQSHIFT_FOUNDRY_BIN must be set in .env}"

echo "[1/5] Installing system packages..."
sudo apt-get update -qq
sudo apt-get install -y -qq build-essential cmake ninja-build clang pkg-config python3 python3-rich git curl unzip libclang-dev libssl-dev

echo "[2/5] Installing Rust 1.100.1 & Foundry v1.10.1..."
if ! command -v rustup >/dev/null 2>&1; then
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.100.1
fi
export PATH="${PQSHIFT_CARGO_BIN}:${PQSHIFT_FOUNDRY_BIN}:${PATH}"
rustup toolchain install 1.100.1

if ! command -v forge >/dev/null 2>&1; then
  curl -L https://foundry.paradigm.xyz | bash
  foundryup -v v1.10.1
fi

echo "[3/5] Building pinned cryptographic dependencies (liboqs 0.16.0, libsecp256k1 v0.8.0, OpenSSL 3.5.10)..."
mkdir -p "${PQSHIFT_DEPS_DIR}/src"
pushd "${PQSHIFT_DEPS_DIR}/src" >/dev/null
  [ -d liboqs ] || git clone --depth 1 --branch 0.16.0 https://github.com/open-quantum-safe/liboqs.git
  cmake -S liboqs -B liboqs-build -G Ninja -DCMAKE_BUILD_TYPE=Release -DOQS_ALGS_ENABLED=STD -DOQS_USE_OPENSSL=OFF -DCMAKE_INSTALL_PREFIX="${PQSHIFT_DEPS_DIR}/liboqs-0.16.0"
  cmake --build liboqs-build && cmake --install liboqs-build

  [ -d secp256k1 ] || git clone --depth 1 --branch v0.8.0 https://github.com/bitcoin-core/secp256k1.git
  cmake -S secp256k1 -B secp-build -G Ninja -DCMAKE_BUILD_TYPE=Release -DSECP256K1_ENABLE_MODULE_RECOVERY=ON -DSECP256K1_BUILD_TESTS=OFF -DCMAKE_INSTALL_PREFIX="${PQSHIFT_DEPS_DIR}/libsecp256k1"
  cmake --build secp-build && cmake --install secp-build

  [ -d openssl ] || git clone --depth 1 --branch openssl-3.5.10 https://github.com/openssl/openssl.git
  (cd openssl && ./Configure --prefix="${PQSHIFT_DEPS_DIR}/openssl-3.5.10" --openssldir="${PQSHIFT_DEPS_DIR}/openssl-3.5.10/ssl" no-shared && make -j"$(nproc)" && make install_sw)
popd >/dev/null

echo "[4/5] Building Solidity contracts..."
(cd contracts && forge build)

echo "[5/5] Building PQShift Rust workspace..."
cargo build --release --workspace
echo "Setup complete."
