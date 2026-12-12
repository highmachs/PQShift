set shell := ["bash", "-euo", "pipefail", "-c"]
set dotenv-load

export PQSHIFT_DEPS_DIR := env_var("PQSHIFT_DEPS_DIR")
export PATH := env_var("PQSHIFT_CARGO_BIN") + ":" + env_var("PQSHIFT_FOUNDRY_BIN") + ":" + env_var("PATH")

default:
  @just --list

doctor:
  cargo run --release -p pqs-cli -- doctor

build:
  cargo build --release --workspace

build-gpu:
  cargo build --release --workspace --features pqs-cli/gpu

test-rust:
  cargo test --workspace

test-contracts:
  cd contracts && forge test

kat:
  cargo run --release -p pqs-cli -- kat

bench config="configs/standard.toml":
  cargo run --release -p pqs-cli -- bench --config {{config}}

evm-measure:
  cargo run --release -p pqs-cli -- evm measure

sim config="configs/migration.toml":
  cargo run --release -p pqs-cli -- sim --config {{config}}

audit graph="configs/sample_accounts.json":
  cargo run --release -p pqs-cli -- audit --graph {{graph}}

report run:
  cargo run --release -p pqs-cli -- report --run {{run}}

ci:
  ! grep -rn "unsafe" crates/ --exclude-dir=pqs-ffi
  cargo clippy --workspace --all-targets --features pqs-cli/gpu -- -D warnings
  cargo test --workspace
  cd contracts && forge test
