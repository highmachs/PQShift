<p align="center">
  <img src="docs/assets/banner.svg" alt="PQShift Animated Banner" width="100%"/>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/Rust-1.100.1-orange?style=for-the-badge&logo=rust" alt="Rust"/>
  <img src="https://img.shields.io/badge/C%2B%2B-23-00599C?style=for-the-badge&logo=cplusplus" alt="C++23"/>
  <img src="https://img.shields.io/badge/CUDA-13.5%20cuPQC-76B900?style=for-the-badge&logo=nvidia" alt="CUDA cuPQC"/>
  <img src="https://img.shields.io/badge/Solidity-0.8.39-363636?style=for-the-badge&logo=solidity" alt="Solidity"/>
  <img src="https://img.shields.io/badge/EIP-8037%20%2F%204337%20%2F%207913-627EEA?style=for-the-badge&logo=ethereum" alt="Ethereum"/>
</p>

**PQShift** is an end-to-end post-quantum cryptography benchmarking engine, smart-account verification stack, and Ethereum migration simulator. It pairs C++23 / CUDA (`liboqs`, `OpenSSL`, `libsecp256k1`, `cuPQC`) behind a memory-safe Rust core with Lean-verified EVM ML-DSA bytecode engines, EIP-8037 dual-gas calibration, and a graph-based classical authority exposure analyzer.

---

## Architecture

```mermaid
flowchart LR
  subgraph Native["Native Layer (C++23 + CUDA)"]
    OQS["liboqs 0.16.0"]
    OSSL["OpenSSL 3.5 / 4.1"]
    SECP["libsecp256k1 0.8"]
    CUPQC["cuPQC 0.6.1 (RTX GPU)"]
  end

  subgraph Rust["Safe Rust Core (#![forbid(unsafe_code)])"]
    FFI["pqs-ffi (sole unsafe boundary)"]
    CRYPTO["pqs-crypto + pqs-codec"]
    BENCH["pqs-bench (pinned CPU & HDR)"]
    EVM["pqs-evm + pqs-gas (EIP-8037)"]
    SIM["pqs-sim (10^6 MC + Graph Auditor)"]
  end

  subgraph OnChain["Ethereum EVM (Solidity 0.8.39 / Yul)"]
    ACCT["PQAccount (Mode-Monotonic)"]
    ENG["MlDsaOpt Engines + SLHDSA128sYul"]
  end

  Native --> FFI --> CRYPTO --> BENCH
  CRYPTO --> EVM --> OnChain
  EVM --> SIM
```

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/RESULTS.md](docs/RESULTS.md) for module boundaries and complete measured tables.

---

## Core Capabilities & Measured Highlights

| Domain | Mechanism | Measured Result |
|---|---|---|
| **CPU & FFI Performance** | Pinned-core `CLOCK_MONOTONIC` loops, HDR histograms, stack/heap probes | `288` converged cells (`max CV <= 4.99%`); C-to-Rust FFI overhead `-1.97%` to `+0.64%` |
| **GPU Batch Verification** | CUDA `cuPQC-PK` ML-DSA-44 kernel (`1..65,536` batches, H2D + D2H) | Up to **`4.85x`** E2E speedup over 12 CPU threads; `0` disagreements on `1,000,000` vectors |
| **On-Chain Smart Account** | Mode-monotonic `PQAccount` (`CLASSICAL -> HYBRID -> PQ`), ERC-4337 `v0.9`, ERC-7913 | `7` live suites (`P1`, `P1-K2`, `P2`), `Rotate87 = 10,912,017` gas, `Commit/Activate` fallback |
| **EIP-8037 Gas Economics** | Separate execution (`16.77M` cap) & state (`1,530 gas/B`) accounting | Live receipt fit **`0.249%` (`P1`) / `0.275%` (`P2`)**; `K2` break-even **`107–114 txs`** |
| **Migration & Exposure Graph** | `10^6`-account `S0–S4` streaming Monte Carlo + directed control-path DFS | Panic `S4` early arrival (`2033 -> 2030`) jumps exposure `20.26% -> 47.90%`; catches `EIP-7702` roots |

---

## Telemetry Visuals

<p align="center">
  <img src="docs/assets/latency_p50.svg" alt="Verify Latency p50" width="49%"/>
  <img src="docs/assets/gas_comparison.svg" alt="On-Chain Gas Comparison" width="49%"/>
</p>

---

## Repository Structure

```text
├── crates/        # Rust workspace: types, ffi, crypto, codec, bench, evm, gas, sim, report, cli
├── native/        # C++23 multi-backend adapters, CUDA cuPQC kernel, standalone ABI fuzz/bench
├── contracts/     # Solidity 0.8.39 smart accounts, ERC-7913 adapters, Yul SLH-DSA, Lean ML-DSA engines
├── configs/       # Fork parameters (Amsterdam, Osaka), benchmark profiles, migration configs
├── vectors/       # NIST ACVP & Wycheproof deterministic test vectors
├── scripts/       # Environment bootstrap and live Rich terminal runner
├── docs/          # ARCHITECTURE.md, RESULTS.md, SVG charts
├── .env.example   # Environment variable template (no hardcoded local paths)
└── setup.bat      # Automated environment bootstrapper
```

---

## Quick Start

1. Copy `.env.example` to `.env` and set your local toolchain/dependency directories:
   ```bash
   cp .env.example .env
   ```
2. On Windows + WSL2 Ubuntu 24.04, run `setup.bat` to install Rust `1.100.1`, Foundry `v1.10.1`, build pinned `liboqs 0.16.0` / `libsecp256k1 v0.8.0` / `OpenSSL 3.5.10`, compile contracts, and build the Rust workspace:
   ```cmd
   setup.bat
   ```
3. Run the CLI workflow:
   ```bash
   set -a && source .env && set +a
   just doctor
   just kat
   just bench configs/walkthrough.toml
   just evm-measure
   just sim configs/migration.toml
   just report live
   ```
