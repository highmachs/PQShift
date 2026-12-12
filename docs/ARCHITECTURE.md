# PQShift Architecture

**PQShift** is a post-quantum signature benchmarking, Ethereum smart-account verification, and migration simulation engine built across C++23/CUDA, Rust, and Solidity.

## System Overview

```
native/ (C++23 + CUDA 13.5 / cuPQC 0.6.1)
  ├── liboqs 0.16.0       (ML-DSA-44/65/87, SLH-DSA-SHA2/SHAKE)
  ├── OpenSSL 3.5.10      (ML-DSA, SLH-DSA, Ed25519, ECDSA P-256)
  ├── libsecp256k1 0.8.0  (ECDSA secp256k1, low-s)
  └── cuPQC-PK            (GPU batch ML-DSA verification)
        │
        ▼
crates/
  ├── pqs-types           (suites, sizes, error taxonomy)
  ├── pqs-ffi             (bindgen C ABI bindings; sole unsafe crate)
  ├── pqs-crypto          (safe Signer/Verifier traits, ZeroizeOnDrop keys)
  ├── pqs-codec           (AuthBlob, ERC-4337, EIP-8141 frame encoder)
  ├── pqs-bench           (pinned-core harness, HDR histograms, memory probes, FFI loop)
  ├── pqs-evm             (Alloy RPC client, Anvil lifecycle, contract deployer)
  ├── pqs-gas             (EIP-8037 dual execution/state gas, K1/K2, projections)
  ├── pqs-sim             (10^6-account Monte Carlo migration & authority graph engine)
  ├── pqs-report          (Parquet, JSONL, Markdown, SVG chart generation)
  └── pqs-cli             (`pqs` unified CLI binary)

contracts/ (Solidity 0.8.39 / Foundry)
  ├── PQAccount.sol       (mode-monotonic CLASSICAL -> HYBRID -> PQ smart account)
  ├── PQAccountFactory.sol
  └── verifiers/
      ├── ECDSA7913.sol
      ├── MLDSA7913.sol   (wraps pinned eth-act/ml-dsa-fv Lean-verified bytecode)
      ├── Hybrid.sol
      ├── FrameMLDSAVerifier.sol
      └── SLHDSA128sYul.sol
```

## Key Design Invariants

- **Safety & Memory Hygiene:** `#![forbid(unsafe_code)]` across all Rust crates except `pqs-ffi`; secret keys implement `ZeroizeOnDrop` and are cleansed at the C boundary.
- **Dual-Dimension Gas Accounting:** Models `EIP-8037` separate execution gas (`16,777,216` cap) and state gas (`1,530` gas/new state byte), `EIP-7976` (`64 gas/B` calldata floor), and `EIP-2780` intrinsic gas.
- **Authority Reachability:** Models account control (owner, guardian, `EIP-7702` delegation root, upgrade admin, permit signer) as a directed graph to detect classical attack paths in migrated accounts.
- **Reproducibility:** Every run records a `manifest.json` with library versions, corpus SHA-256 hashes, engine bytecode hashes, and `SHA256SUMS` for deterministic replay via `pqs reproduce`.
