# Empirical Results

All metrics below come directly from recorded benchmark runs, live Ethereum RPC transaction receipts, CUDA batch verification runs, and Monte Carlo simulations.

## 1. Hypotheses Outcomes (`H1`–`H6`)

| ID | Status | Empirical Finding |
|---|---|---|
| **H1** | Confirmed | Bytecode ML-DSA (`2,135,834–5,615,402` gas) is execution-bound; `EIP-8355`/`8051` precompile projections (`367,128–598,552` gas) hit the `64 gas/B` calldata floor (`EIP-7976`). |
| **H2** | Confirmed | `K2` on-chain key caching (`EXTCODECOPY`) breaks even against calldata keys (`K1`) at **`114` (`ML-DSA-44`)**, **`109` (`ML-DSA-65`)**, and **`107` (`ML-DSA-87`)** transactions. |
| **H3** | Confirmed | Minimum measured `P1` bytecode ML-DSA-44 verification costs `2,135,834` gas (`2,049,188` modeled EIP-8141 P3), exceeding the `100,000` gas draft public mempool limit by >20x. |
| **H4** | Confirmed | An account migrated to PQ authorization with an un-revoked `EIP-7702` ECDSA delegation root stays `EXPOSED` (`ecdsa -> eip7702_root -> assets`) until `EIP-7851` revokes it. |
| **H5** | Confirmed | `SLH-DSA` public keys are `32–64 B`, whereas signatures reach `7,856–49,856 B` and signing p50 reaches `26.48 ms–1,654.65 ms`. |
| **H6** | Confirmed | RTX 4060 `cuPQC 0.6.1` batch `ML-DSA-44` verification delivers up to **`4.85x`** E2E speedup (H2D + kernel + D2H) vs 12 CPU threads, with `0` disagreements over `1,000,000` mixed vectors. |

## 2. Cryptographic & GPU Telemetry

- **288 CPU/Codec/GPU Benchmark Cells (`17,400` samples):** `0` cells above `5.0%` CV (`max CV = 4.99%`; `15/15` GPU cells `max CV = 4.58%`).
- **C-to-Rust FFI Overhead (identical `CLOCK_MONOTONIC` batched loops on pinned CPU `0`):** `-1.97%` to `+0.64%` across `oqs:mldsa44/65/87`, `ossl:mldsa44`, `secp:ecdsa_k1`, and `ossl:ed25519`.
- **OpenSSL `3.5.10` vs `4.1.1` (non-AVX-512 host):** `ML-DSA-44/65/87` verify latency drops `-51.94%`, `-49.31%`, and `-45.96%` (`181.98 us -> 87.46 us`, `277.72 us -> 140.77 us`, `431.60 us -> 233.24 us`).

| Batch Size | CPU 12T (ms) | GPU Kernel (ms) | GPU E2E (ms) | E2E Speedup |
|---:|---:|---:|---:|---:|
| 1 | 1.640 | 0.071 | 0.338 | **4.85x** |
| 64 | 2.194 | 0.091 | 0.495 | **4.44x** |
| 256 | 3.625 | 0.262 | 0.763 | **4.75x** |
| 1,024 | 9.901 | 0.774 | 2.171 | **4.56x** |
| 4,096 | 31.538 | 2.756 | 8.635 | **3.65x** |
| 65,536 | 403.396 | 41.412 | 105.900 | **3.81x** |

## 3. On-Chain Amsterdam EVM & Migration Outcomes

- **EIP-8037 Gas Model Calibration (`amsterdam`):** `20` live receipts across `ECDSA-K1`, `ML-DSA-{44,65,87}`, `Hybrid-{44,65,87}`, `P1`, `P1-K2`, `P2` (`ERC-4337 v0.9`), and `ML-DSA-87` rotation (`Rotate87 = 10,912,017` gas < `16,777,216` cap; `Commit87 = 5,918,244`; `Activate87 = 5,448,992`), matching modeled execution + state gas within **`0.249%` (`P1`)** and **`0.275%` (`P2`)**.
- **Emergency Panic Migration (`S4`, `N = 1,000,000`):** Block-capacity limits during a 30-day rush amplify early-arrival vulnerability (`2033` arrival: **`20.26%`** exposed accounts -> `2030` arrival: **`47.90%`** exposed accounts).
