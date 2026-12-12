#![forbid(unsafe_code)]

use pqs_types::{NumberLabel, SuiteId};
use serde::{Deserialize, Serialize};
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum GasError {
    #[error("I/O error reading fork config: {0}")]
    Io(#[from] std::io::Error),
    #[error("TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("execution gas {exec} exceeds TX_MAX_EXECUTION_GAS {cap}")]
    ExecutionCapExceeded { exec: u64, cap: u64 },
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ForkConfig {
    pub name: String,
    pub tx_max_execution_gas: u64,
    pub tx_base_cost: u64,
    pub cold_account_access_cost: u64,
    pub tx_value_cost: u64,
    pub calldata_zero_token_cost: u64,
    pub calldata_nonzero_token_cost: u64,
    pub calldata_floor_cost_per_byte: u64,
    pub cost_per_state_byte: u64,
    pub state_bytes_per_new_account: u64,
    pub state_bytes_per_storage_slot: u64,
    pub state_bytes_per_7702_auth: u64,
    pub code_deposit_exec_per_word: u64,
    pub refund_quotient: u64,
    pub eip8141_frame_base_gas: u64,
    pub eip8141_per_frame_gas: u64,
    pub eip8141_public_mempool_limit: u64,
    pub eip8355_mldsa44_base: u64,
    pub eip8355_mldsa65_base: u64,
    pub eip8355_mldsa87_base: u64,
    pub eip8051_mldsa44_expanded_gas: u64,
}

impl ForkConfig {
    pub fn from_file(path: &Path) -> Result<Self, GasError> {
        let s = std::fs::read_to_string(path)?;
        Ok(toml::from_str(&s)?)
    }

    pub fn new_account_state_gas(&self) -> u64 {
        self.state_bytes_per_new_account * self.cost_per_state_byte
    }

    pub fn new_slot_state_gas(&self) -> u64 {
        self.state_bytes_per_storage_slot * self.cost_per_state_byte
    }

    pub fn eip7702_auth_state_gas(&self) -> u64 {
        self.state_bytes_per_7702_auth * self.cost_per_state_byte
    }

    pub fn code_deposit_gas(&self, code_len: usize) -> (u64, u64) {
        let len = code_len as u64;
        let words = len.div_ceil(32);
        let exec = self.code_deposit_exec_per_word * words;
        let state = self.cost_per_state_byte * len;
        (exec, state)
    }

    pub fn precompile_base(&self, suite: SuiteId) -> Option<u64> {
        match suite {
            SuiteId::Mldsa44 | SuiteId::HybridMldsa44 => Some(self.eip8355_mldsa44_base),
            SuiteId::Mldsa65 | SuiteId::HybridMldsa65 => Some(self.eip8355_mldsa65_base),
            SuiteId::Mldsa87 | SuiteId::HybridMldsa87 => Some(self.eip8355_mldsa87_base),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub struct CalldataStats {
    pub zero_bytes: u64,
    pub nonzero_bytes: u64,
}

impl CalldataStats {
    pub fn from_bytes(data: &[u8]) -> Self {
        let zero_bytes = data.iter().filter(|&&b| b == 0).count() as u64;
        let nonzero_bytes = (data.len() as u64) - zero_bytes;
        Self {
            zero_bytes,
            nonzero_bytes,
        }
    }

    pub const fn total_len(self) -> u64 {
        self.zero_bytes + self.nonzero_bytes
    }

    pub const fn tokens(self) -> u64 {
        self.zero_bytes + 4 * self.nonzero_bytes
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxGasInput {
    pub calldata: CalldataStats,
    pub touches_recipient: bool,
    pub has_value: bool,
    pub tx_gas_limit: u64,
    pub execution_gas_spent: u64,
    pub state_gas_spent: u64,
    pub refund_counter: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TxGasOutput {
    pub label: NumberLabel,
    pub intrinsic_gas: u64,
    pub calldata_floor_gas: u64,
    pub gas_left_init: u64,
    pub state_gas_reservoir_init: u64,
    pub tx_gas_used_before_refund: u64,
    pub tx_gas_refund: u64,
    pub tx_gas_used_after_refund: u64,
    pub tx_execution_gas: u64,
    pub tx_state_gas: u64,
    pub tx_total_gas_used: u64,
    pub floor_bound: bool,
    pub exceeds_exec_cap: bool,
}

impl ForkConfig {
    /// EIP-2780 + EIP-7976 + EIP-8037 two-dimensional transaction gas accounting.
    pub fn compute_tx_gas(&self, input: &TxGasInput, label: NumberLabel) -> TxGasOutput {
        let base = self.tx_base_cost
            + if input.touches_recipient {
                self.cold_account_access_cost
            } else {
                0
            }
            + if input.has_value {
                self.tx_value_cost
            } else {
                0
            };

        let tokens = input.calldata.tokens();
        let intrinsic_gas = base + self.calldata_zero_token_cost * tokens;
        let calldata_floor_gas =
            base + self.calldata_floor_cost_per_byte * input.calldata.total_len();

        let evm_gas = input.tx_gas_limit.saturating_sub(intrinsic_gas);
        let gas_left_init = self
            .tx_max_execution_gas
            .saturating_sub(intrinsic_gas)
            .min(evm_gas);
        let state_gas_reservoir_init = evm_gas.saturating_sub(gas_left_init);

        // Reservoir absorbs state gas first; spillover hits gas_left.
        let total_pre_refund =
            intrinsic_gas + input.execution_gas_spent + input.state_gas_spent;
        let tx_gas_refund = (total_pre_refund / self.refund_quotient.max(1)).min(input.refund_counter);
        let tx_gas_used_after_refund = total_pre_refund.saturating_sub(tx_gas_refund);

        let tx_state_gas = input.state_gas_spent;
        let raw_exec = tx_gas_used_after_refund.saturating_sub(tx_state_gas);
        let floor_bound = calldata_floor_gas > raw_exec;
        let tx_execution_gas = raw_exec.max(calldata_floor_gas);
        let tx_total_gas_used = tx_execution_gas + tx_state_gas;
        let exceeds_exec_cap = tx_execution_gas > self.tx_max_execution_gas
            || intrinsic_gas.max(calldata_floor_gas) > self.tx_max_execution_gas;

        TxGasOutput {
            label,
            intrinsic_gas,
            calldata_floor_gas,
            gas_left_init,
            state_gas_reservoir_init,
            tx_gas_used_before_refund: total_pre_refund,
            tx_gas_refund,
            tx_gas_used_after_refund,
            tx_execution_gas,
            tx_state_gas,
            tx_total_gas_used,
            floor_bound,
            exceeds_exec_cap,
        }
    }

    pub fn compute_block_gas(&self, txs: &[TxGasOutput], block_gas_limit: u64) -> BlockGasOutput {
        let block_execution_gas_used: u64 = txs.iter().map(|t| t.tx_execution_gas).sum();
        let block_state_gas_used: u64 = txs.iter().map(|t| t.tx_state_gas).sum();
        let block_gas_used = block_execution_gas_used.max(block_state_gas_used);
        BlockGasOutput {
            block_execution_gas_used,
            block_state_gas_used,
            block_gas_used,
            within_limit: block_gas_used <= block_gas_limit,
        }
    }

    /// EIP-8355 precompile projection (Section 10).
    pub fn project_precompile_eip8355(
        &self,
        measured: &TxGasOutput,
        measured_engine_frame: u64,
        suite: SuiteId,
        msg_len: usize,
    ) -> Option<TxGasOutput> {
        let base_precompile = self.precompile_base(suite)?;
        let msg_words = (msg_len as u64).div_ceil(32);
        let exec_before_floor = measured
            .tx_gas_used_after_refund
            .saturating_sub(measured.tx_state_gas)
            .saturating_sub(measured_engine_frame)
            + base_precompile
            + 6 * msg_words;
        let floor_bound = measured.calldata_floor_gas > exec_before_floor;
        let tx_execution_gas = exec_before_floor.max(measured.calldata_floor_gas);
        let tx_total_gas_used = tx_execution_gas + measured.tx_state_gas;
        Some(TxGasOutput {
            label: NumberLabel::Projected,
            intrinsic_gas: measured.intrinsic_gas,
            calldata_floor_gas: measured.calldata_floor_gas,
            gas_left_init: measured.gas_left_init,
            state_gas_reservoir_init: measured.state_gas_reservoir_init,
            tx_gas_used_before_refund: exec_before_floor + measured.tx_state_gas,
            tx_gas_refund: 0,
            tx_gas_used_after_refund: exec_before_floor + measured.tx_state_gas,
            tx_execution_gas,
            tx_state_gas: measured.tx_state_gas,
            tx_total_gas_used,
            floor_bound,
            exceeds_exec_cap: tx_execution_gas > self.tx_max_execution_gas,
        })
    }

    /// K1 (calldata pk) vs K2 (EXTCODECOPY code-stored pk) break-even transactions (Section 9.3).
    pub fn k1_vs_k2_breakeven(&self, pk_bytes: usize, extcodecopy_exec_overhead: u64) -> K1K2BreakEven {
        let (deploy_exec, deploy_state) = self.code_deposit_gas(pk_bytes);
        let one_time_total = self.tx_base_cost + deploy_exec + deploy_state;
        // Per-tx calldata saving for K2: (floor or standard token cost of pk_bytes) minus EXTCODECOPY overhead.
        // Under bytecode verification (floor doesn't bind), nonzero pk bytes save ~16 gas/byte.
        let per_tx_calldata_saving = (16 * pk_bytes as u64).saturating_sub(extcodecopy_exec_overhead);
        let breakeven_txs = if per_tx_calldata_saving == 0 {
            u64::MAX
        } else {
            one_time_total.div_ceil(per_tx_calldata_saving)
        };
        K1K2BreakEven {
            pk_bytes,
            k2_deploy_exec_gas: self.tx_base_cost + deploy_exec,
            k2_deploy_state_gas: deploy_state,
            k2_deploy_total_gas: one_time_total,
            per_tx_net_saving: per_tx_calldata_saving,
            breakeven_txs,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockGasOutput {
    pub block_execution_gas_used: u64,
    pub block_state_gas_used: u64,
    pub block_gas_used: u64,
    pub within_limit: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct K1K2BreakEven {
    pub pk_bytes: usize,
    pub k2_deploy_exec_gas: u64,
    pub k2_deploy_state_gas: u64,
    pub k2_deploy_total_gas: u64,
    pub per_tx_net_saving: u64,
    pub breakeven_txs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockLatencyEstimate {
    pub label: NumberLabel,
    pub tx_count: u64,
    pub bandwidth_mbps: f64,
    pub verify_ms: f64,
    pub transfer_ms: f64,
    pub overhead_ms: f64,
    pub total_ms: f64,
}

/// Latency model per block (Section 10):
/// `T = n * t_verify / effective_parallelism + n * bytes / bandwidth + t_overhead`
pub fn block_latency(
    tx_count: u64,
    t_verify_ns: f64,
    effective_parallelism: f64,
    bytes_per_tx: usize,
    bandwidth_mbps: f64,
    t_overhead_ms: f64,
) -> BlockLatencyEstimate {
    let verify_ms = (tx_count as f64 * t_verify_ns) / (effective_parallelism.max(1.0) * 1e6);
    let bits = (tx_count as f64) * (bytes_per_tx as f64) * 8.0;
    let transfer_ms = bits / (bandwidth_mbps * 1e3);
    BlockLatencyEstimate {
        label: NumberLabel::Modeled,
        tx_count,
        bandwidth_mbps,
        verify_ms,
        transfer_ms,
        overhead_ms: t_overhead_ms,
        total_ms: verify_ms + transfer_ms + t_overhead_ms,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LeanSphincsModel {
    pub label: NumberLabel,
    pub sig_bytes: usize,
    pub verify_gas: u64,
    pub calldata_floor_gas: u64,
}

pub fn lean_sphincs_model(fork: &ForkConfig) -> LeanSphincsModel {
    let sig_bytes = 7_740usize;
    let verify_gas = 13_200u64;
    let calldata_floor_gas =
        fork.eip8141_frame_base_gas + fork.calldata_floor_cost_per_byte * (sig_bytes as u64);
    LeanSphincsModel {
        label: NumberLabel::Modeled,
        sig_bytes,
        verify_gas,
        calldata_floor_gas,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sp800_230Row {
    pub label: NumberLabel,
    pub draft: bool,
    pub parameter_set: String,
    pub category: u8,
    pub max_signatures: String,
    pub pk_bytes: usize,
    pub sig_bytes: usize,
    pub calldata_floor_gas: u64,
}

/// NIST SP 800-230 draft size-only calldata floor model rows (Section 1).
pub fn sp800_230_models(fork: &ForkConfig) -> Vec<Sp800_230Row> {
    [
        ("SLH-DSA-*-128-24 (SHA2/SHAKE)", 1u8, 32usize, 3_856usize),
        ("SLH-DSA-*-192-24 (SHA2/SHAKE)", 3u8, 48usize, 7_752usize),
        ("SLH-DSA-*-256-24 (SHA2/SHAKE)", 5u8, 64usize, 14_944usize),
    ]
    .into_iter()
    .map(|(name, category, pk_bytes, sig_bytes)| {
        let base = fork.tx_base_cost + fork.cold_account_access_cost;
        let calldata_floor_gas =
            base + fork.calldata_floor_cost_per_byte * ((pk_bytes + sig_bytes) as u64);
        Sp800_230Row {
            label: NumberLabel::Modeled,
            draft: true,
            parameter_set: name.into(),
            category,
            max_signatures: "2^24".into(),
            pk_bytes,
            sig_bytes,
            calldata_floor_gas,
        }
    })
    .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn amsterdam_cfg() -> ForkConfig {
        ForkConfig::from_file(Path::new("../../configs/forks/amsterdam.toml")).unwrap()
    }

    #[test]
    fn m0_gate_values_match_amsterdam_model() {
        let cfg = amsterdam_cfg();
        // 1 wei to a new address: 21,000 exec + 183,600 state = 204,600
        let tx1 = cfg.compute_tx_gas(
            &TxGasInput {
                calldata: CalldataStats {
                    zero_bytes: 0,
                    nonzero_bytes: 0,
                },
                touches_recipient: true,
                has_value: true,
                tx_gas_limit: 500_000,
                execution_gas_spent: 0,
                state_gas_spent: cfg.new_account_state_gas(),
                refund_counter: 0,
            },
            NumberLabel::Modeled,
        );
        assert_eq!(tx1.tx_execution_gas, 21_000);
        assert_eq!(tx1.tx_state_gas, 183_600);
        assert_eq!(tx1.tx_total_gas_used, 204_600);

        // 1,000 nonzero bytes to empty account (no value): floor = 12000 + 3000 + 64*1000 = 79,000
        let tx2 = cfg.compute_tx_gas(
            &TxGasInput {
                calldata: CalldataStats {
                    zero_bytes: 0,
                    nonzero_bytes: 1000,
                },
                touches_recipient: true,
                has_value: false,
                tx_gas_limit: 500_000,
                execution_gas_spent: 0,
                state_gas_spent: 0,
                refund_counter: 0,
            },
            NumberLabel::Modeled,
        );
        assert_eq!(tx2.tx_execution_gas, 79_000);
        assert!(tx2.floor_bound);

        // EIP-8037 separation: floor must NOT absorb state gas!
        let tx3 = cfg.compute_tx_gas(
            &TxGasInput {
                calldata: CalldataStats {
                    zero_bytes: 0,
                    nonzero_bytes: 1000,
                },
                touches_recipient: true,
                has_value: false,
                tx_gas_limit: 500_000,
                execution_gas_spent: 0,
                state_gas_spent: cfg.new_slot_state_gas(),
                refund_counter: 0,
            },
            NumberLabel::Modeled,
        );
        assert_eq!(tx3.tx_execution_gas, 79_000);
        assert_eq!(tx3.tx_state_gas, 97_920);
        assert_eq!(tx3.tx_total_gas_used, 176_920);
    }

    #[test]
    fn k1_k2_breakeven_in_expected_range() {
        let cfg = amsterdam_cfg();
        let b44 = cfg.k1_vs_k2_breakeven(1312, 3200);
        let b65 = cfg.k1_vs_k2_breakeven(1952, 3600);
        let b87 = cfg.k1_vs_k2_breakeven(2592, 4000);
        assert!((90..=150).contains(&b44.breakeven_txs));
        assert!((90..=150).contains(&b65.breakeven_txs));
        assert!((90..=150).contains(&b87.breakeven_txs));
    }

    #[test]
    fn projections_block_latency_and_sp800_230_cover_all_models() {
        let ams = amsterdam_cfg();
        let osa = ForkConfig::from_file(Path::new("../../configs/forks/osaka.toml")).unwrap();
        assert_eq!(ams.eip7702_auth_state_gas(), 23 * ams.cost_per_state_byte);
        assert_eq!(osa.new_account_state_gas(), 0);
        assert_eq!(ams.precompile_base(SuiteId::EcdsaK1), None);
        assert!(ams.precompile_base(SuiteId::Mldsa65).is_some());

        let tx = ams.compute_tx_gas(
            &TxGasInput {
                calldata: CalldataStats::from_bytes(&[0u8, 1, 2, 0]),
                touches_recipient: false,
                has_value: false,
                tx_gas_limit: 5_000_000,
                execution_gas_spent: 2_000_000,
                state_gas_spent: ams.new_slot_state_gas(),
                refund_counter: 1000,
            },
            NumberLabel::Measured,
        );
        let blk = ams.compute_block_gas(std::slice::from_ref(&tx), 60_000_000);
        assert!(blk.within_limit);
        let proj = ams.project_precompile_eip8355(&tx, 1_900_000, SuiteId::Mldsa44, 32).unwrap();
        assert_eq!(proj.label, NumberLabel::Projected);

        let lat = block_latency(50, 50_000.0, 8.0, 3900, 100.0, 12.0);
        assert!(lat.total_ms > 12.0);
        let ls = lean_sphincs_model(&ams);
        assert!(ls.calldata_floor_gas > 100_000);

        let sp = sp800_230_models(&ams);
        assert_eq!(sp.len(), 3);
        assert!(sp.iter().all(|r| r.draft && r.sig_bytes > 0 && r.calldata_floor_gas > 0));
        assert!(ForkConfig::from_file(Path::new("does_not_exist.toml")).is_err());
    }
}
