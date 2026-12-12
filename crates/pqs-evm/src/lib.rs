#![forbid(unsafe_code)]

use alloy::network::{EthereumWallet, TransactionBuilder};
use alloy::primitives::{Address, Bytes, B256, U256};
use alloy::providers::{Provider, ProviderBuilder};
use alloy::rpc::types::TransactionRequest;
use alloy::signers::local::PrivateKeySigner;
use alloy::sol;
use pqs_types::{NumberLabel, SuiteId};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum EvmError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("alloy transport/rpc error: {0}")]
    Rpc(String),
    #[error("anvil failed to start: {0}")]
    AnvilStart(String),
    #[error("transaction reverted or missing receipt")]
    TxFailed,
    #[error("artifact error: {0}")]
    Artifact(String),
}

// Well-known Anvil account #0 deterministic test key ONLY (no mainnet keys ever; PRD Rule 8).
pub const ANVIL_TEST_PRIVKEY_0: &str =
    "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";

sol! {
    #[sol(rpc)]
    interface IPQAccountFactory {
        enum Mode { CLASSICAL, HYBRID, PQ }
        struct Auth { Mode mode; uint8 suiteId; uint32 epoch; bytes32 keyId; address verifier; }
        function deployAccount(address entryPoint, Auth calldata initialAuth, Auth calldata initialGuardian, bytes32 salt) external returns (address account);
        function deployRawCode(bytes calldata rawCode) external returns (address deployed);
    }

    #[sol(rpc)]
    interface IPQAccount {
        enum Mode { CLASSICAL, HYBRID, PQ }
        struct Auth { Mode mode; uint8 suiteId; uint32 epoch; bytes32 keyId; address verifier; }
        function nonce() external view returns (uint256);
        function getCurrentAuth() external view returns (Auth memory);
        function getGuardianAuth() external view returns (Auth memory);
        function executeSigned(address target, uint256 value, bytes calldata data, uint48 validUntil, bytes calldata authBlob) external;
        function executeFromEntryPoint(address target, uint256 value, bytes calldata data) external;
        function rotateKey(Auth calldata next, bytes calldata newKeyProof, uint48 validUntil, bytes calldata authBlob) external;
        function commitKey(Auth calldata next, uint48 validUntil, bytes calldata authBlob) external;
        function activateKey(bytes calldata newKeyProof) external;
        function bindKeyContractByCode(uint8 suiteId, address ecdsaOwner, address keyContract) external;
    }

    #[sol(rpc)]
    interface IEntryPoint {
        struct PackedUserOperation {
            address sender;
            uint256 nonce;
            bytes initCode;
            bytes callData;
            bytes32 accountGasLimits;
            uint256 preVerificationGas;
            bytes32 gasFees;
            bytes paymasterAndData;
            bytes signature;
        }
        function handleOps(PackedUserOperation[] calldata ops, address payable beneficiary) external;
        function getUserOpHash(PackedUserOperation calldata userOp) external view returns (bytes32);
        function depositTo(address account) external payable;
    }
}

pub struct AnvilProcess {
    child: Child,
    pub rpc_url: String,
    pub hardfork: String,
}

impl AnvilProcess {
    pub async fn spawn(hardfork: &str, port: u16, gas_limit: u64) -> Result<Self, EvmError> {
        let anvil_bin = resolve_bin("anvil");
        let child = Command::new(&anvil_bin)
            .arg("--hardfork")
            .arg(hardfork)
            .arg("--port")
            .arg(port.to_string())
            .arg("--gas-limit")
            .arg(gas_limit.to_string())
            .arg("--code-size-limit")
            .arg("131072")
            .arg("--silent")
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()?;

        let rpc_url = format!("http://127.0.0.1:{port}");
        let mut inst = Self {
            child,
            rpc_url: rpc_url.clone(),
            hardfork: hardfork.to_string(),
        };

        // Poll until RPC responds (bounded 15s)
        let provider = ProviderBuilder::new().connect_http(
            rpc_url
                .parse()
                .map_err(|e| EvmError::AnvilStart(format!("{e}")))?,
        );
        for _ in 0..75 {
            if let Ok(Some(status)) = inst.child.try_wait() {
                return Err(EvmError::AnvilStart(format!("exited early with {status}")));
            }
            if provider.get_chain_id().await.is_ok() {
                return Ok(inst);
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
        Err(EvmError::AnvilStart("timed out waiting for Anvil RPC".into()))
    }
}

impl Drop for AnvilProcess {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn resolve_bin(name: &str) -> PathBuf {
    let env_key = match name {
        "anvil" => "PQSHIFT_ANVIL_BIN",
        "forge" => "PQSHIFT_FORGE_BIN",
        _ => "",
    };
    if !env_key.is_empty()
        && let Ok(val) = std::env::var(env_key)
    {
        return PathBuf::from(val);
    }
    PathBuf::from(name)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeployedAddresses {
    pub hardfork: String,
    pub chain_id: u64,
    pub entry_point: Address,
    pub ecdsa_verifier: Address,
    pub mldsa44_engine: Address,
    pub mldsa65_engine: Address,
    pub mldsa87_engine: Address,
    pub mldsa44_verifier: Address,
    pub mldsa65_verifier: Address,
    pub mldsa87_verifier: Address,
    pub hybrid44_verifier: Address,
    pub hybrid65_verifier: Address,
    pub hybrid87_verifier: Address,
    pub factory: Address,
    pub engine_hashes: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvmMeasurementRow {
    pub label: NumberLabel,
    pub hardfork: String,
    pub path: String, // P1 | P2 | DEPLOY | K2_DEPLOY
    pub strategy: String, // K1 | K2
    pub suite: String,
    pub tx_hash: String,
    pub gas_used: u64,
    pub calldata_bytes: usize,
    pub zero_bytes: usize,
    pub nonzero_bytes: usize,
    pub verified_engine_gas_hint: Option<u64>,
}

pub fn load_forge_bytecode(artifact_path: &Path) -> Result<Bytes, EvmError> {
    let raw = std::fs::read_to_string(artifact_path)?;
    let v: serde_json::Value = serde_json::from_str(&raw)?;
    let hex_str = v["bytecode"]["object"]
        .as_str()
        .ok_or_else(|| EvmError::Artifact(format!("missing bytecode.object in {}", artifact_path.display())))?;
    let trimmed = hex_str.strip_prefix("0x").unwrap_or(hex_str);
    let bytes = hex::decode(trimmed).map_err(|e| EvmError::Artifact(e.to_string()))?;
    Ok(Bytes::from(bytes))
}

/// Wraps runtime bytecode (`opt.hex`) in minimal EVM initcode so `CREATE` deploys it verbatim.
pub fn wrap_runtime_as_initcode(runtime: &[u8]) -> Vec<u8> {
    let len = runtime.len() as u32;
    let mut init = Vec::with_capacity(14 + runtime.len());
    init.push(0x63); // PUSH4 len
    init.extend_from_slice(&len.to_be_bytes());
    init.push(0x80); // DUP1
    init.extend_from_slice(&[0x60, 0x0e]); // PUSH1 14
    init.extend_from_slice(&[0x60, 0x00]); // PUSH1 0
    init.push(0x39); // CODECOPY
    init.extend_from_slice(&[0x60, 0x00]); // PUSH1 0
    init.push(0xf3); // RETURN
    init.extend_from_slice(runtime);
    init
}

pub fn load_opt_hex_with_sha256(path: &Path) -> Result<(Vec<u8>, String), EvmError> {
    let s = std::fs::read_to_string(path)?;
    let clean: String = s
        .trim()
        .strip_prefix("0x")
        .unwrap_or(s.trim())
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    let runtime = hex::decode(&clean).map_err(|e| EvmError::Artifact(e.to_string()))?;
    let hash = hex::encode(Sha256::digest(&runtime));
    Ok((runtime, hash))
}

pub async fn deploy_raw_tx(
    rpc_url: &str,
    data: Bytes,
    gas_limit: u64,
    to: Option<Address>,
    value: U256,
) -> Result<(Address, u64, B256), EvmError> {
    let signer: PrivateKeySigner = ANVIL_TEST_PRIVKEY_0
        .parse()
        .map_err(|e| EvmError::Rpc(format!("{e}")))?;
    let wallet = EthereumWallet::from(signer);
    let provider = ProviderBuilder::new()
        .wallet(wallet)
        .connect_http(rpc_url.parse().map_err(|e| EvmError::Rpc(format!("{e}")))?);

    let mut tx = TransactionRequest::default()
        .with_gas_limit(gas_limit)
        .with_value(value);
    if let Some(addr) = to {
        tx = tx.with_to(addr).with_input(data);
    } else {
        tx = tx.with_deploy_code(data);
    }

    let pending = provider
        .send_transaction(tx)
        .await
        .map_err(|e| EvmError::Rpc(format!("send_transaction: {e}")))?;
    let receipt = pending
        .get_receipt()
        .await
        .map_err(|e| EvmError::Rpc(format!("get_receipt: {e}")))?;
    if !receipt.status() {
        return Err(EvmError::TxFailed);
    }
    let addr = receipt.contract_address.unwrap_or(Address::ZERO);
    Ok((addr, receipt.gas_used, receipt.transaction_hash))
}

pub fn abi_encode_address(addr: Address) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..32].copy_from_slice(addr.as_slice());
    w
}

/// Empirical M0 gate check on running Anvil node (Section 16 M0).
pub async fn check_m0_anvil_gate(rpc_url: &str) -> Result<(u64, u64), EvmError> {
    // 1. Send 1 wei to a fresh unused address
    let fresh1 = Address::repeat_byte(0x91);
    let (_, gas_new_acct, _) =
        deploy_raw_tx(rpc_url, Bytes::new(), 500_000, Some(fresh1), U256::from(1u64)).await?;

    // 2. 1,000 nonzero bytes call to an empty account
    let fresh2 = Address::repeat_byte(0x92);
    let (_, gas_floor_call, _) = deploy_raw_tx(
        rpc_url,
        Bytes::from(vec![0xffu8; 1000]),
        500_000,
        Some(fresh2),
        U256::ZERO,
    )
    .await?;
    Ok((gas_new_acct, gas_floor_call))
}

pub fn suite_display(suite: SuiteId) -> String {
    format!("0x{:02x}", suite as u8)
}
