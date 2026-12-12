#![forbid(unsafe_code)]

use alloy::primitives::{Address, B256, U256};
use alloy::rlp::{Encodable, Header};
use pqs_types::{NumberLabel, SuiteId};
use serde::{Deserialize, Serialize};
use thiserror::Error;
use tiny_keccak::{Hasher, Keccak};

pub const AUTH_BLOB_MAGIC: [u8; 2] = [0x50, 0x51]; // "PQ"
pub const AUTH_BLOB_VERSION: u8 = 0x01;
pub const AUTH_BLOB_FLAG_PK_INCLUDED: u8 = 0x01;

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CodecError {
    #[error("invalid magic bytes")]
    InvalidMagic,
    #[error("unsupported AuthBlob version: {0}")]
    UnsupportedVersion(u8),
    #[error("unknown suiteId: {0:#04x}")]
    UnknownSuite(u8),
    #[error("unknown flags: {0:#04x}")]
    UnknownFlags(u8),
    #[error("invalid AuthBlob length: expected {expected}, got {actual}")]
    InvalidLength { expected: usize, actual: usize },
    #[error("trailing bytes in AuthBlob: {0}")]
    TrailingBytes(usize),
    #[error("ecdsa signature required for suite {0:?}")]
    MissingEcdsaSig(SuiteId),
    #[error("pq signature required for suite {0:?}")]
    MissingPqSig(SuiteId),
    #[error("unexpected signature component for suite {0:?}")]
    UnexpectedComponent(SuiteId),
    #[error("public key length mismatch: expected {expected}, got {actual}")]
    InvalidPkLength { expected: usize, actual: usize },
    #[error("frame security violation: proof frame #{frame_index} uses boolean verifier")]
    BooleanVerifierInProofFrame { frame_index: usize },
    #[error("frame plan must contain at least one frame")]
    EmptyFrames,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthBlob {
    pub suite: SuiteId,
    pub key_epoch: u32,
    pub pk: Option<Vec<u8>>,
    pub ecdsa_sig: Option<[u8; 65]>,
    pub pq_sig: Option<Vec<u8>>,
}

impl AuthBlob {
    pub fn encode(&self) -> Result<Vec<u8>, CodecError> {
        let mut flags = 0u8;
        if let Some(pk) = &self.pk {
            if pk.len() != self.suite.pk_len() {
                return Err(CodecError::InvalidPkLength {
                    expected: self.suite.pk_len(),
                    actual: pk.len(),
                });
            }
            flags |= AUTH_BLOB_FLAG_PK_INCLUDED;
        }

        match (self.suite.has_ecdsa(), &self.ecdsa_sig) {
            (true, None) => return Err(CodecError::MissingEcdsaSig(self.suite)),
            (false, Some(_)) => return Err(CodecError::UnexpectedComponent(self.suite)),
            _ => {}
        }

        let pq_len = self.suite.pq_sig_len();
        match (pq_len > 0, &self.pq_sig) {
            (true, None) => return Err(CodecError::MissingPqSig(self.suite)),
            (false, Some(_)) => return Err(CodecError::UnexpectedComponent(self.suite)),
            (true, Some(sig)) if sig.len() != pq_len => {
                return Err(CodecError::InvalidLength {
                    expected: pq_len,
                    actual: sig.len(),
                });
            }
            _ => {}
        }

        let cap = 9
            + self.pk.as_ref().map_or(0, Vec::len)
            + self.ecdsa_sig.as_ref().map_or(0, |_| 65)
            + self.pq_sig.as_ref().map_or(0, Vec::len);
        let mut out = Vec::with_capacity(cap);
        out.extend_from_slice(&AUTH_BLOB_MAGIC);
        out.push(AUTH_BLOB_VERSION);
        out.push(self.suite as u8);
        out.push(flags);
        out.extend_from_slice(&self.key_epoch.to_be_bytes());
        if let Some(pk) = &self.pk {
            out.extend_from_slice(pk);
        }
        if let Some(esig) = &self.ecdsa_sig {
            out.extend_from_slice(esig);
        }
        if let Some(psig) = &self.pq_sig {
            out.extend_from_slice(psig);
        }
        Ok(out)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, CodecError> {
        if bytes.len() < 9 {
            return Err(CodecError::InvalidLength {
                expected: 9,
                actual: bytes.len(),
            });
        }
        if bytes[0..2] != AUTH_BLOB_MAGIC {
            return Err(CodecError::InvalidMagic);
        }
        if bytes[2] != AUTH_BLOB_VERSION {
            return Err(CodecError::UnsupportedVersion(bytes[2]));
        }
        let suite = SuiteId::from_u8(bytes[3]).ok_or(CodecError::UnknownSuite(bytes[3]))?;
        let flags = bytes[4];
        if (flags & !AUTH_BLOB_FLAG_PK_INCLUDED) != 0 {
            return Err(CodecError::UnknownFlags(flags));
        }
        let pk_included = (flags & AUTH_BLOB_FLAG_PK_INCLUDED) != 0;
        let key_epoch = u32::from_be_bytes([bytes[5], bytes[6], bytes[7], bytes[8]]);

        let pk_len = if pk_included { suite.pk_len() } else { 0 };
        let ecdsa_len = if suite.has_ecdsa() { 65 } else { 0 };
        let pq_len = suite.pq_sig_len();
        let expected = 9 + pk_len + ecdsa_len + pq_len;
        if bytes.len() < expected {
            return Err(CodecError::InvalidLength {
                expected,
                actual: bytes.len(),
            });
        }
        if bytes.len() > expected {
            return Err(CodecError::TrailingBytes(bytes.len() - expected));
        }

        let mut cursor = 9;
        let pk = if pk_included {
            let slice = bytes[cursor..cursor + pk_len].to_vec();
            cursor += pk_len;
            Some(slice)
        } else {
            None
        };

        let ecdsa_sig = if suite.has_ecdsa() {
            let mut arr = [0u8; 65];
            arr.copy_from_slice(&bytes[cursor..cursor + 65]);
            cursor += 65;
            Some(arr)
        } else {
            None
        };

        let pq_sig = if pq_len > 0 {
            Some(bytes[cursor..cursor + pq_len].to_vec())
        } else {
            None
        };

        Ok(Self {
            suite,
            key_epoch,
            pk,
            ecdsa_sig,
            pq_sig,
        })
    }
}

pub fn keccak256(data: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    let mut k = Keccak::v256();
    k.update(data);
    k.finalize(&mut out);
    out
}

/// Computes `PQAccount` signing digest matching Solidity `abi.encode(...)` in Section 8.3.
#[allow(clippy::too_many_arguments)]
pub fn signing_digest(
    chain_id: u64,
    account: Address,
    nonce: u64,
    key_epoch: u32,
    suite: SuiteId,
    target: Address,
    value: U256,
    data: &[u8],
    valid_until: u64,
) -> B256 {
    let type_hash = keccak256(b"PQSHIFT_AUTH_V1");
    let data_hash = keccak256(data);
    let mut buf = Vec::with_capacity(320);
    buf.extend_from_slice(&type_hash);
    buf.extend_from_slice(&U256::from(chain_id).to_be_bytes::<32>());
    buf.extend_from_slice(&pad_address(account));
    buf.extend_from_slice(&U256::from(nonce).to_be_bytes::<32>());
    buf.extend_from_slice(&U256::from(key_epoch).to_be_bytes::<32>());
    buf.extend_from_slice(&U256::from(suite as u8).to_be_bytes::<32>());
    buf.extend_from_slice(&pad_address(target));
    buf.extend_from_slice(&value.to_be_bytes::<32>());
    buf.extend_from_slice(&data_hash);
    buf.extend_from_slice(&U256::from(valid_until).to_be_bytes::<32>());
    B256::from(keccak256(&buf))
}

/// Computes `keyId = keccak256(abi.encode(suiteId, ecdsaOwner, pqPublicKey))` (Section 8.3).
pub fn compute_key_id(suite: SuiteId, ecdsa_owner: Address, pq_pk: &[u8]) -> B256 {
    let padded_len = pq_pk.len().div_ceil(32) * 32;
    let mut buf = Vec::with_capacity(128 + padded_len);
    buf.extend_from_slice(&U256::from(suite as u8).to_be_bytes::<32>());
    buf.extend_from_slice(&pad_address(ecdsa_owner));
    buf.extend_from_slice(&U256::from(0x60u64).to_be_bytes::<32>());
    buf.extend_from_slice(&U256::from(pq_pk.len()).to_be_bytes::<32>());
    buf.extend_from_slice(pq_pk);
    buf.resize(128 + padded_len, 0u8);
    B256::from(keccak256(&buf))
}

/// Domain-separated ERC-4337 digest binding `userOpHash` to `suiteId` and `keyEpoch` (Section 8.4 P2).
pub fn user_op_digest(user_op_hash: B256, suite: SuiteId, key_epoch: u32) -> B256 {
    let mut buf = Vec::with_capacity(96);
    buf.extend_from_slice(user_op_hash.as_slice());
    buf.extend_from_slice(&U256::from(suite as u8).to_be_bytes::<32>());
    buf.extend_from_slice(&U256::from(key_epoch).to_be_bytes::<32>());
    B256::from(keccak256(&buf))
}

fn pad_address(addr: Address) -> [u8; 32] {
    let mut word = [0u8; 32];
    word[12..32].copy_from_slice(addr.as_slice());
    word
}

/// Verifier calling convention for experimental EIP-8141 proof frames (Section 8.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FrameVerifierKind {
    /// Returns bool / 32-byte flag (EIP-8355 style). UNSAFE in EIP-8141 proof frames!
    Boolean8355,
    /// Reverts on failure with engine bytecode inlined inside the frame target.
    RevertingInlined,
    /// Classical EOA / ECDSA verifier that reverts on invalid signature.
    RevertingEcdsa,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FrameMode {
    Default,
    Verify,
    Sender,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameSpec {
    pub mode: FrameMode,
    pub target: Address,
    pub gas_limit: u64,
    pub data: Vec<u8>,
    pub verifier_kind: Option<FrameVerifierKind>,
}

/// Experimental EIP-8141 type 0x06 frame transaction (Draft simulation target).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameTxPlan {
    pub chain_id: u64,
    pub nonce_keys: Vec<u64>,
    pub nonce: u64,
    pub sender: Address,
    pub frames: Vec<FrameSpec>,
    pub max_priority_fee_per_gas: u128,
    pub max_fee_per_gas: u128,
    pub blob_versioned_hashes: Vec<B256>,
    pub value_transfers: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RlpFrame {
    mode: u8,
    target: Address,
    gas_limit: u64,
    data: alloy::primitives::Bytes,
}

impl Encodable for RlpFrame {
    fn encode(&self, out: &mut dyn alloy::rlp::BufMut) {
        let payload_len = self.mode.length()
            + self.target.length()
            + self.gas_limit.length()
            + self.data.length();
        Header {
            list: true,
            payload_length: payload_len,
        }
        .encode(out);
        self.mode.encode(out);
        self.target.encode(out);
        self.gas_limit.encode(out);
        self.data.encode(out);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RlpFrameTx {
    chain_id: u64,
    nonce_keys: Vec<u64>,
    nonce: u64,
    sender: Address,
    frames: Vec<RlpFrame>,
    fees: [u128; 2],
    blob_versioned_hashes: Vec<B256>,
}

impl Encodable for RlpFrameTx {
    fn encode(&self, out: &mut dyn alloy::rlp::BufMut) {
        let fees_payload_len = self.fees[0].length() + self.fees[1].length();
        let fees_list_len = Header {
            list: true,
            payload_length: fees_payload_len,
        }
        .length()
            + fees_payload_len;
        let payload_len = self.chain_id.length()
            + self.nonce_keys.length()
            + self.nonce.length()
            + self.sender.length()
            + self.frames.length()
            + fees_list_len
            + self.blob_versioned_hashes.length();
        Header {
            list: true,
            payload_length: payload_len,
        }
        .encode(out);
        self.chain_id.encode(out);
        self.nonce_keys.encode(out);
        self.nonce.encode(out);
        self.sender.encode(out);
        self.frames.encode(out);
        Header {
            list: true,
            payload_length: fees_payload_len,
        }
        .encode(out);
        self.fees[0].encode(out);
        self.fees[1].encode(out);
        self.blob_versioned_hashes.encode(out);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrameGasBreakdown {
    pub label: NumberLabel,
    pub encoded_bytes: usize,
    pub proof_frame_bytes: usize,
    pub tokens: u64,
    pub standard_gas: u64,
    pub floor_gas: u64,
    pub total_gas: u64,
}

impl FrameTxPlan {
    /// Rejects empty frames or any `Verify` (proof) frame using a boolean-returning verifier.
    pub fn validate(&self) -> Result<(), CodecError> {
        if self.frames.is_empty() {
            return Err(CodecError::EmptyFrames);
        }
        for (idx, frame) in self.frames.iter().enumerate() {
            if frame.mode == FrameMode::Verify
                && matches!(frame.verifier_kind, Some(FrameVerifierKind::Boolean8355) | None)
            {
                return Err(CodecError::BooleanVerifierInProofFrame { frame_index: idx });
            }
        }
        Ok(())
    }

    pub fn encode_eip8141(&self) -> Result<Vec<u8>, CodecError> {
        self.validate()?;
        let rlp_frames = self
            .frames
            .iter()
            .map(|f| RlpFrame {
                mode: match f.mode {
                    FrameMode::Default => 0,
                    FrameMode::Verify => 1,
                    FrameMode::Sender => 2,
                },
                target: f.target,
                gas_limit: f.gas_limit,
                data: f.data.clone().into(),
            })
            .collect();
        let tx = RlpFrameTx {
            chain_id: self.chain_id,
            nonce_keys: self.nonce_keys.clone(),
            nonce: self.nonce,
            sender: self.sender,
            frames: rlp_frames,
            fees: [self.max_priority_fee_per_gas, self.max_fee_per_gas],
            blob_versioned_hashes: self.blob_versioned_hashes.clone(),
        };
        let mut out = Vec::with_capacity(256);
        out.push(0x06);
        tx.encode(&mut out);
        Ok(out)
    }

    pub fn tx_hash(&self) -> Result<B256, CodecError> {
        let encoded = self.encode_eip8141()?;
        Ok(B256::from(keccak256(&encoded)))
    }

    /// Experimental EIP-8141 draft gas calculation (Section 8.4):
    /// `12,000 + 475 * frames + 4 * tokens + value costs + frame limits`,
    /// floor `64 * frame data bytes + 12,000`. Proof frame bytes priced as nonzero.
    pub fn price_gas(&self) -> Result<FrameGasBreakdown, CodecError> {
        let encoded = self.encode_eip8141()?;
        let mut tokens = 0u64;
        let mut total_data_bytes = 0u64;
        let mut proof_frame_bytes = 0usize;
        let mut frame_limits = 0u64;

        for f in &self.frames {
            total_data_bytes += f.data.len() as u64;
            frame_limits += f.gas_limit;
            if f.mode == FrameMode::Verify {
                proof_frame_bytes += f.data.len();
                tokens += 4 * (f.data.len() as u64);
            } else {
                for &b in &f.data {
                    tokens += if b == 0 { 1 } else { 4 };
                }
            }
        }

        let base = 12_000u64;
        let per_frame = 475u64 * (self.frames.len() as u64);
        let value_cost = 6_000u64 * self.value_transfers;
        let standard_gas = base + per_frame + 4 * tokens + value_cost + frame_limits;
        let floor_gas = base + 64 * total_data_bytes;
        Ok(FrameGasBreakdown {
            label: NumberLabel::Modeled,
            encoded_bytes: encoded.len(),
            proof_frame_bytes,
            tokens,
            standard_gas,
            floor_gas,
            total_gas: standard_gas.max(floor_gas),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn reject_boolean_verifier_in_proof_frame() {
        let plan = FrameTxPlan {
            chain_id: 1,
            nonce_keys: vec![0],
            nonce: 1,
            sender: Address::ZERO,
            frames: vec![FrameSpec {
                mode: FrameMode::Verify,
                target: Address::repeat_byte(0x11),
                gas_limit: 100_000,
                data: vec![0xaa; 64],
                verifier_kind: Some(FrameVerifierKind::Boolean8355),
            }],
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: 10_000_000_000,
            blob_versioned_hashes: vec![],
            value_transfers: 0,
        };
        assert_eq!(
            plan.validate(),
            Err(CodecError::BooleanVerifierInProofFrame { frame_index: 0 })
        );
    }

    #[test]
    fn accept_reverting_inlined_verifier_and_price() {
        let plan = FrameTxPlan {
            chain_id: 11155111,
            nonce_keys: vec![0],
            nonce: 7,
            sender: Address::repeat_byte(0x22),
            frames: vec![
                FrameSpec {
                    mode: FrameMode::Verify,
                    target: Address::repeat_byte(0x33),
                    gas_limit: 2_000_000,
                    data: vec![0x00; 2420],
                    verifier_kind: Some(FrameVerifierKind::RevertingInlined),
                },
                FrameSpec {
                    mode: FrameMode::Sender,
                    target: Address::repeat_byte(0x44),
                    gas_limit: 50_000,
                    data: vec![1, 2, 3, 4],
                    verifier_kind: None,
                },
            ],
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: 20_000_000_000,
            blob_versioned_hashes: vec![],
            value_transfers: 0,
        };
        let gas = plan.price_gas().expect("valid frame plan");
        assert_eq!(gas.label, NumberLabel::Modeled);
        assert_eq!(gas.proof_frame_bytes, 2420);
        assert!(plan.tx_hash().is_ok());
    }

    proptest! {
        #[test]
        fn auth_blob_roundtrip(
            suite_idx in 0usize..8,
            pk_inc in any::<bool>(),
            epoch in any::<u32>(),
            fill in any::<u8>(),
        ) {
            let suites = [
                SuiteId::EcdsaK1,
                SuiteId::Mldsa44,
                SuiteId::Mldsa65,
                SuiteId::Mldsa87,
                SuiteId::HybridMldsa44,
                SuiteId::HybridMldsa65,
                SuiteId::HybridMldsa87,
                SuiteId::SlhSha2_128s,
            ];
            let suite = suites[suite_idx];
            let blob = AuthBlob {
                suite,
                key_epoch: epoch,
                pk: if pk_inc { Some(vec![fill; suite.pk_len()]) } else { None },
                ecdsa_sig: if suite.has_ecdsa() { Some([fill; 65]) } else { None },
                pq_sig: if suite.pq_sig_len() > 0 { Some(vec![fill; suite.pq_sig_len()]) } else { None },
            };
            let enc = blob.encode().unwrap();
            let dec = AuthBlob::decode(&enc).unwrap();
            prop_assert_eq!(dec, blob);
            // Trailing byte must fail
            let mut extra = enc.clone();
            extra.push(0);
            prop_assert!(AuthBlob::decode(&extra).is_err());
            // Truncated must fail
            let trunc = &enc[..enc.len() - 1];
            prop_assert!(AuthBlob::decode(trunc).is_err());
        }
    }
}
