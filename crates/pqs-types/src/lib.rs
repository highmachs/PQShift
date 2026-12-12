use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum BackendId {
    Oqs = 1,
    Ossl = 2,
    Secp = 3,
    Cupqc = 4,
}

impl BackendId {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Oqs => "oqs",
            Self::Ossl => "ossl",
            Self::Secp => "secp",
            Self::Cupqc => "cupqc",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "oqs" | "liboqs" => Some(Self::Oqs),
            "ossl" | "openssl" => Some(Self::Ossl),
            "secp" | "libsecp256k1" => Some(Self::Secp),
            "cupqc" => Some(Self::Cupqc),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u32)]
pub enum AlgId {
    EcdsaK1 = 1,
    Ed25519 = 2,
    EcdsaP256 = 3,
    Mldsa44 = 16,
    Mldsa65 = 17,
    Mldsa87 = 18,
    SlhSha2_128s = 32,
    SlhSha2_128f = 33,
    SlhSha2_192s = 34,
    SlhSha2_192f = 35,
    SlhSha2_256s = 36,
    SlhSha2_256f = 37,
    SlhShake128s = 38,
    SlhShake128f = 39,
}

impl AlgId {
    pub const ALL: &'static [Self] = &[
        Self::EcdsaK1,
        Self::Ed25519,
        Self::EcdsaP256,
        Self::Mldsa44,
        Self::Mldsa65,
        Self::Mldsa87,
        Self::SlhSha2_128s,
        Self::SlhSha2_128f,
        Self::SlhSha2_192s,
        Self::SlhSha2_192f,
        Self::SlhSha2_256s,
        Self::SlhSha2_256f,
        Self::SlhShake128s,
        Self::SlhShake128f,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EcdsaK1 => "ecdsa_k1",
            Self::Ed25519 => "ed25519",
            Self::EcdsaP256 => "ecdsa_p256",
            Self::Mldsa44 => "mldsa44",
            Self::Mldsa65 => "mldsa65",
            Self::Mldsa87 => "mldsa87",
            Self::SlhSha2_128s => "slh_sha2_128s",
            Self::SlhSha2_128f => "slh_sha2_128f",
            Self::SlhSha2_192s => "slh_sha2_192s",
            Self::SlhSha2_192f => "slh_sha2_192f",
            Self::SlhSha2_256s => "slh_sha2_256s",
            Self::SlhSha2_256f => "slh_sha2_256f",
            Self::SlhShake128s => "slh_shake_128s",
            Self::SlhShake128f => "slh_shake_128f",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.to_ascii_lowercase().as_str() {
            "ecdsa_k1" | "secp256k1" => Some(Self::EcdsaK1),
            "ed25519" => Some(Self::Ed25519),
            "ecdsa_p256" | "p256" => Some(Self::EcdsaP256),
            "mldsa44" | "ml-dsa-44" => Some(Self::Mldsa44),
            "mldsa65" | "ml-dsa-65" => Some(Self::Mldsa65),
            "mldsa87" | "ml-dsa-87" => Some(Self::Mldsa87),
            "slh_sha2_128s" | "slh-dsa-sha2-128s" => Some(Self::SlhSha2_128s),
            "slh_sha2_128f" | "slh-dsa-sha2-128f" => Some(Self::SlhSha2_128f),
            "slh_sha2_192s" | "slh-dsa-sha2-192s" => Some(Self::SlhSha2_192s),
            "slh_sha2_192f" | "slh-dsa-sha2-192f" => Some(Self::SlhSha2_192f),
            "slh_sha2_256s" | "slh-dsa-sha2-256s" => Some(Self::SlhSha2_256s),
            "slh_sha2_256f" | "slh-dsa-sha2-256f" => Some(Self::SlhSha2_256f),
            "slh_shake_128s" | "slh-dsa-shake-128s" => Some(Self::SlhShake128s),
            "slh_shake_128f" | "slh-dsa-shake-128f" => Some(Self::SlhShake128f),
            _ => None,
        }
    }

    /// Canonical sizes from PRD Section 7 (bytes).
    pub const fn expected_sizes(self) -> Sizes {
        match self {
            Self::EcdsaK1 => Sizes { pk: 64, sk: 32, sig_max: 65 },
            Self::EcdsaP256 => Sizes { pk: 64, sk: 32, sig_max: 64 },
            Self::Ed25519 => Sizes { pk: 32, sk: 32, sig_max: 64 },
            Self::Mldsa44 => Sizes { pk: 1312, sk: 2560, sig_max: 2420 },
            Self::Mldsa65 => Sizes { pk: 1952, sk: 4032, sig_max: 3309 },
            Self::Mldsa87 => Sizes { pk: 2592, sk: 4896, sig_max: 4627 },
            Self::SlhSha2_128s | Self::SlhShake128s => Sizes { pk: 32, sk: 64, sig_max: 7856 },
            Self::SlhSha2_128f | Self::SlhShake128f => Sizes { pk: 32, sk: 64, sig_max: 17088 },
            Self::SlhSha2_192s => Sizes { pk: 48, sk: 96, sig_max: 16224 },
            Self::SlhSha2_192f => Sizes { pk: 48, sk: 96, sig_max: 35664 },
            Self::SlhSha2_256s => Sizes { pk: 64, sk: 128, sig_max: 29792 },
            Self::SlhSha2_256f => Sizes { pk: 64, sk: 128, sig_max: 49856 },
        }
    }

    pub const fn is_slh(self) -> bool {
        matches!(
            self,
            Self::SlhSha2_128s
                | Self::SlhSha2_128f
                | Self::SlhSha2_192s
                | Self::SlhSha2_192f
                | Self::SlhSha2_256s
                | Self::SlhSha2_256f
                | Self::SlhShake128s
                | Self::SlhShake128f
        )
    }

    pub const fn is_mldsa(self) -> bool {
        matches!(self, Self::Mldsa44 | Self::Mldsa65 | Self::Mldsa87)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Sizes {
    pub pk: usize,
    pub sk: usize,
    pub sig_max: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum SuiteId {
    EcdsaK1 = 0x01,
    Mldsa44 = 0x11,
    Mldsa65 = 0x12,
    Mldsa87 = 0x13,
    HybridMldsa44 = 0x21,
    HybridMldsa65 = 0x22,
    HybridMldsa87 = 0x23,
    SlhSha2_128s = 0x31,
}

impl SuiteId {
    pub const ON_CHAIN: &'static [Self] = &[
        Self::EcdsaK1,
        Self::Mldsa44,
        Self::Mldsa65,
        Self::Mldsa87,
        Self::HybridMldsa44,
        Self::HybridMldsa65,
        Self::HybridMldsa87,
    ];

    pub const fn from_u8(v: u8) -> Option<Self> {
        match v {
            0x01 => Some(Self::EcdsaK1),
            0x11 => Some(Self::Mldsa44),
            0x12 => Some(Self::Mldsa65),
            0x13 => Some(Self::Mldsa87),
            0x21 => Some(Self::HybridMldsa44),
            0x22 => Some(Self::HybridMldsa65),
            0x23 => Some(Self::HybridMldsa87),
            0x31 => Some(Self::SlhSha2_128s),
            _ => None,
        }
    }

    pub const fn has_ecdsa(self) -> bool {
        matches!(
            self,
            Self::EcdsaK1 | Self::HybridMldsa44 | Self::HybridMldsa65 | Self::HybridMldsa87
        )
    }

    pub const fn pq_alg(self) -> Option<AlgId> {
        match self {
            Self::EcdsaK1 => None,
            Self::Mldsa44 | Self::HybridMldsa44 => Some(AlgId::Mldsa44),
            Self::Mldsa65 | Self::HybridMldsa65 => Some(AlgId::Mldsa65),
            Self::Mldsa87 | Self::HybridMldsa87 => Some(AlgId::Mldsa87),
            Self::SlhSha2_128s => Some(AlgId::SlhSha2_128s),
        }
    }

    pub const fn pk_len(self) -> usize {
        match self {
            Self::EcdsaK1 => 64,
            Self::Mldsa44 => 1312,
            Self::Mldsa65 => 1952,
            Self::Mldsa87 => 2592,
            Self::HybridMldsa44 => 64 + 1312,
            Self::HybridMldsa65 => 64 + 1952,
            Self::HybridMldsa87 => 64 + 2592,
            Self::SlhSha2_128s => 32,
        }
    }

    pub const fn pq_sig_len(self) -> usize {
        match self.pq_alg() {
            Some(alg) => alg.expected_sizes().sig_max,
            None => 0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum NumberLabel {
    Measured,
    Modeled,
    Projected,
}

#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum CryptoError {
    #[error("invalid signature")]
    InvalidSignature,
    #[error("bad buffer length: {0}")]
    BadLength(String),
    #[error("unsupported algorithm/backend combination")]
    Unsupported,
    #[error("backend failure: {0}")]
    BackendFailure(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backend_alg_and_suite_mappings_cover_all_variants() {
        for b in [BackendId::Oqs, BackendId::Ossl, BackendId::Secp, BackendId::Cupqc] {
            let s = b.as_str();
            assert_eq!(BackendId::parse(s), Some(b));
        }
        assert_eq!(BackendId::parse("liboqs"), Some(BackendId::Oqs));
        assert_eq!(BackendId::parse("openssl"), Some(BackendId::Ossl));
        assert_eq!(BackendId::parse("libsecp256k1"), Some(BackendId::Secp));
        assert_eq!(BackendId::parse("nope"), None);

        assert_eq!(AlgId::ALL.len(), 14);
        for &a in AlgId::ALL {
            assert_eq!(AlgId::parse(a.as_str()), Some(a));
            let sz = a.expected_sizes();
            assert!(sz.pk > 0 && sz.sk > 0 && sz.sig_max > 0);
            assert_eq!(a.is_slh(), a.as_str().starts_with("slh_"));
            assert_eq!(a.is_mldsa(), a.as_str().starts_with("mldsa"));
        }
        assert_eq!(AlgId::parse("ml-dsa-44"), Some(AlgId::Mldsa44));
        assert_eq!(AlgId::parse("slh-dsa-sha2-128s"), Some(AlgId::SlhSha2_128s));
        assert_eq!(AlgId::parse("bad"), None);

        for &s in SuiteId::ON_CHAIN {
            assert_eq!(SuiteId::from_u8(s as u8), Some(s));
            assert!(s.pk_len() > 0);
            let _ = s.has_ecdsa();
            let _ = s.pq_sig_len();
        }
        assert_eq!(SuiteId::from_u8(0x31), Some(SuiteId::SlhSha2_128s));
        assert_eq!(SuiteId::from_u8(0xff), None);
        assert_eq!(SuiteId::SlhSha2_128s.pk_len(), 32);
        assert_eq!(SuiteId::SlhSha2_128s.pq_sig_len(), 7856);

        assert_eq!(NumberLabel::Measured, NumberLabel::Measured);
        assert_ne!(NumberLabel::Modeled, NumberLabel::Projected);
        let err = CryptoError::BadLength("x".into());
        assert!(err.to_string().contains("bad buffer length"));
    }
}
