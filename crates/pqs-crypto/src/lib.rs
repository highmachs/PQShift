#![forbid(unsafe_code)]

use pqs_ffi::{pqs_alg, pqs_backend, pqs_status, RawContext};
use pqs_types::{AlgId, BackendId, CryptoError, Sizes};
use zeroize::ZeroizeOnDrop;

#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(Vec<u8>);

impl PublicKey {
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl std::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PublicKey({} bytes)", self.0.len())
    }
}

/// SecretKey implements ZeroizeOnDrop and deliberately omits Debug, Clone, and Serialize.
#[derive(ZeroizeOnDrop)]
pub struct SecretKey(Vec<u8>);

impl SecretKey {
    pub fn from_bytes(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

pub trait SignatureBackend: Send {
    fn suite(&self) -> AlgId;
    fn sizes(&self) -> Sizes;
    fn keypair(&mut self) -> Result<(PublicKey, SecretKey), CryptoError>;
    fn sign(&mut self, sk: &SecretKey, msg: &[u8], out: &mut [u8]) -> Result<usize, CryptoError>;
    fn verify(&mut self, pk: &PublicKey, msg: &[u8], sig: &[u8]) -> Result<bool, CryptoError>;
}

pub struct PqsBackend {
    backend: BackendId,
    alg: AlgId,
    sizes: Sizes,
    raw: RawContext,
}

impl PqsBackend {
    pub fn new(backend: BackendId, alg: AlgId) -> Result<Self, CryptoError> {
        let raw = RawContext::new(to_ffi_backend(backend), to_ffi_alg(alg))
            .map_err(|st| map_err(st, "ctx_new"))?;
        let s = raw.sizes().map_err(|st| map_err(st, "get_sizes"))?;
        Ok(Self {
            backend,
            alg,
            sizes: Sizes {
                pk: s.pk,
                sk: s.sk,
                sig_max: s.sig_max,
            },
            raw,
        })
    }

    pub fn backend_id(&self) -> BackendId {
        self.backend
    }

    pub fn sign_deterministic(
        &mut self,
        sk: &SecretKey,
        msg: &[u8],
        out: &mut [u8],
    ) -> Result<usize, CryptoError> {
        self.raw
            .sign_deterministic(out, msg, sk.as_bytes())
            .map_err(|st| map_err(st, "sign_deterministic"))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn verify_batch(
        &mut self,
        pks: &[u8],
        sigs: &[u8],
        msgs: &[u8],
        pk_len: usize,
        sig_len: usize,
        msg_len: usize,
        results: &mut [u8],
    ) -> Result<(), CryptoError> {
        let st = self
            .raw
            .verify_batch(pks, sigs, msgs, pk_len, sig_len, msg_len, results);
        if st == pqs_status::PQS_OK {
            Ok(())
        } else {
            Err(map_err(st, "verify_batch"))
        }
    }

    pub fn last_gpu_timings(&self) -> (u64, u64) {
        self.raw.last_gpu_timings()
    }

    pub fn verify_c_loop_ns(&mut self, pk: &PublicKey, msg: &[u8], sig: &[u8], iters: u32) -> u64 {
        self.raw.bench_verify_c_loop_ns(sig, msg, pk.as_bytes(), iters)
    }
}

impl SignatureBackend for PqsBackend {
    fn suite(&self) -> AlgId {
        self.alg
    }

    fn sizes(&self) -> Sizes {
        self.sizes
    }

    fn keypair(&mut self) -> Result<(PublicKey, SecretKey), CryptoError> {
        let mut pk = vec![0u8; self.sizes.pk];
        let mut sk = vec![0u8; self.sizes.sk];
        let st = self.raw.keypair(&mut pk, &mut sk);
        if st == pqs_status::PQS_OK {
            Ok((PublicKey(pk), SecretKey(sk)))
        } else {
            Err(map_err(st, "keypair"))
        }
    }

    fn sign(&mut self, sk: &SecretKey, msg: &[u8], out: &mut [u8]) -> Result<usize, CryptoError> {
        self.raw
            .sign(out, msg, sk.as_bytes())
            .map_err(|st| map_err(st, "sign"))
    }

    fn verify(&mut self, pk: &PublicKey, msg: &[u8], sig: &[u8]) -> Result<bool, CryptoError> {
        match self.raw.verify(sig, msg, pk.as_bytes()) {
            pqs_status::PQS_OK => Ok(true),
            pqs_status::PQS_INVALID_SIG => Ok(false),
            other => Err(map_err(other, "verify")),
        }
    }
}

pub fn backend_version(backend: BackendId) -> String {
    pqs_ffi::backend_version(to_ffi_backend(backend))
}

const fn to_ffi_backend(b: BackendId) -> pqs_backend {
    match b {
        BackendId::Oqs => pqs_backend::PQS_BE_OQS,
        BackendId::Ossl => pqs_backend::PQS_BE_OSSL,
        BackendId::Secp => pqs_backend::PQS_BE_SECP,
        BackendId::Cupqc => pqs_backend::PQS_BE_CUPQC,
    }
}

const fn to_ffi_alg(a: AlgId) -> pqs_alg {
    match a {
        AlgId::EcdsaK1 => pqs_alg::PQS_ECDSA_K1,
        AlgId::Ed25519 => pqs_alg::PQS_ED25519,
        AlgId::EcdsaP256 => pqs_alg::PQS_ECDSA_P256,
        AlgId::Mldsa44 => pqs_alg::PQS_MLDSA44,
        AlgId::Mldsa65 => pqs_alg::PQS_MLDSA65,
        AlgId::Mldsa87 => pqs_alg::PQS_MLDSA87,
        AlgId::SlhSha2_128s => pqs_alg::PQS_SLH_SHA2_128S,
        AlgId::SlhSha2_128f => pqs_alg::PQS_SLH_SHA2_128F,
        AlgId::SlhSha2_192s => pqs_alg::PQS_SLH_SHA2_192S,
        AlgId::SlhSha2_192f => pqs_alg::PQS_SLH_SHA2_192F,
        AlgId::SlhSha2_256s => pqs_alg::PQS_SLH_SHA2_256S,
        AlgId::SlhSha2_256f => pqs_alg::PQS_SLH_SHA2_256F,
        AlgId::SlhShake128s => pqs_alg::PQS_SLH_SHAKE_128S,
        AlgId::SlhShake128f => pqs_alg::PQS_SLH_SHAKE_128F,
    }
}

fn map_err(st: pqs_status, op: &str) -> CryptoError {
    match st {
        pqs_status::PQS_INVALID_SIG => CryptoError::InvalidSignature,
        pqs_status::PQS_BAD_LENGTH => CryptoError::BadLength(op.to_string()),
        pqs_status::PQS_UNSUPPORTED => CryptoError::Unsupported,
        _ => CryptoError::BackendFailure(format!("{op} failed: {st:?}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crypto_backends_keypair_sign_verify_and_errors() {
        for (be, alg) in [
            (BackendId::Secp, AlgId::EcdsaK1),
            (BackendId::Ossl, AlgId::Ed25519),
            (BackendId::Ossl, AlgId::EcdsaP256),
            (BackendId::Oqs, AlgId::Mldsa44),
            (BackendId::Ossl, AlgId::Mldsa65),
        ] {
            let mut ctx = PqsBackend::new(be, alg).unwrap();
            assert_eq!(ctx.backend_id(), be);
            assert_eq!(ctx.suite(), alg);
            let sz = ctx.sizes();
            assert_eq!(sz, alg.expected_sizes());
            let (pk, sk) = ctx.keypair().unwrap();
            assert!(!format!("{pk:?}").is_empty());
            let msg = [0x42u8; 32];
            let mut sig = vec![0u8; sz.sig_max];
            let slen = ctx.sign(&sk, &msg, &mut sig).unwrap();
            assert!(ctx.verify(&pk, &msg, &sig[..slen]).unwrap());
            sig[0] ^= 0x01;
            assert!(!ctx.verify(&pk, &msg, &sig[..slen]).unwrap());
            let bad_pk = PublicKey::from_bytes(pk.as_bytes().to_vec());
            let bad_sk = SecretKey::from_bytes(vec![0u8; 4]);
            assert!(matches!(ctx.sign(&bad_sk, &msg, &mut sig), Err(CryptoError::BadLength(_))));
            assert!(!ctx.verify(&bad_pk, &msg, &sig[..slen]).unwrap());
        }

        let mut ossl = PqsBackend::new(BackendId::Ossl, AlgId::Mldsa44).unwrap();
        let (pk, sk) = ossl.keypair().unwrap();
        let mut s1 = vec![0u8; AlgId::Mldsa44.expected_sizes().sig_max];
        let mut s2 = vec![0u8; AlgId::Mldsa44.expected_sizes().sig_max];
        let l1 = ossl.sign_deterministic(&sk, b"det", &mut s1).unwrap();
        let l2 = ossl.sign_deterministic(&sk, b"det", &mut s2).unwrap();
        assert_eq!(&s1[..l1], &s2[..l2]);
        let mut res = [0u8; 1];
        ossl.verify_batch(pk.as_bytes(), &s1[..l1], b"det", pk.as_bytes().len(), l1, 3, &mut res).unwrap();
        assert_eq!(res, [1]);
        assert!(!backend_version(BackendId::Oqs).is_empty());
        assert!(matches!(PqsBackend::new(BackendId::Secp, AlgId::Mldsa44), Err(CryptoError::Unsupported)));
    }
}
