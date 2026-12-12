use criterion::{criterion_group, criterion_main, Criterion};
use pqs_crypto::{PqsBackend, SignatureBackend};
use pqs_types::{AlgId, BackendId};

fn bench_verify_32b(c: &mut Criterion) {
    let mut group = c.benchmark_group("verify_32b");
    for (name, backend, alg) in [
        ("secp_ecdsa_k1", BackendId::Secp, AlgId::EcdsaK1),
        ("oqs_mldsa44", BackendId::Oqs, AlgId::Mldsa44),
        ("ossl_mldsa44", BackendId::Ossl, AlgId::Mldsa44),
        ("oqs_mldsa65", BackendId::Oqs, AlgId::Mldsa65),
        ("oqs_mldsa87", BackendId::Oqs, AlgId::Mldsa87),
        ("ossl_ed25519", BackendId::Ossl, AlgId::Ed25519),
    ] {
        let mut ctx = PqsBackend::new(backend, alg).expect("backend");
        let (pk, sk) = ctx.keypair().expect("keypair");
        let mut sig = vec![0u8; ctx.sizes().sig_max];
        let msg = [0x42u8; 32];
        let slen = ctx.sign(&sk, &msg, &mut sig).expect("sign");
        group.bench_function(name, |b| {
            b.iter(|| {
                let ok = ctx.verify(&pk, &msg, &sig[..slen]).expect("verify");
                assert!(ok);
            });
        });
    }
    group.finish();
}

criterion_group!(benches, bench_verify_32b);
criterion_main!(benches);
