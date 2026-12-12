use alloy::primitives::{Address, B256, U256};
use pqs_codec::{compute_key_id, signing_digest};
use pqs_types::SuiteId;
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Serialize, Deserialize)]
struct CrossLangVector {
    chain_id: u64,
    account: String,
    nonce: u64,
    key_epoch: u32,
    suite_id: u8,
    target: String,
    value: String,
    data_hex: String,
    valid_until: u64,
    expected_digest: String,
    ecdsa_owner: String,
    pq_pk_hex: String,
    expected_key_id: String,
}

#[test]
fn generate_and_verify_1000_cross_language_vectors() {
    let suites = [
        SuiteId::EcdsaK1,
        SuiteId::Mldsa44,
        SuiteId::Mldsa65,
        SuiteId::Mldsa87,
        SuiteId::HybridMldsa44,
        SuiteId::HybridMldsa65,
        SuiteId::HybridMldsa87,
    ];
    let mut vecs = Vec::with_capacity(1000);
    for i in 0..1000usize {
        let suite = suites[i % suites.len()];
        let chain_id = if i % 2 == 0 { 1 } else { 31337 + (i as u64) };
        let account = Address::repeat_byte(((i * 7 + 1) & 0xff) as u8);
        let nonce = (i as u64) * 3;
        let epoch = (i as u32 % 10) + 1;
        let target = Address::repeat_byte(((i * 13 + 5) & 0xff) as u8);
        let value = U256::from((i as u64) * 1_000_000_000_000u64);
        let data = vec![(i & 0xff) as u8; (i % 64) + 1];
        let valid_until = if i % 3 == 0 { 0 } else { 1_800_000_000 + i as u64 };
        let dig = signing_digest(
            chain_id,
            account,
            nonce,
            epoch,
            suite,
            target,
            value,
            &data,
            valid_until,
        );
        let ecdsa_owner = if suite.has_ecdsa() {
            Address::repeat_byte(((i + 3) & 0xff) as u8)
        } else {
            Address::ZERO
        };
        let pq_pk = if suite == SuiteId::EcdsaK1 {
            vec![]
        } else {
            vec![(i & 0xff) as u8; 32 + (i % 32)]
        };
        let key_id = compute_key_id(suite, ecdsa_owner, &pq_pk);

        vecs.push(CrossLangVector {
            chain_id,
            account: format!("{account:#x}"),
            nonce,
            key_epoch: epoch,
            suite_id: suite as u8,
            target: format!("{target:#x}"),
            value: value.to_string(),
            data_hex: format!("0x{}", hex::encode(&data)),
            valid_until,
            expected_digest: format!("{dig:#x}"),
            ecdsa_owner: format!("{ecdsa_owner:#x}"),
            pq_pk_hex: format!("0x{}", hex::encode(&pq_pk)),
            expected_key_id: format!("{key_id:#x}"),
        });
    }

    let out_path = Path::new("../../vectors/cross_lang_1000.json");
    if let Some(p) = out_path.parent() {
        std::fs::create_dir_all(p).unwrap();
    }
    std::fs::write(out_path, serde_json::to_string_pretty(&vecs).unwrap()).unwrap();

    // Verify all 1,000 re-parse identically
    let loaded: Vec<CrossLangVector> =
        serde_json::from_str(&std::fs::read_to_string(out_path).unwrap()).unwrap();
    assert_eq!(loaded.len(), 1000);
    for v in &loaded {
        let suite = SuiteId::from_u8(v.suite_id).unwrap();
        let acct: Address = v.account.parse().unwrap();
        let tgt: Address = v.target.parse().unwrap();
        let val: U256 = v.value.parse().unwrap();
        let data = hex::decode(v.data_hex.strip_prefix("0x").unwrap()).unwrap();
        let dig = signing_digest(
            v.chain_id,
            acct,
            v.nonce,
            v.key_epoch,
            suite,
            tgt,
            val,
            &data,
            v.valid_until,
        );
        let exp: B256 = v.expected_digest.parse().unwrap();
        assert_eq!(dig, exp);
    }
}
