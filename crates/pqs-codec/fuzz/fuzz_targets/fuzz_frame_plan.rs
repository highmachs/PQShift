#![no_main]
use libfuzzer_sys::fuzz_target;
use pqs_codec::{FrameMode, FrameSpec, FrameTxPlan, FrameVerifierKind};
use alloy::primitives::Address;

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    let verifier_kind = match data[0] % 3 {
        0 => Some(FrameVerifierKind::Boolean8355),
        1 => Some(FrameVerifierKind::RevertingInlined),
        _ => Some(FrameVerifierKind::RevertingEcdsa),
    };
    let mode = match data[1] % 3 {
        0 => FrameMode::Default,
        1 => FrameMode::Verify,
        _ => FrameMode::Sender,
    };
    let plan = FrameTxPlan {
        chain_id: u64::from(data[2]),
        nonce_keys: vec![0],
        nonce: u64::from(data[3]),
        sender: Address::ZERO,
        frames: vec![FrameSpec {
            mode,
            target: Address::repeat_byte(0x11),
            gas_limit: 200_000,
            data: data[4..].to_vec(),
            verifier_kind,
        }],
        max_priority_fee_per_gas: 1,
        max_fee_per_gas: 10,
        blob_versioned_hashes: vec![],
        value_transfers: 0,
    };
    let _ = plan.price_gas();
});
