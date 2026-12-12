#![no_main]
use libfuzzer_sys::fuzz_target;
use pqs_codec::AuthBlob;

fuzz_target!(|data: &[u8]| {
    if let Ok(decoded) = AuthBlob::decode(data) {
        let reencoded = decoded.encode().expect("decoded AuthBlob must re-encode");
        assert_eq!(reencoded.as_slice(), data);
    }
});
