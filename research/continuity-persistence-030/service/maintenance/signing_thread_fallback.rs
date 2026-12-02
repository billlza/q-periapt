// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Test-only recovery observation for the registered native signing experiment.
use super::*;
use std::path::PathBuf;
use std::time::{Duration, Instant};

#[test]
fn denied_worker_preserves_the_original_reserved_signature() {
    let dir =
        PathBuf::from(std::env::var_os("QPERIAPT_SIGNING_LIMIT_CASE").expect("test directory"));
    let signer = Material::generate().expect("exercise signer");
    let message =
        signed_message(Purpose::RekeyOffer, b"original application rekey").expect("bound message");
    let coins = ZeroizingBytes::from_bytes([17; ML_DSA_65_SIGN_RAND_LEN]);
    let pq = signer
        .pq
        .sign_ctx(&message, SIGNATURE_CONTEXT, &coins)
        .expect("original ML-DSA");
    let ec: Signature = signer.classic.try_sign(&message).expect("original ECDSA");
    let expected = [pq.as_slice(), &ec.normalize_s().to_bytes()].concat();
    std::fs::write(dir.join("ready"), b"ready").expect("test start");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !dir.join("restricted").is_file() {
        assert!(
            Instant::now() < deadline,
            "parent did not set the child resource limit"
        );
        std::thread::sleep(Duration::from_millis(5));
    }
    let unavailable = std::thread::Builder::new()
        .spawn(|| ())
        .expect_err("kernel must refuse a worker");
    assert_eq!(unavailable.kind(), std::io::ErrorKind::WouldBlock);
    let actual = signer
        .sign_message(&message, &coins)
        .expect("sequential fallback");
    assert_eq!(actual, expected);
    signer
        .public
        .verify(Purpose::RekeyOffer, b"original application rekey", &actual)
        .expect("two original signatures");
    std::fs::write(dir.join("complete"), b"both components verified").expect("test completion");
}
