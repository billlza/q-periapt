// SPDX-License-Identifier: Apache-2.0 OR MIT
// Isolated differential qualification. All fixed inputs and output signatures are public fixtures.
use super::*;
use std::io::Write;
use std::sync::Barrier;

fn bytes(text: &str) -> Vec<u8> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty());
    pairs
        .iter()
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).expect("ASCII"), 16).expect("hex"))
        .collect()
}

#[test]
fn simultaneous_cold_signers_match_rfc6979() {
    // RFC 6979 A.2.5, NIST P-256 and SHA-256.
    let secret = bytes("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721");
    let expected = bytes(concat!(
        "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
        "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
    ));
    let start = Barrier::new(4);
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                start.wait();
                let key = SigningKey::from_slice(&secret).expect("RFC key");
                let signature: Signature = key.try_sign(b"sample").expect("RFC signature");
                assert_eq!(signature.to_bytes().as_slice(), expected);
                key.verifying_key()
                    .verify(b"sample", &signature)
                    .expect("RFC verification");
            });
        }
    });
}

#[test]
fn identical_original_hybrid_wires() {
    let path = std::env::var_os("QP_BASEPOINT_CORPUS").expect("public corpus destination");
    let mut out = std::io::BufWriter::new(std::fs::File::create_new(path).expect("fresh corpus"));
    for index in 1_u8..=4 {
        let key = Material::from_seed(
            ZeroizingBytes::from_bytes([index; 32]),
            SigningKey::from_slice(&[index + 8; 32]).expect("fixture scalar"),
        )
        .expect("fixture signing owner");
        let public = key.public.encode();
        let verifier = PublicKey::decode(&public).expect("original verifier");
        out.write_all(&public).expect("public key");
        for (purpose, other) in [
            (Purpose::AnchorRequest, Purpose::AnchorReply),
            (Purpose::AnchorReply, Purpose::AnchorRequest),
        ] {
            for (n, len) in [0, 1, 31, 32, 135, 136, 241, 1024].into_iter().enumerate() {
                let mut body = vec![index; len];
                body.extend_from_slice(&(len as u32).to_be_bytes());
                let coins = ZeroizingBytes::from_bytes([index + n as u8; ML_DSA_65_SIGN_RAND_LEN]);
                let sig = key
                    .sign_with(purpose, &body, &coins)
                    .expect("original components");
                let wire = envelope(&body, &sig).expect("original wire");
                let (decoded, received) = open_envelope(&wire).expect("decode envelope");
                verifier
                    .verify(purpose, decoded, received)
                    .expect("verify both components");
                assert!(verifier.verify(other, decoded, received).is_err());
                for offset in [0, ML_DSA_65_SIG_LEN] {
                    let mut changed = sig.clone();
                    *changed.get_mut(offset).expect("component offset") ^= 1;
                    assert!(verifier.verify(purpose, decoded, &changed).is_err());
                }
                out.write_all(&u32::try_from(wire.len()).expect("width").to_be_bytes())
                    .expect("wire length");
                out.write_all(&wire).expect("public signed wire");
            }
        }
    }
    out.flush().expect("complete public corpus");
}
