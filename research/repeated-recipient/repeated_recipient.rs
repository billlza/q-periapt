// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Release example for the Q-Periapt SDK version comparison. No key material is logged.
#![forbid(unsafe_code)]
use q_periapt_backends::{ml_kem_active_implementation_id, MlDsa65, ML_DSA_65_SIG_LEN};
use q_periapt_policy::policy_signature_message;
use q_periapt_sdk::{Ciphertext, HybridKey, Limits, PublicKey, Runtime};
use q_periapt_sig::Signer;
use std::{hint::black_box, time::Instant};

const CTX: &[u8] = b"q-periapt-sdk-version-comparison";
const POLICY: &[u8] = b"schema_version = 1\npolicy_version = 2\nmin_nist_level = 3\ndefault_profile = \"ContextBound\"\nallowed_kems = [\"ML-KEM-768\", \"X25519\"]\nallowed_sigs = [\"ML-DSA-65\"]\ndeprecated = []\n";

// Only the signed fixture uses fixed input, as in provider-comparison/release.rs.in.
fn signed_fixture() -> (Vec<u8>, Vec<u8>) {
    let (sk, vk) = MlDsa65::generate([42; 32]);
    let mut signature = vec![0; ML_DSA_65_SIG_LEN];
    MlDsa65
        .sign(&sk, &policy_signature_message(POLICY), &[0; 32], &mut signature)
        .expect("fixture signature");
    (signature, vk.to_vec())
}

fn round_trip(rt: &Runtime, key: &HybridKey) {
    let pk = black_box(key.public_key().expect("public").to_bytes());
    let peer = PublicKey::from_bytes(&pk).expect("decode key");
    let result = rt.encapsulate(&peer, CTX).expect("encapsulate");
    let wire = black_box(result.ciphertext.to_bytes());
    let ct = Ciphertext::from_bytes(&wire).expect("decode ciphertext");
    let opened = key.decapsulate(&ct, CTX).expect("decapsulate");
    let left = result.secret.export_for_protocol().expect("sender export");
    let right = opened.export_for_protocol().expect("recipient export");
    assert!(left.as_bytes() == right.as_bytes(), "round trip");
}

// Include recipient decoding once per round-trip batch, and ciphertext
// encoding, decoding, decapsulation and agreement for every message.
fn send_batch(n: usize, owner: Option<&HybridKey>, send: impl Fn() -> q_periapt_sdk::Encapsulation) {
    for _ in 0..n {
        let sent = black_box(send());
        if let Some(key) = owner {
            let wire = black_box(sent.ciphertext.to_bytes());
            let ct = Ciphertext::from_bytes(&wire).expect("wire");
            let opened = key.decapsulate(&ct, CTX).expect("open");
            let a = sent.secret.export_for_protocol().expect("sender");
            let b = opened.export_for_protocol().expect("recipient");
            assert!(a.as_bytes() == b.as_bytes(), "batch agreement");
        }
    }
}

include!("sdkbench_batch.inc");

fn measure(name: &str, repeats: usize, uses: usize, mut run: impl FnMut()) {
    run();
    let start = Instant::now();
    for _ in 0..repeats {
        run();
    }
    let elapsed = start.elapsed().as_nanos();
    println!("{name},{repeats},{uses},{elapsed}");
}

fn main() {
    let (signature, root) = signed_fixture();
    let runtime = || {
        Runtime::from_signed_policy(POLICY, &signature, &root, None, Limits::default())
            .expect("verify policy")
    };
    let rt = runtime();
    let key = rt.generate_key().expect("recipient");
    let pk = key.public_key().expect("public");
    println!("provider,{}", ml_kem_active_implementation_id());
    round_trip(&rt, &key);
    let mut pool = Vec::with_capacity(32);
    for _ in 0..32 {
        let result = rt.encapsulate(pk, CTX).expect("direct input");
        let opened = key.decapsulate(&result.ciphertext, CTX).expect("input check");
        assert!(result.secret.export_for_protocol().expect("sender").as_bytes()
            == opened.export_for_protocol().expect("receiver").as_bytes());
        pool.push(result.ciphertext);
    }
    let profile = std::env::args().nth(1).expect("benchmark profile");
    println!("profile,{profile}");
    for n in [1, 2, 3] {
        batch::<true>(&profile, &rt, pk, n, Some(&key));
    }
    measure("keygen", 64, 1, || {
        drop(black_box(rt.generate_key().expect("keygen")));
    });
    measure("encap", 64, 1, || {
        drop(black_box(rt.encapsulate(pk, CTX).expect("encapsulation")));
    });
    let mut index = 0;
    measure("decap", 64, 1, || {
        let ct = &pool[index % pool.len()];
        index += 1;
        drop(black_box(key.decapsulate(ct, CTX).expect("decapsulation")));
    });
    measure("reuse", 32, 1, || round_trip(&rt, &key));
    measure("fresh", 16, 1, || {
        let fresh = runtime();
        let owner = fresh.generate_key().expect("fresh key");
        round_trip(&fresh, &owner);
    });
    for n in [1, 2, 3, 4, 5, 6, 7, 8, 32, 128] {
        measure(&format!("batch_{n}"), (128 / n).max(2), n, || {
            batch::<false>(&profile, &rt, pk, n, None);
        });
    }
    for n in [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 12, 16, 24, 32] {
        measure(&format!("cycle_{n}"), (128 / n).max(4), n, || {
            let wire = black_box(pk.to_bytes());
            let peer = PublicKey::from_bytes(&wire).expect("decode batch peer");
            batch::<false>(&profile, &rt, &peer, n, Some(&key));
        });
    }
}
