// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Signed-policy verification and SDK operation cost. No key material is logged.
use q_periapt_backends::{MlDsa65, MlKem768, ML_DSA_65_SIG_LEN};
use q_periapt_policy::policy_signature_message;
use q_periapt_sdk::{Limits, Runtime};
use q_periapt_sig::Signer;
use std::{hint::black_box, time::Instant};

const POLICY: &[u8] = b"schema_version = 1\npolicy_version = 2\nmin_nist_level = 3\ndefault_profile = \"ContextBound\"\nallowed_kems = [\"ML-KEM-768\", \"X25519\"]\nallowed_sigs = [\"ML-DSA-65\"]\ndeprecated = []\n";
const N: usize = 32;
const WINDOWS: [usize; 2] = [N, 32 * N];

#[inline(never)]
fn signed_fixture() -> (Vec<u8>, Vec<u8>) {
    let (sk, vk) = MlDsa65::generate(black_box([42; 32]));
    let mut signature = vec![0; ML_DSA_65_SIG_LEN];
    MlDsa65
        .sign(&sk, &policy_signature_message(POLICY), &[0; 32], &mut signature)
        .expect("fixture signature");
    (signature, vk.to_vec())
}

// Separate immediate and sustained costs without intervening warmup or I/O.
#[inline(never)]
fn measure<T>(make: impl Fn(usize) -> T, marks: &mut usize) -> [u128; 2] {
    WINDOWS.map(|n| {
        let start = Instant::now();
        for i in 0..n {
            {
                let key = make(i % N);
                black_box(&key);
            } // Include destruction before counting each completed operation.
            *marks += black_box(1usize);
        }
        start.elapsed().as_nanos()
    })
}

fn main() {
    // Public deterministic corpus, identical order in every prepare phase.
    let mut seeds = [[0u8; 64]; N];
    for (i, seed) in (1u8..).zip(&mut seeds) {
        seed[..32].fill(i);
        seed[32..].fill(!i);
    }

    let mut marks = 0;
    let mut prep = || {
        measure(
            |i| MlKem768::prepare(black_box(&seeds[i])).expect("prepare"),
            &mut marks,
        )
    };

    let before = prep();
    let control = prep();
    let (signature, root) = signed_fixture();
    let signed = prep();

    let verify = || {
        Runtime::from_signed_policy(
            black_box(POLICY),
            black_box(signature.as_slice()),
            black_box(root.as_slice()),
            None,
            Limits::default(),
        )
        .expect("verify policy")
    };

    let rt = verify();
    black_box(&rt);
    let once = prep();
    for _ in 0..64 {
        let extra = verify();
        black_box(&extra);
    }
    let many = prep();

    // Keep fresh-entropy SDK generation out of all prepare comparisons.
    let full = measure(
        |_| black_box(&rt).generate_key().expect("recipient"),
        &mut marks,
    );

    let rows = [
        ("prep_pre", before),
        ("prep_ctl", control),
        ("prep_sig", signed),
        ("prep_v01", once),
        ("prep_v65", many),
        ("sdk_full", full),
    ];
    assert_eq!(marks, rows.len() * WINDOWS.iter().sum::<usize>());

    println!("phase,window,calls,total_ns");
    let mut total = 0u128;
    for (name, times) in rows {
        for ((window, n), ns) in ["first", "later"].into_iter().zip(WINDOWS).zip(times) {
            assert_ne!(ns, 0);
            total += ns;
            println!("{name},{window},{n:04},{ns:020}");
        }
    }
    println!("complete,total,{marks:04},{total:020}");
}
