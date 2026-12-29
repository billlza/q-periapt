// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Temporary ABI 2 measurement. Times are totals in nanoseconds.
//! Fixture signing and option construction are outside measured intervals.
use q_periapt_backends::{MlDsa65, ML_DSA_65_SIG_LEN};
use q_periapt_ffi_abi2 as abi;
use q_periapt_policy::policy_signature_message;
use q_periapt_sig::Signer;
use std::{hint::black_box, mem::size_of, time::Instant};

const POLICY: &[u8] = b"schema_version = 1\npolicy_version = 2\nmin_nist_level = 3\ndefault_profile = \"ContextBound\"\nallowed_kems = [\"ML-KEM-768\", \"X25519\"]\nallowed_sigs = [\"ML-DSA-65\"]\ndeprecated = []\n";
const PAIRS: usize = 128;

struct Fixture {
    signature: Vec<u8>,
    root: Vec<u8>,
}

fn fixture(seed: u8) -> Fixture {
    let (sk, root) = MlDsa65::generate([seed; 32]);
    let mut signature = vec![0; ML_DSA_65_SIG_LEN];
    MlDsa65
        .sign(
            &sk,
            &policy_signature_message(POLICY),
            &[0; 32],
            &mut signature,
        )
        .expect("fixture signing");
    Fixture {
        signature,
        root: root.to_vec(),
    }
}

fn input(bytes: &[u8]) -> abi::QPeriaptInput {
    abi::QPeriaptInput {
        data: bytes.as_ptr(),
        len: bytes.len(),
    }
}

fn measure(label: &str, pairs: usize, fixtures: [&Fixture; 2]) {
    let options = fixtures.map(|f| abi::QPeriaptRuntimeOptions {
        struct_size: size_of::<abi::QPeriaptRuntimeOptions>() as u32,
        extension_version: abi::Q_PERIAPT_SDK_EXTENSION_VERSION,
        policy: input(POLICY),
        signature: input(&f.signature),
        trust_root: input(&f.root),
        previous_state: input(&[]),
        max_live_keys: 2,
        max_in_flight: 2,
    });
    let (mut new_ns, mut close_ns) = (0_u128, 0_u128);
    for i in 0..pairs {
        let config = black_box(&options[i % 2]);
        let mut handle = 0;
        let start = Instant::now();
        // SAFETY: Options and fixture bytes are live, immutable and disjoint
        // from the exclusive writable handle throughout the call.
        let status = unsafe { abi::q_periapt_sdk_runtime_new(config, &mut handle) };
        new_ns += start.elapsed().as_nanos();
        assert_eq!(status, abi::Q_PERIAPT_OK);
        assert_ne!(handle, 0);

        let start = Instant::now();
        let status = abi::q_periapt_sdk_close(handle);
        close_ns += start.elapsed().as_nanos();
        assert_eq!(status, abi::Q_PERIAPT_OK);
    }
    println!("{label}\t{pairs}\t{new_ns}\t{close_ns}");
}

fn main() {
    let a = fixture(42);
    let b = fixture(43);
    assert_ne!(a.root, b.root);
    println!("case\tpairs\tnew_total_ns\tclose_total_ns");
    measure("cold_first", 1, [&a, &a]);
    measure("recurring", PAIRS, [&a, &a]);
    // A was last used. Starting with B forces every alternating lookup to miss.
    measure("alternating", PAIRS, [&b, &a]);
}
