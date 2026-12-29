// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Measure ABI 2 handle operations in a single-threaded release process.
//! TSV times are totals over all repetitions (nanoseconds). Signed runtime setup,
//! fixture signing and stale-handle checks are outside the measured intervals.
//! Compare identical copies of this example in separate release builds.
//! The sparse case places one child in the last slot behind unrelated keys.
use q_periapt_backends::{MlDsa65, ML_DSA_65_SIG_LEN};
use q_periapt_ffi_abi2 as abi;
use q_periapt_policy::policy_signature_message;
use q_periapt_sig::Signer;
use std::{hint::black_box, time::Instant};

const POLICY: &[u8] = b"schema_version = 1\npolicy_version = 2\nmin_nist_level = 3\ndefault_profile = \"ContextBound\"\nallowed_kems = [\"ML-KEM-768\", \"X25519\"]\nallowed_sigs = [\"ML-DSA-65\"]\ndeprecated = []\n";
const READS: usize = 2048;

fn input(bytes: &[u8]) -> abi::QPeriaptInput {
    abi::QPeriaptInput {
        data: bytes.as_ptr(),
        len: bytes.len(),
    }
}

fn runtime(signature: &[u8], root: &[u8]) -> u64 {
    let options = abi::QPeriaptRuntimeOptions {
        struct_size: size_of::<abi::QPeriaptRuntimeOptions>() as u32,
        extension_version: abi::Q_PERIAPT_SDK_EXTENSION_VERSION,
        policy: input(POLICY),
        signature: input(signature),
        trust_root: input(root),
        previous_state: input(&[]),
        max_live_keys: abi::Q_PERIAPT_SDK_MAX_HANDLES as u32,
        max_in_flight: 1,
    };
    let mut handle = 0;
    // SAFETY: All input slices and options are live and disjoint from the output.
    let status = unsafe { abi::q_periapt_sdk_runtime_new(&options, &mut handle) };
    assert_eq!(status, abi::Q_PERIAPT_OK);
    assert_ne!(handle, 0);
    handle
}

fn generate(parent: u64, keys: &mut [u64]) {
    for key in keys {
        // SAFETY: Each output is a writable u64 for the duration of the call.
        let status = unsafe { abi::q_periapt_sdk_key_generate(parent, key) };
        assert_eq!(status, abi::Q_PERIAPT_OK);
        assert_ne!(*key, 0);
    }
}

fn read_public(handle: u64, bytes: &mut [u8; abi::Q_PERIAPT_SDK_PUBLIC_KEY_LEN]) {
    let out = abi::QPeriaptOutput {
        data: bytes.as_mut_ptr(),
        len: bytes.len(),
    };
    // SAFETY: The output is an exclusive, writable, exact-size public key buffer.
    let status = unsafe { abi::q_periapt_sdk_key_public(handle, out) };
    assert_eq!(status, abi::Q_PERIAPT_OK);
}

fn main() {
    let (sk, root) = MlDsa65::generate([42; 32]);
    let mut signature = [0; ML_DSA_65_SIG_LEN];
    MlDsa65
        .sign(
            &sk,
            &policy_signature_message(POLICY),
            &[0; 32],
            &mut signature,
        )
        .expect("fixture signing");
    let warm = runtime(&signature, &root);
    let mut one = [0];
    generate(warm, &mut one);
    read_public(one[0], &mut [0; abi::Q_PERIAPT_SDK_PUBLIC_KEY_LEN]);
    assert_eq!(abi::q_periapt_sdk_close(warm), abi::Q_PERIAPT_OK);
    println!(
        "layout\tchildren\trepeats\tgenerate_ns\tparent_close_ns\tchild_close_ns\tpublic_reads\tpublic_ns"
    );
    for n in [0, 1, 2, 16, 128, 512, 1023] {
        let repeats = if n <= 2 { 16 } else { 1 };
        let (mut generate_ns, mut parent_ns, mut child_ns, mut reads, mut public_ns) =
            (0, 0, 0, 0, 0);
        let mut keys = vec![0; n];
        for _ in 0..repeats {
            let parent = runtime(&signature, &root);
            let start = Instant::now();
            generate(parent, &mut keys);
            generate_ns += if n == 0 {
                0
            } else {
                start.elapsed().as_nanos()
            };

            let start = Instant::now();
            let status = abi::q_periapt_sdk_close(parent);
            parent_ns += start.elapsed().as_nanos();
            assert_eq!(status, abi::Q_PERIAPT_OK);
            assert_eq!(abi::q_periapt_sdk_close(parent), abi::Q_PERIAPT_ERR_CLOSED);
            for &key in &keys {
                assert_eq!(abi::q_periapt_sdk_close(key), abi::Q_PERIAPT_ERR_CLOSED);
            }

            // Rebuild the same occupancy to time individual closes in creation order.
            let parent = runtime(&signature, &root);
            generate(parent, &mut keys);
            if matches!(n, 1 | 128 | 1023) {
                let last = *keys.last().expect("nonempty read case");
                let mut expected = [0; abi::Q_PERIAPT_SDK_PUBLIC_KEY_LEN];
                let mut bytes = [0; abi::Q_PERIAPT_SDK_PUBLIC_KEY_LEN];
                read_public(last, &mut expected);
                let start = Instant::now();
                for _ in 0..READS {
                    read_public(black_box(last), &mut bytes);
                    black_box(&bytes);
                }
                let elapsed = start.elapsed().as_nanos();
                assert_eq!(bytes, expected);
                reads += READS;
                public_ns += elapsed;
            }
            let start = Instant::now();
            for &key in &keys {
                assert_eq!(abi::q_periapt_sdk_close(key), abi::Q_PERIAPT_OK);
            }
            child_ns += if n == 0 {
                0
            } else {
                start.elapsed().as_nanos()
            };
            assert_eq!(abi::q_periapt_sdk_close(parent), abi::Q_PERIAPT_OK);
        }
        println!(
            "dense\t{n}\t{repeats}\t{generate_ns}\t{parent_ns}\t{child_ns}\t{reads}\t{public_ns}"
        );
    }

    let mut parent = runtime(&signature, &root);
    let other = runtime(&signature, &root);
    let mut fillers = vec![0; abi::Q_PERIAPT_SDK_MAX_HANDLES - 3];
    generate(other, &mut fillers);
    let mut sparse_ns = 0;
    for iteration in 0..16 {
        if iteration != 0 {
            parent = runtime(&signature, &root);
        }
        generate(parent, &mut one);
        let start = Instant::now();
        let status = abi::q_periapt_sdk_close(parent);
        sparse_ns += start.elapsed().as_nanos();
        assert_eq!(status, abi::Q_PERIAPT_OK);
        assert_eq!(abi::q_periapt_sdk_close(one[0]), abi::Q_PERIAPT_ERR_CLOSED);
    }
    for handle in fillers {
        assert_eq!(abi::q_periapt_sdk_close(handle), abi::Q_PERIAPT_OK);
    }
    assert_eq!(abi::q_periapt_sdk_close(other), abi::Q_PERIAPT_OK);
    println!("sparse\t1\t16\t0\t{sparse_ns}\t0\t0\t0");

    for (layout, n) in [("refill", 128), ("refill", 1023), ("mixed", 1023)] {
        reuse_reads(&signature, &root, layout, n);
    }
    churn_reads(&signature, &root);
}

fn churn_reads(signature: &[u8], root: &[u8]) {
    const CHURN_READS: usize = 8192;
    let parent = runtime(signature, root);
    let mut temporary = 0;
    generate(parent, std::slice::from_mut(&mut temporary));
    assert_eq!(abi::q_periapt_sdk_close(temporary), abi::Q_PERIAPT_OK);

    let mut keys = [0; 1023];
    generate(parent, &mut keys);
    let tail = *keys.last().expect("tail");
    let mut expected = [0; abi::Q_PERIAPT_SDK_PUBLIC_KEY_LEN];
    read_public(tail, &mut expected);

    let first = keys.first_mut().expect("first");
    let stale = *first;
    for _ in 0..1024 {
        assert_eq!(abi::q_periapt_sdk_close(*first), abi::Q_PERIAPT_OK);
        generate(parent, std::slice::from_mut(first));
    }
    assert_eq!(abi::q_periapt_sdk_close(stale), abi::Q_PERIAPT_ERR_CLOSED);

    let mut actual = [0xff; abi::Q_PERIAPT_SDK_PUBLIC_KEY_LEN];
    let start = Instant::now();
    for _ in 0..CHURN_READS {
        read_public(black_box(tail), &mut actual);
        black_box(&actual);
    }
    let public_ns = start.elapsed().as_nanos();
    assert_eq!(actual, expected);

    for &key in &keys {
        assert_eq!(abi::q_periapt_sdk_close(key), abi::Q_PERIAPT_OK);
    }
    assert_eq!(abi::q_periapt_sdk_close(parent), abi::Q_PERIAPT_OK);
    println!("churn\t1023\t1\t0\t0\t0\t{CHURN_READS}\t{public_ns}");
}

fn reuse_reads(signature: &[u8], root: &[u8], layout: &str, n: usize) {
    const REUSE_READS: usize = 8192;
    let parent = runtime(signature, root);
    let mut keys = vec![0; n];
    generate(parent, &mut keys);

    // Keep the tail occupied and open all interior holes before refilling.
    let mixed = layout == "mixed";
    let first = if mixed { 1 } else { n - 2 };
    let interior = keys.iter_mut().take(n - 1);
    let holes: Vec<_> = interior.skip(first).step_by(2).collect();
    for slot in &holes {
        assert_eq!(abi::q_periapt_sdk_close(**slot), abi::Q_PERIAPT_OK);
    }
    let mut fresh = vec![0; holes.len()];
    generate(parent, &mut fresh);
    for (slot, key) in holes.into_iter().zip(fresh) {
        assert_eq!(abi::q_periapt_sdk_close(*slot), abi::Q_PERIAPT_ERR_CLOSED);
        *slot = key;
    }

    let order: Vec<_> = if mixed {
        // 257 is coprime to 1023: each cycle visits every live key.
        (0..n)
            .map(|i| *keys.get(i * 257 % n).expect("permuted key"))
            .collect()
    } else {
        vec![*keys.get(n - 2).expect("penultimate key")]
    };
    let mut expected = vec![[0; abi::Q_PERIAPT_SDK_PUBLIC_KEY_LEN]; order.len()];
    for (&key, bytes) in order.iter().zip(&mut expected) {
        read_public(key, bytes);
    }
    let mut actual = vec![[0xff; abi::Q_PERIAPT_SDK_PUBLIC_KEY_LEN]; order.len()];
    let reads = order.iter().enumerate().cycle().take(REUSE_READS);
    let start = Instant::now();
    for (i, &key) in reads {
        let bytes = actual.get_mut(i).expect("one buffer per key");
        read_public(black_box(key), bytes);
        black_box(bytes);
    }
    let public_ns = start.elapsed().as_nanos();
    assert_eq!(actual, expected);

    for key in keys {
        assert_eq!(abi::q_periapt_sdk_close(key), abi::Q_PERIAPT_OK);
    }
    assert_eq!(abi::q_periapt_sdk_close(parent), abi::Q_PERIAPT_OK);
    println!("{layout}\t{n}\t1\t0\t0\t0\t{REUSE_READS}\t{public_ns}");
}
