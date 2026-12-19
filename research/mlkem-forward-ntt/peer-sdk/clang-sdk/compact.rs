//! Public-API receipt for the actual release executable. Only fixture policy material is fixed.
#![forbid(unsafe_code)]
use q_periapt_backends::{ml_kem_active_implementation_id, MlDsa65, ML_DSA_65_SIG_LEN};
use q_periapt_policy::policy_signature_message;
use q_periapt_sdk::{
    Limits, Runtime,
    X25519Precomputation::{Compact, Full},
};
use q_periapt_sig::Signer;

fn main() {
    let p = b"schema_version = 1\npolicy_version = 2\nmin_nist_level = 3\ndefault_profile = \"ContextBound\"\nallowed_kems = [\"ML-KEM-768\", \"X25519\"]\nallowed_sigs = [\"ML-DSA-65\"]\ndeprecated = []\n";
    let (sk, vk) = MlDsa65::generate([42; 32]);
    let mut sig = vec![0; ML_DSA_65_SIG_LEN];
    MlDsa65
        .sign(&sk, &policy_signature_message(p), &[0; 32], &mut sig)
        .expect("fixture policy");
    let rt = Runtime::from_signed_policy(p, &sig, &vk, None, Limits::default()).expect("policy");
    let name = ml_kem_active_implementation_id();
    use q_periapt_sdk::PublicKey;
    use std::{
        hint::black_box,
        io::{self, BufRead, Write},
        time::Instant,
    };
    assert_eq!(name, "mlkem-native-2.1.0/aarch64-native-arith+fips202-v8a-scalar+qp-768-one-shot");
    let owner = rt.generate_key().expect("recipient");
    let mine = owner.public_key().expect("my key");
    let param = std::env::args().nth(1).expect("key or --generate");
    if param == "--generate" {
        io::stdout()
            .write_all(&mine.to_bytes())
            .expect("write test public key");
        return;
    }
    let context = b"app/encapsulation/v1";
    let mut check = rt.prepare_peer(mine).expect("test peer");
    assert!(check.precompute_x25519_with(Compact).unwrap());
    for _ in 0..16 {
        for cap in [
            rt.encapsulate(mine, context).unwrap(),
            check.encapsulate(context).unwrap(),
        ] {
            let received = owner.decapsulate(&cap.ciphertext, context).unwrap();
            assert!(
                cap.secret.export_for_protocol().unwrap().as_bytes()
                    == received.export_for_protocol().unwrap().as_bytes()
            );
        }
    }
    let pk = PublicKey::from_bytes(&std::fs::read(param).unwrap()).unwrap();
    let mut peer = rt.prepare_peer(&pk).unwrap();
    assert!(peer.precompute_x25519_with(Compact).unwrap());
    let mut full = rt.prepare_peer(&pk).unwrap();
    assert!(full.precompute_x25519_with(Full).unwrap());
    println!("READY {name} 32");
    io::stdout().flush().unwrap();
    for line in io::stdin().lock().lines() {
        let cmd = line.unwrap();
        let count: u32 = match cmd.as_str() {
            "Direct" | "Compact" | "Full" | "Batch32" => 32,
            "Batch8" => 8,
            _ => unreachable!(),
        };
        let start = Instant::now();
        match cmd.as_str() {
            "Direct" => {
                for _ in 0..count {
                    drop(black_box(
                        rt.encapsulate(black_box(&pk), black_box(context)).unwrap(),
                    ));
                }
            }
            "Compact" => {
                for _ in 0..count {
                    drop(black_box(
                        black_box(&peer).encapsulate(black_box(context)).unwrap(),
                    ));
                }
            }
            "Full" => {
                for _ in 0..count {
                    drop(black_box(
                        black_box(&full).encapsulate(black_box(context)).unwrap(),
                    ));
                }
            }
            _ => {
                let mut scoped = rt.prepare_peer(black_box(&pk)).unwrap();
                assert!(scoped.precompute_x25519_with(Compact).unwrap());
                for _ in 0..count {
                    drop(black_box(
                        black_box(&scoped).encapsulate(black_box(context)).unwrap(),
                    ));
                }
                drop(scoped);
            }
        }
        let elapsed = start.elapsed().as_nanos();
        println!("{cmd} {count} {elapsed}");
        io::stdout().flush().unwrap();
    }
}
