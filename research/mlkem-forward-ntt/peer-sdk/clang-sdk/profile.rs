//! Public-API receipt for the actual release executable. Only fixture policy material is fixed.
#![forbid(unsafe_code)]
use q_periapt_backends::{ml_kem_active_implementation_id, MlDsa65, ML_DSA_65_SIG_LEN};
use q_periapt_policy::policy_signature_message;
use q_periapt_sdk::{Limits, Runtime};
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
    let id = if cfg!(feature = "aarch64-one-shot") {
        "mlkem-native-2.1.0/aarch64-native-arith+fips202-v8a-scalar+qp-768-one-shot"
    } else {
        "mlkem-native-2.1.0/aarch64-native-arith+fips202-v8a-scalar"
    };
    assert_eq!(name, id);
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
    use q_periapt_backends::MlKem768;
    use q_periapt_core::Kem;
    use zeroize::Zeroizing;
    for _ in 0..32 {
        let cap = rt.encapsulate(mine, context).unwrap();
        let received = owner.decapsulate(&cap.ciphertext, context).unwrap();
        assert!(
            cap.secret.export_for_protocol().unwrap().as_bytes()
                == received.export_for_protocol().unwrap().as_bytes()
        );
    }
    let key = PublicKey::from_bytes(&std::fs::read(param).unwrap()).unwrap();
    let raw = key.to_bytes();
    println!("READY {name} 32");
    io::stdout().flush().unwrap();
    for line in io::stdin().lock().lines() {
        let cmd = line.unwrap();
        let count: u32 = if cmd == "KEM" { 128 } else { 32 };
        let start = Instant::now();
        match cmd.as_str() {
            "Direct" => {
                for _ in 0..count {
                    drop(black_box(
                        rt.encapsulate(black_box(&key), black_box(context)).unwrap(),
                    ));
                }
            }
            "KEM" => {
                for _ in 0..count {
                    let mut coins = Zeroizing::new([0u8; 32]);
                    getrandom::fill(&mut *coins).unwrap();
                    let mut ct = [0u8; 1088];
                    let mut ss = Zeroizing::new([0u8; 32]);
                    MlKem768
                        .encapsulate(black_box(&raw[..1184]), &*coins, &mut ct, &mut *ss)
                        .unwrap();
                    black_box((&ct, &ss));
                }
            }
            _ => unreachable!(),
        }
        let elapsed = start.elapsed().as_nanos();
        println!("{cmd} {count} {elapsed}");
        io::stdout().flush().unwrap();
    }
}
