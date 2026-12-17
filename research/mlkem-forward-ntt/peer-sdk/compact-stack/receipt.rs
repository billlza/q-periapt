//! Public-API receipt for the actual release executable. Only fixture policy material is fixed.
#![deny(unsafe_op_in_unsafe_fn)]
use q_periapt_backends::{ml_kem_active_implementation_id, MlDsa65, ML_DSA_65_SIG_LEN};
use q_periapt_policy::policy_signature_message;
use q_periapt_sdk::{Limits, PublicKey, Runtime};
use q_periapt_sdk::{
    PreparedPeer,
    X25519Precomputation::{Compact, Full},
};
use q_periapt_sig::Signer;
use std::ffi::c_void;
use std::io::{BufRead, Write};
use std::time::Instant;
unsafe extern "C" {
    fn measure_stack(
        callback: extern "C" fn(*mut c_void) -> i32,
        data: *mut c_void,
        pattern: u8,
        mode: i32,
    ) -> usize;
}
struct Trial<'a, 'b> {
    peer: &'a mut PreparedPeer<'b>,
    full: bool,
}
extern "C" fn setup(input: *mut c_void) -> i32 {
    // SAFETY: measure_stack invokes this once on its joined worker. The
    // caller retains the unique borrow until the worker has terminated.
    let trial = unsafe { &mut *input.cast::<Trial<'_, '_>>() };
    i32::from(
        trial
            .peer
            .precompute_x25519_with(if trial.full { Full } else { Compact })
            == Ok(true),
    )
}
fn observed(trial: &mut Trial<'_, '_>, pattern: u8, mode: i32) -> usize {
    fn send<T: Send>(_: &T) {}
    send(trial);
    // SAFETY: the C helper joins or aborts and never retains this pointer.
    unsafe { measure_stack(setup, std::ptr::from_mut(trial).cast(), pattern, mode) }
}

fn main() {
    let p = b"schema_version = 1\npolicy_version = 2\nmin_nist_level = 3\ndefault_profile = \"ContextBound\"\nallowed_kems = [\"ML-KEM-768\", \"X25519\"]\nallowed_sigs = [\"ML-DSA-65\"]\ndeprecated = []\n";
    let (sk, vk) = MlDsa65::generate([42; 32]);
    let mut sig = vec![0; ML_DSA_65_SIG_LEN];
    MlDsa65
        .sign(&sk, &policy_signature_message(p), &[0; 32], &mut sig)
        .expect("fixture policy");
    let rt = Runtime::from_signed_policy(p, &sig, &vk, None, Limits::default()).expect("policy");
    let name = ml_kem_active_implementation_id();
    let path = std::env::args().nth(1).expect("public corpus");
    let context = b"app/encapsulation/v1";
    if std::env::args().nth(2).is_some() {
        let mut file = std::fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(path)
            .expect("create corpus");
        for _ in 0..65 * 64 {
            let owner = rt.generate_key().expect("key");
            file.write_all(&owner.public_key().expect("public").to_bytes())
                .expect("write");
        }
        return;
    }
    let data = std::fs::read(path).expect("corpus");
    assert_eq!(data.len(), 65 * 64 * 1216);
    let recipients: Vec<_> = data
        .as_chunks::<1216>()
        .0
        .iter()
        .map(|b| PublicKey::from_bytes(b).expect("decode"))
        .collect();

    for full in [false, true] {
        for _ in 0..16 {
            let owner = rt.generate_key().expect("key");
            let key = owner.public_key().expect("public");
            let mut peer = rt.prepare_peer(key).expect("peer");
            assert!(peer
                .precompute_x25519_with(if full { Full } else { Compact })
                .expect("install"));
            let sent = peer.encapsulate(context).expect("encapsulate");
            let received = owner.decapsulate(&sent.ciphertext, context).expect("decap");
            assert!(
                sent.secret.export_for_protocol().unwrap().as_bytes()
                    == received.export_for_protocol().unwrap().as_bytes()
            );
        }
    }
    println!("READY {name} 32");
    for (idx, key) in recipients.iter().take(4).enumerate() {
        for pattern in [0xa5, 0x5a] {
            let mut peer = rt.prepare_peer(key).expect("peer");
            let mut trial = Trial {
                peer: &mut peer,
                full: false,
            };
            let idle = observed(&mut trial, pattern, 0);
            let pad = observed(&mut trial, pattern, 1);
            let large = observed(&mut trial, pattern, 3);
            eprintln!("CONTROL {idx} {pattern} {idle} {pad} {large}");
            assert!(idle > 0 && idle < pad && pad >= 65536 && large >= 131072);
            assert!((64000..=68000).contains(&large.checked_sub(pad).expect("control order")));
            let compact = observed(&mut trial, pattern, 2);
            let repeat = observed(&mut trial, pattern, 2);
            trial.full = true;
            let full = observed(&mut trial, pattern, 2);
            println!("STACK2 {idx} {pattern} {idle} {pad} {large} {compact} {repeat} {full}");
        }
    }
    for row in std::io::stdin().lock().lines() {
        let q = row.expect("line");
        let (block, mode) = q.split_once(' ').expect("request");
        let keys = recipients
            .as_chunks::<64>()
            .0
            .get(block.parse::<usize>().expect("index"))
            .expect("block");
        let mut peers: Vec<_> = keys
            .iter()
            .map(|key| rt.prepare_peer(key).expect("prepare"))
            .collect();
        let mut results = Vec::with_capacity(64 * 8);
        let start = Instant::now();
        for peer in &mut peers {
            assert!(peer.precompute_x25519_with(Compact).expect("setup"));
            match mode {
                "setup" => {}
                "eight" => {
                    for _ in 0..8 {
                        results.push(std::hint::black_box(
                            peer.encapsulate(context).expect("send"),
                        ));
                    }
                }
                _ => unreachable!(),
            }
        }
        let nanos = start.elapsed().as_nanos();
        std::hint::black_box(&peers);
        println!("{block} {mode} {nanos}");
    }
}
