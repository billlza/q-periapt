// All split routes below execute from the same release binary.
fn batch<const CHECK: bool>(profile: &str, rt: &Runtime, pk: &PublicKey, n: usize, owner: Option<&HybridKey>) {
    use q_periapt_sdk::X25519Precomputation::Compact;
    match profile {
        #[cfg(feature = "linux-x86_64-split")]
        "split_direct" => send_batch(n, owner, || rt.encapsulate(pk, CTX).expect("direct")),
        #[cfg(feature = "linux-x86_64-split")]
        "split_batch" => {
            let plan = rt.batch_sender(pk, n).expect("plan").expect("generated key");
            if CHECK {
                assert_eq!(plan.uses_prepared_peer(), n >= 2);
                assert_eq!(plan.uses_compact(), n >= 3);
            }
            send_batch(n, owner, || plan.encapsulate(CTX).expect("planned"));
        }
        "avx2_compact" | "compact" | "split_compact" | "split_prepared" => {
            let mut peer = rt.prepare_peer(pk).expect("prepare");
            let table = profile != "split_prepared";
            if table {
                assert!(peer.precompute_x25519_with(Compact).expect("install"));
            }
            if CHECK {
                assert_eq!(peer.x25519_precomputation(), table.then_some(Compact));
                assert_eq!(peer.ml_kem_implementation_id(), ml_kem_active_implementation_id());
            }
            send_batch(n, owner, || peer.encapsulate(CTX).expect("prepared"));
        }
        _ => panic!("unsupported prepared profile"),
    }
}
