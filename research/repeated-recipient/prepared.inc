fn batch<const CHECK: bool>(profile: &str, rt: &Runtime, pk: &PublicKey, n: usize, owner: Option<&HybridKey>) {
    use q_periapt_sdk::X25519Precomputation::Compact;
    match profile {
        "direct" => send_batch(n, owner, || rt.encapsulate(pk, CTX).expect("direct")),
        "compact" | "basic" => {
            let mut peer = rt.prepare_peer(pk).expect("prepare");
            let table = profile != "basic";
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
