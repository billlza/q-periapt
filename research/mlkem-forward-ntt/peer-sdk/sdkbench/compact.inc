fn batch_sender<'a>(rt: &'a Runtime, pk: &'a PublicKey)
    -> impl Fn(usize) -> q_periapt_sdk::Encapsulation + 'a
{
    use q_periapt_sdk::X25519Precomputation::Compact;
    move |n| {
        let mut peer = rt.prepare_peer(pk).expect("prepare");
        assert!(peer.precompute_x25519_with(Compact).expect("install"));
        assert_eq!(peer.x25519_precomputation(), Some(Compact));
        assert_eq!(peer.ml_kem_implementation_id(), ml_kem_active_implementation_id());
        for _ in 1..n {
            drop(black_box(peer.encapsulate(CTX).expect("compact")));
        }
        peer.encapsulate(CTX).expect("compact")
    }
}
