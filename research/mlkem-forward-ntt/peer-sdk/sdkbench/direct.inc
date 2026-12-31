fn batch<const CHECK: bool>(profile: &str, rt: &Runtime, pk: &PublicKey, n: usize, owner: Option<&HybridKey>) {
    if CHECK {
        assert!(matches!(profile, "v021" | "avx2" | "oneshot" | "split"));
    }
    send_batch(n, owner, || rt.encapsulate(pk, CTX).expect("direct"));
}
