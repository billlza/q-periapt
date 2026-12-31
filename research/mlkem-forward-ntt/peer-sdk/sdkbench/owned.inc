// SPDX-License-Identifier: Apache-2.0 OR MIT
// Extra measurements for the unmodified signed SDK workload in fresh.rs.in.
fn separate_generation(rt: &Runtime) {
    let mut elapsed = 0;
    for _ in 0..128 {
        let start = Instant::now();
        let key = black_box(rt.generate_key().expect("generate"));
        elapsed += start.elapsed().as_nanos();
        drop(key);
    }
    println!("generate_only,128,1,{elapsed}");
}

#[cfg(measure_pinned_root)]
fn pinned(signature: &[u8], root: &[u8]) {
    use q_periapt_sdk::PreparedPolicyRoot;
    let prepare = || PreparedPolicyRoot::new(black_box(root)).expect("root");
    let pin = prepare();
    let runtime = |pin: &PreparedPolicyRoot| {
        pin.verify_policy(POLICY, black_box(signature), None, Limits::default())
            .expect("authenticate")
    };
    let raw = Runtime::from_signed_policy(POLICY, signature, root, None, Limits::default())
        .expect("one-shot");
    assert_eq!(raw.policy_binding().unwrap(), runtime(&pin).policy_binding().unwrap());
    measure("root_setup", 64, 1, || drop(black_box(prepare())));
    measure("new_pin_runtime", 24, 1, || drop(black_box(runtime(&prepare()))));
    measure("pinned_runtime", 24, 1, || drop(black_box(runtime(&pin))));
    measure("pinned_fresh", 16, 1, || {
        let rt = runtime(&pin);
        let key = rt.generate_key().expect("recipient");
        round_trip(&rt, &key);
    });
}
