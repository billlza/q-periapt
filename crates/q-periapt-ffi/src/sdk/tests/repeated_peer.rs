// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The same C ABI and caller obligations apply on a first send and a repeated send.
use super::*;

type Wire = [u8; sdk::CIPHERTEXT_LEN];

fn send(runtime: u64, peer: &[u8], context: &[u8], expected: i32) -> (Wire, u64) {
    let mut ciphertext = [0xa5; sdk::CIPHERTEXT_LEN];
    let mut secret = u64::MAX;
    // SAFETY: all buffers are live, correctly described and disjoint.
    let status = unsafe {
        q_periapt_sdk_encapsulate(
            runtime,
            span(peer),
            span(context),
            out(&mut ciphertext),
            &mut secret,
        )
    };
    assert_eq!(status, expected);
    match status {
        Q_PERIAPT_OK => assert_ne!(secret, 0),
        Q_PERIAPT_ERR_LENGTH => {
            assert_eq!(ciphertext, [0xa5; sdk::CIPHERTEXT_LEN]);
            assert_eq!(secret, u64::MAX);
        }
        _ => {
            assert_eq!(ciphertext, [0; sdk::CIPHERTEXT_LEN]);
            assert_eq!(secret, 0);
        }
    }
    (ciphertext, secret)
}

fn check_open(key: u64, wire: &Wire, context: &[u8], sent: u64, agrees: bool) {
    let mut opened = 0;
    // SAFETY: the input slices and writable handle are separate and live.
    let status = unsafe { q_periapt_sdk_decapsulate(key, span(wire), span(context), &mut opened) };
    assert_eq!(status, Q_PERIAPT_OK);
    assert_eq!(export(sent) == export(opened), agrees);
    assert_eq!(q_periapt_sdk_close(opened), Q_PERIAPT_OK);
}

fn round_trip(runtime: u64, key: u64, peer: &[u8], context: &[u8]) -> Wire {
    let (wire, sent) = send(runtime, peer, context, Q_PERIAPT_OK);
    check_open(key, &wire, context, sent, true);
    assert_eq!(q_periapt_sdk_close(sent), Q_PERIAPT_OK);
    wire
}

#[test]
fn repeated_sends_bind_both_public_components_and_each_context() {
    let _guard = TESTS.lock().expect("serial");
    let sender = create();
    let receiver = create();
    let first = key(receiver);
    let second = key(receiver);
    let original = public(first);
    let mut buffer = original.to_vec();
    let mut previous = round_trip(sender, first, &original, b"same");
    for _ in 0..16 {
        let current = round_trip(sender, first, &buffer, b"same");
        assert_ne!(current, previous);
        previous = current;
    }
    let (wire, sent) = send(sender, &buffer, b"new", Q_PERIAPT_OK);
    check_open(first, &wire, b"new", sent, true);
    check_open(first, &wire, b"same", sent, false);
    assert_eq!(q_periapt_sdk_close(sent), Q_PERIAPT_OK);

    // Change the suffix in place, retaining the same address and ML-KEM bytes.
    // Neither a pointer match nor a prefix match may select the previous share.
    let split = q_periapt_backends::ML_KEM_768_PK_LEN;
    buffer.split_at_mut(split).1.fill(0);
    send(sender, &buffer, b"", Q_PERIAPT_ERR_INVALID_KEYSHARE);
    buffer
        .split_at_mut(split)
        .1
        .copy_from_slice(public(second).split_at(split).1);
    let (wire, sent) = send(sender, &buffer, b"mixed", Q_PERIAPT_OK);
    check_open(first, &wire, b"mixed", sent, false);
    assert_eq!(q_periapt_sdk_close(sent), Q_PERIAPT_OK);

    // A valid X25519 input without an Edwards lift must remain usable.
    let suffix = buffer.split_at_mut(split).1;
    suffix.fill(0);
    *suffix.first_mut().expect("X25519 share") = 2;
    for _ in 0..16 {
        let (_, secret) = send(sender, &buffer, b"twist", Q_PERIAPT_OK);
        assert_eq!(q_periapt_sdk_close(secret), Q_PERIAPT_OK);
    }
    buffer.copy_from_slice(&original);
    round_trip(sender, first, &buffer, b"");
    // An invalid ML-KEM encoding must also be rejected with the original suffix.
    buffer.split_at_mut(split).0.fill(0xff);
    send(sender, &buffer, b"", Q_PERIAPT_ERR_INVALID_KEYSHARE);
    buffer.copy_from_slice(&original);
    send(sender, buffer.split_at(1).1, b"", Q_PERIAPT_ERR_LENGTH);
    let long = vec![73; 65_537];
    send(sender, &buffer, &long, Q_PERIAPT_ERR_LENGTH);
    round_trip(sender, first, &buffer, long.split_at(65_536).0);
    assert_eq!(q_periapt_sdk_close(sender), Q_PERIAPT_OK);
    assert_eq!(q_periapt_sdk_close(receiver), Q_PERIAPT_OK);
}

#[test]
fn repeated_sends_observe_admission_activation_and_independent_owners() {
    let _guard = TESTS.lock().expect("serial");
    let sender = create();
    let other = create();
    let receive = key(other);
    let peer = public(receive);
    for _ in 0..16 {
        round_trip(sender, receive, &peer, b"before");
    }
    let calls: Vec<_> = (0..Q_PERIAPT_SDK_MAX_CALLS)
        .map(|_| Admission::enter().expect("fill call budget"))
        .collect();
    send(sender, &peer, b"busy", Q_PERIAPT_ERR_RESOURCE_LIMIT);
    drop(calls);
    let (_, pending) = send(sender, &peer, b"admitted", Q_PERIAPT_OK);
    let (policy, signature) = update_policy(true);
    let mut update = 0;
    let mut disabled = 0;
    // SAFETY: the signed fixture is live and the scalar outputs are distinct.
    unsafe {
        assert_eq!(
            q_periapt_sdk_runtime_prepare_update(
                sender,
                span(&policy),
                span(&signature),
                &mut update
            ),
            Q_PERIAPT_OK
        );
        // The state pair represents a successful host persist in this fixture.
        let mut states = [0; Q_PERIAPT_SDK_POLICY_UPDATE_STATES_LEN];
        assert_eq!(
            q_periapt_sdk_policy_update_states(update, out(&mut states)),
            Q_PERIAPT_OK
        );
        assert_eq!(
            q_periapt_sdk_policy_update_activate(update, &mut disabled),
            Q_PERIAPT_OK
        );
    }
    assert_eq!(q_periapt_sdk_close(pending), Q_PERIAPT_ERR_CLOSED);
    send(sender, &peer, b"before", Q_PERIAPT_ERR_CLOSED);
    send(disabled, &peer, b"before", Q_PERIAPT_ERR_POLICY);
    send(receive, &peer, b"before", Q_PERIAPT_ERR_CLOSED);
    round_trip(other, receive, &peer, b"before");
    assert_eq!(q_periapt_sdk_close(disabled), Q_PERIAPT_OK);
    assert_eq!(q_periapt_sdk_close(other), Q_PERIAPT_OK);
    send(other, &peer, b"before", Q_PERIAPT_ERR_CLOSED);
}

#[test]
fn concurrent_sends_can_replace_the_recipient_on_one_runtime() {
    let _guard = TESTS.lock().expect("serial");
    let sender = create();
    let receiver = create();
    let barrier = std::sync::Barrier::new(2);
    let peers = [key(receiver), key(receiver)].map(|handle| (handle, public(handle)));
    std::thread::scope(|scope| {
        for (handle, peer) in peers {
            let start = &barrier;
            scope.spawn(move || {
                start.wait();
                for context in 0..32u8 {
                    round_trip(sender, handle, &peer, &[context]);
                }
            });
        }
    });
    assert_eq!(q_periapt_sdk_close(receiver), Q_PERIAPT_OK);
    assert_eq!(q_periapt_sdk_close(sender), Q_PERIAPT_OK);
}
