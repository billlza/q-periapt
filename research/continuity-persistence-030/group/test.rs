// SPDX-License-Identifier: Apache-2.0 OR MIT
use super::*;

#[test]
fn complete_original_acknowledgements_share_one_revision_and_replay_after_reopening() {
    let mut network = Network::new(4, false);
    let batch = network.sender.next_fanout_id().expect("original batch");
    let members = network
        .send(batch, b"two real recipients")
        .expect("commit fanout");
    network.check_delivery(&members, b"two real recipients");
    let mut wires = Vec::new();
    for ((recipient, member), context) in network
        .receivers
        .iter_mut()
        .zip(&members)
        .zip(&network.f.contexts)
    {
        recipient
            .consume_message(context, member.session, member.message, 150)
            .expect("commit consumption");
        wires.push(
            recipient
                .message_acknowledgement(context, member.session, 150)
                .expect("create peer MAC"),
        );
    }
    let contexts = network.f.contexts.clone();
    let entries = contexts
        .iter()
        .zip(&members)
        .zip(&wires)
        .map(|((context, member), wire)| (context.as_ref(), member.session, wire.as_slice()))
        .collect::<Vec<_>>();
    let before = network.sender.test_snapshot();
    let mut invalid = entries.clone();
    invalid.last_mut().expect("last peer").2 = b"truncated fixture";
    assert!(network
        .sender
        .accept_local_acknowledgements(&invalid, 150)
        .is_err());
    assert_eq!(network.sender.test_snapshot().digest, before.digest);
    assert!(network
        .sender
        .accept_local_acknowledgements(&[entries[0], entries[0]], 150)
        .is_err());
    assert_eq!(network.sender.test_snapshot().digest, before.digest);
    let floors = network
        .sender
        .accept_local_acknowledgements(&entries, 150)
        .expect("atomic owner commit");
    assert_eq!(floors, vec![1; entries.len()]);
    let committed = network.sender.test_snapshot();
    assert_eq!(committed.revision, before.revision + 1);
    network.reopen();
    assert_eq!(
        network
            .sender
            .accept_local_acknowledgements(&entries, 150)
            .expect("exact retry"),
        floors
    );
    let reopened = network.sender.test_snapshot();
    assert_eq!(
        (reopened.digest, reopened.revision),
        (committed.digest, committed.revision)
    );
    for ((context, member), floor) in contexts.iter().zip(members).zip(floors) {
        assert_eq!(
            network
                .sender
                .message_status(context, member.session, member.message)
                .expect("retained status"),
            crate::MessageStatus::Acknowledged
        );
        assert_eq!(floor, 1);
    }
}
