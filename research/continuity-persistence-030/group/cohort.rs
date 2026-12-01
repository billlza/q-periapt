// SPDX-License-Identifier: Apache-2.0 OR MIT
use super::*;
use std::sync::{mpsc, Barrier};
use std::time::Instant;

#[test]
fn time_two_concurrent_local_ack_submissions() {
    let mut n = Network::new(32, false);
    assert_eq!(n.sessions.len(), 2);
    let contexts = n.f.contexts.clone();
    for block in 0..=8 {
        for i in 0..2 {
            let grouped = (block % 2 == 0) == (i == 0);
            let id = n.sender.next_fanout_id().expect("account ID");
            let messages = n.send(id, b"paired admission").expect("durable fanout");
            n.check_delivery(&messages, b"paired admission");
            let mut wires = Vec::new();
            for ((peer, member), context) in n.receivers.iter_mut().zip(&messages).zip(&contexts) {
                peer.consume_message(context, member.session, member.message, 150)
                    .expect("application consumption");
                wires.push(
                    peer.message_acknowledgement(context, member.session, 150)
                        .expect("original MAC"),
                );
            }
            let before = n.sender.test_snapshot().revision;
            let elapsed = std::thread::scope(|scope| {
                let (requests, receive) = mpsc::sync_channel(2);
                let ready = Arc::new(Barrier::new(3));
                let workers = (0..2)
                    .map(|index| {
                        let ready = Arc::clone(&ready);
                        let channel = requests.clone();
                        scope.spawn(move || {
                            let (reply, result) = mpsc::sync_channel(1);
                            ready.wait();
                            channel.send((index, reply)).expect("owner available");
                            result.recv().expect("floor confirmed")
                        })
                    })
                    .collect::<Vec<_>>();
                let start = Instant::now();
                ready.wait();
                if grouped {
                    let queue = [
                        receive.recv().expect("first request"),
                        receive.recv().expect("second request"),
                    ];
                    let entries = queue
                        .iter()
                        .map(|(k, _)| {
                            (
                                contexts[*k].as_ref(),
                                messages[*k].session,
                                wires[*k].as_slice(),
                            )
                        })
                        .collect::<Vec<_>>();
                    let floors = n
                        .sender
                        .accept_local_acknowledgements(&entries, 150)
                        .expect("joint commit");
                    for ((_, reply), floor) in queue.into_iter().zip(floors) {
                        reply.send(floor).expect("worker admitted");
                    }
                } else {
                    for _ in 0..2 {
                        let (k, reply) = receive.recv().expect("request");
                        let floor = n
                            .sender
                            .accept_message_acknowledgement(
                                &contexts[k],
                                messages[k].session,
                                &wires[k],
                                150,
                            )
                            .expect("unary commit");
                        reply.send(floor).expect("worker admitted");
                    }
                }
                for worker in workers {
                    assert!(worker.join().expect("client returned") > 0);
                }
                start.elapsed().as_nanos()
            });
            let revisions = n.sender.test_snapshot().revision - before;
            assert_eq!(revisions, if grouped { 1 } else { 2 });
            n.sender
                .retire_fanout(id, &targets(&n.f, &n.sessions))
                .expect("both members consumed");
            println!("ACK_PAIR {block} {grouped} {elapsed} {revisions}");
        }
    }
}
