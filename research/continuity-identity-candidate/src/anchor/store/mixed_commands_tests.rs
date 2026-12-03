// SPDX-License-Identifier: Apache-2.0 OR MIT
use super::*;

struct Peer {
    genesis: AnchorGenesis,
    signer: DeviceSigningKey,
}

fn extra(c: &mut Case, name: &str) -> Peer {
    let dir = c.server.parent().expect("fixture root").join(name);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&dir)
        .expect("journal directory");
    let policy = c.peer.initiator.current_policy().expect("initiator policy");
    let template = c.peer.initiator_device();
    let root = crate::RootSigningKey::generate().expect("independent account");
    let signer = DeviceSigningKey::generate().expect("independent device");
    let certificate = root
        .issue_device(
            template.description.clone(),
            signer.public_key().expect("device key"),
        )
        .expect("credential");
    let roster = root
        .issue_roster(
            1,
            template.roster_validity,
            &[root.roster_entry(&certificate).expect("member")],
        )
        .expect("roster");
    let pin = crate::AccountPin::new(
        root.account_id().expect("account"),
        root.public_key().expect("root key"),
        roster.checkpoint(),
        policy.family(),
    )
    .expect("account pin");
    let device = pin
        .verify_device(&certificate, roster.as_bytes(), 150)
        .expect("verified membership");
    let genesis = new_store(&dir, &device)
        .anchor_genesis(&device, policy)
        .expect("journal genesis");
    c.store
        .enroll(&genesis, &device, policy, 150)
        .expect("enroll independent subject");
    Peer { genesis, signer }
}

fn peer_request(c: &Case, peer: &Peer, op: AnchorOperation) -> AnchorRequest {
    AnchorRequest::new(&c.pin, peer.genesis.subject(), op, &peer.signer)
        .expect("signed peer request")
}

fn advance(genesis: &AnchorGenesis, value: u8) -> AnchorOperation {
    let head = AnchorHead::from_trusted_state(1, 1, genesis.image_digest()).expect("genesis head");
    AnchorOperation::advance(head, [value; 32]).expect("advance")
}

fn mixed(c: &mut Case) -> [AnchorRequest; 4] {
    let reader = extra(c, "reader");
    let writer = extra(c, "writer");
    let denied = extra(c, "denied");
    [
        request(c, advance(&c.genesis, 41)),
        peer_request(c, &reader, AnchorOperation::query()),
        peer_request(c, &writer, advance(&writer.genesis, 42)),
        peer_request(
            c,
            &denied,
            AnchorOperation::admit_authority([99; 32]).expect("other authority"),
        ),
    ]
}

#[test]
fn mixed_receipts_bind_each_attempt_and_reopen_both_original_advances() {
    let mut c = case();
    let requests = mixed(&mut c);
    let frames = requests.each_ref().map(AnchorRequest::as_bytes);
    let before = c.store.image().expect("before").revision;
    assert!(c
        .store
        .try_handle_ready_observations(&frames, 150, || Ok(()))
        .expect("read-only control")
        .is_none());
    let wires = c
        .store
        .try_handle_ready_commands(&frames, 150, || Ok(()))
        .expect("apply")
        .expect("eligible");
    assert_eq!(wires.len(), 4);
    let expected = [
        AnchorOutcome::Advanced,
        AnchorOutcome::Current,
        AnchorOutcome::Advanced,
        AnchorOutcome::AuthorityDenied,
    ];
    for (req, wire) in requests.iter().zip(&wires) {
        for other in requests.iter().filter(|r| r.as_bytes() != req.as_bytes()) {
            assert!(matches!(c.pin.verify_reply(other, wire), Err(Error::Scope)));
        }
    }
    for ((req, wire), outcome) in requests.iter().zip(&wires).zip(expected) {
        let reply = c
            .pin
            .verify_reply(req, wire)
            .expect("original signed response");
        assert_eq!(reply.outcome(), outcome);
        assert!(matches!(c.pin.verify_reply(req, wire), Err(Error::Closed)));
        if outcome == AnchorOutcome::Advanced {
            assert_eq!(reply.last_command_id(), Some(req.command_id()));
        }
    }
    c.store.close();
    c.store = reopen(&c.server);
    assert_eq!(c.store.image().expect("reopened").revision, before + 2);
    let fresh = AnchorRequest::new(
        &c.pin,
        requests[0].subject,
        requests[0].operation,
        &c.peer.signer_r,
    )
    .expect("fresh challenge");
    assert!(matches!(
        c.pin
            .verify_reply(&fresh, wires.first().expect("original first reply")),
        Err(Error::Scope)
    ));
    assert_eq!(
        apply_request(&mut c, &fresh).outcome(),
        AnchorOutcome::AlreadyAppliedExact
    );
    let retry = c
        .store
        .try_handle_ready_commands(&frames, 250, || Ok(()))
        .expect("read exact decisions")
        .expect("group");
    assert_eq!(retry.len(), 4);
    assert_eq!(
        c.store.image().expect("no new revision for retry").revision,
        before + 2
    );
}

#[test]
fn ineligible_duplicate_unauthorized_and_expired_members_leave_prior_state() {
    let mut c = case();
    let other = extra(&mut c, "other");
    let a = request(&c, advance(&c.genesis, 11));
    let duplicate = request(&c, AnchorOperation::query());
    let bad = AnchorRequest::new(
        &c.pin,
        other.genesis.subject(),
        advance(&other.genesis, 12),
        &c.peer.signer_r,
    )
    .expect("wrong signer");
    let peer = peer_request(&c, &other, advance(&other.genesis, 12));
    let fence = peer_request(
        &c,
        &other,
        AnchorOperation::fence_writer(
            AnchorHead::from_trusted_state(1, 1, other.genesis.image_digest()).expect("head"),
        )
        .expect("fence"),
    );
    let original = c.store.image().expect("prior").digest;
    let mut admissions = 0;
    for (second, at) in [(&duplicate, 150), (&bad, 150), (&fence, 150), (&peer, 250)] {
        assert!(c
            .store
            .try_handle_ready_commands(&[a.as_bytes(), second.as_bytes()], at, || {
                admissions += 1;
                Ok(())
            })
            .expect("ordinary dispatch")
            .is_none());
        assert_eq!(c.store.image().expect("unchanged").digest, original);
    }
    assert_eq!(admissions, 0);
    assert!(matches!(
        c.store.handle(bad.as_bytes(), 150),
        Err(AnchorError::Rejected(Error::Authentication))
    ));
    for group in [vec![], vec![a.as_bytes()], vec![a.as_bytes(); 5]] {
        assert!(c
            .store
            .try_handle_ready_commands(&group, 150, || Ok(()))
            .expect("width")
            .is_none());
    }
}

#[test]
fn cancellation_and_lost_signer_reconcile_at_opposite_sides_of_selection() {
    for cancelled in [true, false] {
        let mut c = case();
        let requests = mixed(&mut c);
        let frames = requests.each_ref().map(AnchorRequest::as_bytes);
        let before = c.store.image().expect("prior").revision;
        if cancelled {
            let result = c.store.try_handle_ready_commands(&frames, 150, || {
                Err(DurableError::Io(std::io::ErrorKind::Interrupted.into()))
            });
            assert!(
                matches!(result,Err(AnchorError::Storage(DurableError::Io(ref err))) if err.kind()==std::io::ErrorKind::Interrupted)
            );
        } else {
            c.store.active.as_mut().expect("owner").signer.close();
            assert!(matches!(
                c.store.try_handle_ready_commands(&frames, 150, || Ok(())),
                Err(AnchorError::ReplyUnavailable(Error::Closed))
            ));
        }
        c.store.close();
        c.store = reopen(&c.server);
        assert_eq!(
            c.store.image().expect("reopened").revision,
            before + if cancelled { 0 } else { 2 }
        );
        for req in [&requests[0], &requests[2]] {
            assert_eq!(
                apply_request(&mut c, req).outcome(),
                if cancelled {
                    AnchorOutcome::Advanced
                } else {
                    AnchorOutcome::AlreadyAppliedExact
                }
            );
        }
    }
}

#[test]
fn mixed_commit_child() {
    let Some(root) = std::env::var_os("QPERIAPT_MIXED_CHILD") else {
        return;
    };
    let root = PathBuf::from(root);
    let mut store = reopen(&root);
    let frames: Vec<Vec<u8>> = (0..4)
        .map(|i| fs::read(root.join(format!("mixed-{i}"))).expect("original public request"))
        .collect();
    let refs: Vec<_> = frames.iter().map(Vec::as_slice).collect();
    store
        .try_handle_ready_commands(&refs, 150, || Ok(()))
        .expect("handle")
        .expect("eligible");
}

#[test]
fn process_kill_before_and_after_commit_recovers_the_complete_selection() {
    for (boundary, marker, committed) in [
        (
            "QPERIAPT_ANCHOR_BEFORE_COMMIT_REVISION",
            b"before-commit".as_slice(),
            false,
        ),
        (
            "QPERIAPT_ANCHOR_CRASH_REVISION",
            b"committed".as_slice(),
            true,
        ),
    ] {
        let mut c = case();
        let requests = mixed(&mut c);
        let before = c.store.image().expect("prior").revision;
        for (i, req) in requests.iter().enumerate() {
            fs::write(c.server.join(format!("mixed-{i}")), req.as_bytes()).expect("save request");
        }
        c.store.close();
        let mut child = ChildGuard(
            Process::new(std::env::current_exe().expect("test executable"))
                .args([
                    "--exact",
                    "anchor::store::tests::mixed_commands::mixed_commit_child",
                    "--test-threads=1",
                ])
                .env("QPERIAPT_MIXED_CHILD", &c.server)
                .env("QPERIAPT_ANCHOR_SERVER_DIR", &c.server)
                .env(boundary, (before + 2).to_string())
                .stdout(Stdio::null())
                .spawn()
                .expect("owned child"),
        );
        let deadline = Instant::now() + Duration::from_secs(30);
        while !c.server.join("ready").exists() {
            assert!(
                child.0.try_wait().expect("child status").is_none() && Instant::now() < deadline,
                "commit boundary was not reached"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(
            fs::read(c.server.join("ready")).expect("cut marker"),
            marker
        );
        child.0.kill().expect("cut process");
        assert!(!child.0.wait().expect("reap").success());
        c.store = reopen(&c.server);
        let state = c.store.image().expect("verified image");
        assert_eq!(state.revision, before + if committed { 2 } else { 0 });
        for (i, req) in requests.iter().enumerate() {
            let entry = state
                .entries
                .get(&req.subject.id(&state.namespace))
                .expect("original subject");
            assert_eq!(
                entry.last,
                if committed && matches!(i, 0 | 2) {
                    Some(req.command_id())
                } else {
                    None
                }
            );
        }
        for req in [&requests[0], &requests[2]] {
            assert_eq!(
                apply_request(&mut c, req).outcome(),
                if committed {
                    AnchorOutcome::AlreadyAppliedExact
                } else {
                    AnchorOutcome::Advanced
                }
            );
        }
    }
}

#[test]
fn each_sync_fault_reopens_either_all_selected_heads_or_all_predecessors() {
    let mut calibration = case();
    let commands = mixed(&mut calibration);
    let (_, count) = with_fault_database(&mut calibration, false);
    count.store(0, Ordering::SeqCst);
    calibration
        .store
        .try_handle_ready_commands(
            &commands.each_ref().map(AnchorRequest::as_bytes),
            150,
            || Ok(()),
        )
        .expect("calibration commit")
        .expect("group");
    let barriers = count.load(Ordering::SeqCst);
    assert!((2..=8).contains(&barriers));
    for after in [false, true] {
        for cut in 1..=barriers {
            let mut c = case();
            let commands = mixed(&mut c);
            let before = c.store.image().expect("original").revision;
            let (remaining, _) = with_fault_database(&mut c, after);
            remaining.store(cut, Ordering::SeqCst);
            let failed = c.store.try_handle_ready_commands(
                &commands.each_ref().map(AnchorRequest::as_bytes),
                150,
                || Ok(()),
            );
            assert!(matches!(failed, Err(AnchorError::Storage(_))));
            assert!(c.store.active.is_none());
            c.store = reopen(&c.server);
            let image = c.store.image().expect("authenticated readback");
            let committed = image.revision == before + 2;
            assert!(committed || image.revision == before);
            for (index, req) in commands.iter().enumerate() {
                let entry = image
                    .entries
                    .get(&req.subject.id(&image.namespace))
                    .expect("original subject");
                let written = committed && matches!(index, 0 | 2);
                assert_eq!(entry.last, written.then(|| req.command_id()));
            }
            for req in [&commands[0], &commands[2]] {
                assert_eq!(
                    apply_request(&mut c, req).outcome(),
                    if committed {
                        AnchorOutcome::AlreadyAppliedExact
                    } else {
                        AnchorOutcome::Advanced
                    }
                );
            }
        }
    }
}
