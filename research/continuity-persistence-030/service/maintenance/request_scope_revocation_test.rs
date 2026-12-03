// SPDX-License-Identifier: Apache-2.0 OR MIT
#[cfg(feature = "connection-tls")]
#[test]
fn revocation_takes_effect_inside_a_request_with_an_already_verified_roster() {
    let mut pair = Pair::new();
    pair.activate();
    let current = roster_update(pair.f.initiator_device(), 90, 2, true);
    let withdrawn = roster_update(pair.f.initiator_device(), 90, 3, false);
    let account = pair.f.initiator_device().account_id();
    pair.ji
        .install_roster(&current, 150)
        .expect("retain device");
    let slot = pair
        .ji
        .next_message_id(&pair.f.initiator, pair.session, 150)
        .expect("message slot");
    let _wire = pair.send(slot, b"pending application message");
    {
        let mut request = pair.ji.request_rosters();
        request
            .resume_message(&pair.f.initiator, pair.session, slot, 150)
            .expect("authorized pending message");
        request
            .install_roster(&withdrawn, 150)
            .expect("persist device revocation");
        assert_eq!(
            request.roster_checkpoint(account).expect("current head"),
            withdrawn.checkpoint()
        );
        assert!(matches!(
            request.resume_message(&pair.f.initiator, pair.session, slot, 150),
            Err(DurableError::Protocol(Error::Scope))
        ));
    }
    pair.ji.close();
    pair.ji = reopen(&pair.pi, pair.f.initiator_device());
    assert_eq!(
        pair.ji.roster_checkpoint(account).expect("restored head"),
        withdrawn.checkpoint()
    );
    assert!(matches!(
        pair.ji
            .resume_message(&pair.f.initiator, pair.session, slot, 150),
        Err(DurableError::Protocol(Error::Scope))
    ));
}
