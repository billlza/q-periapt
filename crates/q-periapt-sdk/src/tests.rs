use super::*;
use q_periapt_backends::{MlDsa65, Sha3_256Xof, ML_DSA_65_SIG_LEN, X25519};
use q_periapt_core::{encode_policy_bound_context, policy_bound_context_len};
use q_periapt_policy::policy_signature_message;
use q_periapt_sig::Signer;
use std::sync::OnceLock;

fn fixture() -> &'static (Vec<u8>, Vec<u8>, Vec<u8>) {
    static FIXTURE: OnceLock<(Vec<u8>, Vec<u8>, Vec<u8>)> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let policy = b"schema_version = 1\npolicy_version = 2\nmin_nist_level = 3\ndefault_profile = \"ContextBound\"\nallowed_kems = [\"ML-KEM-768\", \"X25519\"]\nallowed_sigs = [\"ML-DSA-65\"]\ndeprecated = []\n".to_vec();
        let (sk, pk) = MlDsa65::generate([42; 32]);
        let mut signature = vec![0; ML_DSA_65_SIG_LEN];
        MlDsa65.sign(&sk, &policy_signature_message(&policy), &[0; 32], &mut signature).expect("fixture signature");
        (policy, signature, pk.to_vec())
    })
}
fn runtime(limits: Limits) -> Runtime {
    let (policy, signature, root) = fixture();
    Runtime::from_signed_policy(policy, signature, root, None, limits).expect("verified runtime")
}
fn coins(start: u8) -> impl FnMut(&mut [u8]) -> Result<(), Error> {
    let mut value = start;
    move |out| {
        out.fill(value);
        value += 1;
        Ok(())
    }
}
fn bytes(secret: &SharedSecret) -> ZeroizingBytes<32> {
    secret.export_for_protocol().expect("open secret")
}

fn signed_update(version: u32, seed: u8, suffix: &str) -> (Vec<u8>, Vec<u8>) {
    let (policy, _, _) = fixture();
    let mut policy = String::from_utf8(policy.clone())
        .expect("policy text")
        .replace("policy_version = 2", &format!("policy_version = {version}"));
    policy.push_str(suffix);
    let (sk, _) = MlDsa65::generate([seed; 32]);
    let mut signature = vec![0; ML_DSA_65_SIG_LEN];
    MlDsa65
        .sign(
            &sk,
            &policy_signature_message(policy.as_bytes()),
            &[0; 32],
            &mut signature,
        )
        .expect("sign");
    (policy.into_bytes(), signature)
}

#[cfg(feature = "sealed-operations")]
#[test]
fn sealed_key_recovery_replays_after_owner_recreation_without_skipping_quota() {
    use expert::replay::{RecoveryKey, SealedOperation};
    let limits = Limits {
        max_live_keys: 1,
        max_in_flight: 1,
    };
    let owner = runtime(limits);
    let recovery = RecoveryKey::from_host_key(&[47; 32]).expect("host key");
    let id = [51; 32];
    let sealed = recovery.reserve_key(&owner, &id).expect("reservation");
    let key = recovery
        .generate_key(&owner, &id, &sealed)
        .expect("first computation");
    let export = expert::export_expanded(&key).expect("private comparison");
    let public = key.public_key().expect("public").to_bytes();
    assert!(matches!(
        recovery.generate_key(&owner, &id, &sealed),
        Err(Error::ResourceLimit)
    ));
    drop(key);
    drop(owner);
    drop(recovery);
    let restored = runtime(limits);
    let recovery = RecoveryKey::from_host_key(&[47; 32]).expect("restored key");
    let sealed = SealedOperation::from_bytes(sealed.as_bytes()).expect("retained ciphertext");
    let key = recovery
        .generate_key(&restored, &id, &sealed)
        .expect("identical computation");
    assert_eq!(key.public_key().expect("public").to_bytes(), public);
    assert_eq!(
        expert::export_expanded(&key)
            .expect("restored private")
            .as_bytes(),
        export.as_bytes()
    );
    let enc = restored
        .encapsulate(key.public_key().expect("public"), b"recovered")
        .expect("encap");
    let dec = key
        .decapsulate(&enc.ciphertext, b"recovered")
        .expect("decap");
    assert_eq!(bytes(&enc.secret).as_bytes(), bytes(&dec).as_bytes());
}

#[cfg(feature = "sealed-operations")]
#[test]
fn sealed_encapsulation_binds_every_input_and_preserves_exact_contextbound_result() {
    use expert::replay::{RecoveryKey, SealedOperation};
    let owner = runtime(Limits::default());
    let recovery = RecoveryKey::from_host_key(&[47; 32]).expect("host key");
    let key = owner.generate_key().expect("peer");
    let other = owner.generate_key().expect("other peer");
    let peer = key.public_key().expect("public");
    let id = [52; 32];
    let sealed = recovery
        .reserve_encapsulation(&owner, &id, peer, b"bound context")
        .expect("reservation");
    let first = recovery
        .encapsulate(&owner, &id, peer, b"bound context", &sealed)
        .expect("first");
    let reopened = SealedOperation::from_bytes(sealed.as_bytes()).expect("reopen");
    let second = recovery
        .encapsulate(&owner, &id, peer, b"bound context", &reopened)
        .expect("second");
    assert_eq!(first.ciphertext.to_bytes(), second.ciphertext.to_bytes());
    assert_eq!(
        bytes(&first.secret).as_bytes(),
        bytes(&second.secret).as_bytes()
    );
    let decoded = key
        .decapsulate(&first.ciphertext, b"bound context")
        .expect("actual peer");
    assert_eq!(bytes(&first.secret).as_bytes(), bytes(&decoded).as_bytes());
    for (scope, public, context) in [
        ([53; 32], peer, b"bound context".as_slice()),
        (
            id,
            other.public_key().expect("other"),
            b"bound context".as_slice(),
        ),
        (id, peer, b"bound context\0".as_slice()),
    ] {
        assert!(matches!(
            recovery.encapsulate(&owner, &scope, public, context, &sealed),
            Err(Error::InvalidPrivateKey)
        ));
    }
    assert!(matches!(
        recovery.generate_key(&owner, &id, &sealed),
        Err(Error::InvalidPrivateKey)
    ));
    let key_token = recovery.reserve_key(&owner, &id).expect("other kind");
    assert!(matches!(
        recovery.encapsulate(&owner, &id, peer, b"bound context", &key_token),
        Err(Error::InvalidPrivateKey)
    ));
    let independent = recovery
        .reserve_encapsulation(&owner, &[54; 32], peer, b"bound context")
        .expect("fresh operation");
    let fresh = recovery
        .encapsulate(&owner, &[54; 32], peer, b"bound context", &independent)
        .expect("fresh result");
    assert_ne!(first.ciphertext.to_bytes(), fresh.ciphertext.to_bytes());
}

#[cfg(feature = "sealed-operations")]
#[test]
fn sealed_operations_authenticate_all_bytes_and_reject_truncation_and_wrong_key() {
    use expert::replay::{RecoveryKey, SealedOperation};
    let owner = runtime(Limits::default());
    let recovery = RecoveryKey::from_host_key(&[47; 32]).expect("host key");
    let wrong = RecoveryKey::from_host_key(&[48; 32]).expect("other host key");
    let id = [55; 32];
    let sealed = recovery.reserve_key(&owner, &id).expect("reservation");
    assert_eq!(sealed.as_bytes().len(), 277);
    assert!(matches!(
        wrong.generate_key(&owner, &id, &sealed),
        Err(Error::InvalidPrivateKey)
    ));
    assert!(matches!(
        recovery.generate_key(&owner, &[56; 32], &sealed),
        Err(Error::InvalidPrivateKey)
    ));
    for offset in 0..sealed.as_bytes().len() {
        let mut changed = sealed.as_bytes().to_vec();
        *changed.get_mut(offset).expect("existing byte") ^= 1;
        if let Ok(token) = SealedOperation::from_bytes(&changed) {
            assert!(
                matches!(
                    recovery.generate_key(&owner, &id, &token),
                    Err(Error::InvalidPrivateKey)
                ),
                "offset {offset}"
            );
        }
        assert!(
            SealedOperation::from_bytes(sealed.as_bytes().get(..offset).expect("prefix")).is_err()
        );
    }
    let mut extended = sealed.as_bytes().to_vec();
    extended.push(0);
    assert!(matches!(
        SealedOperation::from_bytes(&extended),
        Err(Error::InvalidLength)
    ));
    // Refusals must not consume a live-key slot or corrupt the valid reservation.
    assert!(recovery.generate_key(&owner, &id, &sealed).is_ok());
}

#[cfg(feature = "sealed-operations")]
#[test]
fn sealed_operations_recheck_policy_revocation_and_owner_lifecycle() {
    use expert::replay::RecoveryKey;
    let owner = runtime(Limits::default());
    let mut recovery = RecoveryKey::from_host_key(&[47; 32]).expect("host key");
    let id = [57; 32];
    let sealed = recovery.reserve_key(&owner, &id).expect("reservation");
    let (updated, signature) = signed_update(3, 42, "");
    let update = owner
        .prepare_policy_update(&updated, &signature)
        .expect("verified policy");
    let newer = update
        .activate_after_persist()
        .expect("host persisted state");
    assert!(matches!(
        recovery.generate_key(&owner, &id, &sealed),
        Err(Error::Closed)
    ));
    assert!(matches!(
        recovery.generate_key(&newer, &id, &sealed),
        Err(Error::InvalidPrivateKey)
    ));
    let (revoked, signature) = signed_update(4, 42, "");
    let revoked = String::from_utf8(revoked)
        .expect("policy")
        .replace("ML-KEM-768", "ML-KEM-1024");
    let (sk, _) = MlDsa65::generate([42; 32]);
    let mut signature = signature;
    MlDsa65
        .sign(
            &sk,
            &policy_signature_message(revoked.as_bytes()),
            &[0; 32],
            &mut signature,
        )
        .expect("revocation signature");
    let disabled = newer
        .prepare_policy_update(revoked.as_bytes(), &signature)
        .expect("revocation")
        .activate_after_persist()
        .expect("persisted");
    assert!(matches!(
        recovery.reserve_key(&disabled, &id),
        Err(Error::PolicyDenied)
    ));
    let fresh_owner = runtime(Limits::default());
    assert!(matches!(
        recovery.reserve_key(&fresh_owner, &[0; 32]),
        Err(Error::InvalidLength)
    ));
    recovery.close();
    assert!(matches!(
        recovery.reserve_key(&fresh_owner, &id),
        Err(Error::Closed)
    ));
    assert!(matches!(
        recovery.generate_key(&fresh_owner, &id, &sealed),
        Err(Error::Closed)
    ));
}

#[test]
fn expert_transfer_checks_format_pairing_and_preserves_contextbound_roundtrips() {
    let owner = runtime(Limits {
        max_live_keys: 1,
        max_in_flight: 1,
    });
    let mut original = owner.generate_with(coins(7)).expect("key");
    let public = original.public_key().expect("public").to_bytes();
    let mut exported = expert::export_expanded(&original).expect("expert export");
    original.close();
    let imported = expert::import_expanded(&owner, exported.as_bytes()).expect("checked import");
    assert_eq!(imported.public_key().expect("public").to_bytes(), public);
    let enc = owner
        .encapsulate(imported.public_key().expect("public"), b"expert/context")
        .expect("encap");
    let dec = imported
        .decapsulate(&enc.ciphertext, b"expert/context")
        .expect("decap");
    assert_eq!(bytes(&enc.secret).as_bytes(), bytes(&dec).as_bytes());
    assert_eq!(
        expert::export_expanded(&imported)
            .expect("export")
            .as_bytes(),
        exported.as_bytes()
    );
    drop(imported);
    for offset in [0, 3, 4, 5, 6, 7] {
        let mut invalid = ZeroizingBytes::<{ expert::EXPANDED_KEY_LEN }>::zeroed();
        invalid.as_mut_bytes().copy_from_slice(exported.as_bytes());
        *invalid.as_mut_bytes().get_mut(offset).expect("header byte") ^= 1;
        assert!(matches!(
            expert::import_expanded(&owner, invalid.as_bytes()),
            Err(Error::InvalidPrivateKey)
        ));
    }
    for (start, length) in [(8, 1152), (8 + 1152, 2), (8 + 2336, 32)] {
        let mut invalid = ZeroizingBytes::<{ expert::EXPANDED_KEY_LEN }>::zeroed();
        invalid.as_mut_bytes().copy_from_slice(exported.as_bytes());
        invalid
            .as_mut_bytes()
            .get_mut(start..start + length)
            .expect("key region")
            .fill(0xff);
        assert!(matches!(
            expert::import_with(&owner, invalid.as_bytes(), coins(11)),
            Err(Error::InvalidPrivateKey)
        ));
        assert_eq!(owner.state.keys.load(Ordering::Acquire), 0);
    }
    assert!(matches!(
        expert::import_with(&owner, exported.as_bytes(), |_| Err(Error::Entropy)),
        Err(Error::Entropy)
    ));
    assert_eq!(owner.state.keys.load(Ordering::Acquire), 0);
    assert!(matches!(
        expert::import_expanded(&owner, &[0; 64]),
        Err(Error::InvalidLength)
    ));
    exported.close();
    assert!(exported.as_bytes().iter().all(|byte| *byte == 0));
    assert!(matches!(
        expert::import_expanded(&owner, exported.as_bytes()),
        Err(Error::InvalidPrivateKey)
    ));
    let key = owner.generate_key().expect("quota recovered");
    owner.close();
    assert!(matches!(expert::export_expanded(&key), Err(Error::Closed)));
    assert!(matches!(
        expert::import_expanded(&owner, exported.as_bytes()),
        Err(Error::Closed)
    ));
}

#[test]
fn owned_component_operations_cover_all_pairings_with_one_operation_slot() {
    use expert::{component_public_key, decapsulate_components, PqKeySource, TraditionalKeySource};
    let owner = runtime(Limits {
        max_live_keys: 2,
        max_in_flight: 1,
    });
    let first = owner.generate_with(coins(11)).expect("first owner");
    let second = owner.generate_with(coins(21)).expect("second owner");
    for (pq, traditional) in [
        (&first, &first),
        (&first, &second),
        (&second, &first),
        (&second, &second),
    ] {
        let public = component_public_key(
            &owner,
            PqKeySource::from_key(pq),
            TraditionalKeySource::from_key(traditional),
        )
        .expect("public components");
        let encapsulated = owner
            .encapsulate_with(&public, b"component-test/v1", coins(31))
            .expect("encapsulation");
        let decapsulated = decapsulate_components(
            &owner,
            PqKeySource::from_key(pq),
            TraditionalKeySource::from_key(traditional),
            &encapsulated.ciphertext,
            b"component-test/v1",
        )
        .expect("component decapsulation");
        assert_eq!(
            bytes(&encapsulated.secret).as_bytes(),
            bytes(&decapsulated).as_bytes()
        );
        assert_eq!(owner.state.keys.load(Ordering::Acquire), 2);
        assert_eq!(owner.state.operations.load(Ordering::Acquire), 0);
        let wrong_context = decapsulate_components(
            &owner,
            PqKeySource::from_key(pq),
            TraditionalKeySource::from_key(traditional),
            &encapsulated.ciphertext,
            b"component-test/v2",
        )
        .expect("different context");
        assert_ne!(
            bytes(&wrong_context).as_bytes(),
            bytes(&encapsulated.secret).as_bytes()
        );
        if !std::ptr::eq(pq, traditional) {
            let wrong_pair = pq
                .decapsulate(&encapsulated.ciphertext, b"component-test/v1")
                .expect("other pair");
            assert_ne!(
                bytes(&wrong_pair).as_bytes(),
                bytes(&encapsulated.secret).as_bytes()
            );
        }
    }
}

#[test]
fn owned_components_reject_other_runtimes_and_retain_revocation_and_implicit_rejection() {
    use expert::{component_public_key, decapsulate_components, PqKeySource, TraditionalKeySource};
    let owner = runtime(Limits::default());
    let other = runtime(Limits::default());
    let first = owner.generate_with(coins(11)).expect("first owner");
    let mut second = owner.generate_with(coins(21)).expect("second owner");
    let foreign = other
        .generate_with(coins(31))
        .expect("same-policy foreign runtime");
    assert_eq!(
        owner.policy_binding().expect("binding"),
        other.policy_binding().expect("binding")
    );
    assert!(matches!(
        component_public_key(
            &owner,
            PqKeySource::from_key(&first),
            TraditionalKeySource::from_key(&foreign)
        ),
        Err(Error::PolicyDenied)
    ));
    let public = component_public_key(
        &owner,
        PqKeySource::from_key(&first),
        TraditionalKeySource::from_key(&second),
    )
    .expect("components");
    // Both component owners agree with each other, but not with the explicit
    // runtime. Equal signed policy bytes must not join revocation authorities.
    assert!(matches!(
        component_public_key(
            &other,
            PqKeySource::from_key(&first),
            TraditionalKeySource::from_key(&second)
        ),
        Err(Error::PolicyDenied)
    ));
    let mut encapsulated = owner
        .encapsulate_with(&public, b"component-test/v1", coins(41))
        .expect("encapsulation");
    assert!(matches!(
        decapsulate_components(
            &other,
            PqKeySource::from_key(&first),
            TraditionalKeySource::from_key(&second),
            &encapsulated.ciphertext,
            b"component-test/v1"
        ),
        Err(Error::PolicyDenied)
    ));
    assert!(matches!(
        decapsulate_components(
            &owner,
            PqKeySource::from_key(&first),
            TraditionalKeySource::from_key(&foreign),
            &encapsulated.ciphertext,
            b"component-test/v1"
        ),
        Err(Error::PolicyDenied)
    ));
    *encapsulated
        .ciphertext
        .pq
        .first_mut()
        .expect("PQ ciphertext") ^= 1;
    let rejected = decapsulate_components(
        &owner,
        PqKeySource::from_key(&first),
        TraditionalKeySource::from_key(&second),
        &encapsulated.ciphertext,
        b"component-test/v1",
    )
    .expect("implicit rejection secret");
    assert_ne!(
        bytes(&rejected).as_bytes(),
        bytes(&encapsulated.secret).as_bytes()
    );
    encapsulated.ciphertext.traditional.fill(0);
    assert!(matches!(
        decapsulate_components(
            &owner,
            PqKeySource::from_key(&first),
            TraditionalKeySource::from_key(&second),
            &encapsulated.ciphertext,
            b"component-test/v1"
        ),
        Err(Error::InvalidKeyShare)
    ));
    second.close();
    assert!(matches!(
        component_public_key(
            &owner,
            PqKeySource::from_key(&first),
            TraditionalKeySource::from_key(&second)
        ),
        Err(Error::Closed)
    ));
    owner.close();
    assert!(matches!(rejected.export_for_protocol(), Err(Error::Closed)));
    assert!(matches!(
        component_public_key(
            &owner,
            PqKeySource::from_key(&first),
            TraditionalKeySource::from_key(&first)
        ),
        Err(Error::Closed)
    ));
    assert_eq!(owner.state.operations.load(Ordering::Acquire), 0);
}

#[test]
fn policy_preparation_pins_root_is_monotonic_and_abandonment_leaves_old_live() {
    let owner = runtime(Limits::default());
    for (version, seed, suffix) in [(1, 42, ""), (2, 42, ""), (2, 42, "\n"), (3, 43, "")] {
        let (policy, signature) = signed_update(version, seed, suffix);
        assert!(matches!(
            owner.prepare_policy_update(&policy, &signature),
            Err(Error::PolicyDenied)
        ));
        assert!(owner.generate_key().is_ok());
    }
    let (policy, signature) = signed_update(3, 42, "");
    let update = owner
        .prepare_policy_update(&policy, &signature)
        .expect("update");
    let (previous, next) = update.states().expect("states");
    assert_eq!(previous, owner.trusted_state());
    assert_eq!(next.version(), 3);
    drop(update);
    assert!(owner.generate_key().is_ok());
    let mut update = owner
        .prepare_policy_update(&policy, &signature)
        .expect("update");
    update.close();
    assert!(matches!(update.states(), Err(Error::Closed)));
    assert!(matches!(
        update.activate_after_persist(),
        Err(Error::Closed)
    ));
    assert!(owner.generate_key().is_ok());
}

#[test]
fn policy_activation_revokes_all_old_owners_but_not_the_replacement() {
    let owner = runtime(Limits::default());
    let key = owner.generate_key().expect("key");
    let enc = owner
        .encapsulate(key.public_key().expect("public"), b"")
        .expect("encap");
    let derived = enc
        .secret
        .derive_key(KeyPurpose::Exporter, b"app", b"")
        .expect("derived");
    let (policy3, signature3) = signed_update(3, 42, "");
    let (policy4, signature4) = signed_update(4, 42, "");
    let first = owner
        .prepare_policy_update(&policy3, &signature3)
        .expect("first");
    let other = owner
        .prepare_policy_update(&policy4, &signature4)
        .expect("other");
    // Test host CAS, only after signature verification; production storage must be durable.
    let mut stored = owner.trusted_state();
    let (expected, next) = first.states().expect("states");
    assert_eq!(stored, expected);
    stored = next;
    let replacement = first.activate_after_persist().expect("activate");
    assert_eq!(replacement.trusted_state(), stored);
    assert!(matches!(key.public_key(), Err(Error::Closed)));
    assert!(matches!(
        enc.secret.export_for_protocol(),
        Err(Error::Closed)
    ));
    assert!(matches!(derived.export_for_protocol(), Err(Error::Closed)));
    assert!(matches!(other.activate_after_persist(), Err(Error::Closed)));
    drop(owner);
    assert!(replacement.generate_key().is_ok());
    let candidate = replacement
        .prepare_policy_update(&policy4, &signature4)
        .expect("new candidate");
    replacement.close();
    assert!(matches!(
        candidate.activate_after_persist(),
        Err(Error::Closed)
    ));
}

#[test]
fn policy_owner_keeps_update_authority_out_of_runtime_aliases_and_successors() {
    let (policy, signature, root) = fixture();
    let owner = PolicyOwner::from_signed_policy(policy, signature, root, None, Limits::default())
        .expect("verified persistence owner");
    let alias = owner.runtime().expect("operational alias");
    let key = alias.generate_key().expect("ordinary operation");
    let (next, signed) = signed_update(3, 42, "");
    assert!(matches!(
        alias.prepare_policy_update(&next, &signed),
        Err(Error::UpdateOwnerRequired)
    ));
    let (foreign, foreign_signed) = signed_update(3, 43, "");
    assert!(matches!(
        owner.prepare_policy_update(&foreign, &foreign_signed),
        Err(Error::PolicyDenied)
    ));
    let first = owner
        .prepare_policy_update(&next, &signed)
        .expect("owner update");
    let (later, later_signed) = signed_update(4, 42, "");
    let other = owner
        .prepare_policy_update(&later, &later_signed)
        .expect("competing owner update");
    let (previous, persisted) = first.states().expect("exact CAS pair");
    assert_eq!(previous, owner.trusted_state());
    assert_eq!(persisted.version(), 3);
    let successor = first
        .activate_after_persist()
        .expect("test host persisted the pair");
    assert_eq!(successor.trusted_state(), persisted);
    assert!(matches!(alias.is_enabled(), Err(Error::Closed)));
    assert!(matches!(key.public_key(), Err(Error::Closed)));
    assert!(matches!(other.activate_after_persist(), Err(Error::Closed)));
    drop(owner);
    let next_alias = successor
        .runtime()
        .expect("new owner survives old-owner drop");
    assert!(next_alias.generate_key().is_ok());
    assert!(matches!(
        next_alias.prepare_policy_update(&later, &later_signed),
        Err(Error::UpdateOwnerRequired)
    ));
    drop(successor);
    assert!(matches!(next_alias.is_enabled(), Err(Error::Closed)));
}

#[test]
fn dropping_or_cancelling_owned_preparation_preserves_original_until_owner_closes() {
    let (policy, signature, root) = fixture();
    let owner = PolicyOwner::from_signed_policy(policy, signature, root, None, Limits::default())
        .expect("verified persistence owner");
    let alias = owner.runtime().expect("alias");
    let (next, signed) = signed_update(3, 42, "");
    let mut cancelled = owner
        .prepare_policy_update(&next, &signed)
        .expect("prepare");
    cancelled.close();
    assert!(matches!(cancelled.states(), Err(Error::Closed)));
    assert!(matches!(
        cancelled.activate_after_persist(),
        Err(Error::Closed)
    ));
    assert!(alias.is_enabled().expect("cancel did not revoke original"));
    drop(
        owner
            .prepare_policy_update(&next, &signed)
            .expect("abandoned preparation"),
    );
    assert!(alias.is_enabled().expect("drop did not revoke original"));
    let pending = owner
        .prepare_policy_update(&next, &signed)
        .expect("prepare before owner loss");
    drop(owner);
    assert!(matches!(
        pending.activate_after_persist(),
        Err(Error::Closed)
    ));
    assert!(matches!(
        alias.prepare_policy_update(&next, &signed),
        Err(Error::Closed)
    ));
}

#[test]
fn racing_policy_candidates_have_exactly_one_activation_winner() {
    let owner = runtime(Limits::default());
    let barrier = Arc::new(std::sync::Barrier::new(3));
    let mut workers = Vec::new();
    for version in [3, 4] {
        let (policy, signature) = signed_update(version, 42, "");
        let candidate = owner
            .prepare_policy_update(&policy, &signature)
            .expect("candidate");
        let barrier = Arc::clone(&barrier);
        workers.push(std::thread::spawn(move || {
            barrier.wait();
            candidate.activate_after_persist()
        }));
    }
    barrier.wait();
    let results: Vec<_> = workers
        .into_iter()
        .map(|worker| worker.join().expect("worker"))
        .collect();
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
    assert_eq!(
        results
            .iter()
            .filter(|result| matches!(result, Err(Error::Closed)))
            .count(),
        1
    );
    assert!(matches!(owner.generate_key(), Err(Error::Closed)));
}

#[test]
fn signed_suite_revocation_can_be_persisted_recovered_and_later_reenabled() {
    let owner = runtime(Limits::default());
    let key = owner.generate_key().expect("old key");
    let (policy, _, root) = fixture();
    let revoked = String::from_utf8(policy.clone())
        .expect("text")
        .replace("policy_version = 2", "policy_version = 3")
        .replace("ML-KEM-768", "ML-KEM-1024");
    let (sk, _) = MlDsa65::generate([42; 32]);
    let mut signature = vec![0; ML_DSA_65_SIG_LEN];
    MlDsa65
        .sign(
            &sk,
            &policy_signature_message(revoked.as_bytes()),
            &[0; 32],
            &mut signature,
        )
        .expect("sign revocation");
    let update = owner
        .prepare_policy_update(revoked.as_bytes(), &signature)
        .expect("authenticated revocation must be installable");
    let (previous, persisted) = update.states().expect("states");
    assert_eq!(previous, owner.trusted_state());
    let disabled = update
        .activate_after_persist()
        .expect("activate revocation");
    assert!(matches!(key.public_key(), Err(Error::Closed)));
    let mut entropy_calls = 0;
    assert!(matches!(
        disabled.generate_with(|_| {
            entropy_calls += 1;
            Err(Error::Entropy)
        }),
        Err(Error::PolicyDenied)
    ));
    assert_eq!(entropy_calls, 0, "disabled runtime must not draw entropy");
    // Recovering from a persisted revocation must not silently restore old rights.
    let recovered = Runtime::from_signed_policy(
        revoked.as_bytes(),
        &signature,
        root,
        Some(&persisted),
        Limits::default(),
    )
    .expect("recover authenticated disabled runtime");
    assert!(!recovered.is_enabled().expect("open configuration"));
    assert!(matches!(recovered.generate_key(), Err(Error::PolicyDenied)));
    let (allowed, signature) = signed_update(4, 42, "");
    let next = recovered
        .prepare_policy_update(&allowed, &signature)
        .expect("reenable preparation")
        .activate_after_persist()
        .expect("reenable activation");
    next.generate_key().expect("new policy permits generation");
    assert!(next.is_enabled().expect("open configuration"));
}

#[test]
fn purpose_derivation_agrees_across_peers_and_revokes_with_its_runtime() {
    let runtime = runtime(Limits::default());
    let key = runtime.generate_with(coins(7)).expect("key");
    let mut result = runtime
        .encapsulate_with(key.public_key().expect("public"), b"handshake", coins(9))
        .expect("encap");
    let mut received = key
        .decapsulate(&result.ciphertext, b"handshake")
        .expect("decap");
    let mut last = None;
    for purpose in [
        KeyPurpose::InitiatorTraffic,
        KeyPurpose::ResponderTraffic,
        KeyPurpose::InitiatorConfirmation,
        KeyPurpose::ResponderConfirmation,
        KeyPurpose::Exporter,
    ] {
        let left = result
            .secret
            .derive_key(purpose, b"app/v1/aes256", b"authenticated-transcript")
            .expect("derive");
        let right = received
            .derive_key(purpose, b"app/v1/aes256", b"authenticated-transcript")
            .expect("derive");
        assert_eq!(
            left.export_for_protocol().expect("export").as_bytes(),
            right.export_for_protocol().expect("export").as_bytes()
        );
        last = Some(left);
    }
    received.close();
    assert!(matches!(
        received.derive_key(KeyPurpose::Exporter, b"app/v1", b""),
        Err(Error::Closed)
    ));
    let mut derived = last.expect("derived owner");
    result.secret.close();
    assert!(derived.export_for_protocol().is_ok());
    runtime.close();
    assert!(matches!(derived.export_for_protocol(), Err(Error::Closed)));
    assert!(matches!(
        result
            .secret
            .derive_key(KeyPurpose::Exporter, b"app/v1", b""),
        Err(Error::Closed)
    ));
    derived.close();
    derived.close();
}

#[test]
fn purpose_derivation_rejects_invalid_shapes_and_respects_the_operation_budget() {
    let runtime = runtime(Limits {
        max_live_keys: 1,
        max_in_flight: 1,
    });
    let key = runtime.generate_key().expect("key");
    let result = runtime
        .encapsulate(key.public_key().expect("public"), b"")
        .expect("encap");
    for (label, context, expected) in [
        (vec![], vec![], Error::InvalidLength),
        (vec![b'x'; 256], vec![], Error::InvalidLength),
        (vec![b'x'], vec![0; 65537], Error::InvalidLength),
        (vec![0], vec![], Error::InvalidPurpose),
        (vec![b' '], vec![], Error::InvalidPurpose),
        (vec![0xff], vec![], Error::InvalidPurpose),
    ] {
        assert!(
            matches!(result.secret.derive_key(KeyPurpose::Exporter, &label, &context), Err(e) if e == expected)
        );
    }
    assert!(result
        .secret
        .derive_key(KeyPurpose::Exporter, &[b'x'; 255], &[0; 65536])
        .is_ok());
    for value in [0, 6, u32::MAX] {
        assert_eq!(KeyPurpose::try_from(value), Err(Error::InvalidPurpose));
    }
    let lease = runtime.state.begin().expect("reserve");
    assert!(matches!(
        result.secret.derive_key(KeyPurpose::Exporter, b"app", b""),
        Err(Error::ResourceLimit)
    ));
    drop(lease);
    let mut derived = result
        .secret
        .derive_key(KeyPurpose::Exporter, b"app", b"")
        .expect("lease released");
    derived.close();
    assert!(matches!(derived.export_for_protocol(), Err(Error::Closed)));
}

#[test]
fn same_document_signed_by_another_root_does_not_share_application_keys() {
    let runtime = runtime(Limits::default());
    let (policy, _, _) = fixture();
    let (sk, root) = MlDsa65::generate([43; 32]);
    let mut signature = vec![0; ML_DSA_65_SIG_LEN];
    MlDsa65
        .sign(
            &sk,
            &policy_signature_message(policy),
            &[0; 32],
            &mut signature,
        )
        .expect("sign");
    let other = Runtime::from_signed_policy(policy, &signature, &root, None, Limits::default())
        .expect("other root");
    let key = runtime.generate_with(coins(7)).expect("key");
    let peer = key.public_key().expect("public");
    let first = runtime
        .encapsulate_with(peer, b"context", coins(9))
        .expect("encap");
    let second = other
        .encapsulate_with(peer, b"context", coins(9))
        .expect("encap");
    // The existing ContextBound protocol bytes are unchanged; the new KDF binds the root.
    assert_eq!(
        bytes(&first.secret).as_bytes(),
        bytes(&second.secret).as_bytes()
    );
    let left = first
        .secret
        .derive_key(KeyPurpose::Exporter, b"app", b"")
        .expect("derive");
    let right = second
        .secret
        .derive_key(KeyPurpose::Exporter, b"app", b"")
        .expect("derive");
    assert_ne!(
        left.export_for_protocol().expect("export").as_bytes(),
        right.export_for_protocol().expect("export").as_bytes()
    );
}

#[test]
fn verifies_signature_root_and_monotonic_state() {
    let (policy, signature, root) = fixture();
    let mut changed = policy.clone();
    changed.push(b' ');
    assert!(matches!(
        Runtime::from_signed_policy(&changed, signature, root, None, Limits::default()),
        Err(Error::PolicyDenied)
    ));
    assert!(matches!(
        Runtime::from_signed_policy(
            policy,
            signature,
            &vec![0; root.len()],
            None,
            Limits::default()
        ),
        Err(Error::PolicyDenied)
    ));
    let current = runtime(Limits::default()).trusted_state();
    assert!(Runtime::from_signed_policy(
        policy,
        signature,
        root,
        Some(&current),
        Limits::default()
    )
    .is_ok());
    for previous in [
        TrustedPolicyState::new(3, [0; 32]).expect("state"),
        TrustedPolicyState::new(2, [0; 32]).expect("state"),
    ] {
        assert!(matches!(
            Runtime::from_signed_policy(
                policy,
                signature,
                root,
                Some(&previous),
                Limits::default()
            ),
            Err(Error::PolicyDenied)
        ));
    }
    assert!(matches!(
        Runtime::from_signed_policy(&[1; 40], signature, root, None, Limits::default()),
        Err(Error::PolicyDenied)
    ));
}

#[test]
fn malformed_policy_shapes_match_foreign_sdk_length_errors() {
    let (policy, signature, root) = fixture();
    for (policy, signature, root) in [
        (Vec::new(), signature.clone(), root.clone()),
        (vec![1; 65_537], signature.clone(), root.clone()),
        (policy.clone(), Vec::new(), root.clone()),
        (policy.clone(), signature.clone(), vec![0; 1951]),
    ] {
        assert!(matches!(
            Runtime::from_signed_policy(&policy, &signature, &root, None, Limits::default()),
            Err(Error::InvalidLength)
        ));
    }
}

#[test]
fn owned_streamed_path_matches_original_serialized_staged_path() {
    let runtime = runtime(Limits::default());
    let key = runtime.generate_with(coins(7)).expect("key");
    let (old_sk, old_pk) = MlKem768::generate_zeroizing(&[7; 64]).expect("old key");
    let old_trad = X25519::public_key(&[8; 32]);
    let kem = HybridKem::<_, _, Sha3_256Xof>::new(
        &MlKem768,
        &X25519,
        Profile::ContextBound,
        DEFAULT_SUITE_ID,
        2,
    )
    .expect("old kem");
    for len in [0, 1, 135, 136, 137, 4096, MAX_APPLICATION_CONTEXT_BYTES] {
        let context = vec![0x5a; len];
        let mut wrapped = vec![0; policy_bound_context_len(len).expect("bounded")];
        encode_policy_bound_context(&runtime.trusted_state().digest(), &context, &mut wrapped)
            .expect("context");
        let result = runtime
            .encapsulate_with(key.public_key().expect("public"), &context, coins(9))
            .expect("encap");
        let mut ct_pq = [0; ML_KEM_768_CT_LEN];
        let mut ct_trad = [0; 32];
        let old_secret = kem
            .encapsulate(
                &old_pk,
                &old_trad,
                &wrapped,
                &[9; 32],
                &[10; 32],
                &mut ct_pq,
                &mut ct_trad,
            )
            .expect("old encap");
        assert_eq!(result.ciphertext.pq, ct_pq);
        assert_eq!(result.ciphertext.traditional, ct_trad);
        assert_eq!(bytes(&result.secret).as_bytes(), old_secret.as_bytes());
        let decoded = key
            .decapsulate(&result.ciphertext, &context)
            .expect("owned decap");
        assert_eq!(bytes(&decoded).as_bytes(), old_secret.as_bytes());
        let old_decoded = kem
            .decapsulate(
                q_periapt_kem::PqSecretKey::new(old_sk.as_bytes()),
                PqCiphertext::new(&ct_pq),
                q_periapt_kem::PqPublicKey::new(&old_pk),
                TradSecretKey::new(&[8; 32]),
                TradCiphertext::new(&ct_trad),
                TradPublicKey::new(&old_trad),
                &wrapped,
            )
            .expect("old decap");
        assert_eq!(bytes(&decoded).as_bytes(), old_decoded.as_bytes());
    }
}

#[test]
fn implicit_rejection_and_public_failure_semantics_are_preserved() {
    let runtime = runtime(Limits::default());
    let key = runtime.generate_key().expect("platform key");
    let result = runtime
        .encapsulate(key.public_key().expect("public"), b"test/session")
        .expect("encap");
    let mut bad = result.ciphertext.clone();
    *bad.pq.first_mut().expect("ciphertext byte") ^= 1;
    let rejected = key
        .decapsulate(&bad, b"test/session")
        .expect("implicit rejection succeeds");
    assert_ne!(
        bytes(&rejected).as_bytes(),
        bytes(&result.secret).as_bytes()
    );
    assert_eq!(
        bytes(&rejected).as_bytes(),
        bytes(&key.decapsulate(&bad, b"test/session").expect("repeat")).as_bytes()
    );
    bad.traditional.fill(0);
    assert!(matches!(
        key.decapsulate(&bad, b"test/session"),
        Err(Error::InvalidKeyShare)
    ));
    assert_ne!(
        bytes(&result.secret).as_bytes(),
        bytes(
            &key.decapsulate(&result.ciphertext, b"other")
                .expect("different binding")
        )
        .as_bytes()
    );
    let large = vec![0; MAX_APPLICATION_CONTEXT_BYTES + 1];
    assert!(matches!(
        runtime.encapsulate(key.public_key().expect("public"), &large),
        Err(Error::InvalidLength)
    ));
    assert!(matches!(
        key.decapsulate(&result.ciphertext, &large),
        Err(Error::InvalidLength)
    ));
    assert!(matches!(
        Ciphertext::from_bytes(&[0; 12]),
        Err(Error::InvalidLength)
    ));
}

#[test]
fn keygen_draw_matches_the_two_reserved_segments_and_checks_quota_first() {
    let owner = runtime(Limits {
        max_live_keys: 1,
        max_in_flight: 1,
    });
    let failed = owner.generate_from_entropy(|out| {
        assert_eq!(out.len(), 96);
        out.fill(0xaa);
        Err(Error::Entropy)
    });
    assert!(matches!(failed, Err(Error::Entropy)));
    let key = owner
        .generate_from_entropy(|out| {
            assert_eq!(out.len(), 96);
            let (seed, scalar) = out.split_at_mut(64);
            seed.fill(7);
            scalar.fill(8);
            Ok(())
        })
        .expect("quota recovered");
    let mut calls = 0;
    let denied = owner.generate_from_entropy(|_| {
        calls += 1;
        Err(Error::Entropy)
    });
    assert!(matches!(denied, Err(Error::ResourceLimit)));
    assert_eq!(calls, 0);
    let public = key.public_key().expect("open").to_bytes();
    let private = expert::export_expanded(&key).expect("test key");
    drop(key);

    let mut segments = Vec::new();
    let mut rng = coins(7);
    let replay = owner
        .generate_with(|out| {
            segments.push(out.len());
            rng(out)
        })
        .expect("two segments");
    assert_eq!(segments, [64, 32]);
    assert_eq!(replay.public_key().expect("open").to_bytes(), public);
    let replay_private = expert::export_expanded(&replay).expect("replayed test key");
    assert!(private.as_bytes() == replay_private.as_bytes());
}

#[test]
fn single_encapsulation_draw_matches_two_replay_draws() {
    let owner = runtime(Limits::default());
    let key = owner.generate_with(coins(7)).expect("key");
    let peer = key.public_key().expect("public");
    let mut segments = Vec::new();
    let mut rng = coins(9);
    let replay = owner
        .encapsulate_with(peer, b"ctx", |out| {
            segments.push(out.len());
            rng(out)
        })
        .expect("replay");
    assert_eq!(segments, [32, 32]);
    assert_eq!(
        replay.ciphertext.traditional,
        x25519_public(&[10; 32]).expect("second segment is the scalar")
    );

    let calls = std::cell::Cell::new(0);
    let fill = |out: &mut [u8]| {
        calls.set(calls.get() + 1);
        assert_eq!(out.len(), 64);
        let (coins, scalar) = out.split_at_mut(32);
        coins.fill(9);
        scalar.fill(10);
        Ok(())
    };
    let check = |sent: Encapsulation| {
        assert_eq!(calls.replace(0), 1);
        assert_eq!(sent.ciphertext.to_bytes(), replay.ciphertext.to_bytes());
        assert!(bytes(&sent.secret).as_bytes() == bytes(&replay.secret).as_bytes());
    };
    for _ in 0..2 {
        let sent = owner
            .encapsulate_from_entropy(peer, b"ctx", fill)
            .expect("single draw");
        check(sent);
    }
    #[cfg(feature = "prepared-peer")]
    {
        let prepared = owner.prepare_peer(peer).expect("prepare");
        let sent = prepared
            .encapsulate_from_entropy(b"ctx", fill)
            .expect("prepared single draw");
        check(sent);
    }
}

#[test]
fn encapsulation_checks_admission_before_entropy_and_recovers_quota() {
    let mut rt = runtime(Limits {
        max_live_keys: 1,
        max_in_flight: 1,
    });
    let key = rt.generate_with(coins(7)).expect("key");
    let peer = key.public_key().expect("public").clone();
    drop(key);

    let mut draws = 0;
    let failed = rt.encapsulate_with(&peer, b"ctx", |out| {
        assert_eq!(out.len(), 32);
        out.fill(0xaa);
        draws += 1;
        if draws == 2 {
            Err(Error::Entropy)
        } else {
            Ok(())
        }
    });
    assert!(matches!(failed, Err(Error::Entropy)));
    assert_eq!(draws, 2);
    assert_eq!(rt.state.operations.load(Ordering::Acquire), 0);

    let calls = std::cell::Cell::new(0);
    let send = |owner: &Runtime, context: &[u8]| {
        owner
            .encapsulate_from_entropy(&peer, context, |out| {
                calls.set(calls.get() + 1);
                assert_eq!(owner.state.operations.load(Ordering::Acquire), 1);
                assert_eq!(out.len(), 64);
                out.fill(0xaa);
                Err(Error::Entropy)
            })
            .err()
    };
    assert_eq!(send(&rt, b"ctx"), Some(Error::Entropy));
    assert_eq!(calls.replace(0), 1);
    assert_eq!(rt.state.operations.load(Ordering::Acquire), 0);

    let busy = rt.state.begin().expect("quota recovered");
    assert_eq!(send(&rt, b"ctx"), Some(Error::ResourceLimit));
    drop(busy);
    let large = vec![0; MAX_APPLICATION_CONTEXT_BYTES + 1];
    assert_eq!(send(&rt, &large), Some(Error::InvalidLength));

    let state = Arc::get_mut(&mut rt.state).expect("sole owner");
    state.configuration = Configuration::Disabled(state.configuration.trusted_state());
    assert_eq!(send(&rt, b"ctx"), Some(Error::PolicyDenied));
    rt.close();
    assert_eq!(send(&rt, b"ctx"), Some(Error::Closed));
    assert_eq!(calls.get(), 0);
}

#[test]
fn entropy_failure_returns_quota_and_never_publishes_a_key_or_result() {
    let runtime = runtime(Limits {
        max_live_keys: 1,
        max_in_flight: 1,
    });
    let mut calls = 0;
    let failed = runtime.generate_with(|out| {
        out.fill(0xaa);
        calls += 1;
        if calls == 2 {
            Err(Error::Entropy)
        } else {
            Ok(())
        }
    });
    assert!(matches!(failed, Err(Error::Entropy)));
    assert_eq!(runtime.state.keys.load(Ordering::Acquire), 0);
    assert_eq!(runtime.state.operations.load(Ordering::Acquire), 0);
    let key = runtime.generate_key().expect("quota recovered");
    assert!(matches!(
        runtime.encapsulate_with(key.public_key().expect("public"), b"ctx", |_| Err(
            Error::Entropy
        )),
        Err(Error::Entropy)
    ));
    assert_eq!(runtime.state.operations.load(Ordering::Acquire), 0);
}

#[test]
fn concurrent_key_admission_keeps_the_exact_limit_and_recovers_capacity() {
    let owner = runtime(Limits {
        max_live_keys: 3,
        max_in_flight: 16,
    });
    let start = std::sync::Barrier::new(17);
    let results = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..16)
            .map(|_| {
                scope.spawn(|| {
                    start.wait();
                    owner.generate_key()
                })
            })
            .collect();
        start.wait();
        workers
            .into_iter()
            .map(|worker| worker.join().expect("key worker"))
            .collect::<Vec<_>>()
    });
    assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 3);
    assert!(results
        .iter()
        .all(|result| matches!(result, Ok(_) | Err(Error::ResourceLimit))));
    assert_eq!(owner.state.keys.load(Ordering::Acquire), 3);
    drop(results);
    assert_eq!(owner.state.keys.load(Ordering::Acquire), 0);
    assert!(owner.generate_key().is_ok());
}

#[test]
fn close_drop_and_resource_bounds_are_enforced() {
    let runtime = runtime(Limits {
        max_live_keys: 1,
        max_in_flight: 1,
    });
    let mut key = runtime.generate_key().expect("key");
    assert!(matches!(runtime.generate_key(), Err(Error::ResourceLimit)));
    let result = runtime
        .encapsulate(key.public_key().expect("public"), b"ctx")
        .expect("encap");
    key.close();
    key.close();
    assert!(matches!(key.public_key(), Err(Error::Closed)));
    assert!(matches!(
        key.decapsulate(&result.ciphertext, b"ctx"),
        Err(Error::Closed)
    ));
    let other = runtime.generate_key().expect("slot reused");
    let held = runtime.state.begin().expect("admit");
    assert!(matches!(
        other.decapsulate(&result.ciphertext, b"ctx"),
        Err(Error::ResourceLimit)
    ));
    drop(held);
    let mut secret = result.secret;
    secret.close();
    secret.close();
    assert!(matches!(secret.export_for_protocol(), Err(Error::Closed)));
    drop(runtime);
    assert!(matches!(other.public_key(), Err(Error::Closed)));
    assert!(matches!(
        other.decapsulate(&result.ciphertext, b"ctx"),
        Err(Error::Closed)
    ));
}

#[test]
fn runtime_revocation_also_closes_retained_secret_exports() {
    let runtime = runtime(Limits::default());
    let key = runtime.generate_key().expect("key");
    let result = runtime
        .encapsulate(key.public_key().expect("public"), b"ctx")
        .expect("encapsulation");
    let recovered = key
        .decapsulate(&result.ciphertext, b"ctx")
        .expect("decapsulation");
    runtime.close();
    assert!(matches!(
        result.secret.export_for_protocol(),
        Err(Error::Closed)
    ));
    assert!(matches!(
        recovered.export_for_protocol(),
        Err(Error::Closed)
    ));
}

#[test]
fn close_during_admitted_operation_does_not_free_live_storage() {
    let runtime = Arc::new(runtime(Limits {
        max_live_keys: 1,
        max_in_flight: 1,
    }));
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (resume_tx, resume_rx) = std::sync::mpsc::channel();
    let worker_runtime = Arc::clone(&runtime);
    let worker = std::thread::spawn(move || {
        let mut first = true;
        worker_runtime.generate_with(|out| {
            if first {
                first = false;
                entered_tx.send(()).expect("entered");
                resume_rx.recv().expect("resume");
            }
            getrandom::fill(out).map_err(|_| Error::Entropy)
        })
    });
    entered_rx
        .recv_timeout(std::time::Duration::from_secs(5))
        .expect("worker active");
    assert!(matches!(runtime.generate_key(), Err(Error::ResourceLimit)));
    runtime.close();
    assert!(matches!(runtime.generate_key(), Err(Error::Closed)));
    resume_tx.send(()).expect("resume");
    let key = worker
        .join()
        .expect("join")
        .expect("already admitted work finishes");
    assert!(matches!(key.public_key(), Err(Error::Closed)));
    drop(key);
    assert_eq!(runtime.state.keys.load(Ordering::Acquire), 0);
    assert_eq!(runtime.state.operations.load(Ordering::Acquire), 0);
}

#[test]
fn owned_public_wire_exports_match_and_are_independent() {
    for salt in [0_u8, 1, 127, 255] {
        let pk: Vec<_> = (0..PUBLIC_KEY_LEN)
            .map(|i| (i as u8).wrapping_mul(37).wrapping_add(salt))
            .collect();
        let ct: Vec<_> = (0..CIPHERTEXT_LEN)
            .map(|i| (i as u8).wrapping_mul(71).wrapping_add(salt))
            .collect();
        let key = PublicKey::from_bytes(&pk).expect("valid public framing");
        let ciphertext = Ciphertext::from_bytes(&ct).expect("valid ciphertext framing");

        let mut detached_key = key.to_vec();
        let mut detached_ct = ciphertext.to_vec();
        assert_eq!(detached_key, pk);
        assert_eq!(detached_ct, ct);
        assert_eq!(detached_key.as_slice(), key.to_bytes());
        assert_eq!(detached_ct.as_slice(), ciphertext.to_bytes());
        detached_key.fill(0);
        detached_ct.fill(0);
        assert_eq!(key.to_vec(), pk);
        assert_eq!(ciphertext.to_vec(), ct);
    }
}

#[test]
fn public_wire_framing_still_rejects_short_and_long_inputs() {
    for len in [0, PUBLIC_KEY_LEN - 1, PUBLIC_KEY_LEN + 1] {
        assert!(matches!(
            PublicKey::from_bytes(&vec![0; len]),
            Err(Error::InvalidLength)
        ));
    }
    for len in [0, CIPHERTEXT_LEN - 1, CIPHERTEXT_LEN + 1] {
        assert!(matches!(
            Ciphertext::from_bytes(&vec![0; len]),
            Err(Error::InvalidLength)
        ));
    }
}

#[cfg(all(
    feature = "portable-one-shot",
    target_arch = "x86_64",
    target_os = "linux",
    target_env = "gnu",
    target_vendor = "unknown",
    target_pointer_width = "64",
    any(not(feature = "linux-x86_64-avx2"), feature = "linux-x86_64-split"),
    not(feature = "linux-x86_64-avx512")
))]
#[test]
fn one_shot_context_matches_independent_streaming_hash() {
    use q_periapt_backends::StreamingSha3_256Xof;

    let rt = runtime(Limits::default());
    let key = rt.generate_with(coins(23)).expect("key");
    let peer = key.public_key().expect("peer");
    for n in [0, 1, 135, 136, 137, 4096, MAX_APPLICATION_CONTEXT_BYTES] {
        let context = vec![73; n];
        let expected = rt
            .encapsulate_using::<_, _, StreamingSha3_256Xof>(
                peer,
                &context,
                coins(81),
                &MlKem768,
                &X25519,
            )
            .expect("Rust transcript");
        let sent = rt
            .encapsulate_with(peer, &context, coins(81))
            .expect("one-shot");
        let opened = key
            .decapsulate(&expected.ciphertext, &context)
            .expect("decapsulate");
        assert!(sent.ciphertext.to_bytes() == expected.ciphertext.to_bytes());
        assert!(bytes(&sent.secret).as_bytes() == bytes(&expected.secret).as_bytes());
        assert!(bytes(&opened).as_bytes() == bytes(&expected.secret).as_bytes());
    }
}

#[cfg(feature = "prepared-peer")]
mod prepared_peer {
    use super::*;
    use q_periapt_core::Xof256;

    fn check_pair(a: &Encapsulation, b: &Encapsulation) {
        assert!(a.ciphertext.to_bytes() == b.ciphertext.to_bytes());
        assert!(bytes(&a.secret).as_bytes() == bytes(&b.secret).as_bytes());
    }

    #[test]
    fn peer_digest_matches_streaming_at_rate_boundaries() {
        for n in [0, 1, 7, 8, 135, 136, 137, 271, 272, 273, 2521, 65536, 68114] {
            let data: Vec<_> = (0..n).map(|i| (i % 251) as u8).collect();
            let mut control = q_periapt_backends::StreamingSha3_256Xof::new();
            control.absorb(&data);
            let expected = control.squeeze32();
            for step in [1, 7, 32, 135, 136, 137, 3200] {
                let mut d = prepared::Digest256::new();
                d.absorb(&[]);
                for chunk in data.chunks(step) {
                    d.absorb(chunk);
                }
                assert!(expected == d.squeeze32());
            }
        }
    }

    #[cfg(feature = "linux-x86_64-split")]
    #[test]
    fn batch_plan_keeps_per_send_admission() -> Result<(), Error> {
        let rt = runtime(Limits {
            max_live_keys: 1,
            max_in_flight: 1,
        });
        let key = rt.generate_with(coins(9))?;
        let pk = key.public_key()?;
        assert!(matches!(rt.batch_sender(pk, 0), Err(Error::InvalidLength)));
        let oversized = vec![0; MAX_APPLICATION_CONTEXT_BYTES + 1];
        for n in [1, 2, 3, 8] {
            let sender = rt.batch_sender(pk, n)?.expect("generated recipient");
            assert_eq!(sender.uses_prepared_peer(), n >= 2);
            assert_eq!(sender.uses_compact(), n >= 3);
            let busy = rt.state.begin()?;
            assert!(matches!(rt.batch_sender(pk, n), Err(Error::ResourceLimit)));
            assert!(matches!(
                sender.encapsulate(b"x"),
                Err(Error::ResourceLimit)
            ));
            drop(busy);
            assert!(matches!(
                sender.encapsulate(&oversized),
                Err(Error::InvalidLength)
            ));
            let first = sender.encapsulate(b"first")?;
            let again = sender.encapsulate(b"first")?;
            assert!(first.ciphertext.to_bytes() != again.ciphertext.to_bytes());
            for i in 0..n {
                let context = i.to_le_bytes();
                let sent = sender.encapsulate(&context)?;
                let got = key.decapsulate(&sent.ciphertext, &context)?;
                assert!(bytes(&got).as_bytes() == bytes(&sent.secret).as_bytes());
            }
        }
        let direct = rt.batch_sender(pk, 1)?.expect("direct");
        let prepared = rt.batch_sender(pk, 2)?.expect("prepared");
        let compact = rt.batch_sender(pk, 3)?.expect("compact");
        rt.close();
        for sender in [direct, prepared, compact] {
            assert!(matches!(sender.encapsulate(b"x"), Err(Error::Closed)));
        }
        Ok(())
    }

    #[cfg(feature = "linux-x86_64-split")]
    #[test]
    fn batch_plan_never_substitutes_a_missing_table() -> Result<(), Error> {
        let rt = runtime(Limits::default());
        let key = rt.generate_with(coins(11))?;
        let mut pk = key.public_key()?.clone();
        pk.traditional = [0; 32];
        assert!(matches!(
            rt.batch_sender(&pk, 3),
            Err(Error::InvalidKeyShare)
        ));
        let sender = rt.batch_sender(&pk, 1)?.expect("direct");
        assert!(matches!(
            sender.encapsulate(b"zero"),
            Err(Error::InvalidKeyShare)
        ));
        let mut unsupported = 0;
        for i in 2..=33 {
            pk.traditional[0] = i;
            let mut prepared = rt.prepare_peer(&pk)?;
            let installed = prepared.precompute_x25519_with(X25519Precomputation::Compact)?;
            let plan = rt.batch_sender(&pk, 3)?;
            assert_eq!(plan.is_some(), installed);
            if !installed {
                let pair = rt.batch_sender(&pk, 2)?.expect("no table requested");
                assert!(pair.uses_prepared_peer());
                assert!(!pair.uses_compact());
                pair.encapsulate(b"ordinary")?;
                unsupported += 1;
            }
        }
        assert!(unsupported > 0);
        Ok(())
    }

    #[test]
    fn prepared_peer_equality_and_roundtrip() {
        let rt = runtime(Limits::default());
        for i in 1..=8 {
            let key = rt.generate_with(coins(i)).expect("key");
            let peer = key.public_key().expect("key");
            let mut fast = rt.prepare_peer(peer).expect("prepare");
            let ctx = vec![i; 136 * usize::from(i)];
            let direct = rt.encapsulate_with(peer, &ctx, coins(123)).expect("direct");
            check_pair(
                &direct,
                &fast.encapsulate_with(&ctx, coins(123)).expect("prepared"),
            );
            assert!(fast.precompute_x25519().expect("table"));
            assert!(fast.precompute_x25519().expect("repeated"));
            for len in [0, 1, 135, 136, 137, 2048, MAX_APPLICATION_CONTEXT_BYTES] {
                let ctx = vec![i; len];
                let x = rt
                    .encapsulate_with(peer, &ctx, coins(i + 63))
                    .expect("direct");
                let y = fast.encapsulate_with(&ctx, coins(i + 63)).expect("table");
                check_pair(&x, &y);
                check_pair(
                    &x,
                    &fast.rust_hash(&ctx, coins(i + 63)).expect("rust digest"),
                );
                let z = key.decapsulate(&y.ciphertext, &ctx).expect("decap");
                assert!(bytes(&z).as_bytes() == bytes(&y.secret).as_bytes());
            }
            let a = fast.encapsulate(&ctx).expect("platform entropy");
            let b = fast.encapsulate(&ctx).expect("platform entropy");
            assert!(a.ciphertext.to_bytes() != b.ciphertext.to_bytes());
        }
    }

    #[test]
    fn prepared_peer_rechecks_limits_close_and_entropy() {
        let rt = runtime(Limits {
            max_live_keys: 1,
            max_in_flight: 1,
        });
        let key = rt.generate_with(coins(8)).expect("key");
        let pk = key.public_key().expect("key");
        let mut fast = rt.prepare_peer(pk).expect("prepare");
        let busy = rt.state.begin().expect("lease");
        assert!(matches!(rt.prepare_peer(pk), Err(Error::ResourceLimit)));
        assert!(matches!(
            fast.encapsulate(b"busy"),
            Err(Error::ResourceLimit)
        ));
        assert_eq!(fast.precompute_x25519(), Err(Error::ResourceLimit));
        drop(busy);
        assert!(matches!(
            fast.encapsulate_with(&vec![0; MAX_APPLICATION_CONTEXT_BYTES + 1], |_| Err(
                Error::Entropy
            )),
            Err(Error::InvalidLength)
        ));
        let mut draws = 0;
        assert!(matches!(
            fast.encapsulate_with(b"test", |out| {
                draws += 1;
                out.fill(42);
                if draws == 2 {
                    Err(Error::Entropy)
                } else {
                    Ok(())
                }
            }),
            Err(Error::Entropy)
        ));
        assert_eq!(draws, 2);
        rt.close();
        assert!(matches!(rt.prepare_peer(pk), Err(Error::Closed)));
        assert!(matches!(
            fast.encapsulate_with(b"closed", |_| Err(Error::Entropy)),
            Err(Error::Closed)
        ));
        assert_eq!(fast.precompute_x25519(), Err(Error::Closed));
    }

    #[test]
    fn prepared_peer_requires_rebinding_after_policy_activation() -> Result<(), Error> {
        use X25519Precomputation::{Compact, Full};

        fn prepare_recipient<'a>(
            rt: &'a Runtime,
            key: &'a PublicKey,
            table: Option<X25519Precomputation>,
        ) -> Result<PreparedPeer<'a>, Error> {
            let mut peer = rt.prepare_peer(key)?;
            if let Some(choice) = table {
                // Accept ordinary X25519 on Ok(false) and propagate errors.
                peer.precompute_x25519_with(choice)?;
            }
            Ok(peer)
        }

        let rt = runtime(Limits::default());
        let key = rt.generate_with(coins(31))?;
        let encoded = key.public_key()?.to_bytes();
        let pk = PublicKey::from_bytes(&encoded)?;
        let mut peer = prepare_recipient(&rt, &pk, Some(Compact))?;
        assert_eq!(peer.x25519_precomputation(), Some(Compact));

        let (policy, signature) = signed_update(3, 42, "");
        let update = rt.prepare_policy_update(&policy, &signature)?;
        let sent = peer.encapsulate(b"app/first")?;
        let opened = key.decapsulate(&sent.ciphertext, b"app/first")?;
        assert!(bytes(&opened).as_bytes() == bytes(&sent.secret).as_bytes());

        // Simulate the host's atomic state comparison and commit.
        let mut stored = rt.trusted_state();
        let (previous, next) = update.states()?;
        assert_eq!(stored, previous);
        stored = next;
        let successor = update.activate_after_persist()?;
        assert_eq!(successor.trusted_state(), stored);
        let ctx = b"app/second";
        assert!(matches!(peer.encapsulate(ctx), Err(Error::Closed)));
        assert_eq!(peer.precompute_x25519_with(Compact), Err(Error::Closed));
        assert_eq!(peer.precompute_x25519_with(Full), Err(Error::Closed));

        // Keep the public bytes fixed to isolate the runtime change.
        let direct = successor.encapsulate_with(&pk, ctx, coins(73))?;
        for choice in [None, Some(Compact), Some(Full)] {
            let rebound = prepare_recipient(&successor, &pk, choice)?;
            assert_eq!(rebound.x25519_precomputation(), choice);
            let sent = rebound.encapsulate_with(ctx, coins(73))?;
            check_pair(&direct, &sent);
        }
        Ok(())
    }

    #[test]
    fn prepared_peer_checks_public_inputs_and_twists() {
        let rt = runtime(Limits::default());
        let key = rt.generate_with(coins(11)).expect("key");
        let mut pk = key.public_key().expect("key").clone();
        let original = pk.traditional;
        pk.traditional = [0; 32];
        let mut zero = rt.prepare_peer(&pk).expect("pq");
        assert_eq!(zero.precompute_x25519(), Err(Error::InvalidKeyShare));
        assert!(matches!(
            zero.encapsulate_with(b"zero", coins(1)),
            Err(Error::InvalidKeyShare)
        ));
        let mut lifts = 0;
        let mut twists = 0;
        for i in 2..=33 {
            pk.traditional = [0; 32];
            pk.traditional[0] = i;
            let mut p = rt.prepare_peer(&pk).expect("pq");
            if p.precompute_x25519().expect("not small order") {
                lifts += 1;
            } else {
                twists += 1;
            }
            let a = rt.encapsulate_with(&pk, b"u", coins(i)).expect("direct");
            let b = p.encapsulate_with(b"u", coins(i)).expect("peer");
            check_pair(&a, &b);
        }
        assert!(lifts > 0 && twists > 0);
        pk.traditional = original;
        pk.traditional[31] |= 128;
        let mut high = rt.prepare_peer(&pk).expect("pq");
        assert!(high.precompute_x25519().expect("table"));
        check_pair(
            &rt.encapsulate_with(&pk, b"bit", coins(11)).expect("direct"),
            &high.encapsulate_with(b"bit", coins(11)).expect("peer"),
        );
        pk.pq[0] = 1;
        pk.pq[1] = (pk.pq[1] & 0xf0) | 0x0d;
        assert!(matches!(rt.prepare_peer(&pk), Err(Error::InvalidKeyShare)));
    }

    #[test]
    fn compact_matches_full_and_one_shot_across_table_changes() {
        use X25519Precomputation::{Compact, Full};
        let rt = runtime(Limits::default());
        let key = rt.generate_with(coins(31)).expect("key");
        let mut pk = key.public_key().expect("peer").clone();
        for u in 0..=34u8 {
            pk.traditional = [0; 32];
            pk.traditional[0] = u;
            let mut p = rt.prepare_peer(&pk).expect("pq");
            assert_eq!(p.x25519_precomputation(), None);
            assert_eq!(
                p.ml_kem_implementation_id(),
                q_periapt_backends::ml_kem_active_implementation_id()
            );
            if u < 2 {
                assert_eq!(
                    p.precompute_x25519_with(Compact),
                    Err(Error::InvalidKeyShare)
                );
                continue;
            }
            let installed = p.precompute_x25519_with(Compact).expect("prepare");
            for mode in [Compact, Full, Compact] {
                assert_eq!(p.precompute_x25519_with(mode), Ok(installed));
                assert_eq!(p.x25519_precomputation(), installed.then_some(mode));
                for seed in [0, 1, 0x77, 0x80, 0x88, 0xff] {
                    let fill = |out: &mut [u8]| {
                        out.fill(seed);
                        Ok(())
                    };
                    check_pair(
                        &rt.encapsulate_with(&pk, b"table", fill).expect("direct"),
                        &p.encapsulate_with(b"table", fill).expect("prepared"),
                    );
                }
            }
        }
        rt.close();
        assert!(matches!(rt.prepare_peer(&pk), Err(Error::Closed)));
    }

    #[test]
    fn compact_release_roundtrip_identifies_bound_provider() {
        let rt = runtime(Limits::default());
        let key = rt.generate_key().expect("key");
        let pk = key.public_key().expect("public");
        let mut peer = rt.prepare_peer(pk).expect("peer");
        let provider = peer.ml_kem_implementation_id();
        assert_eq!(
            provider,
            q_periapt_backends::ml_kem_active_implementation_id()
        );
        assert_eq!(peer.x25519_precomputation(), None);
        use X25519Precomputation::{Compact, Full};
        for mode in [Compact, Full, Compact] {
            assert!(peer.precompute_x25519_with(mode).expect("install"));
            assert_eq!(peer.x25519_precomputation(), Some(mode));
            for i in 0..16u8 {
                let context = [0x46, i];
                let encapsulated = peer.encapsulate(&context).expect("encapsulate");
                let plain = key
                    .decapsulate(&encapsulated.ciphertext, &context)
                    .expect("decapsulate");
                assert!(bytes(&encapsulated.secret).as_bytes() == bytes(&plain).as_bytes());
            }
            assert_eq!(peer.ml_kem_implementation_id(), provider);
        }
        println!("QP_BOUND,{provider},Compact-Full-Compact,48");
    }

    #[test]
    fn shared_prepared_peer_is_read_only_across_threads() {
        let rt = runtime(Limits::default());
        let key = rt.generate_with(coins(31)).expect("key");
        let pk = key.public_key().expect("pk");
        let mut peer = rt.prepare_peer(pk).expect("prepared");
        assert!(peer.precompute_x25519().expect("table"));
        let p = &peer;
        std::thread::scope(|scope| {
            for i in 0..4u8 {
                let r = &rt;
                scope.spawn(move || {
                    for j in 0..16u8 {
                        let m = 16 * i + j;
                        check_pair(
                            &r.encapsulate_with(pk, b"share", coins(m)).expect("direct"),
                            &p.encapsulate_with(b"share", coins(m)).expect("prepared"),
                        );
                    }
                });
            }
        });
    }
}

#[cfg(all(feature = "prepared-peer", qperiapt_performance_evidence))]
#[test]
fn prepared_peer_measurements() {
    use std::{hint::black_box, time::Instant};
    let rt = runtime(Limits::default());
    let key = rt.generate_with(coins(113)).expect("key");
    let pk = key.public_key().expect("peer");
    let basic = rt.prepare_peer(pk).expect("prepare");
    let mut table = rt.prepare_peer(pk).expect("prepare");
    let (choice, tbytes) = match std::env::var("QP_TABLE").as_deref() {
        Ok("compact") => (
            X25519Precomputation::Compact,
            std::mem::size_of::<prepared::CompactRows>(),
        ),
        Ok("full") | Err(std::env::VarError::NotPresent) => (
            X25519Precomputation::Full,
            std::mem::size_of::<curve25519_dalek::edwards::EdwardsBasepointTable>(),
        ),
        _ => unreachable!("unknown X25519 benchmark table"),
    };
    assert!(table.precompute_x25519_with(choice).expect("table"));
    assert_eq!(table.x25519_precomputation(), Some(choice));
    println!("QP_TABLE,{choice:?}");
    let seed = std::env::var("QP_PUBLIC_ORDER")
        .unwrap_or_else(|_| "203040".into())
        .parse::<u64>()
        .expect("seed");
    let mut order = seed;
    let mut counter = 0u64;
    println!(
        "QP_SIZES,{},{}",
        std::mem::size_of::<q_periapt_backends::prepared_peer::PreparedPublicKey768>(),
        tbytes
    );
    assert_eq!(
        table.ml_kem_implementation_id(),
        q_periapt_backends::ml_kem_active_implementation_id()
    );
    println!("QP_BACKEND,{}", table.ml_kem_implementation_id());
    for (label, n, a, b) in [
        ("pq", 64, 0, 1),
        ("digest", 64, 1, 2),
        ("x25519", 64, 2, 3),
        ("warm", 64, 0, 3),
        ("two", 2, 0, 4),
        ("short", 8, 0, 5),
        ("medium", 32, 0, 5),
        ("long", 128, 0, 5),
        ("extended", 512, 0, 5),
    ] {
        let mut sides = [false; 32];
        for flag in sides.iter_mut().take(16) {
            *flag = true;
        }
        for idx in (1..32).rev() {
            order ^= order << 13;
            order ^= order >> 7;
            order ^= order << 17;
            sides.swap(idx, (order as usize) % (idx + 1));
        }
        for (block, first) in sides.into_iter().enumerate() {
            let mut buffers = Vec::with_capacity(n);
            for _ in 0..n {
                counter += 1;
                let mut hash = sha2::Sha512::new();
                hash.update(b"public-sdk-peer-030");
                hash.update(seed.to_be_bytes());
                hash.update(counter.to_be_bytes());
                buffers.push(<[u8; 64]>::from(hash.finalize()));
            }
            let timed = |mode| {
                let mut outputs = Vec::with_capacity(n);
                let start = Instant::now();
                let scoped = if mode >= 4 {
                    let mut obj = rt.prepare_peer(black_box(pk)).expect("key");
                    if mode == 5 {
                        assert!(obj.precompute_x25519_with(choice).expect("table"));
                    }
                    Some(obj)
                } else {
                    None
                };
                for data in &buffers {
                    let mut remain = black_box(data.as_slice());
                    let fill = |out: &mut [u8]| {
                        let (item, rest) = remain.split_at(out.len());
                        out.copy_from_slice(item);
                        remain = rest;
                        Ok(())
                    };
                    let context = black_box(b"app/encapsulation/v1");
                    let result = match mode {
                        0 => rt.encapsulate_with(black_box(pk), context, fill),
                        1 => black_box(&basic).rust_hash(context, fill),
                        2 => black_box(&basic).encapsulate_with(context, fill),
                        3 => black_box(&table).encapsulate_with(context, fill),
                        _ => black_box(scoped.as_ref().expect("scoped"))
                            .encapsulate_with(context, fill),
                    }
                    .expect("operation");
                    assert!(remain.is_empty());
                    outputs.push(black_box(result));
                }
                drop(scoped);
                (start.elapsed().as_nanos(), outputs)
            };
            let (left, right) = if first {
                let y = timed(b);
                (timed(a), y)
            } else {
                (timed(a), timed(b))
            };
            for (x, y) in left.1.iter().zip(&right.1) {
                assert!(x.ciphertext.to_bytes() == y.ciphertext.to_bytes());
                assert!(bytes(&x.secret).as_bytes() == bytes(&y.secret).as_bytes());
            }
            println!(
                "QP_ROW,{seed},{label},{n},{block},{first},{},{}",
                left.0, right.0
            );
        }
    }
}

#[test]
fn contextbound_bytes_match_portable_sdk_fixture() -> Result<(), Error> {
    // The default Linux x86-64 SDK at db9ba902 supplies one answer for every
    // profile. Comparing two operations in the same build alone would miss
    // a provider changing both ends of the exchange in the same way.
    let rt = runtime(Limits::default());
    let mut digest = Sha256::new();
    for (seed, len) in [
        (17, 0),
        (29, 135),
        (41, 136),
        (53, 137),
        (65, MAX_APPLICATION_CONTEXT_BYTES),
    ] {
        let key = rt.generate_with(coins(seed))?;
        let public = key.public_key()?.to_vec();
        let peer = PublicKey::from_bytes(&public)?;
        let context = vec![seed; len];
        let sent = rt.encapsulate_with(&peer, &context, coins(seed + 80))?;
        let wire = sent.ciphertext.to_vec();
        let received = key.decapsulate(&Ciphertext::from_bytes(&wire)?, &context)?;
        let shared = bytes(&sent.secret);
        assert!(bytes(&received).as_bytes() == shared.as_bytes());
        digest.update(public);
        digest.update(wire);
        digest.update(shared.as_bytes());
    }
    let observed: [u8; 32] = digest.finalize().into();
    assert_eq!(
        observed,
        [
            0x58, 0x1d, 0xae, 0xc4, 0x65, 0x30, 0x91, 0xfb, 0xb7, 0xbe, 0xf3, 0xa4, 0xf4, 0x95,
            0xc5, 0xdf, 0x1c, 0xc6, 0x2c, 0x28, 0x57, 0xc8, 0x4d, 0x67, 0x70, 0xcc, 0x58, 0xeb,
            0xf5, 0xad, 0x47, 0x4c
        ]
    );
    Ok(())
}

#[test]
fn reapplying_policy_rechecks_signature_and_root_bytes_in_reused_buffers() {
    let (policy, signature, root) = fixture();
    let (_, other_root) = MlDsa65::generate([43; 32]);
    let (_, other_signature) = signed_update(2, 43, "");
    let mut pin = root.clone();
    let mut signed = signature.clone();
    let current = runtime(Limits::default()).trusted_state();

    // A host can refill the same buffers when switching between pinned roots.
    // Only root A has a previously persisted state in this sequence.
    let malformed = vec![0xff; ML_DSA_65_SIG_LEN];
    let prior = Some(&current);
    let denied = Err(Error::PolicyDenied);
    for (key, sig, previous, expected) in [
        (root.as_slice(), signature, prior, Ok(current)),
        (root, &malformed, prior, denied),
        (root, &other_signature, prior, denied),
        (&other_root, &other_signature, None, Ok(current)),
        (&other_root, signature, None, denied),
        (root, signature, prior, Ok(current)),
    ] {
        pin.copy_from_slice(key);
        signed.copy_from_slice(sig);
        let reference = Policy::load_signed_monotonic(&MlDsa65, &pin, policy, &signed, previous)
            .map(|verified| verified.trusted_state())
            .map_err(|_| Error::PolicyDenied);
        let actual =
            Runtime::from_signed_policy(policy, &signed, &pin, previous, Limits::default())
                .map(|rt| rt.trusted_state());
        assert_eq!(reference, expected);
        assert_eq!(actual, reference);
    }
}

#[test]
fn prepared_root_revalidates_policy_and_keeps_independent_runtime_state() -> Result<(), Error> {
    use q_periapt_sig::Verifier;
    let (policy, signature, root) = fixture();
    let limits = Limits::default();
    let (_, foreign) = MlDsa65::generate([99; 32]);
    assert!(matches!(
        PreparedPolicyRoot::new(root.get(1..).expect("nonempty fixture")),
        Err(Error::InvalidLength)
    ));
    let parsed = ParsedVerifier::new(root)?;
    let message = policy_signature_message(policy);
    parsed.verify(root, &message, signature)?;
    assert!(parsed.verify(&foreign, &message, signature).is_err());
    assert_eq!(
        parsed.verify(
            root,
            &message,
            signature.get(1..).expect("nonempty fixture")
        ),
        Err(q_periapt_core::Error::InvalidLength)
    );

    let mut input = root.clone();
    let pin = PreparedPolicyRoot::new(&input)?;
    input.copy_from_slice(&foreign);
    let raw = runtime(limits);
    let a = pin.verify_policy(policy, signature, Some(&raw.trusted_state()), limits)?;
    assert_eq!(a.policy_binding()?, raw.policy_binding()?);
    let b = pin.clone().verify_policy(policy, signature, None, limits)?;
    let mut invalid = signature.clone();
    *invalid.first_mut().expect("signature byte") ^= 1;
    let (different, alternate) = signed_update(2, 42, "# same version, different bytes");
    let (newer, sig3) = signed_update(3, 42, "");
    let (_, wrong) = signed_update(2, 99, "");
    for (text, sig) in [
        (policy, &invalid),
        (policy, &wrong),
        (&different, signature),
        (&different, &alternate),
    ] {
        assert!(matches!(
            pin.verify_policy(text, sig, Some(&a.trusted_state()), limits),
            Err(Error::PolicyDenied)
        ));
    }
    assert!(matches!(
        pin.verify_policy(
            policy,
            invalid.get(1..).expect("nonempty fixture"),
            None,
            limits
        ),
        Err(Error::InvalidLength)
    ));
    assert!(matches!(
        pin.verify_policy(
            policy,
            signature,
            None,
            Limits {
                max_live_keys: 0,
                ..limits
            }
        ),
        Err(Error::InvalidLimits)
    ));
    let updated = a
        .prepare_policy_update(&newer, &sig3)?
        .activate_after_persist()?;
    assert_eq!(a.is_enabled(), Err(Error::Closed));
    assert!(b.is_enabled()?);
    assert_eq!(
        updated.policy_binding()?,
        Runtime::from_signed_policy(&newer, &sig3, root, None, limits)?.policy_binding()?
    );
    assert!(matches!(
        pin.verify_policy(policy, signature, Some(&updated.trusted_state()), limits),
        Err(Error::PolicyDenied)
    ));
    Ok(())
}

#[test]
fn prepared_root_supports_independent_concurrent_verification() -> Result<(), Error> {
    let (policy, signature, root) = fixture();
    let pin = PreparedPolicyRoot::new(root)?;
    let reference = runtime(Limits::default()).policy_binding()?;
    std::thread::scope(|scope| {
        for _ in 0..4 {
            scope.spawn(|| {
                let rt = pin
                    .verify_policy(policy, signature, None, Limits::default())
                    .expect("valid");
                assert_eq!(rt.policy_binding(), Ok(reference));
                rt.close();
            });
        }
    });
    Ok(())
}

#[cfg(feature = "repeated-peer")]
#[test]
fn repeated_peer_is_local_success_only_and_still_checks_admission() {
    let rt = runtime(Limits {
        max_live_keys: 2,
        max_in_flight: 1,
    });
    let other = runtime(Limits::default());
    let first = rt.generate_with(coins(6)).expect("first");
    let second = rt.generate_with(coins(8)).expect("second");
    let a = first.public_key().expect("public");
    let b = second.public_key().expect("public");
    let entry = || {
        rt.repeated_peer
            .lock()
            .expect("slot")
            .clone()
            .expect("populated")
    };
    let send = |peer| rt.encapsulate_repeated(peer, b"same context");
    assert!(rt.repeated_peer.lock().expect("slot").is_none());
    let x = send(a).expect("prepare");
    let cached = entry();
    let same = a.clone();
    let y = send(&same).expect("same bytes");
    assert_ne!(x.ciphertext.to_bytes(), y.ciphertext.to_bytes());
    assert!(Arc::ptr_eq(&cached, &entry()));
    assert!(other
        .repeated_peer
        .lock()
        .expect("independent slot")
        .is_none());
    let busy = rt.state.begin().expect("occupy quota");
    assert!(matches!(send(a), Err(Error::ResourceLimit)));
    assert!(matches!(send(b), Err(Error::ResourceLimit)));
    drop(busy);
    let invalid = vec![0; MAX_APPLICATION_CONTEXT_BYTES + 1];
    for key in [a, b] {
        assert!(matches!(
            rt.encapsulate_repeated(key, &invalid),
            Err(Error::InvalidLength)
        ));
    }
    let mut rejected = a.clone();
    rejected.traditional.fill(0);
    assert!(matches!(send(&rejected), Err(Error::InvalidKeyShare)));
    assert!(Arc::ptr_eq(&cached, &entry()));
    let _sent = send(b).expect("replace");
    assert!(!Arc::ptr_eq(&cached, &entry()));
    assert_eq!(Arc::strong_count(&cached), 1);
    rt.close();
    assert!(matches!(send(b), Err(Error::Closed)));
    assert!(matches!(send(a), Err(Error::Closed)));
}
