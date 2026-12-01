// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The physical responder owns its original native paths, enrollment and prekeys.
use super::*;

pub(super) fn configured() -> bool {
    std::env::var_os("QPC_UPGRADE_TRANSPORT").is_some()
}

pub(super) fn call(path: &Path, stage: &str) -> Result<()> {
    let driver = std::env::var_os("QPC_UPGRADE_TRANSPORT").ok_or("missing device transport")?;
    if !Command::new(driver)
        .args(["genesis", stage])
        .arg(path)
        .status()?
        .success()
    {
        return Err(format!("remote enrollment stage {stage} failed").into());
    }
    Ok(())
}

pub(super) fn advertisement(
    service: &mut enrollment::DeviceOwner,
    policy: &p::VerifiedSessionPolicy,
    server_device: &p::VerifiedDevice,
    sdk_digest: &[u8; 32],
    advertisement: p::Validity,
    time: u64,
    initiator_cert: &[u8],
    initiator_roster: &[u8],
    responder_cert: &[u8],
    responder_roster: &[u8],
) -> Result<p::BootstrapBundle> {
    let mut leaves = Vec::new();
    for (leaf_index, kind) in [
        p::LeafKind::SignedClassical,
        p::LeafKind::OneTimeClassical,
        p::LeafKind::LastResortPq,
        p::LeafKind::OneTimePq,
    ]
    .into_iter()
    .enumerate()
    {
        let request = p::PrekeyId::from_trusted_state([u8::try_from(leaf_index + 1)?; 32])?;
        leaves.push(service.stores()?.0.generate_prekey(
            policy,
            server_device,
            request,
            kind,
            advertisement,
            time,
        )?);
    }
    let manifest = service.parts()?.1.issue_manifest(
        server_device,
        p::ManifestContext::new(
            1,
            *sdk_digest,
            p::bootstrap_suite_digest(),
            [99; 32],
            advertisement,
        )?,
        &leaves,
    )?;
    let verified = server_device.verify_manifest(manifest.as_bytes(), time)?;
    let mut proofs = BTreeMap::new();
    for index in 0..manifest.leaf_count() {
        let proof = manifest.proof(index)?;
        proofs.insert(
            verified.verify_leaf(&proof, time)?.kind() as u8,
            proof.encode()?,
        );
    }
    let proof = |kind: p::LeafKind| -> Result<&[u8]> {
        Ok(proofs.get(&(kind as u8)).ok_or("required proof")?)
    };
    let bundle = p::BootstrapBundle::from_materials(
        p::PrekeyQuality::OneTimeBoth,
        p::BootstrapMaterials {
            initiator_credential: initiator_cert,
            initiator_roster: initiator_roster,
            responder_credential: responder_cert,
            responder_roster: responder_roster,
            responder_manifest: manifest.as_bytes(),
            signed_classical: proof(p::LeafKind::SignedClassical)?,
            last_resort_pq: proof(p::LeafKind::LastResortPq)?,
            one_time_classical: Some(proof(p::LeafKind::OneTimeClassical)?),
            one_time_pq: Some(proof(p::LeafKind::OneTimePq)?),
        },
    )?;
    Ok(bundle)
}

#[test]
fn original_device_genesis() -> Result<()> {
    let path = PathBuf::from(std::env::var_os("QPC_GENESIS_ROOT").ok_or("device root")?);
    let path = path.as_path();
    let time = u64::from_be_bytes(array(path, "lab-time")?);
    let validity = p::Validity::new(
        u64::from_be_bytes(array(path, "lab-from")?),
        u64::from_be_bytes(array(path, "lab-until")?),
    )?;
    let family = array(path, "family")?;
    let intent = p::EnrollmentIntent::new(
        p::PublicKey::decode(&read(path, "lab-root", 8192)?)?,
        p::DeviceDescription::new(array(path, "lab-device")?, 1, family, validity)?,
    );
    match std::env::var("QPC_GENESIS_PHASE")?.as_str() {
        "request" => {
            p::JournalKey::provision(&path.join("wrap.key"))?;
            let mut owner =
                p::DeviceEnrollment::provision(enrollment::paths(path)?, intent.clone())?;
            let request = owner.request(time)?;
            let verified = p::VerifiedEnrollmentRequest::verify(&request, &intent, time)?;
            assert_eq!(owner.identity()?, verified.identity());
            store(path, "request", &request)?;
            store(path, "signer-id", verified.identity().as_bytes())?;
            store(path, "public-key", &verified.public_key().encode())?;
            owner.close();
        }
        "advertise" => {
            let mut sdk_store = PolicyStore::provision(
                &path.join("sdk.redb"),
                &read(path, "sdk-policy", 65536)?,
                &read(path, "sdk-signature", 8192)?,
                &read(path, "sdk-root", 8192)?,
                q_periapt_sdk::Limits::default(),
            )?;
            let policy = protocol_policy(path, &sdk_store)?;
            let mut owner = p::DeviceEnrollment::open(enrollment::paths(path)?, intent)?;
            assert_eq!(owner.request(time)?, read(path, "request", 8192)?);
            let cert = read(path, "local-certificate", 8192)?;
            let roster = read(path, "local-roster", 65536)?;
            let pin = account(path, "local", family)?;
            let device = pin.verify_device(&cert, &roster, time)?;
            let journal = owner.accept(&cert, &roster, &pin, &policy, time)?;
            store(path, "accepted-journal", journal.as_bytes())?;
            let mut active = enrollment::activate_pending(
                enrollment::PendingOwner::Enrolling(Box::new(owner)),
                path,
                &device,
                &policy,
                time,
                None,
            )?;
            let valid = p::Validity::new(
                u64::from_be_bytes(array(path, "lab-ad-from")?),
                u64::from_be_bytes(array(path, "lab-ad-until")?),
            )?;
            let bundle = advertisement(
                &mut active,
                &policy,
                &device,
                &sdk_store.runtime()?.trusted_state().digest(),
                valid,
                time,
                &read(path, "lab-initiator-certificate", 8192)?,
                &read(path, "lab-initiator-roster", 65536)?,
                &cert,
                &roster,
            )?;
            store(path, "bootstrap.bundle", bundle.as_bytes())?;
            active.close();
            sdk_store.close();
        }
        _ => return Err("unknown device genesis stage".into()),
    }
    Ok(())
}
