// SPDX-License-Identifier: Apache-2.0 OR MIT
use super::*;

#[test]
fn original_outbox_recovers_after_a_full_application_volume() -> Result<()> {
    let volume =
        PathBuf::from(std::env::var_os("QPC_TEST_EFFECT_VOLUME").ok_or("disposable volume")?);
    let ballast = volume.join("ballast");
    assert!(ballast.metadata()?.len() > 1024 * 1024);
    let (s, _) = setup_devices(None, None, None, false, true, true)?;
    let mut client = Peer::open(&s.initiator)?;
    let endpoint = ConnectionEndpoint::client(&client.context, client.credentials(), tls_limits())?;
    let (mut listener, address) = spawn(&s.responder, 0, "bootstrap")?;
    let name = client.peer_name.clone();
    let session = endpoint
        .establish(
            client.actor()?,
            p::InitiationId::generate()?,
            Run {
                address,
                server_name: &name,
                limits: limits(),
                cancel: &Cancellation::default(),
            },
            now,
        )?
        .session;
    assert!(wait(&mut listener)?.success());
    let context = Arc::clone(&client.context);
    let id = client
        .service
        .stores()?
        .0
        .next_message_id(&context, session, now()?)?;
    let plaintext = vec![37u8; 16384];
    let (mut server, address) = spawn(&s.responder, 1, "application")?;
    let attempt = send(&mut client, &endpoint, address, session, id, &plaintext);
    assert!(!matches!(attempt,Ok(d) if d.consumption == Consumption::Confirmed));
    let _ = wait(&mut server)?;
    assert_eq!(
        client
            .service
            .stores()?
            .0
            .message_status(&context, session, id)?,
        p::MessageStatus::Committed
    );
    let wire = client
        .service
        .stores()?
        .0
        .resume_message(&context, session, id, now()?)?;
    let leaf = volume.join(format!("application-{}", hex(id.as_bytes())));
    match fs::metadata(&leaf) {
        Ok(m) => eprintln!("FULL_VOLUME_PARTIAL_EFFECT bytes={}", m.len()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => eprintln!("FULL_VOLUME_EFFECT_ABSENT"),
        Err(e) => return Err(e.into()),
    }
    fs::remove_file(&ballast)?;
    sync_directory(&volume)?;
    client.close();
    let mut client = Peer::open(&s.initiator)?;
    let context = Arc::clone(&client.context);
    assert_eq!(
        client
            .service
            .stores()?
            .0
            .resume_message(&context, session, id, now()?)?,
        wire
    );
    let endpoint = ConnectionEndpoint::client(&context, client.credentials(), tls_limits())?;
    let (mut server, address) = spawn(&s.responder, 2, "application")?;
    let delivered = send(&mut client, &endpoint, address, session, id, &plaintext)?;
    assert_eq!(delivered.consumption, Consumption::Confirmed);
    assert!(wait(&mut server)?.success());
    effect(&volume, session, id, &plaintext)?;
    assert_eq!(
        client
            .service
            .stores()?
            .0
            .message_status(&context, session, id)?,
        p::MessageStatus::Acknowledged
    );
    let count = fs::read_dir(&volume)?
        .collect::<std::result::Result<Vec<_>, _>>()?
        .into_iter()
        .filter(|p| p.file_name().to_string_lossy().starts_with("application-"))
        .count();
    assert_eq!(count, 1);
    eprintln!(
        "FULL_VOLUME_ORIGINAL_WIRE bytes={} confirmed_effects={count}",
        wire.len()
    );
    Ok(())
}
