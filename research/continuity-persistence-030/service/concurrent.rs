// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Full, closed-loop service load with independently enrolled TLS pairs on one host.
//! All witnessed lanes use the very same signed TCP Witness and underlying store.
#[path = "../packages/q-periapt-continuity-0.2.0/tests/owned_connection.rs"]
mod fixture;
mod observer_io;
mod observer_peer;
use observer_peer::{Server, Task};
use p::connection_transport::{
    Cancellation, ConnectionEndpoint, Consumption, Run, RunLimits, Submission,
};
use q_periapt_continuity_identity_candidate as p;
use serde_json::{json, Value};
use std::{
    fs,
    io::Write,
    path::{Path, PathBuf},
    sync::{mpsc, Arc},
    thread,
    time::{Duration, Instant},
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

const MESSAGES: usize = 24;

fn witness_clone(value: Option<&fixture::WitnessFixture>) -> Option<fixture::WitnessFixture> {
    value.map(|w| fixture::WitnessFixture {
        store: Arc::clone(&w.store),
        address: w.address,
    })
}
fn workload_bytes(lane: usize, index: usize) -> (Vec<u8>, Vec<u8>) {
    let (length, ad) = [(64, 0), (1024, 32), (16384, 1024)][index % 3];
    let seed = lane * 31 + index;
    let body =
        |len: usize, shift: usize| (0..len).map(|i| ((seed + i + shift) % 251) as u8).collect();
    (body(length, 0), body(ad, 73))
}

fn open_lane(
    index: usize,
    root: &Path,
    witness: Option<fixture::WitnessFixture>,
    ready: mpsc::Sender<usize>,
    go: mpsc::Receiver<()>,
    finish: mpsc::Sender<usize>,
) -> Result<Value> {
    let setup = fixture::service_setup_at(root, witness.as_ref())?;
    let mut client = fixture::Peer::open_with_witness(&setup.initiator, witness.as_ref())?;
    let endpoint =
        ConnectionEndpoint::client(&client.context, client.credentials(), fixture::tls_limits())?;
    let mut server = Server::start(setup.responder.clone(), witness_clone(witness.as_ref()))?;
    server.begin(Task::Bootstrap)?;
    let peer = client.peer_name.clone();
    let cancel = Cancellation::default();
    let session = endpoint
        .establish(
            client.actor()?,
            p::InitiationId::generate()?,
            Run {
                address: server.address,
                server_name: &peer,
                limits: fixture::limits(),
                cancel: &cancel,
            },
            fixture::now,
        )?
        .session;
    if server.finish_operation()?["established"] != json!(session) {
        return Err("different peer session".into());
    }
    let context = Arc::clone(&client.context);
    ready.send(index)?;
    go.recv_timeout(Duration::from_secs(90))?;
    let start = Instant::now();
    let mut rows = Vec::new();
    let mut ids = Vec::new();
    let mut rekey_ns = None;
    for i in 0..MESSAGES {
        if i == MESSAGES / 2 {
            let mark = Instant::now();
            server.begin(Task::Rekey { session, target: 1 })?;
            let control = p::control_transport::ControlEndpoint::client(
                &context,
                session,
                client.credentials(),
                fixture::tls_limits(),
            )?;
            let (service, signer) = client.service.parts()?;
            let (journal, _) = service.stores()?;
            let state = control.run(
                p::control_transport::Session {
                    journal,
                    context: &context,
                    signer,
                },
                p::control_transport::Run {
                    target: 1,
                    address: server.address,
                    server_name: &peer,
                    limits: fixture::limits(),
                    cancel: &cancel,
                },
                fixture::now,
            )?;
            if state.epoch != 1 || server.finish_operation()?["epoch"] != 1 {
                return Err("rekey did not complete".into());
            }
            rekey_ns = Some(mark.elapsed().as_nanos());
        }
        let offered = start.elapsed().as_nanos();
        let (body, ad) = workload_bytes(index, i);
        let id = client
            .service
            .stores()?
            .0
            .next_message_id(&context, session, fixture::now()?)?;
        server.begin(Task::Message {
            fail_after_effect: false,
        })?;
        let ret = endpoint.send(
            client.actor()?,
            Submission {
                session,
                message: id,
                plaintext: &body,
                associated_data: &ad,
            },
            Run {
                address: server.address,
                server_name: &peer,
                limits: RunLimits {
                    exchanges: 1,
                    ..fixture::limits()
                },
                cancel: &cancel,
            },
            fixture::now,
        )?;
        let receipt = server.finish_operation()?;
        if ret.message != id
            || ret.consumption != Consumption::Confirmed
            || ret.exchanges != 1
            || receipt["effects"] != 1
            || receipt["calls"] != 1
            || receipt["duplicate"] != false
            || receipt["message"] != json!(id.as_bytes())
            || receipt["session"] != json!(session)
            || client
                .service
                .stores()?
                .0
                .message_status(&context, session, id)?
                != p::MessageStatus::Acknowledged
        {
            return Err("missing original durable effect or sender confirmation".into());
        }
        rows.push(json!({"index":i,"epoch":usize::from(i>=MESSAGES/2),"payload":body.len(),"ad":ad.len(),
            "id":fixture::hex(id.as_bytes()),"offered_ns":offered,"confirmed_ns":start.elapsed().as_nanos()}));
        ids.push(id);
    }
    let lane_ns = start.elapsed().as_nanos();
    finish.send(index)?;
    // No verification I/O can perturb other still-timed lanes.
    go.recv_timeout(Duration::from_secs(90))?;
    server.begin(Task::Reopen)?;
    if server.finish_operation()?["reopened"] != true {
        return Err("responder failed to reopen".into());
    }
    let open_ns = server.open_ns;
    let complete = server.finish()?;
    endpoint.close();
    client.close();
    let mut reopen = fixture::Peer::open_with_witness(&setup.initiator, witness.as_ref())?;
    let context = Arc::clone(&reopen.context);
    let effects = setup.responder.join("measured-effects");
    if fs::read_dir(&effects)?.count() != MESSAGES {
        return Err("unexpected effect inventory".into());
    }
    for (i, id) in ids.iter().enumerate() {
        let mut expected = session.to_vec();
        expected.extend_from_slice(id.as_bytes());
        expected.extend_from_slice(&workload_bytes(index, i).0);
        if fs::read(effects.join(fixture::hex(id.as_bytes())))? != expected
            || reopen
                .service
                .stores()?
                .0
                .message_status(&context, session, *id)?
                != p::MessageStatus::Acknowledged
        {
            return Err("durable effect or published ID differs after reopen".into());
        }
    }
    reopen.close();
    Ok(
        json!({"server_open_ns":open_ns,"lane":index,"session":fixture::hex(&session),"confirmed":ids.len(),"rows":rows,
              "lane_ns":lane_ns,"rekey_ns":rekey_ns.ok_or("rekey missing")?,"server":complete}),
    )
}

#[test]
fn measure_concurrent_service() -> Result<()> {
    let lanes: usize = std::env::var("QPC_SERVICE_LANES")?.parse()?;
    if !matches!(lanes, 1 | 4 | 8) {
        return Err("unsupported lane count".into());
    }
    let profile = std::env::var("QPC_JOURNAL_PROFILE")?;
    let root = PathBuf::from(std::env::var_os("QPERIAPT_PUBLIC_SERVICE_EVIDENCE").ok_or("root")?);
    let output = PathBuf::from(std::env::var_os("QPC_JOURNAL_OUTPUT").ok_or("output")?);
    if !root.is_absolute() || !output.is_absolute() || root.exists() || output.exists() {
        return Err("fresh absolute paths required".into());
    }
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new().mode(0o700).create(&root)?;
    let mut witness = match profile.as_str() {
        "witness" => Some(observer_io::Witness::start(&root.join("witness"))?),
        "local" => None,
        _ => return Err("profile".into()),
    };
    let (ready, prepared) = mpsc::channel();
    let (done, confirmed) = mpsc::channel();
    let mut threads = Vec::new();
    let mut commands = Vec::new();
    for n in 0..lanes {
        let w = witness_clone(witness.as_ref().map(|x| &x.configured));
        let path = root.join(format!("lane-{n}"));
        let (start, jobs) = mpsc::channel();
        commands.push(start);
        let (r, d) = (ready.clone(), done.clone());
        threads.push(thread::spawn(move || open_lane(n, &path, w, r, jobs, d)));
    }
    drop(ready);
    drop(done);
    let timed = (|| -> Result<_> {
        let mut status = std::collections::BTreeSet::new();
        for _ in 0..lanes {
            status.insert(prepared.recv_timeout(Duration::from_secs(90))?);
        }
        if status.len() != lanes {
            return Err("bad readiness".into());
        }
        let snap = |w: Option<&observer_io::Witness>| -> Result<Value> {
            match w {
                Some(w) => w.snapshot(),
                None => Ok(json!({"requests":0,"framed_bytes":0})),
            }
        };
        let before = snap(witness.as_ref())?;
        let io = q_periapt_host_store::filesystem::research_io_counts();
        let mark = Instant::now();
        for tx in &commands {
            tx.send(())?;
        }
        let mut done = std::collections::BTreeSet::new();
        for _ in 0..lanes {
            done.insert(confirmed.recv_timeout(Duration::from_secs(120))?);
        }
        let duration = mark.elapsed().as_nanos();
        let after = q_periapt_host_store::filesystem::research_io_counts();
        let end = snap(witness.as_ref())?;
        if done != status {
            return Err("incomplete confirmed lanes".into());
        }
        for tx in &commands {
            tx.send(())?;
        }
        Ok((
            duration,
            after.iter().zip(io).map(|(a, b)| a - b).collect::<Vec<_>>(),
            before,
            end,
        ))
    })();
    drop(commands);
    let mut rows = Vec::new();
    let mut failure = None;
    for handle in threads {
        match handle.join() {
            Ok(Ok(v)) => rows.push(v),
            Ok(Err(e)) => failure = Some(e),
            Err(_) => failure = Some("lane panicked".into()),
        }
    }
    if let Some(e) = failure {
        return Err(e);
    }
    let (elapsed, io, before, after) = timed?;
    if let Some(w) = &mut witness {
        w.finish()?;
    }
    let data = json!({"completed":true,"profile":profile,"lanes":lanes,"messages_per_lane":MESSAGES,
        "confirmed":lanes*MESSAGES,"elapsed_ns":elapsed,"backend_io":io,"witness_before":before,"witness_after":after,"workloads":rows});
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(output)?;
    serde_json::to_writer(&mut file, &data)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    Ok(())
}
