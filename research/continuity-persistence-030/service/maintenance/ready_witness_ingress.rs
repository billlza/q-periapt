// SPDX-License-Identifier: Apache-2.0 OR MIT
// This observer uses the original one-frame TCP wire and a single store owner.
struct AcceptedWitnessStream {
    socket: TcpStream,
    accepted: Instant,
}

struct ReadyWitnessFrame {
    socket: TcpStream,
    deadline: Instant,
    request: Vec<u8>,
    read_ns: u128,
}

fn complete_witness_frame(accepted: AcceptedWitnessStream) -> Result<ReadyWitnessFrame> {
    let started = Instant::now();
    let mut stream = accepted.socket;
    stream.set_nonblocking(false)?;
    let read_deadline = accepted.accepted + Duration::from_secs(3);
    let mut frame = [0u8; 3678];
    let mut filled = 0;
    while filled < frame.len() {
        let remaining = read_deadline
            .checked_duration_since(Instant::now())
            .filter(|time| !time.is_zero())
            .ok_or("witness frame deadline")?;
        stream.set_read_timeout(Some(remaining))?;
        match stream.read(&mut frame[filled..]) {
            Ok(0) => return Err("witness frame closed early".into()),
            Ok(n) => filled += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error.into()),
        }
        if filled >= 4 && frame[..4] != 3674u32.to_be_bytes() {
            return Err("witness frame width".into());
        }
    }
    Ok(ReadyWitnessFrame {
        socket: stream,
        deadline: accepted.accepted + Duration::from_secs(30),
        request: frame[4..].to_vec(),
        read_ns: started.elapsed().as_nanos(),
    })
}

fn additional_ready(
    listener: &Listener,
    held: &mut Option<AcceptedWitnessStream>,
) -> Result<Option<ReadyWitnessFrame>> {
    let (socket, _) = match listener.socket.accept() {
        Ok(pair) => pair,
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            return Ok(None)
        }
        Err(error) => return Err(error.into()),
    };
    let record = AcceptedWitnessStream {
        socket,
        accepted: Instant::now(),
    };
    record.socket.set_nonblocking(true)?;
    let mut preview = [0u8; 3678];
    match record.socket.peek(&mut preview) {
        Ok(count) if count == preview.len() => complete_witness_frame(record).map(Some),
        Ok(_) => {
            *held = Some(record);
            Ok(None)
        }
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
            ) =>
        {
            *held = Some(record);
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

fn release_witness_reply(
    item: &mut ReadyWitnessFrame,
    reply: &[u8],
    cancel: &p::Cancellation,
    handle_ns: u128,
    log: &mut Measurements,
) -> Result<()> {
    p::session_exchange::Run::until(cancel, item.deadline)?.check()?;
    if reply.len() != 3659 {
        return Err("witness reply width".into());
    }
    let deadline = item.deadline.min(Instant::now() + Duration::from_secs(3));
    let started = Instant::now();
    for bytes in [&3659u32.to_be_bytes()[..], reply] {
        let mut remaining = bytes;
        while !remaining.is_empty() {
            let time = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or("witness response deadline")?;
            item.socket.set_write_timeout(Some(time))?;
            let n = match item.socket.write(remaining) {
                Ok(0) => return Err("witness response closed early".into()),
                Ok(n) => n,
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            };
            remaining = &remaining[n..];
        }
    }
    let write_ns = started.elapsed().as_nanos();
    log.handle_ns += handle_ns;
    log.read_ns += item.read_ns;
    log.write_ns += write_ns;
    log.rows.push(
        json!({"request_tag":item.request[204],"reply_tag":reply[204],"read_ns":item.read_ns,
        "handle_ns":handle_ns,"write_ns":write_ns}),
    );
    Ok(())
}

fn serve_ready_witness(
    mut listener: Listener,
    cancel: p::Cancellation,
    store: Arc<Mutex<p::AnchorStore>>,
    measurements: Arc<Mutex<Measurements>>,
) -> Result<()> {
    let mut held = None;
    while !cancel.is_cancelled() {
        let first = match held.take() {
            Some(earlier) => earlier,
            None => {
                let next = listener.accept(&cancel);
                if cancel.is_cancelled() {
                    break;
                }
                AcceptedWitnessStream {
                    socket: next?,
                    accepted: Instant::now(),
                }
            }
        };
        // Hold the original snapshot barrier from frame admission until its replies are written.
        let mut log = measurements
            .lock()
            .map_err(|_| "witness timing lock poisoned")?;
        let mut ready = vec![complete_witness_frame(first)?];
        while ready.len() < 4 {
            let Some(next) = additional_ready(&listener, &mut held)? else {
                break;
            };
            ready.push(next);
        }
        if log.rows.len() + ready.len() > 16384 {
            return Err("witness measurement capacity".into());
        }
        log.ready_widths[ready.len() - 1] += 1;
        let mut at = 0;
        while at < ready.len() {
            let mut end = at + 1;
            // The wire tag only proposes a candidate. The engine independently parses and verifies every frame.
            if ready[at].request[204] == 2 {
                while end < ready.len() && ready[end].request[204] == 2 {
                    end += 1
                }
            }
            let frames = &mut ready[at..end];
            let started = Instant::now();
            let earliest = frames
                .iter()
                .map(|item| item.deadline)
                .min()
                .ok_or("empty pending request")?;
            let run = p::session_exchange::Run::until(&cancel, earliest)?;
            run.check()?;
            let grouped = if frames.len() >= 2 {
                let mut owner = store.lock().map_err(|_| "witness store poisoned")?;
                log.eligible_widths[frames.len() - 1] += 1;
                let wires: Vec<_> = frames.iter().map(|item| item.request.as_slice()).collect();
                try_ready_group(&mut owner, &wires, fixture::now()?, &run)?
            } else {
                None
            };
            if let Some(replies) = grouped {
                if replies.len() != frames.len() {
                    return Err("grouped reply count differs".into());
                }
                let elapsed = started.elapsed().as_nanos();
                log.group_widths[frames.len() - 1] += 1;
                // Count the shared critical section exactly once in the aggregate handler metric.
                let mut first_error = None;
                for (i, (item, reply)) in frames.iter_mut().zip(replies).enumerate() {
                    if let Err(error) = release_witness_reply(
                        item,
                        &reply,
                        &cancel,
                        if i == 0 { elapsed } else { 0 },
                        &mut log,
                    ) {
                        if first_error.is_none() { first_error = Some(error); }
                    }
                }
                if let Some(error) = first_error {
                    return Err(error);
                }
            } else {
                let dispatch_ns = started.elapsed().as_nanos();
                for (index, item) in frames.iter_mut().enumerate() {
                    let run = p::session_exchange::Run::until(&cancel, item.deadline)?;
                    run.check()?;
                    let began = Instant::now();
                    let reply = store
                        .lock()
                        .map_err(|_| "witness store poisoned")?
                        .handle(&item.request, fixture::now()?)?;
                    let charged =
                        began.elapsed().as_nanos() + if index == 0 { dispatch_ns } else { 0 };
                    release_witness_reply(item, &reply, &cancel, charged, &mut log)?;
                }
            }
            at = end;
        }
    }
    Ok(())
}
