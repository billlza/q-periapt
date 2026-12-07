// SPDX-License-Identifier: Apache-2.0 OR MIT
//! A single current-image read for already waiting, independently signed observations.
use super::*;

impl Image {
    fn scoped_entry(&self, request: &Incoming<'_>) -> Result<([u8; 32], &PublicKey), AnchorError> {
        if self.subject_retired(request.subject) || self.subject_frozen(request.subject) {
            return Err(Error::Scope.into());
        }
        self.require_adopted(request.subject)?;
        let id = request.subject.id(&self.namespace);
        let entry = self.entries.get(&id).ok_or(Error::Scope)?;
        if entry.subject != request.subject {
            return Err(Error::Scope.into());
        }
        Ok((id, &entry.device))
    }

    pub(super) fn authenticated_entry(
        &mut self,
        request: &Incoming<'_>,
    ) -> Result<&mut Entry, AnchorError> {
        let (id, key) = self.scoped_entry(request)?;
        verify_original(key, request)?;
        self.entries.get_mut(&id).ok_or(Error::Scope.into())
    }
}

fn verify_original(key: &PublicKey, request: &Incoming<'_>) -> Result<(), AnchorError> {
    key.verify(Purpose::AnchorRequest, request.body, request.signature)?;
    Ok(())
}

// The caller distinguishes resource refusal before a commit from refusal after selection.
fn try_halves<T: Sync, U: Send>(
    items: &[T],
    work: impl Fn(&[T]) -> Result<U, AnchorError> + Sync,
) -> Result<Option<(U, U)>, AnchorError> {
    let (first, second) = items.split_at(items.len() / 2);
    std::thread::scope(|scope| {
        let worker = match std::thread::Builder::new().spawn_scoped(scope, || work(first)) {
            Ok(worker) => worker,
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::OutOfMemory
                ) =>
            {
                return Ok(None)
            }
            Err(error) => return Err(AnchorError::Storage(DurableError::Io(error))),
        };
        let right = work(second);
        let left = worker
            .join()
            .map_err(|_| AnchorError::ReplyUnavailable(Error::Provider))??;
        Ok(Some((left, right?)))
    })
}

struct Observation<'a> {
    request: Incoming<'a>,
    outcome: AnchorOutcome,
    head: AnchorHead,
    last: Option<[u8; 32]>,
}

fn original_observation<'a>(pin: &AnchorPin, frame: &'a [u8]) -> Option<Incoming<'a>> {
    if crate::anchor::transferred::is_request(frame) {
        return None;
    }
    let request = incoming(pin, frame).ok()?;
    matches!(
        request.operation.0,
        Command::Query | Command::AdmitAuthority(_)
    )
    .then_some(request)
}

impl<'a> Observation<'a> {
    fn execute(request: Incoming<'a>, entry: &mut Entry, now: u64) -> Result<Self, AnchorError> {
        let (outcome, changed) = entry.execute(&request, now)?;
        if changed
            || !matches!(
                outcome,
                AnchorOutcome::Current
                    | AnchorOutcome::AuthorityCurrent
                    | AnchorOutcome::AuthorityDenied
            )
        {
            return Err(Error::State.into());
        }
        Ok(Self {
            request,
            outcome,
            head: entry.head,
            last: entry.last,
        })
    }

    fn sign(&self, pin: &AnchorPin, signer: &AnchorSigningKey) -> Result<Vec<u8>, AnchorError> {
        reply(
            pin,
            signer,
            &self.request,
            self.outcome,
            self.head,
            self.last,
        )
        .map_err(AnchorError::ReplyUnavailable)
    }
}

fn sign_observations(
    observations: &[Observation<'_>],
    pin: &AnchorPin,
    signer: &AnchorSigningKey,
) -> Result<Vec<Vec<u8>>, AnchorError> {
    observations
        .iter()
        .map(|item| item.sign(pin, signer))
        .collect()
}

fn try_sign_group(
    observations: &[Observation<'_>],
    pin: &AnchorPin,
    signer: &AnchorSigningKey,
) -> Result<Option<Vec<Vec<u8>>>, AnchorError> {
    Ok(
        try_halves(observations, |items| sign_observations(items, pin, signer))?.map(
            |(mut first, second)| {
                first.extend(second);
                first
            },
        ),
    )
}

#[path = "ready_commands.rs"]
mod ready_commands;

impl AnchorStore {
    /// Answer an original Query or AdmitAuthority on a freshly locked, authenticated anchor.
    /// A clean anchor is opened read-only. Recovery uses the originally admitted file.
    /// The caller must pass every `None` to the ordinary handler, which resolves commands,
    /// transferred anchors and handoffs against their own current state.
    pub fn try_observe_original<E>(
        path: &Path,
        wrapping: &JournalKey,
        signer: &AnchorSigningKey,
        identity: AnchorIdentity,
        wire: &[u8],
        now: u64,
        admit: impl FnOnce() -> Result<(), E>,
    ) -> Result<Option<Vec<u8>>, E>
    where
        E: From<AnchorError> + From<q_periapt_host_store::filesystem::PrivateDatabaseError>,
    {
        let pin = AnchorPin::new(identity, signer.public_key().map_err(AnchorError::from)?);
        let Some(request) = original_observation(&pin, wire) else {
            return Ok(None);
        };
        q_periapt_host_store::filesystem::with_ordered_private_database(path, |db| {
            let tx = db
                .begin_read()
                .map_err(storage)
                .map_err(AnchorError::from)?;
            let mut image = load_snapshot(tx, wrapping, &pin).map_err(AnchorError::from)?;
            if image.handoff.is_some() {
                return Ok((None, ()));
            }
            admit()?;
            let entry = image.authenticated_entry(&request)?;
            let observation = Observation::execute(request, entry, now)?;
            Ok((Some(observation.sign(&pin, signer)?), ()))
        })
    }

    /// Observe two to four pending original Query or AdmitAuthority operations on one live image.
    /// Every request is independently authenticated and each signed reply binds its own attempt.
    /// The exclusive store remains borrowed until both signing tasks finish. No state is written.
    /// On None the caller must use the ordinary handler separately for each frame.
    pub fn try_handle_ready_observations(
        &mut self,
        frames: &[&[u8]],
        now: u64,
        admit: impl FnOnce() -> Result<(), DurableError>,
    ) -> Result<Option<Vec<Vec<u8>>>, AnchorError> {
        if !(2..=4).contains(&frames.len()) {
            return Ok(None);
        }
        let active = self.active.as_ref().ok_or(DurableError::Closed)?;
        if active.transferred.is_some() {
            return Ok(None);
        }
        let pin = self.pin()?;
        let mut requests = Vec::with_capacity(frames.len());
        for frame in frames {
            let Some(request) = original_observation(&pin, frame) else {
                return Ok(None);
            };
            requests.push(request);
        }
        let mut image = self.image()?;
        if image.handoff.is_some() {
            return Ok(None);
        }
        let mut observations = Vec::with_capacity(requests.len());
        for request in requests {
            let entry = match image.authenticated_entry(&request) {
                Ok(entry) => entry,
                Err(AnchorError::Rejected(_)) => return Ok(None),
                Err(error) => return Err(error),
            };
            observations.push(Observation::execute(request, entry, now)?);
        }
        admit()?;
        let signer = &self.active.as_ref().ok_or(DurableError::Closed)?.signer;
        let result = try_sign_group(&observations, &pin, signer);
        if matches!(result, Err(AnchorError::ReplyUnavailable(_))) {
            self.close();
        }
        result
    }
}
