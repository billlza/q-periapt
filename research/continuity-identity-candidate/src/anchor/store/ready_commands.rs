// SPDX-License-Identifier: Apache-2.0 OR MIT
//! One durable selection for independent ordinary commands already at the Witness.
use super::*;

impl AnchorStore {
    /// Try a group of two to four original requests, with at least one Advance and
    /// a distinct subject per request. Query and AdmitAuthority may share the group.
    /// All member replies bind their original attempts. Each changed head consumes
    /// its usual store revision. The writer stays exclusive until signing finishes.
    /// `Ok(None)` means nothing was selected or signed and every frame still
    /// requires individual handling. On an error, withhold replies and reconcile
    /// each original command. The callback admits the final storage operation.
    pub fn try_handle_ready_commands(
        &mut self,
        frames: &[&[u8]],
        now: u64,
        admit: impl FnOnce() -> Result<(), DurableError>,
    ) -> Result<Option<Vec<Vec<u8>>>, AnchorError> {
        if !(2..=4).contains(&frames.len()) {
            return Ok(None);
        }
        if self
            .active
            .as_ref()
            .ok_or(DurableError::Closed)?
            .transferred
            .is_some()
        {
            return Ok(None);
        }
        let pin = self.pin()?;
        let mut requests: Vec<Incoming<'_>> = Vec::with_capacity(frames.len());
        for frame in frames {
            if crate::anchor::transferred::is_request(frame) {
                return Ok(None);
            }
            let Ok(request) = incoming(&pin, frame) else {
                return Ok(None);
            };
            if !matches!(
                request.operation.0,
                Command::Query | Command::AdmitAuthority(_) | Command::Advance(_, _)
            ) || requests
                .iter()
                .any(|other| other.subject == request.subject)
            {
                return Ok(None);
            }
            requests.push(request);
        }
        if !requests
            .iter()
            .any(|r| matches!(r.operation.0, Command::Advance(_, _)))
        {
            return Ok(None);
        }
        let mut image = self.image()?;
        if image.handoff.is_some() {
            return Ok(None);
        }
        let mut ids = Vec::with_capacity(requests.len());
        {
            let mut checks = Vec::with_capacity(requests.len());
            for request in &requests {
                let (id, key) = match image.scoped_entry(request) {
                    Ok(value) => value,
                    Err(AnchorError::Rejected(_)) => return Ok(None),
                    Err(error) => return Err(error),
                };
                ids.push(id);
                checks.push((key, request));
            }
            match try_halves(&checks, |part| {
                part.iter().try_for_each(|(key, r)| verify_original(key, r))
            }) {
                Ok(Some(((), ()))) => {}
                Ok(None) | Err(AnchorError::Rejected(_)) => return Ok(None),
                Err(error) => return Err(error),
            }
        }

        let mut changes = 0_u64;
        let mut decisions = Vec::with_capacity(requests.len());
        for (id, request) in ids.into_iter().zip(requests) {
            let entry = image.entries.get_mut(&id).ok_or(Error::Scope)?;
            let (outcome, changed) = match entry.execute(&request, now) {
                Ok(result) => result,
                Err(Error::Validity | Error::State) => return Ok(None),
                Err(error) => return Err(error.into()),
            };
            changes += u64::from(changed);
            decisions.push(Observation {
                request,
                outcome,
                head: entry.head,
                last: entry.last,
            });
        }
        if changes == 0 {
            admit()?;
        } else {
            let Some(next) = image
                .revision
                .checked_add(changes)
                .filter(|r| *r < u64::MAX)
            else {
                return Ok(None);
            };
            // persist_image_checked consumes the last increment, compares the original
            // authenticated image digest and admits the actual transaction before committing.
            image.revision = next - 1;
            self.persist_image_checked(&mut image, true, admit)?;
        }

        let signer = &self.active.as_ref().ok_or(DurableError::Closed)?.signer;
        let result = match try_sign_group(&decisions, &pin, signer) {
            Ok(Some(wires)) => Ok(wires),
            // A worker could not start. Sign the selected decisions exactly once.
            Ok(None) => sign_observations(&decisions, &pin, signer),
            Err(error) => Err(error),
        };
        if result.is_err() {
            self.close();
        }
        result.map(Some)
    }
}
