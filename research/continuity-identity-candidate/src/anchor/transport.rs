// SPDX-License-Identifier: Apache-2.0 OR MIT
use super::*;
use crate::MonotonicInstant as Instant;
use std::{io, time::Duration};

#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
mod tcp;
#[cfg(feature = "anchor-tls")]
pub(super) use tcp::checked_remaining;
#[cfg(not(all(target_arch = "wasm32", target_os = "unknown")))]
pub use tcp::AnchorTcpTransport;
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
mod fetch;
#[cfg(all(target_arch = "wasm32", target_os = "unknown"))]
pub use fetch::AnchorFetchTransport;

/// Untrusted byte carrier. Implementations must honor the absolute deadline;
/// journal authority comes only from verification of the complete signed reply.
/// On `wasm32-unknown-unknown`, exchange is asynchronous. Native carriers retain
/// their synchronous API. Suspending a request never establishes non-commit.
#[cfg_attr(
    not(all(target_arch = "wasm32", target_os = "unknown")),
    maybe_async::must_be_sync
)]
#[cfg_attr(all(target_arch = "wasm32", target_os = "unknown"), async_trait::async_trait(?Send))]
pub trait AnchorTransport: Send {
    /// Optionally narrow an attempt to an enclosing caller's absolute deadline.
    /// The client never accepts an extension of its own attempt budget. Failure
    /// is checked before signing or dispatch; it does not imply rollback of any
    /// earlier command in the enclosing invocation.
    fn constrain_deadline(&self, deadline: Instant) -> io::Result<Instant> {
        Ok(deadline)
    }
    /// Exchange one bounded signed request. Transport failure says nothing about
    /// whether the witness committed; never report a fabricated reply or absence.
    async fn exchange(&mut self, request: &[u8], deadline: Instant) -> io::Result<Vec<u8>>;
}

fn remaining(deadline: Instant) -> io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
        .ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "anchor attempt deadline expired"))
}

/// Missing or invalid witness evidence, never a successful unanchored fallback.
#[derive(Debug)]
pub enum AnchorClientError {
    /// I/O, deadline or malformed transport frame; the command may have committed.
    Transport(io::Error),
    /// The response or configured signing owner failed exact cryptographic admission.
    Verification(Error),
    /// The authenticated witness head/command conflicts with the local state.
    Conflict,
    /// A verified reply refuses the exact requested current enrollment authority.
    /// Head queries and local roster updates cannot replace this confirmation.
    AuthorityDenied,
}
impl std::fmt::Display for AnchorClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Transport(_) => "witness outcome unavailable; reconcile exact command",
            Self::Verification(_) => "witness response verification failed",
            Self::Conflict => "witness state or writer fence differs",
            Self::AuthorityDenied => "witness enrollment authority is not current or valid",
        })
    }
}
impl std::error::Error for AnchorClientError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Transport(error) => Some(error),
            Self::Verification(error) => Some(error),
            Self::Conflict | Self::AuthorityDenied => None,
        }
    }
}
impl From<Error> for AnchorClientError {
    fn from(error: Error) -> Self {
        Self::Verification(error)
    }
}

/// Owned pinned witness connection and device signer. The journal consumes this
/// owner; byte transports cannot manufacture authenticated advancement evidence.
/// A failed exchange, or dropping an exchange future after its first poll, closes
/// its signing owner. Reopen the original journal and reconcile its retained
/// intent with a fresh owner; do not substitute a new command. An unpolled future
/// has not dispatched or moved the signing owner.
pub struct AnchorClient {
    pin: AnchorPin,
    handoff: Option<Box<super::transferred::Authority>>,
    selection_checkpoint: Option<[u8; 32]>,
    signer: Option<DeviceSigningKey>,
    transport: Box<dyn AnchorTransport>,
    timeout: Duration,
}
#[cfg_attr(
    not(all(target_arch = "wasm32", target_os = "unknown")),
    maybe_async::must_be_sync
)]
impl AnchorClient {
    /// Require a finite nonzero attempt budget of at most 60 seconds.
    pub fn new(
        pin: AnchorPin,
        signer: DeviceSigningKey,
        transport: Box<dyn AnchorTransport>,
        timeout: Duration,
    ) -> Result<Self, AnchorClientError> {
        if timeout.is_zero() || timeout > Duration::from_secs(60) {
            return Err(AnchorClientError::Transport(
                io::ErrorKind::InvalidInput.into(),
            ));
        }
        if signer.public_key()?.shares_component(pin.public_key()) {
            return Err(Error::Scope.into());
        }
        Ok(Self {
            pin,
            handoff: None,
            selection_checkpoint: None,
            signer: Some(signer),
            transport,
            timeout,
        })
    }
    pub(crate) fn pin(&self) -> &AnchorPin {
        &self.pin
    }
    pub(crate) fn is_transferred(&self) -> bool {
        self.handoff.is_some()
    }
    pub(crate) fn check_journal_selection(
        &self,
        request: &[u8],
        receipt: &[u8],
        selection_checkpoint: [u8; 32],
    ) -> Result<(), Error> {
        self.signer.as_ref().ok_or(Error::Closed)?;
        if self.selection_checkpoint != Some(selection_checkpoint) {
            return Err(Error::Scope);
        }
        self.handoff
            .as_ref()
            .ok_or(Error::Scope)?
            .check_selection(request, receipt)
    }
    // Only the durable journal adoption owner supplies this verified context.
    // pin() remains the original command/policy authority; the distinct wire
    // verifier below uses the current signer and exposes that provenance.
    pub(crate) fn from_handoff(
        authority: super::transferred::Authority,
        selection_checkpoint: [u8; 32],
        signer: DeviceSigningKey,
        transport: Box<dyn AnchorTransport>,
        timeout: Duration,
    ) -> Result<Self, AnchorClientError> {
        if signer
            .public_key()?
            .shares_component(authority.current().public_key())
        {
            return Err(Error::Scope.into());
        }
        let mut client = Self::new(authority.logical.clone(), signer, transport, timeout)?;
        client.handoff = Some(Box::new(authority));
        client.selection_checkpoint = Some(selection_checkpoint);
        Ok(client)
    }
    pub(crate) fn check_device(&self, device: &VerifiedDevice) -> Result<(), Error> {
        self.signer
            .as_ref()
            .ok_or(Error::Closed)?
            .check_device(device)
    }
    pub(crate) fn signer_public_key(&self) -> Result<PublicKey, Error> {
        self.signer.as_ref().ok_or(Error::Closed)?.public_key()
    }
    pub(crate) async fn exchange(
        &mut self,
        subject: AnchorSubject,
        operation: AnchorOperation,
    ) -> Result<AnchorReply, AnchorClientError> {
        // A dropped asynchronous exchange must not leave its signer usable.
        // The in-flight future owns it; only a fully verified, timely reply
        // returns it to this client. Error or future drop erases that owner.
        let signer = self.signer.take().ok_or(Error::Closed)?;
        let observed_start = Instant::now();
        let mut observed_us = [0u128; 4];
        let deadline = observed_start
            .checked_add(self.timeout)
            .ok_or_else(|| AnchorClientError::Transport(io::ErrorKind::InvalidInput.into()))?;
        let deadline = self
            .transport
            .constrain_deadline(deadline)
            .map_err(AnchorClientError::Transport)?
            .min(deadline);
        let admitted_time = remaining(deadline);
        observed_us[0] = observed_start.elapsed().as_micros();
        if admitted_time.is_err() {
            eprintln!("QPN_PHASE failed={} budget_us={} ticks={:?}", 0, self.timeout.as_micros(), observed_us);
        }
        admitted_time.map_err(AnchorClientError::Transport)?;
        let request = match &self.handoff {
            None => Attempt::Original(AnchorRequest::new(&self.pin, subject, operation, &signer)?),
            Some(authority) => {
                Attempt::Transferred(authority.request(subject, operation, &signer)?)
            }
        };
        let admitted_time = remaining(deadline);
        observed_us[1] = observed_start.elapsed().as_micros();
        if admitted_time.is_err() {
            eprintln!("QPN_PHASE failed={} budget_us={} ticks={:?}", 1, self.timeout.as_micros(), observed_us);
        }
        admitted_time.map_err(AnchorClientError::Transport)?;
        let wire = self
            .transport
            .exchange(request.as_bytes(), deadline)
            .await
            .map_err(AnchorClientError::Transport)?;
        let admitted_time = remaining(deadline);
        observed_us[2] = observed_start.elapsed().as_micros();
        if admitted_time.is_err() {
            eprintln!("QPN_PHASE failed={} budget_us={} ticks={:?}", 2, self.timeout.as_micros(), observed_us);
        }
        admitted_time.map_err(AnchorClientError::Transport)?;
        let reply = match (&request, &self.handoff) {
            (Attempt::Original(request), None) => self.pin.verify_reply(request, &wire)?,
            (Attempt::Transferred(request), Some(authority)) => authority.verify(request, &wire)?,
            _ => return Err(Error::State.into()),
        };
        let admitted_time = remaining(deadline);
        observed_us[3] = observed_start.elapsed().as_micros();
        if admitted_time.is_err() {
            eprintln!("QPN_PHASE failed={} budget_us={} ticks={:?}", 3, self.timeout.as_micros(), observed_us);
        }
        admitted_time.map_err(AnchorClientError::Transport)?;
        self.signer = Some(signer);
        eprintln!("QPN_PHASE passed budget_us={} ticks={:?}", self.timeout.as_micros(), observed_us);
        Ok(reply)
    }
}
enum Attempt {
    Original(AnchorRequest),
    Transferred(super::transferred::Request),
}
impl Attempt {
    fn as_bytes(&self) -> &[u8] {
        match self {
            Self::Original(r) => r.as_bytes(),
            Self::Transferred(r) => r.as_bytes(),
        }
    }
}
