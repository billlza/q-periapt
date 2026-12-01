// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Local-journal research overlay. Each entry already has an authenticated peer ACK.
use super::*;

impl DeviceJournal {
    pub(super) fn stage_acknowledgement(
        &mut self,
        image: &mut Image,
        context: &BootstrapContext,
        session: [u8; 32],
        wire: &[u8],
        now: u64,
    ) -> Result<(bool, u64), DurableError> {
        let mut state = self.message_state(image, context, &session, now)?;
        let epoch = wire_epoch(wire)?;
        if epoch > state.send_epoch {
            return Err(DurableError::Suspended);
        }
        let traffic = state.traffic_mut(epoch)?;
        let changed = traffic.accept_acknowledgement(wire)?;
        let floor = traffic.send_floor;
        if changed {
            image
                .records
                .get_mut(&record_id(&session))
                .ok_or(DurableError::Corrupt)?
                .payload = state.encode()?;
        }
        Ok((changed, floor))
    }
}

#[cfg_attr(
    not(all(target_arch = "wasm32", target_os = "unknown")),
    maybe_async::must_be_sync
)]
impl DeviceJournal {
    /// Stage verified acknowledgements from distinct sessions on one local owner
    /// and commit their floors together. Output order matches the supplied order.
    pub async fn accept_local_acknowledgements(
        &mut self,
        entries: &[(&BootstrapContext, [u8; 32], &[u8])],
        now: u64,
    ) -> Result<Vec<u64>, DurableError> {
        if !(2..=crate::identity::MAX_DEVICES).contains(&entries.len()) {
            return Err(DurableError::Capacity);
        }
        if !matches!(
            self.active.as_ref().ok_or(DurableError::Closed)?.protection,
            Protection::Local
        ) {
            return Err(DurableError::Suspended);
        }
        let mut image = self.image().await?;
        let mut sessions = std::collections::BTreeSet::new();
        let mut changed = false;
        let mut floors = Vec::with_capacity(entries.len());
        for &(context, session, wire) in entries {
            if !sessions.insert(session) {
                return Err(DurableError::Conflict);
            }
            context.check_session_identity(now)?;
            self.check_session_context_release(&image, context, now)
                .await?;
            let (advance, floor) =
                self.stage_acknowledgement(&mut image, context, session, wire, now)?;
            changed |= advance;
            floors.push(floor);
        }
        if changed {
            self.persist(&mut image).await?;
        }
        for &(context, _, _) in entries {
            context.check_session_identity(now)?;
            self.check_session_context_release(&image, context, now)
                .await?;
        }
        Ok(floors)
    }
}
