// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Observation wrapper around the unmodified native reference application's effect store.
use super::{p as sdk, Result};
use q_periapt_host_store::filesystem::open_private_database;
use redb::{ReadableDatabase, ReadableTable, TableDefinition};
use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
};
#[path = "product_mailbox.rs"]
mod product;
use product::Mailbox;
const INBOX: TableDefinition<&[u8], &[u8]> = TableDefinition::new("reference_inbox_messages");

pub struct Application {
    path: PathBuf,
    database: PathBuf,
    journal: [u8; 32],
    inbox: Option<Mailbox>,
    // For counting measured callbacks only. The actual Mailbox always decides deduplication.
    observed: BTreeSet<([u8; 32], [u8; 32])>,
    pub(super) calls: u64,
    pub(super) effects: u64,
    pub(super) elapsed_ns: u128,
    pub(super) fail_after_effect: bool,
}
impl Application {
    pub(super) fn provision(path: &Path, journal: [u8; 32]) -> Result<Self> {
        let database = path.join("reference-effects.redb");
        let inbox = Some(Mailbox::provision(&database, journal)?);
        Ok(Self {
            path: path.join("measured-effects"),
            database,
            journal,
            inbox,
            observed: BTreeSet::new(),
            calls: 0,
            effects: 0,
            elapsed_ns: 0,
            fail_after_effect: false,
        })
    }
    pub(super) fn reopen(&mut self) -> Result<()> {
        drop(self.inbox.take());
        self.inbox = Some(Mailbox::open(&self.database, self.journal)?);
        Ok(())
    }
    pub(super) fn export(&mut self) -> Result<()> {
        drop(self.inbox.take());
        let db = open_private_database(&self.database)?;
        let read = db.begin_read()?;
        let inbox = read.open_table(INBOX)?;
        let mut keys = BTreeSet::new();
        for row in inbox.iter()? {
            let (key, _) = row?;
            let pair: &[u8; 64] = key.value().try_into()?;
            keys.insert((
                <[u8; 32]>::try_from(&pair[..32])?,
                <[u8; 32]>::try_from(&pair[32..])?,
            ));
        }
        drop(inbox);
        drop(read);
        drop(db);
        if keys != self.observed {
            return Err("on-disk effect set differs from confirmed application writes".into());
        }
        self.reopen()?;
        let inbox = self.inbox.as_ref().ok_or("closed mailbox")?;
        use std::os::unix::fs::DirBuilderExt;
        fs::DirBuilder::new().mode(0o700).create(&self.path)?;
        for (session, id) in keys {
            let mut value = session.to_vec();
            value.extend_from_slice(&id);
            value.extend_from_slice(&inbox.delivery(session, id)?);
            // Export outside the timed window. The source of truth is the physically reopened database.
            let file = self.path.join(super::fixture::hex(&id));
            use std::io::Write;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(file)?
                .write_all(&value)?;
        }
        Ok(())
    }
}
impl sdk::connection_transport::Consumer for Application {
    fn commit(&mut self, session: [u8; 32], delivery: &sdk::CommittedPlaintext) -> io::Result<()> {
        let start = std::time::Instant::now();
        self.calls += 1;
        let inbox = self
            .inbox
            .as_mut()
            .ok_or_else(|| io::Error::other("closed mailbox"))?;
        sdk::session_exchange::Consumer::commit(inbox, session, delivery)?;
        if self
            .observed
            .insert((session, *delivery.message_id().as_bytes()))
        {
            self.effects += 1;
        }
        self.elapsed_ns += start.elapsed().as_nanos();
        if self.fail_after_effect {
            self.fail_after_effect = false;
            return Err(io::Error::other(
                "effect committed; host response intentionally unavailable",
            ));
        }
        Ok(())
    }
}
