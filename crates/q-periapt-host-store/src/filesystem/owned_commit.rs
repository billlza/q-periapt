// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Two-phase transactions whose sole database owner is returned after media completion.
use super::{DatabaseOpenMode, PrivateDatabaseError};
use redb::{
    CommitError, Database, Durability, SetDurabilityError, TransactionError, WriteTransaction,
};
use std::ops::Deref;
use std::path::Path;

/// Error at the original database operation that failed, including an uncertain commit.
#[derive(Debug)]
pub enum OwnedWriteError {
    /// Could not begin the write transaction.
    Begin(TransactionError),
    /// Could not require immediate durability.
    Configure(SetDurabilityError),
    /// The original transaction or its final device completion failed.
    Commit(CommitError),
}

impl std::fmt::Display for OwnedWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Begin(e) => write!(f, "begin private transaction: {e}"),
            Self::Configure(e) => write!(f, "configure private durability: {e}"),
            Self::Commit(e) => write!(f, "private commit was not acknowledged: {e}"),
        }
    }
}
impl std::error::Error for OwnedWriteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(match self {
            Self::Begin(e) => e,
            Self::Configure(e) => e,
            Self::Commit(e) => e,
        })
    }
}

/// Exclusive single-file owner. A prepared write consumes the handle; only a
/// successful durable commit returns it. Existing read transactions retain their
/// original snapshots. The raw redb API continues to use full file completions.
#[derive(Debug)]
pub struct OwnedDatabase {
    db: Database,
    #[cfg(target_os = "macos")]
    binding: Option<super::media::commit::Binding>,
}
impl From<Database> for OwnedDatabase {
    fn from(db: Database) -> Self {
        Self {
            db,
            #[cfg(target_os = "macos")]
            binding: None,
        }
    }
}
impl Deref for OwnedDatabase {
    type Target = Database;
    fn deref(&self) -> &Database {
        &self.db
    }
}
impl OwnedDatabase {
    pub(super) fn from_admitted(
        file: std::fs::File,
        mode: DatabaseOpenMode,
    ) -> Result<Self, PrivateDatabaseError> {
        #[cfg(target_os = "macos")]
        let pinned = file.try_clone().map_err(PrivateDatabaseError::Io)?;
        let db = super::open_locked_database(file, mode)?;
        #[cfg(target_os = "macos")]
        {
            let binding =
                super::media::commit::Binding::new(pinned).map_err(PrivateDatabaseError::Io)?;
            Ok(Self { db, binding })
        }
        #[cfg(not(target_os = "macos"))]
        {
            Ok(db.into())
        }
    }
    /// Whether this owner's original file is on a verified device for ordered commits.
    pub fn has_ordered_media_commit(&self) -> bool {
        #[cfg(target_os = "macos")]
        {
            self.binding.is_some()
        }
        #[cfg(not(target_os = "macos"))]
        {
            false
        }
    }
    /// Return the canonical redb handle. Its individual sync requests retain full durability.
    pub fn into_database(self) -> Database {
        self.db
    }
    /// Authenticate and open the existing private database without creating a replacement.
    pub fn open(path: &Path) -> Result<Self, PrivateDatabaseError> {
        let file = super::open_private_file(path, false).map_err(|_| PrivateDatabaseError::File)?;
        Self::from_admitted(file, DatabaseOpenMode::Existing)
    }
    /// Publish the database and return its original open file, including its lifetime lock.
    pub fn provision<E>(
        path: &Path,
        initialize: impl FnOnce(&Database) -> Result<(), E>,
    ) -> Result<Self, E>
    where
        E: From<PrivateDatabaseError>,
    {
        #[cfg(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "linux",
            target_os = "android",
            target_os = "windows"
        ))]
        {
            super::publication::provision_owned_database(path, initialize)
        }
        #[cfg(not(any(
            target_os = "macos",
            target_os = "ios",
            target_os = "linux",
            target_os = "android",
            target_os = "windows"
        )))]
        {
            let _ = (path, initialize);
            Err(PrivateDatabaseError::File.into())
        }
    }
    /// Prepare a strict transaction and acknowledge it only after durability.
    /// Returning false from the closure abandons the transaction. Preparation is
    /// complete before any barrier is coalesced. No caller code runs between
    /// entering the commit and completing its last full sync.
    pub fn write<E>(
        self,
        prepare: impl FnOnce(&WriteTransaction) -> Result<bool, E>,
    ) -> Result<Self, E>
    where
        E: From<OwnedWriteError>,
    {
        self.write_inner(false, prepare)
    }

    /// Install an already reserved state after its authority checks. On eligible
    /// storage two different installation files may complete together.
    pub fn write_install<E>(
        self,
        prepare: impl FnOnce(&WriteTransaction) -> Result<bool, E>,
    ) -> Result<Self, E>
    where
        E: From<OwnedWriteError>,
    {
        self.write_inner(true, prepare)
    }

    fn write_inner<E>(
        self,
        install: bool,
        prepare: impl FnOnce(&WriteTransaction) -> Result<bool, E>,
    ) -> Result<Self, E>
    where
        E: From<OwnedWriteError>,
    {
        #[cfg(not(target_os = "macos"))]
        let _ = install;
        let mut tx = self.db.begin_write().map_err(OwnedWriteError::Begin)?;
        tx.set_durability(Durability::Immediate)
            .map_err(OwnedWriteError::Configure)?;
        tx.set_two_phase_commit(true);
        if !prepare(&tx)? {
            tx.abort()
                .map_err(|e| OwnedWriteError::Commit(CommitError::Storage(e)))?;
            return Ok(self);
        }
        #[cfg(target_os = "macos")]
        if let Some(binding) = &self.binding {
            binding
                .commit(tx, install)
                .map_err(OwnedWriteError::Commit)?;
            return Ok(self);
        }
        tx.commit().map_err(OwnedWriteError::Commit)?;
        Ok(self)
    }
}
