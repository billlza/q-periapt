// SPDX-License-Identifier: Apache-2.0 OR MIT
//! A read-only view of the request's already-locked host file.
use super::super::BoundedBackend;
use redb::{BackendError, StorageBackend};
use std::{
    io,
    ops::Bound,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Weak,
    },
};

#[derive(Debug)]
pub(super) struct SnapshotBackend {
    file: Weak<BoundedBackend>,
    closed: AtomicBool,
}

impl SnapshotBackend {
    pub(super) fn new(file: &Arc<BoundedBackend>) -> Self {
        Self {
            file: Arc::downgrade(file),
            closed: AtomicBool::new(false),
        }
    }

    fn file(&self) -> io::Result<Arc<BoundedBackend>> {
        if self.closed.load(Ordering::Acquire) {
            return Err(io::Error::other("host snapshot is closed"));
        }
        self.file
            .upgrade()
            .ok_or_else(|| io::Error::other("host snapshot lease ended"))
    }

    fn write_refused() -> io::Error {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            "host snapshot is read-only",
        )
    }
}

impl StorageBackend for SnapshotBackend {
    fn len(&self) -> io::Result<u64> {
        self.file()?.len()
    }

    fn read(&self, offset: u64, out: &mut [u8]) -> io::Result<()> {
        self.file()?.read(offset, out)
    }

    fn try_lock_shared_range(
        &self,
        start: Bound<u64>,
        end: Bound<u64>,
    ) -> Result<bool, BackendError> {
        // The request holds the stronger whole-file exclusive lock. The same
        // backend checks both its exact extent and its continued ownership.
        self.file()?.try_lock_range(start, end)
    }

    fn set_len(&self, _: u64) -> io::Result<()> {
        Err(Self::write_refused())
    }
    fn write(&self, _: u64, _: &[u8]) -> io::Result<()> {
        Err(Self::write_refused())
    }
    fn sync_data(&self) -> io::Result<()> {
        Err(Self::write_refused())
    }

    fn close(&self) -> io::Result<()> {
        // This view borrows the lock. Its owner explicitly releases the
        // original file after the independent store closes.
        self.closed.store(true, Ordering::Release);
        Ok(())
    }
}
