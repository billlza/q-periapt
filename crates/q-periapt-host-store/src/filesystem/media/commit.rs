// SPDX-License-Identifier: Apache-2.0 OR MIT
//! A synchronous, exclusive redb transaction. Every original sync orders the
//! same pinned file. The owner returns only after a full completion covers the final writes.
use super::FileSync;
use redb::{CommitError, StorageError, WriteTransaction};
use std::cell::Cell;
use std::fs::File;
use std::io;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::sync::{Arc, Mutex, MutexGuard};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(in crate::filesystem) struct Identity(u64, u64);
impl Identity {
    pub(in crate::filesystem) fn of(fd: &File) -> io::Result<Self> {
        let m = fd.metadata()?;
        Ok(Self(m.dev(), m.ino()))
    }
}
/// One admitted file, including writes issued by other threads using its backend.
/// Hold the same lock across the actual write or full sync so an in-flight write
/// can never be mistaken for one already covered by the full completion.
#[derive(Debug, Default)]
pub(in crate::filesystem) struct FullReceipt(Mutex<bool>);

impl FullReceipt {
    fn lock(&self) -> io::Result<MutexGuard<'_, bool>> {
        self.0
            .lock()
            .map_err(|_| io::Error::other("private file completion lock poisoned"))
    }

    pub(in crate::filesystem) fn mutate(
        &self,
        operation: impl FnOnce() -> io::Result<()>,
    ) -> io::Result<()> {
        let mut covered = self.lock()?;
        *covered = false;
        operation()
    }

    fn complete(&self, operation: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        let mut covered = self.lock()?;
        *covered = false;
        operation()?;
        *covered = true;
        Ok(())
    }
}

#[derive(Clone, Copy)]
struct Window {
    file: Identity,
    ordered: bool,
    allow_order: bool,
    completed_in_tx: bool,
}
thread_local! {static WINDOW:Cell<Option<Window>>=const{Cell::new(None)};}
struct Reset;
impl Drop for Reset {
    fn drop(&mut self) {
        WINDOW.set(None);
    }
}

#[derive(Debug)]
pub(in crate::filesystem) struct Binding {
    file: File,
    media: FileSync,
    id: Identity,
    receipt: Arc<FullReceipt>,
}
impl Binding {
    pub(in crate::filesystem) fn new(
        file: File,
        receipt: Arc<FullReceipt>,
    ) -> io::Result<Option<Self>> {
        let media = FileSync::for_file(&file)?;
        if !media.is_shared() {
            return Ok(None);
        }
        let id = Identity::of(&file)?;
        Ok(Some(Self {
            file,
            media,
            id,
            receipt,
        }))
    }
    pub(in crate::filesystem) fn commit(&self, tx: WriteTransaction) -> Result<(), CommitError> {
        let io_err = |e| CommitError::Storage(StorageError::Io(e));
        let mut prefix = [0u8; 10];
        self.file.read_exact_at(&mut prefix, 0).map_err(io_err)?;
        // The file was admitted by redb and the private-file gate. A first
        // conversion from one-phase recovery keeps upstream's full completions.
        if !prefix.starts_with(b"redb\x1a\x0a\xa9\x0d\x0a")
            || prefix[9] & 4 == 0
            || WINDOW.get().is_some()
        {
            return tx.commit();
        }
        WINDOW.set(Some(Window {
            file: self.id,
            ordered: false,
            allow_order: true,
            completed_in_tx: false,
        }));
        let restore = Reset;
        let committed = tx.commit();
        let window = WINDOW.get();
        drop(restore);
        committed?;
        if let Some(state) = window.filter(|state| state.ordered) {
            if !state.completed_in_tx || !*self.receipt.lock().map_err(io_err)? {
                full(&self.file, &self.media).map_err(io_err)?;
            }
            #[cfg(qperiapt_performance_evidence)]
            crate::filesystem::io_observations::completed();
        }
        Ok(())
    }
}

fn full(file: &File, media: &FileSync) -> io::Result<()> {
    #[cfg(test)]
    tests::boundary("before-full")?;
    media.finish(file, super::FullSync::OrderedCommit)?;
    #[cfg(test)]
    tests::boundary("after-full")?;
    Ok(())
}

pub(in crate::filesystem) fn sync(
    id: Identity,
    file: &File,
    media: &FileSync,
    receipt: Option<&FullReceipt>,
) -> io::Result<()> {
    if let Some(mut state) = WINDOW.get().filter(|s| s.file == id && s.allow_order) {
        // In an ordinary two-phase commit the next sync follows publication of
        // the primary selector. A full sync satisfies this order immediately.
        // The receipt, rather than any assumption about redb's write sequence,
        // determines whether the outer completion can reuse it.
        if let Some(receipt) = receipt.filter(|_| state.ordered && !state.completed_in_tx) {
            receipt.complete(|| full(file, media))?;
            state.completed_in_tx = true;
        } else {
            #[cfg(test)]
            tests::boundary("before-order")?;
            media.order(file)?;
            #[cfg(qperiapt_performance_evidence)]
            crate::filesystem::io_observations::ordered();
            #[cfg(test)]
            tests::boundary("after-order")?;
        }
        state.ordered = true;
        WINDOW.set(Some(state));
        return Ok(());
    }
    media.sync(file)
}
pub(in crate::filesystem) fn before_resize(
    id: Identity,
    file: &File,
    media: &FileSync,
) -> io::Result<()> {
    if let Some(mut state) = WINDOW.get().filter(|s| s.file == id) {
        if state.ordered {
            media.sync(file)?;
        }
        state.allow_order = false;
        state.completed_in_tx = false;
        WINDOW.set(Some(state));
    }
    Ok(())
}

#[cfg(test)]
#[path = "commit_tests.rs"]
mod tests;
