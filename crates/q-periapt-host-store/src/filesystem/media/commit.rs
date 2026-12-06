// SPDX-License-Identifier: Apache-2.0 OR MIT
//! A synchronous, exclusive redb transaction. Every original sync orders the
//! same pinned file; an additional full completion precedes return of its owner.
use super::FileSync;
use redb::{CommitError, StorageError, WriteTransaction};
use std::cell::Cell;
use std::fs::File;
use std::io;
use std::os::unix::fs::{FileExt, MetadataExt};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(in crate::filesystem) struct Identity(u64, u64);
impl Identity {
    pub(in crate::filesystem) fn of(fd: &File) -> io::Result<Self> {
        let m = fd.metadata()?;
        Ok(Self(m.dev(), m.ino()))
    }
}
#[derive(Clone, Copy)]
struct Window {
    file: Identity,
    ordered: bool,
    allow_order: bool,
    install: bool,
}
thread_local! {
    static WINDOW:Cell<Option<Window>>=const{Cell::new(None)};
    static INSTALL:std::cell::RefCell<Option<super::Install>>=const{std::cell::RefCell::new(None)};
}
struct Reset;
impl Drop for Reset {
    fn drop(&mut self) {
        INSTALL.with(|slot| slot.borrow_mut().take());
        WINDOW.set(None);
    }
}

#[derive(Debug)]
pub(in crate::filesystem) struct Binding {
    file: File,
    media: FileSync,
    id: Identity,
}
impl Binding {
    pub(in crate::filesystem) fn new(file: File) -> io::Result<Option<Self>> {
        let media = FileSync::for_file(&file)?;
        if !media.is_shared() {
            return Ok(None);
        }
        let id = Identity::of(&file)?;
        Ok(Some(Self { file, media, id }))
    }
    pub(in crate::filesystem) fn commit(
        &self,
        tx: WriteTransaction,
        install: bool,
    ) -> Result<(), CommitError> {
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
            install,
        }));
        let restore = Reset;
        let committed = tx.commit();
        let pending = WINDOW.get().is_some_and(|state| state.ordered);
        let installation = INSTALL.with(|slot| slot.borrow_mut().take());
        drop(restore);
        committed?;
        if pending {
            #[cfg(test)]
            tests::boundary("before-full").map_err(io_err)?;
            if let Some(installation) = installation {
                installation.finish(&self.file).map_err(io_err)?;
            } else {
                self.media
                    .finish(&self.file, super::FullSync::OrderedCommit)
                    .map_err(io_err)?;
            }
            #[cfg(qperiapt_performance_evidence)]
            crate::filesystem::io_observations::completed();
            #[cfg(test)]
            tests::boundary("after-full").map_err(io_err)?;
        }
        Ok(())
    }
}

pub(in crate::filesystem) fn sync(id: Identity, file: &File, media: &FileSync) -> io::Result<()> {
    if let Some(mut state) = WINDOW.get().filter(|s| s.file == id && s.allow_order) {
        #[cfg(test)]
        tests::boundary("before-order")?;
        if state.install && state.ordered {
            INSTALL.with(|slot| -> io::Result<()> {
                let mut slot = slot.borrow_mut();
                if slot.is_none() {
                    *slot = media.enter_install(file, id)?;
                }
                Ok(())
            })?;
        }
        media.order(file)?;
        #[cfg(qperiapt_performance_evidence)]
        crate::filesystem::io_observations::ordered();
        #[cfg(test)]
        tests::boundary("after-order")?;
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
        INSTALL.with(|slot| slot.borrow_mut().take());
        if state.ordered {
            media.sync(file)?;
        }
        state.allow_order = false;
        WINDOW.set(Some(state));
    }
    Ok(())
}

#[cfg(test)]
#[path = "commit_tests.rs"]
mod tests;
