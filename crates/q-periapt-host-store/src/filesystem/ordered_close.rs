// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Preserve whole-file lock order while two independent owners flush and close.
use super::{
    open_locked_database_with, open_private_file, BoundedBackend, DatabaseOpenMode,
    PrivateDatabaseError,
};
use std::{
    io,
    path::Path,
    sync::{mpsc, Arc, Mutex},
    thread,
};

#[cfg(test)]
mod tests;

#[derive(Clone, Debug, Default)]
pub(super) struct BeforeUnlock(Arc<Mutex<Option<mpsc::Receiver<()>>>>);

impl BeforeUnlock {
    fn arm(&self, done: mpsc::Receiver<()>) -> io::Result<()> {
        let mut slot = self
            .0
            .lock()
            .map_err(|_| io::Error::other("database close state poisoned"))?;
        *slot = Some(done);
        Ok(())
    }

    pub(super) fn wait(&self) -> io::Result<()> {
        let receiver = self
            .0
            .lock()
            .map_err(|_| io::Error::other("database close state poisoned"))?
            .take();
        if let Some(receiver) = receiver {
            receiver
                .recv()
                .map_err(|_| io::Error::other("preceding database close interrupted"))?;
        }
        Ok(())
    }
}

/// Open the original private database, then close it alongside the returned owner.
/// The operation returns its reply and the owner whose destruction must precede
/// release of the database's exclusive file lock. Normal commits, media callbacks
/// and the database shutdown all run. A reply becomes available after both closes.
/// An operation error uses the original serial drop order. If the OS refuses a
/// helper for lack of resources, both owners also close serially.
pub fn with_ordered_private_database<R, T: Send, E: From<PrivateDatabaseError>>(
    path: &Path,
    operation: impl FnOnce(&redb::Database) -> Result<(R, T), E>,
) -> Result<R, E> {
    let file = open_private_file(path, false).map_err(|_| PrivateDatabaseError::File)?;
    let order = BeforeUnlock::default();
    let db = open_locked_database_with(file, DatabaseOpenMode::Existing, |file| BoundedBackend {
        file,
        before_unlock: Some(order.clone()),
    })?;
    let (reply, preceding) = operation(&db)?;
    close_owners(db, preceding, &order).map_err(PrivateDatabaseError::Io)?;
    Ok(reply)
}

fn close_owners<T: Send>(db: redb::Database, preceding: T, order: &BeforeUnlock) -> io::Result<()> {
    // Until a worker actually starts, the original owners remain in this stack frame.
    let mut preceding = Some(preceding);
    let mut db = Some(db);
    let result = thread::scope(|scope| {
        let (finished, receiver) = mpsc::channel();
        let first = &mut preceding;
        let start = || {
            thread::Builder::new().spawn_scoped(scope, move || {
                drop(first.take());
                finished.send(())
            })
        };
        #[cfg(test)]
        let started = tests::start_or_refuse(start);
        #[cfg(not(test))]
        let started = start();
        let worker = match started {
            Ok(worker) => worker,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::OutOfMemory
                ) =>
            {
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        order.arm(receiver)?;
        drop(db.take());
        worker
            .join()
            .map_err(|_| io::Error::other("preceding database close panicked"))?
            .map_err(|_| io::Error::other("database close receiver disappeared"))
    });
    drop(preceding);
    drop(db);
    result
}
