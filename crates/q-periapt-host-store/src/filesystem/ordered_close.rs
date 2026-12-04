// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Preserve whole-file lock order while two independent owners flush and close.
use super::{
    open_locked_database_with, open_private_file, BoundedBackend, DatabaseOpenMode,
    PrivateDatabaseError,
};
use std::{
    io,
    path::Path,
    sync::{mpsc, Arc, Mutex, OnceLock},
    thread,
};

#[cfg(test)]
mod tests;

type UnlockResult = Result<(), Arc<io::Error>>;

#[derive(Debug, Default)]
struct CloseState {
    preceding: Mutex<Option<mpsc::Receiver<()>>>,
    unlocked: OnceLock<UnlockResult>,
}

#[derive(Clone, Debug, Default)]
pub(super) struct BeforeUnlock(Arc<CloseState>);

fn unlock_result(result: &UnlockResult) -> io::Result<()> {
    result
        .as_ref()
        .copied()
        .map_err(|error| io::Error::new(error.kind(), Arc::clone(error)))
}

impl BeforeUnlock {
    fn arm(&self, done: mpsc::Receiver<()>) -> io::Result<()> {
        let mut slot = self
            .0
            .preceding
            .lock()
            .map_err(|_| io::Error::other("database close state poisoned"))?;
        *slot = Some(done);
        Ok(())
    }

    fn wait(&self) -> io::Result<()> {
        let receiver = self
            .0
            .preceding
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

    pub(super) fn unlock(&self, release: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        let preceding = self.wait();
        let released = release();
        let outcome = match (preceding, released) {
            (Err(first), Err(last)) => Err(io::Error::new(
                last.kind(),
                format!("preceding close failed ({first}) and host unlock failed ({last})"),
            )),
            (first, last) => first.and(last),
        }
        .map_err(Arc::new);
        let reported = unlock_result(&outcome);
        self.0.unlocked.get_or_init(|| outcome);
        reported
    }

    fn confirmed(&self) -> io::Result<()> {
        let actual = self
            .0
            .unlocked
            .get()
            .ok_or_else(|| io::Error::other("host database did not complete its unlock"))?;
        unlock_result(actual)
    }
}

/// Open the original private database, then close it alongside the returned owner.
/// The operation returns its reply and the owner whose destruction must precede
/// release of the database's exclusive file lock. Normal commits, media callbacks
/// and the database shutdown all run. A reply becomes available after both closes.
/// An operation error uses the original serial drop order. If the OS refuses a
/// helper for lack of resources, both owners also close serially.
/// A transaction that outlives the operation can defer redb shutdown. In that
/// case the operation fails without returning its reply.
/// The request can open independent read snapshots of the host configuration.
/// The enrolled anchor retains its separate write-capable store.
///
/// ```compile_fail,E0599
/// use q_periapt_host_store::filesystem::{with_ordered_private_database, PrivateDatabaseError};
/// let _ = with_ordered_private_database(std::path::Path::new("host.redb"), |host| {
///     let _writer = host.begin_write();
///     Ok::<_, PrivateDatabaseError>(((), ()))
/// });
/// ```
pub fn with_ordered_private_database<R, T: Send, E: From<PrivateDatabaseError>>(
    path: &Path,
    operation: impl FnOnce(&dyn redb::ReadableDatabase) -> Result<(R, T), E>,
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
    result.and_then(|()| order.confirmed())
}
