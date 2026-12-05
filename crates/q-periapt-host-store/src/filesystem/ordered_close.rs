// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Preserve whole-file lock order while two independent owners flush and close.
use super::{
    checked_database_backend, database_error, open_private_file, private_database_builder,
    BoundedBackend, DatabaseOpenMode, PrivateDatabaseError,
};
use redb::StorageBackend;

mod snapshot;
use std::{
    io,
    path::Path,
    sync::{mpsc, Arc, Mutex, OnceLock},
    thread,
};

#[cfg(all(
    test,
    any(
        windows,
        target_os = "macos",
        target_os = "ios",
        target_os = "linux",
        target_os = "android"
    )
))]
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

/// Read the original host database through an exclusively locked private file.
/// A clean configuration uses a read-only snapshot. If redb requires repair,
/// the original writer recovers the same locked file before the operation runs.
/// The operation returns its reply and the owner whose destruction must precede
/// release of the database's exclusive file lock. The separate anchor keeps its
/// ordinary commits and media completions. A reply requires both the host
/// shutdown and the original file unlock to succeed.
/// An operation error uses the original serial drop order. If the OS refuses a
/// helper for lack of resources, both owners also close serially.
/// The request can open independent read transactions. Closing the host
/// snapshot releases the original file even if a read transaction survives.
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
    let locked = checked_database_backend(file, DatabaseOpenMode::Existing)?;
    let lease = Arc::new(BoundedBackend::new(locked));
    let builder = private_database_builder();
    let order = BeforeUnlock::default();
    match builder.open_read_only_with_backend(snapshot::SnapshotBackend::new(&lease)) {
        Ok(database) => {
            let result = operation(&database);
            let close_host = || {
                // redb closes the read view even when a read transaction escaped.
                // The separately owned file remains locked until the preceding owner finishes.
                let view = database.close().map_err(io::Error::other);
                let unlock = order.unlock(|| lease.close());
                view.and(unlock)
            };
            match result {
                Ok((reply, preceding)) => {
                    finish_after(close_host, preceding, &order)
                        .map_err(PrivateDatabaseError::Io)?;
                    Ok(reply)
                }
                Err(error) => {
                    close_host().map_err(PrivateDatabaseError::Io)?;
                    Err(error)
                }
            }
        }
        Err(redb::DatabaseError::RepairAborted) => {
            // No application callback ran. Redb has released its temporary view;
            // the original physical lock and the admitted inode are still ours.
            let mut backend = Arc::try_unwrap(lease).map_err(|_| {
                PrivateDatabaseError::Io(io::Error::other("host recovery still has a read view"))
            })?;
            backend.before_unlock = Some(order.clone());
            let database = builder
                .create_with_backend(backend)
                .map_err(database_error)?;
            let (reply, preceding) = operation(&database)?;
            close_owners(database, preceding, &order).map_err(PrivateDatabaseError::Io)?;
            Ok(reply)
        }
        Err(error) => {
            lease.close().map_err(PrivateDatabaseError::Io)?;
            Err(database_error(error).into())
        }
    }
}

fn close_owners<T: Send>(db: redb::Database, preceding: T, order: &BeforeUnlock) -> io::Result<()> {
    finish_after(|| db.close().map_err(io::Error::other), preceding, order)
}

fn finish_after<T: Send>(
    close_host: impl FnOnce() -> io::Result<()>,
    preceding: T,
    order: &BeforeUnlock,
) -> io::Result<()> {
    // Both original owners remain in this frame until the worker starts.
    let mut preceding = Some(preceding);
    let mut close_host = Some(close_host);
    let result = thread::scope(|scope| {
        let (finished, receiver) = mpsc::channel();
        let first = &mut preceding;
        let start = || {
            thread::Builder::new().spawn_scoped(scope, move || {
                drop(first.take());
                finished.send(())
            })
        };
        #[cfg(all(
            test,
            any(
                windows,
                target_os = "macos",
                target_os = "ios",
                target_os = "linux",
                target_os = "android"
            )
        ))]
        let start = || tests::start_or_refuse(start);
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
        let close = close_host
            .take()
            .ok_or_else(|| io::Error::other("host close already consumed"))?;
        let host = close();
        let first = worker
            .join()
            .map_err(|_| io::Error::other("preceding database close panicked"))?
            .map_err(|_| io::Error::other("database close receiver disappeared"));
        host.and(first)
    });
    drop(preceding);
    let serial = match close_host {
        Some(close) => close(),
        None => Ok(()),
    };
    result.and(serial).and_then(|()| order.confirmed())
}
