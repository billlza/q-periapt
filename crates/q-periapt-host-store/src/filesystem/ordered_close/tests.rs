// SPDX-License-Identifier: Apache-2.0 OR MIT
use super::*;
use crate::filesystem::{
    open_locked_database_with, open_private_database, provision_private_database,
    test_directory::directory,
};
use redb::{ReadableDatabase, TableDefinition};
use std::{
    cell::Cell,
    error::Error,
    process::Command,
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

mod host_snapshot;

type TestResult<T> = Result<T, Box<dyn Error>>;
const TABLE: TableDefinition<&str, u64> = TableDefinition::new("close_order");

thread_local! {
    static START_ERROR: Cell<Option<io::ErrorKind>> = const { Cell::new(None) };
}

pub(super) fn start_or_refuse<T>(start: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
    match START_ERROR.take() {
        Some(kind) => Err(kind.into()),
        None => start(),
    }
}

fn provision(path: &Path) -> TestResult<()> {
    let db = provision_private_database(path, |db| -> TestResult<()> {
        let mut tx = db.begin_write()?;
        tx.set_durability(redb::Durability::Immediate)?;
        tx.set_two_phase_commit(true);
        tx.open_table(TABLE)?.insert("original", 17)?;
        tx.commit()?;
        Ok(())
    })?;
    drop(db);
    Ok(())
}

fn read_marker(db: &dyn ReadableDatabase) -> TestResult<u64> {
    let tx = db.begin_read()?;
    let table = tx.open_table(TABLE)?;
    let marker = table.get("original")?.ok_or("missing marker")?.value();
    Ok(marker)
}

#[test]
fn separate_process_observes_lock_and_committed_data() -> TestResult<()> {
    let Some(path) = std::env::var_os("QPERIAPT_ORDERED_CLOSE_TEST_FILE") else {
        return Ok(());
    };
    let result = open_private_database(Path::new(&path));
    match std::env::var("QPERIAPT_ORDERED_CLOSE_TEST_MODE")?.as_str() {
        "busy" => assert!(matches!(result, Err(PrivateDatabaseError::Busy))),
        "released" => assert_eq!(read_marker(&result?)?, 17),
        _ => return Err("unexpected close test mode".into()),
    }
    Ok(())
}

fn probe(path: &Path, mode: &str) -> TestResult<()> {
    let output = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "filesystem::ordered_close::tests::separate_process_observes_lock_and_committed_data",
        ])
        .env("QPERIAPT_ORDERED_CLOSE_TEST_FILE", path)
        .env("QPERIAPT_ORDERED_CLOSE_TEST_MODE", mode)
        .output()?;
    let text = String::from_utf8(output.stdout)?;
    assert!(
        output.status.success() && text.contains("1 passed; 0 failed;"),
        "{text}"
    );
    Ok(())
}

#[test]
fn original_file_remains_exclusive_after_shutdown_reaches_unlock() -> TestResult<()> {
    let directory = directory()?;
    let path = directory.path().join("witness.redb");
    provision(&path)?;
    let order = BeforeUnlock::default();
    let file = open_private_file(&path, false)?;
    let db = open_locked_database_with(file, DatabaseOpenMode::Existing, |file| BoundedBackend {
        file,
        before_unlock: Some(order.clone()),
    })?;
    assert_eq!(read_marker(&db)?, 17);
    thread::scope(|scope| -> TestResult<()> {
        let (finish, receiver) = mpsc::channel();
        order.arm(receiver)?;
        let closing = scope.spawn(move || drop(db));
        let bound = Instant::now() + Duration::from_secs(10);
        while order
            .0
            .preceding
            .lock()
            .map_err(|_| "close state poisoned")?
            .is_some()
        {
            if Instant::now() >= bound {
                return Err("database never reached its original unlock".into());
            }
            thread::sleep(Duration::from_millis(1));
        }
        probe(&path, "busy")?;
        finish.send(())?;
        closing.join().map_err(|_| "close worker panicked")?;
        Ok(())
    })?;
    probe(&path, "released")
}

#[test]
fn operation_and_worker_errors_withhold_the_reply() -> TestResult<()> {
    let directory = directory()?;
    let path = directory.path().join("witness.redb");
    provision(&path)?;
    let refused = with_ordered_private_database(&path, |_| -> TestResult<(u8, ())> {
        Err("original operation refused".into())
    });
    assert_eq!(
        refused.expect_err("operation error").to_string(),
        "original operation refused"
    );
    START_ERROR.set(Some(io::ErrorKind::PermissionDenied));
    let failed =
        with_ordered_private_database(&path, |db| -> TestResult<_> { Ok((read_marker(db)?, ())) });
    assert!(failed.is_err());
    probe(&path, "released")?;
    let delivered =
        with_ordered_private_database(&path, |db| -> TestResult<_> { Ok((read_marker(db)?, ())) })?;
    assert_eq!(delivered, 17);
    probe(&path, "released")
}

#[test]
fn a_resource_refusal_closes_both_real_owners_in_original_order() -> TestResult<()> {
    struct First<'a> {
        path: &'a Path,
        observed_host_lock: &'a AtomicBool,
    }
    impl Drop for First<'_> {
        fn drop(&mut self) {
            self.observed_host_lock.store(
                matches!(
                    open_private_database(self.path),
                    Err(PrivateDatabaseError::Busy)
                ),
                Ordering::Release,
            );
        }
    }
    let directory = directory()?;
    let path = directory.path().join("witness.redb");
    let anchor_path = directory.path().join("anchor.redb");
    provision(&path)?;
    provision(&anchor_path)?;
    for kind in [io::ErrorKind::WouldBlock, io::ErrorKind::OutOfMemory] {
        let closed = AtomicBool::new(false);
        START_ERROR.set(Some(kind));
        let result = with_ordered_private_database(&path, |db| -> TestResult<_> {
            let anchor = open_private_database(&anchor_path)?;
            Ok((
                read_marker(db)?,
                (
                    anchor,
                    First {
                        path: &path,
                        observed_host_lock: &closed,
                    },
                ),
            ))
        })?;
        assert!(closed.load(Ordering::Acquire));
        assert_eq!(result, 17);
        probe(&path, "released")?;
        probe(&anchor_path, "released")?;
    }
    Ok(())
}

#[test]
fn missing_close_signal_returns_an_error_and_releases_the_file() -> TestResult<()> {
    let directory = directory()?;
    let path = directory.path().join("witness.redb");
    provision(&path)?;
    let order = BeforeUnlock::default();
    let file = super::super::LockedFileBackend::new(open_private_file(&path, false)?)?;
    let backend = BoundedBackend {
        file,
        before_unlock: Some(order.clone()),
    };
    let (finish, receiver) = mpsc::channel();
    order.arm(receiver)?;
    drop(finish);
    assert!(redb::StorageBackend::close(&backend).is_err());
    assert!(order.confirmed().is_err());
    probe(&path, "released")
}

#[test]
fn a_deferred_database_shutdown_withholds_the_reply() -> TestResult<()> {
    let directory = directory()?;
    let path = directory.path().join("witness.redb");
    provision(&path)?;
    let order = BeforeUnlock::default();
    let db = open_locked_database_with(
        open_private_file(&path, false)?,
        DatabaseOpenMode::Existing,
        |file| BoundedBackend {
            file,
            before_unlock: Some(order.clone()),
        },
    )?;
    let outstanding = db.begin_write()?;
    let reply = close_owners(db, (), &order).map(|()| 17_u64);
    assert!(matches!(
        open_private_database(&path),
        Err(PrivateDatabaseError::Busy)
    ));
    outstanding.abort()?;
    probe(&path, "released")?;
    assert!(
        reply.is_err(),
        "returned a reply before the original host database finished closing"
    );
    Ok(())
}

#[test]
fn a_failed_unlock_preserves_its_error_for_the_handler() {
    let order = BeforeUnlock::default();
    let result = order.unlock(|| {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "unlock refused",
        ))
    });
    assert_eq!(
        result.expect_err("original unlock failure").kind(),
        io::ErrorKind::PermissionDenied
    );
    let returned = order.confirmed().expect_err("recorded unlock failure");
    assert_eq!(returned.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(returned.to_string(), "unlock refused");
}
