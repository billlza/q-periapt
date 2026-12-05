// SPDX-License-Identifier: Apache-2.0 OR MIT
use super::*;
use crate::filesystem::publication::database_tests::ProbeGuard;

const INTERRUPTED_WRITER: &str = "QPERIAPT_SNAPSHOT_INTERRUPTED_WRITER";

#[test]
fn clean_host_reads_preserve_the_original_file_bytes() -> TestResult<()> {
    let dir = directory()?;
    let path = dir.path().join("witness.redb");
    provision(&path)?;
    let before = std::fs::read(&path)?;
    let marker = with_ordered_private_database(&path, |host| -> TestResult<_> {
        probe(&path, "busy")?;
        let original = read_marker(host)?;
        assert_eq!(read_marker(host)?, original);
        Ok((original, ()))
    })?;
    assert_eq!(marker, 17);
    assert!(
        before == std::fs::read(&path)?,
        "a clean read-only host request changed the protected database bytes"
    );
    probe(&path, "released")
}

#[test]
fn an_outstanding_read_snapshot_releases_the_host_lock_before_reply() -> TestResult<()> {
    let dir = directory()?;
    let path = dir.path().join("witness.redb");
    provision(&path)?;
    let snapshot = with_ordered_private_database(&path, |host| -> TestResult<_> {
        Ok((host.begin_read()?, ()))
    })?;
    probe(&path, "released")?;
    drop(snapshot);
    Ok(())
}

#[test]
fn an_interrupted_local_writer_recovers_the_original_committed_marker() -> TestResult<()> {
    if let Some(path) = std::env::var_os(INTERRUPTED_WRITER) {
        let owner = open_private_database(Path::new(&path))?;
        let mut pending = owner.begin_write()?;
        pending.set_durability(redb::Durability::Immediate)?;
        pending.set_two_phase_commit(true);
        pending.open_table(TABLE)?.insert("original", 23)?;
        // Exit with the local transaction live. The provider owns every write to this file.
        std::process::exit(83);
    }
    let dir = directory()?;
    let path = dir.path().join("witness.redb");
    provision(&path)?;
    interrupt_writer(&path)?;
    let calls = Cell::new(0);
    let marker = with_ordered_private_database(&path, |host| -> TestResult<_> {
        calls.set(calls.get() + 1);
        probe(&path, "busy")?;
        Ok((read_marker(host)?, ()))
    })?;
    assert_eq!(calls.get(), 1);
    assert_eq!(marker, 17);
    probe(&path, "released")
}

fn interrupt_writer(path: &Path) -> TestResult<()> {
    let child = Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "filesystem::ordered_close::tests::host_snapshot::an_interrupted_local_writer_recovers_the_original_committed_marker",
        ])
        .env(INTERRUPTED_WRITER, path)
        .output()?;
    assert_eq!(
        child.status.code(),
        Some(83),
        "the child must exit inside the original write"
    );
    assert!(
        matches!(
            redb::ReadOnlyDatabase::open(path),
            Err(redb::DatabaseError::RepairAborted)
        ),
        "the provider must require a writable recovery for this valid interrupted file"
    );
    Ok(())
}

#[test]
fn recovered_request_returns_its_final_sync_error_and_preserves_committed_state() -> TestResult<()>
{
    for after in [false, true] {
        let dir = directory()?;
        let path = dir.path().join("witness.redb");
        provision(&path)?;
        interrupt_writer(&path)?;
        let mut fault = None;
        let reply = with_ordered_private_database(&path, |host| -> TestResult<_> {
            let marker = read_marker(host)?;
            assert_eq!(marker, 17);
            fault = Some(ProbeGuard::fail_first_sync(after));
            Ok((marker, ()))
        });
        fault
            .ok_or("recovery did not reach the request")?
            .verify_consumed();
        let error = reply.expect_err("returned a reply after the host sync failed");
        assert!(matches!(
            error.downcast_ref(),
            Some(PrivateDatabaseError::Io(_))
        ));
        probe(&path, "released")?;
    }
    Ok(())
}

#[test]
fn a_failed_recovery_host_shutdown_withholds_the_reply_after_unlock() -> TestResult<()> {
    let dir = directory()?;
    let path = dir.path().join("witness.redb");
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
    assert_eq!(read_marker(&db)?, 17);
    let fault = ProbeGuard::fail_first_sync(false);
    let result = close_owners(db, (), &order);
    fault.verify_consumed();
    order.confirmed()?;
    probe(&path, "released")?;
    assert!(
        result.is_err(),
        "writable shutdown lost its original storage sync error"
    );
    Ok(())
}
