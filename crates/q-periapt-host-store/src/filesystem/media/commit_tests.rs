// SPDX-License-Identifier: Apache-2.0 OR MIT
use super::*;
use crate::filesystem::test_directory::directory;
use crate::filesystem::{OwnedDatabase, OwnedWriteError, PrivateDatabaseError};
use redb::{ReadableDatabase, TableDefinition};
use std::cell::Cell;
use std::path::Path;
use std::process::Command;

const TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("owned_commit_cut");
const EXIT_CUT: i32 = 73;
thread_local! {static ARMED:Cell<bool>=const{Cell::new(false)};}
type Pause = (
    std::sync::mpsc::SyncSender<()>,
    std::sync::mpsc::Receiver<()>,
);
thread_local! {static BEFORE_RETURN:std::cell::RefCell<Option<Pause>>=const{std::cell::RefCell::new(None)};}
thread_local! {
    static BOUNDARIES: std::cell::RefCell<Option<Vec<&'static str>>> = const { std::cell::RefCell::new(None) };
}

pub(super) fn boundary(name: &'static str) -> io::Result<()> {
    if matches!(name, "before-order" | "before-full") {
        BOUNDARIES.with_borrow_mut(|events| {
            if let Some(events) = events {
                events.push(name);
            }
        });
    }
    if name == "before-full" {
        BEFORE_RETURN.with(|pause| {
            if let Some((arrived, proceed)) = pause.borrow_mut().take() {
                arrived.send(()).expect("report paused commit");
                proceed
                    .recv_timeout(std::time::Duration::from_secs(10))
                    .expect("resume commit");
            }
        });
    }

    if !ARMED.get() {
        return Ok(());
    }
    let cut = std::env::var("QPERIAPT_TEST_OWNED_CUT").unwrap_or_default();
    if cut == name {
        std::process::exit(EXIT_CUT);
    }
    if name == "before-full" && cut == "failed-full" {
        return Err(io::Error::from_raw_os_error(libc::ENOSPC));
    }
    Ok(())
}
#[derive(Debug)]
struct CaseError(String);
impl std::fmt::Display for CaseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}
impl std::error::Error for CaseError {}
impl From<OwnedWriteError> for CaseError {
    fn from(e: OwnedWriteError) -> Self {
        Self(format!("{e:?}"))
    }
}
impl From<PrivateDatabaseError> for CaseError {
    fn from(e: PrivateDatabaseError) -> Self {
        Self(e.to_string())
    }
}
fn write(owner: OwnedDatabase, mark: u8) -> Result<OwnedDatabase, CaseError> {
    owner.write(|tx| {
        let mut table = tx.open_table(TABLE).expect("open table");
        for i in 0..2 {
            table
                .insert(i, vec![mark + i as u8; 16384].as_slice())
                .expect("write both pages");
        }
        Ok::<_, CaseError>(true)
    })
}
fn values(owner: &OwnedDatabase) -> (Vec<u8>, Vec<u8>) {
    let tx = owner.begin_read().expect("read");
    let t = tx.open_table(TABLE).expect("table");
    (
        t.get(0).expect("row").expect("zero").value().to_vec(),
        t.get(1).expect("row").expect("one").value().to_vec(),
    )
}
#[test]
fn owned_commit_child() -> Result<(), String> {
    let Some(path) = std::env::var_os("QPERIAPT_TEST_OWNED_FILE") else {
        return Ok(());
    };
    let db = OwnedDatabase::open(Path::new(&path)).expect("reopen original");
    assert!(
        db.has_ordered_media_commit(),
        "physical process-cut proof requires the verified device"
    );
    ARMED.set(true);
    let outcome = write(db, 0x62);
    ARMED.set(false);
    if std::env::var("QPERIAPT_TEST_OWNED_CUT").as_deref() == Ok("failed-full") {
        let error = outcome.expect_err("must withhold the owner on media error");
        assert!(error.0.contains("28"), "{error}");
        return Ok(());
    }
    Err(format!(
        "requested process cut was never exercised: {outcome:?}"
    ))
}
#[test]
fn owned_commits_reopen_complete_generations_at_original_media_boundaries() {
    let temp = directory().expect("private test directory");
    for cut in [
        "before-order",
        "after-order",
        "before-full",
        "after-full",
        "failed-full",
    ] {
        let path = temp.path().join(cut);
        let db = OwnedDatabase::provision(&path, |db| {
            let mut tx = db.begin_write().expect("initial write");
            tx.set_two_phase_commit(true);
            tx.open_table(TABLE).expect("new table");
            tx.commit().expect("genesis");
            Ok::<_, CaseError>(())
        })
        .expect("new owner");
        let db = write(db, 0x31).expect("seed old generation");
        let shared = db.has_ordered_media_commit();
        drop(db);
        if !shared {
            assert!(
                std::env::var_os("QPERIAPT_REQUIRE_PHYSICAL_MEDIA_PROOF").is_none(),
                "requested verified physical store was not selected"
            );
            let owner = write(OwnedDatabase::open(&path).expect("independent path"), 0x62)
                .expect("conservative write");
            assert_eq!(values(&owner), (vec![0x62; 16384], vec![0x63; 16384]));
            continue;
        }
        let status = Command::new(std::env::current_exe().expect("test executable"))
            .args([
                "--exact",
                "filesystem::media::commit::tests::owned_commit_child",
                "--test-threads=1",
            ])
            .env("QPERIAPT_TEST_OWNED_FILE", &path)
            .env("QPERIAPT_TEST_OWNED_CUT", cut)
            .status()
            .expect("run child");
        assert_eq!(
            status.code(),
            Some(if cut == "failed-full" { 0 } else { EXIT_CUT })
        );
        let owner = OwnedDatabase::open(&path).expect("reopen after interruption");
        let v = values(&owner);
        let old = v == (vec![0x31; 16384], vec![0x32; 16384]);
        let new = v == (vec![0x62; 16384], vec![0x63; 16384]);
        assert!(match cut {
            "before-order" | "after-order" => old,
            "before-full" | "failed-full" => old || new,
            "after-full" => new,
            _ => unreachable!(),
        });
        println!("OWNED_MEDIA_CUT {cut} {}", if old { "old" } else { "new" });
    }
}

#[test]
fn only_the_old_snapshot_is_available_while_owner_completion_is_pending() {
    let tmp = directory().expect("private test directory");
    let path = tmp.path().join("ownership.redb");
    let owner = OwnedDatabase::provision(&path, |db| {
        let mut tx = db.begin_write().expect("genesis");
        tx.set_two_phase_commit(true);
        tx.open_table(TABLE).expect("table");
        tx.commit().expect("commit genesis");
        Ok::<_, CaseError>(())
    })
    .expect("provision");
    let owner = write(owner, 3).expect("previous");
    if !owner.has_ordered_media_commit() {
        assert!(std::env::var_os("QPERIAPT_REQUIRE_PHYSICAL_MEDIA_PROOF").is_none());
        return;
    }
    let old = owner.begin_read().expect("original snapshot");
    let (arrived, seen) = std::sync::mpsc::sync_channel(1);
    let (resume, proceed) = std::sync::mpsc::channel();
    let writer = std::thread::spawn(move || {
        BEFORE_RETURN.with(|p| *p.borrow_mut() = Some((arrived, proceed)));
        write(owner, 7)
    });
    seen.recv_timeout(std::time::Duration::from_secs(10))
        .expect("writer reached return barrier");
    assert_eq!(
        old.open_table(TABLE)
            .expect("old table")
            .get(0)
            .expect("read")
            .expect("item")
            .value(),
        [3; 16384]
    );
    assert!(matches!(
        OwnedDatabase::open(&path),
        Err(PrivateDatabaseError::Busy)
    ));
    assert!(!writer.is_finished());
    resume.send(()).expect("authorize final full sync");
    let new = writer
        .join()
        .expect("writer thread")
        .expect("durable owner");
    assert_eq!(values(&new), (vec![7; 16384], vec![8; 16384]));
}

#[test]
fn an_ordered_database_can_finish_while_an_unrelated_volume_flush_is_blocked(
) -> Result<(), Box<dyn std::error::Error>> {
    use std::sync::mpsc;
    use std::time::Duration;

    // Other tests legitimately use the same process-wide volume. Isolate the
    // two participating owners so the blocked closure always drives its round.
    const CHILD: &str = "QPERIAPT_TEST_INDEPENDENT_COMMIT_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let name = format!(
            "{}::an_ordered_database_can_finish_while_an_unrelated_volume_flush_is_blocked",
            module_path!().split_once("::").expect("crate module").1
        );
        let output = Command::new(std::env::current_exe()?)
            .args(["--exact", &name, "--nocapture"])
            .env(CHILD, "1")
            .output()?;
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed;"));
        return Ok(());
    }

    let tmp = directory()?;
    let path = tmp.path().join("independent.redb");
    let owner = OwnedDatabase::provision(&path, |db| {
        let mut tx = db.begin_write().expect("initial transaction");
        tx.set_two_phase_commit(true);
        tx.open_table(TABLE).expect("initial table");
        tx.commit().expect("initial commit");
        Ok::<_, CaseError>(())
    })?;
    let owner = write(owner, 3)?;
    let media = FileSync::for_file(&File::open(tmp.path())?)?;
    let Some(volume) = media.group() else {
        assert!(std::env::var_os("QPERIAPT_REQUIRE_PHYSICAL_MEDIA_PROOF").is_none());
        return Ok(());
    };
    assert!(owner.has_ordered_media_commit());
    let (at_commit, before_full) = mpsc::sync_channel(1);
    let (resume, proceed) = mpsc::channel();
    let (finished, result) = mpsc::channel();
    let writer = std::thread::spawn(move || {
        BEFORE_RETURN.with(|p| *p.borrow_mut() = Some((at_commit, proceed)));
        let result = write(owner, 7);
        finished.send(()).expect("report commit return");
        result
    });
    before_full.recv_timeout(Duration::from_secs(10))?;
    let mut completed_independently = false;
    let unrelated = volume.drains.sync(
        super::super::FullSync::Shared,
        || Ok(()),
        || {
            resume.send(()).expect("run final database completion");
            completed_independently = result.recv_timeout(Duration::from_secs(2)).is_ok();
            Err(rustix::io::Errno::NOSPC)
        },
    );
    let written = writer.join().expect("database writer")?;
    assert_eq!(unrelated, Err(rustix::io::Errno::NOSPC));
    assert!(
        completed_independently,
        "database waited for the unrelated flush"
    );
    drop(written);
    assert_eq!(
        values(&OwnedDatabase::open(&path)?),
        (vec![7; 16384], vec![8; 16384])
    );
    Ok(())
}

#[test]
fn a_stable_two_phase_commit_finishes_at_its_second_sync() -> Result<(), CaseError> {
    let temp = directory().expect("private directory");
    let path = temp.path().join("witness");
    let mut owner = OwnedDatabase::provision(&path, |_| Ok::<_, CaseError>(()))?;
    if !owner.has_ordered_media_commit() {
        assert!(std::env::var_os("QPERIAPT_REQUIRE_PHYSICAL_MEDIA_PROOF").is_none());
        return Ok(());
    }
    for value in 1..=8 {
        owner = write(owner, value)?;
    }
    let mut measured = Vec::new();
    for value in 9..=16 {
        BOUNDARIES.set(Some(Vec::new()));
        owner = write(owner, value)?;
        measured.push(BOUNDARIES.take().expect("enabled recorder"));
    }
    assert!(
        measured
            .iter()
            .any(|events| events == &["before-order", "before-full"]),
        "no original ordering point was fulfilled by the final full sync: {measured:?}"
    );
    drop(owner);
    let reopened = OwnedDatabase::open(&path)?;
    assert_eq!(values(&reopened), (vec![16; 16384], vec![17; 16384]));
    Ok(())
}

#[test]
fn later_backend_writes_and_resizes_invalidate_a_full_receipt() {
    use crate::filesystem::{BoundedBackend, LockedFileBackend};
    use redb::StorageBackend;
    use std::sync::Arc;

    let temp = directory().expect("private directory");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(temp.path().join("locked-payload"))
        .expect("private file");
    let mut backend = BoundedBackend::new(LockedFileBackend::new(file).expect("exclusive backend"));
    let receipt = Arc::new(FullReceipt::default());
    backend.file.receipt = Some(Arc::clone(&receipt));
    let finish = || receipt.complete(|| backend.file.sync_data());
    finish().expect("original file full");
    assert!(*receipt.lock().expect("receipt"));
    backend.write(0, b"after sync").expect("write to same file");
    assert!(!*receipt.lock().expect("invalidated write"));
    finish().expect("new file completion");
    backend.set_len(3).expect("shorten the same file");
    assert!(!*receipt.lock().expect("invalidated size"));
    finish().expect("full after shrink");
    let err = receipt.complete(|| Err(io::Error::from_raw_os_error(libc::ENOSPC)));
    assert_eq!(
        err.expect_err("media failure").raw_os_error(),
        Some(libc::ENOSPC)
    );
    assert!(!*receipt.lock().expect("failed completion"));
}

#[test]
fn a_full_receipt_excludes_overlapping_mutation() {
    use std::sync::mpsc;
    let receipt = FullReceipt::default();
    std::thread::scope(|scope| {
        let (opened, running) = mpsc::channel();
        let (allow, resume) = mpsc::channel();
        let shared = &receipt;
        let complete = scope.spawn(move || {
            shared.complete(|| {
                opened.send(()).expect("started");
                resume.recv().expect("release full");
                Ok(())
            })
        });
        running.recv().expect("full in progress");
        assert!(matches!(
            receipt.0.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        ));
        let dirty = scope.spawn(|| receipt.mutate(|| Ok(())));
        allow.send(()).expect("allow full");
        complete.join().expect("worker").expect("full");
        dirty.join().expect("writer").expect("mutation");
    });
    assert!(!*receipt.lock().expect("late write must invalidate"));
}
