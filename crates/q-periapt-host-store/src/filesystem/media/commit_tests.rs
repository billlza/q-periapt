// SPDX-License-Identifier: Apache-2.0 OR MIT
use super::*;
use crate::filesystem::{OwnedDatabase, OwnedWriteError, PrivateDatabaseError};
use redb::{ReadableDatabase, TableDefinition};
use std::cell::Cell;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

const TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("owned_commit_cut");
const EXIT_CUT: i32 = 73;
static SERIAL: AtomicUsize = AtomicUsize::new(0);
thread_local! {static ARMED:Cell<bool>=const{Cell::new(false)};}
type Pause = (
    std::sync::mpsc::SyncSender<()>,
    std::sync::mpsc::Receiver<()>,
);
thread_local! {static BEFORE_RETURN:std::cell::RefCell<Option<Pause>>=const{std::cell::RefCell::new(None)};}
pub(super) fn boundary(name: &str) -> io::Result<()> {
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
struct TestDir(PathBuf);
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn directory() -> TestDir {
    let root = std::env::temp_dir().join(format!(
        "qperiapt-owned-media-{}-{}",
        std::process::id(),
        SERIAL.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir(&root).expect("private directory");
    std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).expect("private mode");
    TestDir(root.canonicalize().expect("admitted absolute directory"))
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
    let temp = directory();
    for cut in [
        "before-order",
        "after-order",
        "before-full",
        "after-full",
        "failed-full",
    ] {
        let path = temp.0.join(cut);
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
    let tmp = directory();
    let path = tmp.0.join("ownership.redb");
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
