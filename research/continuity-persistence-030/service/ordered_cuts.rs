// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Process cuts in a real two-phase transaction on the selected local APFS volume.
use q_periapt_host_store::filesystem::LockedFileBackend;
use redb::{
    BackendError, Database, ReadableDatabase, ReadableTable, ReadableTableMetadata, StorageBackend,
    TableDefinition,
};
use std::fs::{File, OpenOptions};
use std::ops::Bound;
use std::path::Path;
use std::process::Command;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Arc,
};

const TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("ordered_cut");
const CUT_EXIT: i32 = 73;
type TestResult = Result<(), Box<dyn std::error::Error>>;

#[derive(Debug)]
struct CutBackend {
    file: LockedFileBackend,
    armed: Arc<AtomicBool>,
    ordered: AtomicBool,
    cut: String,
}
impl CutBackend {
    fn boundary(&self, name: &str) {
        if self.armed.load(Ordering::SeqCst) && self.cut == name {
            std::process::exit(CUT_EXIT);
        }
    }
}
impl StorageBackend for CutBackend {
    fn len(&self) -> Result<u64, BackendError> {
        self.file.len()
    }
    fn read(&self, offset: u64, out: &mut [u8]) -> Result<(), BackendError> {
        self.file.read(offset, out)
    }
    fn write(&self, offset: u64, data: &[u8]) -> Result<(), BackendError> {
        self.file.write(offset, data)
    }
    fn set_len(&self, len: u64) -> Result<(), BackendError> {
        self.file.set_len(len)
    }
    fn try_lock_range(&self, start: Bound<u64>, end: Bound<u64>) -> Result<bool, BackendError> {
        self.file.try_lock_range(start, end)
    }
    fn close(&self) -> Result<(), BackendError> {
        self.file.close()
    }
    fn order_before_primary(&self) -> Result<(), BackendError> {
        self.boundary("before-order");
        self.file.order_before_primary()?;
        if self.armed.load(Ordering::SeqCst) {
            self.ordered.store(true, Ordering::SeqCst);
        }
        self.boundary("after-order");
        Ok(())
    }
    fn sync_data(&self) -> Result<(), BackendError> {
        let commit = self.ordered.load(Ordering::SeqCst);
        if commit {
            self.boundary("before-full");
        }
        self.file.sync_data()?;
        if commit {
            self.boundary("after-full");
        }
        Ok(())
    }
}

fn file(path: &Path) -> std::io::Result<File> {
    OpenOptions::new().read(true).write(true).open(path)
}
fn payload(generation: u8, row: u8) -> Vec<u8> {
    vec![generation ^ row; 8192]
}
fn write_pair(db: &Database, generation: u8, arm: &AtomicBool) -> TestResult {
    let mut tx = db.begin_write()?;
    tx.set_two_phase_commit(true);
    {
        let mut table = tx.open_table(TABLE)?;
        for row in [0, 1] {
            table.insert(u64::from(row), payload(generation, row).as_slice())?;
        }
    }
    arm.store(true, Ordering::SeqCst);
    tx.commit()?;
    Ok(())
}

#[test]
fn ordered_cut_child() -> TestResult {
    let Some(path) = std::env::var_os("QPC_ORDER_CUT_FILE") else {
        return Ok(());
    };
    let arm = Arc::new(AtomicBool::new(false));
    let backend = CutBackend {
        file: LockedFileBackend::new(file(Path::new(&path))?)?,
        armed: Arc::clone(&arm),
        ordered: AtomicBool::new(false),
        cut: std::env::var("QPC_ORDER_CUT")?,
    };
    let db = Database::builder().create_with_backend(backend)?;
    write_pair(&db, 2, &arm)?;
    Err("commit returned without reaching the requested process cut".into())
}

#[test]
fn original_file_recovers_both_rows_at_each_physical_boundary() -> TestResult {
    let volume = std::env::var_os("QPC_ORDER_TEST_VOLUME").ok_or("missing verified test volume")?;
    for cut in ["before-order", "after-order", "before-full", "after-full"] {
        let tmp = tempfile::tempdir_in(&volume)?;
        let path = tmp.path().join("original.redb");
        let fd = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)?;
        let db = Database::builder().create_with_backend(LockedFileBackend::new(fd)?)?;
        write_pair(&db, 1, &AtomicBool::new(false))?;
        drop(db);
        let status = Command::new(std::env::current_exe()?)
            .args(["--exact", "ordered_cut_child"])
            .env("QPC_ORDER_CUT_FILE", &path)
            .env("QPC_ORDER_CUT", cut)
            .status()?;
        assert_eq!(status.code(), Some(CUT_EXIT), "{cut}");
        let db = Database::builder().create_with_backend(LockedFileBackend::new(file(&path)?)?)?;
        let read = db.begin_read()?;
        let table = read.open_table(TABLE)?;
        assert_eq!(table.len()?, 2);
        let a = table.get(0)?.ok_or("missing first row")?;
        let b = table.get(1)?.ok_or("missing second row")?;
        let old = a.value() == payload(1, 0) && b.value() == payload(1, 1);
        let new = a.value() == payload(2, 0) && b.value() == payload(2, 1);
        assert!(
            match cut {
                "before-order" | "after-order" => old,
                "before-full" => old || new,
                "after-full" => new,
                _ => return Err("unknown process cut".into()),
            },
            "incomplete generation at {cut}"
        );
        println!("ORDERED_CUT {cut} {}", if old { "old" } else { "new" });
    }
    Ok(())
}
