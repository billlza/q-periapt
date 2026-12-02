// SPDX-License-Identifier: Apache-2.0 OR MIT
use super::*;
use std::fs::OpenOptions;
use std::io::Write;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};

type TestResult = Result<(), Box<dyn std::error::Error>>;
const CHILD: &str = "filesystem::media_group::file_tests::two_file_child";

#[test]
fn two_file_child() -> TestResult {
    let Some(dir) = std::env::var_os("QPC_TWO_FILE_CHILD") else {
        return Ok(());
    };
    let files = [("first", 31), ("second", 72)].map(|(name, byte)| -> io::Result<_> {
        let mut file = OpenOptions::new()
            .write(true)
            .open(Path::new(&dir).join(name))?;
        file.write_all(&[byte; 8192])?;
        Ok(file)
    });
    let [first, second] = files;
    let (first, second) = (first?, second?);
    let volume = volume(&first)?.ok_or("group not selected on the test filesystem")?;
    let held = volume
        .drains
        .owner
        .lock()
        .map_err(|_| io::Error::other("poisoned test gate"))?;
    let a = thread::spawn(move || sync(&first));
    let b = thread::spawn(move || sync(&second));
    let deadline = Instant::now() + Duration::from_secs(5);
    while volume.drains.waiting.lock().expect("pending pushes").count != 2 {
        assert!(Instant::now() < deadline, "missing per-file push");
        thread::yield_now();
    }
    drop(held);
    a.join().expect("first completion")?;
    b.join().expect("second completion")?;
    assert_eq!(media_group_counts(), [2, 2, 1]);
    std::process::exit(74);
}

#[test]
fn two_files_survive_a_process_exit_after_one_shared_media_drain() -> TestResult {
    let volume =
        std::env::var_os("QPC_VERIFIED_MEDIA_VOLUME").ok_or("missing verified test volume")?;
    let tmp = tempfile::tempdir_in(volume)?;
    for name in ["first", "second"] {
        let file = File::create_new(tmp.path().join(name))?;
        file.set_len(8192)?;
        file.sync_all()?;
    }
    rustix::fs::fsync(File::open(tmp.path())?)?;
    let ended = Command::new(std::env::current_exe()?)
        .args(["--exact", CHILD])
        .env("QPC_TWO_FILE_CHILD", tmp.path())
        .status()?;
    assert_eq!(ended.code(), Some(74));
    for (name, byte) in [("first", 31), ("second", 72)] {
        assert_eq!(std::fs::read(tmp.path().join(name))?, [byte; 8192]);
    }
    Ok(())
}
