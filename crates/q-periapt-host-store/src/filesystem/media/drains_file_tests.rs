// SPDX-License-Identifier: Apache-2.0 OR MIT
use super::super::{FileSync, MediaVolume};
use super::*;
use std::fs::OpenOptions;
use std::io::Write;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant};
use std::{fs::File, io, path::Path};

type TestResult = Result<(), Box<dyn std::error::Error>>;
const CHILD: &str = "filesystem::media::drains::file_tests::two_file_child";

#[test]
fn two_file_child() -> TestResult {
    let Some(dir) = std::env::var_os("QPERIAPT_TEST_TWO_FILE_CHILD") else {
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
    let retained = MediaVolume::retain_for(&first)?.ok_or("no verified volume to retain")?;
    let weak = Arc::downgrade(&retained);
    let handle = FileSync::for_file(&first)?;
    let peer = FileSync::for_file(&second)?;
    let volume = handle.group().ok_or("no verified media")?;
    assert!(Arc::ptr_eq(&retained, volume));
    assert!(Arc::ptr_eq(
        volume,
        peer.group().ok_or("second volume not verified")?
    ));
    let held = volume
        .drains
        .owner
        .lock()
        .map_err(|_| io::Error::other("poisoned test gate"))?;
    let sync = handle.clone();
    let a = thread::spawn(move || sync.sync(&first));
    let b = thread::spawn(move || peer.sync(&second));
    let deadline = Instant::now() + Duration::from_secs(5);
    while volume.drains.waiting.lock().expect("pending pushes").count != 2 {
        assert!(Instant::now() < deadline, "missing per-file push");
        thread::yield_now();
    }
    drop(held);
    a.join().expect("first completion")?;
    b.join().expect("second completion")?;
    assert_eq!(
        [
            &volume.drains.requests,
            &volume.drains.pushes,
            &volume.drains.drains
        ]
        .map(|v| v.load(Ordering::Relaxed)),
        [2, 2, 1]
    );
    drop(handle);
    drop(retained);
    assert!(weak.upgrade().is_none());
    std::process::exit(74);
}

#[test]
fn devfs_has_no_shared_media_volume_to_retain() -> TestResult {
    assert!(MediaVolume::retain_for(&File::open("/dev/null")?)?.is_none());
    Ok(())
}

#[test]
fn two_files_survive_a_process_exit_after_one_shared_media_drain() -> TestResult {
    let tmp = tempfile::tempdir()?;
    let probe = File::open(tmp.path())?;
    let mode = FileSync::for_file(&probe)?;
    if !mode.is_shared() {
        assert!(std::env::var_os("QPERIAPT_REQUIRE_PHYSICAL_MEDIA_PROOF").is_none());
        return Ok(());
    }
    for name in ["first", "second"] {
        let file = File::create_new(tmp.path().join(name))?;
        file.set_len(8192)?;
        file.sync_all()?;
    }
    rustix::fs::fsync(File::open(tmp.path())?)?;
    let ended = Command::new(std::env::current_exe()?)
        .args(["--exact", CHILD])
        .env("QPERIAPT_TEST_TWO_FILE_CHILD", tmp.path())
        .status()?;
    assert_eq!(ended.code(), Some(74));
    for (name, byte) in [("first", 31), ("second", 72)] {
        assert_eq!(std::fs::read(tmp.path().join(name))?, [byte; 8192]);
    }
    Ok(())
}
