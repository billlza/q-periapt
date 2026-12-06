// SPDX-License-Identifier: Apache-2.0 OR MIT
use super::*;
use std::{
    fs::File,
    io,
    sync::atomic::{AtomicUsize, Ordering},
    thread,
};

fn two_ids() -> io::Result<[Identity; 2]> {
    let a = tempfile::tempfile()?;
    let b = tempfile::tempfile()?;
    Ok([Identity::of(&a)?, Identity::of(&b)?])
}

fn paired(group: &Installs, ids: [Identity; 2]) -> [Member; 2] {
    ids.map(|id| group.enter(id).expect("admission").expect("distinct file"))
}

#[test]
fn a_single_install_does_not_push_or_wait_and_may_not_pair_with_itself() -> io::Result<()> {
    let group = Installs::default();
    let [a, b] = two_ids()?;
    let single = group.enter(a)?.expect("first install");
    assert!(group.enter(a)?.is_none());
    single.finish(Duration::from_secs(10), || Err(Errno::INVAL), || Ok(()))?;
    let next = group.enter(b)?.expect("new install");
    assert_eq!(
        next.finish(Duration::ZERO, || Err(Errno::INVAL), || Err(Errno::NOSPC)),
        Err(Errno::NOSPC)
    );
    assert!(group
        .waiting
        .lock()
        .expect("waiting install")
        .upgrade()
        .is_none());
    Ok(())
}

#[test]
fn both_final_pushes_precede_one_shared_result_or_driver_interruption() -> io::Result<()> {
    let ids = two_ids()?;
    for (outcome, interrupted) in [
        (Ok(()), false),
        (Err(Errno::NOSPC), false),
        (Err(Errno::IO), true),
    ] {
        let group = Installs::default();
        let pushes = AtomicUsize::new(0);
        let drives = AtomicUsize::new(0);
        thread::scope(|scope| {
            let jobs = paired(&group, ids).map(|member| {
                scope.spawn(|| {
                    member.finish(
                        Duration::from_secs(10),
                        || {
                            pushes.fetch_add(1, Ordering::SeqCst);
                            Ok(())
                        },
                        || {
                            assert_eq!(pushes.load(Ordering::SeqCst), 2);
                            drives.fetch_add(1, Ordering::SeqCst);
                            if interrupted {
                                std::panic::resume_unwind(Box::new("interrupted media drive"));
                            }
                            outcome
                        },
                    )
                })
            });
            let mut unwinds = 0;
            for job in jobs {
                match job.join() {
                    Ok(result) => assert_eq!(result, outcome),
                    Err(_) => unwinds += 1,
                }
            }
            assert_eq!(unwinds, usize::from(interrupted));
        });
        assert_eq!(drives.load(Ordering::SeqCst), 1);
    }
    Ok(())
}

#[test]
fn budget_expiry_failed_push_or_abandoned_peer_requires_own_full() -> io::Result<()> {
    let ids = two_ids()?;
    let group = Installs::default();
    let [a, b] = paired(&group, ids);
    assert_eq!(
        a.finish(Duration::ZERO, || Ok(()), || Err(Errno::NOSPC)),
        Err(Errno::NOSPC)
    );
    b.finish(Duration::ZERO, || Err(Errno::INVAL), || Ok(()))?;
    let [a, b] = paired(&group, ids);
    assert_eq!(
        a.finish(Duration::from_secs(10), || Err(Errno::NOSPC), || Ok(())),
        Err(Errno::NOSPC)
    );
    assert_eq!(
        b.finish(
            Duration::from_secs(10),
            || Err(Errno::INVAL),
            || Err(Errno::IO)
        ),
        Err(Errno::IO)
    );
    let [a, b] = paired(&group, ids);
    drop(a);
    b.finish(Duration::from_secs(10), || Err(Errno::INVAL), || Ok(()))?;
    Ok(())
}

#[test]
fn late_files_cannot_obtain_an_inflight_install_result() -> io::Result<()> {
    let ids = two_ids()?;
    let group = Installs::default();
    let [a, b] = paired(&group, ids);
    let (started, seen) = std::sync::mpsc::channel();
    let (release, go) = std::sync::mpsc::channel();
    let gate = Mutex::new(go);
    thread::scope(|scope| {
        let full = || {
            started.send(()).expect("physical snapshot");
            gate.lock()
                .expect("test gate")
                .recv_timeout(Duration::from_secs(10))
                .expect("resume drive");
            Err(Errno::NOSPC)
        };
        let x = scope.spawn(move || a.finish(Duration::from_secs(10), || Ok(()), full));
        let y = scope.spawn(move || b.finish(Duration::from_secs(10), || Ok(()), full));
        seen.recv_timeout(Duration::from_secs(10))
            .expect("old pair in flight");
        let late = group.enter(ids[0]).expect("admission").expect("new round");
        assert_eq!(
            late.finish(Duration::ZERO, || Err(Errno::INVAL), || Ok(())),
            Ok(())
        );
        release.send(()).expect("finish original native full");
        assert_eq!(x.join().expect("first"), Err(Errno::NOSPC));
        assert_eq!(y.join().expect("second"), Err(Errno::NOSPC));
    });
    Ok(())
}

#[test]
fn physical_pair_syncs_the_final_length_and_bytes_before_process_exit(
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    use crate::filesystem::media::{FileSync, FullSync};
    use std::{
        io::{Read, Write},
        path::Path,
        process::Command,
    };
    const CHILD: &str = "QPERIAPT_TEST_INSTALL_FINAL_FILES";
    if let Some(dir) = std::env::var_os(CHILD) {
        let root = Path::new(&dir);
        let mut files = [
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(root.join("a"))?,
            std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(root.join("b"))?,
        ];
        let sync = FileSync::for_file(&files[0])?;
        let volume = sync.group().ok_or("verified volume required")?;
        let ids = [Identity::of(&files[0])?, Identity::of(&files[1])?];
        assert_ne!(ids[0], ids[1]);
        let members = paired(&volume.installs, ids);
        for (i, f) in files.iter_mut().enumerate() {
            f.set_len(8192)?;
            f.write_all(&vec![71 + i as u8; 8192])?;
        }
        let count = AtomicUsize::new(0);
        thread::scope(
            |scope| -> std::result::Result<(), Box<dyn std::error::Error>> {
                let jobs: Vec<_> = members
                    .into_iter()
                    .zip(&files)
                    .map(|(m, f)| {
                        let count = &count;
                        scope.spawn(move || {
                            m.finish(
                                Duration::from_secs(10),
                                || rustix::fs::fsync(f),
                                || {
                                    count.fetch_add(1, Ordering::Relaxed);
                                    volume.full(f, FullSync::OrderedCommit)
                                },
                            )
                        })
                    })
                    .collect();
                for j in jobs {
                    j.join().expect("file writer")?;
                }
                Ok(())
            },
        )?;
        assert_eq!(count.load(Ordering::Relaxed), 1);
        std::process::exit(77);
    }
    let root = tempfile::tempdir()?;
    if !FileSync::for_file(&File::open(root.path())?)?.is_shared() {
        assert!(std::env::var_os("QPERIAPT_REQUIRE_PHYSICAL_MEDIA_PROOF").is_none());
        return Ok(());
    }
    for name in ["a", "b"] {
        let f = File::create_new(root.path().join(name))?;
        f.set_len(16384)?;
        f.sync_all()?;
    }
    rustix::fs::fsync(File::open(root.path())?)?;
    let name = format!(
        "{}::physical_pair_syncs_the_final_length_and_bytes_before_process_exit",
        module_path!().split_once("::").expect("crate path").1
    );
    let status = Command::new(std::env::current_exe()?)
        .args(["--exact", &name, "--nocapture"])
        .env(CHILD, root.path())
        .status()?;
    assert_eq!(status.code(), Some(77));
    for (i, name) in ["a", "b"].into_iter().enumerate() {
        let mut value = Vec::new();
        File::open(root.path().join(name))?.read_to_end(&mut value)?;
        assert_eq!(value, vec![71 + i as u8; 8192]);
    }
    Ok(())
}
