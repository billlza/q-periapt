//! Coalesce full media drains on one explicitly selected, verified Apple SSD.
use rustix::io::Errno;
use std::fs::File;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, TryLockError};

const MAX_WAITERS: usize = 16;
type Completion = Arc<OnceLock<rustix::io::Result<()>>>;

// One enrolled caller drives the next flush. If it unwinds or the owner
// mutex is poisoned, every caller waiting on this round receives an error.
struct Elected(Completion);
impl Drop for Elected {
    fn drop(&mut self) {
        self.0.get_or_init(|| Err(Errno::IO));
    }
}

#[derive(Default)]
struct Waiting {
    completion: Option<Completion>,
    count: usize,
}

#[derive(Default)]
struct Drains {
    owner: Mutex<()>,
    waiting: Mutex<Waiting>,
    requests: AtomicU64,
    pushes: AtomicU64,
    drains: AtomicU64,
}

impl Drains {
    fn drain(&self, full: impl FnOnce() -> rustix::io::Result<()>) -> rustix::io::Result<()> {
        // Every member of this snapshot finished its own fsync before enrolment.
        // New arrivals join the next round even if this full sync is still running.
        let ready = std::mem::take(&mut *self.waiting.lock().map_err(|_| Errno::IO)?);
        let result = full();
        self.drains.fetch_add(1, Ordering::Relaxed);
        if let Some(completion) = ready.completion {
            completion.set(result).map_err(|_| Errno::IO)?;
        }
        result
    }

    fn sync(
        &self,
        push: impl FnOnce() -> rustix::io::Result<()>,
        full: impl FnOnce() -> rustix::io::Result<()>,
    ) -> rustix::io::Result<()> {
        self.requests.fetch_add(1, Ordering::Relaxed);
        match self.owner.try_lock() {
            Ok(_owner) => return self.drain(full),
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Poisoned(_)) => return Err(Errno::IO),
        }
        push()?;
        self.pushes.fetch_add(1, Ordering::Relaxed);
        let (completion, elected) = {
            let mut waiting = self.waiting.lock().map_err(|_| Errno::IO)?;
            if waiting.count == MAX_WAITERS {
                drop(waiting);
                self.drains.fetch_add(1, Ordering::Relaxed);
                return full();
            }
            let first = waiting.count == 0;
            waiting.count += 1;
            (
                Arc::clone(waiting.completion.get_or_insert_with(Completion::default)),
                first,
            )
        };
        if !elected {
            // Once this batch completes, an unrelated slow flush cannot hold
            // these callers behind the media-owner lock.
            return *completion.wait();
        }
        let elected = Elected(completion);
        let _owner = match self.owner.lock() {
            Ok(owner) => owner,
            Err(_) => return elected.0.get().copied().unwrap_or(Err(Errno::IO)),
        };
        if let Some(result) = elected.0.get() {
            return *result;
        }
        self.drain(full)
    }
}

struct Volume {
    device: u64,
    _mount: File,
    drains: Drains,
}
static VOLUME: OnceLock<Volume> = OnceLock::new();

/// Select the volume already checked by the experiment driver, once per workload process.
fn enable_media_group(path: &Path) -> io::Result<()> {
    let directory = File::open(path)?;
    let metadata = directory.metadata()?;
    if !metadata.is_dir() {
        return Err(io::Error::other(
            "media group requires a pinned volume directory",
        ));
    }
    let requested = Volume {
        device: metadata.dev(),
        _mount: directory,
        drains: Drains::default(),
    };
    if let Err(other) = VOLUME.set(requested) {
        if !VOLUME
            .get()
            .is_some_and(|current| current.device == other.device)
        {
            return Err(io::Error::other("different media group already configured"));
        }
    }
    Ok(())
}

fn volume(file: &File) -> io::Result<Option<&'static Volume>> {
    if VOLUME.get().is_none() {
        let Some(root) = std::env::var_os("QPC_VERIFIED_MEDIA_VOLUME") else {
            return Ok(None);
        };
        enable_media_group(Path::new(&root))?;
    }
    let group = VOLUME
        .get()
        .ok_or_else(|| io::Error::other("media group not initialized"))?;
    Ok((file.metadata()?.dev() == group.device).then_some(group))
}

pub(super) fn sync(file: &File) -> io::Result<()> {
    if let Some(group) = volume(file)? {
        group.drains.sync(
            || rustix::fs::fsync(file),
            || rustix::fs::fcntl_fullfsync(file),
        )?;
        return Ok(());
    }
    file.sync_all()
}

pub(super) fn order_lease(file: &File) -> io::Result<()> {
    if volume(file)?.is_some() {
        return redb::backends::FileBackend::order_file_before_publication(file);
    }
    file.sync_all()
}

pub(super) fn sync_record(lease: &File, record: &File) -> io::Result<()> {
    if volume(lease)?.is_some() && volume(record)?.is_none() {
        rustix::fs::fcntl_fullfsync(lease)?;
    }
    sync(record)
}

/// Counts requested durable file completions, per-file pushes and physical full-sync calls.
pub fn media_group_counts() -> [u64; 3] {
    VOLUME.get().map_or([0; 3], |group| {
        let g = &group.drains;
        [&g.requests, &g.pushes, &g.drains].map(|n| n.load(Ordering::Relaxed))
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::thread;
    use std::time::{Duration, Instant};

    fn wait_for(group: &Drains, expected: usize) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while group.waiting.lock().expect("waiting").count != expected {
            assert!(
                Instant::now() < deadline,
                "flush participants did not arrive"
            );
            thread::yield_now();
        }
    }

    #[test]
    fn every_preflushed_member_observes_the_same_real_result() {
        for outcome in [Ok(()), Err(Errno::NOSPC)] {
            let g = Drains::default();
            thread::scope(|scope| {
                let gate = g.owner.lock().expect("hold owner");
                let calls: Vec<_> = (0..4)
                    .map(|_| scope.spawn(|| g.sync(|| Ok(()), || outcome)))
                    .collect();
                wait_for(&g, 4);
                drop(gate);
                for call in calls {
                    assert_eq!(call.join().expect("member"), outcome);
                }
            });
            assert_eq!(g.pushes.load(Ordering::Relaxed), 4);
            assert_eq!(g.drains.load(Ordering::Relaxed), 1);
        }
    }

    #[test]
    fn arrival_after_snapshot_waits_for_its_own_flush() {
        let group = Drains::default();
        let (started, seen) = mpsc::channel();
        let (release, ready) = mpsc::channel();
        thread::scope(|scope| {
            let g = &group;
            let first = scope.spawn(move || {
                g.sync(
                    || Ok(()),
                    || {
                        started.send(()).expect("barrier");
                        ready.recv_timeout(Duration::from_secs(5)).expect("release");
                        Ok(())
                    },
                )
            });
            seen.recv_timeout(Duration::from_secs(5))
                .expect("first snapshot");
            let late = scope.spawn(|| group.sync(|| Ok(()), || Err(Errno::IO)));
            wait_for(&group, 1);
            release.send(()).expect("resume first");
            assert_eq!(first.join().expect("first"), Ok(()));
            assert_eq!(late.join().expect("second"), Err(Errno::IO));
        });
        assert_eq!(group.drains.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn refused_push_never_enrols_and_full_queue_uses_its_own_flush() {
        let group = Drains::default();
        thread::scope(|scope| {
            let gate = group.owner.lock().expect("hold owner");
            assert_eq!(
                group.sync(|| Err(Errno::NOSPC), || Ok(())),
                Err(Errno::NOSPC)
            );
            let calls: Vec<_> = (0..MAX_WAITERS)
                .map(|_| scope.spawn(|| group.sync(|| Ok(()), || Ok(()))))
                .collect();
            wait_for(&group, MAX_WAITERS);
            assert_eq!(group.sync(|| Ok(()), || Err(Errno::IO)), Err(Errno::IO));
            assert_eq!(group.waiting.lock().expect("capacity").count, MAX_WAITERS);
            drop(gate);
            for call in calls {
                assert_eq!(call.join().expect("member"), Ok(()));
            }
        });
        assert_eq!(group.drains.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn unwinding_leader_wakes_every_member_with_a_failure() {
        let group = Drains::default();
        thread::scope(|scope| {
            let held = group.owner.lock().expect("hold owner");
            let calls: Vec<_> = (0..3)
                .map(|_| {
                    scope.spawn(|| {
                        group.sync(
                            || Ok(()),
                            || std::panic::resume_unwind(Box::new("interrupted drain")),
                        )
                    })
                })
                .collect();
            wait_for(&group, 3);
            drop(held);
            let mut interrupted = 0;
            for call in calls {
                match call.join() {
                    Err(_) => interrupted += 1,
                    Ok(outcome) => assert_eq!(outcome, Err(Errno::IO)),
                }
            }
            assert_eq!(interrupted, 1);
            assert_eq!(group.sync(|| Ok(()), || Ok(())), Err(Errno::IO));
        });
    }
}
