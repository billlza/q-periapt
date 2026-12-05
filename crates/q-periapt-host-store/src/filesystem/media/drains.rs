// SPDX-License-Identifier: Apache-2.0 OR MIT
//! One full media flush can acknowledge only files pushed before its snapshot.
use rustix::io::Errno;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, TryLockError};

const MAX_WAITERS: usize = 16;
type Completion = Arc<OnceLock<rustix::io::Result<()>>>;

#[derive(Clone, Copy)]
pub(super) enum FullSync {
    Shared,
    OrderedCommit,
}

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
pub(super) struct Drains {
    owner: Mutex<()>,
    independent_commit: Mutex<()>,
    waiting: Mutex<Waiting>,
    requests: AtomicU64,
    pushes: AtomicU64,
    drains: AtomicU64,
}

impl Drains {
    fn full(&self, flush: impl FnOnce() -> rustix::io::Result<()>) -> rustix::io::Result<()> {
        let result = flush();
        self.drains.fetch_add(1, Ordering::Relaxed);
        #[cfg(qperiapt_performance_evidence)]
        crate::filesystem::io_observations::drained();
        result
    }

    fn drain(&self, full: impl FnOnce() -> rustix::io::Result<()>) -> rustix::io::Result<()> {
        // Every member of this snapshot finished its own fsync before enrolment.
        // New arrivals join the next round even if this full sync is still running.
        let ready = std::mem::take(&mut *self.waiting.lock().map_err(|_| Errno::IO)?);
        let result = self.full(full);
        if let Some(completion) = ready.completion {
            completion.set(result).map_err(|_| Errno::IO)?;
        }
        result
    }

    pub(super) fn sync(
        &self,
        kind: FullSync,
        push: impl FnOnce() -> rustix::io::Result<()>,
        full: impl FnOnce() -> rustix::io::Result<()>,
    ) -> rustix::io::Result<()> {
        self.requests.fetch_add(1, Ordering::Relaxed);
        #[cfg(qperiapt_performance_evidence)]
        crate::filesystem::io_observations::eligible();
        match self.owner.try_lock() {
            Ok(_owner) => return self.drain(full),
            Err(TryLockError::WouldBlock) => {}
            Err(TryLockError::Poisoned(_)) => return Err(Errno::IO),
        }
        if matches!(kind, FullSync::OrderedCommit) {
            // The shared owner is busy. One committed database can issue its
            // own F_FULLFSYNC on its pinned file. It owns no queued callers.
            match self.independent_commit.try_lock() {
                Ok(_slot) => return self.full(full),
                Err(TryLockError::WouldBlock) => {}
                Err(TryLockError::Poisoned(_)) => return Err(Errno::IO),
            }
        }
        push()?;
        self.pushes.fetch_add(1, Ordering::Relaxed);
        let (completion, elected) = {
            let mut waiting = self.waiting.lock().map_err(|_| Errno::IO)?;
            if waiting.count == MAX_WAITERS {
                drop(waiting);
                return self.full(full);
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
                    .map(|_| scope.spawn(|| g.sync(FullSync::Shared, || Ok(()), || outcome)))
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
                    FullSync::Shared,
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
            let late = scope.spawn(|| group.sync(FullSync::Shared, || Ok(()), || Err(Errno::IO)));
            wait_for(&group, 1);
            release.send(()).expect("resume first");
            assert_eq!(first.join().expect("first"), Ok(()));
            assert_eq!(late.join().expect("second"), Err(Errno::IO));
        });
        assert_eq!(group.drains.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn one_independent_commit_cannot_complete_the_next_shared_round() {
        let group = Drains::default();
        thread::scope(|scope| {
            let held = group.owner.lock().expect("hold shared owner");
            let (started, in_flight) = mpsc::channel();
            let (release, resume) = mpsc::channel();
            let g = &group;
            let independent = scope.spawn(move || {
                g.sync(
                    FullSync::OrderedCommit,
                    || Err(Errno::INVAL),
                    || {
                        started.send(()).expect("full in flight");
                        resume
                            .recv_timeout(Duration::from_secs(5))
                            .expect("resume full");
                        Err(Errno::NOSPC)
                    },
                )
            });
            in_flight
                .recv_timeout(Duration::from_secs(5))
                .expect("independent slot");
            let queued =
                scope.spawn(|| group.sync(FullSync::OrderedCommit, || Ok(()), || Err(Errno::IO)));
            wait_for(&group, 1);
            release.send(()).expect("release independent operation");
            assert_eq!(
                independent.join().expect("independent commit"),
                Err(Errno::NOSPC)
            );
            assert!(!queued.is_finished());
            drop(held);
            assert_eq!(queued.join().expect("shared commit"), Err(Errno::IO));
        });
        assert_eq!(group.pushes.load(Ordering::Relaxed), 1);
        assert_eq!(group.drains.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn refused_push_never_enrols_and_full_queue_uses_its_own_flush() {
        let group = Drains::default();
        thread::scope(|scope| {
            let gate = group.owner.lock().expect("hold owner");
            assert_eq!(
                group.sync(FullSync::Shared, || Err(Errno::NOSPC), || Ok(())),
                Err(Errno::NOSPC)
            );
            let calls: Vec<_> = (0..MAX_WAITERS)
                .map(|_| scope.spawn(|| group.sync(FullSync::Shared, || Ok(()), || Ok(()))))
                .collect();
            wait_for(&group, MAX_WAITERS);
            assert_eq!(
                group.sync(FullSync::Shared, || Ok(()), || Err(Errno::IO)),
                Err(Errno::IO)
            );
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
                            FullSync::Shared,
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
            assert_eq!(
                group.sync(FullSync::Shared, || Ok(()), || Ok(())),
                Err(Errno::IO)
            );
        });
    }
}

#[cfg(test)]
#[path = "drains_file_tests.rs"]
mod file_tests;
