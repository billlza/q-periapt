// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Two independent files can share the final device completion after both
//! have finished their own redb commit and pushed their final bytes.
use super::commit::Identity;
use rustix::io::{Errno, Result};
use std::sync::{Arc, Condvar, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

pub(super) const MAX_PAIR_WAIT: Duration = Duration::from_millis(2);

#[derive(Default)]
pub(super) struct Installs {
    waiting: Mutex<Weak<Pair>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum State {
    Unmatched,
    Matched,
    OnePushed,
    Draining,
    Separate,
}

struct Pair {
    first: Identity,
    state: Mutex<State>,
    changed: Condvar,
    result: OnceLock<Result<()>>,
}

pub(super) struct Member(Arc<Pair>);

impl Installs {
    // Admission is immediately before the file orders its primary selector.
    // Only a member that has not yet started its terminal barrier can match.
    pub(super) fn enter(&self, file: Identity) -> Result<Option<Member>> {
        let mut waiting = self.waiting.lock().map_err(|_| Errno::IO)?;
        if let Some(pair) = waiting.upgrade() {
            let mut state = pair.state.lock().map_err(|_| Errno::IO)?;
            if *state == State::Unmatched {
                if pair.first == file {
                    return Ok(None);
                }
                *state = State::Matched;
                *waiting = Weak::new();
                drop(state);
                return Ok(Some(Member(pair)));
            }
        }
        let pair = Arc::new(Pair {
            first: file,
            state: Mutex::new(State::Unmatched),
            changed: Condvar::new(),
            result: OnceLock::new(),
        });
        *waiting = Arc::downgrade(&pair);
        Ok(Some(Member(pair)))
    }
}

struct Driver<'a>(&'a OnceLock<Result<()>>);
impl Drop for Driver<'_> {
    fn drop(&mut self) {
        self.0.get_or_init(|| Err(Errno::IO));
    }
}

impl Member {
    pub(super) fn finish(
        self,
        budget: Duration,
        push: impl FnOnce() -> Result<()>,
        full: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let pair = &self.0;
        let mut state = pair.state.lock().map_err(|_| Errno::IO)?;
        if matches!(*state, State::Unmatched | State::Separate) {
            *state = State::Separate;
            drop(state);
            return full();
        }
        drop(state);
        // This fsync follows every write and resize of the committed
        // transaction. A peer cannot start the covering full until it returns.
        let start = Instant::now();
        push()?;
        let mut state = pair.state.lock().map_err(|_| Errno::IO)?;
        if *state == State::Matched {
            *state = State::OnePushed;
            let (guard, _) = pair
                .changed
                .wait_timeout_while(state, budget.saturating_sub(start.elapsed()), |s| {
                    *s == State::OnePushed
                })
                .map_err(|_| Errno::IO)?;
            state = guard;
            if *state == State::OnePushed {
                *state = State::Separate;
            }
            let shared = *state == State::Draining;
            drop(state);
            return if shared { *pair.result.wait() } else { full() };
        }
        if *state == State::Separate {
            drop(state);
            return full();
        }
        if *state != State::OnePushed {
            return Err(Errno::IO);
        }
        let driver = Driver(&pair.result);
        *state = State::Draining;
        pair.changed.notify_one();
        drop(state);
        let result = full();
        driver.0.set(result).map_err(|_| Errno::IO)?;
        result
    }
}

impl Drop for Member {
    fn drop(&mut self) {
        let pair = &self.0;
        if let Ok(mut state) = pair.state.lock() {
            if *state != State::Draining {
                *state = State::Separate;
            }
        }
        pair.changed.notify_one();
    }
}

#[cfg(test)]
#[path = "install_tests.rs"]
mod tests;
