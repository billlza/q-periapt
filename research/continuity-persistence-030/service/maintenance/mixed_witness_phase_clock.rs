// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Elapsed time for nonoverlapping stages on the Witness dispatcher in the diagnostic build.
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

pub(super) struct Counter {
    calls: AtomicU64,
    ns: AtomicU64,
}
impl Counter {
    const fn new() -> Self {
        Self {
            calls: AtomicU64::new(0),
            ns: AtomicU64::new(0),
        }
    }

    pub(super) fn time<T>(&self, work: impl FnOnce() -> T) -> T {
        let _span = self.enter();
        work()
    }

    pub(super) fn enter(&self) -> Span<'_> {
        Span(self, Instant::now())
    }
}
pub(super) struct Span<'a>(&'a Counter, Instant);
impl Drop for Span<'_> {
    fn drop(&mut self) {
        let ns =
            u64::try_from(self.1.elapsed().as_nanos()).expect("diagnostic interval exceeds u64");
        self.0.ns.fetch_add(ns, Ordering::Relaxed);
        self.0.calls.fetch_add(1, Ordering::Relaxed);
    }
}
pub(super) static IMAGE: Counter = Counter::new();
pub(super) static VERIFY: Counter = Counter::new();
pub(super) static COMMIT: Counter = Counter::new();
pub(super) static SIGN: Counter = Counter::new();

impl super::AnchorStore {
    /// Diagnostic counts and elapsed nanoseconds for image, request authentication, storage and reply signing.
    pub fn research_mixed_phase_counts() -> [[u64; 2]; 4] {
        [&IMAGE, &VERIFY, &COMMIT, &SIGN].map(|c| {
            [
                c.calls.load(Ordering::Relaxed),
                c.ns.load(Ordering::Relaxed),
            ]
        })
    }
}
