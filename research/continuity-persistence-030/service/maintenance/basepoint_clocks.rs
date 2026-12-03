// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Counters compiled only into the isolated native receipt-signing diagnostic.
use std::cell::Cell;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

pub(crate) const DISPATCH: usize = 0;
pub(crate) const SIGNATURE: usize = 1;
pub(crate) const ECDSA: usize = 2;
pub(crate) const ML_DSA: usize = 3;
pub(crate) const SPAWN: usize = 4;
pub(crate) const JOIN: usize = 5;
struct Counter {
    calls: AtomicU64,
    ns: AtomicU64,
}
static COUNTERS: [[Counter; 6]; 4] = [const {
    [const {
        Counter {
            calls: AtomicU64::new(0),
            ns: AtomicU64::new(0),
        }
    }; 6]
}; 4];

thread_local! {
    static WIDTH: Cell<usize> = const { Cell::new(0) };
}

pub(crate) fn width() -> usize {
    WIDTH.get()
}

pub(crate) fn at_width<T>(width: usize, work: impl FnOnce() -> T) -> T {
    struct Reset(usize);
    impl Drop for Reset {
        fn drop(&mut self) {
            WIDTH.set(self.0);
        }
    }
    let _reset = Reset(WIDTH.replace(width));
    work()
}

pub(crate) struct Span(&'static Counter, Instant);
impl Drop for Span {
    fn drop(&mut self) {
        let ns =
            u64::try_from(self.1.elapsed().as_nanos()).expect("diagnostic interval exceeds u64");
        self.0.calls.fetch_add(1, Ordering::Relaxed);
        self.0.ns.fetch_add(ns, Ordering::Relaxed);
    }
}

pub(crate) fn enter(width: usize, stage: usize) -> Option<Span> {
    width
        .checked_sub(1)
        .map(|i| Span(&COUNTERS[i][stage], Instant::now()))
}

pub(crate) fn time<T>(width: usize, stage: usize, f: impl FnOnce() -> T) -> T {
    let _span = enter(width, stage);
    f()
}

/// Report call counts and elapsed nanoseconds for completed signed exchanges.
pub fn signing_clocks() -> [[[u64; 2]; 6]; 4] {
    std::array::from_fn(|w| {
        std::array::from_fn(|p| {
            let c = &COUNTERS[w][p];
            [
                c.calls.load(Ordering::Relaxed),
                c.ns.load(Ordering::Relaxed),
            ]
        })
    })
}
