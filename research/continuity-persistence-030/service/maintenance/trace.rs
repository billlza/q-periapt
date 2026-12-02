//! Timing-only instrumentation for a separately built service diagnostic.
use std::cell::Cell;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::Instant;

const LIMIT: usize = 65_536;
static ENABLED: AtomicBool = AtomicBool::new(false);
static NEXT_THREAD: AtomicU64 = AtomicU64::new(1);
static ORIGIN: OnceLock<Instant> = OnceLock::new();
static ROWS: Mutex<Vec<[u64; 3]>> = Mutex::new(Vec::new());
thread_local! {static THREAD: Cell<u64> = const { Cell::new(0) };}

/// Start after all independent pairs have enrolled and before callers are released.
pub fn start() {
    let mut rows = ROWS.lock().expect("trace mutex");
    assert!(rows.is_empty());
    rows.reserve_exact(LIMIT);
    ORIGIN.get_or_init(Instant::now);
    assert!(!ENABLED.swap(true, Ordering::SeqCst));
}

/// Record only a timestamp, a process-local thread ordinal and a fixed event kind.
pub fn event(kind: u64) {
    if !ENABLED.load(Ordering::Relaxed) {
        return;
    }
    let thread = THREAD.with(|id| {
        if id.get() == 0 {
            id.set(NEXT_THREAD.fetch_add(1, Ordering::Relaxed));
        }
        id.get()
    });
    let mut rows = ROWS.lock().expect("trace mutex");
    assert!(rows.len() < LIMIT, "diagnostic trace capacity exhausted");
    let ns = ORIGIN.get().expect("trace start").elapsed().as_nanos();
    rows.push([u64::try_from(ns).expect("trace clock range"), thread, kind]);
}

/// Take the completed trace before releasing any caller to reopen its store.
pub fn finish() -> Vec<[u64; 3]> {
    assert!(ENABLED.swap(false, Ordering::SeqCst));
    std::mem::take(&mut *ROWS.lock().expect("trace mutex"))
}
