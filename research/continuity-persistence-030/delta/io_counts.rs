//! Successful operations at the redb file-backend boundary, across its owners
//! in this one-process workload. Device firmware and application files are external.
use std::sync::atomic::{AtomicU64, Ordering};

static BYTES: AtomicU64 = AtomicU64::new(0);
static WRITES: AtomicU64 = AtomicU64::new(0);
static SYNCS: AtomicU64 = AtomicU64::new(0);
static SYNC_NS: AtomicU64 = AtomicU64::new(0);

pub(super) fn written(bytes: usize) {
    BYTES.fetch_add(bytes as u64, Ordering::Relaxed);
    WRITES.fetch_add(1, Ordering::Relaxed);
}

pub(super) fn synced(duration: std::time::Duration) {
    SYNCS.fetch_add(1, Ordering::Relaxed);
    SYNC_NS.fetch_add(duration.as_nanos() as u64, Ordering::Relaxed);
}

/// Cumulative completed write bytes, writes, syncs and time spent in sync.
pub fn research_io_counts() -> [u64; 4] {
    [&BYTES, &WRITES, &SYNCS, &SYNC_NS].map(|counter| counter.load(Ordering::Relaxed))
}
