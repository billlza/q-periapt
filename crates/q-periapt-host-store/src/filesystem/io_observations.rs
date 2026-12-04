// SPDX-License-Identifier: Apache-2.0 OR MIT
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

static ORDERS: AtomicU64 = AtomicU64::new(0);
static RETURNS: AtomicU64 = AtomicU64::new(0);
static ELIGIBLE: AtomicU64 = AtomicU64::new(0);
static DRAINS: AtomicU64 = AtomicU64::new(0);
#[cfg(target_os = "macos")]
pub(super) fn ordered() {
    ORDERS.fetch_add(1, Ordering::Relaxed);
}
#[cfg(target_os = "macos")]
pub(super) fn completed() {
    RETURNS.fetch_add(1, Ordering::Relaxed);
}
#[cfg(target_os = "macos")]
pub(super) fn eligible() {
    ELIGIBLE.fetch_add(1, Ordering::Relaxed);
}
#[cfg(target_os = "macos")]
pub(super) fn drained() {
    DRAINS.fetch_add(1, Ordering::Relaxed);
}
/// Completed order barriers and owner finishes; requested and issued group full syncs.
pub fn service_media_counts() -> [u64; 4] {
    [&ORDERS, &RETURNS, &ELIGIBLE, &DRAINS].map(|v| v.load(Ordering::Relaxed))
}
