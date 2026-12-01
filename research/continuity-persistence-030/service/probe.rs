// Diagnostic instrumentation for isolated, single-workload executables.
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Instant;

#[derive(Clone, Copy)]
pub enum Stage { Intent, Compact, Restore, Reserve, Apply, Advance, Seal, Open, Head, Release }
const STAGES: usize = 10;
static CALLS: [AtomicU64; STAGES] = [const { AtomicU64::new(0) }; STAGES];
static NANOS: [AtomicU64; STAGES] = [const { AtomicU64::new(0) }; STAGES];

pub struct Timer(Stage, Instant);
impl Timer {
    pub fn start(stage: Stage) -> Self { Self(stage, Instant::now()) }
}
impl Drop for Timer {
    fn drop(&mut self) {
        let i = self.0 as usize;
        NANOS[i].fetch_add(self.1.elapsed().as_nanos() as u64, Relaxed);
        CALLS[i].fetch_add(1, Relaxed);
    }
}
pub fn snapshot() -> [[u64; 2]; STAGES] {
    std::array::from_fn(|i| [CALLS[i].load(Relaxed), NANOS[i].load(Relaxed)])
}
