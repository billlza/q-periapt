// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Observe the real backend sync ordinal at confirmed application writes in a test.
use super::{AtomicUsize, DurableStatus, Ordering};
use std::{cell::RefCell, sync::Arc};

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum ConfirmedWrite {
    Journal(DurableStatus),
    Enrollment,
}

pub(crate) struct ObservedWrites {
    syncs: Arc<AtomicUsize>,
    pub(crate) writes: Vec<(ConfirmedWrite, usize)>,
    growth_pending: bool,
    pub(crate) growth_syncs: Vec<usize>,
}

thread_local! {
    static CAPTURE: RefCell<Option<ObservedWrites>> = const { RefCell::new(None) };
}

pub(crate) fn capture<T>(
    syncs: &Arc<AtomicUsize>,
    operation: impl FnOnce() -> T,
) -> (T, ObservedWrites) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            CAPTURE.take();
        }
    }
    assert!(
        CAPTURE.with_borrow(Option::is_none),
        "nested sync observation"
    );
    CAPTURE.set(Some(ObservedWrites {
        syncs: Arc::clone(syncs),
        writes: Vec::new(),
        growth_pending: false,
        growth_syncs: Vec::new(),
    }));
    let _reset = Reset;
    let result = operation();
    let observed = CAPTURE.take().expect("active sync observation");
    (result, observed)
}

impl ObservedWrites {
    pub(crate) fn assert_intent_and_state_commits(&self, phases: &[DurableStatus]) {
        assert_eq!(
            self.writes.len(),
            phases.len(),
            "confirmed application revisions"
        );
        let mut previous = 0;
        for ((write, end), phase) in self.writes.iter().zip(phases) {
            assert_eq!(*write, ConfirmedWrite::Journal(*phase));
            let extra = self
                .growth_syncs
                .iter()
                .filter(|&&n| previous < n && n <= *end)
                .count();
            assert_eq!(
                *end - previous,
                4 + extra,
                "two two-phase commits in {phase:?}"
            );
            previous = *end;
        }
        assert_eq!(previous, self.syncs.load(Ordering::SeqCst));
    }
}

// redb synchronizes an extended file before publishing its new layout. These
// events are additional to the two header synchronizations of each commit.
pub(super) fn grew(counter: &Arc<AtomicUsize>) {
    CAPTURE.with_borrow_mut(|state| {
        if let Some(sample) = state.as_mut().filter(|s| Arc::ptr_eq(&s.syncs, counter)) {
            sample.growth_pending = true;
        }
    });
}

pub(super) fn backend_sync(counter: &Arc<AtomicUsize>, ordinal: usize) {
    CAPTURE.with_borrow_mut(|state| {
        if let Some(sample) = state.as_mut().filter(|s| Arc::ptr_eq(&s.syncs, counter)) {
            if std::mem::take(&mut sample.growth_pending) {
                sample.growth_syncs.push(ordinal);
            }
        }
    });
}

pub(crate) fn record(what: impl FnOnce() -> Option<ConfirmedWrite>) {
    CAPTURE.with_borrow_mut(|state| {
        let Some(state) = state else {
            return;
        };
        if let Some(write) = what() {
            state
                .writes
                .push((write, state.syncs.load(Ordering::SeqCst)));
        }
    });
}
