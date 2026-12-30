// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Single-registry, non-owning hints. A TLS hit alone never authorizes use.
use super::{Arc, HybridKey, RwLock, Weak};
use std::cell::RefCell;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
// Keep at most one weak slot per participating thread and bound their
// aggregate count even for idle workers. A weak reference cannot keep a
// closed key alive, but its backing allocation can outlive the last owner.
const LIMIT: usize = super::super::Q_PERIAPT_SDK_MAX_CALLS;
static RESERVED: AtomicUsize = AtomicUsize::new(0);
struct Ticket;
impl Ticket {
    fn acquire() -> Option<Self> {
        let mut n = RESERVED.load(Ordering::Relaxed);
        while n < LIMIT {
            match RESERVED.compare_exchange_weak(n, n + 1, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return Some(Self),
                Err(current) => n = current,
            }
        }
        None
    }
}
impl Drop for Ticket {
    fn drop(&mut self) {
        RESERVED.fetch_sub(1, Ordering::Relaxed);
    }
}
struct Hint {
    handle: u64,
    // Reuse the exact bucket selected at fill. It must still authorize
    // this ID on every hit, even while a weak allocation can upgrade.
    index: usize,
    weak: Weak<RwLock<HybridKey>>,
    // Drop the weak reference before returning the ticket.
    _ticket: Ticket,
}
std::thread_local! {
    static LOCAL: RefCell<Option<Hint>> = const { RefCell::new(None) };
}
#[inline]
pub(super) fn get_if(
    handle: u64,
    valid: impl FnOnce(usize) -> bool,
) -> Option<Arc<RwLock<HybridKey>>> {
    LOCAL
        .try_with(|slot| {
            let slot = slot.try_borrow().ok()?;
            let hint = slot.as_ref()?;
            if hint.handle == handle && valid(hint.index) {
                hint.weak.upgrade()
            } else {
                None
            }
        })
        .ok()
        .flatten()
}
#[inline]
pub(super) fn remember(handle: u64, index: usize, key: &Arc<RwLock<HybridKey>>) {
    let _ = LOCAL.try_with(|slot| {
        let Ok(mut slot) = slot.try_borrow_mut() else {
            return;
        };
        if let Some(hint) = slot.as_mut() {
            hint.index = index;
            if hint.handle != handle {
                hint.weak = Arc::downgrade(key);
                hint.handle = handle;
            }
            return;
        }
        if let Some(ticket) = Ticket::acquire() {
            *slot = Some(Hint {
                handle,
                index,
                weak: Arc::downgrade(key),
                _ticket: ticket,
            });
        }
    });
}

// Closing on the same thread can release the weak allocation and its
// ticket immediately. Other threads rely on the published invalidation.
#[inline]
pub(super) fn discard(key: &Arc<RwLock<HybridKey>>) {
    let _ = LOCAL.try_with(|slot| {
        if let Ok(mut slot) = slot.try_borrow_mut() {
            if slot
                .as_ref()
                .is_some_and(|hint| std::ptr::eq(hint.weak.as_ptr(), Arc::as_ptr(key)))
            {
                *slot = None;
            }
        }
    });
}

pub(super) struct Tags {
    ids: [AtomicU64; 2],
}
impl Tags {
    pub(super) const fn new() -> Self {
        Self {
            ids: [const { AtomicU64::new(0) }; 2],
        }
    }
    #[inline]
    pub(super) fn publish(&self, owners: &[(u64, u64); 2]) {
        let [first, second] = &self.ids;
        let [(a, _), (b, _)] = *owners;
        first.store(a, Ordering::Release);
        second.store(b, Ordering::Release);
    }
    // A single reader normally has one bucket and one local weak reference.
    // Extra readers or replicas can raise the count. A racing estimate only
    // affects routing. A later checked publication can restore this tag.
    #[inline]
    #[cfg(target_os = "linux")]
    pub(super) fn remember_if_private(&self, id: u64, index: usize, key: &Arc<RwLock<HybridKey>>) {
        if !self.contains(id) {
            return;
        }
        remember(id, index, key);
        if Arc::weak_count(key) > 2 {
            for tag in &self.ids {
                let _ = tag.compare_exchange(id, 0, Ordering::AcqRel, Ordering::Relaxed);
            }
        }
    }

    #[inline]
    pub(super) fn contains(&self, id: u64) -> bool {
        let [first, second] = &self.ids;
        id != 0 && (first.load(Ordering::Acquire) == id || second.load(Ordering::Acquire) == id)
    }
}
