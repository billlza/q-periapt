// SPDX-License-Identifier: Apache-2.0 OR MIT
//! The ABI 2 extension's explicit process-local registry. Handles identify
//! ownership, not authorization against hostile code in the same address space.
//! Pending slots and retained operations count against separate hard bounds.

use super::{map_error, StatusResult, Q_PERIAPT_ERR_CLOSED, Q_PERIAPT_ERR_RESOURCE_LIMIT};
use crate::Q_PERIAPT_ERR_INTERNAL;
use q_periapt_sdk::{DerivedKey, HybridKey, PolicyUpdate, Runtime, SharedSecret};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, Weak};

/// Cloning an entry clones a lease, never secret bytes. No backend call is made
/// under the registry lock. Keys/secrets use shared reads and exclusive disposal.
#[derive(Clone)]
pub(super) enum Object {
    Runtime(Arc<Runtime>),
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    Persistent(Arc<super::persistent::PersistentRuntime>),
    Key(Arc<RwLock<HybridKey>>),
    Secret(Arc<RwLock<SharedSecret>>),
    DerivedKey(Arc<RwLock<DerivedKey>>),
    Endpoint(Arc<q_periapt_rustls::connection::Endpoint>),
    Connection(Arc<RwLock<q_periapt_rustls::connection::Connection>>),
    PolicyUpdate {
        value: Arc<RwLock<Option<PolicyUpdate>>>,
        successor: u64,
    },
}

impl Object {
    fn is_runtime(&self) -> bool {
        match self {
            Self::Runtime(_) => true,
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            Self::Persistent(_) => true,
            _ => false,
        }
    }
    pub(super) fn close(&self) -> StatusResult<()> {
        match self {
            Self::Runtime(runtime) => {
                runtime.close();
                Ok(())
            }
            #[cfg(any(target_os = "macos", target_os = "linux"))]
            Self::Persistent(owner) => owner.close(),
            Self::Endpoint(endpoint) => {
                endpoint.close();
                Ok(())
            }
            Self::Connection(connection) => match connection.write() {
                Ok(mut connection) => {
                    connection.close();
                    Ok(())
                }
                Err(poisoned) => {
                    poisoned.into_inner().close();
                    Err(Q_PERIAPT_ERR_INTERNAL)
                }
            },
            Self::Key(key) => match key.write() {
                Ok(mut key) => {
                    key.close();
                    Ok(())
                }
                Err(poisoned) => {
                    // Disposal still erases the owned key; poisoning is reported,
                    // never interpreted as permission to resume normal operations.
                    poisoned.into_inner().close();
                    Err(Q_PERIAPT_ERR_INTERNAL)
                }
            },
            Self::Secret(secret) => match secret.write() {
                Ok(mut secret) => {
                    secret.close();
                    Ok(())
                }
                Err(poisoned) => {
                    poisoned.into_inner().close();
                    Err(Q_PERIAPT_ERR_INTERNAL)
                }
            },
            Self::DerivedKey(key) => match key.write() {
                Ok(mut key) => {
                    key.close();
                    Ok(())
                }
                Err(poisoned) => {
                    poisoned.into_inner().close();
                    Err(Q_PERIAPT_ERR_INTERNAL)
                }
            },
            Self::PolicyUpdate { value, .. } => match value.write() {
                Ok(mut value) => {
                    *value = None;
                    Ok(())
                }
                Err(poisoned) => {
                    *poisoned.into_inner() = None;
                    Err(Q_PERIAPT_ERR_INTERNAL)
                }
            },
        }
    }
}

enum Slot {
    Vacant,
    Pending {
        id: u64,
        parent: u64,
        object: Option<Object>,
    },
    Live {
        id: u64,
        parent: u64,
        object: Object,
    },
}

struct Table<const N: usize> {
    // Writer-side index of all (child, parent) leases, protected by the table.
    // The two tags mirror their bucket. Zero is never a live handle.
    key_owners: [[(u64, u64); 2]; 16],
    next: u64,
    // Slots before search are occupied. Slots at and after end are vacant.
    // Both Live and Pending occupy a slot, even when publication rolls back.
    search: usize,
    end: usize,
    // Consecutive reservations often fill consecutive slots. This only predicts
    // a location; reuse and reserved successor IDs can break that relationship.
    run_base: u64,
    // Latest tail extension, independent of the original dense run.
    tail_base: u64,
    // Last published slot per handle residue. Stale entries and collisions are expected.
    hints: [u16; N],
    slots: [Slot; N],
}
impl<const N: usize> Table<N> {
    fn hint_bucket(handle: u64) -> Option<usize> {
        let capacity = u64::try_from(N).ok()?;
        usize::try_from(handle.checked_rem(capacity)?).ok()
    }

    #[inline(always)]
    fn live_index(&self, handle: u64) -> Option<usize> {
        let slots = self.slots.get(..self.end)?;
        self.tail_live_index(handle, slots)
            .or_else(|| self.live_index_miss(handle, slots))
    }

    #[inline(always)]
    fn tail_live_index(&self, handle: u64, slots: &[Slot]) -> Option<usize> {
        let index = usize::try_from(handle.checked_sub(self.tail_base)?).ok()?;
        matches!(slots.get(index), Some(Slot::Live { id, .. }) if *id == handle).then_some(index)
    }

    #[inline(never)]
    fn live_index_miss(&self, handle: u64, slots: &[Slot]) -> Option<usize> {
        let matches_id = |slot: &Slot| matches!(slot, Slot::Live { id, .. } if *id == handle);
        Self::hint_bucket(handle)
            .and_then(|bucket| self.hints.get(bucket))
            .copied()
            .map(usize::from)
            .filter(|&index| slots.get(index).is_some_and(matches_id))
            .or_else(|| {
                let index = usize::try_from(handle.checked_sub(self.run_base)?).ok()?;
                slots.get(index).is_some_and(matches_id).then_some(index)
            })
            .or_else(|| slots.iter().position(matches_id))
    }

    fn live(&self, handle: u64) -> Option<(&Object, u64)> {
        match self.slots.get(self.live_index(handle)?)? {
            Slot::Live { object, parent, .. } => Some((object, *parent)),
            _ => None,
        }
    }

    fn parent_live(&self, parent: u64) -> bool {
        parent == 0
            || self
                .live(parent)
                .is_some_and(|(object, _)| object.is_runtime())
    }

    fn checked_live(&self, handle: u64) -> StatusResult<(&Object, u64)> {
        let (object, parent) = self.live(handle).ok_or(Q_PERIAPT_ERR_CLOSED)?;
        if !self.parent_live(parent) {
            return Err(Q_PERIAPT_ERR_CLOSED);
        }
        Ok((object, parent))
    }

    fn vacancy(&self) -> Option<usize> {
        // In a packed table the next slot is known, including the full case.
        let candidates = self.slots.get(self.search..self.end)?;
        let index = candidates
            .iter()
            .position(|slot| matches!(slot, Slot::Vacant))
            .map_or(self.end, |offset| self.search + offset);
        (index < N).then_some(index)
    }

    // Called for both detached live objects and cancelled reservations.
    // In-place policy replacement keeps the same slot occupied throughout.
    fn release(&mut self, index: usize) -> Option<Slot> {
        let old = std::mem::replace(self.slots.get_mut(index)?, Slot::Vacant);
        self.search = self.search.min(index);
        if index + 1 == self.end {
            self.end = index;
            while self.end > self.search
                && matches!(self.slots.get(self.end - 1), Some(Slot::Vacant))
            {
                self.end -= 1;
            }
        }
        Some(old)
    }

    fn take_live(&mut self, index: usize) -> StatusResult<Object> {
        match self.release(index) {
            Some(Slot::Live { object, .. }) => Ok(object),
            _ => Err(Q_PERIAPT_ERR_INTERNAL),
        }
    }
}

pub(super) struct Registry<const N: usize> {
    table: Mutex<Table<N>>,
    key_cache: [KeyCacheBucket; 16],
}

type KeyCacheWays = [Option<KeyCacheEntry>; 2];

#[repr(align(128))]
struct KeyCacheBucket(Mutex<KeyCacheWays>);

struct KeyCacheEntry {
    handle: u64,
    parent: u64,
    key: Weak<RwLock<HybridKey>>,
}
impl<const N: usize> Registry<N> {
    pub(super) const fn new() -> Self {
        Self {
            key_cache: [const { KeyCacheBucket(Mutex::new([None, None])) }; 16],
            table: Mutex::new(Table {
                key_owners: [[(0, 0); 2]; 16],
                next: 1,
                search: 0,
                end: 0,
                run_base: 1,
                tail_base: 1,
                hints: [u16::MAX; N],
                slots: [const { Slot::Vacant }; N],
            }),
        }
    }
    fn lock(&self) -> StatusResult<MutexGuard<'_, Table<N>>> {
        self.table.lock().map_err(|_| Q_PERIAPT_ERR_INTERNAL)
    }
    pub(super) fn reserve(&self, parent: u64) -> StatusResult<Reservation<'_, N>> {
        let mut table = self.lock()?;
        if !table.parent_live(parent) {
            return Err(Q_PERIAPT_ERR_CLOSED);
        }
        let index = table.vacancy().ok_or(Q_PERIAPT_ERR_RESOURCE_LIMIT)?;
        let id = table.next;
        // IDs never wrap, including when all old slots have been freed.
        let next = id.checked_add(1).ok_or(Q_PERIAPT_ERR_RESOURCE_LIMIT)?;
        let slot = table.slots.get_mut(index).ok_or(Q_PERIAPT_ERR_INTERNAL)?;
        *slot = Slot::Pending {
            id,
            parent,
            object: None,
        };
        table.next = next;
        table.search = index + 1;
        if index == table.end {
            table.end = index + 1;
            table.tail_base = id.saturating_sub(index as u64);
            // A tail refill can evict survivors' hints. Keep their dense base.
            if index == 0 {
                table.run_base = id;
            }
        }
        Ok(Reservation {
            registry: self,
            index,
            id,
            published: false,
        })
    }
    pub(super) fn get(&self, handle: u64) -> StatusResult<(Object, u64)> {
        let table = self.lock()?;
        let (object, parent) = table.checked_live(handle)?;
        Ok((object.clone(), parent))
    }

    // A bucket prediction never substitutes for a full ID comparison.
    // Bucket hits do not take the table lock. Misses release the bucket
    // before locking the table. Publish and invalidate take the table first,
    // then one bucket at a time. A poisoned bucket is permanently bypassed.
    fn key_bucket(handle: u64) -> usize {
        let mixed = (handle ^ (handle >> 4) ^ (handle >> 13)) & 15;
        let [index, ..] = mixed.to_le_bytes();
        usize::from(index)
    }

    #[inline]
    pub(super) fn public_read(&self, handle: u64) -> StatusResult<Arc<RwLock<HybridKey>>> {
        if super::should_cache_public_reads() {
            self.key(handle)
        } else {
            self.uncached(handle)
        }
    }

    #[inline]
    fn uncached(&self, handle: u64) -> StatusResult<Arc<RwLock<HybridKey>>> {
        match self.lock()?.checked_live(handle)? {
            (Object::Key(key), _) => Ok(Arc::clone(key)),
            _ => Err(Q_PERIAPT_ERR_CLOSED),
        }
    }

    pub(super) fn key(&self, handle: u64) -> StatusResult<Arc<RwLock<HybridKey>>> {
        let index = Self::key_bucket(handle);

        if let Some(bucket) = self.key_cache_lock(index) {
            if self.table.is_poisoned() {
                return Err(Q_PERIAPT_ERR_INTERNAL);
            }

            if let Some(key) = bucket
                .iter()
                .flatten()
                .find(|entry| entry.handle == handle)
                .and_then(|entry| Weak::upgrade(&entry.key))
            {
                return Ok(key);
            }
            // A full-bucket miss reads directly without evicting live leases.
            // Never hold a bucket while acquiring the table.
            if bucket.iter().all(Option::is_some) {
                drop(bucket);
                return self.uncached(handle);
            }
        }

        let mut table = self.lock()?;
        let (object, parent) = table.checked_live(handle)?;
        let key = match object {
            Object::Key(key) => Arc::clone(key),
            _ => return Err(Q_PERIAPT_ERR_CLOSED),
        };

        if let (Some(owners), Some(mut bucket)) =
            (table.key_owners.get_mut(index), self.key_cache_lock(index))
        {
            if bucket.iter().all(Option::is_some)
                || bucket.iter().flatten().any(|entry| entry.handle == handle)
            {
                return Ok(key);
            }

            let [first, second] = &mut *bucket;
            *second = first.take();
            *first = Some(KeyCacheEntry {
                handle,
                parent,
                key: Arc::downgrade(&key),
            });

            let [newest, older] = owners;
            *older = *newest;
            *newest = (handle, parent);
        }

        Ok(key)
    }

    fn key_cache_lock(&self, index: usize) -> Option<MutexGuard<'_, KeyCacheWays>> {
        self.key_cache.get(index)?.0.lock().ok()
    }

    fn invalidate_key_cache(&self, table: &mut Table<N>, handle: u64, object: &Object) {
        if matches!(object, Object::Key(_)) {
            let index = Self::key_bucket(handle);
            if let Some(owners) = table.key_owners.get_mut(index) {
                self.invalidate_key_matching(index, owners, |key, _| key == handle);
            }
        } else if object.is_runtime() {
            self.invalidate_key_parent(table, handle);
        }
    }

    fn invalidate_key_parent(&self, table: &mut Table<N>, parent: u64) {
        for (index, owners) in table.key_owners.iter_mut().enumerate() {
            self.invalidate_key_matching(index, owners, |_, owner_parent| owner_parent == parent);
        }
    }

    fn invalidate_key_matching(
        &self,
        index: usize,
        owners: &mut [(u64, u64); 2],
        matches_owner: impl Fn(u64, u64) -> bool,
    ) {
        if !owners
            .iter()
            .any(|&(handle, parent)| handle != 0 && matches_owner(handle, parent))
        {
            return;
        }

        let Some(mut bucket) = self.key_cache_lock(index) else {
            *owners = [(0, 0); 2];
            return;
        };

        for (slot, owner) in bucket.iter_mut().zip(owners.iter_mut()) {
            let (handle, parent) = *owner;
            if handle != 0
                && matches_owner(handle, parent)
                && slot
                    .as_ref()
                    .is_some_and(|entry| entry.handle == handle && entry.parent == parent)
            {
                *slot = None;
                *owner = (0, 0);
            }
        }

        let [first, second] = &mut *bucket;
        if first.is_none() {
            std::mem::swap(first, second);
            let [newest, older] = owners;
            std::mem::swap(newest, older);
        }
    }

    /// Reuse the candidate's already reserved slot under a different, previously
    /// reserved ID. No new allocation/capacity or backend call occurs at activation.
    /// The caller holds the update's write lock; table locking always follows it.
    pub(super) fn activate_policy_update(
        &self,
        handle: u64,
        owner: &Arc<RwLock<Option<PolicyUpdate>>>,
        candidate: &mut Option<PolicyUpdate>,
    ) -> StatusResult<(Reservation<'_, N>, u64)> {
        let mut table = self.lock()?;
        let (index, parent, successor) = table
            .slots
            .iter()
            .enumerate()
            .find_map(|(index, slot)| match slot {
                Slot::Live {
                    id,
                    parent,
                    object: Object::PolicyUpdate { value, successor },
                } if *id == handle && Arc::ptr_eq(value, owner) => {
                    Some((index, *parent, *successor))
                }
                _ => None,
            })
            .ok_or(Q_PERIAPT_ERR_CLOSED)?;
        if parent == 0 || !table.parent_live(parent) {
            return Err(Q_PERIAPT_ERR_CLOSED);
        }
        let slot = table.slots.get_mut(index).ok_or(Q_PERIAPT_ERR_INTERNAL)?;
        let runtime = candidate
            .take()
            .ok_or(Q_PERIAPT_ERR_CLOSED)?
            .activate_after_persist()
            .map_err(map_error)?;
        *slot = Slot::Pending {
            id: successor,
            parent: 0,
            object: Some(Object::Runtime(runtime)),
        };
        Ok((
            Reservation {
                registry: self,
                index,
                id: successor,
                published: false,
            },
            parent,
        ))
    }
    fn take(&self, handle: u64) -> StatusResult<Object> {
        let mut table = self.lock()?;
        let index = table.live_index(handle).ok_or(Q_PERIAPT_ERR_CLOSED)?;
        let object = table.take_live(index)?;
        self.invalidate_key_cache(&mut table, handle, &object);
        Ok(object)
    }
    pub(super) fn close(&self, handle: u64) -> StatusResult<()> {
        let object = self.take(handle)?;
        let is_runtime = object.is_runtime();
        let mut result = object.close();
        if is_runtime {
            if let Err(error) = self.close_children(handle) {
                result = Err(error);
            }
        }
        result
    }
    pub(super) fn close_children(&self, handle: u64) -> StatusResult<()> {
        let mut result = Ok(());
        // Callers remove or replace the parent first. IDs never repeat and
        // publish rechecks the parent under this same lock. A slot behind
        // the cursor can be reused, but never for another child of handle.
        let mut cursor = 0;
        loop {
            let (child, done) = {
                let mut table = self.lock()?;
                if cursor >= table.end {
                    break;
                }
                let remaining = table
                    .slots
                    .get(cursor..table.end)
                    .ok_or(Q_PERIAPT_ERR_INTERNAL)?;
                let Some(offset) = remaining.iter().position(
                    |slot| matches!(slot, Slot::Live { parent, .. } if *parent == handle),
                ) else {
                    break;
                };
                let index = cursor + offset;
                cursor = index + 1;
                // The parent transition already cleared all its cached leases.
                // checked_live prevents new fills after that transition.
                let object = table.take_live(index)?;
                (object, cursor >= table.end)
            };
            // Disposal may wait for a lease. Allow independent operations and
            // explicit closes to proceed, and keep draining after an error.
            if let Err(error) = child.close() {
                result = Err(error);
            }
            if done {
                break;
            }
        }
        result
    }

    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(super) fn reserve_persistent_successor(
        &self,
        handle: u64,
        owner: &Arc<super::persistent::PersistentRuntime>,
    ) -> StatusResult<u64> {
        let mut table = self.lock()?;
        if !table.slots.iter().any(|slot| {
            matches!(slot,
            Slot::Live { id, object: Object::Persistent(value), .. }
                if *id == handle && Arc::ptr_eq(value, owner))
        }) {
            return Err(Q_PERIAPT_ERR_CLOSED);
        }
        let successor = table.next;
        table.next = successor
            .checked_add(1)
            .ok_or(Q_PERIAPT_ERR_RESOURCE_LIMIT)?;
        Ok(successor)
    }

    /// No storage/crypto runs under this lock. The update reserved its successor
    /// ID and wrapper before committing; replacement reuses the old root slot.
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    pub(super) fn replace_persistent(
        &self,
        handle: u64,
        owner: &Arc<super::persistent::PersistentRuntime>,
        successor: u64,
        next: Arc<super::persistent::PersistentRuntime>,
    ) -> StatusResult<Reservation<'_, N>> {
        let mut table = self.lock()?;
        let index = table
            .slots
            .iter()
            .position(|slot| {
                matches!(slot,
            Slot::Live { id, object: Object::Persistent(value), .. }
                if *id == handle && Arc::ptr_eq(value, owner))
            })
            .ok_or(Q_PERIAPT_ERR_CLOSED)?;
        let slot = table.slots.get_mut(index).ok_or(Q_PERIAPT_ERR_INTERNAL)?;
        let previous = std::mem::replace(
            slot,
            Slot::Pending {
                id: successor,
                parent: 0,
                object: Some(Object::Persistent(next)),
            },
        );
        // Invalidate only leases belonging to the replaced parent.
        self.invalidate_key_parent(&mut table, handle);
        drop(table);
        // The old and successor wrappers share the store lease. Do not invoke
        // old Object::close here: that would close the newly committed runtime.
        drop(previous);
        Ok(Reservation {
            registry: self,
            index,
            id: successor,
            published: false,
        })
    }
}

/// A reservation owns rollback until the output buffers and table publication
/// are complete. Failed calls erase/dispose their unpublished object.
pub(super) struct Reservation<'a, const N: usize> {
    registry: &'a Registry<N>,
    index: usize,
    id: u64,
    published: bool,
}
impl<const N: usize> Reservation<'_, N> {
    pub(super) fn id(&self) -> u64 {
        self.id
    }
    pub(super) fn install(&mut self, value: Object) -> StatusResult<()> {
        let mut table = self.registry.lock()?;
        match table.slots.get_mut(self.index) {
            Some(Slot::Pending { id, object, .. }) if *id == self.id && object.is_none() => {
                *object = Some(value);
                Ok(())
            }
            _ => Err(Q_PERIAPT_ERR_INTERNAL),
        }
    }
    pub(super) fn install_policy_update(&mut self, update: PolicyUpdate) -> StatusResult<()> {
        // Both Arc allocations (candidate Runtime and this lock) precede host persistence.
        let value = Arc::new(RwLock::new(Some(update)));
        let mut table = self.registry.lock()?;
        let successor = table.next;
        let next = successor
            .checked_add(1)
            .ok_or(Q_PERIAPT_ERR_RESOURCE_LIMIT)?;
        match table.slots.get_mut(self.index) {
            Some(Slot::Pending { id, parent, object })
                if *id == self.id && *parent != 0 && object.is_none() =>
            {
                *object = Some(Object::PolicyUpdate { value, successor });
                table.next = next;
                Ok(())
            }
            _ => Err(Q_PERIAPT_ERR_INTERNAL),
        }
    }
    pub(super) fn publish(mut self) -> StatusResult<()> {
        let mut table = self.registry.lock()?;
        let parent = match table.slots.get(self.index) {
            Some(Slot::Pending {
                id,
                parent,
                object: Some(_),
            }) if *id == self.id => *parent,
            _ => return Err(Q_PERIAPT_ERR_INTERNAL),
        };
        if !table.parent_live(parent) {
            return Err(Q_PERIAPT_ERR_CLOSED);
        }
        let slot = table
            .slots
            .get_mut(self.index)
            .ok_or(Q_PERIAPT_ERR_INTERNAL)?;
        if let Slot::Pending {
            id,
            parent,
            object: Some(object),
        } = std::mem::replace(slot, Slot::Vacant)
        {
            *slot = Slot::Live { id, parent, object };
            if let (Ok(index), Some(hint)) = (
                u16::try_from(self.index),
                Table::<N>::hint_bucket(id).and_then(|bucket| table.hints.get_mut(bucket)),
            ) {
                *hint = index;
            }
            self.published = true;
            Ok(())
        } else {
            Err(Q_PERIAPT_ERR_INTERNAL)
        }
    }
}
impl<const N: usize> Drop for Reservation<'_, N> {
    fn drop(&mut self) {
        if self.published {
            return;
        }
        // Recover a poisoned lock only for disposal. The poison bit remains,
        // so future public operations fail explicitly with ERR_INTERNAL.
        let mut table = match self.registry.table.lock() {
            Ok(table) => table,
            Err(poisoned) => poisoned.into_inner(),
        };
        if !matches!(table.slots.get(self.index), Some(Slot::Pending { id, .. }) if *id == self.id)
        {
            return;
        }
        let pending = table.release(self.index);
        drop(table);
        // Pending objects have never been made available to another operation.
        // Dropping their sole owner releases/wipes all key/secret storage.
        drop(pending);
    }
}

#[cfg(test)]
mod tests;
