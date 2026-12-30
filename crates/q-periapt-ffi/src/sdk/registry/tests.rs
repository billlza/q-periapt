// SPDX-License-Identifier: Apache-2.0 OR MIT
use super::*;
use crate::sdk::tests::fixture;
use std::time::{Duration, Instant};

fn runtime() -> Arc<Runtime> {
    let (policy, signature, root) = fixture();
    Arc::new(
        Runtime::from_signed_policy(policy, signature, root, None, Default::default())
            .expect("runtime"),
    )
}

fn publish<const N: usize>(registry: &Registry<N>, parent: u64, object: Object) -> u64 {
    let mut reservation = registry.reserve(parent).expect("reserve");
    let id = reservation.id();
    reservation.install(object).expect("install");
    reservation.publish().expect("publish");
    id
}

#[test]
fn child_drain_allows_explicit_close_and_slot_reuse_while_a_lease_is_held() {
    let registry = Registry::<7>::new();
    let owner = runtime();
    let other = runtime();
    let parent = publish(&registry, 0, Object::Runtime(owner.clone()));
    let first = Arc::new(RwLock::new(owner.generate_key().expect("first key")));
    let blocked = publish(&registry, parent, Object::Key(first.clone()));
    let survivor = publish(&registry, 0, Object::Runtime(other.clone()));
    let key = |runtime: &Runtime| {
        Object::Key(Arc::new(RwLock::new(runtime.generate_key().expect("key"))))
    };
    let sibling = publish(&registry, survivor, key(&other));
    let explicit = publish(&registry, parent, key(&owner));
    let last = publish(&registry, parent, key(&owner));
    // Hold a valid external lease so a stale weak entry could still upgrade
    // while the closer is blocked on the first child.
    let retained_sibling = registry.key(sibling).expect("warm sibling");
    let retained = registry.key(last).expect("warm child");
    let mut pending = registry.reserve(parent).expect("last free slot");
    pending.install(key(&owner)).expect("install pending key");
    assert!(matches!(
        registry.reserve(0),
        Err(Q_PERIAPT_ERR_RESOURCE_LIMIT)
    ));

    std::thread::scope(|scope| {
        let lease = first.read().expect("active lease");
        let closer = scope.spawn(|| registry.close(parent));
        // get(blocked) would fail as soon as the parent disappeared. Wait for
        // the actual detach, when the closer is about to wait for our lease.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if let Ok(table) = registry.try_table() {
                if !table
                    .slots
                    .iter()
                    .any(|slot| matches!(slot, Slot::Live { id, .. } if *id == blocked))
                {
                    break;
                }
            }
            assert!(Instant::now() < deadline, "registry locked during disposal");
            std::thread::yield_now();
        }
        assert_eq!(registry.close(blocked), Err(Q_PERIAPT_ERR_CLOSED));
        assert!(matches!(registry.get(last), Err(Q_PERIAPT_ERR_CLOSED)));
        assert!(matches!(registry.key(last), Err(Q_PERIAPT_ERR_CLOSED)));
        assert!(Arc::ptr_eq(
            &registry.key(sibling).expect("sibling"),
            &retained_sibling
        ));
        assert!(retained.read().is_ok());
        assert_eq!(registry.close(explicit), Ok(()));
        assert_eq!(pending.publish(), Err(Q_PERIAPT_ERR_CLOSED));
        // Fill holes behind and ahead of the cursor with unrelated children.
        let replacements =
            std::array::from_fn::<_, 4, _>(|_| publish(&registry, survivor, key(&other)));
        assert!(matches!(
            registry.reserve(0),
            Err(Q_PERIAPT_ERR_RESOURCE_LIMIT)
        ));
        drop(lease);
        assert_eq!(closer.join().expect("drain"), Ok(()));
        for id in [parent, blocked, explicit, last] {
            assert_eq!(registry.close(id), Err(Q_PERIAPT_ERR_CLOSED));
        }
        for id in replacements.into_iter().chain([sibling]) {
            assert_eq!(registry.get(id).expect("unrelated key").1, survivor);
        }
    });
    registry.close(survivor).expect("close other runtime");
    let _all: Vec<_> = (0..7)
        .map(|_| registry.reserve(0).expect("capacity restored"))
        .collect();
}

#[test]
fn fragmented_reservations_preserve_slot_order_and_exact_handle_identity() {
    let registry = Registry::<5>::new();
    let owner = runtime();
    let root = publish(&registry, 0, Object::Runtime(owner.clone()));
    let add = || {
        publish(
            &registry,
            root,
            Object::Key(Arc::new(RwLock::new(owner.generate_key().expect("key")))),
        )
    };
    let low = add();
    let middle = add();
    let high = add();
    let pending = registry.reserve(0).expect("tail");
    registry.close(low).expect("free interior");
    drop(pending);
    let reused = registry.reserve(0).expect("reuse first vacancy");
    assert_eq!(reused.index, 1);
    let tail = registry.reserve(0).expect("tail also free");
    assert_eq!(tail.index, 4);
    drop(reused);
    drop(tail);
    let fresh = add();
    assert!(fresh > high);
    for id in [0, low, u64::MAX, fresh + 1] {
        assert!(matches!(registry.get(id), Err(Q_PERIAPT_ERR_CLOSED)));
        assert_eq!(registry.close(id), Err(Q_PERIAPT_ERR_CLOSED));
    }
    for id in [middle, high, fresh] {
        assert_eq!(registry.get(id).expect("live key").1, root);
        registry.close(id).expect("explicit close");
    }
    registry.close(root).expect("root");
    registry.lock().expect("table").next = u64::MAX;
    assert!(matches!(
        registry.reserve(0),
        Err(Q_PERIAPT_ERR_RESOURCE_LIMIT)
    ));
}

#[test]
fn interior_and_scattered_refills_have_direct_slot_hints() {
    let registry = Registry::<1024>::new();
    let owner = runtime();
    let parent = publish(&registry, 0, Object::Runtime(owner.clone()));
    // Detach without disposal so the layout can share one test key lease.
    let key = Object::Key(Arc::new(RwLock::new(owner.generate_key().expect("key"))));
    let add = || publish(&registry, parent, key.clone());
    let mut keys = std::array::from_fn::<_, 1023, _>(|_| add());

    // One middle hole, then every other child including the tail.
    for (start, stride) in [(511, 1024), (0, 2)] {
        for &id in keys.iter().skip(start).step_by(stride) {
            registry.take(id).expect("detach");
        }
        for id in keys.iter_mut().skip(start).step_by(stride) {
            let stale = *id;
            *id = add();
            assert!(matches!(registry.key(stale), Err(Q_PERIAPT_ERR_CLOSED)));
            assert!(registry.key(*id).is_ok());
        }
        let table = registry.lock().expect("table");
        assert_eq!(table.run_base, parent);
        for (i, &id) in keys.iter().enumerate() {
            if id > 1024 {
                // Inspect the actual hint: a successful fallback scan is not proof.
                let bucket = usize::try_from(id % 1024).expect("bucket");
                assert_eq!(
                    table.hints.get(bucket).copied().map(usize::from),
                    Some(i + 1)
                );
            }
            assert_eq!(table.live_index(id), Some(i + 1));
        }
    }
}

#[test]
fn hint_misses_and_collisions_preserve_full_handle_identity() {
    assert!(matches!(
        Registry::<0>::new().get(1),
        Err(Q_PERIAPT_ERR_CLOSED)
    ));
    let registry = Registry::<2>::new();
    let object = Object::Runtime(runtime());
    let add = || publish(&registry, 0, object.clone());
    let stale = add();
    // All three IDs share both their bucket and their low 32 bits.
    registry.lock().expect("table").next = stale + (1_u64 << 32);
    let survivor = add();
    registry.take(stale).expect("detach");
    registry.lock().expect("table").next = survivor + (1_u64 << 32);
    let reused = add();
    let mut table = registry.lock().expect("table");
    assert_eq!(table.hints.get(1), Some(&0));
    assert_eq!(table.live_index(stale), None);
    assert_eq!(table.live_index(survivor), Some(1));
    assert_eq!(table.live_index(reused), Some(0));
    table.hints.fill(u16::MAX);
    assert_eq!(table.live_index(reused), Some(0));
}

#[test]
fn tail_prediction_survives_complete_hint_eviction() {
    let registry = Registry::<1024>::new();
    let owner = runtime();
    let parent = publish(&registry, 0, Object::Runtime(owner.clone()));
    let make_key = || Object::Key(Arc::new(RwLock::new(owner.generate_key().expect("key"))));
    let temporary = publish(&registry, parent, make_key());
    registry.close(temporary).expect("close temporary");

    // Detach without disposal so the remaining slots can share one lease.
    let key = make_key();
    let add = || publish(&registry, parent, key.clone());
    let stale = add();
    for _ in 0..1021 {
        add();
    }
    let tail = add();
    let mut first = stale;
    for _ in 0..1024 {
        registry.take(first).expect("detach first");
        first = add();
    }
    assert_eq!(
        (parent, temporary, stale, tail, first),
        (1, 2, 3, 1025, 2049)
    );
    assert!(registry.key(tail).is_ok());
    assert!(matches!(registry.key(stale), Err(Q_PERIAPT_ERR_CLOSED)));

    let table = registry.lock().expect("table");
    assert_eq!((table.run_base, table.tail_base, table.end), (1, 2, 1024));
    assert!(table.hints.iter().all(|&hint| hint == 1));
    // Exercise the production prediction directly, without the fallback scan.
    assert_eq!(table.tail_live_index(tail, &table.slots), Some(1023));
    assert_eq!(table.tail_live_index(stale, &table.slots), None);
}

#[test]
fn allocation_and_lookup_match_a_linear_scan_through_mixed_churn() {
    let registry = Registry::<17>::new();
    let owner = runtime();
    registry.lock().expect("table").next = u64::from(u32::MAX) - 3;
    let mut state = 71_u32;
    let mut live = Vec::new();
    let mut pending = Vec::new();
    for _ in 0..4096 {
        // Repeatable allocation, cancellation and release in non-FIFO order.
        state = state.wrapping_mul(1664525).wrapping_add(1013904223);
        let choice = (state >> 8) as usize;
        match state >> 29 {
            0 | 1 if !live.is_empty() => {
                let id = live.swap_remove(choice % live.len());
                registry.take(id).expect("remove live entry");
                assert!(matches!(registry.get(id), Err(Q_PERIAPT_ERR_CLOSED)));
            }
            2 if !pending.is_empty() => drop(pending.swap_remove(choice % pending.len())),
            _ => {
                let expected = registry
                    .lock()
                    .expect("table")
                    .slots
                    .iter()
                    .position(|s| matches!(s, Slot::Vacant));
                let Some(index) = expected else {
                    assert!(matches!(
                        registry.reserve(0),
                        Err(Q_PERIAPT_ERR_RESOURCE_LIMIT)
                    ));
                    continue;
                };
                let mut slot = registry.reserve(0).expect("room");
                assert_eq!(slot.index, index);
                slot.install(Object::Runtime(owner.clone()))
                    .expect("install");
                if choice.is_multiple_of(3) {
                    pending.push(slot);
                } else {
                    live.push(slot.id());
                    slot.publish().expect("publish");
                }
            }
        }
        let table = registry.lock().expect("table");
        let used = |s: &Slot| !matches!(s, Slot::Vacant);
        assert!(table.search <= table.end);
        assert!(table.slots.iter().take(table.search).all(used));
        assert_eq!(
            table.end,
            table.slots.iter().rposition(used).map_or(0, |i| i + 1)
        );
        for &id in &live {
            assert_eq!(
                table.live_index(id),
                table
                    .slots
                    .iter()
                    .position(|s| matches!(s, Slot::Live { id: actual, .. } if *actual == id))
            );
        }
        assert!(pending
            .iter()
            .all(|slot| table.live_index(slot.id()).is_none()));
    }
}

#[test]
fn key_hints_are_weak_and_validate_colliding_handles_and_owners() {
    let registry = Registry::<8>::new();
    let rt = runtime();
    let parent = publish(&registry, 0, Object::Runtime(rt.clone()));
    let make = || Arc::new(RwLock::new(rt.generate_key().expect("key")));
    let first = make();
    let next = make();
    let a = publish(&registry, parent, Object::Key(first.clone()));
    let collision = (a + 1..a + 80)
        .find(|&h| Registry::<8>::key_bucket(h) == Registry::<8>::key_bucket(a))
        .expect("same bucket");
    registry.lock().expect("table").next = collision;
    let b = publish(&registry, parent, Object::Key(next.clone()));
    for (handle, expected) in [(a, &first), (b, &next), (a, &first)] {
        let lease = registry.key(handle).expect("live");
        assert!(Arc::ptr_eq(&lease, expected));
    }
    assert_eq!(Arc::strong_count(&first), 2);
    registry.close(a).expect("explicit close");
    assert!(matches!(registry.key(a), Err(Q_PERIAPT_ERR_CLOSED)));
    assert!(Arc::ptr_eq(&registry.key(b).expect("other"), &next));
    assert!(matches!(registry.key(parent), Err(Q_PERIAPT_ERR_CLOSED)));
    registry.close(parent).expect("cascade");
    assert!(matches!(registry.key(b), Err(Q_PERIAPT_ERR_CLOSED)));
    assert_eq!(Arc::strong_count(&next), 1);
}

#[cfg(target_os = "macos")]
#[test]
fn busy_bucket_reads_use_the_checked_table_without_waiting_for_the_bucket() {
    let registry = Registry::<8>::new();
    let rt = runtime();
    let parent = publish(&registry, 0, Object::Runtime(rt.clone()));
    let first = Arc::new(RwLock::new(rt.generate_key().expect("key")));
    let a = publish(&registry, parent, Object::Key(first.clone()));
    let stale = (a + 1..a + 80)
        .find(|&h| Registry::<8>::key_bucket(h) == Registry::<8>::key_bucket(a))
        .expect("same bucket");
    registry.lock().expect("table").next = stale;
    let closed = publish(
        &registry,
        parent,
        Object::Key(Arc::new(RwLock::new(rt.generate_key().expect("sibling")))),
    );
    assert_eq!(closed, stale);
    registry.close(closed).expect("close sibling");
    assert!(Arc::ptr_eq(&registry.key(a).expect("warm"), &first));

    std::thread::scope(|scope| {
        let (tx, rx) = std::sync::mpsc::channel();
        let held = registry
            .key_cache_lock(Registry::<8>::key_bucket(a))
            .expect("busy bucket");
        let target = &registry;
        scope.spawn(move || {
            let live = target.key(a);
            let rejected = matches!(target.key(stale), Err(Q_PERIAPT_ERR_CLOSED));
            tx.send((live, rejected)).expect("send observations");
        });
        let observation = rx.recv_timeout(Duration::from_secs(10));
        drop(held);
        let (live, rejected) = observation.expect("read while bucket is held");
        assert!(Arc::ptr_eq(&live.expect("checked live key"), &first));
        assert!(rejected);
    });
    registry.close(parent).expect("close parent");
    assert!(matches!(registry.key(a), Err(Q_PERIAPT_ERR_CLOSED)));
    assert_eq!(Arc::strong_count(&first), 1);
}

#[test]
fn key_hits_observe_table_poison_and_bucket_poison_cannot_revive_a_handle() {
    let registry = Registry::<8>::new();
    let rt = runtime();
    let parent = publish(&registry, 0, Object::Runtime(rt.clone()));
    let make = || Object::Key(Arc::new(RwLock::new(rt.generate_key().expect("key"))));
    let a = publish(&registry, parent, make());
    let b = publish(&registry, parent, make());
    let held = registry.key(a).expect("lease");
    let _other = registry.key(b).expect("warm second lease");
    let _warm = registry.key(a).expect("verify first lease");
    let fail = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = registry
            .key_cache_lock(Registry::<8>::key_bucket(a))
            .expect("warm bucket");
        std::panic::resume_unwind(Box::new("injected bucket failure"));
    }));
    assert!(fail.is_err());
    assert!(Arc::ptr_eq(
        &registry.key(a).expect("checked lookup"),
        &held
    ));
    registry.close(a).expect("close");
    assert!(matches!(registry.key(a), Err(Q_PERIAPT_ERR_CLOSED)));
    // Use a fresh registry so the current lane has a live, usable hint.
    registry.close(parent).expect("parent");
    let registry = Registry::<8>::new();
    let rt = runtime();
    let parent = publish(&registry, 0, Object::Runtime(rt.clone()));
    let key = Arc::new(RwLock::new(rt.generate_key().expect("key")));
    let b = publish(&registry, parent, Object::Key(key));
    let _other = registry.key(b).expect("warm before table poison");
    let fail = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = registry.lock().expect("unpoisoned table");
        std::panic::resume_unwind(Box::new("injected registry failure"));
    }));
    assert!(fail.is_err());
    assert!(matches!(registry.key(b), Err(Q_PERIAPT_ERR_INTERNAL)));
}

#[test]
fn closing_one_handle_or_its_parent_invalidates_all_concurrent_readers() {
    for cascade in [false, true] {
        let registry = Registry::<4>::new();
        let rt = runtime();
        let parent = publish(&registry, 0, Object::Runtime(rt.clone()));
        let key = Arc::new(RwLock::new(rt.generate_key().expect("key")));
        let id = publish(&registry, parent, Object::Key(key.clone()));
        let readers = 32;
        let gate = std::sync::Barrier::new(readers + 1);
        std::thread::scope(|scope| {
            for _ in 0..readers {
                scope.spawn(|| {
                    let held = registry.key(id);
                    gate.wait();
                    gate.wait();
                    let held = held.expect("cached before close");
                    assert!(Arc::ptr_eq(&held, &key));
                    assert!(matches!(registry.key(id), Err(Q_PERIAPT_ERR_CLOSED)));
                });
            }
            gate.wait();
            let occupied = registry
                .lock()
                .expect("table")
                .key_owners
                .iter()
                .flatten()
                .filter(|&&pair| pair == (id, parent))
                .count();
            let status = registry.close(if cascade { parent } else { id });
            gate.wait();
            status.expect("close");
            assert_eq!(occupied, 1);
        });
        assert!(registry
            .lock()
            .expect("table")
            .key_owners
            .iter()
            .flatten()
            .all(|&v| v == (0, 0)));
        assert!((0..registry.key_cache.len()).all(|index| registry
            .key_cache_lock(index)
            .expect("bucket")
            .iter()
            .all(Option::is_none)));
        assert_eq!(Arc::strong_count(&key), 1);
        if !cascade {
            registry.close(parent).expect("remaining parent");
        }
    }
}

#[cfg(any(
    windows,
    all(
        target_os = "linux",
        target_arch = "aarch64",
        target_pointer_width = "64",
        target_has_atomic = "64"
    )
))]
#[test]
fn closing_a_sharded_key_invalidates_every_copy_before_disposal() {
    for cascade in [false, true] {
        let registry = Registry::<4>::new();
        let add = || {
            let rt = runtime();
            let parent = publish(&registry, 0, Object::Runtime(rt.clone()));
            let key = Arc::new(RwLock::new(rt.generate_key().expect("key")));
            let id = publish(&registry, parent, Object::Key(key.clone()));
            (parent, id, key)
        };
        let (parent, id, key) = add();
        let (other, sibling, survivor) = add();
        drop(registry.public_read_key(id).expect("first public read"));
        #[cfg(all(
            target_os = "linux",
            target_arch = "aarch64",
            target_pointer_width = "64",
            target_has_atomic = "64"
        ))]
        let preferred = Registry::<4>::key_bucket(id);
        #[cfg(windows)]
        let preferred = (Registry::<4>::key_bucket(id) + crate::sdk::preferred_lane()) & 15;
        assert!(Arc::ptr_eq(
            &registry.public_read_key(id).expect("public lease"),
            &key
        ));
        assert!(registry
            .key_cache_lock(preferred)
            .expect("preferred bucket")
            .iter()
            .flatten()
            .any(|entry| entry.handle == id && entry.parent == parent));

        // Exercise both ways deterministically, independent of TLS assignment.
        for index in 0..registry.key_cache.len() {
            let mut pair = [(id, &key), (sibling, &survivor)];
            if index % 2 == 1 {
                pair.reverse();
            }
            for (handle, expected) in pair {
                let leased = registry.key_in_bucket(handle, index).expect("fill");
                assert!(Arc::ptr_eq(&leased, expected));
            }
        }
        let check = |target_live: bool, sibling_live: bool| {
            let table = registry.lock().expect("table");
            for (index, owners) in table.key_owners.iter().enumerate() {
                let bucket = registry.key_cache_lock(index).expect("bucket");
                let mirrored = bucket.each_ref().map(|slot| {
                    slot.as_ref()
                        .map_or((0, 0), |entry| (entry.handle, entry.parent))
                });
                assert_eq!(*owners, mirrored);
                #[cfg(all(target_pointer_width = "64", target_has_atomic = "64"))]
                {
                    let tags = registry.tags.get(index).expect("lane");
                    assert_eq!(tags.contains(id), target_live);
                    assert_eq!(tags.contains(sibling), sibling_live);
                }
                assert_eq!(owners.contains(&(id, parent)), target_live);
                assert_eq!(owners.contains(&(sibling, other)), sibling_live);
                if !target_live {
                    assert_eq!(
                        *owners,
                        [
                            if sibling_live {
                                (sibling, other)
                            } else {
                                (0, 0)
                            },
                            (0, 0)
                        ]
                    );
                }
            }
        };
        check(true, true);
        assert_eq!(Arc::strong_count(&key), 2);
        let victim = if cascade { parent } else { id };
        std::thread::scope(|scope| {
            // A stale Weak would still upgrade while the closer waits here.
            let guard = key.read().expect("hold disposal");
            let closer = scope.spawn(|| registry.close(victim));
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if let Ok(table) = registry.try_table() {
                    if table.live_index(id).is_none() {
                        break;
                    }
                }
                assert!(Instant::now() < deadline, "detach before disposal");
                std::thread::yield_now();
            }
            check(false, true);
            for index in 0..registry.key_cache.len() {
                assert!(matches!(
                    registry.key_in_bucket(id, index),
                    Err(Q_PERIAPT_ERR_CLOSED)
                ));
                let live = registry
                    .key_in_bucket(sibling, index)
                    .expect("other parent");
                assert!(Arc::ptr_eq(&live, &survivor));
            }
            drop(guard);
            assert_eq!(closer.join().expect("closer"), Ok(()));
        });
        assert!(matches!(
            registry.public_read_key(id),
            Err(Q_PERIAPT_ERR_CLOSED)
        ));
        assert_eq!(Arc::strong_count(&key), 1);
        if !cascade {
            registry.close(parent).expect("empty parent");
        }
        registry.close(other).expect("remaining parent");
        check(false, false);
        assert_eq!(Arc::strong_count(&survivor), 1);
    }
}

#[cfg(any(target_os = "macos", target_os = "linux", windows))]
#[test]
fn streaming_public_reads_recheck_evicted_keys_and_revoked_owners() {
    for cascade in [false, true] {
        let registry = Registry::<40>::new();
        let rt = runtime();
        let parent = publish(&registry, 0, Object::Runtime(rt.clone()));
        let other = runtime();
        let survivor = publish(&registry, 0, Object::Runtime(other.clone()));
        let add = |owner: &Runtime, root| {
            let key = Arc::new(RwLock::new(owner.generate_key().expect("key")));
            let id = publish(&registry, root, Object::Key(key.clone()));
            (id, key)
        };
        let (first, blocker) = add(&rt, parent);
        let (live, sibling) = add(&other, survivor);
        let cached = |handle| {
            registry
                .lock()
                .expect("table")
                .key_owners
                .iter()
                .flatten()
                .any(|&(id, _)| id == handle)
        };
        // Force one real two-way eviction through the ordinary lookup path.
        let mut keys = Vec::new();
        for handle in (live + 1..live + 128)
            .filter(|&h| Registry::<40>::key_bucket(h) == 0)
            .take(3)
        {
            registry.lock().expect("table").next = handle;
            let (id, key) = add(&rt, parent);
            assert!(Arc::ptr_eq(&registry.key(id).expect("fill"), &key));
            keys.push((id, key));
        }
        assert_eq!(keys.len(), 3);
        assert!(!cached(keys.first().expect("evicted key").0));
        keys.extend((0..28).map(|_| add(&rt, parent)));

        // Observe a successful lookup that left no weak entry in any lane.
        // Do not assume a particular predictor threshold or lane assignment.
        let mut skipped = None;
        for (id, key) in &keys {
            let lease = registry.public_read_key(*id).expect("stream read");
            assert!(Arc::ptr_eq(&lease, key));
            if !cached(*id) {
                skipped = Some((*id, key));
            }
        }
        let (stale, retained) = skipped.expect("stream must bypass insertion");
        assert_eq!(Arc::strong_count(retained), 2);
        let reject = |id| {
            assert!(matches!(
                registry.public_read_key(id),
                Err(Q_PERIAPT_ERR_CLOSED)
            ));
        };
        for id in [0, parent, survivor, stale + (1_u64 << 32), u64::MAX] {
            reject(id);
        }
        let mut pending = registry.reserve(survivor).expect("pending key");
        pending
            .install(Object::Key(Arc::new(RwLock::new(
                other.generate_key().expect("pending material"),
            ))))
            .expect("install");
        reject(pending.id());
        drop(pending);

        let victim = if cascade { parent } else { stale };
        std::thread::scope(|scope| {
            // In the cascade case the target slot is still Live, but its
            // parent is gone and draining is blocked on an earlier child.
            let held = if cascade { &blocker } else { retained };
            let guard = held.read().expect("delay disposal");
            let closer = scope.spawn(|| registry.close(victim));
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if let Ok(table) = registry.try_table() {
                    let detached = if cascade { first } else { stale };
                    if table.live_index(detached).is_none() {
                        assert_eq!(table.live_index(stale).is_some(), cascade);
                        break;
                    }
                }
                assert!(Instant::now() < deadline, "detach before waiting");
                std::thread::yield_now();
            }
            reject(stale);
            assert!(Arc::ptr_eq(
                &registry.public_read_key(live).expect("survivor"),
                &sibling
            ));
            drop(guard);
            assert_eq!(closer.join().expect("close worker"), Ok(()));
        });
        // Reuse a freed slot with the old low 32 bits and the same bucket.
        registry.lock().expect("table").next = stale + (1_u64 << 32);
        let (new, replacement) = add(&other, survivor);
        assert_eq!(new, stale + (1_u64 << 32));
        for _ in 0..8 {
            assert!(Arc::ptr_eq(
                &registry.public_read_key(new).expect("replacement"),
                &replacement
            ));
            reject(stale);
        }
        assert_eq!(Arc::strong_count(retained), 1);
        if !cascade {
            registry.close(parent).expect("remaining keys");
        }
        registry.close(survivor).expect("other parent");
    }
}

#[cfg(all(
    any(target_os = "linux", windows),
    target_pointer_width = "64",
    target_has_atomic = "64"
))]
mod local_leases {
    use super::*;

    #[test]
    fn local_close_releases_only_the_matching_weak_reference() {
        let _tests = crate::sdk::tests::TESTS.lock().expect("serial test guard");
        let owner = runtime();
        let make = || Arc::new(RwLock::new(owner.generate_key().expect("key")));
        let first = make();
        let second = make();
        local::remember(7, 0, &first);
        assert_eq!(Arc::weak_count(&first), 1);
        Object::Key(second).close().expect("unrelated key");
        assert!(Arc::ptr_eq(
            &local::get_if(7, |_| true).expect("first still live"),
            &first
        ));
        Object::Key(first.clone()).close().expect("matching key");
        assert_eq!(Arc::weak_count(&first), 0);
        assert!(local::get_if(7, |_| true).is_none());
    }

    #[test]
    fn live_threads_recheck_a_shared_owner_after_close() {
        let _tests = crate::sdk::tests::TESTS.lock().expect("serial test guard");
        let registry = crate::sdk::owner_registry();
        for cascade in [false, true] {
            let rt = runtime();
            let parent = publish(registry, 0, Object::Runtime(rt.clone()));
            let key = Arc::new(RwLock::new(rt.generate_key().expect("key")));
            let id = publish(registry, parent, Object::Key(key.clone()));
            std::thread::scope(|scope| {
                let (ready_tx, ready_rx) = std::sync::mpsc::channel();
                let mut readers = Vec::new();
                for _ in 0..4 {
                    let (go_tx, go_rx) = std::sync::mpsc::channel();
                    let ready = ready_tx.clone();
                    let expected = &key;
                    let handle = scope.spawn(move || {
                        for _ in 0..32 {
                            let lease = registry.public_read_key(id).expect("live");
                            assert!(Arc::ptr_eq(&lease, expected));
                        }
                        #[cfg(windows)]
                        assert!(local::get_if(id, |_| true)
                            .is_some_and(|lease| Arc::ptr_eq(&lease, expected)));
                        ready.send(()).expect("ready");
                        go_rx.recv_timeout(Duration::from_secs(10)).expect("resume");
                        for _ in 0..4 {
                            assert!(matches!(
                                registry.public_read_key(id),
                                Err(Q_PERIAPT_ERR_CLOSED)
                            ));
                        }
                    });
                    readers.push((go_tx, handle));
                }
                drop(ready_tx);
                for _ in 0..4 {
                    ready_rx
                        .recv_timeout(Duration::from_secs(10))
                        .expect("ready");
                }
                registry
                    .close(if cascade { parent } else { id })
                    .expect("close");
                for (go, h) in readers {
                    go.send(()).expect("resume");
                    h.join().expect("finished");
                }
            });
            if !cascade {
                registry.close(parent).expect("parent");
            }
            assert_eq!(Arc::weak_count(&key), 0);
            assert_eq!(Arc::strong_count(&key), 1);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn sharing_withdraws_only_the_matching_hint_without_closing_the_key() {
        let _tests = crate::sdk::tests::TESTS.lock().expect("serial test guard");
        let registry = Registry::<3>::new();
        let owner = runtime();
        let parent = publish(&registry, 0, Object::Runtime(owner.clone()));
        let add = || {
            let key = Arc::new(RwLock::new(owner.generate_key().expect("key")));
            let id = publish(&registry, parent, Object::Key(key.clone()));
            drop(registry.key(id).expect("fill"));
            (id, key)
        };
        let (a, first) = add();
        registry.lock().expect("table").next = a + (1_u64 << 32);
        let (b, second) = add();
        let index = Registry::<3>::key_bucket(a);
        let tags = registry.tags.get(index).expect("bucket");
        std::thread::scope(|scope| {
            // Explicit join also waits for thread-local weak references to drop.
            scope
                .spawn(|| {
                    tags.remember_if_private(a, index, &first);
                    assert!(registry.hot_key(a).is_some());
                    std::thread::scope(|inner| {
                        inner
                            .spawn(|| tags.remember_if_private(a, index, &first))
                            .join()
                            .expect("finish competing reader");
                    });
                    assert!(registry.hot_key(a).is_none());
                    assert!(Arc::ptr_eq(&registry.key(a).expect("still live"), &first));
                    tags.remember_if_private(b, index, &second);
                    assert!(Arc::ptr_eq(
                        &registry.hot_key(b).expect("other way"),
                        &second
                    ));
                })
                .join()
                .expect("finish local reader");
        });
        registry.close(parent).expect("drain");
        assert_eq!(Arc::weak_count(&first), 0);
        assert_eq!(Arc::weak_count(&second), 0);
    }

    #[test]
    fn full_ids_eviction_and_registry_isolation_bound_local_hits() {
        let _tests = crate::sdk::tests::TESTS.lock().expect("serial test guard");
        let registry = Registry::<4>::new();
        let owner = runtime();
        let parent = publish(&registry, 0, Object::Runtime(owner.clone()));
        let add = || {
            let key = Arc::new(RwLock::new(owner.generate_key().expect("key")));
            let id = publish(&registry, parent, Object::Key(key.clone()));
            (id, key)
        };
        let (a, first) = add();
        registry.lock().expect("table").next = a + (1_u64 << 32);
        let (b, second) = add();
        registry.lock().expect("table").next = b + (1_u64 << 32);
        let (c, third) = add();
        let index = Registry::<4>::key_bucket(a);
        assert_eq!(Registry::<4>::key_bucket(b), index);
        assert_eq!(Registry::<4>::key_bucket(c), index);
        drop(registry.key(a).expect("first way"));
        drop(registry.key(b).expect("push first into second way"));

        // A separate registry deliberately issues the same numeric ID.
        let other = Registry::<4>::new();
        let rt = runtime();
        let root = publish(&other, 0, Object::Runtime(rt.clone()));
        let unrelated = Arc::new(RwLock::new(rt.generate_key().expect("other key")));
        assert_eq!(publish(&other, root, Object::Key(unrelated.clone())), a);
        drop(other.key(a).expect("warm unrelated mirror"));
        std::thread::scope(|scope| {
            // Explicit join also waits for thread-local weak references to drop.
            scope
                .spawn(|| {
                    local::remember(a, index, &first);
                    assert_eq!(Arc::strong_count(&first), 2);
                    assert!(Arc::ptr_eq(&registry.hot_key(a).expect("older"), &first));
                    assert!(registry.hot_key(b).is_none());
                    local::remember(a, (index + 1) & 15, &first);
                    assert!(registry.hot_key(a).is_none());
                    local::remember(a, index, &first);
                    for _ in 0..3 {
                        let actual = other.public_read_key(a).expect("independent owner");
                        assert!(Arc::ptr_eq(&actual, &unrelated));
                    }
                    assert!(Arc::ptr_eq(
                        &registry.hot_key(a).expect("unchanged"),
                        &first
                    ));
                    drop(registry.key(c).expect("evict first"));
                    assert!(registry.hot_key(a).is_none());
                    local::remember(b, index, &second);
                    assert!(Arc::ptr_eq(&registry.hot_key(b).expect("older"), &second));
                    local::remember(c, index, &third);
                    assert!(registry.hot_key(b).is_none());
                    assert!(Arc::ptr_eq(&registry.hot_key(c).expect("newest"), &third));
                    registry.close(c).expect("remove newest");
                    assert!(registry.hot_key(c).is_none());
                    local::remember(b, index, &second);
                    assert!(Arc::ptr_eq(
                        &registry.hot_key(b).expect("promoted"),
                        &second
                    ));
                    drop(registry.key(a).expect("refill evicted live key"));
                    local::remember(a, index, &first);
                    assert!(Arc::ptr_eq(&registry.hot_key(a).expect("refilled"), &first));
                })
                .join()
                .expect("finish local reader");
        });
        registry.close(parent).expect("parent");
        other.close(root).expect("other parent");
        for key in [&first, &second, &third, &unrelated] {
            assert_eq!(Arc::strong_count(key), 1);
            assert_eq!(Arc::weak_count(key), 0);
        }
    }

    #[test]
    fn remote_detach_invalidates_the_hint_before_waiting_for_a_lease() {
        let _tests = crate::sdk::tests::TESTS.lock().expect("serial test guard");
        for cascade in [false, true] {
            let registry = Registry::<3>::new();
            let rt = runtime();
            let parent = publish(&registry, 0, Object::Runtime(rt.clone()));
            let first = Arc::new(RwLock::new(rt.generate_key().expect("first")));
            let blocked = publish(&registry, parent, Object::Key(first.clone()));
            let target = Arc::new(RwLock::new(rt.generate_key().expect("target")));
            let id = publish(&registry, parent, Object::Key(target.clone()));
            let index = Registry::<3>::key_bucket(id);
            drop(registry.key(id).expect("warm mirror"));
            let victim = if cascade { parent } else { id };
            let detached = if cascade { blocked } else { id };
            std::thread::scope(|scope| {
                // Explicit join also waits for thread-local weak references to drop.
                scope
                    .spawn(|| {
                        local::remember(id, index, &target);
                        assert!(Arc::ptr_eq(&registry.hot_key(id).expect("warm"), &target));
                        std::thread::scope(|inner| {
                            let held = if cascade { &first } else { &target };
                            let guard = held.read().expect("hold disposal");
                            let closer = inner.spawn(|| registry.close(victim));
                            let deadline = Instant::now() + Duration::from_secs(5);
                            loop {
                                if let Ok(table) = registry.try_table() {
                                    if table.live_index(detached).is_none() {
                                        assert_eq!(table.live_index(id).is_some(), cascade);
                                        break;
                                    }
                                }
                                assert!(Instant::now() < deadline, "detach before disposal");
                                std::thread::yield_now();
                            }
                            // The Weak could still upgrade, even with a revoked parent.
                            assert!(registry.hot_key(id).is_none());
                            drop(guard);
                            assert_eq!(closer.join().expect("closer"), Ok(()));
                        });
                        assert!(registry.hot_key(id).is_none());
                        assert!(matches!(registry.key(id), Err(Q_PERIAPT_ERR_CLOSED)));
                    })
                    .join()
                    .expect("finish local reader");
            });
            if !cascade {
                registry.close(parent).expect("remaining parent");
            }
        }
    }

    #[test]
    fn poisoned_table_or_bucket_disables_local_hits() {
        let _tests = crate::sdk::tests::TESTS.lock().expect("serial test guard");
        for poison_table in [false, true] {
            let registry = Registry::<2>::new();
            let rt = runtime();
            let parent = publish(&registry, 0, Object::Runtime(rt.clone()));
            let key = Arc::new(RwLock::new(rt.generate_key().expect("key")));
            let id = publish(&registry, parent, Object::Key(key.clone()));
            let index = Registry::<2>::key_bucket(id);
            drop(registry.key(id).expect("warm mirror"));
            std::thread::scope(|scope| {
                // Explicit join also waits for thread-local weak references to drop.
                scope
                    .spawn(|| {
                        local::remember(id, index, &key);
                        assert!(registry.hot_key(id).is_some());
                        let failed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            if poison_table {
                                let _guard = registry.lock().expect("table");
                                std::panic::resume_unwind(Box::new("poison table"));
                            }
                            let _guard = registry.key_cache_lock(index).expect("bucket");
                            std::panic::resume_unwind(Box::new("poison bucket"));
                        }));
                        assert!(failed.is_err());
                        assert!(registry.hot_key(id).is_none());
                        if poison_table {
                            assert!(matches!(registry.key(id), Err(Q_PERIAPT_ERR_INTERNAL)));
                        } else {
                            assert!(Arc::ptr_eq(&registry.key(id).expect("checked table"), &key));
                            registry
                                .close(parent)
                                .expect("revoke through poisoned bucket");
                            assert!(registry.hot_key(id).is_none());
                        }
                    })
                    .join()
                    .expect("finish local reader");
            });
        }
    }
}

#[cfg(target_os = "macos")]
#[test]
fn a_busy_public_read_rechecks_close_during_the_table_only_window() {
    let registry = Registry::<2>::new();
    let owner = runtime();
    let parent = publish(&registry, 0, Object::Runtime(owner.clone()));
    let key = Arc::new(RwLock::new(owner.generate_key().expect("key")));
    let id = publish(&registry, parent, Object::Key(key.clone()));
    drop(registry.key(id).expect("warm"));
    let guard = registry
        .key_cache_lock(Registry::<2>::key_bucket(id))
        .expect("busy bucket");
    // Never acquire the table while holding its bucket on this thread.
    let (seen_tx, seen_rx) = std::sync::mpsc::channel();
    let (closed_tx, closed_rx) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        let r = &registry;
        let reader = scope.spawn(move || {
            drop(r.public_read_key(id).expect("valid first read"));
            seen_tx.send(()).expect("read");
            closed_rx
                .recv_timeout(Duration::from_secs(5))
                .expect("closed");
            for _ in 0..9 {
                assert!(matches!(r.public_read_key(id), Err(Q_PERIAPT_ERR_CLOSED)));
            }
        });
        let seen = seen_rx.recv_timeout(Duration::from_secs(5));
        drop(guard);
        seen.expect("busy probe uses table");
        registry.close(parent).expect("drain");
        closed_tx.send(()).expect("notify reader");
        reader.join().expect("finish reader");
    });
    assert_eq!(Arc::strong_count(&key), 1);
}

#[cfg(all(
    any(target_os = "linux", windows),
    target_pointer_width = "64",
    target_has_atomic = "64"
))]
#[test]
fn table_unwind_revokes_both_ways_in_every_bucket_before_disposal() {
    let registry = Registry::<4>::new();
    let rt = runtime();
    let parent = publish(&registry, 0, Object::Runtime(rt.clone()));
    let key = || Object::Key(Arc::new(RwLock::new(rt.generate_key().expect("key"))));
    let a = publish(&registry, parent, key());
    let b = publish(&registry, parent, key());
    let pending = registry.reserve(parent).expect("pending");
    for (index, tags) in registry.tags.iter().enumerate() {
        drop(registry.fill_checked(a, index).expect("first"));
        drop(registry.fill_checked(b, index).expect("second"));
        assert!(tags.contains(a) && tags.contains(b));
    }
    let failure = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _guard = registry.lock().expect("table");
        std::panic::resume_unwind(Box::new("table failure"));
    }));
    assert!(failure.is_err());
    assert!(registry.table.is_poisoned());
    assert!(registry
        .tags
        .iter()
        .all(|tags| !tags.contains(a) && !tags.contains(b)));
    drop(pending);
    assert!(matches!(registry.key(a), Err(Q_PERIAPT_ERR_INTERNAL)));
    assert!(matches!(registry.key(b), Err(Q_PERIAPT_ERR_INTERNAL)));
}
