// SPDX-License-Identifier: Apache-2.0 OR MIT
// Isolated scheduler tests. The installed consumers run the real operations.
use std::sync::{Barrier, Mutex};
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

#[test]
fn all_routes_overlap_and_finish_once() {
    let seen = Mutex::new(Vec::new());
    let barrier = Barrier::new(4);
    let routes = [("signed", false), ("signed", true), ("tls", false), ("tls", true)];
    configuration_routes(routes, |x| {
        barrier.wait();
        seen.lock().unwrap().push(x);
        Ok(())
    }).unwrap();
    let mut actual = seen.into_inner().unwrap();
    actual.sort();
    assert_eq!(actual, routes);
}

#[test]
fn local_profiles() {
    let barrier = Barrier::new(2);
    let seen = AtomicUsize::new(0);
    configuration_routes([false, true], |recoverable| {
        barrier.wait();
        seen.fetch_or(1 << usize::from(recoverable), SeqCst);
        Ok(())
    }).unwrap();
    assert_eq!(seen.load(SeqCst), 3);
}

#[test]
fn errors_and_panics_join_all_siblings() {
    for crash in [false, true] {
        let completed = AtomicUsize::new(0);
        let result = configuration_routes([0, 1, 2, 3], |route| {
            if route == 0 {
                if crash { panic!("intentional worker failure"); }
                return Err("route failed".into());
            }
            std::thread::sleep(std::time::Duration::from_millis(25));
            completed.fetch_add(1, SeqCst);
            Ok(())
        });
        let expected = if crash { "configuration route panicked" } else { "route failed" };
        assert_eq!(result.unwrap_err().to_string(), expected);
        assert_eq!(completed.load(SeqCst), 3);
    }
}
