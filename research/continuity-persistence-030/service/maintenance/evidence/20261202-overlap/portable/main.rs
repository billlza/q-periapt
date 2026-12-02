#[path = "drains.rs"]
mod drains;
use drains::Drains;
use rustix::io::Errno;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

fn main() {
    let expected = std::env::args().nth(1).expect("expected first operation");
    for attempt in 0..32 {
        let group = Drains::default();
        thread::scope(|scope| {
            let (entered, active) = mpsc::channel();
            let (release, resume) = mpsc::channel();
            let full = scope.spawn(|| {
                group.sync(|| Err(Errno::INVAL), move || {
                    entered.send(()).expect("announce full command");
                    resume.recv_timeout(Duration::from_secs(5)).expect("finish full command");
                    Err(Errno::IO)
                })
            });
            active.recv_timeout(Duration::from_secs(5)).expect("full command running");
            let (events, effect) = mpsc::channel();
            let ordered = events.clone();
            let g = &group;
            let order = scope.spawn(move || g.order(
                || { events.send("push").expect("send file push"); Ok(()) },
                || { ordered.send("barrier").expect("send order result"); Err(Errno::NOSPC) },
                || Err(Errno::INVAL),
            ));
            let first = effect.recv_timeout(Duration::from_secs(5));
            release.send(()).expect("finish earlier full command");
            assert_eq!(full.join().expect("full caller"), Err(Errno::IO));
            assert_eq!(order.join().expect("order caller"), Err(Errno::NOSPC));
            assert_eq!(first.expect("first operation"), expected);
        });
        println!("round {attempt} {expected} full=EIO order=ENOSPC");
    }
}
