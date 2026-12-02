//! Per-role CPU clocks for the separate native Linux service diagnostic.
use std::{io, mem::MaybeUninit, sync::Mutex};

static THREADS: Mutex<Vec<(usize, libc::clockid_t)>> = Mutex::new(Vec::new());
pub(super) const CLIENT: usize = 1;
pub(super) const SERVER: usize = 2;
pub(super) const WITNESS: usize = 3;

pub(super) fn register(role: usize) -> io::Result<()> {
    let mut id = MaybeUninit::uninit();
    // This live thread owns the pthread handle. The function writes id on success.
    let result = unsafe { libc::pthread_getcpuclockid(libc::pthread_self(), id.as_mut_ptr()) };
    if result != 0 {
        return Err(io::Error::from_raw_os_error(result));
    }
    let id = unsafe { id.assume_init() };
    let mut threads = THREADS
        .lock()
        .map_err(|_| io::Error::other("CPU clock registry"))?;
    if threads.iter().any(|(_, registered)| *registered == id) {
        return Err(io::Error::other("repeated CPU clock"));
    }
    threads.push((role, id));
    Ok(())
}

fn time_ns(id: libc::clockid_t) -> io::Result<u64> {
    let mut value = MaybeUninit::uninit();
    // Each sampled thread remains alive until the observer releases its post-run verification gate.
    if unsafe { libc::clock_gettime(id, value.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let value = unsafe { value.assume_init() };
    let seconds = u64::try_from(value.tv_sec).map_err(io::Error::other)?;
    let nanos = u64::try_from(value.tv_nsec).map_err(io::Error::other)?;
    if nanos >= 1_000_000_000 {
        return Err(io::Error::other("invalid CPU timespec"));
    }
    seconds
        .checked_mul(1_000_000_000)
        .and_then(|s| s.checked_add(nanos))
        .ok_or_else(|| io::Error::other("CPU clock overflow"))
}

pub(super) fn sample(witnessed: bool) -> io::Result<[u64; 4]> {
    let threads = THREADS
        .lock()
        .map_err(|_| io::Error::other("CPU clock registry"))?;
    let mut counts = [0; 4];
    let mut values = [time_ns(libc::CLOCK_PROCESS_CPUTIME_ID)?, 0, 0, 0];
    for &(role, id) in threads.iter() {
        let counter = counts
            .get_mut(role)
            .ok_or_else(|| io::Error::other("CPU role"))?;
        *counter += 1;
        let total = values
            .get_mut(role)
            .ok_or_else(|| io::Error::other("CPU role"))?;
        *total = total
            .checked_add(time_ns(id)?)
            .ok_or_else(|| io::Error::other("CPU role total"))?;
    }
    if counts != [0, 4, 4, usize::from(witnessed)] {
        return Err(io::Error::other(
            "CPU clock membership differs from the four-pair workload",
        ));
    }
    Ok(values)
}
