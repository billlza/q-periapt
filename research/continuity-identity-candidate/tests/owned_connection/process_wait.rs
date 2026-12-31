// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Owned peer lifetime and bounded diagnostics for the original process wait.
use std::{
    fs,
    io::{self, Read, Write},
    path::Path,
    process::{Child, ExitStatus},
    time::{Duration, Instant},
};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub(crate) struct OwnedChild(pub(crate) Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        if matches!(self.0.try_wait(), Ok(Some(_))) {
            return;
        }
        if let Err(e) = self.0.kill() {
            eprintln!("owned peer termination failed: {e}");
        }
        if let Err(e) = self.0.wait() {
            eprintln!("owned peer reap failed: {e}");
        }
    }
}

fn wait_inner(child: &mut OwnedChild) -> Result<ExitStatus> {
    let deadline = Instant::now() + Duration::from_secs(25);
    loop {
        if let Some(status) = child.0.try_wait()? {
            return Ok(status);
        }
        if Instant::now() >= deadline {
            return Err("peer process did not finish within deadline".into());
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

pub(crate) fn wait(child: &mut OwnedChild) -> Result<ExitStatus> {
    wait_observed(child, "public-peer", Instant::now(), &[])
}

fn captured(path: &Path) -> io::Result<(Vec<u8>, bool)> {
    // Refuse special files before opening so diagnostics cannot block on a pipe.
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(io::Error::other("wait diagnostic is not a regular file"));
    }
    let file = fs::File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(io::Error::other("wait diagnostic is not a regular file"));
    }
    let mut bytes = Vec::new();
    file.take(65_537).read_to_end(&mut bytes)?;
    let truncated = bytes.len() > 65_536;
    bytes.truncate(65_536);
    Ok((bytes, truncated))
}

pub(crate) fn wait_observed(
    child: &mut OwnedChild,
    label: &str,
    started: Instant,
    logs: &[(&str, &Path)],
) -> Result<ExitStatus> {
    // Do not hold the process-wide stderr lock while a peer is still running.
    wait_observed_to(child, label, started, logs, &mut io::stderr())
}

pub(crate) fn wait_observed_to(
    child: &mut OwnedChild,
    label: &str,
    started: Instant,
    logs: &[(&str, &Path)],
    output: &mut impl Write,
) -> Result<ExitStatus> {
    let result = wait_inner(child);
    if let Err(error) = &result {
        let pid = child.0.id();
        let _ = writeln!(
            output,
            "QPC_WAIT_FAILURE_V1 label={label} parent_pid={} pid={pid} elapsed_ms={} error={error:?} peer_status={:?}",
            std::process::id(),
            started.elapsed().as_millis(),
            child.0.try_wait(),
        );
        for (stream, path) in logs {
            match captured(path) {
                Ok((bytes, truncated)) => {
                    let _ = writeln!(
                        output,
                        "QPC_WAIT_LOG_V1 label={label} pid={pid} stream={stream} captured_bytes={} truncated={truncated} text={:?}",
                        bytes.len(),
                        String::from_utf8_lossy(&bytes),
                    );
                }
                Err(error) => {
                    let _ = writeln!(
                        output,
                        "QPC_WAIT_LOG_V1 label={label} pid={pid} stream={stream} read_error={error:?}",
                    );
                }
            }
        }
    }
    // Observe before the caller's owned child and private fixture are dropped.
    // Keep the original error/status, 25-second deadline, and kill/reap owner.
    // Neither log reads nor output failures may replace the original outcome.
    result
}
