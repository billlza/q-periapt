// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Standalone contract for the process wait used by installed owner fixtures.
#![cfg(any(unix, windows))]
#[path = "owned_connection/process_wait.rs"]
mod process_wait;

use process_wait::OwnedChild;
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

fn fixture_program() -> Result<PathBuf> {
    let observed = std::env::current_exe()?.canonicalize()?;
    let approved = if let Some(output) = option_env!("QPC_WAIT_CONTRACT_EXE") {
        // The standalone collector binds this exact output when compiling us.
        let output = Path::new(output);
        if !output.is_absolute() || !fs::symlink_metadata(output)?.file_type().is_file() {
            return Err("process wait executable is not an absolute regular file".into());
        }
        output.canonicalize()?
    } else {
        // Cargo supplies this compile-time path for integration tests. Admit
        // only this test's hashed executable within that compiler-owned tree;
        // a runtime environment override or a moved copy cannot select a peer.
        let temporary = option_env!("CARGO_TARGET_TMPDIR")
            .ok_or("process wait executable was not bound by its compiler")?;
        if !Path::new(temporary).is_absolute() {
            return Err("process wait Cargo build root is not absolute".into());
        }
        let build = Path::new(temporary)
            .parent()
            .ok_or("process wait Cargo build root is missing")?
            .canonicalize()?;
        let relative = observed
            .strip_prefix(&build)
            .map_err(|_| "process wait executable is outside its Cargo build root")?;
        let directory = relative
            .parent()
            .ok_or("process wait Cargo output directory is missing")?;
        if directory.file_name() != Some(std::ffi::OsStr::new("deps")) {
            return Err("process wait executable is outside Cargo's test outputs".into());
        }
        let fingerprint = relative
            .file_name()
            .and_then(std::ffi::OsStr::to_str)
            .and_then(|name| name.strip_prefix("process_wait-"))
            .and_then(|name| name.strip_suffix(std::env::consts::EXE_SUFFIX))
            .ok_or("process wait executable has an unexpected name")?;
        let fingerprint = u64::from_str_radix(fingerprint, 16)?;
        build.join(directory).join(format!(
            "process_wait-{fingerprint:016x}{}",
            std::env::consts::EXE_SUFFIX
        ))
    };
    if observed != approved {
        return Err("process wait executable differs from its compiler binding".into());
    }
    Ok(approved)
}

struct Logs(PathBuf);
impl Logs {
    fn new() -> Result<Self> {
        Self::at(SystemTime::now())
    }

    fn at(now: SystemTime) -> Result<Self> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let parent =
            std::env::var_os("QPC_FIRST_USE_ROOT").map_or_else(std::env::temp_dir, PathBuf::from);
        let root = parent.join(format!(
            "qpc-wait-contract-{}-{}-{}",
            std::process::id(),
            now.duration_since(UNIX_EPOCH)?.as_nanos(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root)?;
        Ok(Self(root))
    }

    fn spawn(&self, mode: &str) -> Result<OwnedChild> {
        Ok(OwnedChild(
            Command::new(fixture_program()?)
                .args(["--exact", "owned_wait_fixture_process", "--nocapture"])
                .env("QPERIAPT_OWNED_WAIT_FIXTURE", mode)
                .stdout(Stdio::from(fs::File::create(self.0.join("stdout"))?))
                .stderr(Stdio::from(fs::File::create(self.0.join("stderr"))?))
                .spawn()?,
        ))
    }
}
impl Drop for Logs {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn owned_wait_fixture_process() -> Result<()> {
    match std::env::var("QPERIAPT_OWNED_WAIT_FIXTURE").as_deref() {
        Ok("hold") => {
            let mut stdout = io::stdout().lock();
            stdout.write_all(b"bounded-peer-stdout\n")?;
            stdout.write_all(&vec![b'x'; 70_000])?;
            stdout.write_all(b"AFTER_CAPTURE_BOUND\n")?;
            stdout.flush()?;
            writeln!(io::stderr().lock(), "bounded-peer-stderr")?;
            // The parent must stop/reap this child after its unchanged 25s wait.
            // A bounded fallback also stops it if the parent itself exits early.
            std::thread::sleep(Duration::from_secs(40));
            std::process::exit(47);
        }
        Ok("nonzero") => std::process::exit(19),
        _ => Ok(()),
    }
}

#[test]
fn timeout_keeps_bounded_logs_and_original_error_after_cleanup() -> Result<()> {
    let logs = Logs::new()?;
    let started = Instant::now();
    let mut child = logs.spawn("hold")?;
    let pid = child.0.id();
    let mut diagnostic = Vec::new();
    let result = process_wait::wait_observed_to(
        &mut child,
        "account-connect",
        started,
        &[
            ("stdout", &logs.0.join("stdout")),
            ("stderr", &logs.0.join("stderr")),
            ("missing", &logs.0.join("absent")),
            ("directory", &logs.0),
        ],
        &mut diagnostic,
    );
    let error = result
        .err()
        .ok_or("original process wait unexpectedly passed")?;
    assert_eq!(
        error.to_string(),
        "peer process did not finish within deadline"
    );
    assert!(started.elapsed() >= Duration::from_secs(25));
    assert!(child.0.try_wait()?.is_none());
    // Exercise the unchanged OwnedChild kill/reap before removing the fixture.
    drop(child);
    let root = logs.0.clone();
    drop(logs);
    assert!(!root.exists());
    let diagnostic = String::from_utf8(diagnostic)?;
    assert!(diagnostic.contains(&format!(
        "QPC_WAIT_FAILURE_V1 label=account-connect parent_pid={} pid={pid} elapsed_ms=",
        std::process::id(),
    )));
    assert!(diagnostic.contains("peer process did not finish within deadline"));
    assert!(diagnostic.contains("peer_status=Ok(None)"));
    assert!(diagnostic.contains("stream=stdout captured_bytes=65536 truncated=true"));
    assert!(diagnostic.contains("bounded-peer-stdout"));
    assert!(diagnostic.contains("bounded-peer-stderr"));
    assert!(!diagnostic.contains("AFTER_CAPTURE_BOUND"));
    assert!(diagnostic.contains("stream=missing read_error="));
    assert!(diagnostic.contains("stream=directory read_error="));
    assert!(diagnostic.contains("wait diagnostic is not a regular file"));
    assert!(diagnostic.len() < 70_000);
    Ok(())
}

#[test]
fn completed_children_keep_exit_status_and_skip_diagnostic_reads() -> Result<()> {
    // Parallel tests can observe the same clock tick on macOS.
    let tick = SystemTime::now();
    let logs = Logs::at(tick)?;
    let other = Logs::at(tick)?;
    assert_ne!(logs.0, other.0);
    drop(other);
    assert!(logs.0.is_dir());
    let mut successful = logs.spawn("success")?;
    assert!(process_wait::wait(&mut successful)?.success());
    drop(successful);
    let mut failed = logs.spawn("nonzero")?;
    let mut diagnostic = Vec::new();
    let status = process_wait::wait_observed_to(
        &mut failed,
        "completed-nonzero",
        Instant::now(),
        &[("unread", &logs.0.join("absent"))],
        &mut diagnostic,
    )?;
    assert_eq!(status.code(), Some(19));
    assert!(diagnostic.is_empty());
    Ok(())
}
