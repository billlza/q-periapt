// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Public identity for either a piped or file-redirected owned child.
use std::{
    io,
    os::unix::process::ExitStatusExt,
    path::Path,
    process::ExitStatus,
    time::{SystemTime, UNIX_EPOCH},
};

pub(crate) struct Observation {
    parent: u32,
    program: Vec<u8>,
    label: String,
    started: SystemTime,
}
fn clock(value: SystemTime) -> String {
    match value.duration_since(UNIX_EPOCH) {
        Ok(duration) => duration.as_millis().to_string(),
        Err(_) => "unavailable".to_owned(),
    }
}
fn status(value: Option<i32>) -> String {
    value.map_or_else(|| "none".to_owned(), |n| n.to_string())
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
impl Observation {
    pub(crate) fn start(client: &Path, label: &str) -> io::Result<Self> {
        if label.is_empty()
            || label.len() > 128
            || !label
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || b"._-".contains(&c))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid process diagnostic label",
            ));
        }
        let program = client
            .file_name()
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "missing process executable name",
                )
            })?
            .as_encoded_bytes()
            .to_vec();
        if program.is_empty() || program.len() > 255 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid process executable name",
            ));
        }
        Ok(Self {
            parent: std::process::id(),
            program,
            label: label.to_owned(),
            started: SystemTime::now(),
        })
    }

    /// Observe a completed wait without changing streams, signal or exit status.
    pub(crate) fn failure_line(
        &self,
        pid: u32,
        ended: SystemTime,
        outcome: ExitStatus,
        stdout_bytes: u64,
        stderr_bytes: u64,
    ) -> Option<String> {
        if outcome.success() && stderr_bytes == 0 {
            return None;
        }
        Some(format!(
            "QPC_CHILD_FAILURE_V1 parent_pid={} pid={} start_ms={} end_ms={} signal={} exit={} program_hex={} label={} stdout_bytes={} stderr_bytes={}",
            self.parent, pid, clock(self.started), clock(ended),
            status(outcome.signal()), status(outcome.code()),
            hex(&self.program), self.label, stdout_bytes, stderr_bytes,
        ))
    }
}
