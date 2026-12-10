// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Public process identity survives a failed test's temporary-directory cleanup.
#[path = "process_observation.rs"]
pub(crate) mod observation;
use std::{
    ffi::OsString,
    io,
    path::Path,
    process::{Command, Output, Stdio},
    time::SystemTime,
};

pub(crate) struct Captured {
    pub(crate) output: Output,
    pid: u32,
    observation: observation::Observation,
    ended: SystemTime,
}
impl Captured {
    /// None means normal zero exit with empty stderr. A missing wall-clock value
    /// explicitly prevents crash-report attribution; it never changes exit status.
    pub(crate) fn failure_line(&self) -> Option<String> {
        self.observation.failure_line(
            self.pid,
            self.ended,
            self.output.status,
            self.output.stdout.len() as u64,
            self.output.stderr.len() as u64,
        )
    }
}
pub(crate) fn capture(client: &Path, args: &[OsString], label: &str) -> io::Result<Captured> {
    let observation = observation::Observation::start(client, label)?;
    let child = Command::new(client)
        .args(args)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let pid = child.id();
    let output = child.wait_with_output()?;
    Ok(Captured {
        output,
        pid,
        observation,
        ended: SystemTime::now(),
    })
}
