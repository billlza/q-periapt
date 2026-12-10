// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Cross-platform assertions used by the library's process and permission tests.
use std::{fs::File, io, path::Path, process::Child};

pub(crate) fn create_file(path: &Path) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::{fs::OpenOptions, os::unix::fs::OpenOptionsExt};
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }
    #[cfg(windows)]
    {
        q_periapt_host_store::filesystem::open_private_file(path, true).map_err(io::Error::other)
    }
}

pub(crate) fn grant_public_read(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::{fs, os::unix::fs::PermissionsExt};
        fs::set_permissions(path, fs::Permissions::from_mode(0o755))
    }
    #[cfg(windows)]
    {
        let system =
            std::env::var_os("SystemRoot").ok_or_else(|| io::Error::other("missing SystemRoot"))?;
        let output = std::process::Command::new(Path::new(&system).join(r"System32\icacls.exe"))
            .arg(path)
            .args(["/grant", "*S-1-1-0:(RX)"])
            .output()?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "grant Everyone read on empty test directory ({}): {}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        Ok(())
    }
}

pub(crate) fn kill_at_boundary(child: &mut Child) -> io::Result<()> {
    if let Some(status) = child.try_wait()? {
        return Err(io::Error::other(format!(
            "child exited before forced termination: {status}"
        )));
    }
    child.kill()?;
    let status = child.wait()?;
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(status.signal(), Some(9), "actual SIGKILL required");
    }
    // std::process::Child::kill calls TerminateProcess with exit code 1 on Windows.
    #[cfg(windows)]
    {
        assert_eq!(
            status.code(),
            Some(1),
            "actual forced process termination required"
        );
    }
    Ok(())
}
