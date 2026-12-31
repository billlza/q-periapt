// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Fresh private directories for the reference host's native test fixtures.
use std::{
    io,
    path::{Path, PathBuf},
};

pub(crate) struct TestDirectory {
    temporary: tempfile::TempDir,
    path: PathBuf,
}

impl TestDirectory {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn keep(self) -> PathBuf {
        let _retained = self.temporary.keep();
        self.path
    }
}

pub(crate) fn private_tempdir() -> io::Result<TestDirectory> {
    #[cfg(unix)]
    let (temporary, path) = {
        use std::{fs, os::unix::fs::PermissionsExt};
        let temp = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let path = temp.path().canonicalize()?;
        (temp, path)
    };
    #[cfg(windows)]
    let (temporary, path) = {
        let temp = tempfile::tempdir()?;
        // Install the owner-only inheritable DACL at creation, before any test
        // keys or databases exist. The enclosing TempDir owns the whole fixture.
        let path = temp.path().join("private");
        create_windows_root(&path)?;
        let path = path.canonicalize()?;
        q_periapt_host_store::filesystem::OwnedPrivateDirectory::open(&path)
            .map_err(io::Error::other)?;
        (temp, path)
    };
    Ok(TestDirectory { temporary, path })
}

pub(crate) fn private_subdir(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::{fs, os::unix::fs::DirBuilderExt};
        fs::DirBuilder::new().mode(0o700).create(path)
    }
    #[cfg(windows)]
    {
        // Explicitly bind the effective user. An elevated token can have a
        // different default owner even under an owner-only inheritable DACL.
        use q_periapt_host_store::filesystem::{
            publish_private_directory, PrivatePublicationError,
        };
        publish_private_directory(path, |_| Ok::<_, PrivatePublicationError>(()))
            .map_err(io::Error::other)
    }
}

#[cfg(windows)]
fn create_windows_root(path: &Path) -> io::Result<()> {
    use std::process::Command;
    let shell = system_directory()?.join(r"WindowsPowerShell\v1.0\powershell.exe");
    let output = Command::new(shell)
        .args([
            "-NoLogo",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            include_str!("windows_directory.ps1"),
        ])
        .env("QPERIAPT_NEW_TEST_DIRECTORY", path)
        .output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "create private Windows fixture ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        )));
    }
    Ok(())
}

/// Bind test-only Windows tools to the native compiler's operating-system root.
#[cfg(windows)]
pub(crate) fn system_directory() -> io::Result<PathBuf> {
    // These source-shipped fixtures are compiled on the host that executes them.
    // A later process environment must not choose the executable to run.
    let root = option_env!("SystemRoot")
        .ok_or_else(|| io::Error::other("native Windows build did not record SystemRoot"))?;
    let root = Path::new(root);
    if !root.is_absolute() {
        return Err(io::Error::other("build-time SystemRoot is not absolute"));
    }
    Ok(root.join("System32"))
}
