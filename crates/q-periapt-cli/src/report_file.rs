// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Publish a complete regular-file report without truncating the previous one.
mod permissions;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::Path;

pub(super) fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    write_with(path, |out| out.write_all(bytes))
}
fn write_with(path: &Path, fill: impl FnOnce(&mut fs::File) -> io::Result<()>) -> io::Result<()> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(".qperiapt-report-");
    let existing = match fs::symlink_metadata(path) {
        Ok(_) => Some(path.canonicalize()?),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => return Err(e),
    };
    let target = existing.as_deref().unwrap_or(path);
    let original = if existing.is_some() {
        // Respect an existing destination's write access. A device or FIFO is
        // a stream and must never be replaced by a newly created regular file.
        let mut original = OpenOptions::new().write(true).open(target)?;
        let metadata = original.metadata()?;
        if !metadata.is_file() {
            fill(&mut original)?;
            return original.flush();
        }
        Some(original)
    } else {
        None
    };
    let directory = target
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // The current umask applies to new output. A replacement starts private
        // while it is being filled and receives the original mode just before publication.
        builder.permissions(fs::Permissions::from_mode(if existing.is_some() {
            0o600
        } else {
            0o666
        }));
    }
    let mut pending = builder.tempfile_in(directory)?;
    fill(pending.as_file_mut())?;
    if let Some(original) = &original {
        permissions::copy(original, pending.as_file())?;
    }
    pending.as_file().sync_all()?;
    drop(original);
    #[cfg(windows)]
    if existing.is_some() {
        use std::os::windows::ffi::OsStrExt;
        let pending = pending.into_temp_path();
        let destination: Vec<u16> = target.as_os_str().encode_wide().chain(Some(0)).collect();
        let replacement: Vec<u16> = pending.as_os_str().encode_wide().chain(Some(0)).collect();
        // ReplaceFileW preserves the destination's security descriptor and alternate streams.
        // Do not ignore a metadata merge failure. Both UTF-16 strings live for the call.
        if unsafe {
            windows_sys::Win32::Storage::FileSystem::ReplaceFileW(
                destination.as_ptr(),
                replacement.as_ptr(),
                std::ptr::null(),
                0,
                std::ptr::null(),
                std::ptr::null(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        return Ok(());
    }
    pending.persist(target).map_err(|e| e.error)?;
    #[cfg(unix)]
    fs::File::open(directory)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn partial_report_never_replaces_an_existing_report() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("report.json");
        fs::write(&path, b"previous")?;
        let e = write_with(&path, |out| {
            out.write_all(b"partial")?;
            Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "injected short write",
            ))
        })
        .expect_err("partial report");
        assert_eq!(e.kind(), io::ErrorKind::WriteZero);
        assert_eq!(fs::read(&path)?, b"previous");
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }
}
