// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Publish a complete regular-file report without truncating the previous one.
#[cfg(all(test, any(target_os = "macos", windows)))]
mod access_tests;
mod permissions;
#[cfg(any(target_os = "macos", windows))]
mod private_stage;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

pub(super) fn write(path: &Path, bytes: &[u8], input: Option<&Path>) -> io::Result<()> {
    write_with(path, input, |out| out.write_all(bytes))
}
// Follow a requested leaf symlink even when it points to a report that will
// be created for the first time. Keep the link itself in place.
fn destination(path: &Path) -> io::Result<(PathBuf, bool)> {
    let mut target = path.to_path_buf();
    for _ in 0..=40 {
        match fs::symlink_metadata(&target) {
            Ok(metadata) if metadata.is_symlink() => {
                let link = fs::read_link(&target)?;
                target = target.parent().unwrap_or(Path::new(".")).join(link);
            }
            Ok(_) => return Ok((target.canonicalize()?, true)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok((target, false)),
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidInput,
        "too many report symlinks",
    ))
}

fn write_with(
    path: &Path,
    input: Option<&Path>,
    fill: impl FnOnce(&mut fs::File) -> io::Result<()>,
) -> io::Result<()> {
    let mut builder = tempfile::Builder::new();
    builder.prefix(".qperiapt-report-");
    let (target, existing) = destination(path)?;
    let original = if existing {
        // Compare resolved names before opening for write. A different hard link
        // is safe because publication replaces only the selected directory entry.
        if let Some(lock) = input {
            if lock.canonicalize()? == target {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "SBOM output would replace the input lockfile",
                ));
            }
        }
        // Respect an existing destination's write access. A device or FIFO is
        // a stream and must never be replaced by a newly created regular file.
        let mut original = OpenOptions::new().write(true).open(&target)?;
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
        builder.permissions(fs::Permissions::from_mode(if existing {
            0o600
        } else {
            0o666
        }));
    }
    #[cfg(any(target_os = "macos", windows))]
    let pending = if existing {
        builder.make_in(directory, private_stage::create)?
    } else {
        builder.tempfile_in(directory)?
    };
    #[cfg(not(any(target_os = "macos", windows)))]
    let pending = builder.tempfile_in(directory)?;
    let (handle, pending) = pending.into_parts();
    // The private Windows handle denies delete sharing. Close it before
    // unlink or replacement, including when an unwinding writer drops it.
    let mut file = handle;
    let prepared = (|| {
        fill(&mut file)?;
        if let Some(original) = &original {
            permissions::copy(original, &file)?;
        }
        file.sync_all()
    })();
    drop(file);
    if let Err(write_error) = prepared {
        if let Err(cleanup_error) = pending.close() {
            return Err(io::Error::new(
                write_error.kind(),
                format!("report preparation failed ({write_error}) and staging cleanup failed ({cleanup_error})"),
            ));
        }
        return Err(write_error);
    }
    drop(original);
    #[cfg(windows)]
    if existing {
        use std::os::windows::ffi::OsStrExt;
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
    if existing {
        pending.persist(&target).map_err(|e| e.error)?;
    } else {
        pending.persist_noclobber(&target).map_err(|e| e.error)?;
    }
    #[cfg(unix)]
    fs::File::open(directory)?.sync_all()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    #[test]
    fn first_report_follows_relative_leaf_links() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let first = dir.path().join("first");
        let second = dir.path().join("second");
        let data = dir.path().join("report.json");
        std::os::unix::fs::symlink("second", &first)?;
        std::os::unix::fs::symlink("report.json", &second)?;
        write(&first, b"complete", None)?;
        assert_eq!(fs::read(data)?, b"complete");
        assert!(first.is_symlink() && second.is_symlink());
        Ok(())
    }

    #[test]
    fn concurrently_created_destination_keeps_its_complete_report() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("report.json");
        let error = write_with(&path, None, |out| {
            fs::write(&path, b"other writer")?;
            out.write_all(b"this writer")
        })
        .expect_err("another writer claimed the absent destination");
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(path)?, b"other writer");
        Ok(())
    }

    #[test]
    fn partial_report_never_replaces_an_existing_report() -> io::Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("report.json");
        fs::write(&path, b"previous")?;
        let e = write_with(&path, None, |out| {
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

    #[test]
    fn unwinding_writer_removes_its_partial_stage() -> io::Result<()> {
        struct WriterInterrupted;

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("report.json");
        fs::write(&path, b"previous")?;
        let outcome = std::panic::catch_unwind(|| {
            write_with(&path, None, |out| {
                out.write_all(b"partial")?;
                std::panic::resume_unwind(Box::new(WriterInterrupted));
            })
        });
        assert!(outcome
            .expect_err("writer should unwind")
            .is::<WriterInterrupted>());
        assert_eq!(fs::read(&path)?, b"previous");
        assert_eq!(fs::read_dir(dir.path())?.count(), 1);
        Ok(())
    }
}
