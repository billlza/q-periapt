// SPDX-License-Identifier: Apache-2.0 OR MIT
use std::{fs::File, io};

#[cfg(unix)]
pub(super) fn copy(original: &File, staged: &File) -> io::Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let old = original.metadata()?;
    let new = staged.metadata()?;
    if old.uid() != new.uid() || old.gid() != new.gid() {
        rustix::fs::fchown(
            staged,
            Some(rustix::process::Uid::from_raw(old.uid())),
            Some(rustix::process::Gid::from_raw(old.gid())),
        )?;
    }
    #[cfg(target_os = "macos")]
    {
        use std::os::fd::AsRawFd;
        // Both files remain open. Copy access controls and xattrs without copying data or timestamps.
        if unsafe {
            libc::fcopyfile(
                original.as_raw_fd(),
                staged.as_raw_fd(),
                std::ptr::null_mut(),
                libc::COPYFILE_ACL | libc::COPYFILE_XATTR,
            )
        } < 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    for attr in ["security.selinux", "system.posix_acl_access"] {
        let read = |fd: &File| -> io::Result<Option<Vec<u8>>> {
            let mut buf = vec![0u8; 65536]; // Linux XATTR_SIZE_MAX.
            match rustix::fs::fgetxattr(fd, attr, buf.as_mut_slice()) {
                Ok(n) => {
                    buf.truncate(n);
                    Ok(Some(buf))
                }
                Err(rustix::io::Errno::NODATA | rustix::io::Errno::NOTSUP) => Ok(None),
                Err(e) => Err(e.into()),
            }
        };
        let src = read(original)?;
        if src != read(staged)? {
            match src {
                Some(value) => {
                    rustix::fs::fsetxattr(staged, attr, &value, rustix::fs::XattrFlags::empty())?
                }
                None => rustix::fs::fremovexattr(staged, attr)?,
            }
        }
    }
    // Establish the source label and access ACL before allowing its group
    // or other mode bits on the completed replacement.
    staged.set_permissions(std::fs::Permissions::from_mode(old.mode() & 0o777))
}

#[cfg(not(unix))]
pub(super) fn copy(_original: &File, _staged: &File) -> io::Result<()> {
    Ok(())
}
