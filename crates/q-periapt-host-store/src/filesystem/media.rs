// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Darwin durability with descriptor-bound membership in a verified APFS volume.
pub(in crate::filesystem) mod commit;
mod drains;
mod probe;

use drains::{Drains, FullSync};
use probe::Mount;
use std::fs::File;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::sync::{Arc, Mutex, OnceLock, Weak};

/// Mount state shared by files using the same macOS media completion.
pub struct MediaVolume {
    // Pin the mount identity for exactly as long as callers can join this group.
    mount: Mount,
    eligible: OnceLock<bool>,
    drains: Drains,
}
impl MediaVolume {
    /// Keep the verified mount and its capability check alive across file opens.
    /// Volumes that require independent file completions return `None`.
    /// The caller's file and its database lock retain their own lifetimes.
    pub fn retain_for(file: &File) -> io::Result<Option<Arc<Self>>> {
        Ok(FileSync::for_file(file)?.group().cloned())
    }
}

static VOLUMES: Mutex<Vec<Weak<MediaVolume>>> = Mutex::new(Vec::new());
const MAX_ACTIVE_VOLUMES: usize = 16;

/// Keep an open database's verified volume live while its backend is in use.
#[derive(Clone)]
pub(super) struct FileSync(Option<Arc<MediaVolume>>);
impl std::fmt::Debug for FileSync {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FileSync")
            .field("shared", &self.0.as_ref().and_then(|v| v.eligible.get()))
            .finish()
    }
}
impl FileSync {
    pub(super) fn for_file(file: &File) -> io::Result<Self> {
        let device = file.metadata()?.dev();
        let lookup = |v: &Vec<Weak<MediaVolume>>| {
            v.iter()
                .filter_map(Weak::upgrade)
                .find(|g| g.mount.device == device)
        };
        let lock = || {
            VOLUMES
                .lock()
                .map_err(|_| io::Error::other("volume registry lock failed"))
        };
        if let Some(group) = lookup(&*lock()?) {
            return Ok(Self(Some(group)));
        }
        // A missing capability or rejected topology may use an independent full
        // sync. A failed flush is always returned to its caller.
        let mount = match Mount::from_file(file) {
            Ok(Some(mount)) => mount,
            Ok(None) | Err(_) => return Ok(Self(None)),
        };
        let mut list = lock()?;
        if let Some(group) = lookup(&list) {
            return Ok(Self(Some(group)));
        }
        list.retain(|entry| entry.strong_count() > 0);
        if list.len() >= MAX_ACTIVE_VOLUMES {
            return Ok(Self(None));
        }
        let group = Arc::new(MediaVolume {
            mount,
            eligible: OnceLock::new(),
            drains: Drains::default(),
        });
        list.push(Arc::downgrade(&group));
        Ok(Self(Some(group)))
    }
    fn group(&self) -> Option<&Arc<MediaVolume>> {
        self.0
            .as_ref()
            .filter(|v| *v.eligible.get_or_init(|| v.mount.supported()))
    }
    pub(super) fn is_shared(&self) -> bool {
        self.group().is_some()
    }
    fn matches(&self, file: &File) -> io::Result<bool> {
        match self.group() {
            Some(g) => Ok(file.metadata()?.dev() == g.mount.device),
            None => Ok(false),
        }
    }
    pub(super) fn sync(&self, file: &File) -> io::Result<()> {
        self.finish(file, FullSync::Shared)
    }
    /// A completed file can use the bounded independent slot while the shared flush is busy.
    pub(super) fn sync_ready_file(&self, file: &File) -> io::Result<()> {
        self.finish(file, FullSync::ReadyFile)
    }
    fn finish(&self, file: &File, kind: FullSync) -> io::Result<()> {
        if let Some(g) = self.group() {
            if file.metadata()?.dev() == g.mount.device {
                g.drains.sync(
                    kind,
                    || rustix::fs::fsync(file),
                    || rustix::fs::fcntl_fullfsync(file),
                )?;
                return Ok(());
            }
        }
        file.sync_all()
    }
    pub(super) fn order(&self, file: &File) -> io::Result<()> {
        if self.matches(file)? {
            barrier(file)
        } else {
            file.sync_all()
        }
    }
    #[cfg(test)]
    pub(in crate::filesystem) fn pause_shared_full(
        &self,
        file: &File,
        pause: impl FnOnce(),
    ) -> io::Result<()> {
        let group = self
            .group()
            .ok_or_else(|| io::Error::other("verified test volume required"))?;
        assert_eq!(file.metadata()?.dev(), group.mount.device);
        group.drains.sync(
            FullSync::Shared,
            || rustix::fs::fsync(file),
            || {
                pause();
                rustix::fs::fcntl_fullfsync(file)
            },
        )?;
        Ok(())
    }
    pub(super) fn sync_record(&self, lease: &File, record: &File) -> io::Result<()> {
        if self.matches(lease)? && !self.matches(record)? {
            rustix::fs::fcntl_fullfsync(lease)?;
        }
        self.sync(record)
    }
}
#[allow(unsafe_code)]
fn barrier(file: &File) -> io::Result<()> {
    use std::os::fd::AsRawFd;
    // Darwin's F_BARRIERFSYNC takes no third argument. The borrowed file
    // descriptor remains live until the call returns.
    if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_BARRIERFSYNC) } == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
