// SPDX-License-Identifier: Apache-2.0 OR MIT
//! Cold capability discovery. Only an exact, single physical store can share a flush.
use plist::{Dictionary, Value};
use std::ffi::OsStr;
use std::fs::{self, File};
use std::io::{self, Cursor, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

const MAX_PLIST: usize = 128 * 1024;
const PROBE_TIMEOUT: Duration = Duration::from_secs(2);

fn os_string(bytes: &[std::ffi::c_char]) -> Option<PathBuf> {
    let end = bytes.iter().position(|b| *b == 0)?;
    let bytes: Vec<u8> = bytes.get(..end)?.iter().map(|b| *b as u8).collect();
    Some(PathBuf::from(OsStr::from_bytes(&bytes)))
}

pub(super) struct Mount {
    pub(super) device: u64,
    _directory: File,
    node: PathBuf,
}

impl Mount {
    pub(super) fn from_file(file: &File) -> io::Result<Option<Self>> {
        let stat = rustix::fs::fstatfs(file)?;
        let kind = os_string(&stat.f_fstypename);
        if kind.as_deref() != Some(Path::new("apfs")) || stat.f_flags & libc::MNT_LOCAL as u32 == 0
        {
            return Ok(None);
        }
        let Some(node) = os_string(&stat.f_mntfromname) else {
            return Ok(None);
        };
        let Some(path) = os_string(&stat.f_mntonname) else {
            return Ok(None);
        };
        if node.parent() != Some(Path::new("/dev")) || !path.is_absolute() {
            return Ok(None);
        }
        let device = file.metadata()?.dev();
        let node_id = fs::metadata(&node)?;
        if !node_id.file_type().is_block_device() || node_id.rdev() != device {
            return Ok(None);
        }
        let directory = File::open(path)?;
        let identity = directory.metadata()?;
        if !identity.is_dir() || identity.dev() != device {
            return Ok(None);
        }
        Ok(Some(Self {
            device,
            _directory: directory,
            node,
        }))
    }

    pub(super) fn supported(&self) -> bool {
        let Some(volume) = disk_info(&self.node) else {
            return false;
        };
        let Some(store) = single_physical_store(&volume, &self.node) else {
            return false;
        };
        let Some(physical) = disk_info(&Path::new("/dev").join(store)) else {
            return false;
        };
        text(&physical, "DeviceIdentifier") == Some(store)
            && apple_ssd(&physical)
            && boolean(&physical, "Removable") == Some(false)
            && boolean(&physical, "Ejectable") == Some(false)
    }
}

fn text<'a>(dict: &'a Dictionary, key: &str) -> Option<&'a str> {
    dict.get(key)?.as_string()
}
fn boolean(dict: &Dictionary, key: &str) -> Option<bool> {
    dict.get(key)?.as_boolean()
}
fn apple_ssd(dict: &Dictionary) -> bool {
    boolean(dict, "Internal") == Some(true)
        && boolean(dict, "SolidState") == Some(true)
        && text(dict, "BusProtocol") == Some("Apple Fabric")
}

fn single_physical_store<'a>(volume: &'a Dictionary, node: &Path) -> Option<&'a str> {
    if text(volume, "FilesystemType") != Some("apfs")
        || text(volume, "DeviceNode").map(Path::new) != Some(node)
        || !apple_ssd(volume)
    {
        return None;
    }
    let [physical] = volume.get("APFSPhysicalStores")?.as_array()?.as_slice() else {
        return None;
    };
    let store = text(physical.as_dictionary()?, "APFSPhysicalStore")?;
    let (whole, slice) = store.strip_prefix("disk")?.split_once('s')?;
    let digits = |v: &str| !v.is_empty() && v.bytes().all(|x| x.is_ascii_digit());
    (digits(whole) && digits(slice)).then_some(store)
}

// diskutil supplies APFS physical store membership. Its stdout is bounded even if
// the system utility stalls. All durability calls use the already-open descriptor.
fn disk_info(node: &Path) -> Option<Dictionary> {
    let mut child = Command::new("/usr/sbin/diskutil")
        .args([OsStr::new("info"), OsStr::new("-plist"), node.as_os_str()])
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let result = (|| {
        let mut out = child.stdout.take()?;
        let flags = rustix::fs::fcntl_getfl(&out).ok()?;
        rustix::fs::fcntl_setfl(&out, flags | rustix::fs::OFlags::NONBLOCK).ok()?;
        let deadline = Instant::now() + PROBE_TIMEOUT;
        let mut bytes = Vec::new();
        let mut chunk = [0; 8192];
        loop {
            if Instant::now() >= deadline {
                return None;
            }
            match out.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) if n <= MAX_PLIST - bytes.len() => bytes.extend_from_slice(chunk.get(..n)?),
                Ok(_) => return None,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(3))
                }
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => return None,
            }
        }
        loop {
            if let Some(status) = child.try_wait().ok()? {
                return status
                    .success()
                    .then(|| {
                        Value::from_reader(Cursor::new(bytes))
                            .ok()?
                            .into_dictionary()
                    })
                    .flatten();
            }
            if Instant::now() >= deadline {
                return None;
            }
            std::thread::sleep(Duration::from_millis(3));
        }
    })();
    // Reap every unsuccessful or timed-out probe. Failure to establish a storage
    // capability always selects the original, per-file durability operation.
    if result.is_none() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn incomplete_virtual_and_multi_store_volumes_cannot_share_a_media_completion() {
        let mut v = Dictionary::new();
        v.insert("FilesystemType".into(), "apfs".into());
        v.insert("Internal".into(), true.into());
        v.insert("SolidState".into(), true.into());
        v.insert("BusProtocol".into(), "Apple Fabric".into());
        let node = Path::new("/dev/disk3s1");
        v.insert("DeviceNode".into(), "/dev/disk3s1".into());
        let store = |id: &str| {
            let mut p = Dictionary::new();
            p.insert("APFSPhysicalStore".into(), id.into());
            Value::Dictionary(p)
        };
        assert!(single_physical_store(&v, node).is_none());
        v.insert(
            "APFSPhysicalStores".into(),
            Value::Array(vec![store("disk0s2"), store("disk1s2")]),
        );
        assert!(single_physical_store(&v, node).is_none());
        v.insert(
            "APFSPhysicalStores".into(),
            Value::Array(vec![store("disk0s2")]),
        );
        assert_eq!(single_physical_store(&v, node), Some("disk0s2"));
        assert!(single_physical_store(&v, Path::new("/dev/disk4s1")).is_none());
        v.insert("BusProtocol".into(), "Disk Image".into());
        assert!(single_physical_store(&v, node).is_none());
    }
}
