"""Install the opt-in same-device media drain experiment in an isolated build."""

import hashlib
import plistlib
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent


def single_store(directory):
    device = subprocess.check_output(["df", "-P", str(directory)], text=True).splitlines()[-1].split()[0]
    info = plistlib.loads(subprocess.check_output(["diskutil", "info", "-plist", device]))
    container = info["APFSContainerReference"]
    inventory = plistlib.loads(subprocess.check_output(["diskutil", "apfs", "list", "-plist", container]))
    (volume,) = inventory["Containers"]
    if volume["ContainerReference"] != container or len(volume["PhysicalStores"]) != 1:
        raise ValueError("coalescing across physical stores is outside this experiment")
    store = volume["PhysicalStores"][0]["DeviceIdentifier"]
    entry = plistlib.loads(subprocess.check_output(["diskutil", "info", "-plist", store]))
    if (
        entry["Internal"] is not True
        or entry["SolidState"] is not True
        or entry["BusProtocol"] != "Apple Fabric"
    ):
        raise ValueError("expected one internal Apple SSD")


def install(work, host, edit, *, measured):
    single_store(work)
    backend = work / "redb-5.0.0/src/tree_store/page_store/file_backend/optimized.rs"
    edit(
        backend,
        "    /// Creates a new backend which stores data to the given file.",
        """    /// Order the lease contents before its publication record on the selected Apple SSD.
    #[cfg(target_os = "macos")]
    pub fn order_file_before_publication(file: &File) -> io::Result<()> {
        use std::os::fd::AsRawFd;
        // The file stays open throughout this no-argument Darwin fcntl call.
        if unsafe { libc::fcntl(file.as_raw_fd(), libc::F_BARRIERFSYNC) } == -1 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    /// Creates a new backend which stores data to the given file.""",
    )
    path = host / "filesystem.rs"
    edit(
        path,
        "mod maintenance;",
        "mod maintenance;\nmod media_group;\npub use media_group::media_group_counts;",
    )
    edit(
        path,
        "    inner: redb::backends::FileBackend,",
        "    inner: redb::backends::FileBackend,\n    sync_file: File,",
    )
    edit(
        path,
        "        let inner = redb::backends::FileBackend::new(file);",
        """
        let sync_file = file.try_clone().map_err(redb::StorageError::Io)?;
        let inner = redb::backends::FileBackend::new(file);""",
    )
    edit(
        path,
        "            inner,\n            locked:",
        "            inner,\n            sync_file,\n            locked:",
    )
    if measured:
        edit(path, "        self.inner.sync_data()?;", "        media_group::sync(&self.sync_file)?;")
        counts = host / "filesystem/io_counts.rs"
        edit(
            counts,
            "pub fn research_ordered_io_counts() -> [u64; 5]",
            "pub fn research_ordered_io_counts() -> [u64; 8]",
        )
        edit(
            counts,
            "    [bytes, writes, syncs, ns, ORDERED.load(Ordering::Relaxed)]",
            """    let [requests, pushes, drains] = super::media_group::media_group_counts();
    [bytes, writes, syncs, ns, ORDERED.load(Ordering::Relaxed), requests, pushes, drains]""",
        )
    else:
        edit(path, "        self.inner.sync_data()\n", "        Ok(media_group::sync(&self.sync_file)?)\n")
    scheduler = host / "filesystem/media_group.rs"
    shutil.copyfile(HERE / "media_group.rs", scheduler)
    if not measured:
        shutil.copyfile(HERE / "media_group_file_tests.rs", scheduler.with_name("media_group_file_tests.rs"))
        with scheduler.open("a") as out:
            out.write('\n#[cfg(test)]\n#[path = "media_group_file_tests.rs"]\nmod file_tests;\n')
    publisher = host / "filesystem/publication.rs"
    control = host / "filesystem/maintenance/attempt.rs"
    edit(publisher, "            file.sync_all()?;", "            super::media_group::sync(file)?;")
    edit(
        control,
        "            lease_probe.sync_all()?;",
        "            crate::filesystem::media_group::order_lease(&lease_probe)?;",
    )
    edit(
        control,
        "            record_file.sync_all()?;",
        "            crate::filesystem::media_group::sync_record(&lease_probe, &record_file)?;",
    )
    return {
        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
        for p in (backend, scheduler, path, publisher, control)
    }
