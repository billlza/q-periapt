"""Build the explicit Apple storage experiment from the locked redb distribution."""

import hashlib
import os
import plistlib
import subprocess
import sys
import tarfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
REDB_SHA256 = "11175cc688ba1b9d3cec4fe582fd82cb97e2a82e28ccc8101b7b8030a8003280"


def patch_bytes():
    """Restore unified diff's one-space marker for empty context in the captured build input."""
    lines = (HERE / "ordered-redb.patch").read_bytes().splitlines(keepends=True)
    return b"".join(b" \n" if line == b"\n" else line for line in lines)


def check_volume(directory):
    if sys.platform != "darwin":
        raise ValueError("the ordered-storage experiment requires macOS")
    device = subprocess.check_output(["df", "-P", str(directory)], text=True).splitlines()[-1].split()[0]
    info = plistlib.loads(subprocess.check_output(["diskutil", "info", "-plist", device]))
    if not (
        info["FilesystemType"] == "apfs"
        and info["Internal"] is True
        and info["SolidState"] is True
        and info["BusProtocol"] == "Apple Fabric"
    ):
        raise ValueError("the registered storage experiment requires the internal Apple SSD and local APFS")


def lock_bytes(original):
    fields = (
        'name = "redb"\nversion = "5.0.0"\n',
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n',
        f'checksum = "{REDB_SHA256}"\n',
    )
    before = "".join(fields).encode()
    if original.count(before) != 1:
        raise ValueError("unexpected locked redb source")
    return original.replace(before, fields[0].encode())


def prepare(work, manifest, lock, patch):
    check_volume(work)
    cargo = Path(os.environ.get("CARGO_HOME", Path.home() / ".cargo"))
    for archive in sorted((cargo / "registry/cache").glob("*/redb-5.0.0.crate")):
        if hashlib.sha256(archive.read_bytes()).hexdigest() == REDB_SHA256:
            break
    else:
        raise ValueError("the digest-pinned upstream redb-5.0.0.crate is required in the Cargo cache")
    with tarfile.open(archive) as src:
        src.extractall(work, filter="data")
    captured_patch = work / "ordered-redb.patch"
    captured_patch.write_bytes(patch_bytes())
    patch(work / "redb-5.0.0", captured_patch)
    body = manifest.read_text()
    section = "[patch.crates-io]\n"
    relative = os.path.relpath(work / "redb-5.0.0", manifest.parent)
    assignment = f'redb = {{ path = "{relative}" }}\n'
    if section not in body:
        body += "\n" + section
    if body.count(section) != 1:
        raise ValueError("unexpected Cargo patch section")
    manifest.write_text(body.replace(section, section + assignment))
    lock.write_bytes(lock_bytes(lock.read_bytes()))


def forward_bounded(host, edit):
    # This is the backend installed by open_locked_database. Preserve its
    # before/after fault hooks for ordering barriers as well as full syncs.
    path = host / "filesystem.rs"
    body = path.read_text().split("impl redb::StorageBackend for BoundedBackend {", 1)[1]
    start = body.index("    fn sync_data(&self)")
    method = body[start : body.index("    fn try_lock_range(", start)]
    if method.count("self.0.sync_data()?") != 1 or method.count("at_database_sync(") != 2:
        raise ValueError("unexpected bounded backend synchronization path")
    edit(path, method, method + method.replace("sync_data", "order_before_primary"))


def instrument(host, observers, edit):
    forward_bounded(host, edit)
    counts = host / "filesystem/io_counts.rs"
    with counts.open("a") as out:
        out.write("""
static ORDERED: AtomicU64 = AtomicU64::new(0);
pub(super) fn ordered(duration: std::time::Duration) {
    synced(duration);
    ORDERED.fetch_add(1, Ordering::Relaxed);
}
/// Completed file operations and the subset of syncs used to order the commit selector.
pub fn research_ordered_io_counts() -> [u64; 5] {
    let [bytes, writes, syncs, ns] = research_io_counts();
    [bytes, writes, syncs, ns, ORDERED.load(Ordering::Relaxed)]
}
""")
    edit(
        host / "filesystem.rs",
        "pub use io_counts::research_io_counts;",
        "pub use io_counts::{research_io_counts, research_ordered_io_counts};",
    )
    edit(
        host / "filesystem.rs",
        "    fn sync_data(&self) -> Result<(), redb::BackendError> {\n        let start = std::time::Instant::now();",
        """    fn order_before_primary(&self) -> Result<(), redb::BackendError> {
        let start = std::time::Instant::now();
        self.inner.order_before_primary()?;
        io_counts::ordered(start.elapsed());
        Ok(())
    }
    fn sync_data(&self) -> Result<(), redb::BackendError> {
        let start = std::time::Instant::now();""",
    )
    for path in observers:
        src = path.read_text()
        name = "q_periapt_host_store::filesystem::research_io_counts()"
        if src.count(name) != 2:
            raise ValueError("missing timed counter boundaries")
        path.write_text(src.replace(name, name.replace("research_io_counts", "research_ordered_io_counts")))


def recovery_backend(engine, host, edit):
    """Forward both kinds of sync through the original before/after fault injector."""
    forward_bounded(host, edit)
    edit(
        host / "filesystem.rs",
        "    fn sync_data(&self) -> Result<(), redb::BackendError> {\n        self.inner.sync_data()",
        """    fn order_before_primary(&self) -> Result<(), redb::BackendError> {
        self.inner.order_before_primary()
    }
    fn sync_data(&self) -> Result<(), redb::BackendError> {
        self.inner.sync_data()""",
    )
    fixture = engine / "src/durable/tests.rs"
    edit(
        fixture,
        "    fn sync_data(&self) -> Result<(), redb::BackendError> {\n        let ordinal = self.count",
        """    fn sync_data(&self) -> Result<(), redb::BackendError> {
        self.inject_around(|| self.inner.sync_data())
    }
    fn order_before_primary(&self) -> Result<(), redb::BackendError> {
        self.inject_around(|| self.inner.order_before_primary())
    }
}
impl FaultBackend {
    fn inject_around(&self, sync: impl FnOnce() -> Result<(), redb::BackendError>) -> Result<(), redb::BackendError> {
        let ordinal = self.count""",
    )
    edit(
        fixture, "        self.inner.sync_data()?;\n        if last {", "        sync()?;\n        if last {"
    )
