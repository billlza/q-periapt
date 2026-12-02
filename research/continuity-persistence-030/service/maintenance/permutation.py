"""Use the already-locked current Keccak-f[1600] only for the 24-round SHAKE used by ML-DSA."""

import hashlib
import json
import os
import shutil
import tarfile
import tomllib
from pathlib import Path

SHA3 = "77fd7028345d415a4034cf8777cd4f8ab1851274233b45f84e3d955502d93874"
KECCAK = "d8f198d1db720e4940b5a493201d199d9f24f568f8f746bd13706243a2f71598"
OLD_STATE = "18b99c2ea4de0a416761233ef34ab5de211f28b920271299dff87e9238c14811"
OLD_MANIFEST = "df7d885d7804fe8a279a915c6595fd37fed35065b312dc112c6d50a009992509"
SELECTION = "sha3-fips204-permutation"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def install(archive, work, observer_manifest):
    if sha(archive) != SHA3:
        raise ValueError("different original registry SHA-3 archive")
    dest = work / "permutation-source"
    dest.mkdir()
    with tarfile.open(archive) as src:
        names = set()
        for member in src.getmembers():
            relative = Path(member.name)
            if (
                not member.isfile()
                or relative.is_absolute()
                or ".." in relative.parts
                or relative.parts[0] != "sha3-0.10.9"
                or member.name in names
            ):
                raise ValueError("unexpected source archive member")
            names.add(member.name)
            output = dest / relative
            output.parent.mkdir(parents=True, exist_ok=True)
            with src.extractfile(member) as old, output.open("xb") as new:
                shutil.copyfileobj(old, new)
    crate = dest / "sha3-0.10.9"
    state, manifest = crate / "src/state.rs", crate / "Cargo.toml"
    if (sha(state), sha(manifest)) != (OLD_STATE, OLD_MANIFEST):
        raise ValueError("registered source files differ")
    text = state.read_text()
    old = "        keccak::p1600(&mut self.state, self.round_count);"
    if (
        text.count(old) != 2
        or text.count("const DEFAULT_ROUND_COUNT: usize = 24;") != 1
    ):
        raise ValueError("different permutation sites")
    text = text.replace(old, "        self.permute();", 1)
    text = text.replace(
        old,
        """        #[cfg(all(target_arch = "aarch64", target_os = "macos"))]
        if self.round_count == DEFAULT_ROUND_COUNT {
            keccak_current::Keccak::new().with_f1600(|apply| apply(&mut self.state));
            return;
        }
"""
        + old,
    )
    state.write_text(text)
    with manifest.open("a") as f:
        f.write("""
[target.'cfg(all(target_arch = "aarch64", target_os = "macos"))'.dependencies.keccak-current]
package = "keccak"
version = "=0.2.2"
default-features = false
""")
    with observer_manifest.open("a") as f:
        rel = Path(os.path.relpath(crate, observer_manifest.parent)).as_posix()
        f.write(
            f'\n[patch.crates-io.{SELECTION}]\npackage = "sha3"\npath = {json.dumps(rel)}\n'
        )
    return {
        "sha3_archive_sha256": SHA3,
        "current_keccak_archive_sha256": KECCAK,
        "adapted_sha3_state_sha256": sha(state),
        "adapted_sha3_manifest_sha256": sha(manifest),
    }


def check_lock_and_features(original, changed, metadata, work):
    control = tomllib.loads(original.read_text())
    candidate = tomllib.loads(changed.read_text())
    rows = [
        row
        for row in candidate["package"]
        if (row["name"], row["version"]) == ("sha3", "0.10.9")
    ]
    if len(rows) != 1:
        raise ValueError("ambiguous SHA-3 closure")
    (patched,) = rows
    (before,) = [
        row
        for row in control["package"]
        if (row["name"], row["version"]) == ("sha3", "0.10.9")
    ]
    expected = {k: v for k, v in before.items() if k not in ("source", "checksum")}
    expected["dependencies"] = sorted([*before["dependencies"], "keccak 0.2.2"])
    if patched != expected or before["checksum"] != SHA3:
        raise ValueError(("unexpected change in SHA-3 dependencies", patched, expected))
    # After undoing the precise source substitution and the new edge, the entire
    # Cargo lock, including every registry checksum, must match the control.
    patched.clear()
    patched.update(before)
    if control != candidate:
        raise ValueError("an unrelated locked dependency changed")
    (current,) = [
        row
        for row in control["package"]
        if (row["name"], row["version"]) == ("keccak", "0.2.2")
    ]
    if current["checksum"] != KECCAK:
        raise ValueError("different Keccak provider")
    ids = {p["id"]: (p["name"], p["version"]) for p in metadata["packages"]}
    nodes = {ids[n["id"]]: n for n in metadata["resolve"]["nodes"]}
    (package,) = [
        p
        for p in metadata["packages"]
        if (p["name"], p["version"]) == ("sha3", "0.10.9")
    ]
    if (
        package["source"] is not None
        or Path(package["manifest_path"])
        != work / "permutation-source/sha3-0.10.9/Cargo.toml"
        or "zeroize" not in nodes[("sha3", "0.10.9")]["features"]
        or "asm" in nodes[("keccak", "0.1.6")]["features"]
        or ("sha3", "0.10.9")
        not in [ids[d["pkg"]] for d in nodes[("fips204", "0.5.0")]["deps"]]
    ):
        raise ValueError("provider selection or zeroization differs")
    return sha(original)
