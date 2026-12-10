"""Compare released Linux CLI binaries on equivalent Cargo.lock documents.

Usage: python check_published_sbom.py /path/to/qperiapt-0.2.0 /path/to/qperiapt-0.2.1
Both inputs are the bin/qperiapt executables from the x86_64 Linux
policy-maintenance archives. The executable hashes bind the observed releases.
"""
import argparse
import hashlib
import json
import os
import platform
import stat
import subprocess
import tempfile
from functools import partial
from pathlib import Path

NAME = "layout-fixture"
VERSION = "1.0.0"
# Uncompressed bin/qperiapt identities from the published Linux maintenance archives.
RELEASES = {
    "0.2.0": (3223072, "15b93f20068d2e9d213387e702bdd219eb5430c757232cd60d1407ec8992e471"),
    "0.2.1": (3371264, "84eb7cec3620c297a4adc6b941e22062f969e9a04c0a567bcab2055e1088bb14"),
}
FORMATS = {
    "standard": 'version = 4\n\n[[package]]\nname = "layout-fixture"\nversion = "1.0.0"\n',
    "compact": 'version=4\n\n[[package]]\nname="layout-fixture"\nversion="1.0.0"\n',
    "literal_strings": "version = 4\n\n[[package]]\nname = 'layout-fixture'\nversion = '1.0.0'\n",
    "version_before_name": 'version = 4\n\n[[package]]\nversion = "1.0.0"\nname = "layout-fixture"\n',
}
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def run(inputs):
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
        executables = {}
        for (version, (size, checksum)), stream in zip(RELEASES.items(), inputs, strict=True):
            info = os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_size != size:
                raise ValueError(f"expected the published Linux {version} maintenance executable")
            data = stream.read(size + 1)
            if len(data) != size or hashlib.sha256(data).hexdigest() != checksum:
                raise ValueError(f"published Linux {version} binary digest differs")
            exe = work / f"qperiapt-{version}"
            exe.write_bytes(data)
            exe.chmod(0o500)
            executables[version] = exe

        identities = {}
        for version, exe in executables.items():
            name = subprocess.check_output([exe, "--version"], text=True).strip()
            if name != f"qperiapt {version}":
                raise ValueError(f"unexpected release version: {name}")
            identities[version] = {"reported_version": name, "sha256": digest(exe)}
        result = {"machine": platform.machine(), "system": platform.system(),
                  "cargo": subprocess.check_output(["cargo", "--version"], text=True).strip(),
                  "binaries": identities, "cases": []}
        (work / "src").mkdir()
        (work / "src/lib.rs").touch()
        (work / "Cargo.toml").write_text('[package]\nname="layout-fixture"\nversion="1.0.0"\nedition="2021"\n')
        lock = work / "Cargo.lock"
        for label, contents in FORMATS.items():
            lock.write_text(contents)
            before = digest(lock)
            metadata = subprocess.check_output(["cargo", "metadata", "--locked", "--offline", "--format-version", "1"], cwd=work, text=True)
            packages = [[p["name"], p["version"]] for p in json.loads(metadata)["packages"]]
            if packages != [[NAME, VERSION]] or before != digest(lock):
                raise ValueError(f"Cargo changed the input or inventory: {label}")
            row = {"layout": label, "lock_sha256": before, "cargo_inventory": packages, "cli": {}}
            for version, exe in executables.items():
                r = subprocess.run([exe, "sbom", "--lock", str(lock)], cwd=work, capture_output=True, text=True)
                report = json.loads(r.stdout) if r.returncode == 0 else {}
                inventory = [[c.get("name"), c.get("version")] for c in report.get("components", [])]
                row["cli"][version] = {"exit": r.returncode, "inventory": inventory, "agrees_with_cargo": r.returncode == 0 and inventory == packages}
            result["cases"].append(row)
    return result

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    binary = partial(open, mode="rb", opener=lambda path, flags: os.open(path, flags | os.O_NONBLOCK))
    parser.add_argument("v020", type=binary)
    parser.add_argument("v021", type=binary)
    inputs = parser.parse_args()
    with inputs.v020, inputs.v021:
        print(json.dumps(run((inputs.v020, inputs.v021)), indent=2))
