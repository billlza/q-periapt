"""Compare released Linux CLI binaries on equivalent Cargo.lock documents.

Usage: python check_published_sbom.py /path/to/qperiapt-0.2.0 /path/to/qperiapt-0.2.1
Both inputs are the bin/qperiapt executables from the x86_64 Linux
policy-maintenance archives. The executable hashes bind the observed releases.
"""
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
from pathlib import Path

NAME = "layout-fixture"
VERSION = "1.0.0"
FORMATS = {
    "standard": 'version = 4\n\n[[package]]\nname = "layout-fixture"\nversion = "1.0.0"\n',
    "compact": 'version=4\n\n[[package]]\nname="layout-fixture"\nversion="1.0.0"\n',
    "literal_strings": "version = 4\n\n[[package]]\nname = 'layout-fixture'\nversion = '1.0.0'\n",
    "version_before_name": 'version = 4\n\n[[package]]\nversion = "1.0.0"\nname = "layout-fixture"\n',
}
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def run(executables):
    if len(executables) != 2:
        raise ValueError("supply the 0.2.0 and 0.2.1 maintenance executables")
    identities = {}
    for version, exe in zip(("0.2.0", "0.2.1"), executables):
        name = subprocess.check_output([exe, "--version"], text=True).strip()
        if name.split()[-1] != version:
            raise ValueError(f"unexpected release version: {name}")
        identities[version] = {"reported_version": name, "sha256": digest(exe)}
    result = {"machine": platform.machine(), "system": platform.system(),
              "cargo": subprocess.check_output(["cargo", "--version"], text=True).strip(),
              "binaries": identities, "cases": []}
    with tempfile.TemporaryDirectory() as temp:
        work = Path(temp)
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
            for version, exe in zip(identities, executables):
                r = subprocess.run([exe, "sbom", "--lock", str(lock)], cwd=work, capture_output=True, text=True)
                report = json.loads(r.stdout) if r.returncode == 0 else {}
                inventory = [[c.get("name"), c.get("version")] for c in report.get("components", [])]
                row["cli"][version] = {"exit": r.returncode, "inventory": inventory, "agrees_with_cargo": r.returncode == 0 and inventory == packages}
            result["cases"].append(row)
    return result

if __name__ == "__main__":
    print(json.dumps(run([Path(p).resolve() for p in sys.argv[1:]]), indent=2))
