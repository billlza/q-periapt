"""Reopen an original hosted independent-peer archive against its selected Git checkout."""
import argparse
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import stat
from zipfile import ZipFile

import continuity_independent_composition as composition
import continuity_independent_python as peer
import continuity_independent_python_run as runner
from continuity_release_manifest import relative_path
from evidence_io import parse_strict_json_bytes
from git_provenance import git_commit, run_git_bytes, run_git_text

PEER_PATH = PurePosixPath("research/continuity-openssl-peer")
COUNTERPART = "q-periapt-independent-peer-counterpart"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def absolute(value):
    peer.require(isinstance(value, str), "recorded host path is missing")
    path = PurePosixPath(value)
    peer.require(path.is_absolute() and path.as_posix() == value and ".." not in path.parts,
                 "recorded host path must be canonical and absolute")
    return path


def cargo_member(metadata, name, manifest):
    members = metadata["workspace_members"]
    matched = [p for p in metadata["packages"] if p["id"] in members and p["name"] == name]
    peer.require(len(matched) == 1 and matched[0]["manifest_path"] == str(manifest),
                 "recorded Cargo workspace member differs: " + name)


def python_root(record, phase, commit, native, sdk_digest):
    """Derive both build and runtime roots from the records of their actual producers."""
    metadata = record("metadata.json")
    cargo = absolute(metadata["workspace_root"])
    cargo_member(metadata, COUNTERPART, cargo / "Cargo.toml")
    if sdk_digest is None:
        peer.require(cargo.parts[-3:] == (*PEER_PATH.parts, "native"), "source counterpart layout differs")
        checkout_peer = cargo.parent
    else:
        build = record("installed/INSTALLED_COUNTERPART.json")
        peer.require(build["kind"] == "qperiapt.independent_installed_counterpart"
                     and build["completed"] is True and build["sources_unchanged"] is True
                     and "failure" not in build and build["source_commit"] == build["sdk_base_commit"] == commit
                     and build["sdk_report_sha256"] == sdk_digest and build["native_sha256"] == native,
                     "installed counterpart does not match the selected SDK, source and binary")
        location = absolute(record("installed/LOCATION.json")["path"])
        peer.require(cargo == location / "counterpart" and record("installed/consumer-metadata.stdout") == metadata,
                     "installed Cargo counterpart workspace differs")
        checkout = record("installed/workspace-metadata.stdout")
        root = absolute(checkout["workspace_root"])
        cargo_member(checkout, "q-periapt-sdk", root / "crates/q-periapt-sdk/Cargo.toml")
        for name, expected in (("consumer", cargo), ("workspace", root)):
            command = record(f"installed/{name}-metadata.json")
            peer.require(command["returncode"] == 0 and absolute(command["cwd"]) == expected,
                         "recorded Cargo metadata command differs: " + name)
        checkout_peer = root / PEER_PATH
    if phase == "source":
        return checkout_peer
    peer.require(phase == "installed", "independent phase differs")
    installed = absolute(record("python-installed/LOCATION.json")["path"]) / PEER_PATH
    provenance = record("python-installed/PROVENANCE.json")
    peer.require(absolute(provenance["package_root"]) == installed / runner.PACKAGE,
                 "installed Python package provenance differs")
    return installed


def original_records(names, prefix):
    chosen = set()
    for name in names:
        relative = name.removeprefix(prefix)
        if (name.startswith(prefix) and relative.count("/") <= 1 and name.endswith(("RESULT.json", "REPORT.json"))
                or "/" not in name and name.endswith((".txt", ".json", ".stdout", ".stderr"))
                or name.startswith("directory-cli-public/")
                or prefix and name.startswith(prefix) and "/" not in relative
                and name.endswith((".json", ".stdout", ".stderr", ".txt"))):
            chosen.add(name)
    return sorted(chosen)


def verify_archive(z, artifact, source, phase, sdk_digest):
    infos = z.infolist()
    total = sum(i.file_size for i in infos)
    peer.require(len(infos) <= 120000 and total <= 768 * 1024**2, "independent archive exceeds its bound")
    names = set()
    for i in infos:
        name = relative_path(i.filename)
        peer.require(name not in names and not i.is_dir() and stat.S_IFMT(i.external_attr >> 16) in (0, stat.S_IFREG)
                     and i.file_size <= 32 * 1024**2, "duplicate, non-file or oversized archive member")
        names.add(name)
    peer.require(z.testzip() is None, "archive member CRC differs")
    peer.require(z.read("source-head.txt").decode().strip() == source["commit"]
                 and z.read("qualification-phase.txt").decode().strip() == phase, "archive source or phase differs")

    def record(name):
        return parse_strict_json_bytes(z.read(name), label=name)

    native = digest(z.read("counterpart"))
    remote = python_root(record, phase, source["commit"], native, sdk_digest)
    prefix = "python-installed/" if phase == "installed" else ""
    binaries = {"policy-proof/RESULT.json": "policy-renewal-fixture", "account-state/RESULT.json": "account-authority-fixture"}
    records, maps, commands = [], 0, 0

    @lru_cache(maxsize=2048)
    def source_digest(name):
        path = name if name.startswith(("research/", "artifact/")) else str(PEER_PATH / name)
        return digest(run_git_bytes(runner.ROOT, ["show", f"{source['commit']}:{path}"]))

    for name in original_records(names, prefix):
        data = z.read(name)
        peer.require(len(data) <= 16 * 1024**2, "selected record exceeds its bound")
        records.append({"path": name, "bytes": len(data), "sha256": digest(data)})
        if not name.endswith(".json"):
            continue
        value = parse_strict_json_bytes(data, label=name)
        if not isinstance(value, dict):
            continue
        if name.endswith(("RESULT.json", "REPORT.json")):
            peer.require("failure" not in value, "failed independent record: " + name)
            if "native_sha256" in value:
                expected = digest(z.read(binaries[name])) if name in binaries else native
                peer.require(value["native_sha256"] == expected, "native counterpart differs: " + name)
            for field in ("source_files", "source_sha256"):
                mapping = value.get(field)
                if isinstance(mapping, dict):
                    for path, expected in mapping.items():
                        rel = str(absolute(path).relative_to(remote)) if PurePosixPath(path).is_absolute() else path
                        peer.require(source_digest(relative_path(rel)) == expected, "source member differs: " + path)
                    maps += 1
        if prefix and name.startswith(prefix) and "/" not in name[len(prefix):] and set(value) == {"argv", "cwd", "exit"}:
            peer.require(value["exit"] == 0 and z.read(name.removesuffix(".json") + ".stderr") == b"",
                         "installed command failed: " + name)
            commands += 1
    registration = record(prefix + "registration/RESULT.json")
    expected = {p.relative_to(runner.SOURCE).as_posix(): runner.snapshot(p).sha256 for p in runner.runtime_files()}
    peer.require(registration["source_files"] == expected and registration["native_sha256"] == native,
                 "registration source or counterpart differs")
    peer.require(registration["local"] == {"workers": 42, "native_commands": 15, "process_kills": 10}
                 and registration["witness"] == {"workers": 50, "native_commands": 210, "process_kills": 11},
                 "registration workload differs")
    for folder, verify in (("local_policy_checks", peer.verify_local_policy_profiles),
                           ("local_policy_boundary_checks", peer.verify_local_policy_boundary),
                           ("witness_policy_checks", peer.verify_witness_policy_profiles),
                           ("witness_policy_boundary_checks", peer.verify_witness_policy_boundary),
                           ("policy-composition", composition.verify_composition),
                           ("policy-composition-capacity", composition.verify_capacity)):
        if not prefix:
            folder = folder.removesuffix("_checks").replace("_", "-")
        verify(record(prefix + folder + "/RESULT.json"))
    if prefix:
        wheel = z.read(prefix + runner.WHEEL)
        install = record(prefix + "PYTHON_INSTALLATION.json")
        peer.require(install["completed"] is True and install["sources_unchanged"] is True and "failure" not in install
                     and install["source_commit"] == source["commit"] and install["native_sha256"] == native
                     and install["source_inputs"] == runner.source_inputs(source["commit"])
                     and install["wheel_sha256"] == digest(wheel), "installed Python release inputs differ")
        modules = {p.name: runner.snapshot(p).data for p in (runner.SOURCE / runner.PACKAGE).glob("*.py")}
        peer.inspect_wheel(wheel, modules, {n: runner.snapshot(runner.SOURCE / n).data for n in ("LICENSE-APACHE", "LICENSE-MIT")},
                           runner.snapshot(runner.SOURCE / "README.md").data)
        peer.require(install["modules"] == {n: digest(b) for n, b in modules.items()}, "installed module inventory differs")
        p = record(prefix + "PROVENANCE.json")
        peer.require(p["isolated"] == p["no_site"] == p["dont_write_bytecode"] == 1 and p["cryptography"] == peer.REFERENCE_CRYPTOGRAPHY_VERSION
                     and p["python"].startswith("3.14.7 ") and commands > 20, "installed runtime provenance differs")
    return {"schema_version": 1, "kind": "qperiapt.independent_execution_archive_readback",
            "source": source, "completed": True, "artifact": artifact, "phase": phase,
            "archive_members": len(infos), "uncompressed_bytes": total, "native_sha256": native,
            "source_maps_verified": maps, "installed_commands_verified": commands,
            "selected_original_records": records, "runtime_reexecuted": False,
            "scope": "Original hosted archive, source, executable and execution records. The installed phase includes the wheel and module inventory."}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", required=True, type=Path)
    parser.add_argument("--artifact-metadata", required=True, type=Path, help="original GitHub artifact object")
    parser.add_argument("--source-commit", required=True)
    parser.add_argument("--sdk-report-sha256", help="required for a counterpart built from an installed SDK")
    args = parser.parse_args()
    peer.require(git_commit(runner.ROOT) == args.source_commit, "checkout differs from the selected source")
    # Hash lookups below use working files. Require the selected tracked inputs to be clean.
    peer.require(not run_git_text(runner.ROOT, ["status", "--porcelain", "--untracked-files=no"]),
                 "selected checkout has tracked changes")
    source = {"commit": args.source_commit, "tree": run_git_text(runner.ROOT, ["rev-parse", "HEAD^{tree}"])}
    meta = parse_strict_json_bytes(runner.snapshot(args.artifact_metadata).data, label="artifact metadata")
    match = re.fullmatch(r"independent-bootstrap-(?:ubuntu-24\.04|macos-15)-(source|installed)", meta["name"])
    peer.require(match is not None and type(meta["id"]) is int and meta["id"] > 0 and meta["expired"] is False,
                 "independent artifact identity differs")
    run = meta["workflow_run"]
    peer.require(run["head_sha"] == args.source_commit and run["head_repository_id"] == run["repository_id"]
                 and type(run["id"]) is int and run["id"] > 0, "artifact run source differs")
    if args.sdk_report_sha256 is not None:
        peer.require(re.fullmatch(r"[0-9a-f]{64}", args.sdk_report_sha256) is not None, "invalid SDK digest")
    with args.archive.open("rb") as file:
        st = os.fstat(file.fileno())
        peer.require(stat.S_ISREG(st.st_mode) and st.st_size == meta["size_in_bytes"]
                     and 0 < st.st_size <= 768 * 1024**2, "archive file size differs")
        peer.require("sha256:" + hashlib.file_digest(file, "sha256").hexdigest() == meta["digest"], "archive digest differs")
        file.seek(0)
        with ZipFile(file) as archive:
            result = verify_archive(archive, meta, source, match[1], args.sdk_report_sha256)
        after = os.fstat(file.fileno())
        peer.require((st.st_size, st.st_mtime_ns, st.st_ctime_ns) == (after.st_size, after.st_mtime_ns, after.st_ctime_ns),
                     "archive changed during readback")
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
