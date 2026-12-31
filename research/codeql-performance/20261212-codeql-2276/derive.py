#!/usr/bin/env python3
"""Re-derive the 2.27.6 admission identities from the fixed official archive.

The output is a maintenance receipt, not a security-analysis result. The CLI
must already be extracted from the supplied archive. No query is compiled or
replaced. Every extracted file is compared with the authenticated tar member.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import stat
import subprocess
import tarfile


VERSION = "2.27.6"
PACK = "qlpacks/codeql/rust-queries/0.1.48"
ARCHIVE_BYTES = 98_453_434
ARCHIVE_SHA256 = "f414638c092843f32185745676a9f737aa7bfbb47606f7756668e94cdad30896"
NEW_QUERY = "queries/security/CWE-502/UnsafeDeserialization.ql"


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def canonical_sha(value: object) -> str:
    return sha(json.dumps(value, sort_keys=True, separators=(",", ":")).encode())


def encoded(value: object) -> bytes:
    return (json.dumps(value, indent=2, sort_keys=True) + "\n").encode()


def inventory(archive: Path) -> dict:
    assert archive.stat().st_size == ARCHIVE_BYTES
    with archive.open("rb") as source:
        assert hashlib.file_digest(source, "sha256").hexdigest() == ARCHIVE_SHA256
    result = {}
    with subprocess.Popen(["zstd", "--decompress", "--stdout", str(archive)],
                          stdout=subprocess.PIPE) as child:
        with tarfile.open(fileobj=child.stdout, mode="r|") as stream:
            for member in stream:
                name = PurePosixPath(member.name)
                assert name.parts[0] == "codeql" and ".." not in name.parts
                assert not name.is_absolute() and member.name.rstrip("/") == name.as_posix()
                if member.isdir():
                    continue
                assert member.isfile() and len(name.parts) > 1
                relative = PurePosixPath(*name.parts[1:]).as_posix()
                assert relative not in result and len(result) < 7500
                assert 0 <= member.size <= 64 * 1024**2 and member.mode & 0o022 == 0
                source = stream.extractfile(member)
                assert source is not None
                result[relative] = {"bytes": member.size, "mode": member.mode,
                                    "sha256": hashlib.file_digest(source, "sha256").hexdigest()}
        assert child.wait(timeout=30) == 0
    return result


def check_extracted(root: Path, expected: dict) -> None:
    observed = {}
    for parent, directories, names in os.walk(root, followlinks=False):
        assert all(not (Path(parent) / name).is_symlink() for name in directories)
        for name in names:
            path = Path(parent) / name
            info = path.lstat()
            assert stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
            with path.open("rb") as source:
                observed[path.relative_to(root).as_posix()] = {
                    "bytes": info.st_size, "mode": stat.S_IMODE(info.st_mode),
                    "sha256": hashlib.file_digest(source, "sha256").hexdigest()}
    assert observed == expected, "extracted runtime differs from authenticated archive"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--runtime", type=Path, required=True)
    parser.add_argument("--previous-queries", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    root = args.runtime.resolve(strict=True)
    all_files = inventory(args.archive)
    check_extracted(root, all_files)
    command = [str(root / "codeql"), "resolve", "queries",
               str(root / PACK / "codeql-suites/rust-security-extended.qls"), "--format=json"]
    version = subprocess.run([str(root / "codeql"), "version", "--format=json"],
                             capture_output=True, check=True, timeout=60)
    version_value = json.loads(version.stdout)
    assert version_value["version"] == VERSION
    resolution = subprocess.run(command, capture_output=True, check=True, timeout=60)
    resolved = json.loads(resolution.stdout)
    assert len(resolved) == len(set(resolved)) == 40
    pack = {path[len(PACK) + 1:]: entry for path, entry in all_files.items()
            if path.startswith(PACK + "/")}
    runtime = {path: entry for path, entry in all_files.items() if not path.startswith(PACK + "/")}
    queries = {}
    compiled = {}
    for raw in resolved:
        path = Path(raw).resolve(strict=True)
        relative = path.relative_to(root / PACK).as_posix()
        assert path.suffix == ".ql"
        queries[relative] = pack[relative]["sha256"]
        compiled[relative] = pack[str(Path(relative).with_suffix(".qlx"))]["sha256"]
    previous = json.loads(args.previous_queries.read_bytes())
    assert previous["codeql_version"] == "2.27.4" and previous["query_pack"] == "0.1.46"
    assert len(previous["queries"]) == 39
    assert set(queries) - previous["queries"].keys() == {NEW_QUERY}
    assert previous["queries"].keys() <= queries.keys()
    query_manifest = {"codeql_version": VERSION, "query_pack": "0.1.48", "queries": queries}
    identity = {
        "codeql_version": VERSION, "compiled_inventory_sha256": canonical_sha(compiled),
        "kind": "qperiapt.codeql_official_query_plan", "pack_file_count": len(pack),
        "pack_inventory_sha256": canonical_sha(pack),
        "pack_total_bytes": sum(item["bytes"] for item in pack.values()), "query_count": 40,
        "query_manifest_sha256": sha(encoded(query_manifest)), "query_pack": "0.1.48",
        "query_source_sha256": queries["queries/summary/SummaryStats.ql"], "schema": 1,
        "tool_bundle_bytes": ARCHIVE_BYTES, "tool_bundle_sha256": ARCHIVE_SHA256,
    }
    receipt = {
        "schema": 1, "kind": "qperiapt.codeql_upgrade_derivation", "archive_sha256": ARCHIVE_SHA256,
        "archive_bytes": ARCHIVE_BYTES, "cli_version": VERSION, "cli_sha": version_value["sha"],
        "query_count": 40, "previous_query_count": 39, "retained_previous_query_paths": 39,
        "added_query_paths": [NEW_QUERY], "removed_query_paths": [],
        "official_manifest_sha256": sha(encoded(identity)), "launcher_sha256": runtime["codeql"]["sha256"],
        "runtime_inventory_sha256": canonical_sha(runtime), "runtime_file_count": len(runtime),
        "runtime_total_bytes": sum(item["bytes"] for item in runtime.values()),
        "extracted_tree_matches_archive_before_and_after_resolution": True,
        "resolution": ["codeql", "resolve", "queries", PACK + "/codeql-suites/rust-security-extended.qls", "--format=json"],
    }
    check_extracted(root, all_files)
    args.output.mkdir(parents=True, exist_ok=False)
    for name, value in (("derivation.json", receipt), ("pack-inventory.json", pack),
                        ("runtime-inventory.json", runtime), ("compiled-inventory.json", compiled),
                        ("codeql_rust_queries.json", query_manifest), ("codeql_rust_official.json", identity)):
        (args.output / name).write_bytes(encoded(value))
    print(encoded(receipt).decode(), end="")


if __name__ == "__main__":
    main()
