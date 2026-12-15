#!/usr/bin/env python3
"""Move the Linux SDK's Maven module cache between jobs in one CI run."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import stat

from android_agp_build import collector_gradle_home
from android_agp_consumer import TEMPLATE_FILES
from android_agp_consumer_contract import COMMIT, SHA256, SDK_AGP_VERSION, SDK_GRADLE_VERSION
from deterministic_archive import ArchiveLimits, create_zip, extract_zip
from evidence_io import fresh_output_directory, read_regular_snapshot

ROOT = Path(__file__).resolve().parent.parent
ARCHIVE = "android-sdk-021-modules.zip"
ROOT_NAME = "android-sdk-021-modules"
MTIME = 946684800
MIB = 1024 ** 2
# This separate profile transports the entire Android plugin dependency graph.
LIMITS = ArchiveLimits(maximum_archive_bytes=512 * MIB, maximum_member_count=16384,
                       maximum_member_bytes=128 * MIB, maximum_total_bytes=512 * MIB)
INPUTS = (*TEMPLATE_FILES, "bindings/android/publish/build.gradle.kts",
          "bindings/android/publish/settings.gradle.kts")


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def cache_path() -> Path:
    require(not os.environ.get("GRADLE_RO_DEP_CACHE"), "unexpected shared Gradle cache")
    home = collector_gradle_home()
    cache = home / "caches/modules-2"
    require(cache.resolve() == cache, "Gradle dependency path must be canonical")
    require(not any(os.path.lexists(home / leaf) for leaf in
                    ("init.gradle", "init.gradle.kts", "gradle.properties"))
            and not ((home / "init.d").is_symlink() or
                     ((home / "init.d").exists() and any((home / "init.d").iterdir()))),
            "global Gradle initialization is not permitted")
    return cache


def jdk_release_sha256() -> str:
    # Pin the installation selected by setup-java. Never follow a directory
    # from JAVA_HOME to discover the release file. The snapshot reader walks
    # the selected path descriptor by descriptor, refusing links throughout.
    selected = os.environ["SETUP_JAVA_HOME"]
    java = Path(selected)
    require(os.environ["JAVA_HOME"] == selected and java.is_absolute() and java != java.parent
            and ".." not in java.parts and str(java) == selected, "JDK home differs from setup-java")

    def check_release(metadata: os.stat_result) -> None:
        require(metadata.st_nlink == 1 and metadata.st_size > 0, "invalid JDK release metadata")

    return read_regular_snapshot(java / "release", maximum=MIB, label="JDK release metadata",
                                 validate_metadata=check_release).sha256


def identity() -> dict:
    commit, run_id = os.environ["GITHUB_SHA"], os.environ["GITHUB_RUN_ID"]
    aar, manifest = os.environ["EXPECTED_AAR_SHA256"], os.environ["EXPECTED_MANIFEST_SHA256"]
    require(COMMIT.fullmatch(commit) and re.fullmatch(r"[1-9][0-9]*", run_id)
            and SHA256.fullmatch(aar) and SHA256.fullmatch(manifest), "invalid Android seed identity")
    return {"schema": 1, "run_id": run_id, "source_commit": commit,
            "aar_sha256": aar, "aar_manifest_sha256": manifest,
            "gradle": SDK_GRADLE_VERSION, "agp": SDK_AGP_VERSION,
            "jdk_release_sha256": jdk_release_sha256(),
            "inputs": {name: read_regular_snapshot(ROOT / name, maximum=MIB,
                       label="Android Gradle project input").sha256 for name in INPUTS}}


def inventory(cache: Path, *, stage: Path | None = None) -> dict:
    """Copy only relocatable modules and metadata from a fresh producer cache."""
    require(cache.resolve() == cache and cache.is_dir(), "missing Gradle modules directory")
    result, roots = {}, set()
    pending = [cache]
    count = total = 0
    while pending:
        for path in pending.pop().iterdir():
            count += 1
            require(count <= LIMITS.maximum_member_count, "too many Gradle cache entries")
            relative = path.relative_to(cache)
            metadata = path.lstat()
            if stat.S_ISDIR(metadata.st_mode):
                if len(relative.parts) == 1:
                    require(path.name == "files-2.1" or re.fullmatch(r"metadata-2\.[0-9]+", path.name),
                            "unexpected Gradle cache root")
                    roots.add(path.name)
                pending.append(path)
                continue
            require(stat.S_ISREG(metadata.st_mode) and metadata.st_nlink == 1,
                    "Gradle cache requires single-link regular files")
            if path.name.endswith(".lock") or path.name == "gc.properties":
                require(stage is not None, "Gradle lock or cleanup file in seed")
                continue
            require(len(relative.parts) >= 2 and relative.parts[0] in roots,
                    "unexpected Gradle cache leaf")
            if relative.parts[0] == "files-2.1":
                require(len(relative.parts) == 6 and relative.parts[1] != "dev.qperiapt",
                        "unexpected dependency or local Maven package in Gradle seed")
            item = read_regular_snapshot(path, maximum=LIMITS.maximum_member_bytes,
                                         label="Gradle module cache file")
            total += item.size
            require(total <= LIMITS.maximum_total_bytes, "Gradle cache exceeds transport limit")
            result[relative.as_posix()] = item.sha256
            if stage is not None:
                target = stage / relative
                target.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                with target.open("xb") as stream:
                    stream.write(item.data)
    require(len(roots) == 2 and "files-2.1" in roots
            and all(any(name.startswith(root + "/") for name in result) for root in roots),
            "missing module artifacts or dependency metadata")
    return result


def receipt(files: dict) -> bytes:
    return (json.dumps({**identity(), "files": files}, indent=2, sort_keys=True) + "\n").encode()


def produce(cache: Path, output: Path) -> str:
    output = fresh_output_directory(output, within=ROOT / "target", label="Gradle seed output")
    output.mkdir(parents=True, mode=0o700)
    modules = output / ROOT_NAME / "modules-2"
    modules.mkdir(parents=True, mode=0o700)
    files = inventory(cache, stage=modules)
    with (modules.parent / "SEED.json").open("xb") as stream:
        stream.write(receipt(files))
    report = create_zip(modules.parent, output / ARCHIVE, root_name=ROOT_NAME, mtime=MTIME, limits=LIMITS)
    return report.archive_sha256


def restore(cache: Path, incoming: Path, expected: str) -> None:
    require(SHA256.fullmatch(expected), "invalid producer SHA-256")
    require(incoming.resolve() == incoming and {p.name for p in incoming.iterdir()} == {ARCHIVE},
            "expected one fixed Gradle cache archive")
    archive = (incoming / ARCHIVE).lstat()
    require(stat.S_ISREG(archive.st_mode) and archive.st_nlink == 1,
            "Gradle archive must be a single-link regular file")
    require(cache.resolve() == cache and not os.path.lexists(cache), "Gradle module cache must start empty")
    destination = ROOT / "target/android-gradle-restored"
    extract_zip(incoming / ARCHIVE, destination, root_name=ROOT_NAME, mtime=MTIME,
                limits=LIMITS, expected_sha256=expected)
    root = destination / ROOT_NAME
    require({p.name for p in root.iterdir()} == {"modules-2", "SEED.json"}, "seed inventory differs")
    recorded = read_regular_snapshot(root / "SEED.json", maximum=8 * MIB, label="Gradle seed receipt")
    files = inventory(root / "modules-2")
    require(recorded.data == receipt(files), "Gradle seed source, run, toolchain or file digest differs")
    # Never merge with a pre-existing cache. The SDK still publishes its own
    # Maven repository and builds both variants with --offline on this runner.
    fresh_output_directory(cache, within=cache.parent, label="Gradle dependency destination")
    cache.mkdir(parents=True, mode=0o700)
    require(inventory(root / "modules-2", stage=cache) == files and inventory(cache) == files,
            "restored Gradle module cache differs")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("operation", choices=("preflight", "produce", "restore"))
    args = parser.parse_args()
    cache = cache_path()
    if args.operation == "preflight":
        jdk_release_sha256()
        require(not os.path.lexists(cache), "producer requires a fresh Gradle module cache")
    elif args.operation == "produce":
        digest = produce(cache, ROOT / "target/android-gradle-seed")
        print(f"ANDROID_GRADLE_SEED_SHA256={digest}")
    else:
        restore(cache, ROOT / "target/android-gradle-incoming", os.environ["EXPECTED_MODULES_SHA256"])


if __name__ == "__main__":
    main()
