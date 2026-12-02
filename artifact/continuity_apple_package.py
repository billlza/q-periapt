"""Build the installed Continuity Apple binary package from the admitted C source.

This adds packaging and consumer admission to the existing native qualification;
it does not freeze qpc-owner/1, publish a release, or infer device execution.
"""
from pathlib import Path, PurePosixPath
import hashlib
import json
import os
import plistlib
import re

import continuity_c_consumer as c
from continuity_apple_native import isolate_archive
import continuity_package as package
import rust_sdk_profile as sdk
import third_party_licenses as licenses
from deterministic_archive import ArchiveLimits, create_zip, extract_zip
from evidence_io import parse_strict_json_bytes

TARGETS = {
    "aarch64-apple-darwin": ("macos", None),
    "aarch64-apple-ios": ("ios", None),
    "aarch64-apple-ios-sim": ("ios", "simulator"),
    "x86_64-apple-ios": ("ios", "simulator"),
}
ARCHITECTURES = {target: "x86_64" if target == "x86_64-apple-ios" else "arm64" for target in TARGETS}
SLICES = {
    "macos": ("aarch64-apple-darwin",),
    "ios": ("aarch64-apple-ios",),
    "simulator": ("aarch64-apple-ios-sim", "x86_64-apple-ios"),
}
NAME = "QPeriaptContinuity"
VERSION = "0.2.1"
PACKAGING_REVISION = 1
ARCHIVE = f"{NAME}-Apple-{VERSION}-r{PACKAGING_REVISION}.zip"
LIBRARY = "libq_periapt_continuity_c_consumer.a"
CONTENTS = "PACKAGE_CONTENTS.json"
MTIME = 1767225600
LIMITS = ArchiveLimits(maximum_archive_bytes=256 * 1024**2,
                       maximum_member_bytes=128 * 1024**2, maximum_total_bytes=256 * 1024**2)
# Xcode copies the contents of every static XCFramework HeadersPath into one
# include directory. Keep the original public header path and scope its map.
MODULE_PATH = "CQPCOwner/module.modulemap"
MODULE = b'module CQPCOwner [system] {\n    header "../qpc_owner.h"\n    export *\n}\n'
MANIFEST = b'''// swift-tools-version:6.0
// SPDX-License-Identifier: Apache-2.0 OR MIT
import PackageDescription
let package = Package(
    name: "QPeriaptContinuity",
    platforms: [.macOS(.v13), .iOS(.v16)],
    products: [.library(name: "QPeriaptContinuity", targets: ["QPeriaptContinuity"])],
    targets: [
        .binaryTarget(name: "CQPCOwner", path: "CQPCOwner.xcframework"),
        .target(name: "QPeriaptContinuity", dependencies: ["CQPCOwner"],
                linkerSettings: [.linkedFramework("Security")]),
    ]
)
'''


def file_hashes(root: Path) -> dict[str, str]:
    result = {}
    for path in sorted(root.rglob("*")):
        sdk.require(not path.is_symlink(), "Apple package/source contains a symlink")
        if path.is_file():
            result[path.relative_to(root).as_posix()] = sdk.snapshot(path, maximum=LIMITS.maximum_member_bytes).sha256
        else:
            sdk.require(path.is_dir(), "Apple package/source contains a special file")
    return result


def write(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as stream:
        stream.write(data)
    path.chmod(0o644)


def copy(source: Path, destination: Path) -> None:
    write(destination, sdk.snapshot(source, maximum=LIMITS.maximum_member_bytes).data)


def built_static(data: bytes, consumer: Path, build: Path, target: str) -> Path:
    sdk.require(target in TARGETS, "unsupported Apple target")
    artifacts = []
    for line in data.splitlines():
        row = parse_strict_json_bytes(line, label="Apple Cargo artifact")
        if row.get("reason") == "compiler-artifact" and row.get("target", {}).get("name") == c.LIBRARY:
            sdk.require(row.get("manifest_path") == str(consumer / "Cargo.toml")
                        and row["target"].get("crate_types") == ["staticlib"]
                        and row.get("profile", {}).get("opt_level") == "3"
                        and row["profile"].get("test") is False,
                        "Apple static artifact provenance or profile differs")
            artifacts.extend(row.get("filenames", []))
    expected = build / target / "release" / LIBRARY
    sdk.require(artifacts == [str(expected)], "Apple static artifact is missing, ambiguous or outside its target")
    return expected


def verify_exports(data: bytes) -> None:
    exports = re.findall(rb"\b_(qpc_[A-Za-z0-9_]+)$", data, re.MULTILINE)
    names = [name.decode("ascii") for name in exports]
    sdk.require(len(names) == len(set(names)) and set(names) == c.EXPORTS,
                "Apple native owner exports differ or are duplicated")


def verify_architectures(data: bytes, expected: tuple[str, ...]) -> None:
    observed = data.decode("ascii").split()
    sdk.require(len(observed) == len(expected) and set(observed) == set(expected),
                "Apple native architecture inventory differs or is duplicated")


def relative_path(value: object) -> str:
    sdk.require(isinstance(value, str) and bool(value), "missing XCFramework member path")
    path = PurePosixPath(value)
    sdk.require(not path.is_absolute() and ".." not in path.parts and str(path) == value
                and "\\" not in value, "invalid XCFramework member path")
    return value


def canonical_xcframework_info(data: bytes) -> bytes:
    info = plistlib.loads(data)
    rows = info.get("AvailableLibraries")
    sdk.require(isinstance(rows, list) and len(rows) == len(SLICES)
                and all(isinstance(row, dict) for row in rows), "XCFramework slice inventory differs")
    identifiers = [relative_path(row.get("LibraryIdentifier")) for row in rows]
    sdk.require(len(set(identifiers)) == len(identifiers), "XCFramework slice identifiers are duplicated")
    # Xcode emits this semantically unordered inventory in varying order. Sort
    # metadata only; every native archive/header is still verified byte-for-byte.
    info["AvailableLibraries"] = sorted(rows, key=lambda row: row["LibraryIdentifier"])
    return plistlib.dumps(info, fmt=plistlib.FMT_XML, sort_keys=True)


def verify_xcframework(root: Path, slices: dict, header: bytes) -> None:
    info = plistlib.loads(sdk.snapshot(root / "Info.plist").data)
    rows = info.get("AvailableLibraries")
    sdk.require(isinstance(rows, list) and len(rows) == len(SLICES), "XCFramework slice count differs")
    sdk.require(set(slices) == set(SLICES), "XCFramework native slice inventory differs")
    observed = set()
    for row in rows:
        sdk.require(isinstance(row, dict), "XCFramework slice metadata differs")
        platform = (row.get("SupportedPlatform"), row.get("SupportedPlatformVariant"))
        sdk.require(platform in TARGETS.values() and platform not in observed, "XCFramework platform missing or duplicated")
        observed.add(platform)
        name = next(name for name, targets in SLICES.items() if TARGETS[targets[0]] == platform)
        architectures = row.get("SupportedArchitectures")
        expected = [ARCHITECTURES[target] for target in SLICES[name]]
        sdk.require(isinstance(architectures, list) and len(architectures) == len(expected)
                    and all(isinstance(arch, str) for arch in architectures)
                    and set(architectures) == set(expected), "XCFramework architecture inventory differs")
        folder = root / relative_path(row.get("LibraryIdentifier"))
        actual = sdk.snapshot(folder / relative_path(row.get("LibraryPath")), maximum=LIMITS.maximum_member_bytes)
        sdk.require(actual.sha256 == slices[name]["sha256"], "XCFramework selected the wrong native target")
        sdk.require(row.get("HeadersPath") == "Headers", "XCFramework header root differs")
        expected_headers = {"qpc_owner.h": hashlib.sha256(header).hexdigest(),
                            MODULE_PATH: hashlib.sha256(MODULE).hexdigest()}
        sdk.require(file_hashes(folder / "Headers") == expected_headers, "XCFramework C interface differs")
    sdk.require(observed == set(TARGETS.values()), "XCFramework platform set differs")


def verify_package(root: Path, expected: dict, slices: dict, header: bytes) -> None:
    contents = parse_strict_json_bytes(sdk.snapshot(root / CONTENTS).data, label="Apple package contents")
    sdk.require(contents == expected, "Apple package manifest changed")
    files = file_hashes(root)
    files.pop(CONTENTS)
    sdk.require(files == expected["files"], "Apple package members or bytes changed")
    sdk.require(sdk.snapshot(root / "Package.swift").data == MANIFEST, "Apple package target definition differs")
    verify_xcframework(root / "CQPCOwner.xcframework", slices, header)
    for target in TARGETS:
        licenses.verify(root / "LICENSES" / target, expected_target=target, root_package=c.NAME)


def write_contents(root: Path, *, version: str = VERSION) -> dict:
    contents = {"schema_version": 1, "kind": "qperiapt.continuity_apple_contents",
                "name": NAME, "version": version, "abi": "qpc-owner/1",
                "targets": list(TARGETS), "files": file_hashes(root)}
    write(root / CONTENTS, (json.dumps(contents, indent=2, sort_keys=True) + "\n").encode())
    return contents


def assemble_xcframework(inputs: dict, work: Path, staging: Path, header: bytes, result: dict, run) -> None:
    headers = work / "headers"
    write(headers / "qpc_owner.h", header)
    write(headers / MODULE_PATH, MODULE)
    arguments = ["/usr/bin/xcodebuild", "-create-xcframework"]
    libraries = {}
    for target in TARGETS:
        library = isolate_archive(inputs[target], work / "isolated" / target,
                                  ARCHITECTURES[target], TARGETS[target], run)
        snapshot = sdk.snapshot(library, maximum=LIMITS.maximum_member_bytes)
        result["native"][target].update(packaged_sha256=snapshot.sha256, packaged_bytes=snapshot.size)
        libraries[target] = library
    for name, targets in SLICES.items():
        library = libraries[targets[0]]
        if len(targets) > 1:
            library = work / "simulator" / LIBRARY
            library.parent.mkdir()
            run(["/usr/bin/xcrun", "lipo", "-create", *(str(libraries[target]) for target in targets),
                 "-output", str(library)], "combine-simulator")
            verify_architectures(run(["/usr/bin/xcrun", "lipo", "-archs", str(library)], "arch-simulator"),
                                 tuple(ARCHITECTURES[target] for target in targets))
            for target in targets:
                thin = library.parent / (target + ".a")
                run(["/usr/bin/xcrun", "lipo", str(library), "-thin", ARCHITECTURES[target],
                     "-output", str(thin)], "readback-" + target)
                sdk.require(sdk.snapshot(thin, maximum=LIMITS.maximum_member_bytes).sha256
                            == result["native"][target]["packaged_sha256"], "combined simulator archive changed a native target")
        snapshot = sdk.snapshot(library, maximum=LIMITS.maximum_member_bytes)
        result["slices"][name] = {"targets": list(targets), "sha256": snapshot.sha256, "bytes": snapshot.size}
        arguments += ["-library", str(library), "-headers", str(headers)]
    run([*arguments, "-output", str(staging / "CQPCOwner.xcframework")], "xcframework")
    info = staging / "CQPCOwner.xcframework/Info.plist"
    info.write_bytes(canonical_xcframework_info(sdk.snapshot(info).data))


def qualify_apple(outside: Path, output: Path, environment: dict) -> dict:
    sdk.require((os.uname().sysname, os.uname().machine) == ("Darwin", "arm64"),
                "Continuity Apple packaging requires macOS arm64")
    sdk.require(not outside.resolve().is_relative_to(package.ROOT), "Apple consumer must be outside checkout")
    consumer = outside / "c-consumer"
    before = file_hashes(consumer)
    sdk.require("Cargo.lock" in before and "qpc_owner.h" in before, "admitted C package source is incomplete")
    work = outside / "apple-package"
    work.mkdir(mode=0o700)
    staging = work / NAME
    staging.mkdir(mode=0o700)
    evidence = output / "apple-package"
    evidence.mkdir(mode=0o700)
    result = {"schema_version": 1, "kind": "qperiapt.continuity_apple_package", "completed": False,
              "targets": list(TARGETS), "release_claim_eligible": False, "publication_performed": False,
              "physical_device_execution": False, "simulator_execution": False,
              "source_files": before, "native": {}, "slices": {},
              "scope": "installed Apple binary package, macOS arm64 public owner probe and iOS arm64 device / arm64+x86_64 simulator consumer builds"}
    env = {key: value for key, value in environment.items()
           if key not in {"CC", "CXX", "AR", "LD", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS", "SDKROOT",
                          "CPATH", "C_INCLUDE_PATH", "CPLUS_INCLUDE_PATH", "OBJC_INCLUDE_PATH", "LIBRARY_PATH"}
           and not key.startswith(("CC_", "CXX_", "AR_", "CFLAGS_", "CXXFLAGS_"))}
    build = work / "native-build"
    env.update(CARGO_TARGET_DIR=str(build), IPHONEOS_DEPLOYMENT_TARGET="16.0", MACOSX_DEPLOYMENT_TARGET="13.0")
    tool = Path(env["RUSTC"]).parent
    nm = tool.parent / "lib/rustlib/aarch64-apple-darwin/bin/llvm-nm"

    def run(argv: list[str], name: str, cwd: Path = consumer) -> bytes:
        return sdk.command(argv, evidence / name, cwd, environment=env)

    try:
        result["rustc"] = run([str(tool / "rustc"), "--version", "--verbose"], "rustc").decode()
        sdk.require(result["rustc"].splitlines()[0] == "rustc 1.98.1 (48a229cea 2026-09-01)", "Apple compiler differs")
        result["llvm_nm_sha256"] = sdk.snapshot(nm, maximum=c.MAX_BINARY).sha256
        result["xcode"] = run(["/usr/bin/xcodebuild", "-version"], "xcode-version").decode()
        header = sdk.snapshot(consumer / "qpc_owner.h").data
        sdk.require(header == sdk.snapshot(c.FIXTURE / "qpc_owner.h").data, "admitted C header differs from current source")
        libraries = {}
        for target in TARGETS:
            compiled = run([str(tool / "cargo"), "rustc", "--locked", "--offline", "--lib", "--release",
                            "--crate-type", "staticlib", "--target", target, "--message-format=json", "-j", "2"], "build-" + target)
            library = built_static(compiled, consumer, build, target)
            snapshot = sdk.snapshot(library, maximum=LIMITS.maximum_member_bytes)
            verify_architectures(run(["/usr/bin/xcrun", "lipo", "-archs", str(library)], "arch-" + target),
                                 (ARCHITECTURES[target],))
            verify_exports(run([str(nm), "--defined-only", "--extern-only", str(library)], "exports-" + target))
            result["native"][target] = {"sha256": snapshot.sha256, "bytes": snapshot.size, "owner_exports": len(c.EXPORTS)}
            libraries[target] = library
            metadata = parse_strict_json_bytes(run([str(tool / "cargo"), "metadata", "--locked", "--offline",
                "--format-version", "1", "--filter-platform", target], "licenses-" + target), label="Apple runtime dependencies")
            notice_root = staging / "LICENSES" / target
            notice_root.mkdir(parents=True)
            licenses.collect(consumer, notice_root, target, root_package=c.NAME, resolved_metadata=metadata)
        assemble_xcframework(libraries, work, staging, header, result, run)
        write(staging / "Package.swift", MANIFEST)
        swift = package.ROOT / "bindings/swift/ContinuityPackageConsumer"
        for path in (swift / "Sources/QPeriaptContinuity").rglob("*"):
            if path.is_file(): copy(path, staging / path.relative_to(swift))
        copy(swift / "ApplePackageREADME.md", staging / "README.md")
        for name in ("LICENSE", "LICENSE-APACHE", "LICENSE-MIT"):
            copy(package.CANDIDATE / name, staging / name)
        for name in ("INVENTORY.sha256", "LICENSE-INVENTORY.md", "LICENSE.mlkem-native", "PROVENANCE.md"):
            copy(package.ROOT / "crates/q-periapt-mlkem-native-sys/vendor" / name,
                 staging / "LICENSES/mlkem-native" / name)
        copy(package.ROOT / "LICENSES/Rust-1.98.1-library.html", staging / "LICENSES/Rust-1.98.1-library.html")
        rust_docs = tool.parent / "share/doc/rust"
        sdk.require(sdk.snapshot(rust_docs / "COPYRIGHT-library.html").data
                    == sdk.snapshot(package.ROOT / "LICENSES/Rust-1.98.1-library.html").data,
                    "Rust standard-library notices differ from the pinned compiler")
        for path in (rust_docs / "licenses").rglob("*"):
            if path.is_file(): copy(path, staging / "LICENSES/rust-standard-library" / path.relative_to(rust_docs / "licenses"))
        contents = write_contents(staging)
        verify_package(staging, contents, result["slices"], header)
        archive = output / ARCHIVE
        audit = create_zip(staging, archive, root_name=NAME, mtime=MTIME, limits=LIMITS)
        result["archive"] = {"file": ARCHIVE, "sha256": audit.archive_sha256, "bytes": audit.archive_bytes}
        installed = work / "installed"
        extract_zip(archive, installed, root_name=NAME, mtime=MTIME, expected_sha256=audit.archive_sha256, limits=LIMITS)
        verify_package(installed / NAME, contents, result["slices"], header)
        from continuity_apple_consumer import qualify_consumer
        result["consumer"] = qualify_consumer(installed, evidence, env, result["slices"])
        verify_package(installed / NAME, contents, result["slices"], header)
        sdk.require(file_hashes(consumer) == before, "C package source changed during Apple packaging")
        sdk.require(sdk.snapshot(nm, maximum=c.MAX_BINARY).sha256 == result["llvm_nm_sha256"], "symbol tool changed")
        result.update(completed=True, archive={"file": ARCHIVE, "sha256": audit.archive_sha256,
                      "bytes": audit.archive_bytes}, installed_members_verified=True, sources_unchanged=True)
        return result
    except Exception as error:
        result["failure"] = str(error)
        raise
    finally:
        sdk.write_json(output / "CONTINUITY_APPLE_PACKAGE.json", result)
