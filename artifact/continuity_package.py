#!/usr/bin/env python3
"""Qualify the Continuity source distribution through exact installed Cargo archives.

The companion uses versioned source archives outside the SDK registry cohort.
All endpoint code is compiled outside the checkout from the produced archives.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import tempfile
import tomllib

import rust_sdk_profile as sdk
import continuity_profiles as profiles_contract
from evidence_io import fresh_output_directory, parse_strict_json_bytes
from rust_sdk_msrv import tool_identity, validate_report

ROOT = Path(__file__).resolve().parent.parent
CANDIDATE = ROOT / "research/continuity-identity-candidate"
NAME = "q-periapt-continuity"
VERSION = "0.2.1"
LIBRARY = "q_periapt_continuity_identity_candidate"
DISTRIBUTION = "cargo-source-archive"
CONSUMER = "q-periapt-continuity-package-consumer"
FIXTURE = "bindings/rust/ContinuityPackageConsumer/Cargo.toml"
TESTS = {"service_peer_process", "owned_services_connect_restart_rekey_and_reconcile_unknown_delivery",
         "reopen::public_session_reopen_after_expiry_reconciles_unknown_commit_over_real_tls"}


def source_inputs() -> dict:
    identity = sdk.source_identity()
    # Preserve source-tree coverage, including changes during qualification.
    # A standalone Cargo workspace can have a local target directory.
    workspace_files = []
    for folder, directories, names in os.walk(CANDIDATE):
        base = Path(folder)
        if base == CANDIDATE and "target" in directories:
            directories.remove("target")
        sdk.require(all(not (base / name).is_symlink() for name in directories),
                    "candidate source contains a directory symlink")
        workspace_files.extend(base / name for name in names)
    files = [*workspace_files, *(ROOT / n for n in (
        "artifact/continuity_profiles.py", "artifact/test_continuity_profiles.py",
        "artifact/continuity_c_abi.py", "artifact/test_continuity_c_abi.py",
        "artifact/continuity_process_failure.py", "artifact/continuity_process_crash.py",
        "artifact/test_continuity_process_failure.py", "artifact/test_continuity_process_crash.py",
        "artifact/continuity_root_failure.py", "artifact/test_continuity_root_failure.py",
        "artifact/continuity_connection_public.py", "artifact/continuity_first_configuration.py", "artifact/continuity_configuration_policy.py",
        "artifact/continuity_configuration_credential.py",
        "artifact/continuity_configuration_policy_credential.py",
        "artifact/continuity_peer_configuration.py",
        "artifact/continuity_foreign_account_results.py", "artifact/continuity_foreign_policy.py",
        "artifact/continuity_foreign_roster.py", "artifact/continuity_peer_tls_preprocessing.py", "artifact/continuity_device_replacement.py", "artifact/continuity_device_retirement.py",
        FIXTURE, ".github/workflows/ci.yml", "artifact/continuity_package.py", "artifact/continuity_roster_renewal.py", "artifact/continuity_enrollment.py", "artifact/continuity_c_consumer.py", "artifact/continuity_c_authority.py", "artifact/continuity_c_root_contract.py", "artifact/continuity_c_root.py", "artifact/continuity_c_root_alternatives.py", "artifact/continuity_c_root_traffic.py", "artifact/continuity_c_root_reverse.py", "artifact/continuity_swift_root.py", "artifact/continuity_kotlin_root.py", "artifact/continuity_swift_root_msrv.py", "artifact/continuity_c_managed.py", "artifact/continuity_first_account.py", "artifact/continuity_c_recovery.py", "artifact/continuity_c_opening.py", "artifact/continuity_c_device.py", "artifact/continuity_c_account.py", "artifact/continuity_c_account_cleanup.py", "artifact/continuity_c_account_witness.py", "artifact/continuity_c_faults.py", "artifact/continuity_c_witness.py", "artifact/rust_sdk_msrv.py",
        "artifact/continuity_c_account_tls.py", "artifact/continuity_c_account_tls_loss.py", "artifact/continuity_c_account_delivery.py", "artifact/continuity_c_setup.py", "artifact/continuity_c_enrollment.py", "artifact/continuity_c_independent_policy.py", "artifact/continuity_witnessed_renewal.py", "artifact/continuity_witnessed_policy_expiry.py", "artifact/continuity_witnessed_cancellation.py", "artifact/continuity_witnessed_commit_error.py", "artifact/continuity_setup_faults.py", "artifact/continuity_setup_io.py", "artifact/continuity_setup_witness_faults.py",
        "artifact/continuity_c_witness_tls.py", "artifact/continuity_c_witness_openssl.py", "artifact/continuity_swift_consumer.py", "artifact/continuity_kotlin_consumer.py", "artifact/continuity_package_archive.py", "artifact/jvm_sdk_package.py", "artifact/third_party_licenses.py", "LICENSES/Rust-1.98.1-library.html", "artifact/python-run.sh", "artifact/python-env.sh", "artifact/python_bootstrap.py"))]
    files.extend(ROOT / name for name in (
        "artifact/continuity_android_jni.py", "artifact/continuity_android_witness.py",
        "artifact/continuity_android_credential.py", "artifact/continuity_android_remote_credential.py",
        "artifact/continuity_android_credential_terminal.py", "artifact/continuity_android_local_credential.py",
        "artifact/continuity_android_policy_expiry.py", "artifact/continuity_android_policy_renewal.py", "artifact/continuity_android_pending.py",
        "artifact/continuity_android_contract.py", "artifact/continuity_android_roster.py",
        "artifact/continuity_android_roster_witness.py", "artifact/continuity_android_policy_roster.py",
        "artifact/continuity_android_roster_qualification.py", "artifact/continuity_android_retirement.py",
        "artifact/continuity_android_root.py", "artifact/continuity_apple_package.py", "artifact/continuity_apple_native.py",
        "artifact/continuity_apple_consumer.py", "artifact/apple_sdk_profile.py",
        "artifact/continuity_native_package.py", "docs/continuity/NATIVE_DISTRIBUTION_0_2_1.md",
        "artifact/deterministic_archive.py"))
    files.extend((ROOT / "bindings/swift/ContinuityBinaryConsumer").rglob("*"))
    from continuity_android_jni import source_files as android_source_files
    files.extend(ROOT / "bindings/android/ContinuityPackageConsumer" / name for name in android_source_files())
    files.extend((ROOT / "bindings/c/ContinuityPackageConsumer").rglob("*"))
    files.extend((ROOT / "bindings/swift/ContinuityPackageConsumer").rglob("*"))
    from continuity_kotlin_consumer import source_files
    files.extend(ROOT / "bindings/kotlin/ContinuityPackageConsumer" / name for name in source_files())
    files.extend(ROOT / "LICENSES" / name for name in ("Apache-2.0.txt", "MIT.txt"))
    for path in files:
        sdk.require(not path.is_symlink(), "candidate source contains a symlink")
        if path.is_file():
            identity["files"][path.relative_to(ROOT).as_posix()] = sdk.snapshot(path).sha256
    return identity


def validate_package_identity(manifest: dict) -> None:
    """Keep the formal package, archive channel and existing Rust target together."""
    package = manifest.get("package", {})
    sdk.require(package.get("name") == NAME and package.get("version") == VERSION
                and package.get("publish") is False,
                "companion package identity or registry boundary changed")
    sdk.require(package.get("metadata", {}).get("qperiapt") == {
        "distribution": DISTRIBUTION, "product-version": VERSION,
    }, "companion source archive channel differs")
    library = manifest.get("lib", {})
    sdk.require(library.get("name") == LIBRARY
                and sorted(library.get("crate-type", [])) == ["cdylib", "rlib"],
                "companion Rust library target changed")


def validate_candidate(data: bytes, expected_files: set[str]) -> dict[str, bytes]:
    files = sdk.archive_files(data, NAME, version=VERSION)
    sdk.require(set(files) == expected_files, "candidate differs from Cargo package inventory")
    manifest = tomllib.loads(files["Cargo.toml"].decode())
    validate_package_identity(manifest)
    for section in ("dependencies", "dev-dependencies"):
        for name, dep in manifest.get(section, {}).items():
            if name.startswith("q-periapt"):
                sdk.require(name in sdk.CONSUMER_CRATES and dep["version"] == "=" + sdk.VERSION
                            and "path" not in dep, "candidate normalized SDK dependency differs")
    sdk.require({"LICENSE", "LICENSE-APACHE", "LICENSE-MIT", "tests/owned_connection.rs", "tests/owned_connection/roster_renewal.rs", "tests/owned_connection/enrollment.rs", "tests/owned_connection/replacement.rs", "tests/process_wait.rs", "tests/owned_connection/process_wait.rs"} <= files.keys(),
                "candidate archive is missing license or public consumer inputs")
    sdk.require(files["Cargo.toml.orig"] == sdk.snapshot(CANDIDATE / "Cargo.toml").data,
                "candidate original manifest differs")
    for relative, content in files.items():
        if relative not in {"Cargo.toml", "Cargo.toml.orig", "Cargo.lock", ".cargo_vcs_info.json"}:
            sdk.require(content == sdk.snapshot(CANDIDATE / relative).data,
                        f"candidate archive source differs: {relative}")
    return files


def verify_resolution(metadata: dict, consumer: Path, lock: bytes, original: bytes,
                      *, consumer_name: str = CONSUMER,
                      required_features=frozenset({"connection-tls", "control-tls"})) -> dict:
    candidate = [row for row in metadata["packages"] if row["name"] == NAME]
    sdk.require(len(candidate) == 1, "consumer must resolve one candidate engine")
    row = candidate[0]
    expected = consumer / "packages" / f"{NAME}-{VERSION}" / "Cargo.toml"
    sdk.require(Path(row["manifest_path"]).resolve() == expected and row["source"] is None
                and row["version"] == VERSION and row["publish"] == [],
                "candidate consumer resolved checkout, registry or a different version")
    for package in metadata["packages"]:
        if not package["name"].startswith("q-periapt"):
            sdk.require(package["source"] == "registry+https://github.com/rust-lang/crates.io-index",
                        "consumer resolved a non-registry external dependency")
    filtered = dict(metadata, packages=[p for p in metadata["packages"] if p["name"] != NAME])
    result = sdk.verify_consumer_resolution(filtered, consumer, lock, original, consumer_name=consumer_name)
    nodes = metadata["resolve"]["nodes"]
    selected = [n for n in nodes if n["id"] == row["id"]]
    sdk.require(len(selected) == 1 and required_features <= set(selected[0]["features"]),
                "installed candidate omitted a transport feature")
    return dict(result, candidate_crates=1)


def package_candidate(cargo: list[str], producer: Path, build: Path, sdk_output: Path,
                      cohort: dict, packages: dict, output: Path, run, environment: dict) -> tuple[dict, dict[str, bytes]]:
    """Cargo-package the candidate against exactly validated installed SDK archives."""
    producer_environment = dict(environment, CARGO_TARGET_DIR=str(build))
    for name in sdk.CONSUMER_CRATES:
        record = cohort["crates"][name]
        members = sdk.validate_archive(sdk.snapshot(sdk_output / "crates" / record["file"]).data,
                                       name, packages[name], set(record["files"]))
        for relative, content in members.items():
            path = producer / "crates" / name / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(content)
    candidate_source = producer / CANDIDATE.relative_to(ROOT)
    listed_sources = run(["git", "ls-files", "research/continuity-identity-candidate"], "candidate-sources").decode().splitlines()
    for relative in listed_sources:
        path = ROOT / relative
        sdk.copy(path, candidate_source / path.relative_to(CANDIDATE))
    manifest = ["--manifest-path", str(candidate_source / "Cargo.toml")]
    patches = []
    for name in sdk.CONSUMER_CRATES:
        path = producer / "crates" / name
        patches.extend(["--config", f"patch.crates-io.{name}.path=" + json.dumps(str(path))])
    run([*cargo, "fetch", "--locked", *manifest, *patches], "fetch",
        env=dict(producer_environment, CARGO_NET_OFFLINE="false"))
    package_args = [*cargo, "package", *manifest, "--locked", "--offline", "--all-features", *patches]
    listed = run([*package_args, "--list"], "package-list", env=producer_environment).decode().splitlines()
    sdk.require(len(listed) == len(set(listed)), "duplicate candidate package members")
    run([*package_args, "-j", "2"], "package", env=producer_environment)
    streams = [(output / f"package.{suffix}").read_text() for suffix in ("stdout", "stderr")]
    sdk.validate_cargo_package_completion(NAME, streams)
    filename = f"{NAME}-{VERSION}.crate"
    archive = sdk.snapshot(build / "package" / filename)
    files = validate_candidate(archive.data, set(listed))
    sdk.copy(archive.path, output / filename)
    record = {"file": filename, "sha256": archive.sha256, "bytes": archive.size,
                         "files": sorted(files)}
    return record, files


def verify_candidate_archive(output: Path, record: dict) -> None:
    """Recheck the produced archive after all installed consumers have run."""
    sdk.require(record["file"] == f"{NAME}-{VERSION}.crate", "candidate archive filename changed")
    current = sdk.snapshot(output / record["file"])
    sdk.require(current.sha256 == record["sha256"] and current.size == record["bytes"],
                "candidate archive changed")


def verify_execution(stdout: bytes, directory: Path, reopen_directory: Path, roster_directory: Path,
                     replacement_directory: Path, retirement_directory: Path) -> dict:
    from continuity_roster_renewal import verify as verify_roster_renewal
    from continuity_enrollment import verify as verify_enrollment
    from continuity_device_replacement import verify as verify_replacement
    from continuity_device_retirement import verify as verify_retirement
    text = stdout.decode()
    passed = re.findall(r"^test ([a-z_:]+) \.\.\. ok$", text, re.MULTILINE)
    sdk.require(len(passed) == 3 and set(passed) == TESTS and re.search(
        r"^test result: ok\. 3 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out;", text, re.MULTILINE),
        "installed candidate did not execute all three complete public API tests")
    report = parse_strict_json_bytes(sdk.snapshot(directory / "public-result.json").data,
                                    label="installed Continuity execution")
    for field in ("session", "forward_message", "reverse_message"):
        sdk.require(isinstance(report.get(field), str) and re.fullmatch(r"[0-9a-f]{64}", report[field]),
                    "installed connection identity is invalid")
    for field in ("unknown_delivery_reconciled", "durable_sdk_revocation", "cleanup_after_revocation"):
        sdk.require(report.get(field) is True, f"installed connection did not qualify {field}")
    for field, expected in (("network_rekeys", 1), ("independent_readbacks", 3),
                            ("exclusive_leases_checked", 10), ("cleanup_exclusive_leases_checked", 3)):
        sdk.require(type(report.get(field)) is int and report[field] == expected,
                    f"installed connection count differs: {field}")
    readbacks = {}
    for role, field, payload in (
        ("responder", "forward_message", b"persisted before process exit"),
        ("initiator", "reverse_message", b"reverse after original installation restart"),
    ):
        leaf = f"{role}/application-{report[field]}"
        received = sdk.snapshot(directory / leaf)
        sdk.require(received.data == bytes.fromhex(report["session"] + report[field]) + payload,
                    "installed connection application readback differs")
        sdk.require(len(list((directory / role).glob("application-*"))) == 1,
                    "installed connection produced unexpected application effects")
        readbacks[leaf] = received.sha256
    cleanup = [sdk.snapshot(directory / "responder" / leaf).data
               for leaf in ("closure-id", "cleanup-complete", "cleanup-verified")]
    sdk.require(len(cleanup[0]) == 32 and cleanup[0] == cleanup[1] == cleanup[2],
                "installed cleanup did not retain its original report identity")
    enrollment = verify_enrollment(directory / "enrollment-public")
    for role, observed in enrollment["roles"].items():
        for field in ("session", "forward_message", "reverse_message"):
            sdk.require(observed[field] == report[field], "enrollment evidence names another connection")
        for receiving, field, evidence_file in (("responder", "forward_message", "forward-effect"),
                                               ("initiator", "reverse_message", "reverse-effect")):
            sdk.require(enrollment["public_readbacks"][f"{role}/{evidence_file}"]["sha256"]
                        == readbacks[f"{receiving}/application-{report[field]}"],
                        "enrollment evidence changed the actual application readback")
    return dict(report, enrollment=enrollment, application_readbacks=readbacks, cleanup_id=cleanup[0].hex(),
                session_reopen=verify_reopen_execution(reopen_directory),
                roster_renewal=verify_roster_renewal(roster_directory),
                device_replacement=verify_replacement(replacement_directory),
                device_retirement=verify_retirement(retirement_directory))



def verify_reopen_execution(directory: Path) -> dict:
    report = parse_strict_json_bytes(sdk.snapshot(directory / "public-reopen-result.json").data,
                                    label="installed session restoration")
    for field in ("session", "message", "context"):
        sdk.require(isinstance(report.get(field), str) and re.fullmatch(r"[0-9a-f]{64}", report[field]),
                    "installed session restoration identity is invalid")
    for field in ("original_context", "exact_outbox", "unknown_commit_reconciled", "fresh_bootstrap_refused",
                  "independent_processes", "injected_protocol_clock", "enrollment_roster_refresh"):
        sdk.require(report.get(field) is True, f"installed session restoration did not qualify {field}")
    sdk.require(type(report.get("application_readbacks")) is int and report["application_readbacks"] == 2,
                "installed session restoration readback count differs")
    sdk.require(type(report.get("test_protocol_time")) is int and 0 < report["test_protocol_time"] < 2**64,
                "installed session restoration protocol clock differs")
    for role in ("initiator", "responder"):
        sdk.require(sdk.snapshot(directory / role / "reopen-test-time").data == report["test_protocol_time"].to_bytes(8, "big"),
                    "installed session restoration peers did not use the same protocol clock")
    original = sdk.snapshot(directory / "original-outbox")
    restored = sdk.snapshot(directory / "restored-outbox")
    sdk.require(original.size > 0 and original.data == restored.data,
                "installed session restoration changed the retained ciphertext")
    leaf = "responder/application-" + report["message"]
    received = sdk.snapshot(directory / leaf)
    sdk.require(received.data == bytes.fromhex(report["session"] + report["message"])
                + b"original application commit before advertisement expiry",
                "installed session restoration application readback differs")
    sdk.require(len(list((directory / "responder").glob("application-*"))) == 1,
                "installed session restoration duplicated application effects")
    from continuity_enrollment import verify_reopen as verify_enrolled_reopen
    enrolled = verify_enrolled_reopen(directory, report["test_protocol_time"], report["session"])
    return dict(report, enrollment=enrolled, original_outbox_sha256=original.sha256,
                restored_outbox_sha256=restored.sha256, application_file={leaf: received.sha256})


def verify_candidate_files(directory: Path, files: dict[str, bytes]) -> None:
    actual = set()
    for path in directory.rglob("*"):
        sdk.require(not path.is_symlink(), "installed candidate contains a symlink")
        if path.is_dir():
            continue
        relative = path.relative_to(directory).as_posix()
        actual.add(relative)
        sdk.require(relative in files and sdk.snapshot(path).data == files[relative],
                    "installed candidate source changed")
    sdk.require(actual == files.keys(), "installed candidate source inventory changed")


def built_test_binary(stdout: bytes, consumer: Path, build: Path) -> Path:
    messages = [parse_strict_json_bytes(line, label="Cargo build message") for line in stdout.splitlines()]
    artifacts = [m for m in messages if m.get("reason") == "compiler-artifact" and m.get("executable")]
    sdk.require(len(artifacts) == 1, "installed consumer must build one test executable")
    artifact = artifacts[0]
    expected = consumer / "packages" / f"{NAME}-{VERSION}" / "tests/owned_connection.rs"
    sdk.require(artifact["target"]["name"] == "owned_connection" and artifact["target"]["kind"] == ["test"]
                and Path(artifact["target"]["src_path"]).resolve() == expected,
                "test executable does not originate in the candidate archive")
    binary = Path(artifact["executable"]).resolve(strict=True)
    sdk.require(binary.is_relative_to(build) and binary.parent == build / "deps",
                "test executable lies outside the selected installed build")
    return binary


def compiler_identity(toolchain: Path) -> dict:
    tools = tool_identity(toolchain)
    for name in ("cargo-clippy", "clippy-driver"):
        path = toolchain / "bin" / name
        tools[name] = {"path": str(path), "sha256": sdk.snapshot(path, maximum=256 * 1024**2).sha256}
    return tools


def validate_swift_minimum(selected: bool, toolchain: Path | None) -> None:
    sdk.require(selected == (toolchain is not None),
                "--with-swift-consumer requires --swift-minimum-toolchain-root; the tool option requires Swift")


def build_directories(outside: Path) -> tuple[Path, Path, Path]:
    """Separate producer/Rust/C outputs; retain the native readers' build path."""
    return outside / "package-build", outside / "rust-build", outside / "build"


def retire_completed_build(outside: Path, directory: Path) -> dict:
    """Reclaim a finished private build after its archive/execution was verified."""
    sdk.require(outside.is_absolute() and outside.resolve(strict=True) == outside
                and directory.parent == outside
                and directory.name in {"package-build", "rust-build"}
                and not directory.is_symlink() and directory.is_dir(),
                "only a completed isolated producer/Rust build may be retired")
    before = shutil.disk_usage(outside)
    pending = [directory]
    seen = set()
    files = logical = allocated = 0
    while pending:
        with os.scandir(pending.pop()) as entries:
            for entry in entries:
                stat = entry.stat(follow_symlinks=False)
                if entry.is_dir(follow_symlinks=False):
                    pending.append(Path(entry.path))
                else:
                    files += 1
                    logical += stat.st_size
                inode = stat.st_dev, stat.st_ino
                if inode not in seen:
                    seen.add(inode)
                    allocated += stat.st_blocks * 512
    # Do not follow build-script symlinks or ignore removal errors. The native
    # build and extracted source/archive inputs have separate lifetimes.
    shutil.rmtree(directory)
    sdk.require(not directory.exists() and not directory.is_symlink(),
                "completed build retirement did not remove its original directory")
    after = shutil.disk_usage(outside)
    return {"schema_version": 1, "completed": True, "directory": str(directory),
            "files": files, "logical_bytes": logical, "unique_inode_allocated_bytes": allocated,
            "filesystem_free_before": before.free, "filesystem_free_after": after.free,
            "scope": "completed build outputs only; inode allocation is not reclaimed bytes; filesystem space is not per-user quota headroom"}


def admit_sdk_report(path: Path, expected_digest: str, current_workspace: str,
                     source_commit: str, output: Path, *, sdk_run_id: str | None = None) -> tuple:
    """Retain the package admission decision without relaxing the SDK gate."""
    admission = {"schema_version": 1, "kind": "qperiapt.continuity_sdk_admission",
                 "admitted": False, "release_claim_eligible": False,
                 "source_commit": source_commit, "selected_sdk_run_id": sdk_run_id,
                 "expected_report_sha256": expected_digest, "actual_report_sha256": None,
                 "expected_workspace_sha256": current_workspace,
                 "actual_report_workspace_sha256": None}
    try:
        pinned = sdk.snapshot(path)
        admission["actual_report_sha256"] = pinned.sha256
        # Diagnostic only: a parsed field is not trusted until validate_report
        # accepts these same snapshot bytes and their independently pinned hash.
        try:
            decoded = parse_strict_json_bytes(pinned.data, label="Rust cohort report")
        except ValueError:
            decoded = None
        source = decoded.get("source_inputs") if type(decoded) is dict else None
        workspace = source.get("rust_workspace_sha256") if type(source) is dict else None
        if type(workspace) is str and re.fullmatch(r"[a-f0-9]{64}", workspace):
            admission["actual_report_workspace_sha256"] = workspace
        cohort = validate_report(pinned.data, expected_digest, pinned.sha256, current_workspace)
    except Exception as error:
        admission["failure"] = str(error)[:2048]
        try:
            print(json.dumps(admission, sort_keys=True), flush=True)
        except (OSError, ValueError) as log_error:
            error.add_note(f"could not log SDK admission evidence: {log_error}")
        try:
            sdk.write_json(output / "SDK_ADMISSION.json", admission)
        except OSError as evidence_error:
            error.add_note(f"could not retain SDK admission evidence: {evidence_error}")
        raise
    admission["admitted"] = True
    sdk.write_json(output / "SDK_ADMISSION.json", admission)
    return pinned, cohort


def _create_evidence_directory(requested: Path) -> Path:
    """Bind all installed consumers to the same fresh repository output."""
    target = ROOT / "target"
    selected = fresh_output_directory(requested, within=target, label="Continuity package evidence")
    normalized = os.path.normpath(os.fspath(selected))
    if normalized == os.fspath(target):
        output = target
    elif normalized.startswith(os.fspath(target) + os.sep):
        output = Path(normalized)
    else:
        raise ValueError("Continuity evidence must remain under the repository target directory")
    output.mkdir(parents=True, mode=0o700)
    # The freshness check precedes creation. Recheck the created directory
    # before passing it to the C, Swift, Kotlin and Android consumers.
    if output.resolve(strict=True) != output or not output.is_dir():
        raise ValueError("Continuity evidence directory changed during creation")
    return output


def qualify(args: argparse.Namespace) -> dict:
    profiles = profiles_contract.validate_profiles(
        profiles_contract.PROFILES if args.build_profile is None else (args.build_profile,))
    with_native_package = getattr(args, "with_native_package", False)
    sdk.require(not with_native_package or (args.with_c_consumer and args.build_profile is None
                and os.uname().sysname == "Linux" and os.uname().machine in {"x86_64", "aarch64"}),
                "native package requires complete installed C qualification on supported Linux")
    if args.build_profile is not None:
        sdk.require(args.with_c_consumer and sum((args.with_swift_consumer, args.with_kotlin_consumer,
                    args.with_android_jni_consumer)) == 1 and args.with_apple_package == args.with_swift_consumer,
                    "a profile partition requires C and exactly one foreign consumer, including Apple packaging for Swift")
    validate_swift_minimum(args.with_swift_consumer, args.swift_minimum_toolchain_root)
    sdk.require(not args.with_apple_package or (args.with_c_consumer and os.uname().sysname == "Darwin"
                and os.uname().machine == "arm64"), "Apple package requires installed C qualification on macOS arm64")
    sdk.require(not args.with_swift_consumer or (args.with_c_consumer and os.uname().sysname == "Darwin"),
                "Swift qualification requires the installed C consumer on macOS")
    sdk.require(not args.with_kotlin_consumer or
                (args.with_c_consumer and args.kotlin_java_home is not None and args.kotlin_gradle_home is not None),
                "Kotlin qualification requires installed C packages and explicit JDK/Gradle installations")
    sdk.require(args.with_kotlin_consumer or (args.kotlin_java_home is None and args.kotlin_gradle_home is None),
                "Kotlin tool options require --with-kotlin-consumer")
    sdk.require(args.with_android_jni_consumer == (args.android_java_home is not None),
                "Android JNI qualification and --android-java-home must be selected together")
    sdk.require(not args.with_android_jni_consumer or (args.with_c_consumer and
                (os.uname().sysname, os.uname().machine) == ("Darwin", "arm64")),
                "Android JNI host qualification requires installed C packages on macOS arm64")
    sdk.require(args.witness_openssl_prefix is None or args.with_c_consumer,
                "OpenSSL witness qualification requires the installed C consumer")
    sdk.require(not args.with_android_jni_consumer or args.witness_openssl_prefix is not None,
                "Android pending recovery qualification requires --witness-openssl-prefix")
    sdk.validate_no_registry_credentials(os.environ)
    sdk.require(os.uname().sysname in {"Darwin", "Linux"}, "candidate host store requires Unix")
    commit, dirty = sdk.inspect_package_source(ROOT, allow_dirty=False)
    sdk.require(not dirty, "candidate package qualification requires clean source")
    before = source_inputs()
    output = _create_evidence_directory(args.output)
    pinned, cohort = admit_sdk_report(
        args.report, args.report_sha256, before["rust_workspace_sha256"], commit, output,
        sdk_run_id=getattr(args, "sdk_run_id", None))
    sdk.require(shutil.disk_usage(ROOT).free >= 4 * 1024**3, "package qualification needs 4 GiB free")
    toolchain = args.toolchain_root.resolve(strict=True)
    tools = compiler_identity(toolchain)
    outside = Path(tempfile.mkdtemp(prefix="qperiapt-continuity-package-")).resolve()
    sdk.require(not outside.is_relative_to(ROOT), "installed consumer must be outside checkout")
    producer_build, rust_build, native_build = build_directories(outside)
    sdk.write_json(output / "location.json", {"path": str(outside)})
    sdk.write_json(output / "sources-before.json", before)
    result = {"schema_version": 1, "kind": "qperiapt.continuity_candidate_package"
              + ("_partition" if args.build_profile is not None else ""), "completed": False,
              "partition_completed": False, "build_profiles": list(profiles),
              "candidate_version": VERSION,
              "package_identity": {"name": NAME, "version": VERSION, "library": LIBRARY,
                                   "distribution": DISTRIBUTION, "registry_publish": False},
              "source_commit": commit, "source_inputs": before,
              "rust_report_sha256": pinned.sha256, "host_os": os.uname().sysname,
              "host_arch": os.uname().machine, "tool_binaries": tools,
              "requested_consumers": (["Rust", "C"] if args.with_c_consumer else ["Rust"])
                                     + (["Swift"] if args.with_swift_consumer or args.with_apple_package else [])
                                     + (["Kotlin"] if args.with_kotlin_consumer else [])
                                     + (["AndroidJNI"] if args.with_android_jni_consumer else []),
              "release_claim_eligible": False, "publication_performed": False,
              "scope": "unpublished candidate and nine installed SDK archives; same-host Rust processes; no foreign bindings or cross-host qualification"}
    try:
        consumer = outside / "consumer"
        sdk.copy(ROOT / FIXTURE, consumer / "Cargo.toml")
        sdk.extract_recorded_crates(consumer, args.report.parent, cohort["crates"])
        home = outside / "cargo-home"
        home.mkdir(mode=0o700)
        environment = {key: value for key, value in os.environ.items()
                       if not key.startswith(("CARGO_", "RUST", "DYLD_", "LD_", "QPERIAPT_"))}
        environment.update(CARGO_HOME=str(home), CARGO_NET_OFFLINE="true", CARGO_TERM_COLOR="never",
                           # Reapply CI's fixed transfer policy after rejecting inherited Cargo overrides.
                           CARGO_HTTP_MULTIPLEXING="false",
                           CARGO_TARGET_DIR=str(native_build), CARGO_INCREMENTAL="0",
                           RUSTC=str(toolchain / "bin/rustc"), RUSTDOC=str(toolchain / "bin/rustdoc"),
                           RUSTFLAGS="-D warnings", RUSTDOCFLAGS="-D warnings",
                           PATH=str(toolchain / "bin") + os.pathsep + environment.get("PATH", os.defpath))
        # Direct toolchain invocation needs the same compiler-private library
        # lookup that rustup supplies (not inherited user loader overrides).
        library_key = "DYLD_FALLBACK_LIBRARY_PATH" if os.uname().sysname == "Darwin" else "LD_LIBRARY_PATH"
        environment[library_key] = str(toolchain / "lib")
        result["compiler_library_path"] = {library_key: str(toolchain / "lib")}
        cargo = [str(toolchain / "bin/cargo")]
        # rlib+cdylib outputs have unhashed filenames. Separate source roots and
        # the Rust opt0/C opt3 dependency profiles so a later build cannot replace
        # an artifact whose earlier Cargo fingerprint still reports it as fresh.
        rust_environment = dict(environment, CARGO_TARGET_DIR=str(rust_build))

        def run(argv: list[str], label: str, cwd: Path = ROOT, *, env=None) -> bytes:
            return sdk.command(argv, output / label, cwd, environment=rust_environment if env is None else env)

        compiler = run([str(toolchain / "bin/rustc"), "--version", "--verbose"], "rustc").decode()
        sdk.require(compiler.splitlines()[0] == "rustc 1.98.1 (48a229cea 2026-09-01)",
                    "candidate package compiler differs")
        result["rustc"] = compiler
        metadata = parse_strict_json_bytes(run([*cargo, "metadata", "--locked", "--offline", "--no-deps",
                                                "--format-version", "1"], "workspace-metadata"), label="SDK metadata")
        packages = sdk.classify(metadata)
        result["archive"], files = package_candidate(cargo, outside / "source", producer_build,
            args.report.parent, cohort, packages, output, run, environment)
        verify_candidate_archive(output, result["archive"])
        sdk.write_json(output / "package-build-storage.json",
                       retire_completed_build(outside, producer_build))
        destination = consumer / "packages" / f"{NAME}-{VERSION}"
        for relative, content in files.items():
            path = destination / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as stream:
                stream.write(content)
        with (consumer / "Cargo.toml").open("a") as stream:
            stream.write(f'{NAME} = {{ path = "packages/{NAME}-{VERSION}" }}\n')
        sdk.copy(CANDIDATE / "Cargo.lock", consumer / "Cargo.lock")
        original = sdk.snapshot(CANDIDATE / "Cargo.lock").data
        resolved = parse_strict_json_bytes(run([*cargo, "metadata", "--offline", "--format-version", "1"],
                                               "consumer-metadata", consumer), label="installed candidate metadata")
        lock = sdk.snapshot(consumer / "Cargo.lock")
        result["resolution"] = verify_resolution(resolved, consumer, lock.data, original)
        result["execution"] = {}
        for profile in profiles:
            evidence = outside / (profile + "-runtime")
            built = run([*cargo, "test", "--locked", "--offline", "-j", "2", "--no-run",
                         "--message-format=json", "--test", "owned_connection",
                         *(["--release"] if profile == "release" else [])], "build-" + profile, consumer)
            executable = built_test_binary(built, consumer, rust_build / profile)
            binary = sdk.snapshot(executable, maximum=256 * 1024**2)
            runtime_environment = {k: v for k, v in rust_environment.items() if not k.startswith(("DYLD_", "LD_"))}
            tested = run([str(executable), "--nocapture"], "consumer-" + profile, consumer,
                         env=dict(runtime_environment, QPERIAPT_PUBLIC_SERVICE_EVIDENCE=str(evidence)))
            roster = evidence.with_name(evidence.name + "-roster-renewal") / "public"
            replacement = evidence.with_name(evidence.name + "-device-replacement") / "public"
            retirement = evidence.with_name(evidence.name + "-device-retirement") / "public"
            result["execution"][profile] = verify_execution(tested, evidence, evidence.with_name(evidence.name + "-session-reopen"), roster, replacement, retirement)
            from continuity_device_retirement import export as export_retirement
            sdk.require(export_retirement(retirement, output / (profile + "-device-retirement-public"))
                        == result["execution"][profile]["device_retirement"],
                        "device retirement evidence changed before export")
            from continuity_device_replacement import export as export_replacement
            sdk.require(export_replacement(replacement, output / (profile + "-device-replacement-public"))
                        == result["execution"][profile]["device_replacement"],
                        "device replacement evidence changed before export")
            from continuity_enrollment import export as export_enrollment, export_reopen
            reopened = result["execution"][profile]["session_reopen"]
            exported_reopen = export_reopen(evidence.with_name(evidence.name + "-session-reopen"),
                                           output / (profile + "-enrollment-reopen-public"),
                                           reopened["test_protocol_time"], reopened["session"])
            sdk.require(exported_reopen == reopened["enrollment"], "enrolled restoration evidence changed before export")
            enrollment = export_enrollment(evidence / "enrollment-public", output / (profile + "-enrollment-public"))
            sdk.require(enrollment == result["execution"][profile]["enrollment"], "enrollment evidence changed before export")
            from continuity_roster_renewal import export as export_roster_renewal
            exported = export_roster_renewal(roster, output / (profile + "-roster-renewal-public"))
            sdk.require(exported == result["execution"][profile]["roster_renewal"], "roster renewal evidence changed before export")
            sdk.require(sdk.snapshot(executable, maximum=256 * 1024**2).sha256 == binary.sha256,
                        "installed test executable changed during execution")
            result["execution"][profile]["binary"] = {"path": str(executable), "sha256": binary.sha256,
                                                       "bytes": binary.size}
        run([*cargo, "clippy", "--locked", "--offline", "--all-targets", "-j", "2", "--", "-D", "warnings"],
            "consumer-clippy", consumer)
        sdk.write_json(output / "rust-build-storage.json",
                       retire_completed_build(outside, rust_build))
        if args.with_c_consumer:
            from continuity_c_consumer import qualify_c
            result["c_consumer"] = qualify_c(outside, output, cargo, environment, files,
                                              original, args.report.parent, cohort["crates"],
                                              openssl_prefix=args.witness_openssl_prefix, profiles=profiles)
            result["scope"] = ("unpublished candidate and installed SDK archives; same-host Rust trace "
                               "and C client/server/recovery with local, signed-TCP and mutual-TLS witness profiles; "
                               "no independent witness engine, other foreign bindings or cross-host qualification")
        if args.with_apple_package:
            from continuity_apple_package import qualify_apple
            result["apple_package"] = qualify_apple(outside, output, environment)
        if with_native_package:
            from continuity_native_package import qualify_native
            result["native_package"] = qualify_native(outside, output, result["c_consumer"], cargo, environment,
                source_commit=commit, engine_package_id=args.native_engine_package_id)
        if args.with_swift_consumer:
            from continuity_swift_consumer import qualify_swift
            result["swift_consumer"] = qualify_swift(outside, output, result["c_consumer"], environment,
                                                     args.swift_minimum_toolchain_root, profiles=profiles)
            result["scope"] = ("unpublished installed Rust/C connections and recovery, native and OpenSSL witness profiles, "
                               "and bidirectional Swift/Rust endpoints with local and explicit witness profiles; same host; no independent witness engine or cross-host qualification")
        if args.with_android_jni_consumer:
            from continuity_android_jni import qualify_android_jni
            result["android_jni_consumer"] = qualify_android_jni(outside, output, result["c_consumer"],
                                                               environment, args.android_java_home, profiles=profiles)
        if args.with_kotlin_consumer:
            from continuity_kotlin_consumer import qualify_kotlin
            result["kotlin_consumer"] = qualify_kotlin(outside, output, result["c_consumer"], environment,
                                                      args.kotlin_java_home, args.kotlin_gradle_home, profiles=profiles)
            result["scope"] = ("unpublished installed Rust/C connections, recovery and explicit witness profiles; "
                               + ("Swift local and witnessed profiles; " if args.with_swift_consumer else "")
                               + "Kotlin/JVM local and explicit witness client/server/recovery, constructor lifecycle and Java module admission; "
                               "same host and shared native engine; no independent engine or cross-host qualification; "
                               "Kotlin controller interruption uses explicit native cancel/join; "
                               "calibrated journal sync process interruptions and bounded prepared/in-flight owner GC under selected C2 frames; "
                               "other JVM implementations and automatic JVM cancellation qualification remain separate")
        if args.with_android_jni_consumer:
            result["scope"] += "; Android adapter packaged Java/JNI host lifecycle and cancellation; physical ART/AAR acceptance recorded separately"
        if args.with_apple_package:
            result["scope"] += "; extracted macOS/iOS arm64 Swift binary package with actual linked-archive checks and a macOS native owner probe; device/simulator execution separate"
        sdk.require(sdk.snapshot(consumer / "Cargo.lock").sha256 == lock.sha256, "consumer lock changed")
        sdk.copy(consumer / "Cargo.lock", output / "consumer-Cargo.lock")
        sdk.verify_consumed_sources(consumer, args.report.parent, cohort["crates"])
        verify_candidate_files(destination, files)
        verify_candidate_archive(output, result["archive"])
        sdk.require(sdk.snapshot(args.report).sha256 == pinned.sha256, "SDK report changed")
        sdk.require(before == source_inputs() and tools == compiler_identity(toolchain)
                    and sdk.inspect_package_source(ROOT, allow_dirty=False) == (commit, dirty),
                    "source or compiler identity changed")
        sdk.write_json(output / "sources-after.json", source_inputs())
        profiles_contract.require_execution(result, profiles, "execution")
        if args.build_profile is not None:
            result["scope"] += "; one build-profile partition; complete coverage requires the same-source debug/release join"
        result.update(completed=profiles == profiles_contract.PROFILES,
                      partition_completed=True, sources_unchanged=True)
    except Exception as error:
        result["failure"] = str(error)
        raise
    finally:
        sdk.write_json(output / "CONTINUITY_PACKAGE.json", result)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("output", "report", "toolchain-root"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--report-sha256", required=True)
    parser.add_argument("--sdk-run-id", help="selected SDK producer run, recorded only as admission provenance")
    parser.add_argument("--build-profile", choices=profiles_contract.PROFILES,
                        help="execute one explicit foreign-consumer partition; it cannot qualify a complete package")
    parser.add_argument("--with-c-consumer", action="store_true",
                        help="also execute unpublished C client/server/cleanup, sync-interruption and signed TCP/mutual TLS witness profiles")
    parser.add_argument("--with-apple-package", action="store_true",
                        help="build and consume the macOS/iOS/arm64-simulator static Swift binary package")
    parser.add_argument("--with-native-package", action="store_true",
                        help="archive the qualified Linux Release C library and execute a relocated C probe")
    parser.add_argument("--native-engine-package-id", default="continuity-engine",
                        help="engine row ID in the coordinated release manifest (with --with-native-package)")
    parser.add_argument("--with-swift-consumer", action="store_true",
                        help="also package and execute the Swift owner with the installed C engine on macOS")
    parser.add_argument("--swift-minimum-toolchain-root", type=Path,
                        help="required with Swift: actual Rust 1.90.0 toolchain for default-stack root recovery regression")
    parser.add_argument("--with-kotlin-consumer", action="store_true",
                        help="also package and execute Kotlin/JVM local/witnessed owners and constructor lifecycle with selected C profiles (both by default)")
    parser.add_argument("--kotlin-java-home", type=Path, help="explicit JDK 25 installation for the Kotlin consumer")
    parser.add_argument("--kotlin-gradle-home", type=Path, help="explicit Gradle 9.8.0 installation for the Kotlin consumer")
    parser.add_argument("--with-android-jni-consumer", action="store_true",
                        help="also execute Android adapter packaged Java/JNI lifecycle against selected C profiles on macOS arm64 (both by default)")
    parser.add_argument("--android-java-home", type=Path, help="explicit JDK 25 installation for Android JNI host qualification")
    parser.add_argument("--witness-openssl-prefix", type=Path,
                        help="also require bidirectional witness TLS interoperability with this OpenSSL installation (bin/include/lib)")
    result = qualify(parser.parse_args())
    print(json.dumps({key: result[key] for key in ("completed", "partition_completed", "build_profiles", "archive", "resolution", "execution",
                                                  "c_consumer", "swift_consumer", "apple_package", "native_package", "kotlin_consumer", "android_jni_consumer", "release_claim_eligible") if key in result}, indent=2))


if __name__ == "__main__":
    main()
