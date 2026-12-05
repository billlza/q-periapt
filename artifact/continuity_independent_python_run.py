#!/usr/bin/env python3
"""Install a source-bound wheel outside checkout and run the registered owner.

The supplied native counterpart and provider are separately qualified inputs.
This is reference lifecycle qualification, not deployed account authentication.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile

from bounded_process import capture_output
from continuity_independent_python import PACKAGE, REFERENCE_CRYPTOGRAPHY_VERSION, inspect_wheel, require, verify_installation, verify_extension_session, verify_roster_profiles, verify_roster_capacity, verify_roster_revocation
from continuity_independent_python import verify_local_policy_profiles, verify_local_policy_boundary
from continuity_independent_python import verify_witness_policy_profiles, verify_witness_policy_boundary
from continuity_independent_python import DIRECTORY_CLI_PUBLIC_FILES, verify_directory_cli_result
from continuity_independent_composition import verify_composition, verify_capacity
from evidence_io import fresh_output_directory, parse_strict_json_bytes, read_regular_snapshot
from git_provenance import git_commit, run_git_bytes

ROOT = Path(__file__).resolve().parent.parent
SOURCE = ROOT / "research/continuity-openssl-peer"
WHEEL = PACKAGE + "-0.0.0-py3-none-any.whl"


def snapshot(path: Path, *, maximum=16 * 1024**2):
    return read_regular_snapshot(path, maximum=maximum, label="independent Python input")


def write_json(path: Path, value) -> None:
    with path.open("x") as stream:
        stream.write(json.dumps(value, indent=2) + "\n")


def runtime_files() -> list[Path]:
    return [*sorted((SOURCE / PACKAGE).glob("*.py")), *sorted(SOURCE.glob("*.py")),
            *sorted((SOURCE / "native/src").glob("*.rs")),
            *(SOURCE / n for n in ("native/Cargo.toml", "native/Cargo.lock", "requirements.txt"))]


def archived_inputs() -> dict[Path, int]:
    root = ROOT / "research/sdk-alpha1/evidence/20261018-independent-local-credential"
    # Only this declared old-writer capture has a larger input allowance.
    # Protocol modules, wheels and ordinary consumer inputs retain 16 MiB.
    return {root / "CAPTURE.zip": 32 * 1024**2, root / "CHECKS.json": 1024**2}


def source_inputs(commit: str) -> dict[str, str]:
    paths = runtime_files() + [SOURCE / name for name in
        ("pyproject.toml", "README.md", "LICENSE-APACHE", "LICENSE-MIT", "build-requirements.txt")]
    paths += [ROOT / "artifact" / name for name in (
        "continuity_independent_python.py", "continuity_independent_python_probe.py",
        "continuity_independent_python_run.py", "python_bootstrap.py", "bounded_process.py",
        "evidence_io.py", "git_provenance.py", "continuity_independent_composition.py")]
    archives = archived_inputs()
    paths += list(archives)
    result = {}
    for path in paths:
        name = path.relative_to(ROOT).as_posix()
        data = snapshot(path, maximum=archives.get(path, 16 * 1024**2))
        require(data.data == run_git_bytes(ROOT, ["show", commit + ":" + name]),
                "reference execution source differs from selected commit: " + name)
        result[name] = data.sha256
    return result


def copy(source: Path, target: Path, *, maximum=16 * 1024**2) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("xb") as stream:
        stream.write(snapshot(source, maximum=maximum).data)


def installed_files(path: Path) -> dict[str, bytes]:
    result = {}
    for item in path.rglob("*"):
        require(not item.is_symlink(), "installed reference contains a symlink")
        if item.is_file():
            result[item.relative_to(path).as_posix()] = snapshot(item).data
        else:
            require(item.is_dir(), "installed reference contains a special file")
    return result


def qualify(args: argparse.Namespace) -> dict:
    require(sys.implementation.name == "cpython" and sys.version_info[:2] == (3, 14),
            "reference qualification requires CPython 3.14")
    require((os.uname().sysname, os.uname().machine) in {("Darwin", "arm64"), ("Linux", "x86_64")},
            "reference qualification supports Apple Silicon and Linux x86_64")
    commit = git_commit(ROOT)
    before = source_inputs(commit)
    wheel = snapshot(args.wheel)
    require(args.wheel.name == WHEEL, "reference wheel filename differs")
    modules = {p.name: snapshot(p).data for p in sorted((SOURCE / PACKAGE).glob("*.py"))}
    expected = {name: hashlib.sha256(body).hexdigest() for name, body in modules.items()}
    files = inspect_wheel(wheel.data, modules,
                          {name: snapshot(SOURCE / name).data for name in ("LICENSE-APACHE", "LICENSE-MIT")},
                          snapshot(SOURCE / "README.md").data)
    native = snapshot(args.native)
    provider = args.provider_root.resolve(strict=True)
    require(provider.is_dir() and not provider.is_relative_to(ROOT), "provider must be outside checkout")
    output = fresh_output_directory(args.output, within=ROOT / "target", label="installed Python qualification")
    output.mkdir(parents=True, mode=0o700)
    outside = Path(tempfile.mkdtemp(prefix="qperiapt-installed-python-")).resolve()
    require(not outside.is_relative_to(ROOT), "Python consumer must be outside checkout")
    write_json(output / "LOCATION.json", {"path": str(outside)})
    application = outside / "research/continuity-openssl-peer"
    cache = outside / "private-cache"
    cache.mkdir(mode=0o700)
    environment = {k: v for k, v in os.environ.items()
                   if not k.startswith(("PYTHON", "PIP_", "DYLD_", "LD_"))}
    result = {"schema_version": 10, "kind": "qperiapt.independent_python_installation",
              "completed": False, "release_claim_eligible": False, "source_commit": commit,
              "source_inputs": before, "wheel_sha256": wheel.sha256, "native_sha256": native.sha256}

    def run(argv: list[str], label: str) -> None:
        with contextlib.chdir(outside):
            executed = capture_output(argv, timeout_seconds=900, maximum_stdout_bytes=1024**2,
                                      maximum_stderr_bytes=1024**2, environment=environment)
        (output / (label + ".stdout")).write_bytes(executed.stdout)
        (output / (label + ".stderr")).write_bytes(executed.stderr)
        write_json(output / (label + ".json"), {"argv": argv, "cwd": str(outside), "exit": executed.returncode})
        require(executed.returncode == 0 and not executed.stderr, "installed Python command failed: " + label)

    try:
        captured = output / WHEEL
        with captured.open("xb") as stream:
            stream.write(wheel.data)
        requirements = output / "wheel-requirements.txt"
        requirements.write_text(captured.as_uri() + " --hash=sha256:" + wheel.sha256 + "\n")
        run([sys.executable, "-I", "-m", "pip", "install", "--isolated", "--disable-pip-version-check",
             "--no-index", "--no-deps", "--no-compile", "--require-hashes", "--target", str(application),
             "-r", str(requirements)], "install")
        installed = installed_files(application)
        verify_installation(installed, files, wheel_url=captured.as_uri(), digest=wheel.sha256)
        write_json(output / "INSTALLED_FILES.json", {n: hashlib.sha256(b).hexdigest() for n, b in installed.items()})
        for path in runtime_files():
            if not path.is_relative_to(SOURCE / PACKAGE):
                copy(path, application / path.relative_to(SOURCE))
        for path, maximum in archived_inputs().items():
            copy(path, outside / path.relative_to(ROOT), maximum=maximum)
        copy(ROOT / "artifact/python_bootstrap.py", outside / "artifact/python_bootstrap.py")
        copy(ROOT / "artifact/evidence_io.py", outside / "artifact/evidence_io.py")
        copy(ROOT / "artifact/continuity_independent_python_probe.py", outside / "probe.py")
        write_json(output / "EXPECTED_MODULES.json", expected)
        interpreter = [sys.executable, "-I", "-S", "-B", "-X", "pycache_prefix=" + str(cache),
                       str(outside / "artifact/python_bootstrap.py")]
        probe = [*interpreter, str(outside / "probe.py"), str(application), str(provider), str(ROOT),
                 str(output / "EXPECTED_MODULES.json"), str(output / "PROVENANCE.json")]
        run(probe, "probe")
        run([*interpreter, str(application / "one_time_publication_checks.py"),
             "--provider-root", str(provider), "--native", str(args.native),
             "--output", str(output / "one-time-publication")],
            "one-time-publication")
        one_time = parse_strict_json_bytes(snapshot(output / "one-time-publication/RESULT.json").data,
                                           label="installed one-time publication selection")
        one_time_sources = ("one_time_publication_checks.py",
                            PACKAGE + "/one_time_publication.py", PACKAGE + "/authority.py")
        require(one_time["schema"] == "qperiapt-one-time-publication-checks/1"
                and one_time["source_sha256"] == {name: snapshot(SOURCE / name).sha256 for name in one_time_sources}
                and one_time["one_time_session_or_directory_lease_qualified"] is False
                and one_time["private_keys_exported"] is False
                and one_time["native_sha256"] == native.sha256
                and one_time["native_publication_selection_matched"] is True
                and one_time["provider"]["cryptography"] == REFERENCE_CRYPTOGRAPHY_VERSION
                and one_time["public_case_sha256"] == snapshot(output / "one-time-publication/PUBLIC_CASE.json").sha256,
                "installed one-time publication implementation or scope differs")
        run([*interpreter, str(application / "directory_lease_checks.py"),
             "--provider-root", str(provider), "--native", str(args.native),
             "--publication-case", str(output / "one-time-publication/PUBLIC_CASE.bin"),
             "--output", str(output / "directory-lease")], "directory-lease")
        lease = parse_strict_json_bytes(snapshot(output / "directory-lease/RESULT.json").data,
                                        label="installed independent directory lease")
        lease_sources = ("directory_lease_checks.py", PACKAGE + "/directory_lease.py", PACKAGE + "/wire.py")
        require(lease["schema"] == "qperiapt-independent-directory-lease-checks/1"
                and lease["source_sha256"] == {name: snapshot(SOURCE / name).sha256 for name in lease_sources}
                and lease["native_sha256"] == native.sha256
                and lease["publication_case_sha256"] == snapshot(output / "one-time-publication/PUBLIC_CASE.bin").sha256
                and type(lease["rust_signed_receipts_verified"]) is int and lease["rust_signed_receipts_verified"] == 3
                and lease["rust_canonical_conflict_matched"] is True
                and type(lease["receipt_bytes"]) is int and lease["receipt_bytes"] == 5173
                and type(lease["conflict_bytes"]) is int and lease["conflict_bytes"] == 10354
                and lease["historical_only"] is True
                and lease["durable_allocation_or_session_qualified"] is False
                and lease["private_keys_exported"] is False and lease["release_claim_eligible"] is False
                and lease["provider"]["cryptography"] == REFERENCE_CRYPTOGRAPHY_VERSION,
                "installed directory lease implementation or scope differs")
        # The source-built CLI already committed these original public receipts.
        # This isolated wheel consumer receives no ledger, signer, wrapping key or policy.
        cli_public = args.directory_cli_public.resolve(strict=True)
        require({path.name for path in cli_public.iterdir()} == DIRECTORY_CLI_PUBLIC_FILES,
                "directory CLI input must contain only the closed public set")
        copied_public = outside / "directory-cli-public"
        copied_public.mkdir(mode=0o700)
        cli_hashes = {}
        for path in sorted(cli_public.iterdir()):
            data = snapshot(path, maximum=256 * 1024)
            copy(path, copied_public / path.name, maximum=256 * 1024)
            cli_hashes[path.name] = data.sha256
        run([*interpreter, str(application / "directory_cli_checks.py"),
             "--provider-root", str(provider), "--input", str(copied_public),
             "--output", str(output / "directory-cli")], "directory-cli")
        directory_cli = parse_strict_json_bytes(snapshot(output / "directory-cli/RESULT.json").data,
                                                label="installed actual directory CLI receipts")
        verify_directory_cli_result(directory_cli,
            {name: snapshot(SOURCE / name).sha256 for name in
             ("directory_cli_checks.py", PACKAGE + "/directory_lease.py", PACKAGE + "/wire.py")},
            cli_hashes, str(application / PACKAGE / "directory_lease.py"))
        require({path.name: snapshot(path, maximum=256 * 1024).sha256 for path in cli_public.iterdir()} == cli_hashes,
                "directory CLI public inputs changed")
        run([*interpreter, str(application / "registration_checks.py"), "--provider-root", str(provider),
             "--native", str(args.native), "--output", str(output / "registration")], "registration")
        observed = parse_strict_json_bytes(snapshot(output / "registration/RESULT.json").data, label="installed registration")
        current = {p.relative_to(SOURCE).as_posix(): snapshot(p).sha256 for p in runtime_files()}
        require(observed["source_files"] == current and observed["native_sha256"] == native.sha256,
                "installed registration source or native identity differs")
        require(observed["local"] == {"workers": 42, "native_commands": 15, "process_kills": 10}
                and observed["witness"] == {"workers": 50, "native_commands": 210, "process_kills": 11},
                "installed registration workload differs")
        run([*interpreter, str(application / "enrollment_session_checks.py"),
             "--implementation-root", str(application), "--provider-root", str(provider),
             "--native", str(args.native), "--output", str(output / "client-session")], "client-session")
        client_session = parse_strict_json_bytes(snapshot(output / "client-session/RESULT.json").data,
                                                label="installed enrollment client session")
        refusals = ["configuration-directory-alias", "prepared-child-refuses-roster-retarget",
                    "closed-client-revokes-child", "nested-client-operation",
                    "callback-close-withholds-result", "outer-directory-admission", "repaired-path-does-not-revive-child"]
        require(client_session["completed"] is True and client_session["provider"] == REFERENCE_CRYPTOGRAPHY_VERSION
                and client_session["implementation"] == str(application / PACKAGE / "enrollment_client.py")
                and client_session["native_sha256"] == native.sha256
                and client_session["profiles"] == [
                    {"completed": True, "profile": "local", "witness_requests": 0,
                     "native_commands": 7, "refusal_cases": refusals},
                    {"completed": True, "profile": "witness", "witness_requests": 122,
                     "native_commands": 134, "refusal_cases": refusals + ["original-write-result-unknown"]}],
                "installed enrollment client session workload or implementation differs")
        run([*interpreter, str(application / "enrollment_extension_session.py"),
             "--implementation-root", str(application), "--provider-root", str(provider),
             "--native", str(args.native), "--output", str(output / "extension-session")], "extension-session")
        extension_session = parse_strict_json_bytes(snapshot(output / "extension-session/RESULT.json").data,
                                                   label="installed post-expiry enrollment session")
        verify_extension_session(extension_session,
                                 implementation=str(application / PACKAGE / "enrollment_client.py"),
                                 native_sha256=native.sha256)
        run([*interpreter, str(application / "peer_intermediate_checks.py"),
             "--provider-root", str(provider), "--native", str(args.native),
             "--output", str(output / "peer-intermediate")], "peer-intermediate")
        intermediate = parse_strict_json_bytes(snapshot(output / "peer-intermediate/RESULT.json").data,
                                              label="installed intermediate peer")
        require(intermediate["source_files"] == current and intermediate["native_sha256"] == native.sha256
                and intermediate["profiles"] == {
                    "local": {"worker_operations": 21, "native_commands": 10},
                    "witness": {"worker_operations": 21, "native_commands": 148}},
                "installed intermediate peer source or workload differs")
        for label in ("local", "witness"):
            row = parse_strict_json_bytes(snapshot(output / "peer-intermediate" / label / "RESULT.json").data,
                                         label="installed intermediate peer recovery")
            require(row["local_owner_original_mismatch_refused"] is True
                    and len(row["direct_refusals"]) == 9
                    and len([op for op in row["worker_operations"] if op.get("signal") == "SIGKILL"
                             and op.get("cut") == "committed:intent"]) == 1,
                    "installed intermediate peer authority or recovery differs")
        account_results = {}
        account_profiles = {
            "shared_account_checks": {
                str(count): {"workers": 41, "native_commands": 9, "process_kills": 6}
                for count in (3, 32)},
            "witness_account_checks": {
                f"{count}-{closed}": {"workers": 35 if closed else 32,
                                     "native_commands": 128 if closed else 125,
                                     "process_kills": 4}
                for count in (3, 32) for closed in (False, True)}}
        for driver, profiles in account_profiles.items():
            run([*interpreter, str(application / (driver + ".py")),
                 "--provider-root", str(provider), "--native", str(args.native),
                 "--output", str(output / driver)], driver)
            row = parse_strict_json_bytes(snapshot(output / driver / "RESULT.json").data,
                                         label="installed common account")
            require(row["source_files"] == current and row["native_sha256"] == native.sha256
                    and row["profiles"] == profiles,
                    "installed common account source or workload differs: " + driver)
            account_results[driver] = row
        run([*interpreter, str(application / "roster_capacity_checks.py"),
             "--provider-root", str(provider), "--native", str(args.native),
             "--output", str(output / "roster-capacity")], "roster-capacity")
        capacity = parse_strict_json_bytes(snapshot(output / "roster-capacity/RESULT.json").data,
                                          label="installed full roster maintenance")
        require(capacity["source_files"] == current and capacity["native_sha256"] == native.sha256,
                "installed full roster source or native identity differs")
        verify_roster_capacity(capacity)
        account_results["roster_capacity"] = capacity
        run([*interpreter, str(application / "account_boundary_checks.py"),
             "--provider-root", str(provider), "--native", str(args.native),
             "--output", str(output / "account-boundary")], "account-boundary")
        boundary = parse_strict_json_bytes(snapshot(output / "account-boundary/RESULT.json").data,
                                           label="installed common account boundaries")
        require(boundary["source_files"] == current and boundary["native_sha256"] == native.sha256
                and boundary["expiry"]["earliest_expiry"] == 275
                and boundary["expiry"]["local_expiry"] == 300
                and boundary["expiry"]["observed_expiry"]["status"] == "ExpiredUncommitted"
                and boundary["capacity"]["members"] == 32
                and boundary["capacity"]["traffic_bytes"] == 2031616
                and boundary["capacity"]["rows"] == 123
                and boundary["capacity"]["large_pending_image_bytes"] > 3 * 1024 * 1024,
                "installed common account expiry or unchanged business allowance differs")
        account_results["boundaries"] = boundary
        run([*interpreter, str(application / "shared_pending_checks.py"),
             "--provider-root", str(provider), "--native", str(args.native),
             "--output", str(output / "shared-pending")], "shared-pending")
        pending = parse_strict_json_bytes(snapshot(output / "shared-pending/RESULT.json").data,
                                          label="installed common pending recovery")
        require(pending["source_files"] == current and pending["native_sha256"] == native.sha256
                and [(row["members"], row["already_applied_first"]) for row in pending["profiles"]]
                    == [(3, False), (3, True), (32, False), (32, False)]
                and all(row["process_kills"] == 8 and row["query_only_confirmations"] == [5, 5]
                        and row["metadata_bytes"][1] > row["metadata_bytes"][0]
                        for row in pending["profiles"])
                and pending["profiles"][-1]["metadata_bytes"][1] > 1024 * 1024
                and pending["profiles"][-1]["full_business_bytes"] == 2031616
                and pending["profiles"][-1]["full_business_rows"] == 123,
                "installed common pending recovery source or workload differs")
        account_results["pending_recovery"] = pending
        run([*interpreter, str(application / "shared_migration_checks.py"),
             "--provider-root", str(provider), "--native", str(args.native),
             "--output", str(output / "shared-migration")], "shared-migration")
        migration = parse_strict_json_bytes(snapshot(output / "shared-migration/RESULT.json").data,
                                            label="installed archived common migration")
        require(migration["source_files"] == current and migration["native_sha256"] == native.sha256
                and [row["members"] for row in migration["profiles"]] == [3, 32]
                and all(row["original_format"] == 5 and row["migrated_format"] == 9
                        and row["workers"] == 15 and row["native_commands"] == 4
                        and row["process_kills"] == 2 for row in migration["profiles"]),
                "installed archived common migration source or workload differs")
        account_results["migration"] = migration
        run([*interpreter, str(application / "shared_witness_expiry_checks.py"),
             "--provider-root", str(provider), "--native", str(args.native),
             "--output", str(output / "shared-witness-expiry")], "shared-witness-expiry")
        expiry = parse_strict_json_bytes(snapshot(output / "shared-witness-expiry/RESULT.json").data,
                                         label="installed prepared companion expiry")
        require(expiry["source_files"] == current and expiry["native_sha256"] == native.sha256
                and [row["members"] for row in expiry["profiles"]] == [3, 32]
                and all(row["local_expiry"] == 300 and row["earliest_companion_expiry"] == 275
                        and row["terminal"] == "Closed" and row["expiry_attempt_kinds"] == [6]
                        and row["commit_dispatched_after_expiry"] is False
                        and row["workers"] == 20 and row["native_commands"] == 46
                        and row["process_kills"] == 2 for row in expiry["profiles"]),
                "installed prepared companion expiry source or workload differs")
        account_results["prepared_expiry"] = expiry
        for driver, boundary in [("roster_refresh_checks", False), ("roster_boundary_checks", True)]:
            run([*interpreter, str(application / (driver + ".py")),
                 "--provider-root", str(provider), "--native", str(args.native),
                 "--output", str(output / driver)], driver)
            row = parse_strict_json_bytes(snapshot(output / driver / "RESULT.json").data,
                                         label="installed original roster maintenance")
            require(row["source_files"] == current and row["native_sha256"] == native.sha256,
                    "installed roster source or native identity differs")
            verify_roster_profiles(row, boundary=boundary)
            account_results[driver] = row
        run([*interpreter, str(application / "roster_revocation_checks.py"),
             "--provider-root", str(provider), "--native", str(args.native),
             "--output", str(output / "roster-revocation")], "roster-revocation")
        revoked = parse_strict_json_bytes(snapshot(output / "roster-revocation/RESULT.json").data,
                                         label="installed common peer revocation")
        require(revoked["source_files"] == current and revoked["native_sha256"] == native.sha256,
                "installed peer revocation source or native identity differs")
        verify_roster_revocation(revoked)
        account_results["peer_revocation"] = revoked
        policy_results = {}
        witness_policy_results = {}
        for driver, verify, destination in [("local_policy_checks", verify_local_policy_profiles, policy_results),
                ("local_policy_boundary_checks", verify_local_policy_boundary, policy_results),
                ("witness_policy_checks", verify_witness_policy_profiles, witness_policy_results),
                ("witness_policy_boundary_checks", verify_witness_policy_boundary, witness_policy_results)]:
            run([*interpreter, str(application / (driver + ".py")),
                 "--provider-root", str(provider), "--native", str(args.native),
                 "--output", str(output / driver)], driver)
            row = parse_strict_json_bytes(snapshot(output / driver / "RESULT.json").data,
                                         label="installed local policy renewal")
            require(row["source_files"] == current and row["native_sha256"] == native.sha256,
                    "installed local policy source or native identity differs")
            verify(row)
            destination[driver] = row
        run([*interpreter, str(application / "policy_composition_checks.py"),
             "--provider-root", str(provider), "--native", str(args.native),
             "--output", str(output / "policy-composition")], "policy-composition")
        composition = parse_strict_json_bytes(snapshot(output / "policy-composition/RESULT.json").data,
                                              label="installed policy credential roster composition")
        require(composition["source_files"] == current and composition["native_sha256"] == native.sha256,
                "installed composition source or native identity differs")
        verify_composition(composition)
        run([*interpreter, str(application / "policy_composition_capacity_checks.py"),
             "--provider-root", str(provider), "--native", str(args.native),
             "--output", str(output / "policy-composition-capacity")], "policy-composition-capacity")
        composition_capacity = parse_strict_json_bytes(snapshot(output / "policy-composition-capacity/RESULT.json").data,
                                                       label="installed full policy credential roster composition")
        require(composition_capacity["source_files"] == current and composition_capacity["native_sha256"] == native.sha256,
                "installed full composition source or native identity differs")
        verify_capacity(composition_capacity)
        # The consumer adds only declared test files; pip's installed files and
        # all copied inputs must remain byte-identical after real process cuts.
        after = installed_files(application)
        harness = {p.relative_to(SOURCE).as_posix(): snapshot(p).data for p in runtime_files()
                   if not p.is_relative_to(SOURCE / PACKAGE)}
        require(after == installed | harness and not any(cache.iterdir()), "installed consumer files or cache changed")
        for path, maximum in archived_inputs().items():
            name = path.relative_to(ROOT).as_posix()
            require(snapshot(outside / name, maximum=maximum).sha256 == before[name],
                    "copied archived migration input changed")
        require(source_inputs(commit) == before and git_commit(ROOT) == commit
                and snapshot(args.wheel).sha256 == wheel.sha256 and snapshot(args.native).sha256 == native.sha256,
                "Python qualification inputs changed")
        result.update(completed=True, sources_unchanged=True, modules=expected,
                      registration={label: observed[label] for label in ("local", "witness")},
                      client_session=client_session, extension_session=extension_session,
                      intermediate_peer=intermediate, common_account=account_results, local_policy=policy_results,
                      witness_policy=witness_policy_results, policy_composition=composition,
                      directory_cli=directory_cli,
                      policy_composition_capacity=composition_capacity,
                      provider=observed["provider"])
    except BaseException as error:
        result["failure"] = {"type": type(error).__name__, "message": str(error)}
        raise
    finally:
        write_json(output / "PYTHON_INSTALLATION.json", result)
    return result


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("wheel", "provider-root", "native", "directory-cli-public", "output"):
        parser.add_argument("--" + name, type=Path, required=True)
    args = parser.parse_args()
    args.wheel = args.wheel.resolve(strict=True)
    args.native = args.native.resolve(strict=True)
    result = qualify(args)
    print(json.dumps({key: result[key] for key in ("completed", "wheel_sha256", "native_sha256", "registration")}))


if __name__ == "__main__":
    main()
