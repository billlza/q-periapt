"""Accept every target profile and its complete suite before SARIF publication."""
from __future__ import annotations

import argparse
from dataclasses import dataclass
import os
from pathlib import Path
import re

import codeql_rust_plan as plan
import codeql_rust_quality as quality
from codeql_rust_profile import (COMPILER, QUERY_VERSION, ROOT, TARGETS, VERSION,
                                 profile_host, validate_sarif, validate_linux_query_memory)
from codeql_rust_transfer import validate_transfer_record, validate_qualified_inputs
from codeql_target_coverage import MacroProfile, parse_macro_calls, validate_active_macro_coverage, validate_macro_profiles
from evidence_io import parse_strict_json_bytes
import rust_sdk_profile as sdk


_NO_DIGEST = object()


def read_json(path: Path, *, maximum=16 * 1024**2, expected_sha256: object = _NO_DIGEST,
              mismatch: str = "quality result bytes differ"):
    # Decode exactly the bytes whose digest was checked. Missing and null
    # receipt fields must never opt out of the digest check.
    snapshot = sdk.snapshot(path, maximum=maximum)
    if expected_sha256 is not _NO_DIGEST:
        sdk.require(snapshot.sha256 == expected_sha256, mismatch)
    return parse_strict_json_bytes(snapshot.data, label=path.name)


def read_rows(path: Path, *, expected_sha256: object = _NO_DIGEST):
    rows = read_json(path, expected_sha256=expected_sha256)
    sdk.require(isinstance(rows, list) and all(isinstance(row, list) for row in rows), "invalid quality result rows")
    return rows


def latest_profile_directories(parent: Path, attempt: int) -> dict[str, Path]:
    selected = {}
    entries = list(parent.iterdir())
    sdk.require(len(entries) <= 100, "too many profile artifacts")
    for path in entries:
        match = re.fullmatch(r"codeql-rust-profile-(native|wasm|macos|windows)-([1-9][0-9]*)", path.name)
        sdk.require(match is not None and path.is_dir() and not path.is_symlink(), "unexpected profile artifact")
        name, generation = match[1], int(match[2])
        sdk.require(generation <= attempt, "profile artifact is from a future run attempt")
        if name not in selected or generation > selected[name][0]:
            selected[name] = (generation, path)
    sdk.require(set(selected) == set(TARGETS), "Linux, WASM, macOS and Windows artifacts are all required")
    # A failed newer artifact is never replaced by an older successful result.
    return {name: item[1] for name, item in selected.items()}


@dataclass(frozen=True)
class ValidatedProfile:
    macros: MacroProfile
    sarif: bytes
    profile_sha256: str
    analysis_sha256: str


def rust_source_digests(root: Path) -> dict[str, str]:
    return {path: sdk.snapshot(root / path, maximum=5 * 1024**2).sha256
            for path in sorted(quality.tracked_rust_paths(root))}


@dataclass(frozen=True)
class PublicationCheckout:
    source: dict[str, str]
    quality_queries: dict[str, str]
    quality_pack: str
    quality_lock: str
    pinned: dict


def read_checkout(root: Path) -> PublicationCheckout:
    pack = root / "artifact/codeql-rust-quality"
    return PublicationCheckout(
        rust_source_digests(root),
        {path.name: sdk.snapshot(path).sha256 for path in sorted(pack.glob("*.ql"))},
        sdk.snapshot(pack / "qlpack.yml").sha256,
        sdk.snapshot(pack / "codeql-pack.lock.yml").sha256,
        read_json(root / "artifact/codeql_rust_queries.json"),
    )


def validate_profile_artifact(directory: Path, name: str, root: Path,
                              expected_commit: str, run_id: str, attempt: int, *,
                              summary_plan_mode: str = "none") -> MacroProfile:
    return _read_validated_profile(directory, name, read_checkout(root), expected_commit,
                                   run_id, attempt, summary_plan_mode).macros


def _read_validated_profile(directory: Path, name: str, checkout: PublicationCheckout,
                            expected_commit: str, run_id: str, attempt: int,
                            summary_plan_mode: str) -> ValidatedProfile:
    profile_snapshot = sdk.snapshot(directory / "PROFILE.json", maximum=16 * 1024**2)
    analysis_snapshot = sdk.snapshot(directory / "ANALYSIS.json", maximum=16 * 1024**2)
    profile = parse_strict_json_bytes(profile_snapshot.data, label="PROFILE.json")
    analysis = parse_strict_json_bytes(analysis_snapshot.data, label="ANALYSIS.json")
    sdk.require(isinstance(profile, dict) and isinstance(analysis, dict), "invalid profile result")
    sdk.require(profile.get("schema") == 1 and profile.get("profile") == name
                and profile.get("target") == TARGETS[name]
                and profile.get("source_commit") == expected_commit
                and profile.get("run_id") == run_id, "profile source or workflow identity differs")
    origin_generation = profile.get("run_attempt")
    generation = analysis.get("run_attempt")
    sdk.require(analysis.get("profile") == name and analysis.get("target") == TARGETS[name]
                and analysis.get("source_commit") == expected_commit and analysis.get("run_id") == run_id,
                "analysis source or workflow identity differs")
    plan.validate_publication(directory, analysis, expected_mode=summary_plan_mode)
    sdk.require(isinstance(origin_generation, str)
                and re.fullmatch(r"[1-9][0-9]*", origin_generation) is not None
                and isinstance(generation, str) and re.fullmatch(r"[1-9][0-9]*", generation) is not None
                and int(origin_generation) <= int(generation) <= attempt
                and directory.name == f"codeql-rust-profile-{name}-{generation}",
                "origin or analysis attempt identity differs")
    sdk.require(profile.get("codeql_version") == analysis.get("codeql_version") == VERSION
                and profile.get("compiler") == COMPILER and analysis.get("query_pack") == QUERY_VERSION,
                "analysis toolchain identity differs")
    origin = quality.hosted_configuration(profile_host(name))
    sdk.require(profile.get("compiler_host") == origin.compiler_host
                and type(profile.get("query_threads")) is int and profile["query_threads"] == origin.threads
                and type(profile.get("query_ram_mb")) is int and profile["query_ram_mb"] == origin.ram_mb,
                "origin host or resource budget differs")
    configuration = quality.hosted_configuration("linux")
    sdk.require(analysis.get("analysis_host") == configuration.platform
                and type(analysis.get("query_threads")) is int and analysis["query_threads"] == configuration.threads
                and type(analysis.get("query_ram_mb")) is int and analysis["query_ram_mb"] == configuration.ram_mb,
                "analysis host or resource budget differs")
    sdk.require(profile.get("active_target_quality_passed") is True
                and profile.get("paired_target_quality_passed") is False
                and analysis.get("completed") is True and analysis.get("upload_performed") is False,
                "analysis did not complete before publication")
    sdk.require(analysis.get("profile_sha256") == profile_snapshot.sha256,
                "analysis is not bound to this profile")
    transfer = directory / "TRANSFER.json"
    if name == "macos":
        anchor = os.environ.get("CODEQL_TRANSFER_SHA256", "")
        anchored_generation = os.environ.get("CODEQL_TRANSFER_ATTEMPT", "")
        sdk.require(re.fullmatch(r"[0-9a-f]{64}", anchor) is not None
                    and anchored_generation == origin_generation,
                    "macOS transfer job-output identity differs")
        mismatch = "macOS analysis is not bound to the anchored transfer"
        sdk.require(analysis.get("transfer_sha256") == anchor, mismatch)
        record = read_json(transfer, expected_sha256=anchor, mismatch=mismatch)
        inputs_snapshot = sdk.snapshot(directory / "EXTRACTION_INPUTS.json")
        inputs = parse_strict_json_bytes(inputs_snapshot.data, label="publication extraction inputs")
        validate_transfer_record(record, inputs, inputs_snapshot.sha256,
                                 expected_commit=expected_commit, run_id=run_id,
                                 analysis_attempt=int(generation))
        validate_qualified_inputs(inputs, inputs_snapshot.sha256, profile, analysis_attempt=int(generation))
    else:
        sdk.require("transfer_sha256" not in analysis and not transfer.exists() and not transfer.is_symlink(),
                    "local Linux profile cannot claim a macOS transfer")
    memory = read_json(directory / "QUERY_MEMORY.json", expected_sha256=analysis.get("query_memory_sha256"),
                       mismatch="Linux analysis is not bound to its evaluator memory record")
    validate_linux_query_memory(memory, name)
    source = checkout.source
    sdk.require(profile.get("source_sha256") == source, "profile Rust source bytes differ")
    compiled = profile.get("compiled_sources")
    sdk.require(isinstance(compiled, dict) and compiled and set(compiled) <= source.keys()
                and all(source[path] == digest for path, digest in compiled.items()),
                "compiler source identity differs")
    sdk.require(profile.get("quality_queries_sha256") == checkout.quality_queries
                and profile.get("quality_pack_sha256") == checkout.quality_pack
                and profile.get("quality_lock_sha256") == checkout.quality_lock,
                "profile quality query bytes differ")
    metric_rows = read_rows(directory / "Metrics.json")
    metrics = quality._parse_metrics(metric_rows)
    sdk.require(profile.get("metrics") == metrics, "profile metrics differ")
    paths = quality._parse_extracted_paths(read_rows(
        directory / "ExtractedPaths.json", expected_sha256=profile.get("extracted_paths_sha256")))
    quality.validate_extraction_quality(frozenset(source), paths, metrics)
    mismatch = "full security query inventory differs"
    inventory = read_json(directory / "QUERY_INVENTORY.json",
                          expected_sha256=analysis.get("query_inventory_sha256"), mismatch=mismatch)
    sdk.require(checkout.pinned == {"codeql_version": VERSION, "query_pack": QUERY_VERSION, "queries": inventory},
                mismatch)
    results = analysis.get("query_result_sha256")
    sdk.require(isinstance(results, dict) and set(results) == set(inventory)
                and all(isinstance(digest, str) and re.fullmatch(r"[0-9a-f]{64}", digest)
                        for digest in results.values()), "full query result census is incomplete")
    sarif = sdk.snapshot(directory / "results.sarif", maximum=64 * 1024**2)
    sdk.require(analysis.get("sarif_sha256") == sarif.sha256,
                "SARIF differs from the completed analysis")
    validate_sarif(parse_strict_json_bytes(sarif.data, label="results.sarif"), name)
    result = MacroProfile(TARGETS[name], source, frozenset(compiled),
                          parse_macro_calls(read_rows(
                              directory / "MacroCalls.json", expected_sha256=profile.get("macro_census_sha256"))),
                          metrics["source_macro_calls"], metrics["unresolved_source_macro_calls"])
    validate_active_macro_coverage(result)
    return ValidatedProfile(result, sarif.data, profile_snapshot.sha256, analysis_snapshot.sha256)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inputs", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--summary-plan-mode", choices=plan.MODES, default="none")
    args = parser.parse_args()
    expected = os.environ.get("CODEQL_EXPECTED_COMMIT", "")
    run_id = os.environ.get("GITHUB_RUN_ID", "")
    attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
    sdk.require(re.fullmatch(r"[1-9][0-9]*", run_id) is not None
                and re.fullmatch(r"[1-9][0-9]*", attempt) is not None, "missing workflow identity")
    quality.require_clean_checkout(expected)
    quality.require_repository_target_absent()
    directories = latest_profile_directories(args.inputs.resolve(strict=True), int(attempt))
    # The four receipts must match the same checkout, verified again before the job uploads.
    checkout = read_checkout(ROOT)
    profiles = {name: _read_validated_profile(directories[name], name, checkout, expected, run_id,
                                              int(attempt), args.summary_plan_mode)
                for name in TARGETS}
    result = validate_macro_profiles([profile.macros for profile in profiles.values()])
    args.output.mkdir()
    for name, profile in profiles.items():
        with (args.output / (name + ".sarif")).open("xb") as output:
            output.write(profile.sarif)
    paired = {
        "completed": True, "source_commit": expected, "run_id": run_id,
        "profile_inputs": {name: {"directory": directories[name].name,
                                  "profile_sha256": profile.profile_sha256,
                                  "analysis_sha256": profile.analysis_sha256}
                           for name, profile in profiles.items()}, "macro_coverage": result,
    }
    if args.summary_plan_mode == "official":
        paired.update(summary_plan_mode="official",
                      summary_plan_manifest_sha256=plan.expected_identity()["manifest_sha256"])
    sdk.write_json(args.output / "PAIRED_QUALITY.json", paired)
    quality.require_clean_checkout(expected)
    print("CODEQL_RUST_PAIRED_QUALITY_PASS", flush=True)


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError) as exc:
        raise SystemExit("error: Rust analysis publication: " + str(exc)) from exc
