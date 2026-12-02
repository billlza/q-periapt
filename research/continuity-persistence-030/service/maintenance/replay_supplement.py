"""Replay the matched service windows, diagnostic traces and primitive outputs."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy


HERE = Path(__file__).resolve().parent
EVIDENCE = HERE / "evidence"


def read(path):
    return json.loads(path.read_bytes())


def verify_vectors():
    directory = EVIDENCE / "20261202-permutation/primitives"
    receipt = read(directory / "RESULTS.json")
    source = (directory / "vectors.stdout").read_bytes()
    if hashlib.sha256(source).hexdigest() != receipt["vector_output_sha256"]:
        raise ValueError("recorded SHAKE output differs")
    if hashlib.sha256((directory / "native-tests.stdout").read_bytes()).hexdigest() != receipt["native_log_sha256"]:
        raise ValueError("recorded backend test output differs")
    sizes = (0, 1, 135, 136, 137, 167, 168, 169, 272, 336, 4096)
    lengths = (0, 1, 32, 64, 135, 136, 137, 168, 169, 500)
    observed = []
    for size in sizes:
        message = bytes((i * 17 + 3) % 251 for i in range(size))
        for width, constructor in ((128, hashlib.shake_128), (256, hashlib.shake_256)):
            for length in lengths:
                observed.append(f"{width},{size},{length},{constructor(message).hexdigest(length)}")
    if source.decode("ascii").splitlines() != observed or len(observed) != receipt["shake_vectors"]:
        raise ValueError("independent SHAKE calculation differs")
    return len(observed)


def verify_release_recovery(directory, revision):
    inputs = read(directory / "020-maintenance/inputs.json")["candidate"]
    build = read(directory / "build-provenance.json")
    recovery = read(directory / "release-recovery.json")
    proof = directory / "recovery/proof/RESULTS.json"
    if not (
        inputs["product_revision"] == revision == build["revision"] == recovery["source"]
        and build["isolated_target"] and recovery["isolated_cargo_target"]
        and {"q-periapt-host-store", "q-periapt-continuity"} <= set(build["product_packages_rebuilt"])
        and all(build["binaries"][name] == digest for name, digest in inputs["binaries"].items())
        and hashlib.sha256(proof.read_bytes()).hexdigest() == recovery["original_proof_sha256"]
    ):
        raise ValueError("release build or recovery receipt differs from the timed input")
    raw = read(proof)
    cuts = recovery["physical_cuts"]
    if not (
        raw["maintenance_default"] and raw["isolated_cargo_target"]
        and raw["product_revision"] == revision and raw["direct_media_cuts"] == cuts
        and set(cuts) == {"before-order", "after-order", "before-full", "after-full", "failed-full"}
        and cuts["before-order"] == cuts["after-order"] == "old" and cuts["after-full"] == "new"
        and len(set(recovery["controls"])) == 19 and raw["controls"] == recovery["controls"]
        and recovery["physical_tests_passed"] == 10 and len(raw["mixed_version"]) == 3
        and raw["mixed_version"] == recovery["mixed_version"]
        and all(row["exact_outbox"] and row["original_context"] and row["unknown_commit_reconciled"]
                and row["fresh_bootstrap_refused"] and row["application_readbacks"] == 2
                for row in raw["mixed_version"].values())
    ):
        raise ValueError("incomplete release recovery or physical-file coverage")
    mobile = directory / "android-native"
    if mobile.is_dir():
        observation = read(mobile / "OBSERVATION.json")
        if observation["source"] != revision:
            raise ValueError("native Android observation covers a different release")
        if observation["completed"]:
            result_file, build_file = mobile / "RESULTS.json", mobile / "BUILD.json"
            result, build, wires = read(result_file), read(build_file), read(mobile / "WIRE.json")
            original = bytes.fromhex(wires["original_ciphertext_hex"])
            if not (
                result == observation["result"] and build == observation["native_build"]
                and hashlib.sha256(result_file.read_bytes()).hexdigest() == observation["result_sha256"]
                and hashlib.sha256(build_file.read_bytes()).hexdigest() == result["android_build_receipt_sha256"] == observation["native_build_sha256"]
                and result["product_revision"] == revision and result["host_binaries"] == raw["binaries"]
                and build["isolated_cargo_target"] and build["target"] == "aarch64-linux-android"
                and build["binary_sha256"] == result["android_binaries"]["candidate"] != result["android_binaries"]["release"]
                and result["original_context"] and result["exact_outbox"] and result["unknown_commit_reconciled"]
                and result["fresh_bootstrap_refused"] and result["remote_effect_records"] == 1 and result["application_readbacks"] == 2
                and 0 < len(original) == observation["original_and_reopened_ciphertext_bytes"] <= 4096
                and original == bytes.fromhex(wires["restored_ciphertext_hex"])
                and hashlib.sha256(original).hexdigest() == observation["original_and_reopened_ciphertext_sha256"]
            ):
                raise ValueError("physical Android build, original message, or receiver readback differs")
        elif observation.get("unavailable") is not True:
            raise ValueError("physical Android run lacks an explicit outcome")


def verify_mixed_order(directory):
    qualification = read(directory / "qualification.json")
    control, treatment = qualification["control"], qualification["treatment"]
    proof_path = directory / "recovery/proof/RESULTS.json"
    proof = read(proof_path)
    facts = read(directory / "release-recovery.json")
    sources = read(HERE / "mixed-order-inputs.json")
    expected = {
        "a_durable_waiter_promotes_an_ordering_leaders_command",
        "a_full_after_an_ordering_snapshot_needs_a_later_full_success",
        "a_file_order_and_a_durable_peer_survive_one_promoted_media_flush",
    }
    if not (
        qualification["source"] == control["product_revision"] == treatment["product_revision"] == proof["product_revision"]
        and control["treatment"] == "maintenance" and treatment["treatment"] == "mixed-order"
        and control["release_lock"] == treatment["release_lock"]
        and control["product_archives"] == treatment["product_archives"] and len(treatment["product_archives"]) == 13
        and sources["mixed-order"] == treatment["file_completion_sources"] == proof["storage_sources"]
        and sources["patch"] == hashlib.sha256((HERE.parent / "mixed-order-flush.patch").read_bytes()).hexdigest()
        and set(proof["mixed_media_tests"]) == expected
        and facts["physical_tests_passed"] == 13 and proof["isolated_cargo_target"]
        and qualification["recovery_receipt_sha256"] == facts["original_proof_sha256"] == hashlib.sha256(proof_path.read_bytes()).hexdigest()
        and len(set(proof["controls"])) == 19 and len(proof["mixed_version"]) == 3
        and all(row["unknown_commit_reconciled"] and row["exact_outbox"] and row["original_context"]
                and row["fresh_bootstrap_refused"] and row["application_readbacks"] == 2 for row in proof["mixed_version"].values())
        and facts["physical_cuts"] == proof["direct_media_cuts"]
        and set(facts["physical_cuts"]) == {"before-order", "after-order", "before-full", "after-full", "failed-full"}
        and facts["physical_cuts"]["before-order"] == facts["physical_cuts"]["after-order"] == "old"
        and facts["physical_cuts"]["after-full"] == "new"
    ):
        raise ValueError("mixed ordering, physical-file coverage or source inputs differ")
    for comparison in ("020-mixed-order", "021-mixed-order"):
        pin = read(directory / comparison / "inputs.json")
        if pin["candidate"]["binaries"] != treatment["binaries"]:
            raise ValueError("mixed-order timing and qualified binary identities differ")
        if comparison.startswith("021") and pin["control"]["binaries"] != control["binaries"]:
            raise ValueError("maintenance control was not the qualified control")


def replay(with_interaction=False, release_sources=(), with_mixed_order=False):
    summarize = runpy.run_path(str(HERE / "results.py"))["summarize"]
    metrics = {}
    suites = [("permutation", "permutation"), ("database", "direct"), ("release", "release")]
    if with_interaction:
        suites.append(("interaction", "interaction"))
    if with_mixed_order:
        verify_mixed_order(EVIDENCE / "20261202-mixed-order")
        suites.append(("mixed-order", "mixed-order"))
    for suite, suffix in suites:
        directory = EVIDENCE / ("20261202-" + suffix)
        value = summarize(directory, suite=suite)
        if value != read(directory / "results.json"):
            raise ValueError(f"original receiver evidence or measurements differ in {suite}")
        metrics[suite] = value
    for revision in release_sources:
        if not re.fullmatch(r"[0-9a-f]{40}", revision):
            raise ValueError("supply a complete release source commit")
        key = "release-" + revision[:8]
        if key in metrics:
            raise ValueError("duplicate release source")
        directory = EVIDENCE / ("20261202-" + key)
        verify_release_recovery(directory, revision)
        result = summarize(directory, suite="release")
        if result != read(directory / "results.json"):
            raise ValueError("release-source service measurements differ")
        metrics[key] = result
    directory = EVIDENCE / "20261202-diagnostic"
    diagnostics = runpy.run_path(str(HERE / "trace_readback.py"))["review"](directory)
    if diagnostics != read(directory / "READBACK.json"):
        raise ValueError("diagnostic phase accounting differs")
    budget = runpy.run_path(str(HERE / "service_budget.py"))["calculate"](directory)
    if budget != read(directory / "SERVICE_BUDGET.json"):
        raise ValueError("service timing budget differs from the observed traces")
    return {
        "matched_effects": sum(v["independently_reopened_effects"] for v in metrics.values()),
        "diagnostic_effects": diagnostics["verified_effects"],
        "shake_vectors": verify_vectors(),
        "fixed_trace_timing_budget": budget,
        "service_comparisons": metrics,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--with-interaction", action="store_true")
    parser.add_argument("--with-mixed-order", action="store_true")
    parser.add_argument("--release-source", action="append", default=[])
    args = parser.parse_args()
    print(json.dumps(replay(args.with_interaction, args.release_source, args.with_mixed_order), indent=2, sort_keys=True))
