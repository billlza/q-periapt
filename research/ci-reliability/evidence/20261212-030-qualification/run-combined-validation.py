from __future__ import annotations

import collections
import hashlib
import json
import os
import pathlib
import platform
import subprocess
import sys
import time
import unittest


ROOT = pathlib.Path.cwd()
OUTPUT = pathlib.Path(__file__).resolve().parent
EXPECTED_COMMIT = "6dfaad4cb748cba84347fb21b25f761a15bd3196"
EXPECTED_TREE = "2de31a957e47d0d21a610ad139176ab581257ec7"
sys.path.insert(0, str(ROOT / "artifact"))


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], text=True).strip()


def flatten(suite: unittest.TestSuite):
    for test in suite:
        if isinstance(test, unittest.TestSuite):
            yield from flatten(test)
        else:
            yield test


assert (ROOT / ".git").is_dir()
assert not (ROOT / ".git" / "objects" / "info" / "alternates").exists()
assert git("rev-parse", "HEAD") == EXPECTED_COMMIT
assert git("rev-parse", "HEAD^{tree}") == EXPECTED_TREE
assert not git("status", "--porcelain=v1")
assert "error" in sys.warnoptions

loader = unittest.TestLoader()
workflow_names = [
    "test_codeql_covers_all_detected_languages_with_real_builds",
    "test_rust_codeql_analysis_has_a_fail_closed_database_quality_gate",
    "test_windows_codeql_target_cannot_be_omitted_or_mapped_to_wasm",
    "test_rust_codeql_analysis_rejects_publication_authority",
    "test_rust_codeql_publication_rejects_wrong_target_categories",
    "test_rust_codeql_targets_and_upload_boundary_are_documented",
]
workflow_selectors = [
    "test_proof_to_byte_release.BoundVerifierWiringTests." + name
    for name in workflow_names
]
rust_selectors = [
    "test_rust_toolchain_retry",
    "test_policy_maintenance_package",
    "test_proof_to_byte_release.ProofToByteReleaseMarkerTests."
    "test_canonical_rust_toolchain_is_source_pinned_and_provisioned",
    "test_proof_to_byte_release.BoundVerifierWiringTests."
    "test_every_workflow_action_is_full_sha_pinned",
    "test_proof_to_byte_release.BoundVerifierWiringTests."
    "test_remote_workflow_references_still_require_full_commit_hashes",
    "test_proof_to_byte_release.BoundVerifierWiringTests."
    "test_local_workflow_reference_requires_canonical_tracked_file",
] + workflow_selectors
android_selectors = [
    "test_android_sdk_package",
    "test_android_agp_collector",
    "test_android_agp_export",
    "test_android_agp_consumer",
    "test_android_sdk_profile",
    "test_android_sdk_runtime_replay",
]
instrumentation_selectors = [
    "test_android_bounded_command.AndroidBoundedCommandTests."
    "test_instrumentation_write_captures_and_bounds_stderr",
    "test_android_bounded_command.AndroidBoundedCommandTests."
    "test_operation_table_has_only_fixed_modes_and_outputs",
    "test_android_bounded_command.AndroidBoundedCommandTests."
    "test_capture_run_and_write_dispatch_preserve_fixed_limits",
    "test_bounded_process.BoundedProcessTests."
    "test_diagnostic_write_keeps_failure_without_changing_status_or_bounds",
    "test_proof_to_byte_release.BoundVerifierWiringTests."
    "test_ci_android_runtime_matrix_consumes_same_run_aar_fail_closed",
]
codeql_suite = loader.discover("artifact", pattern="test_codeql*.py")
codeql_suite.addTests(loader.loadTestsFromNames(workflow_selectors))
groups = [
    ("codeql_and_six_workflow_contracts", codeql_suite),
    ("rust_retry_and_existing_adjacent_contracts", loader.loadTestsFromNames(rust_selectors)),
    ("android_sdk_and_agp_adjacent_modules", loader.loadTestsFromNames(android_selectors)),
    ("instrumentation_retention_contracts", loader.loadTestsFromNames(instrumentation_selectors)),
]
assert not loader.errors, loader.errors
unique = collections.OrderedDict()
group_counts = {}
memberships = {}
duplicates = []
for label, suite in groups:
    tests = list(flatten(suite))
    group_counts[label] = len(tests)
    memberships[label] = [test.id() for test in tests]
    for test in tests:
        test_id = test.id()
        if test_id in unique:
            duplicates.append(test_id)
        else:
            unique[test_id] = test
test_ids = list(unique)
print(json.dumps({
    "source_commit": EXPECTED_COMMIT,
    "source_tree": EXPECTED_TREE,
    "group_counts_before_deduplication": group_counts,
    "duplicate_selections_removed": len(duplicates),
    "unique_tests_selected": len(test_ids),
    "warnings_options": sys.warnoptions,
}, sort_keys=True), flush=True)
baseline = json.loads(pathlib.Path("/workspace/scratch/1b265faa3518/release-combined-validation/combined-tests.json").read_bytes())
selection = {
    "source_commit": EXPECTED_COMMIT,
    "source_tree": EXPECTED_TREE,
    "group_counts_before_deduplication": group_counts,
    "unique_tests_selected": len(test_ids),
    "unique_test_ids": test_ids,
    "duplicate_selections_removed": duplicates,
    "baseline_source_commit": baseline["local_implementation_commit"],
    "baseline_unique_count": len(baseline["unique_test_ids"]),
    "added_test_ids": sorted(set(test_ids) - set(baseline["unique_test_ids"])),
    "removed_test_ids": sorted(set(baseline["unique_test_ids"]) - set(test_ids)),
    "fixed_count_assertion": False,
}
(OUTPUT / "test-selection.json").write_text(json.dumps(selection, indent=2, sort_keys=True) + "\n")
if "--enumerate-only" in sys.argv:
    print(json.dumps({key: value for key, value in selection.items() if key != "unique_test_ids"}, sort_keys=True), flush=True)
    raise SystemExit(0)
started = time.monotonic()
result = unittest.TextTestRunner(verbosity=2).run(unittest.TestSuite(unique.values()))
elapsed = time.monotonic() - started
after_head = git("rev-parse", "HEAD")
after_tree = git("rev-parse", "HEAD^{tree}")
status = git("status", "--porcelain=v1")
success = (
    result.wasSuccessful()
    and result.testsRun == len(test_ids)
    and not result.skipped
    and after_head == EXPECTED_COMMIT
    and after_tree == EXPECTED_TREE
    and not status
)
receipt = {
    "schema": 1,
    "local_implementation_commit": EXPECTED_COMMIT,
    "implementation_tree": EXPECTED_TREE,
    "source_commit_after": after_head,
    "source_tree_after": after_tree,
    "source_status_after": status,
    "standalone_git_directory": True,
    "shared_alternates": False,
    "python_version": sys.version,
    "platform": platform.platform(),
    "warnings_options": sys.warnoptions,
    "java_home": os.environ.get("JAVA_HOME"),
    "java_version": subprocess.check_output(["javac", "-version"], stderr=subprocess.STDOUT, text=True).strip(),
    "cargo_home": os.environ.get("CARGO_HOME"),
    "rustup_home": os.environ.get("RUSTUP_HOME"),
    "cargo_version": subprocess.check_output(["cargo", "--version"], text=True).strip(),
    "rustc_version": subprocess.check_output(["rustc", "--version"], text=True).strip(),
    "test_pattern": "test_codeql*.py",
    "additional_workflow_contract_tests": workflow_names,
    "rust_selectors": rust_selectors,
    "android_selectors": android_selectors,
    "instrumentation_selectors": instrumentation_selectors,
    "group_counts_before_deduplication": group_counts,
    "group_test_ids": memberships,
    "duplicate_selections_removed": duplicates,
    "unique_test_ids": test_ids,
    "unique_test_ids_sha256": hashlib.sha256(("\n".join(test_ids) + "\n").encode()).hexdigest(),
    "runner_sha256": hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
    "tests_run": result.testsRun,
    "failures": len(result.failures),
    "errors": len(result.errors),
    "skipped": len(result.skipped),
    "expected_failures": len(result.expectedFailures),
    "unexpected_successes": len(result.unexpectedSuccesses),
    "failed_test_ids": [test.id() for test, _ in result.failures],
    "error_test_ids": [test.id() for test, _ in result.errors],
    "elapsed_seconds": elapsed,
    "success": success,
}
(OUTPUT / "combined-tests.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
raise SystemExit(not success)
