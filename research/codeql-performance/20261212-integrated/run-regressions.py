from pathlib import Path
import argparse
import json
import subprocess
import sys
import time
import unittest

parser = argparse.ArgumentParser()
parser.add_argument("--receipt", type=Path, required=True)
args = parser.parse_args()
sys.path.insert(0, str(Path.cwd() / "artifact"))
loader = unittest.TestLoader()
suite = loader.discover("artifact", pattern="test_codeql*.py")
checks = (
    "test_codeql_covers_all_detected_languages_with_real_builds",
    "test_rust_codeql_analysis_has_a_fail_closed_database_quality_gate",
    "test_windows_codeql_target_cannot_be_omitted_or_mapped_to_wasm",
    "test_rust_codeql_analysis_rejects_publication_authority",
    "test_rust_codeql_publication_rejects_wrong_target_categories",
    "test_rust_codeql_targets_and_upload_boundary_are_documented",
)
suite.addTests(loader.loadTestsFromNames([
    "test_proof_to_byte_release.BoundVerifierWiringTests." + name for name in checks
]))
started = time.monotonic()
result = unittest.TextTestRunner(verbosity=1).run(suite)
receipt = {
    "schema": 1,
    "local_implementation_commit": subprocess.check_output(["git", "rev-parse", "HEAD"]).decode().strip(),
    "implementation_tree": subprocess.check_output(["git", "rev-parse", "HEAD^{tree}"]).decode().strip(),
    "python_version": sys.version,
    "warnings_options": sys.warnoptions,
    "test_pattern": "test_codeql*.py",
    "additional_workflow_contract_tests": list(checks),
    "tests_run": result.testsRun,
    "failures": len(result.failures),
    "errors": len(result.errors),
    "skipped": len(result.skipped),
    "expected_failures": len(result.expectedFailures),
    "unexpected_successes": len(result.unexpectedSuccesses),
    "elapsed_seconds": time.monotonic() - started,
    "success": result.wasSuccessful(),
}
args.receipt.write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
raise SystemExit(not result.wasSuccessful())
