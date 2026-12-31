"""Contracts for retaining CodeQL diagnostics across PR and full-database runs."""
from pathlib import Path
import re
import unittest

from test_codeql_workflow_contract import mapping


WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/codeql.yml"


def step_containing(job, marker):
    steps = re.split(r"^      - ", mapping(job, "steps", 4), flags=re.MULTILINE)[1:]
    step, = [step for step in steps if marker in step]
    return step


class RustDiagnosticsTests(unittest.TestCase):
    def test_full_database_is_available_for_debug_reruns_and_failing_evidence_steps(self):
        workflow = WORKFLOW.read_text(encoding="utf-8")
        full_cases = {"failure()", "cancelled()", "github.event_name != 'pull_request'", "runner.debug == '1'"}
        for name in ("rust", "rust-macos-analyze"):
            with self.subTest(job=name):
                job = mapping(workflow, name, 2)
                bundle = step_containing(job, '"$CODEQL_BINARY" database bundle')
                guard, = re.findall(r"^        if: (.+)$", bundle, re.MULTILINE)
                self.assertEqual(set(guard.split(" || ")), full_cases)
                upload = step_containing(job, "name: codeql-rust-diagnostics-")
                self.assertIn("if: always() && steps.rust_database_bundle.outcome != 'skipped'", upload)
                self.assertIn("id: rust_database_bundle", bundle)
                self.assertLess(job.index(bundle), job.index(upload))
                for marker in ("name: codeql-rust-profile-", "name: codeql-rust-query-logs-"):
                    evidence = step_containing(job, marker)
                    self.assertIn("if: always()\n", evidence)
                    self.assertLess(job.index(evidence), job.index(bundle))

    def test_consumer_outputs_survive_the_lightweight_path(self):
        workflow = WORKFLOW.read_text(encoding="utf-8")
        matrix = mapping(workflow, "rust", 2)
        compact = step_containing(matrix, "name: codeql-rust-consumers-")
        full = step_containing(matrix, "name: codeql-rust-diagnostics-")
        origin = step_containing(mapping(workflow, "rust-macos-prepare", 2),
                                 "name: codeql-rust-origin-diagnostics-macos-")
        self.assertIn("if: success() && github.event_name == 'pull_request' && runner.debug != '1'", compact)
        self.assertLess(matrix.index(compact), matrix.index(step_containing(matrix, "id: rust_database_bundle")))
        self.assertNotIn("diagnostics/**", compact)
        self.assertNotIn("/log/**", compact)
        self.assertIn("if: always()\n", origin)
        for step in (compact, full, origin):
            self.assertIn("if-no-files-found: error", step)
            self.assertEqual(set(re.findall(r"/consumers/\*\.(\w+)", step)), {"json", "stdout", "stderr"})
