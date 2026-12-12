"""The setup retry must preserve the tool identity and block every failed sequence."""
import hashlib
import itertools
import os
from pathlib import Path
import re
import subprocess
import tempfile
import textwrap
import unittest

from test_proof_to_byte_release import (
    _immutable_workflow_reference, extract_action_steps, extract_named_workflow_step, extract_workflow_job,
)


ROOT = Path(__file__).resolve().parent.parent
ACTION = ROOT / ".github/actions/rust-toolchain-retry/action.yml"
PIN = "dtolnay/rust-toolchain@2c7215f132e9ebf062739d9130488b56d53c060c"
WRAPPER = "./.github/actions/rust-toolchain-retry"


class RustToolchainRetryTests(unittest.TestCase):
    def setUp(self):
        self.source = ACTION.read_text()

    def shell(self, name, values):
        step = extract_named_workflow_step(self.source, name)
        script = textwrap.dedent(step.split("        run: |\n", 1)[1])
        environment = {key: value for key, value in os.environ.items()
                       if not key.startswith("RUSTUP_")}
        environment.update(values)
        return subprocess.run(["bash", "-c", script], env=environment,
                              capture_output=True, timeout=5)

    def test_all_outcome_sequences_require_an_admitted_completed_setup(self):
        accepted = {("success", "skipped", "skipped"),
                    ("failure", "success", "skipped"),
                    ("failure", "failure", "success")}
        for admitted, outcomes in itertools.product(
                ("success", "failure"),
                itertools.product(("success", "failure", "skipped", "cancelled", ""), repeat=3)):
            with self.subTest(admitted=admitted, outcomes=outcomes):
                result = self.shell("Require one completed setup before any build",
                                    dict(zip(("ADMITTED", "FIRST", "SECOND", "THIRD"),
                                             (admitted, *outcomes))))
                self.assertEqual(result.returncode == 0,
                                 admitted == "success" and outcomes in accepted)

    def test_only_exact_versions_components_targets_and_original_origins_are_admitted(self):
        name = "Admit the toolchain request and original distribution"
        requests = [("1.98.1", "", ""), ("1.98.1", "llvm-tools", ""),
                    ("1.99.0", "rust-src", ""),
                    *(('1.99.0', 'rust-src', target) for target in
                      ('x86_64-unknown-linux-gnu', 'wasm32-unknown-unknown', 'x86_64-pc-windows-gnu'))]
        for toolchain, components, targets in requests:
            values = {"REQUESTED_TOOLCHAIN": toolchain, "REQUESTED_COMPONENTS": components,
                      "REQUESTED_TARGETS": targets}
            with self.subTest(values=values):
                self.assertEqual(self.shell(name, values).returncode, 0)
            for key, value in (("RUSTUP_DIST_SERVER", "https://mirror.invalid"),
                               ("RUSTUP_UPDATE_ROOT", "https://mirror.invalid/rustup"),
                               ("RUSTUP_DIST_SERVER", ""), ("RUSTUP_UPDATE_ROOT", ""),
                               ("RUSTUP_DIST_ROOT", "https://static.rust-lang.org/dist"),
                               ("REQUESTED_TOOLCHAIN", "stable"),
                               ("REQUESTED_COMPONENTS", "rust-src,clippy"),
                               ("REQUESTED_COMPONENTS", "llvm-tools,rust-src"),
                               ("REQUESTED_TARGETS", "wasm32-unknown-unknown,x86_64-pc-windows-gnu")):
                with self.subTest(values=values, rejected=(key, value)):
                    self.assertNotEqual(self.shell(name, dict(values, **{key: value})).returncode, 0)
        for toolchain, components, targets in (("1.99.0", "llvm-tools", ""),
                                              ("1.98.1", "llvm-tools-preview", ""),
                                              ("1.98.1", "llvm-tools", "aarch64-apple-darwin")):
            values = {"REQUESTED_TOOLCHAIN": toolchain, "REQUESTED_COMPONENTS": components,
                      "REQUESTED_TARGETS": targets}
            with self.subTest(rejected=values):
                self.assertNotEqual(self.shell(name, values).returncode, 0)

    def test_retry_is_bounded_and_every_attempt_uses_the_same_pinned_action(self):
        attempts = extract_action_steps(self.source, PIN)
        self.assertEqual(len(attempts), 3)
        self.assertEqual(re.findall(r"(?m)^      - uses: (.+)$", self.source), [PIN] * 3)
        for index, step in enumerate(attempts):
            self.assertIn(f"        id: {('first', 'second', 'third')[index]}\n", step)
            self.assertEqual(step.count("        continue-on-error: true\n"), 1)
            for key in ("toolchain", "components", "targets"):
                self.assertEqual(step.count(f"          {key}: ${{{{ inputs.{key} }}}}\n"), 1)
            if index:
                self.assertIn(f"        if: steps.{('first', 'second')[index - 1]}.outcome == 'failure'\n", step)
            else:
                self.assertNotIn("        if:", step)
        self.assertEqual(re.findall(r"(?m)^        run: sleep (\d+)$", self.source), ["10", "20"])
        terminal = extract_named_workflow_step(self.source, "Require one completed setup before any build")
        self.assertIn("        if: always()\n", terminal)
        self.assertNotIn("continue-on-error", terminal)
        self.assertNotIn("|| true", self.source)

    def test_only_the_failed_setup_sites_use_the_wrapper_and_build_gates_stay_required(self):
        cases = [('.github/workflows/ci.yml', 'policy-maintenance-package', '1.98.1',
                  'Build, archive, extract and consume the policy maintenance command'),
                 ('.github/workflows/codeql.yml', 'rust', '1.99.0', 'Compile and extract the actual target'),
                 ('.github/workflows/codeql.yml', 'rust-macos-prepare', '1.99.0',
                  'Compile and extract the actual macOS target')]
        for path, job_name, version, build_name in cases:
            with self.subTest(path=path, job=job_name):
                source = (ROOT / path).read_text()
                job = extract_workflow_job(source, job_name)
                setup, = extract_action_steps(job, WRAPPER)
                self.assertIn('        timeout-minutes: 10\n', setup)
                self.assertIn(f'          toolchain: {version}\n', setup)
                if job_name == 'policy-maintenance-package':
                    self.assertIn("          components: ${{ runner.os == 'macOS' && 'llvm-tools' || '' }}\n",
                                  setup)
                self.assertNotIn('continue-on-error', setup)
                self.assertNotIn('        if:', setup)
                binding = extract_named_workflow_step(job, 'Verify the pinned Rust setup action')
                self.assertIn(hashlib.sha256(ACTION.read_bytes()).hexdigest(), binding)
                self.assertIn('shasum -a 256 .github/actions/rust-toolchain-retry/action.yml', binding)
                self.assertNotIn('continue-on-error', binding)
                self.assertNotIn('        if:', binding)
                self.assertNotIn('|| true', binding)
                self.assertLess(job.index(binding), job.index(setup))
                build = extract_named_workflow_step(job, build_name)
                self.assertNotIn('continue-on-error', build)
                self.assertNotIn('        if:', build)
                self.assertNotIn('|| true', build)
                self.assertLess(job.index(setup), job.index(build))

    def test_local_wrapper_identity_rejects_untracked_missing_and_redirected_sources(self):
        relative = '.github/actions/rust-toolchain-retry/action.yml'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            path = root / relative
            path.parent.mkdir(parents=True)
            self.assertFalse(_immutable_workflow_reference(WRAPPER, root, {relative}))
            path.write_text(self.source)
            self.assertFalse(_immutable_workflow_reference(WRAPPER, root, set()))
            self.assertTrue(_immutable_workflow_reference(WRAPPER, root, {relative}))
            for altered in (WRAPPER + '@main', WRAPPER + '/../rust-toolchain-retry',
                            './.github/actions/another', WRAPPER + '/action.yml'):
                self.assertFalse(_immutable_workflow_reference(altered, root, {relative}))
            path.unlink()
            external = root / 'external-action.yml'
            external.write_text(self.source)
            path.symlink_to(external)
            self.assertFalse(_immutable_workflow_reference(WRAPPER, root, {relative}))

    def test_call_site_hash_guard_executes_and_rejects_changed_action_bytes(self):
        job = extract_workflow_job((ROOT / '.github/workflows/codeql.yml').read_text(), 'rust')
        binding = extract_named_workflow_step(job, 'Verify the pinned Rust setup action')
        command = binding.split('        run: ', 1)[1].strip()
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            action = root / '.github/actions/rust-toolchain-retry/action.yml'
            action.parent.mkdir(parents=True)
            action.write_bytes(ACTION.read_bytes())
            for modified in (False, True):
                if modified:
                    action.write_bytes(action.read_bytes() + b'\n# altered setup\n')
                result = subprocess.run(['bash', '-e', '-o', 'pipefail', '-c', command],
                                        cwd=root, capture_output=True, timeout=5)
                self.assertEqual(result.returncode == 0, not modified)


if __name__ == "__main__":
    unittest.main()
