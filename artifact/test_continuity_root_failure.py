"""Failed root runs retain only bounded observations and remain failed."""
import hashlib
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import continuity_root_failure as failure


class RootFailureTests(unittest.TestCase):
    def test_new_diagnostic_sources_are_bound_to_package_identity(self):
        import continuity_package as package
        sources = package.source_inputs()["files"]
        for name in ("artifact/continuity_root_failure.py", "artifact/test_continuity_root_failure.py",
                     "bindings/c/ContinuityPackageConsumer/tests/common/process_observation.rs"):
            with self.subTest(name=name):
                self.assertEqual(sources[name], failure.sdk.snapshot(package.ROOT / name).sha256)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.runtime = self.root / "runtime"
        self.runtime.mkdir()
        self.destination = self.root / "artifact" / "failure-diagnostics"

    def write(self, name, data):
        path = self.runtime / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def retain(self):
        return failure.retain(self.runtime, self.destination,
                              stages=("transition-retry",), scope="synthetic failure")

    def test_failure_keeps_exact_streams_process_and_stack_but_never_private_state(self):
        selected = {"transition-retry.stdout": b"", "transition-retry.stderr": b"\xffraw diagnostic\n",
                    "public/process-transition-retry": (123).to_bytes(8, "big"),
                    "public/stack-transition-retry": (536576).to_bytes(8, "big"),
                    "public/stack-default-transition-retry": (524288).to_bytes(8, "big"),
                    "public/client-language": b"Swift"}
        for name, data in selected.items():
            self.write(name, data)
        for name in ("private/root.key", "private/journal.redb", "public/approved-plan", "other.stderr"):
            self.write(name, b"PRIVATE_STATE_CANARY")
        primary = ValueError("command failed (101)")
        calls = []
        with self.assertRaises(ValueError) as raised:
            with failure.preserve(self.runtime, self.destination,
                                  stages=("transition-retry",), scope="synthetic failure"):
                calls.append("one execution")
                raise primary
        self.assertIs(raised.exception, primary)
        self.assertEqual(calls, ["one execution"])
        result = json.loads((self.destination / "FAILURE_DIAGNOSTICS.json").read_text())
        self.assertFalse(result["completed"])
        self.assertFalse(result["release_claim_eligible"])
        self.assertFalse(result["root_cause_confirmed"])
        self.assertEqual(set(result["files"]), set(selected))
        for name, data in selected.items():
            self.assertEqual((self.destination / name).read_bytes(), data)
            self.assertEqual(result["files"][name], {"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})
        self.assertFalse((self.destination.parent / "PUBLIC_FILES.json").exists())
        self.assertNotIn("PRIVATE_STATE_CANARY", json.dumps(result))

    def test_success_does_not_create_failure_artifacts(self):
        with failure.preserve(self.runtime, self.destination, stages=("transition-retry",), scope="success"):
            pass
        self.assertFalse(self.destination.exists())

    def test_secondary_failure_cannot_mask_or_clear_primary(self):
        primary, secondary = ValueError("original failed"), OSError("export failed")
        with mock.patch.object(failure, "retain", side_effect=secondary), self.assertRaises(ValueError) as raised:
            with failure.preserve(self.runtime, self.destination, stages=("transition-retry",), scope="failure"):
                raise primary
        self.assertIs(raised.exception, primary)
        self.assertIs(raised.exception.__cause__, secondary)

    def test_symlink_hardlink_and_oversize_are_recorded_without_export(self):
        secret = self.write("private.key", b"PRIVATE_STATE_CANARY")
        (self.runtime / "transition-retry.stdout").symlink_to(secret)
        os.link(secret, self.runtime / "transition-retry.stderr")
        self.write("public/process-transition-retry", b"too wide for eight bytes")
        self.write("public/stack-transition-retry", (524288).to_bytes(8, "big"))
        result = self.retain()
        self.assertEqual(set(result["files"]), {"public/stack-transition-retry"})
        self.assertEqual(set(result["unavailable"]), {"transition-retry.stdout", "transition-retry.stderr",
                                                     "public/process-transition-retry"})
        self.assertNotIn("PRIVATE_STATE_CANARY", json.dumps(result))

    def test_parent_symlink_cannot_export_outside_runtime(self):
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "process-transition-retry").write_bytes(b"PRIVATE!")
        (self.runtime / "public").symlink_to(outside, target_is_directory=True)
        result = self.retain()
        self.assertEqual(result["files"], {})
        self.assertEqual(result["unavailable"]["public/process-transition-retry"],
                         "outside_runtime")
        self.assertFalse((self.destination / "public").exists())

    def test_invalid_generated_path_is_rejected_at_access_boundary(self):
        with mock.patch.object(failure, "selected_files", return_value={"../private": 8}):
            with self.assertRaisesRegex(ValueError, "invalid root diagnostic path"):
                self.retain()
        self.assertFalse((self.destination.parent / "private").exists())

    def test_total_bound_preserves_small_observations_first(self):
        self.write("public/process-transition-retry", (123).to_bytes(8, "big"))
        self.write("transition-retry.stdout", b"long log")
        with mock.patch.object(failure, "MAX_TOTAL_BYTES", 8):
            result = self.retain()
        self.assertEqual(result["retained_bytes"], 8)
        self.assertEqual(set(result["files"]), {"public/process-transition-retry"})
        self.assertEqual(result["unavailable"]["transition-retry.stdout"], "total_byte_bound")

    def test_missing_runtime_and_unexpected_paths_never_imply_success(self):
        self.runtime.rmdir()
        result = self.retain()
        self.assertFalse(result["completed"])
        self.assertEqual(result["files"], {})
        self.assertIn("transition-retry.stderr", result["missing"])
        for stages in ((), ("../private",), ("transition-retry",) * 2):
            with self.assertRaises(ValueError):
                failure.selected_files(stages)


if __name__ == "__main__":
    unittest.main()
