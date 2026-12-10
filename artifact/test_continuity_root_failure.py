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
                         "unsafe_runtime_directory")
        self.assertFalse((self.destination / "public").exists())

    def test_source_root_symlink_is_never_followed(self):
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "transition-retry.stderr").write_bytes(b"PRIVATE_STATE_CANARY")
        self.runtime.rmdir()
        self.runtime.symlink_to(outside, target_is_directory=True)
        result = self.retain()
        self.assertEqual(result["files"], {})
        self.assertEqual(result["unavailable"]["transition-retry.stderr"],
                         "unsafe_runtime_directory")
        self.assertNotIn("PRIVATE_STATE_CANARY", json.dumps(result))

    def test_destination_parent_symlink_cannot_create_an_outside_directory(self):
        outside = self.root / "outside"
        outside.mkdir()
        self.destination.parent.symlink_to(outside, target_is_directory=True)
        self.write("transition-retry.stderr", b"public failure")
        with self.assertRaises(OSError):
            self.retain()
        self.assertEqual(list(outside.iterdir()), [])

    def test_existing_destination_is_not_reused_or_overwritten(self):
        self.destination.mkdir(parents=True)
        marker = self.destination / "FAILURE_DIAGNOSTICS.json"
        marker.write_bytes(b"existing evidence")
        with self.assertRaises(FileExistsError):
            self.retain()
        self.assertEqual(marker.read_bytes(), b"existing evidence")
        self.assertEqual(list(self.destination.iterdir()), [marker])

    def test_source_parent_replacement_cannot_redirect_a_pinned_read(self):
        self.write("public/process-transition-retry", b"PUBLIC!!")
        outside = self.root / "outside"
        outside.mkdir()
        (outside / "process-transition-retry").write_bytes(b"PRIVATE!")
        real_read = failure.consume_regular_snapshot_at
        changed = False

        def replace_after_open(parent, name, **arguments):
            nonlocal changed
            if not changed and arguments["label"] == "root failure diagnostic":
                changed = True
                (self.runtime / "public").rename(self.runtime / "original-public")
                (self.runtime / "public").symlink_to(outside, target_is_directory=True)
            return real_read(parent, name, **arguments)

        with mock.patch.object(failure, "consume_regular_snapshot_at", side_effect=replace_after_open):
            with self.assertRaisesRegex(ValueError, "directory changed"):
                self.retain()
        self.assertTrue(changed)
        self.assertEqual((self.destination / "public/process-transition-retry").read_bytes(), b"PUBLIC!!")
        self.assertFalse((self.destination / "FAILURE_DIAGNOSTICS.json").exists())

    def test_destination_parent_replacement_cannot_redirect_a_pinned_write(self):
        self.write("public/process-transition-retry", b"PUBLIC!!")
        outside = self.root / "outside"
        outside.mkdir()
        moved = self.root / "original-output"
        real_write = failure._write_at
        changed = False

        def replace_after_open(parent, name, payload):
            nonlocal changed
            if not changed:
                changed = True
                (self.destination / "public").rename(moved)
                (self.destination / "public").symlink_to(outside, target_is_directory=True)
            return real_write(parent, name, payload)

        with mock.patch.object(failure, "_write_at", side_effect=replace_after_open):
            with self.assertRaisesRegex(ValueError, "directory changed"):
                self.retain()
        self.assertTrue(changed)
        self.assertEqual(list(outside.iterdir()), [])
        self.assertEqual((moved / "process-transition-retry").read_bytes(), b"PUBLIC!!")
        self.assertFalse((self.destination / "FAILURE_DIAGNOSTICS.json").exists())

    def test_manifest_symlink_inserted_before_creation_is_not_followed(self):
        outside = self.root / "outside.json"
        outside.write_bytes(b"must not change")
        real_write = failure._write_at

        def replace_manifest(parent, name, payload):
            if name == "FAILURE_DIAGNOSTICS.json":
                (self.destination / name).symlink_to(outside)
            return real_write(parent, name, payload)

        with mock.patch.object(failure, "_write_at", side_effect=replace_manifest):
            with self.assertRaises(FileExistsError):
                self.retain()
        self.assertEqual(outside.read_bytes(), b"must not change")

    def test_root_traversal_relative_overlap_and_undeclared_destination_are_rejected(self):
        cases = ((Path("runtime"), self.destination),
                 (self.runtime / ".." / "runtime", self.destination),
                 (self.runtime, self.destination.parent / ".." / "failure-diagnostics"),
                 (self.runtime, self.runtime / "failure-diagnostics"),
                 (self.runtime, self.destination.parent / "arbitrary-output"))
        for source, destination in cases:
            with self.subTest(source=source, destination=destination), self.assertRaises(ValueError):
                failure.retain(source, destination, stages=("transition-retry",), scope="invalid root")
        self.assertFalse(self.destination.parent.exists())

    def test_invalid_generated_path_is_rejected_at_access_boundary(self):
        for name in ("../private", "/private", "public/../private", "public//private", "public\\private"):
            with self.subTest(name=name), mock.patch.object(failure, "selected_files", return_value={name: 8}):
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
