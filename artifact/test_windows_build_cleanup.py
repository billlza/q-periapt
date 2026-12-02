"""Exercise Windows removal on real generated trees and bounded Win32 failure paths."""

import ctypes
import os
import stat
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from uuid import uuid4

import windows_build_cleanup as cleanup


@unittest.skipUnless(
    os.name == "nt", "requires Windows file attributes, junctions and Win32 errors"
)
class WindowsBuildCleanupTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name)
        self.target = self.base / "build target"
        self.tree = self.target / "package"
        self.tree.mkdir(parents=True)
        self.header = self.tree / "header.h"
        self.header.write_bytes(b"generated header")

    def remove(self, path):
        cleanup.remove_generated_tree(path, target=self.target)

    def test_commands_remove_only_their_own_producers_or_selected_resolver(self):
        package = self.target / cleanup.SDK_PACKAGE
        generated = [package / name for name in cleanup.SDK_TREES]
        resolver = uuid4()
        owned = self.target / ("windows-toolchain-tests-" + resolver.hex)
        other = self.target / ("windows-toolchain-tests-" + uuid4().hex)
        for tree in [*generated, owned, other]:
            tree.mkdir(parents=True)
            (tree / "built.h").write_bytes(b"fixture")
        archive = package / "release.zip"
        archive.write_bytes(b"qualified archive")
        cleanup.main(["sdk-021"], target=self.target)
        self.assertTrue(all(not tree.exists() for tree in generated))
        self.assertTrue(owned.is_dir())
        cleanup.main(["resolver", resolver.hex], target=self.target)
        cleanup.main(["resolver", resolver.hex], target=self.target)
        self.assertFalse(owned.exists())
        self.assertEqual((other / "built.h").read_bytes(), b"fixture")
        self.assertEqual(archive.read_bytes(), b"qualified archive")
        self.assertEqual(self.header.read_bytes(), b"generated header")

    def test_removes_readonly_payload_and_leaves_a_junction_target_intact(self):
        kept = self.base / "independent"
        kept.mkdir()
        sentinel = kept / "keep.txt"
        sentinel.write_bytes(b"outside tree")
        junction = self.tree / "linked"
        subprocess.run(
            ["cmd.exe", "/d", "/c", "mklink", "/j", junction, kept],
            check=True,
            capture_output=True,
        )
        with self.assertRaisesRegex(ValueError, "reparse"):
            self.remove(junction / "nested")
        self.header.chmod(stat.S_IREAD)
        self.remove(self.tree)
        self.assertFalse(os.path.lexists(self.tree))
        self.assertEqual(sentinel.read_bytes(), b"outside tree")
        self.remove(self.tree)
        with self.assertRaises(ValueError):
            self.remove(kept)
        with self.assertRaises(ValueError):
            self.remove(self.target)

    def test_fresh_enumeration_retries_only_an_actual_nonempty_directory_error(self):
        original = cleanup.remove_contents
        calls = []

        def first_directory_still_populated(path):
            calls.append(path)
            if len(calls) == 1:
                os.rmdir(path)  # Win32 ERROR_DIR_NOT_EMPTY while the header is present.
            original(path)

        with mock.patch.object(
            cleanup, "remove_contents", first_directory_still_populated
        ):
            self.remove(self.tree)
        self.assertEqual(calls, [self.tree, self.tree])
        self.assertFalse(os.path.lexists(self.tree))

    def test_readonly_retry_preserves_the_attributes_of_an_outside_hardlink(self):
        outside = self.base / "owned-elsewhere.h"
        os.link(self.header, outside)
        outside.chmod(stat.S_IREAD)
        try:
            with self.assertRaises(PermissionError):
                cleanup.remove_readonly(os.unlink, self.header, ctypes.WinError(5))
            self.assertTrue(
                outside.stat().st_file_attributes & stat.FILE_ATTRIBUTE_READONLY
            )
            self.assertEqual(outside.read_bytes(), b"generated header")
        finally:
            outside.chmod(stat.S_IWRITE | stat.S_IREAD)

    def test_persistent_nonempty_and_unrelated_access_failures_propagate(self):
        with (
            mock.patch.object(
                cleanup, "remove_contents", side_effect=os.rmdir
            ) as attempt,
            self.assertRaises(OSError) as nonempty,
        ):
            self.remove(self.tree)
        self.assertEqual(nonempty.exception.winerror, 145)
        self.assertEqual(attempt.call_count, len(cleanup.DELAYS) + 1)
        with (
            mock.patch.object(
                cleanup, "remove_contents", side_effect=ctypes.WinError(5)
            ) as denied,
            self.assertRaises(PermissionError),
        ):
            self.remove(self.tree)
        self.assertEqual(denied.call_count, 1)
        self.assertEqual(self.header.read_bytes(), b"generated header")
