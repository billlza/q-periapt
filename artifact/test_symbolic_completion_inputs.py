"""Check the eight frozen paper inputs without executing historical tools."""

import importlib.util
import json
from pathlib import Path
import shutil
import tempfile
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[1]
PACKET = Path("paper/continuity/artifacts/symbolic-query-completion")


class SymbolicCompletionInputTests(unittest.TestCase):
    def setUp(self):
        source = ROOT / PACKET
        spec = importlib.util.spec_from_file_location("verify_completion", source / "verify_completion.py")
        self.verifier = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(self.verifier)
        self.expected = json.loads((source / "frozen-identity-control.json").read_bytes())["fixed_inputs"]
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = Path(temporary.name)
        self.packet = root / PACKET
        shutil.copytree(source / "frozen", self.packet / "frozen")
        shutil.copyfile(source / "source_identity.json", self.packet / "source_identity.json")
        self.archive = root / self.verifier.SUPPORT_CAPTURE
        self.archive.parent.mkdir(parents=True)
        shutil.copyfile(ROOT / self.verifier.SUPPORT_CAPTURE, self.archive)
        self.enterContext(patch.object(self.verifier, "BASE", self.packet))

    def test_eight_inputs_match_the_original_receipt(self):
        self.assertEqual(self.verifier.frozen_identity(), self.expected)

    def test_rejects_changed_archive_even_at_the_original_length(self):
        with self.archive.open("r+b") as stream:
            first = stream.read(1)
            stream.seek(0)
            stream.write(bytes([first[0] ^ 1]))
        with self.assertRaisesRegex(ValueError, "CAPTURE.zip size or digest differs"):
            self.verifier.frozen_identity()

    def test_retired_source_cannot_return_to_the_loose_inventory(self):
        (self.packet / "frozen/evidence_io.py").touch()
        with self.assertRaisesRegex(ValueError, "inventory differs"):
            self.verifier.frozen_identity()
