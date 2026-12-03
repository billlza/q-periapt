"""Check source and installed layouts independently of the machine that replays them."""
from pathlib import PurePosixPath
import unittest

import continuity_independent_readback as reader


class ArchiveRootsTests(unittest.TestCase):
    def setUp(self):
        self.checkout = PurePosixPath("/worker/checkout")
        self.stage = PurePosixPath("/worker/installed-sdk")
        self.wheel = PurePosixPath("/worker/installed-python")
        self.peer = self.checkout / reader.PEER_PATH
        self.commit = "1" * 40
        self.sdk = "2" * 64
        self.native = "3" * 64

    def metadata(self, root, name, manifest):
        return {"workspace_root": str(root), "workspace_members": ["member"],
                "packages": [{"id": "member", "name": name, "manifest_path": str(manifest)}]}

    def records(self, hosted):
        cargo = self.stage / "counterpart" if hosted else self.peer / "native"
        metadata = self.metadata(cargo, reader.COUNTERPART, cargo / "Cargo.toml")
        rows = {"metadata.json": metadata,
                "python-installed/LOCATION.json": {"path": str(self.wheel)},
                "python-installed/PROVENANCE.json": {"package_root": str(self.wheel / reader.PEER_PATH / reader.runner.PACKAGE)}}
        if hosted:
            rows.update({
                "installed/INSTALLED_COUNTERPART.json": {"kind": "qperiapt.independent_installed_counterpart",
                    "completed": True, "sources_unchanged": True, "source_commit": self.commit,
                    "sdk_base_commit": self.commit, "sdk_report_sha256": self.sdk, "native_sha256": self.native},
                "installed/LOCATION.json": {"path": str(self.stage)},
                "installed/consumer-metadata.stdout": metadata,
                "installed/consumer-metadata.json": {"returncode": 0, "cwd": str(cargo)},
                "installed/workspace-metadata.stdout": self.metadata(
                    self.checkout, "q-periapt-sdk", self.checkout / "crates/q-periapt-sdk/Cargo.toml"),
                "installed/workspace-metadata.json": {"returncode": 0, "cwd": str(self.checkout)},
            })
        return rows

    def resolve(self, rows, phase, sdk):
        return reader.python_root(rows.__getitem__, phase, self.commit, self.native, sdk)

    def test_both_cargo_layouts_preserve_source_and_installed_python_roots(self):
        for hosted in (False, True):
            sdk = self.sdk if hosted else None
            rows = self.records(hosted)
            with self.subTest(hosted=hosted):
                self.assertEqual(self.resolve(rows, "source", sdk), self.peer)
                self.assertEqual(self.resolve(rows, "installed", sdk), self.wheel / reader.PEER_PATH)

    def test_unrelated_or_unsuccessful_producer_records_are_refused(self):
        changes = [
            ("installed/consumer-metadata.json", "cwd", str(self.checkout)),
            ("installed/workspace-metadata.json", "returncode", 1),
            ("installed/INSTALLED_COUNTERPART.json", "sdk_report_sha256", "f" * 64),
            ("installed/INSTALLED_COUNTERPART.json", "native_sha256", "f" * 64),
            ("installed/INSTALLED_COUNTERPART.json", "source_commit", "f" * 40),
            ("installed/workspace-metadata.stdout", "workspace_members", []),
            ("python-installed/PROVENANCE.json", "package_root", str(self.peer / reader.runner.PACKAGE)),
        ]
        for record, field, value in changes:
            with self.subTest(record=record, field=field):
                rows = self.records(True)
                rows[record][field] = value
                with self.assertRaises(ValueError):
                    self.resolve(rows, "installed", self.sdk)

    def test_source_and_installed_counterpart_cannot_be_interchanged(self):
        with self.assertRaises(ValueError):
            self.resolve(self.records(True), "source", None)
        with self.assertRaises(KeyError):
            self.resolve(self.records(False), "source", self.sdk)
