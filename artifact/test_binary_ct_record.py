"""Transcript checks for the two Linux Binary CT matrix jobs."""
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


SCRIPT = Path(__file__).with_name("verify-binary-ct-record.sh")
PORTABLE = "mlkem-native-2.1.0/portable-c"
NATIVE = "mlkem-native-2.1.0/aarch64-native-arith+fips202-v8a-scalar"
CLEAN = "==100== ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)\n"
CONTROL = "==101== ERROR SUMMARY: 1 errors from 1 contexts (suppressed: 0 from 0)\n"


@unittest.skipUnless(shutil.which("sh"), "POSIX shell required")
class BinaryCTRecordTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        self.make_record(PORTABLE)

    def make_record(self, provider):
        (self.root / "composition.log").write_text(
            "ct_verify: exercised the constant-time paths (no-op outside Valgrind)\n" + CLEAN,
            encoding="ascii",
        )
        for size in (512, 768, 1024):
            for mode, result in (("control", CONTROL), ("probe", CLEAN)):
                (self.root / f"{mode}-{size}.log").write_text(
                    f"MLKEM_ACTIVE_IMPLEMENTATION={provider}\n" + result,
                    encoding="ascii",
                )

    def check_record(self, valid, identity="x86_64-portable"):
        run = subprocess.run(
            ["sh", str(SCRIPT), str(self.root), identity],
            capture_output=True, text=True, check=False,
        )
        self.assertEqual(run.returncode == 0, valid, run)
        if valid:
            self.assertIn(f"gate={identity}\n", run.stdout)
            self.assertIn("excluded=PreparedPeer-encapsulation,Compact-X25519", run.stdout)

    def test_gate_matches_native_implementation(self):
        self.check_record(True)
        self.check_record(False, "aarch64-native")
        self.check_record(False, "unknown")
        self.make_record(NATIVE)
        self.check_record(True, "aarch64-native")
        self.check_record(False)

    def test_every_transcript_is_required(self):
        for path in sorted(self.root.glob("*.log")):
            with self.subTest(name=path.name):
                content = path.read_bytes()
                path.unlink()
                self.check_record(False)
                path.write_bytes(content)

    def test_ambiguous_and_incomplete_results_fail(self):
        for name, before, after in (
            ("control-512", CONTROL, CLEAN),
            ("probe-768", CLEAN, CONTROL),
            ("probe-1024", CLEAN, CLEAN + CONTROL),
            ("composition", CLEAN, CLEAN + CLEAN),
            ("composition", CLEAN, CLEAN[:42]),
            ("composition", "ct_verify:", "other:"),
            ("control-1024", PORTABLE, NATIVE),
            ("probe-512", PORTABLE, NATIVE),
            ("probe-768", PORTABLE, PORTABLE + "\nMLKEM_ACTIVE_IMPLEMENTATION=" + NATIVE),
        ):
            with self.subTest(name=name, replacement=after):
                self.make_record(PORTABLE)
                path = self.root / (name + ".log")
                data = path.read_text(encoding="ascii")
                self.assertIn(before, data)
                path.write_text(data.replace(before, after), encoding="ascii")
                self.check_record(False)
