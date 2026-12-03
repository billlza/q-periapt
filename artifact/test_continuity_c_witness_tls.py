"""Metadata/export regression controls; native endpoints authenticate protocol state."""
import copy
import json
from pathlib import Path
import tempfile
import unittest

import continuity_c_witness_tls as tls


def fixture(root: Path, *, released: bool = False) -> tuple[bytes, dict]:
    """Synthetic format fixture, never evidence of a real TLS or signed-state run."""
    session, message = "11" * 32, "22" * 32
    report = {"schema_version": 2, "language": "C", "completed": True, "carrier": "q-periapt-anchor/1",
              "session": session, "message": message, "witness_exchanges": 146 if released else 141,
              "rejected_connections": 2, "sdk_revoked_cleanup": True, "release_claim_eligible": False}
    for role in ("initiator", "responder"):
        (root / role).mkdir()
    (root / "c-witness-tls-public-result.json").write_text(json.dumps(report))
    if not released:
        (root / "owner-witness-phases").write_bytes(b"preflight 3\nbootstrap 67\nnext 72\ndelivery 96\ncleanup 141\n")
        operations = b"".join(b"\1\1" * q + b"\2\2" * a for q, a in ((3, 0), (48, 16), (5, 0), (19, 5), (43, 2)))
        (root / "owner-witness-operations").write_bytes(operations)
    (root / "initiator" / ("application-" + message)).write_bytes(
        bytes.fromhex(session + message) + b"persisted before process exit")
    (root / "responder/c-loss-report").write_text(
        f"QPC-C-LOSS/1\nreport {'33' * 32}\nheader {session} {'44' * 32} {'55' * 32} {'66' * 16} 2 1 0 0 0 0 0 0 1\n"
        f"epoch 0 0 1 1 0 0 0 0 0 {'0' * 64} 0 0 0\n")
    # This verifier checks the exported archive's envelope shape only. Its
    # authentication is an actual C recovery-owner obligation, not this fixture.
    (root / "responder/c-closure-archive").write_bytes(b"QPCSCA01" + bytes(354))
    logs = {
        "initiator/tls-missing-key": "rejected:500\n",
        "initiator/tls-wrong-name": "rejected:218\n",
        "initiator/tls-wrong-subject": "rejected:218\n",
        "initiator/tls-owner-kind": "operational-owner-not-recovery\n",
        "initiator/tls-bootstrap-client": session + "\n",
        "initiator/tls-message-server": f"listening:1234\nserved:2:0:1:1\n{session}\n{message}\n",
        "responder/tls-bootstrap-server": f"listening:2345\nserved:1:0:0:0\n{session}\n{'0' * 64}\n",
        "responder/tls-next": message + "\n", "responder/tls-send": "consumed\n",
        "responder/tls-revoked": "rejected:603\n",
        "responder/tls-cleanup-cancel": "cancelled-cleanup-not-frozen\n",
        "responder/tls-freeze": "", "responder/tls-ack": "",
        "responder/tls-retire": "original-report-closed-retired\n",
        "responder/tls-archive": "archive-closed-metadata-only\n",
    }
    for label, text in logs.items():
        role, name = label.split("/")
        (root / role / ("witness-" + name + ".stdout")).write_text(text)
        (root / role / ("witness-" + name + ".stderr")).write_bytes(b"")
    stdout = (f"test {tls.TEST} ... ok\n"
              "test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 10 filtered out;\n").encode()
    return stdout, report


class TlsWitnessEvidenceTests(unittest.TestCase):
    def test_release_workload_is_explicit_and_current_readbacks_are_mandatory(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            stdout, _ = fixture(root, released=True)
            with self.assertRaisesRegex(ValueError, "exchange census differs"):
                tls.verify_execution(stdout, root)
            tls.export_public(stdout, root, root / "archive", package_version="0.2.0")
            self.assertEqual(tls.verify_execution(stdout, root / "archive", package_version="0.2.0")["witness_exchanges"], 146)
            with self.assertRaisesRegex(ValueError, "unqualified"):
                tls.verify_execution(stdout, root, package_version="0.2.2")

    def test_same_total_cannot_hide_a_moved_advance_or_wrong_reply(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            stdout, _ = fixture(root)
            tags = root / "owner-witness-operations"
            original = tags.read_bytes()
            a, b = 2 * 66, 2 * 72
            changed = bytearray(original)
            changed[a:a+2], changed[b:b+2] = changed[b:b+2], changed[a:a+2]
            for bad in (changed, original[:a+1] + b"\1" + original[a+2:], original[:-2]):
                tags.write_bytes(bad)
                with self.subTest(edited=bytes(bad)[a:a+2]), self.assertRaisesRegex(ValueError, "Witness"):
                    tls.verify_execution(stdout, root)
            tags.write_bytes(original)
            phases = root / "owner-witness-phases"
            phases.write_bytes(phases.read_bytes().replace(b"delivery 96", b"delivery 95"))
            with self.assertRaisesRegex(ValueError, "phase boundaries differ"):
                tls.verify_execution(stdout, root)

    def test_actual_language_is_required_and_cannot_be_relabelled(self):
        for language in ("Swift", "Kotlin"):
            with self.subTest(language=language), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                stdout, report = fixture(root)
                with self.assertRaisesRegex(ValueError, "scope differs"):
                    tls.verify_execution(stdout, root, language=language)
                report["language"] = language
                (root / "c-witness-tls-public-result.json").write_text(json.dumps(report))
                checked = tls.verify_execution(stdout, root, language=language)
                self.assertIn("installed " + language + " operational", checked["scope"])
                with self.assertRaisesRegex(ValueError, "scope differs"):
                    tls.verify_execution(stdout, root)
                other = "Kotlin" if language == "Swift" else "Swift"
                with self.assertRaisesRegex(ValueError, "scope differs"):
                    tls.verify_execution(stdout, root, language=other)
                with self.assertRaisesRegex(ValueError, "unsupported TLS witness language"):
                    tls.verify_execution(stdout, root, language="unknown")
                (root / "responder/c-loss-report").write_text("partial loss accounting")
                with self.assertRaisesRegex(ValueError, "closure accounting"):
                    tls.verify_execution(stdout, root, language=language)

    def test_eligibility_and_execution_cannot_be_promoted_from_report_flags(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            stdout, report = fixture(root)
            tls.verify_execution(stdout, root)
            for changed in (b"", stdout + stdout, stdout.replace(b"10 filtered out", b"2 filtered out")):
                self.assertNotEqual(changed, stdout)
                with self.subTest(stdout=changed), self.assertRaises(ValueError):
                    tls.verify_execution(changed, root)
            for key, value in (("completed", 1), ("sdk_revoked_cleanup", 1), ("release_claim_eligible", True),
                               ("carrier", "signed-tcp"), ("schema_version", True), ("witness_exchanges", True),
                               ("rejected_connections", True), ("session", "0" * 64), ("message", "../key")):
                changed = copy.deepcopy(report)
                changed[key] = value
                (root / "c-witness-tls-public-result.json").write_text(json.dumps(changed))
                with self.subTest(field=key), self.assertRaises(ValueError):
                    tls.export_public(stdout, root, root / "export")
                self.assertFalse((root / "export").exists())

    def test_ready_queries_and_original_phase_readbacks_are_both_required(self):
        for language in ("C", "Swift", "Kotlin"):
            with self.subTest(language=language), tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                stdout, report = fixture(root)
                report["language"] = language
                target = root / "c-witness-tls-public-result.json"
                target.write_text(json.dumps(report))
                self.assertEqual(tls.verify_execution(stdout, root, language=language)["witness_exchanges"], 141)
                for count in (140, 142, 145, 146, 147):
                    changed = dict(report, witness_exchanges=count)
                    target.write_text(json.dumps(changed))
                    with self.subTest(count=count), self.assertRaisesRegex(
                            ValueError, r"census differs: expected=.*141.*observed=.*" + str(count)):
                        tls.verify_execution(stdout, root, language=language)
                target.write_text(json.dumps(report))
                # A correct aggregate cannot excuse a result moved to the wrong
                # original phase: bootstrap and message IDs are not interchangeable.
                (root / "initiator/witness-tls-bootstrap-client.stdout").write_text(report["message"] + "\n")
                (root / "responder/witness-tls-next.stdout").write_text(report["session"] + "\n")
                with self.assertRaisesRegex(ValueError, "command outcome differs"):
                    tls.verify_execution(stdout, root, language=language)

    def test_receiver_accounting_and_command_readbacks_are_required(self):
        for name, value in (("initiator/application-" + "22" * 32, b"lost receiver bytes"),
                            ("responder/c-loss-report", b"incomplete accounting"),
                            ("responder/c-closure-archive", b"wrong archive"),
                            ("responder/witness-tls-revoked.stdout", b"accepted\n"),
                            ("initiator/witness-tls-bootstrap-client.stderr", b"failed"),
                            ("initiator/witness-extra.stdout", b"unexpected")):
            with tempfile.TemporaryDirectory() as folder:
                root = Path(folder)
                stdout, _ = fixture(root)
                tls.verify_execution(stdout, root)
                (root / name).write_bytes(value)
                with self.subTest(file=name), self.assertRaises(ValueError):
                    tls.export_public(stdout, root, root / "export")
                self.assertFalse((root / "export").exists())

    def test_export_selects_public_snapshots_without_private_runtime_files(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            stdout, _ = fixture(root)
            (root / "responder/witness-tls-key").write_bytes(b"private fixture bytes")
            exported = tls.export_public(stdout, root, root / "export")
            self.assertEqual(len(exported), 36)
            self.assertFalse((root / "export/responder/witness-tls-key").exists())
            result = tls.verify_execution(stdout, root / "export")
            self.assertFalse(result["release_claim_eligible"])
            self.assertFalse(result["independent_implementation_qualified"])
            self.assertFalse(result["full_tls_fault_matrix_qualified"])


if __name__ == "__main__":
    unittest.main(warnings="error")
