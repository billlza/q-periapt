"""Claim-boundary checks only; process traces establish actual Swift execution."""
import copy
import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import continuity_swift_root as root


class SwiftRootReadbackTests(unittest.TestCase):
    def test_minimum_runner_uses_same_failure_reporter_without_retry(self):
        import continuity_swift_root_msrv as minimum
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary).resolve()
            outside, source = output / "outside", output / "source"
            outside.mkdir(); source.mkdir()
            primary = ValueError("command failed (101)")
            with mock.patch.object(minimum, "tool_identity", return_value={}), \
                    mock.patch.object(minimum.os, "uname", return_value=mock.Mock(sysname="Darwin", machine="arm64")), \
                    mock.patch.object(minimum.process_failure, "command", side_effect=primary) as command:
                with self.assertRaises(ValueError) as raised:
                    minimum.qualify(outside, output, source, {}, output, {}, output / "swift", {})
                self.assertIs(raised.exception, primary)
                command.assert_called_once()
                self.assertEqual(command.call_args.args[:2],
                    ([str(output / "bin/rustc"), "--version", "--verbose"], output / "swift-minimum-rustc"))
            result = json.loads((output / "SWIFT_ROOT_MINIMUM.json").read_text())
            self.assertFalse(result["completed"])
            self.assertEqual(result["failure"], str(primary))

    def test_swift_runner_uses_shared_failure_reporter_and_remains_failed(self):
        import continuity_swift_consumer as swift
        with tempfile.TemporaryDirectory() as temporary:
            output = Path(temporary).resolve()
            primary = ValueError("command failed (101)")
            with mock.patch.object(swift.profiles_contract, "require_native"), \
                    mock.patch.object(swift.os, "uname", return_value=mock.Mock(sysname="Darwin")), \
                    mock.patch.object(swift.process_failure, "command", side_effect=primary) as command:
                with self.assertRaises(ValueError) as raised:
                    swift.qualify_swift(output, output, {}, {}, output, profiles=("debug",))
                self.assertIs(raised.exception, primary)
                command.assert_called_once_with(["/usr/bin/xcrun", "--find", "swift"],
                    output / "swift-tool-path", output, environment={})
            result = json.loads((output / "SWIFT_CONSUMER.json").read_text())
            self.assertFalse(result["completed"])
            self.assertFalse(result["partition_completed"])
            self.assertEqual(result["failure"], str(primary))

    def test_failed_driver_exports_existing_observations_and_stops_before_qualification(self):
        with tempfile.TemporaryDirectory() as temporary:
            outside = Path(temporary).resolve()
            output = outside / "output"; output.mkdir()
            paths = {name: outside / name for name in ("driver", "peer", "client", "library")}
            for name, path in paths.items():
                path.write_bytes(name.encode())
            native = {name: {"path": str(paths[name]), "sha256": root.sdk.snapshot(paths[name]).sha256}
                      for name in ("driver", "peer")}
            native["binaries"] = {"library": root.sdk.snapshot(paths["library"]).sha256}
            primary = ValueError("command failed (101)")

            def fail(argv, label, *, runtime):
                evidence = Path(runtime["QPC_ROOT_EVIDENCE"])
                (evidence / "public").mkdir(parents=True)
                (evidence / "begin.stderr").write_bytes(b"child signal observation")
                (evidence / "public/process-begin").write_bytes((123).to_bytes(8, "big"))
                raise primary

            run = mock.Mock(side_effect=fail)
            with mock.patch.object(root, "verify_execution") as verify, \
                    mock.patch.object(root, "export_selected") as export, \
                    mock.patch.object(root.driver.alternatives, "VARIANTS", ()):
                with self.assertRaises(ValueError) as raised:
                    root.qualify(outside, output, "debug", {}, paths["client"], native, paths["library"], run)
                self.assertIs(raised.exception, primary)
                run.assert_called_once()
                verify.assert_not_called()
                export.assert_not_called()
            destination = output / "swift-root-public/debug/original/failure-diagnostics"
            report = json.loads((destination / "FAILURE_DIAGNOSTICS.json").read_text())
            self.assertFalse(report["completed"])
            self.assertEqual((destination / "begin.stderr").read_bytes(), b"child signal observation")

    def test_shared_native_fixture_cannot_be_relabelled_as_swift_or_skip_arc_revocation(self):
        native = {"scope": "C", "public_readbacks": {}, "default_thread_stacks": {},
                  "application_traffic": {"default_thread_stacks": {}, "reverse": {"default_thread_stacks": {}}}}
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary); public = path / 'public'; public.mkdir()
            language = public / 'client-language'; arc = public / 'arc-revokes-successor'
            for selected, revoked, valid in ((b'Swift', 1, True), (b'C', 1, False), (b'Swift', 0, False)):
                language.write_bytes(selected); arc.write_bytes(revoked.to_bytes(8, 'big'))
                with self.subTest(language=selected, revoked=revoked), mock.patch.object(
                        root.driver, 'verify_execution', return_value=copy.deepcopy(native)):
                    if valid:
                        checked = root.verify_execution(b'fixture output', path, variant='original')
                        self.assertEqual(checked['client_language'], 'Swift')
                        self.assertTrue(checked['final_arc_release_revokes_successor'])
                        self.assertEqual(set(checked['public_readbacks']),
                            {'public/client-language', 'public/arc-revokes-successor'})
                        self.assertNotIn('default_thread_stacks', checked)
                    else:
                        with self.assertRaises(ValueError):
                            root.verify_execution(b'fixture output', path, variant='original')


if __name__ == '__main__':
    unittest.main()
