from __future__ import annotations

import contextlib
import errno
import hashlib
import io
import json
import os
import pathlib
import pty
import select
import shlex
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import termios
import threading
import types
import unittest
from dataclasses import replace
from unittest import mock

import android_bounded_command as commands
import android_emulator_control as emulator_control
import android_runtime_state as state
import process_identity
from android_emulator_control import (
    OwnedUnixListenerDescriptor,
    OwnedUnixListenerDialect,
    OwnedUnixListenerObservation,
)
from bounded_process import BoundedProcessError, BoundedResult, capture_output
from process_identity import ProcessExecutionSnapshot
from process_identity import parse_token as parse_process_identity_token


class AndroidBoundedCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = pathlib.Path(self.temporary.name).resolve()
        self.target = self.root / "target"
        self.target.mkdir(mode=0o700)
        self.runs = self.target / state.RUNS_ROOT_LEAF
        self.run_id = "a" * 32
        self.adb = self.root / "adb"
        self.adb.write_bytes(b"fixture adb")
        self.adb.chmod(0o700)
        self.vendor_key = self.root / ".android/adbkey"
        self.vendor_key.parent.mkdir(mode=0o700)
        self.vendor_key.write_bytes(b"fixture key")
        self.vendor_key.chmod(0o600)
        self.console_token = self.root / ".emulator_console_auth_token"
        self.console_token.write_bytes(b"private-token\n")
        self.console_token.chmod(0o600)
        self.private_adb_directory = self.root / "qperiapt-adb.ABCDEFGH"
        self.private_adb_directory.mkdir(mode=0o700)
        self.private_adb_socket = self.private_adb_directory / "adb.sock"
        if sys.platform == "darwin":
            self.account_state_parent = self.root / "Library" / "Application Support"
        else:
            self.account_state_parent = self.root / ".local" / "state"
        self.account_state_parent.mkdir(parents=True, mode=0o700)
        self.constants = (
            # Command-deadline fixtures must not replace the process-wide time
            # module used by receipt locks or concurrent lifecycle writers.
            mock.patch.object(commands, "time", types.SimpleNamespace(
                monotonic=commands.time.monotonic, sleep=commands.time.sleep,
            )),
            mock.patch.object(state, "REPOSITORY_ROOT", self.root),
            mock.patch.object(state, "TARGET_ROOT", self.target),
            mock.patch.object(state, "RUNS_ROOT", self.runs),
            mock.patch.object(state, "ACCOUNT_HOME", self.root),
            mock.patch.object(state, "ADB_PROFILE_PATHS", {"macos-account": self.adb}),
            mock.patch.object(
                state,
                "_server_socket_identity",
                lambda nonce: (
                    f"localfilesystem:{self.root}/qperiapt-adb.{nonce}/adb.sock",
                    f"{self.root}/qperiapt-adb.{nonce}/adb.sock",
                ),
            ),
        )
        for patcher in self.constants:
            patcher.start()
            self.addCleanup(patcher.stop)
        self.layout = state.create_run_layout(self.run_id)
        self.work = self.layout.work
        self.proof = self.layout.proof
        self.apk = self.layout.signed_apk
        self.apk.write_bytes(b"signed apk fixture")
        self.apk.chmod(0o600)
        self.state = self.layout.capability
        self.snapshot = self.work / f"{state.ADB_SNAPSHOT_PREFIX}{self.run_id}"
        self.environment = {
            "ADB_SERVER_SOCKET": f"localfilesystem:{self.private_adb_socket}",
            "ADB_VENDOR_KEYS": str(self.vendor_key),
            **commands.EXACT_CLIENT_ENVIRONMENT,
        }
        self.environment_patch = mock.patch.dict(
            os.environ, self.environment, clear=True
        )
        self.environment_patch.start()
        self.addCleanup(self.environment_patch.stop)
        self.create_capability()
        state.ensure_account_state()

    def tearDown(self) -> None:
        self.temporary.cleanup()

    @staticmethod
    def run_guest_fixture(argv: list[str], environment: dict[str, str]) -> BoundedResult:
        # Guest programs spawn native-command fixtures. A timeout must end the
        # entire owned group before tearDown removes their writable directory.
        return capture_output(
            argv, timeout_seconds=5, maximum_stdout_bytes=65536,
            maximum_stderr_bytes=65536, environment=environment,
        )


    def _failure_summary(self, leaf: str, data: bytes) -> tuple[str, dict[str, object]]:
        path = self.proof / leaf
        path.write_bytes(data)
        path.chmod(0o600)
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(commands.main([
                "report-failure-diagnostic", "--run-id", self.run_id, "--leaf", leaf,
            ]), 0)
        self.assertEqual(path.read_bytes(), data)
        encoded = output.getvalue()
        self.assertLessEqual(len(encoded.encode("ascii")), commands.FAILURE_DIAGNOSTIC_OUTPUT_LIMIT)
        self.assertEqual(encoded.count("\n"), 1)
        self.assertTrue(encoded.startswith("ANDROID_FAILURE_DIAGNOSTIC "))
        return encoded, json.loads(encoded.split(" ", 1)[1])

    def test_failure_summary_keeps_public_reason_and_redacts_guest_payload(self) -> None:
        self.create_capability(device_kind="emulator", expected_serial="emulator-5584")
        secret = "private-payload\x1b[31m\n::error::not-a-workflow-command"
        record = {
            "operation": "installed-apk-path", "stage": "before-copy",
            "failure": "unavailable", "returncode": 1, "output_bytes": 12,
            "output_sha256": "b" * 64, "output": secret,
        }
        unknown = b"error: Android bounded command: private-key-contents"
        data = (
            json.dumps(record).encode() + b"\n" + unknown + b"\n"
            b"error: Android bounded command: owned adb server validation deadline expired\n"
        )
        encoded, summary = self._failure_summary("adb-package-postinstall-attempt-13.err", data)
        self.assertNotIn("private-payload", encoded)
        self.assertNotIn("private-key-contents", encoded)
        self.assertNotIn("::error::", encoded)
        self.assertEqual(summary["redacted_lines"], 1)
        self.assertTrue(summary["entries"][0]["fields_redacted"])
        self.assertEqual(summary["entries"][1], {
            "redacted": True, "bytes": len(unknown),
            "sha256": hashlib.sha256(unknown).hexdigest(),
        })
        self.assertEqual(summary["entries"][-1]["error"],
                         "owned adb server validation deadline expired")
        self.assertEqual(summary["input_sha256"], hashlib.sha256(data).hexdigest())
        self.assertFalse(summary["truncated"])

    def test_failure_summary_keeps_bounded_complete_journal_tail(self) -> None:
        self.create_capability(device_kind="emulator", expected_serial="emulator-5584")
        rows = [
            f"phase=cleanup invocation=1 attempt={i} state=retryable reason=query-timeout consecutive=0"
            for i in range(1, 66)
        ]
        rows.append("phase=cleanup invocation=1 attempt=66 state=retryable reason=private-secret")
        data = ("\n".join(rows) + "\n").encode()
        encoded, summary = self._failure_summary("adb-package-state-observation.log", data)
        self.assertEqual(len(summary["entries"]), 16)
        self.assertEqual(summary["entries"][0]["attempt"], "51")
        self.assertEqual(summary["entries"][-2]["attempt"], "65")
        self.assertTrue(summary["entries"][-1]["redacted"])
        self.assertNotIn("private-secret", encoded)
        self.assertEqual(summary["omitted_entries"], 50)
        self.assertTrue(summary["truncated"])

    def test_failure_summary_refuses_other_leaves_and_link_aliases(self) -> None:
        self.create_capability(device_kind="emulator", expected_serial="emulator-5584")
        leaf = "adb-package-postinstall-attempt-1.err"
        target = self.proof / "private-source"
        target.write_bytes(b"private fixture")
        target.chmod(0o600)
        for forbidden in ("../private-source", "adbkey", "adb-install.log",
                          "adb-package-postinstall-attempt-0.err"):
            with self.subTest(leaf=forbidden), contextlib.redirect_stdout(io.StringIO()) as output:
                with self.assertRaises(commands.AndroidCommandError):
                    commands.report_failure_diagnostic(self.run_id, forbidden)
                self.assertEqual(output.getvalue(), "")
        selected = self.proof / leaf
        for kind in ("symlink", "hardlink"):
            with self.subTest(kind=kind):
                if kind == "symlink":
                    selected.symlink_to(target)
                else:
                    os.link(target, selected)
                try:
                    with contextlib.redirect_stdout(io.StringIO()) as output:
                        with self.assertRaises((commands.EvidenceIOError, state.AndroidRuntimeStateError)):
                            commands.report_failure_diagnostic(self.run_id, leaf)
                        self.assertEqual(output.getvalue(), "")
                    self.assertEqual(target.read_bytes(), b"private fixture")
                finally:
                    selected.unlink()

    def test_failure_summary_suppresses_physical_and_rejects_oversize_input(self) -> None:
        leaf = "adb-package-postinstall-attempt-1.err"
        selected = self.proof / leaf
        selected.write_bytes(b"private physical device response")
        selected.chmod(0o600)
        with contextlib.redirect_stdout(io.StringIO()) as output:
            commands.report_failure_diagnostic(self.run_id, leaf)
        self.assertEqual(output.getvalue(), "")
        self.create_capability(device_kind="emulator", expected_serial="emulator-5584")
        selected.write_bytes(b"x" * (commands.FAILURE_DIAGNOSTIC_INPUT_LIMIT + 1))
        with contextlib.redirect_stdout(io.StringIO()) as output:
            with self.assertRaises(commands.EvidenceIOError):
                commands.report_failure_diagnostic(self.run_id, leaf)
        self.assertEqual(output.getvalue(), "")
        self.assertEqual(selected.stat().st_size, commands.FAILURE_DIAGNOSTIC_INPUT_LIMIT + 1)


    def test_shared_adb_profile_policy_rejects_non_text_and_unknown_values(
        self,
    ) -> None:
        for value in ([], True, "unknown"):
            with (
                self.subTest(value=value),
                self.assertRaisesRegex(
                    emulator_control.AndroidEmulatorControlError,
                    "owned adb profile is unsupported",
                ),
            ):
                emulator_control.canonical_owned_adb_profile(value)

    def test_listener_parser_rejects_out_of_range_bound_descriptor(self) -> None:
        with self.assertRaisesRegex(
            emulator_control.AndroidEmulatorControlError,
            "bound descriptor is invalid",
        ):
            emulator_control.parse_owned_single_listener(
                "p123\nu501\nf7\n/tmp/qperiapt-adb.ABCDEFGH/adb.sock\n",
                expected_pid=123,
                expected_uid=501,
                expected_endpoint="/tmp/qperiapt-adb.ABCDEFGH/adb.sock",
                dialect=emulator_control.OwnedUnixListenerDialect.DARWIN,
                expected_listener_descriptor=(
                    emulator_control.MAX_OWNED_LISTENER_DESCRIPTOR + 1
                ),
            )

    def capability_values(self, **overrides: object) -> dict[str, object]:
        values: dict[str, object] = {
            "adb_profile": "macos-account",
            "socket_nonce": "ABCDEFGH",
            "device_kind": "physical",
            "expected_serial": "SERIAL123",
            "run_id": "a" * 32,
            "signed_apk_size": self.apk.stat().st_size,
            "signed_apk_sha256": hashlib.sha256(self.apk.read_bytes()).hexdigest(),
        }
        values.update(overrides)
        return values

    def create_capability(self, **overrides: object) -> None:
        if not self.private_adb_directory.exists():
            self.private_adb_directory.mkdir(mode=0o700)
        else:
            self.private_adb_directory.chmod(0o700)
        values = self.capability_values(**overrides)
        run_id = str(values["run_id"])
        layout = state.AndroidRunLayout.from_run_id(run_id)
        if not layout.root.exists():
            state.create_run_layout(run_id)
            layout.signed_apk.write_bytes(self.apk.read_bytes())
            layout.signed_apk.chmod(0o600)
        self.layout = layout
        self.work = layout.work
        self.proof = layout.proof
        self.apk = layout.signed_apk
        self.state = layout.capability
        self.snapshot = layout.work / f"{state.ADB_SNAPSHOT_PREFIX}{run_id}"
        self.remove_capability_files()
        if "signed_apk_size" not in overrides:
            values["signed_apk_size"] = self.apk.stat().st_size
        if "signed_apk_sha256" not in overrides:
            values["signed_apk_sha256"] = hashlib.sha256(
                self.apk.read_bytes()
            ).hexdigest()
        state.create_capability(**values)  # type: ignore[arg-type]

    def create_avd_fixture(self, name: str = "QPeriapt_Release_16K_API_35_V1") -> pathlib.Path:
        home = state.avd_home_directory()
        home.mkdir(mode=0o700, exist_ok=False)
        directory = home / f"{name}.avd"
        directory.mkdir(mode=0o700)
        config = directory / "config.ini"
        config.write_text("hw.cpu.arch=arm64\n", encoding="utf-8")
        config.chmod(0o600)
        ini = home / f"{name}.ini"
        ini.write_text(f"path={directory}\ntarget=android-35\n", encoding="utf-8")
        ini.chmod(0o600)
        return directory

    def create_sdk_pstore_fixture(self) -> pathlib.Path:
        parent = state.avd_home_directory() / "QPeriapt_Release_16K_API_35_V1.avd"
        for leaf in ("data", "misc", "pstore"):
            parent = parent / leaf
            parent.mkdir(mode=0o700, exist_ok=True)
        parent.chmod(0o777)
        return parent

    def remove_capability_files(self) -> None:
        self.state.unlink(missing_ok=True)
        for snapshot in self.work.glob(f"{state.ADB_SNAPSHOT_PREFIX}*"):
            snapshot.unlink()

    def create_active_emulator_runtime_receipt(
        self, **overrides: object
    ) -> state.OwnedRuntimeReceipt:
        # Registration happens only after the fixed AVD has passed admission.
        if not state.avd_home_directory().exists():
            self.create_avd_fixture()
        self.create_capability(
            device_kind="emulator",
            expected_serial="emulator-5584",
        )
        launcher = self.root / "emulator"
        backend = self.root / "qemu-system-aarch64-headless"
        for executable in (launcher, backend):
            executable.write_bytes(b"fixture executable")
            executable.chmod(0o700)
        identity = commands.ProcessIdentity(
            pid=os.getpid(),
            uid=os.geteuid(),
            started_at=123456,
            started_subsecond=789,
            executable=pathlib.Path(sys.executable).resolve(),
        )
        state._write_owned_runtime_receipt(
            state._runtime_recovery_payload(self.load_capability())
        )
        pending = state.load_owned_runtime_receipt()
        self.assertIsNotNone(pending)
        server_identity = commands.ProcessIdentity(
            pid=os.getpid(),
            uid=os.geteuid(),
            started_at=123455,
            started_subsecond=788,
            executable=pathlib.Path(sys.executable).resolve(),
        )
        executable_metadata = server_identity.executable.stat()
        snapshot_metadata = self.snapshot.stat()
        with mock.patch.object(state, "validate_lane_lock_descriptor"):
            runtime_receipt = state.register_adb_child(
                pending,  # type: ignore[arg-type]
                state.AdbChildRegistration(
                    process=server_identity,
                    initial_executable_device=executable_metadata.st_dev,
                    initial_executable_inode=executable_metadata.st_ino,
                    adb_snapshot_device=snapshot_metadata.st_dev,
                    adb_snapshot_inode=snapshot_metadata.st_ino,
                ),
            )
        self.private_adb_directory.chmod(0o500)
        with mock.patch.object(state, "validate_lane_lock_descriptor"):
            sealing = state.begin_adb_seal(runtime_receipt, 7)
            runtime_receipt = state.complete_adb_seal(sealing)
            launcher_metadata = launcher.stat()
            backend_metadata = backend.stat()
            runtime_receipt = state.register_emulator_child(
                receipt=runtime_receipt,
                registration=state.EmulatorChildRegistration(
                    process=identity,
                    avd_name="QPeriapt_Release_16K_API_35_V1",
                    device_abi="arm64-v8a",
                    console_port=5584,
                    native_adb_notifier_port=state.NATIVE_ADB_NOTIFIER_PORT,
                    console_auth_token=state.ConsoleAuthTokenIdentity(
                        device=self.console_token.stat().st_dev,
                        inode=self.console_token.stat().st_ino,
                        sha256=hashlib.sha256(
                            self.console_token.read_bytes()
                        ).hexdigest(),
                    ),
                    launcher_path=launcher,
                    launcher_device=launcher_metadata.st_dev,
                    launcher_inode=launcher_metadata.st_ino,
                    backend_path=backend,
                    backend_device=backend_metadata.st_dev,
                    backend_inode=backend_metadata.st_ino,
                    backend_sha256=hashlib.sha256(backend.read_bytes()).hexdigest(),
                ),
            )
        payload = state._runtime_receipt_payload(runtime_receipt)
        payload.update(overrides)
        if (
            any(
                field in overrides
                for field in ("pid", "uid", "started_at", "started_subsecond")
            )
            and "process_identity" not in overrides
        ):
            payload["process_identity"] = (
                f"{payload['pid']}:{payload['uid']}:"
                f"{payload['started_at']}:{payload['started_subsecond']}"
            )
        if overrides:
            state._replace_owned_runtime_receipt(runtime_receipt, payload)
        receipt = state.load_owned_runtime_receipt()
        self.assertIsNotNone(receipt)
        return receipt  # type: ignore[return-value]

    def test_run_layout_is_fixed_private_and_append_only(self) -> None:
        self.assertEqual(self.layout.root, self.runs / self.run_id)
        self.assertEqual(self.layout.work, self.layout.root / "work")
        self.assertEqual(self.layout.proof, self.layout.root / "proof")
        self.assertEqual(
            self.layout.capability, self.layout.work / state.CAPABILITY_LEAF
        )
        self.assertEqual(
            self.layout.signed_apk, self.layout.proof / state.SIGNED_APK_LEAF
        )
        for path in (self.runs, self.layout.root, self.layout.work, self.layout.proof):
            metadata = path.lstat()
            self.assertTrue(stat.S_ISDIR(metadata.st_mode))
            self.assertEqual(metadata.st_uid, os.geteuid())
            self.assertEqual(stat.S_IMODE(metadata.st_mode), 0o700)

        marker = self.layout.root / "marker"
        marker.write_bytes(b"selected evidence stays untouched")
        identity = (self.layout.root.stat().st_dev, self.layout.root.stat().st_ino)
        with self.assertRaisesRegex(
            (commands.AndroidCommandError, state.AndroidRuntimeStateError),
            "already exists",
        ):
            state.create_run_layout(self.run_id)
        self.assertEqual(marker.read_bytes(), b"selected evidence stays untouched")
        self.assertEqual(
            (self.layout.root.stat().st_dev, self.layout.root.stat().st_ino), identity
        )

    def test_run_layout_rejects_noncanonical_run_ids_and_collisions(self) -> None:
        invalid = (
            "",
            "a" * 31,
            "a" * 33,
            "A" * 32,
            "../" + "a" * 29,
            "g" * 32,
            "\0" + "a" * 31,
            "é" * 32,
        )
        for value in invalid:
            with (
                self.subTest(value=value),
                self.assertRaises(
                    (commands.AndroidCommandError, state.AndroidRuntimeStateError)
                ),
            ):
                state.AndroidRunLayout.from_run_id(value)

        for kind in ("file", "symlink"):
            run_id = ("b" if kind == "file" else "c") * 32
            occupied = self.runs / run_id
            if kind == "file":
                occupied.write_bytes(b"occupied")
            else:
                occupied.symlink_to(self.layout.root)
            with (
                self.subTest(kind=kind),
                self.assertRaisesRegex(
                    (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                    "already exists",
                ),
            ):
                state.create_run_layout(run_id)
            self.assertTrue(os.path.lexists(occupied))

    def test_every_stateful_cli_requires_a_run_id(self) -> None:
        for arguments in (
            ["create-run"],
            ["create-capability"],
            ["invoke", "device-state"],
            [
                "capture-emulator-listeners",
                "--timeout-seconds",
                "1",
            ],
            ["capability-adb-path"],
            ["server-nodaemon"],
            [
                "wait-owned-adb-server-start",
                "--timeout-seconds",
                "1",
            ],
            [
                "wait-owned-emulator-backend",
                "--timeout-seconds",
                "1",
            ],
            ["destroy-capability"],
            ["retire-failed-runtime", "--primary-exit-status", "1"],
        ):
            with (
                self.subTest(arguments=arguments),
                contextlib.redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit) as raised,
            ):
                commands.main(arguments)
            self.assertEqual(raised.exception.code, 2)

    def test_receipt_owned_cli_rejects_legacy_pid_inputs(self) -> None:
        for arguments in (
            [
                "capture-emulator-listeners",
                "--run-id",
                self.run_id,
                "--emulator-pid",
                "123",
                "--timeout-seconds",
                "1",
            ],
            [
                "wait-owned-adb-server-start",
                "--run-id",
                self.run_id,
                "--expected-pid",
                "123",
                "--timeout-seconds",
                "1",
            ],
        ):
            with (
                self.subTest(arguments=arguments),
                contextlib.redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit) as raised,
            ):
                commands.main(arguments)
            self.assertEqual(raised.exception.code, 2)

    def test_receipt_owned_entrypoints_reject_run_id_before_os_inspection(
        self,
    ) -> None:
        entrypoints = (
            lambda: commands.capture_owned_emulator_listeners(
                run_id="../" + ("a" * 29), timeout_seconds=1
            ),
            lambda: commands.wait_owned_adb_server_start(
                run_id="/" + ("a" * 31), timeout_seconds=1
            ),
            lambda: commands.wait_owned_emulator_backend(
                run_id=("A" * 32), timeout_seconds=1
            ),
        )
        for entrypoint in entrypoints:
            with (
                self.subTest(entrypoint=entrypoint),
                mock.patch.object(state, "validate_lane_lock_descriptor"),
                mock.patch.object(state, "load_owned_runtime_receipt") as load,
                mock.patch.object(commands, "process_snapshot") as inspect,
                mock.patch.object(commands, "write_stdout_at") as write,
                self.assertRaises(
                    (commands.AndroidCommandError, state.AndroidRuntimeStateError)
                ),
            ):
                entrypoint()
            load.assert_not_called()
            inspect.assert_not_called()
            write.assert_not_called()

    def load_capability(self) -> state.AndroidCommandCapability:
        return state.load_capability(self.layout.run_id)

    def invoke(
        self,
        operation: commands.AndroidOperation,
        *,
        timeout_seconds: int | None = None,
    ) -> BoundedResult:
        with mock.patch.object(commands, "_validate_owned_adb_server_for_client"):
            return commands.invoke_operation(
                operation,
                run_id=self.layout.run_id,
                timeout_seconds=timeout_seconds,
            )

    def test_client_refuses_to_autostart_after_owned_server_exit(self) -> None:
        receipt, _observed = self.start_physical_adb_server_receipt()
        receipt = self.seal_test_runtime_receipt(receipt)
        self.assertTrue(receipt.adb_server_started)
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands, "_same_receipt_adb_server_process", return_value=None
            ),
            mock.patch.object(
                commands,
                "_fixed_emulator_paths",
                return_value=(receipt.launcher_path, receipt.backend_path),
            ),
            mock.patch.object(commands, "run") as bounded_run,
            mock.patch.object(commands, "capture_stdout") as capture,
            self.assertRaisesRegex(
                (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                "exited before client",
            ),
        ):
            commands.invoke_operation(
                commands.AndroidOperation.DEVICE_STATE,
                run_id=self.run_id,
            )
        bounded_run.assert_not_called()
        capture.assert_not_called()

    def test_capability_is_private_exact_and_destroyed_explicitly(self) -> None:
        self.assertEqual(stat.S_IMODE(self.state.stat().st_mode), 0o600)
        capability = self.load_capability()
        self.assertEqual(capability.expected_serial, "SERIAL123")
        self.assertEqual(capability.adb_profile, "macos-account")
        self.assertEqual(capability.adb_snapshot_path, self.snapshot)
        self.assertEqual(capability.run_id, "a" * 32)
        snapshot_metadata = self.snapshot.stat()
        self.assertEqual(stat.S_IMODE(snapshot_metadata.st_mode), 0o500)
        self.assertEqual(snapshot_metadata.st_uid, os.geteuid())
        self.assertEqual(snapshot_metadata.st_nlink, 1)
        self.assertEqual(self.snapshot.read_bytes(), self.adb.read_bytes())
        capability_json = json.loads(self.state.read_text(encoding="utf-8"))
        self.assertEqual(set(capability_json), state.CAPABILITY_FIELDS)
        for redundant_path in ("adb_path", "vendor_key", "server_socket"):
            self.assertNotIn(redundant_path, capability_json)
        state.destroy_capability(run_id=self.layout.run_id)
        self.assertFalse(self.state.exists())
        self.assertFalse(self.snapshot.exists())
        with self.assertRaises(
            (commands.AndroidCommandError, state.AndroidRuntimeStateError)
        ):
            state.destroy_capability(run_id=self.layout.run_id)

    def test_snapshot_write_failures_are_attributed_and_leave_no_partial_state(
        self,
    ) -> None:
        def fail_write(_descriptor: int, _data: object) -> int:
            raise OSError("injected snapshot write failure")

        def short_write(_descriptor: int, _data: object) -> int:
            return 0

        for writer, message in (
            (fail_write, "cannot write Android adb snapshot"),
            (short_write, "short write while creating Android adb snapshot"),
        ):
            with self.subTest(message=message):
                self.remove_capability_files()
                with (
                    mock.patch.object(commands.os, "write", new=writer),
                    self.assertRaisesRegex(
                        (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                        message,
                    ),
                ):
                    state.create_capability(  # type: ignore[arg-type]
                        **self.capability_values()
                    )
                self.assertFalse(self.state.exists())
                self.assertFalse(self.snapshot.exists())

    def test_capability_collision_removes_only_the_uncommitted_snapshot(self) -> None:
        self.remove_capability_files()
        self.state.write_bytes(b"existing capability\n")
        self.state.chmod(0o600)
        with self.assertRaises(FileExistsError):
            state.create_capability(  # type: ignore[arg-type]
                **self.capability_values()
            )
        self.assertEqual(self.state.read_bytes(), b"existing capability\n")
        self.assertFalse(self.snapshot.exists())

    def test_capability_fsync_failure_removes_capability_and_snapshot(self) -> None:
        self.remove_capability_files()
        original_fsync = os.fsync
        calls = 0

        def fail_capability_fsync(descriptor: int) -> None:
            nonlocal calls
            calls += 1
            if calls == 3:
                raise OSError("injected capability fsync failure")
            original_fsync(descriptor)

        with (
            mock.patch.object(commands.os, "fsync", side_effect=fail_capability_fsync),
            self.assertRaisesRegex(OSError, "capability fsync failure"),
        ):
            state.create_capability(  # type: ignore[arg-type]
                **self.capability_values()
            )
        self.assertGreaterEqual(calls, 4)
        self.assertFalse(self.state.exists())
        self.assertFalse(self.snapshot.exists())

    def test_destroy_is_missing_safe_and_never_removes_another_run(self) -> None:
        state.destroy_capability(
            run_id="a" * 32,
            missing_ok=True,
        )
        self.assertFalse(self.state.exists())
        self.assertFalse(self.snapshot.exists())
        state.destroy_capability(
            run_id="a" * 32,
            missing_ok=True,
        )

        self.create_capability(run_id="b" * 32)
        state.destroy_capability(
            run_id="a" * 32,
            missing_ok=True,
        )
        self.assertTrue(self.state.exists())
        self.assertTrue((self.work / f"{state.ADB_SNAPSHOT_PREFIX}{'b' * 32}").exists())

    @unittest.skipUnless(os.name == "posix", "dirfd cleanup requires POSIX")
    def test_destroy_remains_bound_to_the_open_work_directory(self) -> None:
        old_work = self.root / "work-owned-by-run-a"
        original_loader = state.load_json_object_snapshot_at
        root_replaced = False

        def replace_root_after_snapshot(*args: object, **kwargs: object):
            nonlocal root_replaced
            snapshot = original_loader(*args, **kwargs)
            if not root_replaced:
                root_replaced = True
                self.work.rename(old_work)
                self.work.mkdir(mode=0o700)
                self.create_capability(run_id="b" * 32)
            return snapshot

        with mock.patch.object(
            state,
            "load_json_object_snapshot_at",
            side_effect=replace_root_after_snapshot,
        ):
            state.destroy_capability(run_id="a" * 32)

        self.assertTrue(root_replaced)
        self.assertFalse((old_work / state.CAPABILITY_LEAF).exists())
        self.assertFalse((old_work / f"{state.ADB_SNAPSHOT_PREFIX}{'a' * 32}").exists())
        self.assertTrue(self.state.exists())
        self.assertTrue((self.work / f"{state.ADB_SNAPSHOT_PREFIX}{'b' * 32}").exists())
        self.assertEqual(state.load_capability("b" * 32).run_id, "b" * 32)

    def test_capability_rejects_mode_schema_and_extra_fields(self) -> None:
        original = json.loads(self.state.read_text(encoding="utf-8"))
        cases = (
            ("mode", None),
            ("schema", {**original, "schema_version": 1}),
            ("schema-bool", {**original, "schema_version": True}),
            ("schema-float", {**original, "schema_version": 2.0}),
            ("unresolved-profile", {**original, "adb_profile": "auto"}),
            ("extra", {**original, "argv": ["/bin/sh"]}),
        )
        for name, value in cases:
            with self.subTest(case=name):
                self.state.write_text(
                    json.dumps(original if value is None else value) + "\n",
                    encoding="utf-8",
                )
                self.state.chmod(0o644 if name == "mode" else 0o600)
                with self.assertRaises(
                    (
                        commands.AndroidCommandError,
                        state.AndroidRuntimeStateError,
                        ValueError,
                    )
                ):
                    self.load_capability()
        self.state.write_text(json.dumps(original) + "\n", encoding="utf-8")
        self.state.chmod(0o600)

    def test_control_signal_after_capability_creation_removes_the_owned_file(
        self,
    ) -> None:
        values = {
            "adb_profile": "macos-account",
            "socket_nonce": "ABCDEFGH",
            "device_kind": "physical",
            "expected_serial": "SERIAL123",
            "run_id": "a" * 32,
            "signed_apk_size": self.apk.stat().st_size,
            "signed_apk_sha256": hashlib.sha256(self.apk.read_bytes()).hexdigest(),
        }
        for control_signal in (signal.SIGHUP, signal.SIGTERM):
            with self.subTest(signal=control_signal):
                self.remove_capability_files()
                original_fsync = os.fsync
                signal_sent = False

                def interrupt_after_write(descriptor: int) -> None:
                    nonlocal signal_sent
                    original_fsync(descriptor)
                    if not signal_sent:
                        signal_sent = True
                        os.kill(os.getpid(), control_signal)

                with mock.patch.object(os, "fsync", side_effect=interrupt_after_write):
                    with self.assertRaises(SystemExit) as raised:
                        commands.create_capability_with_deferred_signals(**values)
                self.assertEqual(raised.exception.code, 128 + control_signal)
                self.assertFalse(self.state.exists())
                self.assertFalse(self.snapshot.exists())

    @unittest.skipUnless(
        hasattr(signal, "pthread_sigmask"),
        "signal handoff requires POSIX signal masks",
    )
    def test_control_signal_during_handler_restore_cannot_be_lost(self) -> None:
        self.remove_capability_files()
        values = {
            "adb_profile": "macos-account",
            "socket_nonce": "ABCDEFGH",
            "device_kind": "physical",
            "expected_serial": "SERIAL123",
            "run_id": "a" * 32,
            "signed_apk_size": self.apk.stat().st_size,
            "signed_apk_sha256": hashlib.sha256(self.apk.read_bytes()).hexdigest(),
        }
        original_signal = signal.signal
        managed_count = len(
            [name for name in ("SIGHUP", "SIGINT", "SIGTERM") if hasattr(signal, name)]
        )
        signal_calls = 0

        def signal_with_restore_interrupt(signum: int, handler: object):
            nonlocal signal_calls
            signal_calls += 1
            if signal_calls == managed_count + 1:
                os.kill(os.getpid(), signal.SIGTERM)
            return original_signal(signum, handler)

        with mock.patch.object(
            signal,
            "signal",
            side_effect=signal_with_restore_interrupt,
        ):
            with self.assertRaises(SystemExit) as raised:
                commands.create_capability_with_deferred_signals(**values)
        self.assertEqual(raised.exception.code, 128 + signal.SIGTERM)
        self.assertFalse(self.state.exists())
        self.assertFalse(self.snapshot.exists())

    @unittest.skipUnless(
        hasattr(signal, "pthread_sigmask"),
        "signal handoff requires POSIX signal masks",
    )
    def test_signal_immediately_before_final_handler_handoff_is_not_lost(self) -> None:
        self.remove_capability_files()
        values = {
            "adb_profile": "macos-account",
            "socket_nonce": "ABCDEFGH",
            "device_kind": "physical",
            "expected_serial": "SERIAL123",
            "run_id": "a" * 32,
            "signed_apk_size": self.apk.stat().st_size,
            "signed_apk_sha256": hashlib.sha256(self.apk.read_bytes()).hexdigest(),
        }
        managed = tuple(
            getattr(signal, name)
            for name in ("SIGHUP", "SIGINT", "SIGTERM")
            if hasattr(signal, name)
        )
        original_handlers = {
            managed_signal: signal.getsignal(managed_signal)
            for managed_signal in managed
        }
        original_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        original_signal = signal.signal
        signal_calls = 0

        def signal_at_final_handoff(signum: int, handler: object):
            nonlocal signal_calls
            signal_calls += 1
            if signal_calls == len(managed) * 2:
                os.kill(os.getpid(), signal.SIGTERM)
            return original_signal(signum, handler)

        with (
            mock.patch.object(
                signal,
                "signal",
                side_effect=signal_at_final_handoff,
            ),
            mock.patch.object(
                signal,
                "sigpending",
                side_effect=AssertionError(
                    "a pending-signal snapshot cannot linearize handler handoff"
                ),
            ),
        ):
            with self.assertRaises(SystemExit) as raised:
                commands.create_capability_with_deferred_signals(**values)

        self.assertEqual(raised.exception.code, 128 + signal.SIGTERM)
        self.assertFalse(self.state.exists())
        self.assertFalse(self.snapshot.exists())
        self.assertEqual(
            {
                managed_signal: signal.getsignal(managed_signal)
                for managed_signal in managed
            },
            original_handlers,
        )
        self.assertEqual(
            signal.pthread_sigmask(signal.SIG_BLOCK, set()),
            original_mask,
        )

    @unittest.skipUnless(
        hasattr(signal, "pthread_sigmask"),
        "signal setup cleanup requires POSIX signal masks",
    )
    def test_partial_signal_handler_setup_is_fully_restored(self) -> None:
        self.state.unlink(missing_ok=True)
        managed = tuple(
            getattr(signal, name)
            for name in ("SIGHUP", "SIGINT", "SIGTERM")
            if hasattr(signal, name)
        )
        original_handlers = {
            managed_signal: signal.getsignal(managed_signal)
            for managed_signal in managed
        }
        original_mask = signal.pthread_sigmask(signal.SIG_BLOCK, set())
        original_signal = signal.signal
        signal_calls = 0

        def fail_second_install(signum: int, handler: object):
            nonlocal signal_calls
            signal_calls += 1
            if signal_calls == 2:
                raise OSError("injected handler installation failure")
            return original_signal(signum, handler)

        with mock.patch.object(
            signal,
            "signal",
            side_effect=fail_second_install,
        ):
            with self.assertRaisesRegex(OSError, "handler installation failure"):
                commands.create_capability_with_deferred_signals(
                    adb_profile="macos-account",
                    socket_nonce="ABCDEFGH",
                    device_kind="physical",
                    expected_serial="SERIAL123",
                    run_id="a" * 32,
                    signed_apk_size=self.apk.stat().st_size,
                    signed_apk_sha256=hashlib.sha256(self.apk.read_bytes()).hexdigest(),
                )

        self.assertEqual(
            {
                managed_signal: signal.getsignal(managed_signal)
                for managed_signal in managed
            },
            original_handlers,
        )
        self.assertEqual(
            signal.pthread_sigmask(signal.SIG_BLOCK, set()),
            original_mask,
        )
        self.assertFalse(self.state.exists())

    def test_create_rejects_unsafe_serial_socket_and_run_id(self) -> None:
        invalid = (
            {"adb_profile": "unknown"},
            {"expected_serial": "../../device"},
            {"socket_nonce": "../../bad"},
            {"run_id": "not-a-run-id"},
            {"signed_apk_size": 0},
        )
        for values in invalid:
            with (
                self.subTest(values=values),
                self.assertRaises(
                    (commands.AndroidCommandError, state.AndroidRuntimeStateError)
                ),
            ):
                self.create_capability(**values)
        self.create_capability()

    def test_auto_profile_is_persisted_as_one_fixed_profile(self) -> None:
        self.create_capability(adb_profile="auto")
        state = json.loads(self.state.read_text(encoding="utf-8"))
        self.assertEqual(state["adb_profile"], "macos-account")

    def test_dynamic_command_atoms_are_rebuilt_from_code_owned_ascii(self) -> None:
        class InputString(str):
            pass

        raw_serial = InputString("SERIAL123")
        raw_run_id = InputString("a" * 32)
        raw_nonce = InputString("ABCDEFGH")
        serial = state.canonical_expected_serial(raw_serial, "physical")
        run_id = state.canonical_run_id(raw_run_id)
        nonce = state.canonical_socket_nonce(raw_nonce)
        self.assertEqual(serial, raw_serial)
        self.assertEqual(run_id, raw_run_id)
        self.assertEqual(nonce, raw_nonce)
        self.assertIsNot(serial, raw_serial)
        self.assertIsNot(run_id, raw_run_id)
        self.assertIsNot(nonce, raw_nonce)

    def test_tampered_capability_never_reaches_a_process_boundary(self) -> None:
        original = json.loads(self.state.read_text(encoding="utf-8"))
        cases = (
            {**original, "adb_profile": "/bin/sh"},
            {**original, "socket_nonce": "AAAA/../"},
            {**original, "expected_serial": "--one-device"},
            {**original, "run_id": "a" * 31 + ";"},
            {**original, "adb_path": "/bin/sh"},
        )
        for value in cases:
            with self.subTest(value=value):
                self.state.write_text(json.dumps(value) + "\n", encoding="utf-8")
                self.state.chmod(0o600)
                with (
                    mock.patch.object(commands, "run") as run,
                    mock.patch.object(commands, "capture_stdout") as capture,
                    mock.patch.object(commands, "write_stdout_at") as write,
                    self.assertRaises(
                        (commands.AndroidCommandError, state.AndroidRuntimeStateError)
                    ),
                ):
                    self.invoke(commands.AndroidOperation.DEVICE_STATE)
                run.assert_not_called()
                capture.assert_not_called()
                write.assert_not_called()
        self.state.write_text(json.dumps(original) + "\n", encoding="utf-8")
        self.state.chmod(0o600)

    def test_operation_table_has_only_fixed_modes_and_outputs(self) -> None:
        self.assertEqual(set(commands.OPERATION_SPECS), set(commands.AndroidOperation))
        output_pairs: dict[tuple[commands.OutputRoot, str], set[commands.AndroidOperation]] = {}
        for operation, spec in commands.OPERATION_SPECS.items():
            with self.subTest(operation=operation.value):
                self.assertIn(
                    spec.mode,
                    {
                        "run",
                        "capture",
                        "page-size-auxv",
                        "write",
                        "package-state",
                        "recover-emulator",
                        "observe-apk",
                        "logcat",
                        "emulator-diagnostics",
                        "register-emulator",
                        "framework-readiness",
                        "emulator-gc-preparation",
                    },
                )
                self.assertGreaterEqual(spec.timeout_maximum, spec.timeout_seconds)
                if spec.output is not None:
                    pair = (spec.output.root, spec.output.leaf)
                    output_pairs.setdefault(pair, set()).add(operation)
                    self.assertNotIn("/", spec.output.leaf)
        aliases = {pair: operations for pair, operations in output_pairs.items() if len(operations) != 1}
        self.assertEqual(aliases, {
            (commands.OutputRoot.PROOF, "adb-device-time.txt"):
                {commands.AndroidOperation.DEVICE_TIME, commands.AndroidOperation.DEVICE_TIME_CALENDAR},
        })
        source = pathlib.Path(commands.__file__).read_text(encoding="utf-8")
        self.assertNotIn("argparse.REMAINDER", source)
        self.assertNotIn("--output", source)
        self.assertNotIn('"argv"', source)
        self.assertNotIn('create.add_argument("--adb",', source)
        self.assertNotIn('create.add_argument("--vendor-key",', source)
        self.assertNotIn('create.add_argument("--server-socket",', source)
        self.assertIn('"--adb-profile"', source)

    def test_fixed_adb_operations_construct_exact_argv(self) -> None:
        capability = self.load_capability()
        expected = {
            commands.AndroidOperation.DEVICE_STATE: (
                str(self.snapshot),
                "-L",
                self.environment["ADB_SERVER_SOCKET"],
                "-s",
                "SERIAL123",
                "get-state",
            ),
            commands.AndroidOperation.DEVICE_ABI: (
                str(self.snapshot),
                "-L",
                self.environment["ADB_SERVER_SOCKET"],
                "-s",
                "SERIAL123",
                "shell",
                "getprop",
                "ro.product.cpu.abi",
            ),
            commands.AndroidOperation.RUN_INSTRUMENTATION: (
                str(self.snapshot),
                "-L",
                self.environment["ADB_SERVER_SOCKET"],
                "-s",
                "SERIAL123",
                "shell",
                "am",
                "instrument",
                "-w",
                "-e",
                "qperiapt_run_id",
                "a" * 32,
                "dev.qperiapt.androidsmoke/.QPeriaptResultInstrumentation",
            ),
            commands.AndroidOperation.START_APP: (
                str(self.snapshot),
                "-L",
                self.environment["ADB_SERVER_SOCKET"],
                "-s",
                "SERIAL123",
                "shell",
                "am",
                "start",
                "-W",
                "-n",
                "dev.qperiapt.androidsmoke/.QPeriaptSmokeActivity",
                "--es",
                "qperiapt_run_id",
                "a" * 32,
            ),
        }
        for operation, argv in expected.items():
            with self.subTest(operation=operation.value):
                self.assertEqual(
                    commands.OPERATION_SPECS[operation].build_argv(capability), argv
                )

        self.create_capability(
            device_kind="emulator",
            expected_serial="emulator-5584",
        )
        emulator_capability = self.load_capability()
        self.assertEqual(
            commands.OPERATION_SPECS[
                commands.AndroidOperation.REGISTER_EMULATOR
            ].build_argv(emulator_capability),
            (
                str(self.snapshot),
                "-L",
                self.environment["ADB_SERVER_SOCKET"],
                "connect",
                "emu:5584,5585",
            ),
        )

    def test_emulator_registration_is_narrow_and_requires_exact_success(self) -> None:
        self.create_capability(
            device_kind="emulator",
            expected_serial="emulator-5584",
        )
        accepted = (
            b"Connected to emulator on ports 5584,5585\n",
            b"Emulator already registered on port 5585\n",
        )
        for response in accepted:
            with (
                self.subTest(response=response),
                mock.patch.object(
                    commands,
                    "capture_stdout",
                    return_value=BoundedResult(0, response),
                ) as capture,
            ):
                result = self.invoke(commands.AndroidOperation.REGISTER_EMULATOR)
                self.assertEqual(result.stdout, response)
                self.assertEqual(capture.call_args.kwargs["maximum_bytes"], 512)
                self.assertEqual(capture.call_args.kwargs["timeout_seconds"], 10)
                self.assertEqual(
                    capture.call_args.kwargs["stderr"], __import__("subprocess").STDOUT
                )
                self.assertEqual(
                    capture.call_args.kwargs["environment"]["ADB_EMU"], "0"
                )

        rejected = (
            BoundedResult(1, b"Connected to emulator on ports 5584,5585\n"),
            BoundedResult(0, b"Could not connect to emulator on ports 5584,5585\n"),
            BoundedResult(0, b"Connected to emulator on ports 5584,5585\nextra\n"),
            BoundedResult(0, b"warning\nConnected to emulator on ports 5584,5585\n"),
            BoundedResult(0, b"Connected to emulator on ports 5584,5585\r\n"),
            BoundedResult(0, b"Connected to emulator on ports 5584,5585"),
            BoundedResult(0, b"\xff\n"),
        )
        for result in rejected:
            with (
                self.subTest(result=result),
                mock.patch.object(
                    commands,
                    "capture_stdout",
                    return_value=result,
                ),
                self.assertRaises(
                    (commands.AndroidCommandError, state.AndroidRuntimeStateError)
                ) as raised,
            ):
                self.invoke(commands.AndroidOperation.REGISTER_EMULATOR)
            self.assertIn(f"response_hex={result.stdout.hex()}", str(raised.exception))
            self.assertNotIn("\x1b", str(raised.exception))

        self.create_capability()
        with (
            mock.patch.object(commands, "capture_stdout") as capture,
            self.assertRaisesRegex(
                commands.AndroidCommandError,
                "requires an emulator capability",
            ),
        ):
            self.invoke(commands.AndroidOperation.REGISTER_EMULATOR)
        capture.assert_not_called()

    def test_emulator_server_disables_automatic_scanning(self) -> None:
        self.create_capability(
            device_kind="emulator",
            expected_serial="emulator-5584",
        )
        server_environment = {
            **self.environment,
            "ADB_USB": "0",
            "ADB_EMU": "0",
        }
        state._write_owned_runtime_receipt(
            state._runtime_recovery_payload(self.load_capability())
        )
        with (
            mock.patch.dict(os.environ, server_environment, clear=True),
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(state, "_arm_lane_lock_close_on_exec") as close_lock,
            mock.patch.object(commands, "_close_nonstandard_descriptors"),
            mock.patch.object(
                os, "execve", side_effect=RuntimeError("exec boundary")
            ) as execve,
            self.assertRaisesRegex(RuntimeError, "exec boundary"),
        ):
            commands.exec_server(self.layout.run_id)
        close_lock.assert_called_once_with()
        child_environment = execve.call_args.args[2]
        self.assertEqual(child_environment["ADB_USB"], "0")
        self.assertEqual(child_environment["ADB_EMU"], "0")

    def test_owned_emulator_listener_capture_is_run_bound_and_bounded(self) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        capability = self.load_capability()
        context = commands.RecoveryContext(
            layout=self.layout,
            capability=capability,
            launcher=receipt.launcher_path,
            backend=receipt.backend_path,
            current_boot=True,
        )
        identity = commands.ProcessIdentity(
            pid=receipt.pid,  # type: ignore[arg-type]
            uid=receipt.uid,
            started_at=receipt.started_at,  # type: ignore[arg-type]
            started_subsecond=receipt.started_subsecond,  # type: ignore[arg-type]
            executable=receipt.backend_path,  # type: ignore[arg-type]
        )

        def write_fixture(argv: tuple[str, ...], **arguments: object) -> BoundedResult:
            self.assertEqual(
                argv,
                (
                    "/usr/sbin/lsof",
                    "-nP",
                    "-a",
                    "-p",
                    str(receipt.pid),
                    "-iTCP:5584",
                    "-iTCP:5585",
                    "-sTCP:LISTEN",
                    "-Fpufn",
                ),
            )
            self.assertEqual(arguments["output_name"], "emulator-listeners.txt.pending")
            self.assertEqual(arguments["timeout_seconds"], 3)
            self.assertEqual(arguments["maximum_bytes"], 65_536)
            output = self.work / "emulator-listeners.txt.pending"
            output.write_text(
                f"p{receipt.pid}\nu{os.geteuid()}\nf18\n"
                "n127.0.0.1:5584\nf19\nn127.0.0.1:5585\n",
                encoding="ascii",
            )
            output.chmod(0o600)
            return BoundedResult(0)

        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands, "_validate_recovery_receipt", return_value=context
            ),
            mock.patch.object(
                commands,
                "_same_receipt_process",
                side_effect=[identity, identity, identity],
            ),
            mock.patch.object(commands, "_lsof_path", return_value="/usr/sbin/lsof"),
            mock.patch.object(
                commands, "write_stdout_at", side_effect=write_fixture
            ) as write,
        ):
            result = commands.capture_owned_emulator_listeners(
                run_id=self.layout.run_id,
                timeout_seconds=3,
            )
        self.assertEqual(result, identity.token)
        write.assert_called_once()

        for timeout in (0, 6):
            with (
                self.subTest(timeout=timeout),
                mock.patch.object(state, "validate_lane_lock_descriptor"),
                mock.patch.object(
                    commands, "_validate_recovery_receipt", return_value=context
                ),
                mock.patch.object(
                    commands, "_same_receipt_process", return_value=identity
                ),
                mock.patch.object(commands, "write_stdout_at") as write,
                self.assertRaises(
                    (commands.AndroidCommandError, state.AndroidRuntimeStateError)
                ),
            ):
                commands.capture_owned_emulator_listeners(
                    run_id=self.layout.run_id,
                    timeout_seconds=timeout,
                )
            write.assert_not_called()

        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                state, "load_owned_runtime_receipt", return_value=None
            ),
            mock.patch.object(commands, "write_stdout_at") as write,
            self.assertRaisesRegex(
                commands.AndroidCommandError, "lacks this run's registered child"
            ),
        ):
            commands.capture_owned_emulator_listeners(
                run_id=self.layout.run_id,
                timeout_seconds=1,
            )
        write.assert_not_called()

    def test_recovery_listener_parser_binds_receipt_pid_uid_and_ports(self) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        capability = self.load_capability()
        pending = self.work / "emulator-listeners.txt.pending"
        pending.write_text(
            f"p{receipt.pid}\nu{receipt.uid}\nf18\n"
            f"n127.0.0.1:{receipt.console_port}\nf19\n"
            f"n127.0.0.1:{receipt.console_port + 1}\n",
            encoding="ascii",
        )
        pending.chmod(0o600)
        with mock.patch.object(
            commands,
            "_capture_owned_emulator_listeners",
            return_value=BoundedResult(0),
        ):
            commands._verify_recovery_listeners(
                layout=self.layout,
                capability=capability,
                receipt=receipt,
            )

        with (
            mock.patch.object(
                commands,
                "_capture_owned_emulator_listeners",
                return_value=BoundedResult(17),
            ),
            mock.patch.object(commands, "read_regular_snapshot") as read_snapshot,
            self.assertRaisesRegex(
                commands.AndroidCommandError, "listener inspection failed"
            ),
        ):
            commands._verify_recovery_listeners(
                layout=self.layout,
                capability=capability,
                receipt=receipt,
            )
        read_snapshot.assert_not_called()

        pending.write_text(
            f"p{receipt.pid}\nu{receipt.uid + 1}\nf18\n"
            f"n127.0.0.1:{receipt.console_port}\nf19\n"
            f"n127.0.0.1:{receipt.console_port + 1}\n",
            encoding="ascii",
        )
        pending.chmod(0o600)
        with (
            mock.patch.object(
                commands,
                "_capture_owned_emulator_listeners",
                return_value=BoundedResult(0),
            ),
            self.assertRaisesRegex(
                (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                "expected account",
            ),
        ):
            commands._verify_recovery_listeners(
                layout=self.layout,
                capability=capability,
                receipt=receipt,
            )

    def test_owned_single_listener_parser_is_exact_and_rejects_parallel_identity(
        self,
    ) -> None:
        endpoint = "/tmp/qperiapt-adb.ABCDEFGH/adb.sock"
        darwin = f"p424242\nu{os.geteuid()}\nf17\nn{endpoint}\n"
        self.assertEqual(
            commands.parse_owned_single_listener(
                darwin,
                expected_pid=424242,
                expected_uid=os.geteuid(),
                expected_endpoint=endpoint,
                dialect=OwnedUnixListenerDialect.DARWIN,
                expected_listener_descriptor=None,
            ).uid,
            os.geteuid(),
        )
        linux = (
            f"p424242\nu{os.geteuid()}\n"
            f"f17\nn{endpoint} type=STREAM\nTST=LISTEN\n"
        )
        self.assertEqual(
            commands.parse_owned_single_listener(
                linux,
                expected_pid=424242,
                expected_uid=os.geteuid(),
                expected_endpoint=endpoint,
                dialect=OwnedUnixListenerDialect.LINUX,
                expected_listener_descriptor=None,
            ).listener_descriptor,
            17,
        )
        active_linux = (
            f"p424242\nu{os.geteuid()}\n"
            f"f17\nn{endpoint} type=STREAM\nTST=LISTEN\n"
            f"f18\nn{endpoint} type=STREAM\nTST=CONNECTED\n"
        )
        self.assertEqual(
            commands.parse_owned_single_listener(
                active_linux,
                expected_pid=424242,
                expected_uid=os.geteuid(),
                expected_endpoint=endpoint,
                dialect=OwnedUnixListenerDialect.LINUX,
                expected_listener_descriptor=17,
            ).listener_descriptor,
            17,
        )
        self.assertEqual(
            commands.parse_owned_single_listener(
                active_linux,
                expected_pid=424242,
                expected_uid=os.geteuid(),
                expected_endpoint=endpoint,
                dialect=OwnedUnixListenerDialect.LINUX,
                expected_listener_descriptor=None,
                expected_listener_descriptor_sha256=hashlib.sha256(
                    b"17"
                ).hexdigest(),
            ).listener_descriptor,
            17,
        )
        invalid = (
            active_linux.replace("TST=LISTEN", "TST=CONNECTED"),
            active_linux.replace("TST=CONNECTED", "TST=LISTEN"),
            active_linux.replace("TST=CONNECTED", "TST=UNCONNECTED"),
            active_linux.replace("TST=CONNECTED\n", ""),
            active_linux.replace("f18", "f17"),
            active_linux.replace(endpoint + " type=STREAM", endpoint + ".other type=STREAM", 1),
            active_linux + f"p424243\nu{os.geteuid()}\nf19\nn{endpoint}\n",
        )
        for text in invalid:
            with (
                self.subTest(text=text),
                self.assertRaises(commands.AndroidEmulatorControlError),
            ):
                commands.parse_owned_single_listener(
                    text,
                    expected_pid=424242,
                    expected_uid=os.geteuid(),
                    expected_endpoint=endpoint,
                    dialect=OwnedUnixListenerDialect.LINUX,
                    expected_listener_descriptor=17,
                )

        darwin_active = darwin + f"f18\nn{endpoint}\n"
        commands.parse_owned_single_listener(
            darwin_active,
            expected_pid=424242,
            expected_uid=os.geteuid(),
            expected_endpoint=endpoint,
            dialect=OwnedUnixListenerDialect.DARWIN,
            expected_listener_descriptor=17,
        )
        reordered_darwin_active = (
            f"p424242\nu{os.geteuid()}\nf18\nn{endpoint}\nf17\nn{endpoint}\n"
        )
        self.assertEqual(
            commands.parse_owned_single_listener(
                reordered_darwin_active,
                expected_pid=424242,
                expected_uid=os.geteuid(),
                expected_endpoint=endpoint,
                dialect=OwnedUnixListenerDialect.DARWIN,
                expected_listener_descriptor=17,
            ).listener_descriptor,
            17,
        )
        with self.assertRaisesRegex(
            commands.AndroidEmulatorControlError,
            "bound listening descriptor",
        ):
            commands.parse_owned_single_listener(
                darwin_active.replace("f17", "f19"),
                expected_pid=424242,
                expected_uid=os.geteuid(),
                expected_endpoint=endpoint,
                dialect=OwnedUnixListenerDialect.DARWIN,
                expected_listener_descriptor=17,
            )

    def test_emulator_listener_count_error_reports_only_fixed_endpoint_presence(
        self,
    ) -> None:
        fixture = f"p424242\nu{os.geteuid()}\nf17\nn127.0.0.1:5584\n"
        with self.assertRaisesRegex(
            commands.AndroidEmulatorControlError,
            r"observed=1, console=1, adb=0, unexpected=0",
        ):
            commands.parse_owned_lsof_listeners(
                fixture,
                expected_pid=424242,
                expected_uid=os.geteuid(),
                console_port=5584,
                adb_port=5585,
            )

    def test_emulator_listener_parser_accepts_only_the_exact_optional_ipv6_pair(
        self,
    ) -> None:
        fixture = (
            f"p424242\nu{os.geteuid()}\n"
            "f17\nn127.0.0.1:5584\n"
            "f18\nn[::1]:5584\n"
            "f19\nn127.0.0.1:5585\n"
            "f20\nn[::1]:5585\n"
        )
        self.assertEqual(
            commands.parse_owned_lsof_listeners(
                fixture,
                expected_pid=424242,
                expected_uid=os.geteuid(),
                console_port=5584,
                adb_port=5585,
            ),
            os.geteuid(),
        )
        invalid = (
            fixture.replace("[::1]:5584", "[::]:5584"),
            fixture.replace("[::1]:5585", "[2001:db8::1]:5585"),
            fixture.replace("f18\nn[::1]:5584\n", ""),
            fixture.replace("f20\nn[::1]:5585\n", ""),
            fixture.replace("f17\nn127.0.0.1:5584\n", ""),
            fixture.replace("f19\nn127.0.0.1:5585\n", ""),
            fixture + "f21\nn127.0.0.1:5586\n",
        )
        for candidate in invalid:
            with (
                self.subTest(candidate=candidate),
                self.assertRaises(commands.AndroidEmulatorControlError),
            ):
                commands.parse_owned_lsof_listeners(
                    candidate,
                    expected_pid=424242,
                    expected_uid=os.geteuid(),
                    console_port=5584,
                    adb_port=5585,
                )

    def test_capture_run_and_write_dispatch_preserve_fixed_limits(self) -> None:
        with (
            mock.patch.object(commands, "run", return_value=BoundedResult(0)) as run,
            mock.patch.object(
                commands,
                "capture_stdout",
                return_value=BoundedResult(0, b"device\n"),
            ) as capture,
            mock.patch.object(
                commands,
                "write_stdout_at",
                return_value=BoundedResult(0),
            ) as write,
            mock.patch.object(commands, "_lsof_path", return_value="/usr/sbin/lsof"),
        ):
            capture_result = self.invoke(commands.AndroidOperation.DEVICE_STATE)
            self.assertEqual(capture_result.stdout, b"device\n")
            capture.assert_called_once()
            capture.reset_mock()
            self.invoke(commands.AndroidOperation.START_APP)
            capture.assert_called_once()
            self.assertEqual(capture.call_args.kwargs["maximum_bytes"], 65536)
            self.assertEqual(capture.call_args.kwargs["stderr"], subprocess.STDOUT)
            self.invoke(commands.AndroidOperation.UNINSTALL_APP)
            run.assert_called_once()
            self.invoke(commands.AndroidOperation.LSOF_INITIAL)
            write.assert_called_once()
            write_arguments = write.call_args.kwargs
            self.assertEqual(write_arguments["output_name"], "adb-listener-initial.txt")
            self.assertEqual(write_arguments["maximum_bytes"], 65536)
            self.assertEqual(write_arguments["timeout_seconds"], 15)

    def test_install_records_verified_inputs_before_result_or_timeout(self) -> None:
        capability = self.load_capability()
        for outcome in (0, 17, "timeout"):
            with self.subTest(outcome=outcome):
                output = io.StringIO()

                def invoke_adb(argv, **options):
                    lines = output.getvalue().splitlines()
                    self.assertEqual(len(lines), 1)
                    prefix = "ANDROID_INSTALL_INPUT "
                    self.assertTrue(lines[0].startswith(prefix))
                    record = json.loads(lines[0][len(prefix):])
                    self.assertEqual(record, {
                        "schema_version": 1,
                        "run_id": self.run_id,
                        "device_kind": capability.device_kind,
                        "apk_bytes": len(self.apk.read_bytes()),
                        "apk_sha256": hashlib.sha256(self.apk.read_bytes()).hexdigest(),
                        "adb_sha256": capability.adb_sha256,
                        "adb_command": ["install", "--no-incremental", self.apk.name],
                        "timeout_seconds": 120,
                        "guest_session_arguments_observed": False,
                    })
                    self.assertEqual(tuple(argv), commands.OPERATION_SPECS[
                        commands.AndroidOperation.INSTALL_APK].build_argv(capability))
                    self.assertEqual(options["timeout_seconds"], 120)
                    self.assertEqual(options["environment"], commands._client_environment(capability))
                    self.assertNotIn(capability.expected_serial, output.getvalue())
                    self.assertNotIn(str(capability.vendor_key), output.getvalue())
                    if outcome == "timeout":
                        raise BoundedProcessError("timeout", "controlled install timeout")
                    return BoundedResult(outcome)

                with contextlib.redirect_stdout(output), mock.patch.object(
                    commands, "run", side_effect=invoke_adb
                ) as run:
                    if outcome == "timeout":
                        with self.assertRaisesRegex(BoundedProcessError, "controlled install timeout"):
                            self.invoke(commands.AndroidOperation.INSTALL_APK)
                    else:
                        self.assertEqual(self.invoke(commands.AndroidOperation.INSTALL_APK).returncode, outcome)
                run.assert_called_once()

    def test_install_input_record_refuses_changed_apk_before_dispatch(self) -> None:
        self.apk.write_bytes(b"changed signed apk")
        output = io.StringIO()
        with contextlib.redirect_stdout(output), mock.patch.object(commands, "run") as run:
            with self.assertRaisesRegex(commands.AndroidCommandError, "APK changed"):
                self.invoke(commands.AndroidOperation.INSTALL_APK)
        self.assertEqual(output.getvalue(), "")
        run.assert_not_called()

    def package_query_reply(
        self, payload: bytes, status: int = 0, line_ending: bytes = b"\n",
    ) -> bytes:
        completion = (
            "QPERIAPT_PACKAGE_QUERY_EXIT:" + self.layout.run_id + ":" + str(status)
        ).encode("ascii")
        return payload + line_ending + completion + line_ending

    def test_package_state_maps_exact_absent_present_and_nonzero_results(self) -> None:
        cases = (
            (BoundedResult(0, self.package_query_reply(b"")), b"absent\n"),
            (
                BoundedResult(
                    0, self.package_query_reply(b"package:dev.qperiapt.androidsmoke\n")
                ),
                b"present\n",
            ),
            (
                BoundedResult(
                    0, self.package_query_reply(
                        b"package:dev.qperiapt.androidsmoke\r\n", line_ending=b"\r\n"
                    )
                ),
                b"present\n",
            ),
            (
                BoundedResult(17, b"raw package service diagnostic\n"),
                b"retryable:query-nonzero\n",
            ),
            (
                BoundedResult(-9, b"raw signal diagnostic\n"),
                b"retryable:query-nonzero\n",
            ),
        )
        capability = self.load_capability()
        expected_argv = commands._package_state_argv(capability)
        self.assertNotIn("-u", expected_argv)
        for raw, expected in cases:
            with (
                self.subTest(raw=raw),
                mock.patch.object(
                    commands, "capture_stdout", return_value=raw
                ) as capture,
            ):
                result = self.invoke(
                    commands.AndroidOperation.PACKAGE_STATE,
                    timeout_seconds=5,
                )
            self.assertEqual(result, BoundedResult(0, expected))
            capture.assert_called_once()
            self.assertEqual(capture.call_args.args[0], expected_argv)
            self.assertGreaterEqual(capture.call_args.kwargs["timeout_seconds"], 1)
            self.assertLessEqual(capture.call_args.kwargs["timeout_seconds"], 5)
            self.assertEqual(capture.call_args.kwargs["maximum_bytes"], 65536)
            self.assertEqual(capture.call_args.kwargs["stderr"], subprocess.STDOUT)
            self.assertEqual(
                capture.call_args.kwargs["environment"],
                commands._client_environment(capability),
            )

    def test_package_query_remote_failure_cannot_be_reported_absent(self) -> None:
        # Legacy adb shell reports local success even when its guest command
        # exits nonzero. Execute the real fixed guest command through a shell,
        # with a failing local pm fixture, and model only that lost exit code.
        directory = self.root / "guest-bin"
        directory.mkdir()
        pm = directory / "pm"
        exits = []

        def legacy_shell(argv: tuple[str, ...], **kwargs: object) -> BoundedResult:
            program = " ".join(argv[argv.index("shell") + 1:])
            guest = self.run_guest_fixture(
                ["/bin/sh", "-c", program],
                {"PATH": str(directory) + ":/usr/bin:/bin"},
            )
            exits.append(guest.returncode)
            return BoundedResult(0, guest.stdout + guest.stderr)

        cases = (
            ("exit 7\n", b"retryable:query-nonzero\n"),
            ("exit 0\n", b"absent\n"),
            ("printf 'package:dev.qperiapt.androidsmoke\\n'\nexit 0\n", b"present\n"),
            ("printf 'package:dev.qperiapt.androidsmoke\\n'\nexit 9\n", b"retryable:query-nonzero\n"),
        )
        for body, expected in cases:
            pm.write_text(
                '#!/bin/sh\n[ "$#" -eq 3 ] && [ "$1" = list ] '
                '&& [ "$2" = packages ] && [ "$3" = dev.qperiapt.androidsmoke ] '
                '|| exit 99\n' + body, encoding="ascii",
            )
            pm.chmod(0o700)
            with (
                self.subTest(body=body),
                mock.patch.object(commands, "capture_stdout", side_effect=legacy_shell),
            ):
                self.assertEqual(
                    self.invoke(commands.AndroidOperation.PACKAGE_STATE),
                    BoundedResult(0, expected),
                )
        self.assertEqual(exits, [7, 0, 0, 9])

    def test_package_query_requires_matching_complete_exit_record(self) -> None:
        valid = b"\nQPERIAPT_PACKAGE_QUERY_EXIT:" + self.run_id.encode() + b":0\n"
        malformed = (
            b"", valid[:-1], valid.replace(self.run_id.encode(), b"b" * 32),
            valid.replace(b":0\n", b":00\n"),
            valid.replace(b":0\n", b":256\n"),
            valid.replace(b":0\n", b":-1\n"),
            valid + b"late diagnostic\n", valid + valid,
            valid.replace(b":0\n", b":0\r\n"),
        )
        for reply in malformed:
            with (
                self.subTest(reply=reply),
                mock.patch.object(commands, "capture_stdout", return_value=BoundedResult(0, reply)),
                self.assertRaises(commands.AndroidCommandError),
            ):
                self.invoke(commands.AndroidOperation.PACKAGE_STATE)
        for reply in (valid, valid.replace(b"\n", b"\r\n")):
            with (
                self.subTest(reply=reply),
                mock.patch.object(commands, "capture_stdout", return_value=BoundedResult(0, reply)),
            ):
                self.assertEqual(
                    self.invoke(commands.AndroidOperation.PACKAGE_STATE),
                    BoundedResult(0, b"absent\n"),
                )

    def test_package_state_accepts_one_complete_line_from_legacy_pty(self) -> None:
        # API 23 adbd sends shell output through a PTY. Exercise the actual
        # terminal newline transformation, then feed its bytes to the observer.
        master, slave = pty.openpty()
        try:
            attributes = termios.tcgetattr(slave)
            attributes[1] |= termios.OPOST | termios.ONLCR
            termios.tcsetattr(slave, termios.TCSANOW, attributes)
            line = self.package_query_reply(b"package:dev.qperiapt.androidsmoke\n")
            self.assertEqual(os.write(slave, line), len(line))
            readable, _, _ = select.select([master], [], [], 5)
            self.assertEqual(readable, [master])
            output = os.read(master, 4096)
        finally:
            os.close(slave)
            os.close(master)
        self.assertEqual(
            output,
            self.package_query_reply(b"package:dev.qperiapt.androidsmoke\r\n", line_ending=b"\r\n"),
        )
        with mock.patch.object(
            commands, "capture_stdout", return_value=BoundedResult(0, output)
        ):
            self.assertEqual(
                self.invoke(commands.AndroidOperation.PACKAGE_STATE),
                BoundedResult(0, b"present\n"),
            )

    def test_instrumentation_write_captures_and_bounds_stderr(self) -> None:
        capability = self.load_capability()
        spec = commands.OPERATION_SPECS[commands.AndroidOperation.RUN_INSTRUMENTATION]
        shell = str(pathlib.Path("/bin/sh").resolve())
        result = commands._write_operation(
            self.layout, capability, spec,
            (shell, "-c", "printf 'stdout\\n'; printf 'stderr\\n' >&2"), 5,
        )
        self.assertEqual(result.returncode, 0)
        output = self.proof / "adb-instrumentation.txt"
        self.assertEqual(output.read_bytes(), b"stdout\nstderr\n")
        failed = commands._write_operation(
            self.layout, capability, spec,
            (shell, "-c", "printf 'failure stdout\\n'; printf 'failure stderr\\n' >&2; exit 7"), 5,
        )
        self.assertEqual(failed.returncode, 7)
        failure_output = b"failure stdout\nfailure stderr\n"
        self.assertEqual(output.read_bytes(), failure_output)
        # The same fixed budget must cover stderr. A limit failure must leave
        # the previous committed output untouched rather than publish a prefix.
        limited = replace(
            spec, output=replace(spec.output, maximum_bytes=32)
        )
        with self.assertRaises(commands.BoundedProcessError) as raised:
            commands._write_operation(
                self.layout, capability, limited,
                (shell, "-c", "printf '%064d' 0 >&2"), 5,
            )
        self.assertEqual(raised.exception.kind, "output_limit")
        self.assertEqual(output.read_bytes(), failure_output)

    def test_package_state_maps_only_bounded_timeout_to_retryable(self) -> None:
        with mock.patch.object(
            commands,
            "capture_stdout",
            side_effect=commands.BoundedProcessError("timeout", "query timed out"),
        ):
            result = self.invoke(commands.AndroidOperation.PACKAGE_STATE)
        self.assertEqual(result, BoundedResult(0, b"retryable:query-timeout\n"))

        timeout_with_cleanup_failure = commands.BoundedProcessError(
            "timeout", "query timed out"
        )
        timeout_with_cleanup_failure.add_note("bounded process cleanup failure: reap")
        with (
            mock.patch.object(
                commands,
                "capture_stdout",
                side_effect=timeout_with_cleanup_failure,
            ),
            self.assertRaisesRegex(
                commands.BoundedProcessError, "query timed out"
            ) as raised,
        ):
            self.invoke(commands.AndroidOperation.PACKAGE_STATE)
        self.assertIn("cleanup failure", raised.exception.__notes__[0])

        for kind in ("arguments", "start", "output_limit", "io", "reap"):
            with (
                self.subTest(kind=kind),
                mock.patch.object(
                    commands,
                    "capture_stdout",
                    side_effect=commands.BoundedProcessError(kind, "structural"),
                ),
                self.assertRaisesRegex(commands.BoundedProcessError, "structural"),
            ):
                self.invoke(commands.AndroidOperation.PACKAGE_STATE)

    def test_expected_transport_table_is_exact_and_private(self) -> None:
        self.create_capability(
            device_kind="emulator", expected_serial="emulator-5584"
        )
        capability = self.load_capability()
        cases = (
            (
                BoundedResult(0, b"List of devices attached\n\n"),
                commands.ExpectedTransportState.ABSENT,
            ),
            (
                BoundedResult(
                    0, b"List of devices attached\nemulator-5584\tdevice\n\n"
                ),
                commands.ExpectedTransportState.DEVICE,
            ),
            (
                BoundedResult(
                    0, b"List of devices attached\nemulator-5584\toffline\n\n"
                ),
                commands.ExpectedTransportState.OTHER,
            ),
            (BoundedResult(17, b"raw diagnostic\n"), commands.ExpectedTransportState.INCONCLUSIVE),
        )
        for raw, expected in cases:
            with (
                self.subTest(raw=raw),
                mock.patch.object(commands, "capture_stdout", return_value=raw) as capture,
            ):
                observed = commands._observe_expected_transport(
                    capability, timeout_seconds=4
                )
            self.assertIs(observed, expected)
            capture.assert_called_once_with(
                commands._adb(capability, "devices"),
                timeout_seconds=4,
                maximum_bytes=65536,
                stderr=subprocess.STDOUT,
                environment=commands._client_environment(capability),
            )

        with mock.patch.object(
            commands,
            "capture_stdout",
            side_effect=commands.BoundedProcessError("timeout", "transport timeout"),
        ):
            self.assertIs(
                commands._observe_expected_transport(capability, timeout_seconds=4),
                commands.ExpectedTransportState.INCONCLUSIVE,
            )

        malformed = (
            b"",
            b"List of devices attached\n",
            b"List of devices attached\r\n\r\n",
            b"List of devices attached\n\v\n",
            b"List of devices attached\n\f\n",
            b"List of devices attached\nSERIAL123\tdevice\n\n",
            b"List of devices attached\nemulator-5584\tdevice\nother\tdevice\n\n",
            b"List of devices attached\nemulator-5584\tno permissions\n\n",
            b"\xff\n",
        )
        for output in malformed:
            with (
                self.subTest(output=output),
                mock.patch.object(
                    commands,
                    "capture_stdout",
                    return_value=BoundedResult(0, output),
                ),
                self.assertRaises(commands.AndroidCommandError),
            ):
                commands._observe_expected_transport(capability, timeout_seconds=4)

    def test_package_state_distinguishes_missing_emulator_transport_only(self) -> None:
        self.create_capability(
            device_kind="emulator", expected_serial="emulator-5584"
        )
        tables = (
            (
                b"List of devices attached\n\n",
                b"retryable:device-unavailable\n",
            ),
            (
                b"List of devices attached\nemulator-5584\tdevice\n\n",
                b"retryable:query-nonzero\n",
            ),
            (
                b"List of devices attached\nemulator-5584\tunauthorized\n\n",
                b"retryable:query-nonzero\n",
            ),
        )
        for table, expected in tables:
            with (
                self.subTest(table=table),
                mock.patch.object(
                    commands,
                    "capture_stdout",
                    side_effect=[
                        BoundedResult(17, b"raw package diagnostic\n"),
                        BoundedResult(0, table),
                    ],
                ) as capture,
            ):
                result = self.invoke(
                    commands.AndroidOperation.PACKAGE_STATE, timeout_seconds=5
                )
            self.assertEqual(result, BoundedResult(0, expected))
            self.assertEqual(capture.call_count, 2)

    def test_emulator_transport_recovery_is_receipt_bound_and_non_publishing(
        self,
    ) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        capability = self.load_capability()
        context = commands.RecoveryContext(
            layout=self.layout,
            capability=commands._recovery_adb_capability(self.layout, receipt),
            launcher=receipt.launcher_path,
            backend=receipt.backend_path,
            current_boot=True,
        )
        identity = commands.ProcessIdentity(
            pid=receipt.pid,  # type: ignore[arg-type]
            uid=receipt.uid,
            started_at=receipt.started_at,  # type: ignore[arg-type]
            started_subsecond=receipt.started_subsecond,  # type: ignore[arg-type]
            executable=receipt.backend_path,  # type: ignore[arg-type]
        )
        initial_registration = self.proof / "adb-emulator-registration.txt"
        initial_registration.write_bytes(b"initial registration proof\n")
        initial_registration.chmod(0o600)
        accepted = b"Connected to emulator on ports 5584,5585\n"
        with (
            mock.patch.object(
                commands, "_validate_owned_adb_server_for_client"
            ) as server_guard,
            mock.patch.object(
                commands, "_validate_recovery_receipt", return_value=context
            ),
            mock.patch.object(
                commands,
                "_same_receipt_process",
                side_effect=[identity, identity, identity, identity],
            ),
            mock.patch.object(commands, "_verify_recovery_listeners") as listeners,
            mock.patch.object(commands, "_verify_owned_emulator_console_name") as console,
            mock.patch.object(
                commands,
                "_observe_expected_transport",
                side_effect=[
                    commands.ExpectedTransportState.ABSENT,
                    commands.ExpectedTransportState.ABSENT,
                ],
            ) as transport,
            mock.patch.object(
                commands, "_observe_exact_device_state", return_value=True
            ) as device_state,
            mock.patch.object(
                commands,
                "capture_stdout",
                return_value=BoundedResult(0, accepted),
            ) as register,
        ):
            result = commands._recover_owned_emulator_transport(
                self.layout, capability, timeout_seconds=15
            )
        self.assertEqual(result, BoundedResult(0, b"recovered\n"))
        self.assertEqual(server_guard.call_count, 5)
        self.assertEqual(listeners.call_count, 4)
        self.assertEqual(transport.call_count, 2)
        device_state.assert_called_once()
        console.assert_called_once()
        self.assertIn("deadline", console.call_args.kwargs)
        register.assert_called_once()
        self.assertEqual(
            register.call_args.args[0],
            commands.OPERATION_SPECS[
                commands.AndroidOperation.REGISTER_EMULATOR
            ].build_argv(capability),
        )
        self.assertEqual(
            initial_registration.read_bytes(), b"initial registration proof\n"
        )

    def test_emulator_transport_recovery_never_connects_without_exact_absence(
        self,
    ) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        capability = self.load_capability()
        context = commands.RecoveryContext(
            layout=self.layout,
            capability=commands._recovery_adb_capability(self.layout, receipt),
            launcher=receipt.launcher_path,
            backend=receipt.backend_path,
            current_boot=True,
        )
        identity = commands.ProcessIdentity(
            pid=receipt.pid,  # type: ignore[arg-type]
            uid=receipt.uid,
            started_at=receipt.started_at,  # type: ignore[arg-type]
            started_subsecond=receipt.started_subsecond,  # type: ignore[arg-type]
            executable=receipt.backend_path,  # type: ignore[arg-type]
        )
        for transport_state, expected in (
            (commands.ExpectedTransportState.DEVICE, b"race-device\n"),
            (
                commands.ExpectedTransportState.OTHER,
                b"retryable:transport-inconclusive\n",
            ),
            (
                commands.ExpectedTransportState.INCONCLUSIVE,
                b"retryable:transport-inconclusive\n",
            ),
        ):
            with (
                self.subTest(transport_state=transport_state),
                mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
                mock.patch.object(
                    commands, "_validate_recovery_receipt", return_value=context
                ),
                mock.patch.object(commands, "_same_receipt_process", return_value=identity),
                mock.patch.object(commands, "_verify_recovery_listeners"),
                mock.patch.object(commands, "_verify_owned_emulator_console_name"),
                mock.patch.object(
                    commands,
                    "_observe_expected_transport",
                    return_value=transport_state,
                ),
                mock.patch.object(
                    commands, "_observe_exact_device_state", return_value=True
                ),
                mock.patch.object(commands, "capture_stdout") as register,
            ):
                result = commands._recover_owned_emulator_transport(
                    self.layout, capability, timeout_seconds=15
                )
            self.assertEqual(result, BoundedResult(0, expected))
            register.assert_not_called()

        with (
            mock.patch.object(commands, "_validate_owned_adb_server_for_client") as server_guard,
            mock.patch.object(
                commands, "_validate_recovery_receipt", return_value=context
            ),
            mock.patch.object(commands, "_same_receipt_process", return_value=identity),
            mock.patch.object(commands, "_verify_recovery_listeners") as listeners,
            mock.patch.object(commands, "_verify_owned_emulator_console_name"),
            mock.patch.object(
                commands,
                "_observe_expected_transport",
                side_effect=[
                    commands.ExpectedTransportState.ABSENT,
                    commands.ExpectedTransportState.DEVICE,
                ],
            ),
            mock.patch.object(
                commands, "_observe_exact_device_state", return_value=True
            ) as state_probe,
            mock.patch.object(commands, "capture_stdout") as register,
        ):
            result = commands._recover_owned_emulator_transport(
                self.layout, capability, timeout_seconds=15
            )
        self.assertEqual(result, BoundedResult(0, b"race-device\n"))
        register.assert_not_called()
        state_probe.assert_called_once()
        self.assertEqual(server_guard.call_count, 4)
        self.assertEqual(listeners.call_count, 3)

    def test_emulator_transport_recovery_classifies_connect_and_post_state_failures(
        self,
    ) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        capability = self.load_capability()
        context = commands.RecoveryContext(
            layout=self.layout,
            capability=commands._recovery_adb_capability(self.layout, receipt),
            launcher=receipt.launcher_path,
            backend=receipt.backend_path,
            current_boot=True,
        )
        identity = commands.ProcessIdentity(
            pid=receipt.pid,  # type: ignore[arg-type]
            uid=receipt.uid,
            started_at=receipt.started_at,  # type: ignore[arg-type]
            started_subsecond=receipt.started_subsecond,  # type: ignore[arg-type]
            executable=receipt.backend_path,  # type: ignore[arg-type]
        )

        for registration in (
            BoundedResult(17, b"raw failure\n"),
            commands.BoundedProcessError("timeout", "registration timeout"),
        ):
            capture_arguments: dict[str, object]
            if isinstance(registration, BaseException):
                capture_arguments = {"side_effect": registration}
            else:
                capture_arguments = {"return_value": registration}
            with (
                self.subTest(registration=registration),
                mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
                mock.patch.object(
                    commands, "_validate_recovery_receipt", return_value=context
                ),
                mock.patch.object(commands, "_same_receipt_process", return_value=identity),
                mock.patch.object(commands, "_verify_recovery_listeners"),
                mock.patch.object(commands, "_verify_owned_emulator_console_name"),
                mock.patch.object(
                    commands,
                    "_observe_expected_transport",
                    side_effect=[
                        commands.ExpectedTransportState.ABSENT,
                        commands.ExpectedTransportState.ABSENT,
                    ],
                ),
                mock.patch.object(commands, "_observe_exact_device_state") as state_probe,
                mock.patch.object(commands, "capture_stdout", **capture_arguments),
            ):
                result = commands._recover_owned_emulator_transport(
                    self.layout, capability, timeout_seconds=15
                )
            self.assertEqual(
                result, BoundedResult(0, b"retryable:registration-failed\n")
            )
            state_probe.assert_not_called()

        accepted = b"Emulator already registered on port 5585\n"
        with (
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
            mock.patch.object(
                commands, "_validate_recovery_receipt", return_value=context
            ),
            mock.patch.object(commands, "_same_receipt_process", return_value=identity),
            mock.patch.object(commands, "_verify_recovery_listeners"),
            mock.patch.object(commands, "_verify_owned_emulator_console_name"),
            mock.patch.object(
                commands,
                "_observe_expected_transport",
                side_effect=[
                    commands.ExpectedTransportState.ABSENT,
                    commands.ExpectedTransportState.ABSENT,
                ],
            ),
            mock.patch.object(
                commands, "_observe_exact_device_state", return_value=False
            ),
            mock.patch.object(
                commands,
                "capture_stdout",
                return_value=BoundedResult(0, accepted),
            ),
        ):
            result = commands._recover_owned_emulator_transport(
                self.layout, capability, timeout_seconds=15
            )
        self.assertEqual(
            result, BoundedResult(0, b"retryable:post-state-unavailable\n")
        )

        with (
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
            mock.patch.object(
                commands, "_validate_recovery_receipt", return_value=context
            ),
            mock.patch.object(commands, "_same_receipt_process", return_value=identity),
            mock.patch.object(commands, "_verify_recovery_listeners"),
            mock.patch.object(commands, "_verify_owned_emulator_console_name"),
            mock.patch.object(
                commands,
                "_observe_expected_transport",
                side_effect=[
                    commands.ExpectedTransportState.ABSENT,
                    commands.ExpectedTransportState.ABSENT,
                ],
            ),
            mock.patch.object(
                commands,
                "capture_stdout",
                return_value=BoundedResult(0, b"unexpected success\n"),
            ),
            self.assertRaisesRegex(
                commands.AndroidCommandError, "malformed success"
            ) as raised,
        ):
            commands._recover_owned_emulator_transport(
                self.layout, capability, timeout_seconds=15
            )
        self.assertNotIn("unexpected success", str(raised.exception))

    def test_emulator_transport_recovery_identity_gate_precedes_connect(self) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        capability = self.load_capability()
        context = commands.RecoveryContext(
            layout=self.layout,
            capability=commands._recovery_adb_capability(self.layout, receipt),
            launcher=receipt.launcher_path,
            backend=receipt.backend_path,
            current_boot=True,
        )
        identity = commands.ProcessIdentity(
            pid=receipt.pid,  # type: ignore[arg-type]
            uid=receipt.uid,
            started_at=receipt.started_at,  # type: ignore[arg-type]
            started_subsecond=receipt.started_subsecond,  # type: ignore[arg-type]
            executable=receipt.backend_path,  # type: ignore[arg-type]
        )
        for gate_name in (
            "_verify_recovery_listeners",
            "_verify_owned_emulator_console_name",
        ):
            with (
                self.subTest(gate=gate_name),
                mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
                mock.patch.object(
                    commands, "_validate_recovery_receipt", return_value=context
                ),
                mock.patch.object(commands, "_same_receipt_process", return_value=identity),
                mock.patch.object(commands, "_verify_recovery_listeners") as listeners,
                mock.patch.object(
                    commands, "_verify_owned_emulator_console_name"
                ) as console,
                mock.patch.object(commands, "capture_stdout") as register,
                self.assertRaisesRegex(commands.AndroidCommandError, "identity drift"),
            ):
                selected_gate = listeners if gate_name == "_verify_recovery_listeners" else console
                selected_gate.side_effect = commands.AndroidCommandError("identity drift")
                commands._recover_owned_emulator_transport(
                    self.layout, capability, timeout_seconds=15
                )
            register.assert_not_called()

        self.create_capability()
        physical_capability = self.load_capability()
        with (
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
            mock.patch.object(state, "load_owned_runtime_receipt", return_value=None),
            mock.patch.object(commands, "capture_stdout") as register,
            self.assertRaisesRegex(
                commands.AndroidCommandError, "active emulator receipt"
            ),
        ):
            commands._recover_owned_emulator_transport(
                self.layout, physical_capability, timeout_seconds=15
            )
        register.assert_not_called()

    def test_emulator_transport_recovery_revalidates_after_final_absence(
        self,
    ) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        capability = self.load_capability()
        context = commands.RecoveryContext(
            layout=self.layout,
            capability=commands._recovery_adb_capability(self.layout, receipt),
            launcher=receipt.launcher_path,
            backend=receipt.backend_path,
            current_boot=True,
        )
        identity = commands.ProcessIdentity(
            pid=receipt.pid,  # type: ignore[arg-type]
            uid=receipt.uid,
            started_at=receipt.started_at,  # type: ignore[arg-type]
            started_subsecond=receipt.started_subsecond,  # type: ignore[arg-type]
            executable=receipt.backend_path,  # type: ignore[arg-type]
        )
        with (
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
            mock.patch.object(
                commands, "_validate_recovery_receipt", return_value=context
            ),
            mock.patch.object(commands, "_same_receipt_process", return_value=identity),
            mock.patch.object(commands, "_verify_recovery_listeners"),
            mock.patch.object(commands, "_verify_owned_emulator_console_name"),
            mock.patch.object(
                commands,
                "_observe_expected_transport",
                side_effect=[
                    commands.ExpectedTransportState.ABSENT,
                    commands.ExpectedTransportState.ABSENT,
                ],
            ),
            mock.patch.object(
                commands,
                "_revalidate_emulator_transport_identity",
                side_effect=[receipt, commands.AndroidCommandError("pre-connect drift")],
            ) as identity_gate,
            mock.patch.object(commands, "capture_stdout") as register,
            self.assertRaisesRegex(commands.AndroidCommandError, "pre-connect drift"),
        ):
            commands._recover_owned_emulator_transport(
                self.layout, capability, timeout_seconds=15
            )
        self.assertEqual(identity_gate.call_count, 2)
        register.assert_not_called()

    def test_emulator_transport_recovery_post_identity_failure_cannot_succeed(
        self,
    ) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        capability = self.load_capability()
        context = commands.RecoveryContext(
            layout=self.layout,
            capability=commands._recovery_adb_capability(self.layout, receipt),
            launcher=receipt.launcher_path,
            backend=receipt.backend_path,
            current_boot=True,
        )
        identity = commands.ProcessIdentity(
            pid=receipt.pid,  # type: ignore[arg-type]
            uid=receipt.uid,
            started_at=receipt.started_at,  # type: ignore[arg-type]
            started_subsecond=receipt.started_subsecond,  # type: ignore[arg-type]
            executable=receipt.backend_path,  # type: ignore[arg-type]
        )
        accepted = b"Connected to emulator on ports 5584,5585\n"
        with (
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
            mock.patch.object(
                commands, "_validate_recovery_receipt", return_value=context
            ),
            mock.patch.object(
                commands,
                "_same_receipt_process",
                side_effect=[identity, identity, identity, None],
            ),
            mock.patch.object(commands, "_verify_recovery_listeners"),
            mock.patch.object(commands, "_verify_owned_emulator_console_name"),
            mock.patch.object(
                commands,
                "_observe_expected_transport",
                side_effect=[
                    commands.ExpectedTransportState.ABSENT,
                    commands.ExpectedTransportState.ABSENT,
                ],
            ),
            mock.patch.object(
                commands,
                "capture_stdout",
                return_value=BoundedResult(0, accepted),
            ) as register,
            mock.patch.object(commands, "_observe_exact_device_state") as state_probe,
            self.assertRaisesRegex(
                commands.AndroidCommandError, "identity changed"
            ),
        ):
            commands._recover_owned_emulator_transport(
                self.layout, capability, timeout_seconds=15
            )
        register.assert_called_once()
        state_probe.assert_not_called()

    def test_package_state_rejects_successful_malformed_output(self) -> None:
        malformed = (
            b"package:dev.qperiapt.androidsmoke",
            b"package:dev.qperiapt.androidsmoke\n\n",
            b" package:dev.qperiapt.androidsmoke\n",
            b"package:dev.qperiapt.other\n",
            b"package:dev.qperiapt.androidsmoke\r",
            b"package:dev.qperiapt.androidsmoke\r\r\n",
            b"package:dev.qperiapt.androidsmoke\r\n\r\n",
            b"package:dev.qperiapt.androidsmoke\r\npackage:dev.qperiapt.other\r\n",
            b"package:dev.qperiapt.android\rsmoke\n",
            b"package:dev.qperiapt.androidsmoke\x1b\n",
            b"package:dev.qperiapt.androidsmoke\x00\n",
            b"\xff",
        )
        for output in malformed:
            with (
                self.subTest(output=output),
                mock.patch.object(
                    commands,
                    "capture_stdout",
                    return_value=BoundedResult(0, self.package_query_reply(output)),
                ),
                self.assertRaises(
                    (commands.AndroidCommandError, state.AndroidRuntimeStateError)
                ),
            ):
                self.invoke(commands.AndroidOperation.PACKAGE_STATE)

    def test_package_state_always_postchecks_owned_server(self) -> None:
        for raw in (
            BoundedResult(0, self.package_query_reply(b"")),
            BoundedResult(0, self.package_query_reply(b"package:dev.qperiapt.androidsmoke\n")),
            BoundedResult(9, b"raw diagnostic\n"),
        ):
            with (
                self.subTest(raw=raw),
                mock.patch.object(commands, "capture_stdout", return_value=raw),
                mock.patch.object(
                    commands,
                    "_validate_owned_adb_server_for_client",
                    side_effect=[None, commands.AndroidCommandError("server drift")],
                ) as guard,
                self.assertRaisesRegex(commands.AndroidCommandError, "server drift"),
            ):
                commands.invoke_operation(
                    commands.AndroidOperation.PACKAGE_STATE,
                    run_id=self.layout.run_id,
                )
            self.assertEqual(guard.call_count, 2)

    def test_malformed_package_state_diagnostic_keeps_physical_output_private(self) -> None:
        reply = self.package_query_reply(b"package:dev.qperiapt.androidsmoke\r\r\n\x1b[31m\xff")
        for kind, serial in (("physical", "SERIAL123"), ("emulator", "emulator-5584")):
            self.create_capability(device_kind=kind, expected_serial=serial)
            diagnostic = io.StringIO()
            with (
                self.subTest(kind=kind),
                mock.patch.object(commands, "capture_stdout", return_value=BoundedResult(0, reply)) as capture,
                contextlib.redirect_stderr(diagnostic),
                self.assertRaisesRegex(commands.AndroidCommandError, "package-state output is malformed"),
            ):
                self.invoke(commands.AndroidOperation.PACKAGE_STATE)
            expected = {
                "operation": "package-state", "stage": "observation", "failure": "malformed",
                "returncode": 0, "output_bytes": len(reply),
                "output_sha256": hashlib.sha256(reply).hexdigest(),
            }
            if kind == "emulator":
                expected["output"] = reply.decode("utf-8", errors="backslashreplace")
            self.assertEqual(json.loads(diagnostic.getvalue()), expected)
            self.assertNotIn("\x1b", diagnostic.getvalue())
            self.assertEqual(capture.call_args.kwargs["maximum_bytes"], 65536)
            self.assertEqual(capture.call_args.kwargs["stderr"], subprocess.STDOUT)

    def test_package_state_preserves_primary_when_postcheck_also_fails(self) -> None:
        with (
            mock.patch.object(
                commands,
                "capture_stdout",
                return_value=BoundedResult(0, b"malformed\n"),
            ),
            mock.patch.object(
                commands,
                "_validate_owned_adb_server_for_client",
                side_effect=[None, commands.AndroidCommandError("server drift")],
            ) as guard,
            self.assertRaisesRegex(commands.AndroidCommandError, "malformed") as raised,
        ):
            commands.invoke_operation(
                commands.AndroidOperation.PACKAGE_STATE,
                run_id=self.layout.run_id,
            )
        self.assertEqual(guard.call_count, 2)
        self.assertTrue(
            any("post-package-state" in note for note in raised.exception.__notes__)
        )

    def test_expired_listener_after_query_is_inconclusive_instead_of_structural(self) -> None:
        capability = self.load_capability()
        spec = commands.OPERATION_SPECS[commands.AndroidOperation.PACKAGE_STATE]
        def guard(_capability, *, deadline):
            commands._remaining_adb_listener_timeout(deadline)
        with (
            mock.patch.object(commands.time, "monotonic", side_effect=[100.0,100.0,105.0]),
            mock.patch.object(commands,"_validate_owned_adb_server_for_client",side_effect=guard) as check,
            mock.patch.object(commands,"_observe_package_state",return_value=BoundedResult(0,b"present\n")),
        ):
            result = commands._invoke_package_state(capability,spec,timeout_seconds=5)
        self.assertEqual(result,BoundedResult(0,b"retryable:query-timeout\n"))
        self.assertEqual(check.call_count,2)

    def test_package_state_listener_budget_exhaustion_returns_no_package_fact(self) -> None:
        capability = self.load_capability()
        spec = commands.OPERATION_SPECS[commands.AndroidOperation.PACKAGE_STATE]
        for before_expired, after_expired in ((True, True), (True, False), (False, True)):
            effects = [commands.AdbValidationDeadlineExpired("original deadline") if expired else None
                       for expired in (before_expired, after_expired)]
            with (
                self.subTest(before=before_expired, after=after_expired),
                mock.patch.object(commands, "_validate_owned_adb_server_for_client", side_effect=effects) as guard,
                mock.patch.object(commands, "_observe_package_state", return_value=BoundedResult(0, b"present\n")) as observe,
            ):
                result = commands._invoke_package_state(capability, spec, timeout_seconds=5)
            self.assertEqual(result, BoundedResult(0, b"retryable:query-timeout\n"))
            self.assertEqual(guard.call_count, 2)
            self.assertEqual(observe.call_count, int(not before_expired))
            self.assertEqual(guard.call_args_list[0].kwargs["deadline"], guard.call_args_list[1].kwargs["deadline"])

    def test_package_state_budget_failure_never_masks_structural_postcheck_or_primary(self) -> None:
        capability = self.load_capability()
        spec = commands.OPERATION_SPECS[commands.AndroidOperation.PACKAGE_STATE]
        for first, second, query_error in (
            (commands.AdbValidationDeadlineExpired("deadline"), commands.AndroidCommandError("server drift"), None),
            (commands.AndroidCommandError("server drift"), commands.AdbValidationDeadlineExpired("deadline"), None),
            (None, commands.AdbValidationDeadlineExpired("deadline"), commands.AndroidCommandError("malformed package")),
            (commands.AndroidCommandError("owned adb server validation deadline expired"), None, None),
        ):
            with (
                self.subTest(first=first, second=second, query_error=query_error),
                mock.patch.object(commands, "_validate_owned_adb_server_for_client", side_effect=[first, second]) as guard,
                mock.patch.object(commands, "_observe_package_state", side_effect=query_error, return_value=BoundedResult(0,b"absent\n")),
                self.assertRaises(commands.AndroidCommandError) as raised,
            ):
                commands._invoke_package_state(capability, spec, timeout_seconds=5)
            self.assertIs(raised.exception, first if first is not None else query_error)
            self.assertEqual(guard.call_count, 2)
            if second is not None:
                self.assertTrue(any("post-package-state" in note for note in raised.exception.__notes__))

    def test_package_state_annotated_budget_failure_remains_fatal(self) -> None:
        error = commands.AdbValidationDeadlineExpired("deadline")
        error.add_note("structural cleanup failure already attached")
        with (
            mock.patch.object(commands, "_validate_owned_adb_server_for_client", side_effect=[error, None]),
            mock.patch.object(commands, "_observe_package_state") as observe,
            self.assertRaises(commands.AdbValidationDeadlineExpired) as raised,
        ):
            commands._invoke_package_state(self.load_capability(),
                commands.OPERATION_SPECS[commands.AndroidOperation.PACKAGE_STATE], timeout_seconds=5)
        self.assertIs(raised.exception,error)
        observe.assert_not_called()

    def test_listener_budget_uses_typed_expiry_and_rejects_nonfinite_input(self) -> None:
        with mock.patch.object(commands.time,"monotonic",return_value=100.0):
            for deadline in (99.0,100.0,100.9):
                with self.subTest(deadline=deadline), self.assertRaises(commands.AdbValidationDeadlineExpired):
                    commands._remaining_adb_listener_timeout(deadline)
            for deadline in (float("nan"),float("inf"),float("-inf")):
                with self.subTest(deadline=deadline), self.assertRaises(commands.AndroidCommandError) as raised:
                    commands._remaining_adb_listener_timeout(deadline)
                self.assertNotIsInstance(raised.exception,commands.AdbValidationDeadlineExpired)
            self.assertEqual(commands._remaining_adb_listener_timeout(103.0),3)

    def test_package_state_pre_query_and_postcheck_share_one_deadline(self) -> None:
        capability = self.load_capability()
        spec = commands.OPERATION_SPECS[commands.AndroidOperation.PACKAGE_STATE]
        with (
            mock.patch.object(commands.time, "monotonic", side_effect=[100.0, 101.0]),
            mock.patch.object(
                commands, "_validate_owned_adb_server_for_client"
            ) as guard,
            mock.patch.object(
                commands,
                "capture_stdout",
                return_value=BoundedResult(
                    0, self.package_query_reply(b"package:dev.qperiapt.androidsmoke\n")
                ),
            ) as capture,
        ):
            result = commands._invoke_package_state(
                capability, spec, timeout_seconds=5
            )
        self.assertEqual(result, BoundedResult(0, b"present\n"))
        self.assertEqual(capture.call_args.kwargs["timeout_seconds"], 4)
        self.assertEqual(guard.call_count, 2)
        self.assertEqual(
            [call.kwargs["deadline"] for call in guard.call_args_list],
            [105.0, 105.0],
        )

    def test_timeout_cannot_exceed_operation_profile(self) -> None:
        with mock.patch.object(commands, "capture_stdout") as capture:
            with self.assertRaisesRegex(
                (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                "1 through 15",
            ):
                self.invoke(commands.AndroidOperation.DEVICE_STATE, timeout_seconds=16)
            capture.assert_not_called()

    def test_only_pure_lsof_operations_bypass_private_server_guard(self) -> None:
        bypass = {
            commands.AndroidOperation.LSOF_INITIAL,
            commands.AndroidOperation.LSOF_BEFORE,
            commands.AndroidOperation.LSOF_REGISTERED,
            commands.AndroidOperation.LSOF_AFTER,
        }
        self.assertEqual(set(commands.OPERATION_SPECS), set(commands.AndroidOperation))
        self.assertEqual(
            {
                operation
                for operation, spec in commands.OPERATION_SPECS.items()
                if not spec.requires_private_server
            },
            bypass,
        )
        capability = self.load_capability()
        expected_argv = (
            "/usr/sbin/lsof",
            "-nP",
            "-a",
            "-U",
            "-Ts",
            "-FpufnT",
            capability.socket_path,
        )
        with mock.patch.object(
            commands, "_lsof_path", return_value="/usr/sbin/lsof"
        ):
            for operation in sorted(bypass, key=str):
                with self.subTest(operation=operation):
                    self.assertEqual(
                        commands.OPERATION_SPECS[operation].build_argv(capability),
                        expected_argv,
                    )

    def test_recovery_listener_capture_requests_every_parsed_lsof_field(
        self,
    ) -> None:
        receipt, _observed = self.start_physical_adb_server_receipt()
        capability = self.load_capability()
        output = (
            f"p{receipt.adb_server_pid}\nu{receipt.uid}\nf17\n"
            f"n{capability.socket_path}\n"
        ).encode("ascii")
        with (
            mock.patch.object(commands, "_lsof_path", return_value="/usr/sbin/lsof"),
            mock.patch.object(
                commands,
                "capture_stdout",
                return_value=BoundedResult(0, output),
            ) as capture,
        ):
            self.assertTrue(
                commands._capture_recovery_adb_listener(capability, receipt)
            )
        capture.assert_called_once_with(
            (
                "/usr/sbin/lsof",
                "-nP",
                "-a",
                "-U",
                "-Ts",
                "-FpufnT",
                capability.socket_path,
            ),
            timeout_seconds=5,
            maximum_bytes=65536,
            environment={
                "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
                "LC_ALL": "C",
                "LANG": "C",
            },
        )

    def test_linux_recovery_listener_requires_bound_listen_state(self) -> None:
        receipt, _observed = self.start_physical_adb_server_receipt()
        capability = self.load_capability()
        receipt = commands.dataclasses.replace(
            receipt,
            adb_profile="linux-system",
            adb_listener_descriptor=17,
        )
        output = (
            f"p{receipt.adb_server_pid}\nu{receipt.uid}\n"
            f"f17\nn{capability.socket_path} type=STREAM\nTST=LISTEN\n"
            f"f18\nn{capability.socket_path} type=STREAM\nTST=CONNECTED\n"
        ).encode("ascii")
        with mock.patch.object(
            commands,
            "capture_stdout",
            return_value=BoundedResult(0, output),
        ):
            observation = commands._capture_recovery_adb_listener(
                capability,
                receipt,
            )
        self.assertIsNotNone(observation)
        self.assertEqual(observation.listener_descriptor, 17)

        accepted_only = output.replace(b"TST=LISTEN", b"TST=CONNECTED")
        with (
            mock.patch.object(
                commands,
                "capture_stdout",
                return_value=BoundedResult(0, accepted_only),
            ),
            self.assertRaisesRegex(
                commands.AndroidCommandError,
                "bound listening descriptor",
            ),
        ):
            commands._capture_recovery_adb_listener(capability, receipt)

    def test_client_guard_runs_after_command_and_detects_midcommand_exit(self) -> None:
        with (
            mock.patch.object(
                commands,
                "_validate_owned_adb_server_for_client",
                side_effect=[
                    None,
                    commands.AndroidCommandError("server died mid-command"),
                ],
            ) as guard,
            mock.patch.object(
                commands, "capture_stdout", return_value=BoundedResult(0, b"device\n")
            ) as capture,
            self.assertRaisesRegex(
                (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                "mid-command",
            ),
        ):
            commands.invoke_operation(
                commands.AndroidOperation.DEVICE_STATE,
                run_id=self.run_id,
            )
        capture.assert_called_once()
        self.assertEqual(guard.call_count, 2)

        with (
            mock.patch.object(
                commands, "_validate_owned_adb_server_for_client"
            ) as guard,
            mock.patch.object(commands, "_lsof_path", return_value="/usr/sbin/lsof"),
            mock.patch.object(
                commands, "write_stdout_at", return_value=BoundedResult(0)
            ),
        ):
            commands.invoke_operation(
                commands.AndroidOperation.LSOF_INITIAL,
                run_id=self.run_id,
            )
        guard.assert_not_called()

    def test_environment_poisoning_fails_before_process_start(self) -> None:
        with (
            mock.patch.dict(
                os.environ, {**self.environment, "ADB_TRACE": "all"}, clear=True
            ),
            mock.patch.object(commands, "run") as run,
            self.assertRaisesRegex(
                (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                "ADB_TRACE",
            ),
        ):
            self.invoke(commands.AndroidOperation.DEVICE_STATE)
        run.assert_not_called()

    def test_dynamic_loader_and_path_environment_never_reaches_tools(self) -> None:
        hostile = {
            **self.environment,
            "PATH": str(self.root),
            "LD_PRELOAD": str(self.root / "inject.so"),
            "DYLD_INSERT_LIBRARIES": str(self.root / "inject.dylib"),
        }
        with (
            mock.patch.dict(os.environ, hostile, clear=True),
            mock.patch.object(
                commands,
                "capture_stdout",
                return_value=BoundedResult(0, b"device\n"),
            ) as capture,
        ):
            self.invoke(commands.AndroidOperation.DEVICE_STATE)
        child_environment = capture.call_args.kwargs["environment"]
        self.assertEqual(child_environment["PATH"], "/usr/bin:/bin:/usr/sbin:/sbin")
        self.assertNotIn("LD_PRELOAD", child_environment)
        self.assertNotIn("DYLD_INSERT_LIBRARIES", child_environment)

    def test_server_exec_uses_only_capability_owned_identity(self) -> None:
        server_environment = {
            **self.environment,
            "ADB_USB": "1",
            "ADB_EMU": "0",
        }
        state._write_owned_runtime_receipt(
            state._runtime_recovery_payload(self.load_capability())
        )
        with (
            mock.patch.dict(os.environ, server_environment, clear=True),
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(state, "_arm_lane_lock_close_on_exec") as close_lock,
            mock.patch.object(commands, "_close_nonstandard_descriptors"),
            mock.patch.object(
                os, "execve", side_effect=RuntimeError("exec boundary")
            ) as execve,
            self.assertRaisesRegex(RuntimeError, "exec boundary"),
        ):
            commands.exec_server(self.layout.run_id)
        close_lock.assert_called_once_with()
        argv = execve.call_args.args[1]
        child_environment = execve.call_args.args[2]
        receipt = state.load_owned_runtime_receipt()
        self.assertIsNotNone(receipt)
        activation = receipt.adb_listener_activation
        self.assertIsNotNone(activation)
        self.assertEqual(
            argv,
            [
                str(self.snapshot),
                "-L",
                f"acceptfd:{activation.descriptor}",
                "--one-device",
                "SERIAL123",
                "server",
                "nodaemon",
            ],
        )
        self.assertEqual(child_environment["HOME"], str(self.root))
        self.assertEqual(
            child_environment["ADB_SERVER_SOCKET"], self.environment["ADB_SERVER_SOCKET"]
        )
        self.assertIs(receipt.phase, state.RuntimePhase.ADB_LISTENER_READY)
        self.assertEqual(activation.backlog, 128)
        with self.assertRaises(OSError) as closed:
            os.fstat(activation.descriptor)
        self.assertEqual(closed.exception.errno, errno.EBADF)
        self.assertNotIn("LD_PRELOAD", child_environment)

    def test_server_exec_durably_advances_receipt_before_fd_close_and_exec(
        self,
    ) -> None:
        server_environment = {**self.environment, "ADB_USB": "1", "ADB_EMU": "0"}
        state._write_owned_runtime_receipt(
            state._runtime_recovery_payload(self.load_capability())
        )
        identity = commands.ProcessIdentity(
            pid=os.getpid(),
            uid=os.geteuid(),
            started_at=111,
            started_subsecond=222,
            executable=pathlib.Path(sys.executable).resolve(),
        )
        order: list[str] = []

        def assert_advanced() -> None:
            receipt = state.load_owned_runtime_receipt()
            self.assertIsNotNone(receipt)
            self.assertTrue(receipt.adb_server_started)  # type: ignore[union-attr]
            self.assertEqual(receipt.adb_server_process_identity, identity.token)  # type: ignore[union-attr]
            order.append("close-lane")

        with (
            mock.patch.dict(os.environ, server_environment, clear=True),
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(commands, "process_snapshot", return_value=identity),
            mock.patch.object(
                state, "_arm_lane_lock_close_on_exec", side_effect=assert_advanced
            ),
            mock.patch.object(
                commands,
                "_close_nonstandard_descriptors",
                side_effect=lambda **_kwargs: order.append("close-all"),
            ),
            mock.patch.object(
                commands.os,
                "execve",
                side_effect=lambda *_args: (
                    order.append("exec"),
                    (_ for _ in ()).throw(RuntimeError("exec boundary")),
                )[1],
            ),
            self.assertRaisesRegex(RuntimeError, "exec boundary"),
        ):
            commands.exec_server(self.run_id)
        self.assertEqual(order, ["close-lane", "close-all", "exec"])

    def test_activation_failures_close_fd_and_keep_durable_recovery_state(self) -> None:
        payload = state._runtime_recovery_payload(self.load_capability())
        real_complete = state.complete_adb_listener_activation
        for boundary in ("bind", "listen", "ready-before", "ready-after", "exec"):
            with self.subTest(boundary=boundary):
                state._write_owned_runtime_receipt(payload)
                failure = OSError(f"activation {boundary}")

                def fail_after_ready(
                    receipt: state.OwnedRuntimeReceipt,
                ) -> state.OwnedRuntimeReceipt:
                    real_complete(receipt)
                    raise failure

                with contextlib.ExitStack() as stack:
                    stack.enter_context(
                        mock.patch.dict(
                            os.environ, {**self.environment, "ADB_USB": "1"}, clear=True
                        )
                    )
                    stack.enter_context(mock.patch.object(state, "validate_lane_lock_descriptor"))
                    stack.enter_context(mock.patch.object(state, "_arm_lane_lock_close_on_exec"))
                    stack.enter_context(
                        mock.patch.object(commands, "_close_nonstandard_descriptors")
                    )
                    execve = stack.enter_context(
                        mock.patch.object(commands.os, "execve", side_effect=failure)
                    )
                    if boundary in {"bind", "listen"}:
                        stack.enter_context(
                            mock.patch.object(socket.socket, boundary, side_effect=failure)
                        )
                    elif boundary == "ready-before":
                        stack.enter_context(
                            mock.patch.object(
                                state, "complete_adb_listener_activation", side_effect=failure
                            )
                        )
                    elif boundary == "ready-after":
                        stack.enter_context(
                            mock.patch.object(
                                state,
                                "complete_adb_listener_activation",
                                side_effect=fail_after_ready,
                            )
                        )
                    with self.assertRaises(commands.AndroidCommandError) as observed:
                        commands.exec_server(self.run_id)
                self.assertIs(observed.exception.__cause__, failure)
                receipt = state.load_owned_runtime_receipt()
                self.assertIsNotNone(receipt)
                activation = receipt.adb_listener_activation
                self.assertIsNotNone(activation)
                with self.assertRaises(OSError) as closed:
                    os.fstat(activation.descriptor)
                self.assertEqual(closed.exception.errno, errno.EBADF)
                self.assertIs(
                    receipt.phase,
                    state.RuntimePhase.ADB_LISTENER_READY
                    if boundary in {"ready-after", "exec"}
                    else state.RuntimePhase.ADB_CHILD_REGISTERED,
                )
                self.assertEqual(execve.call_count, int(boundary == "exec"))
                self.assertEqual(self.private_adb_socket.exists(), boundary != "bind")
                if self.private_adb_socket.exists():
                    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                        with self.assertRaises(ConnectionRefusedError):
                            client.connect(str(self.private_adb_socket))
                    self.private_adb_socket.unlink()
                state.owned_runtime_receipt_path().unlink()

    def test_activation_never_replaces_existing_endpoint(self) -> None:
        self.private_adb_socket.write_bytes(b"preexisting endpoint")
        state._write_owned_runtime_receipt(
            state._runtime_recovery_payload(self.load_capability())
        )
        with (
            mock.patch.dict(os.environ, {**self.environment, "ADB_USB": "1"}, clear=True),
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(state, "_arm_lane_lock_close_on_exec"),
            mock.patch.object(commands, "_close_nonstandard_descriptors"),
            mock.patch.object(commands.os, "execve") as execve,
            self.assertRaisesRegex(commands.AndroidCommandError, "already exists"),
        ):
            commands.exec_server(self.run_id)
        execve.assert_not_called()
        self.assertEqual(self.private_adb_socket.read_bytes(), b"preexisting endpoint")
        self.assertIs(
            state.load_owned_runtime_receipt().phase,
            state.RuntimePhase.ADB_CHILD_REGISTERED,
        )

    def test_activation_post_ready_replacement_never_execs_or_removes_replacement(self) -> None:
        real_complete = state.complete_adb_listener_activation
        for replacement_kind in ("receipt", "socket", "directory"):
            with self.subTest(replacement_kind=replacement_kind):
                self.create_capability()
                state._write_owned_runtime_receipt(
                    state._runtime_recovery_payload(self.load_capability())
                )
                preserved_receipt = None
                replacement_socket = None
                replacement_inode = None
                displaced = self.root / "displaced-private-directory"

                def replace_after_ready(
                    receipt: state.OwnedRuntimeReceipt,
                ) -> state.OwnedRuntimeReceipt:
                    nonlocal preserved_receipt, replacement_socket, replacement_inode
                    ready = real_complete(receipt)
                    if replacement_kind == "receipt":
                        state.begin_adb_seal(ready, ready.adb_listener_descriptor)
                        preserved_receipt = state.owned_runtime_receipt_path().read_bytes()
                    elif replacement_kind == "socket":
                        original_inode = self.private_adb_socket.stat().st_ino
                        self.private_adb_socket.unlink()
                        replacement_socket = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                        replacement_socket.bind(str(self.private_adb_socket))
                        self.private_adb_socket.chmod(0o600)
                        replacement_socket.listen(1)
                        replacement_inode = self.private_adb_socket.stat().st_ino
                        self.assertNotEqual(replacement_inode, original_inode)
                    else:
                        self.private_adb_directory.rename(displaced)
                        self.private_adb_directory.mkdir(mode=0o700)
                        self.private_adb_socket.write_bytes(b"replacement owner data")
                        replacement_inode = self.private_adb_directory.stat().st_ino
                    return ready

                try:
                    with (
                        mock.patch.dict(os.environ, {**self.environment, "ADB_USB": "1"}, clear=True),
                        mock.patch.object(state, "validate_lane_lock_descriptor"),
                        mock.patch.object(state, "_arm_lane_lock_close_on_exec"),
                        mock.patch.object(commands, "_close_nonstandard_descriptors"),
                        mock.patch.object(
                            state,
                            "complete_adb_listener_activation",
                            side_effect=replace_after_ready,
                        ),
                        mock.patch.object(commands.os, "execve") as execve,
                        self.assertRaisesRegex(
                            commands.AndroidCommandError,
                            "changed before exec|identity or mode changed",
                        ),
                    ):
                        commands.exec_server(self.run_id)
                    execve.assert_not_called()
                    receipt = state.load_owned_runtime_receipt()
                    with self.assertRaises(OSError) as closed:
                        os.fstat(receipt.adb_listener_activation.descriptor)
                    self.assertEqual(closed.exception.errno, errno.EBADF)
                    if replacement_kind == "receipt":
                        self.assertEqual(
                            state.owned_runtime_receipt_path().read_bytes(), preserved_receipt
                        )
                        self.assertIs(receipt.phase, state.RuntimePhase.ADB_SEALING)
                    elif replacement_kind == "socket":
                        self.assertEqual(self.private_adb_socket.stat().st_ino, replacement_inode)
                    else:
                        self.assertEqual(
                            self.private_adb_directory.stat().st_ino, replacement_inode
                        )
                        self.assertEqual(
                            self.private_adb_socket.read_bytes(), b"replacement owner data"
                        )
                finally:
                    if replacement_socket is not None:
                        replacement_socket.close()
                    self.private_adb_socket.unlink(missing_ok=True)
                    state.owned_runtime_receipt_path().unlink(missing_ok=True)
                    if displaced.exists():
                        (displaced / "adb.sock").unlink()
                        displaced.rmdir()

    def test_linux_and_schema_five_server_exec_keep_direct_listener(self) -> None:
        for profile, version in (("linux-account", 6), ("macos-account", 5)):
            with (
                self.subTest(profile=profile, version=version),
                mock.patch.object(state, "ADB_PROFILE_PATHS", {profile: self.adb}),
            ):
                self.create_capability(adb_profile=profile)
                payload = state._runtime_recovery_payload(self.load_capability())
                if version == 5:
                    payload["schema_version"] = 5
                    del payload["adb_listener_activation"]
                state._write_owned_runtime_receipt(payload)
                with (
                    mock.patch.dict(os.environ, {**self.environment, "ADB_USB": "1"}, clear=True),
                    mock.patch.object(state, "validate_lane_lock_descriptor"),
                    mock.patch.object(state, "_arm_lane_lock_close_on_exec"),
                    mock.patch.object(commands, "_close_nonstandard_descriptors"),
                    mock.patch.object(commands.socket, "socket") as create_socket,
                    mock.patch.object(
                        commands.os, "execve", side_effect=RuntimeError("exec boundary")
                    ) as execve,
                    self.assertRaisesRegex(RuntimeError, "exec boundary"),
                ):
                    commands.exec_server(self.run_id)
                create_socket.assert_not_called()
                self.assertEqual(
                    execve.call_args.args[1][1:3], ["-L", self.environment["ADB_SERVER_SOCKET"]]
                )
                receipt = state.load_owned_runtime_receipt()
                self.assertEqual(receipt.schema_version, version)
                self.assertIsNone(receipt.adb_listener_activation)
                state.owned_runtime_receipt_path().unlink()

    def test_activated_listener_uses_existing_bound_darwin_parser(self) -> None:
        receipt, process = self.start_physical_adb_server_receipt()
        registration = state.AdbListenerActivation(7)
        payload = state._runtime_receipt_payload(receipt)
        payload["adb_listener_activation"] = {
            "kind": "inherited_unix", "descriptor": 7, "backlog": 128
        }
        with mock.patch.object(state, "validate_lane_lock_descriptor"):
            intended = state._replace_owned_runtime_receipt(receipt, payload)
            ready = state.complete_adb_listener_activation(intended)
        endpoint = self.load_capability().socket_path
        raw = f"p{process.pid}\nu{process.uid}\nf6\nn{endpoint}\nf7\nn{endpoint}\n".encode()
        with mock.patch.object(commands, "capture_stdout", return_value=BoundedResult(0, raw)):
            observed = commands._capture_recovery_adb_listener(self.load_capability(), ready)
        self.assertEqual(observed.listener_descriptor, registration.descriptor)
        self.assertEqual(tuple(item.descriptor for item in observed.descriptors), (6, 7))
        with (
            mock.patch.object(
                commands,
                "capture_stdout",
                return_value=BoundedResult(0, raw.replace(b"f7\n", b"f8\n")),
            ),
            self.assertRaisesRegex(commands.AndroidCommandError, "bound listening descriptor"),
        ):
            commands._capture_recovery_adb_listener(self.load_capability(), ready)

    def test_client_wait_rebinds_exact_concurrent_activation_ready_receipt(self) -> None:
        receipt, process = self.start_physical_adb_server_receipt()
        payload = state._runtime_receipt_payload(receipt)
        payload["adb_listener_activation"] = {
            "kind": "inherited_unix", "descriptor": 7, "backlog": 128
        }
        with mock.patch.object(state, "validate_lane_lock_descriptor"):
            intended = state._replace_owned_runtime_receipt(receipt, payload)
        capability = self.load_capability()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
            listener.bind(capability.socket_path)
            listener.listen(128)
            raw = (
                f"p{process.pid}\nu{process.uid}\nf6\nn{capability.socket_path}\n"
                f"f7\nn{capability.socket_path}\n"
            ).encode()
            initial = commands.dataclasses.replace(
                process, executable=intended.adb_server_initial_executable
            )
            native = commands.dataclasses.replace(process, executable=self.snapshot)
            identities = iter((initial, native))
            current = initial

            def identity(_pid: int) -> commands.ProcessIdentity:
                nonlocal current
                current = next(identities, current)
                return current

            def finish_activation(_seconds: float) -> None:
                state.complete_adb_listener_activation(intended)

            with (
                mock.patch.object(state, "validate_lane_lock_descriptor"),
                mock.patch.object(commands, "process_snapshot", side_effect=identity),
                mock.patch.object(commands.time, "sleep", side_effect=finish_activation) as wait,
                mock.patch.object(commands, "capture_stdout", return_value=BoundedResult(0, raw)),
            ):
                commands._validate_owned_adb_server_for_client(capability)
            wait.assert_called_once()
        sealed = state.load_owned_runtime_receipt()
        self.assertIs(sealed.phase, state.RuntimePhase.ADB_SEALED)
        self.assertEqual(sealed.adb_listener_descriptor, 7)
        self.assertEqual(stat.S_IMODE(self.private_adb_directory.stat().st_mode), 0o500)
        self.private_adb_directory.chmod(0o700)

    def fork_server_exec(self, *, pause_at: str | None = None) -> tuple[int, int]:
        """Run the real exec path with a private fixture lock and optional crash barrier."""
        read_fd, write_fd = os.pipe()
        pid = os.fork()
        if pid:
            os.close(write_fd)
            return pid, read_fd
        try:
            os.close(read_fd)
            os.dup2(write_fd, 1)
            if write_fd != 1:
                os.close(write_fd)
            lane = os.open(os.devnull, os.O_RDONLY)
            os.dup2(lane, state.LANE_LOCK_FD, inheritable=False)
            if lane != state.LANE_LOCK_FD:
                os.close(lane)

            def barrier() -> None:
                os.write(1, f"BARRIER {pause_at}\n".encode())
                while True:
                    signal.pause()

            real_complete = state.complete_adb_listener_activation

            def complete(
                receipt: state.OwnedRuntimeReceipt,
            ) -> state.OwnedRuntimeReceipt:
                if pause_at == "listening":
                    barrier()
                ready = real_complete(receipt)
                if pause_at == "ready":
                    barrier()
                return ready

            with contextlib.ExitStack() as stack:
                stack.enter_context(
                    mock.patch.dict(
                        os.environ, {**self.environment, "ADB_USB": "1"}, clear=True
                    )
                )
                stack.enter_context(mock.patch.object(state, "validate_lane_lock_descriptor"))
                stack.enter_context(mock.patch.object(state, "_arm_lane_lock_close_on_exec"))
                if pause_at in {"intent", "bound"}:
                    operation = "bind" if pause_at == "intent" else "listen"
                    stack.enter_context(
                        mock.patch.object(
                            socket.socket, operation, side_effect=lambda *_args: barrier()
                        )
                    )
                elif pause_at is not None:
                    stack.enter_context(
                        mock.patch.object(
                            state, "complete_adb_listener_activation", side_effect=complete
                        )
                    )
                commands.exec_server(self.run_id)
        except BaseException as error:
            os.write(1, f"CHILD_ERROR {type(error).__name__}: {error}\n".encode())
        os._exit(1)

    def test_sigkill_activation_windows_recover_offline_and_idempotently(self) -> None:
        for boundary in ("intent", "bound", "listening", "ready"):
            with self.subTest(boundary=boundary):
                self.create_capability()
                state._write_owned_runtime_receipt(
                    state._runtime_recovery_payload(self.load_capability())
                )
                pid, read_fd = self.fork_server_exec(pause_at=boundary)
                reaped = False
                try:
                    readable, _, _ = select.select([read_fd], [], [], 10)
                    self.assertEqual(readable, [read_fd])
                    self.assertEqual(os.read(read_fd, 4096), f"BARRIER {boundary}\n".encode())
                    receipt = state.load_owned_runtime_receipt()
                    self.assertEqual(receipt.adb_server_pid, pid)
                    self.assertIs(
                        receipt.phase,
                        state.RuntimePhase.ADB_LISTENER_READY
                        if boundary == "ready"
                        else state.RuntimePhase.ADB_CHILD_REGISTERED,
                    )
                    self.assertEqual(self.private_adb_socket.exists(), boundary != "intent")
                    os.kill(pid, signal.SIGKILL)
                    waited, status = os.waitpid(pid, 0)
                    reaped = True
                    self.assertEqual(waited, pid)
                    self.assertEqual(os.waitstatus_to_exitcode(status), -signal.SIGKILL)
                    self.assertTrue(state.owned_runtime_receipt_path().is_file())
                    with (
                        mock.patch.object(state, "validate_lane_lock_descriptor"),
                        mock.patch.object(
                            commands,
                            "run",
                            side_effect=AssertionError("ADB command during offline recovery"),
                        ) as run,
                        mock.patch.object(
                            commands,
                            "probe_adb_loopback_absence",
                            side_effect=AssertionError("shared endpoint probe"),
                        ) as probe,
                    ):
                        self.assertEqual(commands.recover_owned_runtime(), "stale-retired")
                        self.assertEqual(commands.recover_owned_runtime(), "none")
                    run.assert_not_called()
                    probe.assert_not_called()
                    self.assertFalse(state.owned_runtime_receipt_path().exists())
                    self.assertFalse(self.private_adb_directory.exists())
                    self.assertFalse(self.layout.capability.exists())
                    self.assertFalse(self.snapshot.exists())
                finally:
                    os.close(read_fd)
                    if not reaped:
                        os.kill(pid, signal.SIGKILL)
                        os.waitpid(pid, 0)

    def test_private_listener_survives_real_exec_and_all_references_close_on_exit(self) -> None:
        self.adb.write_text(
            f"#!{sys.executable}\n"
            "import errno, fcntl, os, socket, sys\n"
            "assert sys.argv[1] == '-L' and sys.argv[2].startswith('acceptfd:')\n"
            "fd = int(sys.argv[2].split(':')[1])\n"
            "assert not (fcntl.fcntl(fd, fcntl.F_GETFD) & fcntl.FD_CLOEXEC)\n"
            "try:\n"
            " os.fstat(9)\n"
            "except OSError as error:\n"
            " assert error.errno == errno.EBADF\n"
            "else:\n"
            " raise AssertionError('lane lock crossed exec')\n"
            "with socket.socket(fileno=fcntl.fcntl(fd, fcntl.F_DUPFD_CLOEXEC, 0)) as listener:\n"
            " listener.settimeout(5)\n"
            " print('INHERITED_READY', flush=True)\n"
            " connection, _ = listener.accept()\n"
            " with connection:\n"
            "  assert connection.recv(5) == b'probe'\n"
            "  connection.sendall(b'OK')\n",
            encoding="utf-8",
        )
        self.create_capability()
        state._write_owned_runtime_receipt(
            state._runtime_recovery_payload(self.load_capability())
        )
        pid, read_fd = self.fork_server_exec()
        reaped = False
        try:
            readable, _, _ = select.select([read_fd], [], [], 10)
            self.assertEqual(readable, [read_fd], "child never reached inherited listener")
            self.assertEqual(os.read(read_fd, 4096), b"INHERITED_READY\n")
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                client.settimeout(5)
                client.connect(str(self.private_adb_socket))
                client.sendall(b"probe")
                self.assertEqual(client.recv(2), b"OK")
            readable, _, _ = select.select([read_fd], [], [], 10)
            self.assertEqual(readable, [read_fd])
            self.assertEqual(os.read(read_fd, 4096), b"")
            waited, status = os.waitpid(pid, 0)
            reaped = True
            self.assertEqual(waited, pid)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)
            receipt = state.load_owned_runtime_receipt()
            self.assertEqual(receipt.adb_server_pid, pid)
            self.assertIs(receipt.phase, state.RuntimePhase.ADB_LISTENER_READY)
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
                with self.assertRaises(ConnectionRefusedError):
                    client.connect(str(self.private_adb_socket))
            commands.finalize_owned_adb_stop(self.load_capability(), receipt)
            self.assertFalse(self.private_adb_directory.exists())
        finally:
            os.close(read_fd)
            if not reaped:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)

    def test_startup_handshake_waits_for_exact_concurrent_receipt_advance(self) -> None:
        capability = self.load_capability()
        state._write_owned_runtime_receipt(state._runtime_recovery_payload(capability))
        pending = state.load_owned_runtime_receipt()
        self.assertIsNotNone(pending)
        identity = commands.ProcessIdentity(
            pid=424242,
            uid=os.geteuid(),
            started_at=888888,
            started_subsecond=444,
            executable=pathlib.Path(sys.executable).resolve(),
        )
        executable_metadata = identity.executable.stat()
        snapshot_metadata = self.snapshot.stat()
        release_advance = threading.Event()
        advance_complete = threading.Event()
        worker_error: list[BaseException] = []

        def advance_receipt() -> None:
            try:
                if not release_advance.wait(timeout=2):
                    raise AssertionError("receipt advance was never released")
                with (
                    mock.patch.object(state, "validate_lane_lock_descriptor"),
                    mock.patch.object(state.os, "getpid", return_value=identity.pid),
                ):
                    state.register_adb_child(
                        pending,  # type: ignore[arg-type]
                        state.AdbChildRegistration(
                            process=identity,
                            initial_executable_device=executable_metadata.st_dev,
                            initial_executable_inode=executable_metadata.st_ino,
                            adb_snapshot_device=snapshot_metadata.st_dev,
                            adb_snapshot_inode=snapshot_metadata.st_ino,
                        ),
                    )
            except BaseException as exc:
                worker_error.append(exc)
            finally:
                advance_complete.set()

        worker = threading.Thread(target=advance_receipt)
        worker.start()

        def release_during_wait(_seconds: float) -> None:
            release_advance.set()
            self.assertTrue(
                advance_complete.wait(timeout=2),
                "concurrent receipt advance did not complete",
            )

        try:
            with (
                mock.patch.object(state, "validate_lane_lock_descriptor"),
                mock.patch.object(commands, "process_snapshot", return_value=identity),
                mock.patch.object(
                    commands.time, "sleep", side_effect=release_during_wait
                ),
            ):
                observed_token = commands.wait_owned_adb_server_start(
                    run_id=self.run_id,
                    timeout_seconds=5,
                )
        finally:
            release_advance.set()
            worker.join(timeout=2)
        self.assertFalse(worker.is_alive())
        self.assertEqual(worker_error, [])
        self.assertEqual(observed_token, identity.token)

    def test_startup_handshake_timeout_preserves_pending_state(self) -> None:
        state._write_owned_runtime_receipt(
            state._runtime_recovery_payload(self.load_capability())
        )
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands.time, "monotonic", side_effect=[0.0, 6.0]
            ),
            mock.patch.object(commands, "_same_receipt_adb_server_process") as inspect,
            mock.patch.object(commands.time, "sleep") as sleep,
            self.assertRaisesRegex(
                (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                "did not advance",
            ),
        ):
            commands.wait_owned_adb_server_start(
                run_id=self.run_id,
                timeout_seconds=5,
            )
        inspect.assert_not_called()
        sleep.assert_not_called()
        receipt = state.load_owned_runtime_receipt()
        self.assertIsNotNone(receipt)
        self.assertFalse(receipt.adb_server_started)  # type: ignore[union-attr]
        self.assertTrue(self.state.exists())
        self.assertTrue(self.snapshot.exists())

    def test_startup_handshake_rejects_receipt_host_before_process_inspection(
        self,
    ) -> None:
        receipt, _identity = self.start_physical_adb_server_receipt()
        payload = state._runtime_receipt_payload(receipt)
        payload["host_identity"] = receipt.host_identity + "-other"
        state._replace_owned_runtime_receipt(receipt, payload)
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands, "_same_receipt_adb_server_process"
            ) as inspect,
            self.assertRaisesRegex(commands.AndroidCommandError, "different host"),
        ):
            commands.wait_owned_adb_server_start(
                run_id=self.run_id,
                timeout_seconds=5,
            )
        inspect.assert_not_called()

    def test_startup_handshake_rejects_confirmation_after_deadline(self) -> None:
        receipt, identity = self.start_physical_adb_server_receipt()
        context = commands.RecoveryContext(
            layout=self.layout,
            capability=self.load_capability(),
            launcher=None,
            backend=None,
            current_boot=True,
        )
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands, "_validate_recovery_receipt", return_value=context
            ),
            mock.patch.object(
                commands,
                "_same_receipt_adb_server_process",
                side_effect=[identity, identity],
            ),
            mock.patch.object(commands, "_validate_receipt_adb_server_executable"),
            mock.patch.object(commands.time, "monotonic", side_effect=[0.0, 5.1]),
            self.assertRaisesRegex(commands.AndroidCommandError, "after the deadline"),
        ):
            commands.wait_owned_adb_server_start(
                run_id=receipt.run_id,
                timeout_seconds=5,
            )

    def test_emulator_backend_wait_uses_only_the_registered_receipt_identity(
        self,
    ) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        capability = self.load_capability()
        context = commands.RecoveryContext(
            layout=self.layout,
            capability=capability,
            launcher=receipt.launcher_path,
            backend=receipt.backend_path,
            current_boot=True,
        )
        controller = commands.ProcessIdentity(
            pid=os.getpid(),
            uid=os.geteuid(),
            started_at=1,
            started_subsecond=1,
            executable=pathlib.Path(sys.executable).resolve(),
        )

        def at(executable: pathlib.Path) -> commands.ProcessIdentity:
            return commands.ProcessIdentity(
                pid=receipt.pid,  # type: ignore[arg-type]
                uid=receipt.uid,
                started_at=receipt.started_at,  # type: ignore[arg-type]
                started_subsecond=receipt.started_subsecond,  # type: ignore[arg-type]
                executable=executable,
            )

        observed = (
            at(controller.executable),
            at(receipt.launcher_path),  # type: ignore[arg-type]
            at(receipt.backend_path),  # type: ignore[arg-type]
            at(receipt.backend_path),  # type: ignore[arg-type]
        )
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(commands, "process_snapshot", return_value=controller),
            mock.patch.object(
                commands, "_validate_recovery_receipt", return_value=context
            ),
            mock.patch.object(
                commands, "_same_receipt_process", side_effect=observed
            ),
            mock.patch.object(commands.time, "monotonic", return_value=0.0),
            mock.patch.object(commands.time, "sleep") as sleep,
        ):
            token = commands.wait_owned_emulator_backend(
                run_id=self.run_id,
                timeout_seconds=5,
            )
        self.assertEqual(token, observed[-1].token)
        self.assertEqual(sleep.call_args_list, [mock.call(0.05), mock.call(0.05)])

        changed = commands.ProcessIdentity(
            pid=receipt.pid,  # type: ignore[arg-type]
            uid=receipt.uid,
            started_at=receipt.started_at + 1,  # type: ignore[operator]
            started_subsecond=receipt.started_subsecond,  # type: ignore[arg-type]
            executable=receipt.backend_path,  # type: ignore[arg-type]
        )
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(commands, "process_snapshot", return_value=controller),
            mock.patch.object(
                commands, "_validate_recovery_receipt", return_value=context
            ),
            mock.patch.object(
                commands,
                "_same_receipt_process",
                side_effect=[observed[-1], changed],
            ),
            self.assertRaisesRegex(
                commands.AndroidCommandError,
                "identity changed at the backend transition",
            ),
        ):
            commands.wait_owned_emulator_backend(
                run_id=self.run_id,
                timeout_seconds=5,
            )

        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(commands, "process_snapshot", return_value=controller),
            mock.patch.object(
                commands, "_validate_recovery_receipt", return_value=context
            ),
            mock.patch.object(
                commands,
                "_same_receipt_process",
                side_effect=[observed[-1], observed[-1]],
            ),
            mock.patch.object(commands.time, "monotonic", side_effect=[0.0, 5.1]),
            self.assertRaisesRegex(commands.AndroidCommandError, "after the deadline"),
        ):
            commands.wait_owned_emulator_backend(
                run_id=self.run_id,
                timeout_seconds=5,
            )

    def test_sealed_socket_directory_allows_connect_but_blocks_replacement(
        self,
    ) -> None:
        directory = pathlib.Path(tempfile.mkdtemp(prefix="qs-", dir="/tmp"))
        directory.chmod(0o700)
        endpoint_path = directory / "server.sock"
        replacement_path = directory / "replacement.sock"

        def cleanup_directory() -> None:
            directory.chmod(0o700)
            endpoint_path.unlink(missing_ok=True)
            replacement_path.unlink(missing_ok=True)
            directory.rmdir()

        self.addCleanup(cleanup_directory)
        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        replacement = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(server.close)
        self.addCleanup(client.close)
        self.addCleanup(replacement.close)
        server.bind(str(endpoint_path))
        server.listen(1)
        directory.chmod(0o500)
        client.connect(str(endpoint_path))
        accepted, _address = server.accept()
        accepted.close()
        with self.assertRaises(PermissionError):
            replacement.bind(str(replacement_path))
        with self.assertRaises(PermissionError):
            endpoint_path.unlink()

    def test_close_nonstandard_descriptors_closes_inheritable_child_fd(self) -> None:
        script = (
            "import errno, os, sys\n"
            "import android_bounded_command as commands\n"
            "fd=os.open(sys.argv[1], os.O_RDONLY)\n"
            "os.set_inheritable(fd, True)\n"
            "commands._close_nonstandard_descriptors()\n"
            "try:\n"
            " os.fstat(fd)\n"
            "except OSError as exc:\n"
            " assert exc.errno == errno.EBADF\n"
            "else:\n"
            " raise AssertionError('descriptor remained open')\n"
            "assert all(os.fstat(value) for value in (0, 1, 2))\n"
        )
        result = subprocess.run(
            [sys.executable, "-B", "-c", script, str(self.adb)],
            cwd=self.root,
            env={"PYTHONPATH": str(pathlib.Path(commands.__file__).parent)},
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8"))

    def test_sdk_directory_replacement_executes_only_the_run_snapshot(self) -> None:
        sdk = self.root / "sdk"
        source_adb = sdk / "platform-tools/adb"
        source_adb.parent.mkdir(parents=True, mode=0o700)
        original_marker = self.root / "original-adb-ran"
        replacement_marker = self.root / "replacement-adb-ran"
        source_adb.write_text(
            f"#!/bin/sh\nprintf original > {shlex.quote(str(original_marker))}\n",
            encoding="utf-8",
        )
        source_adb.chmod(0o700)
        with mock.patch.object(
            state,
            "ADB_PROFILE_PATHS",
            {"macos-account": source_adb},
        ):
            self.create_capability()
            sdk.rename(self.root / "sdk-owned-by-source")
            source_adb.parent.mkdir(parents=True, mode=0o700)
            source_adb.write_text(
                "#!/bin/sh\n"
                f"printf replacement > {shlex.quote(str(replacement_marker))}\n",
                encoding="utf-8",
            )
            source_adb.chmod(0o700)
            result = self.invoke(commands.AndroidOperation.DEVICE_STATE)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(original_marker.read_text(encoding="ascii"), "original")
        self.assertFalse(replacement_marker.exists())

    def test_changed_adb_snapshot_is_rejected_before_operation_start(self) -> None:
        self.snapshot.chmod(0o700)
        self.snapshot.write_bytes(b"replaced snapshot")
        self.snapshot.chmod(0o500)
        with (
            mock.patch.object(commands, "run") as run,
            self.assertRaisesRegex(
                (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                "snapshot changed",
            ),
        ):
            self.invoke(commands.AndroidOperation.DEVICE_STATE)
        run.assert_not_called()

    def test_snapshot_mode_link_and_symlink_replacements_are_rejected(self) -> None:
        cases = ("mode", "hardlink", "symlink")
        for case in cases:
            with self.subTest(case=case):
                self.create_capability()
                if case == "mode":
                    self.snapshot.chmod(0o700)
                elif case == "hardlink":
                    os.link(self.snapshot, self.work / "snapshot-link")
                else:
                    replacement = self.work / "snapshot-replacement"
                    replacement.write_bytes(self.snapshot.read_bytes())
                    replacement.chmod(0o500)
                    self.snapshot.unlink()
                    self.snapshot.symlink_to(replacement)
                with (
                    mock.patch.object(commands, "run") as run,
                    self.assertRaises(commands.EvidenceIOError),
                ):
                    self.invoke(commands.AndroidOperation.DEVICE_STATE)
                run.assert_not_called()
                (self.work / "snapshot-link").unlink(missing_ok=True)
                (self.work / "snapshot-replacement").unlink(missing_ok=True)

    def test_capability_adb_path_action_returns_only_the_validated_snapshot(
        self,
    ) -> None:
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(
                commands.main(["capability-adb-path", "--run-id", self.layout.run_id]),
                0,
            )
        self.assertEqual(output.getvalue().strip(), str(self.snapshot))

    def _invoke_installed_apk_observation(
        self,
        *,
        path_results: list[BoundedResult],
        copied_bytes: bytes | None = None,
        pull_result: BoundedResult = BoundedResult(0),
        timeout_seconds: int = 30,
        transport_state: commands.ExpectedTransportState = commands.ExpectedTransportState.DEVICE,
    ) -> tuple[BoundedResult, mock.Mock, mock.Mock]:
        path_capture = mock.Mock(side_effect=path_results)

        def write_fixture(argv: tuple[str, ...], **arguments: object) -> BoundedResult:
            self.assertEqual(arguments["output_name"], commands.INSTALLED_APK_COPY_LEAF)
            self.assertEqual(arguments["maximum_bytes"], self.apk.stat().st_size)
            self.assertEqual(argv[-3:], ("exec-out", "cat", "/data/app/run/base.apk"))
            if pull_result.returncode == 0 and copied_bytes is not None:
                output = self.work / commands.INSTALLED_APK_COPY_LEAF
                output.write_bytes(copied_bytes)
                output.chmod(0o600)
            return pull_result

        write = mock.Mock(side_effect=write_fixture)
        with (
            mock.patch.object(commands, "capture_stdout", path_capture),
            mock.patch.object(commands, "write_stdout_at", write),
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
            mock.patch.object(commands, "_observe_expected_transport", return_value=transport_state),
        ):
            result = commands.invoke_operation(
                commands.AndroidOperation.OBSERVE_INSTALLED_APK,
                run_id=self.layout.run_id,
                timeout_seconds=timeout_seconds,
            )
        return result, path_capture, write

    def test_installed_apk_observation_keeps_only_exact_path_stable_bytes(self) -> None:
        path = b"package:/data/app/run/base.apk\n"
        result, capture, write = self._invoke_installed_apk_observation(
            path_results=[BoundedResult(0, path), BoundedResult(0, path)],
            copied_bytes=self.apk.read_bytes(),
        )
        path_sha256 = hashlib.sha256(b"/data/app/run/base.apk").hexdigest()
        self.assertEqual(result, BoundedResult(0, f"exact:{path_sha256}\n".encode()))
        self.assertEqual(capture.call_count, 2)
        write.assert_called_once()
        copy = self.work / commands.INSTALLED_APK_COPY_LEAF
        self.assertEqual(copy.read_bytes(), self.apk.read_bytes())
        self.assertEqual(stat.S_IMODE(copy.stat().st_mode), 0o600)

    def test_installed_apk_observation_retries_mismatch_without_copy(self) -> None:
        path = b"package:/data/app/run/base.apk\n"
        result, _capture, _write = self._invoke_installed_apk_observation(
            path_results=[BoundedResult(0, path), BoundedResult(0, path)],
            copied_bytes=self.apk.read_bytes()[:-1],
        )
        self.assertEqual(result, BoundedResult(0, b"retryable:bytes-mismatch\n"))
        self.assertFalse((self.work / commands.INSTALLED_APK_COPY_LEAF).exists())

    def test_installed_apk_copy_mismatch_precedes_later_unavailable_path(self) -> None:
        path = b"package:/data/app/run/base.apk\n"
        original = self.apk.read_bytes()
        for copied in (b"", original[:-1], bytes(value ^ 1 for value in original)):
            with self.subTest(copied_size=len(copied)):
                result, capture, write = self._invoke_installed_apk_observation(
                    path_results=[BoundedResult(0, path), BoundedResult(1, b"device offline\n")],
                    copied_bytes=copied,
                )
                self.assertEqual(result, BoundedResult(0, b"retryable:bytes-mismatch\n"))
                capture.assert_called_once()
                write.assert_called_once()
                self.assertFalse((self.work / commands.INSTALLED_APK_COPY_LEAF).exists())

    def test_installed_apk_rechecks_copy_after_the_final_path_observation(self) -> None:
        path = b"package:/data/app/run/base.apk\n"
        original = self.apk.read_bytes()
        capture_count = 0

        def capture(*_args, **_kwargs):
            nonlocal capture_count
            capture_count += 1
            if capture_count == 2:
                (self.work / commands.INSTALLED_APK_COPY_LEAF).write_bytes(bytes(value ^ 1 for value in original))
            return BoundedResult(0, path)

        def write(*_args, **_kwargs):
            output = self.work / commands.INSTALLED_APK_COPY_LEAF
            output.write_bytes(original)
            output.chmod(0o600)
            return BoundedResult(0)

        with (
            mock.patch.object(commands, "capture_stdout", side_effect=capture),
            mock.patch.object(commands, "write_stdout_at", side_effect=write),
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
        ):
            result = commands.invoke_operation(
                commands.AndroidOperation.OBSERVE_INSTALLED_APK,
                run_id=self.layout.run_id,
                timeout_seconds=30,
            )
        self.assertEqual(capture_count, 2)
        self.assertEqual(result, BoundedResult(0, b"retryable:bytes-mismatch\n"))
        self.assertFalse((self.work / commands.INSTALLED_APK_COPY_LEAF).exists())

    def test_installed_apk_copy_mismatch_diagnostic_excludes_physical_device_data(self) -> None:
        for kind, serial in (("emulator", "emulator-5584"), ("physical", "SERIAL123")):
            self.create_capability(device_kind=kind, expected_serial=serial)
            errors = io.StringIO()
            with contextlib.redirect_stderr(errors):
                result, capture, _write = self._invoke_installed_apk_observation(
                    path_results=[BoundedResult(0, b"package:/data/app/run/base.apk\n")],
                    copied_bytes=b"",
                )
            self.assertEqual(result, BoundedResult(0, b"retryable:bytes-mismatch\n"))
            capture.assert_called_once()
            if kind == "physical":
                self.assertEqual(errors.getvalue(), "")
            else:
                self.assertEqual(json.loads(errors.getvalue()), {
                    "operation": "installed-apk-copy", "failure": "bytes-mismatch",
                    "observed_bytes": 0, "observed_sha256": hashlib.sha256(b"").hexdigest(),
                    "expected_bytes": self.apk.stat().st_size,
                    "expected_sha256": hashlib.sha256(self.apk.read_bytes()).hexdigest(),
                })

    def test_installed_apk_observation_retries_path_change_without_copy(self) -> None:
        result, _capture, _write = self._invoke_installed_apk_observation(
            path_results=[
                BoundedResult(0, b"package:/data/app/run/base.apk\n"),
                BoundedResult(0, b"package:/data/app/replaced/base.apk\n"),
            ],
            copied_bytes=self.apk.read_bytes(),
        )
        self.assertEqual(result, BoundedResult(0, b"retryable:path-changed\n"))
        self.assertFalse((self.work / commands.INSTALLED_APK_COPY_LEAF).exists())

    def test_installed_apk_observation_retries_nonzero_path_or_pull(self) -> None:
        result, capture, write = self._invoke_installed_apk_observation(
            path_results=[BoundedResult(1, b"package service unavailable\n")]
        )
        self.assertEqual(result, BoundedResult(0, b"retryable:package-unavailable\n"))
        capture.assert_called_once()
        write.assert_not_called()

        path = b"package:/data/app/run/base.apk\n"
        result, capture, write = self._invoke_installed_apk_observation(
            path_results=[BoundedResult(0, path)],
            pull_result=BoundedResult(1),
        )
        self.assertEqual(result, BoundedResult(0, b"retryable:pull-failed\n"))
        capture.assert_called_once()
        write.assert_called_once()
        self.assertFalse((self.work / commands.INSTALLED_APK_COPY_LEAF).exists())

    def test_installed_apk_retry_distinguishes_proven_transport_absence_from_other_failures(self) -> None:
        for kind, serial in (("emulator", "emulator-5584"), ("physical", "SERIAL123")):
            self.create_capability(device_kind=kind, expected_serial=serial)
            for state in commands.ExpectedTransportState:
                with self.subTest(kind=kind, state=state):
                    result, capture, write = self._invoke_installed_apk_observation(
                        path_results=[BoundedResult(1, b"path command failed\n")],
                        transport_state=state)
                    absent_emulator = kind == "emulator" and state is commands.ExpectedTransportState.ABSENT
                    expected = b"transport-absent" if absent_emulator else b"package-unavailable"
                    self.assertEqual(result, BoundedResult(0, b"retryable:" + expected + b"\n"))
                    capture.assert_called_once()
                    write.assert_not_called()

    def test_installed_apk_path_failure_records_bounded_emulator_reply_per_stage(self) -> None:
        self.create_capability(device_kind="emulator", expected_serial="emulator-5584")
        path = b"package:/data/app/run/base.apk\n"
        reply = b"\x1b[31mpackage service unavailable\xff\n::error::guest text\n"
        for stage in ("before-copy", "after-copy"):
            responses = [BoundedResult(7, reply)]
            if stage == "after-copy":
                responses.insert(0, BoundedResult(0, path))
            error_log = io.StringIO()
            with self.subTest(stage=stage):
                with contextlib.redirect_stderr(error_log):
                    result, capture, write = self._invoke_installed_apk_observation(
                        path_results=responses, copied_bytes=self.apk.read_bytes(),
                    )
                self.assertEqual(result, BoundedResult(0, b"retryable:package-unavailable\n"))
                self.assertEqual(len(error_log.getvalue().splitlines()), 1)
                self.assertNotIn("\x1b", error_log.getvalue())
                self.assertEqual(json.loads(error_log.getvalue()), {
                    "operation": "installed-apk-path", "stage": stage,
                    "failure": "unavailable", "returncode": 7,
                    "output_bytes": len(reply),
                    "output_sha256": hashlib.sha256(reply).hexdigest(),
                    "output": reply.decode("utf-8", errors="backslashreplace"),
                })
                for call in capture.call_args_list:
                    self.assertEqual(call.kwargs["maximum_bytes"], 65536)
                    self.assertEqual(call.kwargs["stderr"], subprocess.STDOUT)
                self.assertEqual(write.call_count, int(stage == "after-copy"))
                self.assertFalse((self.work / commands.INSTALLED_APK_COPY_LEAF).exists())

    def test_installed_apk_path_diagnostic_keeps_physical_reply_private(self) -> None:
        self.create_capability(device_kind="physical", expected_serial="SERIAL123")
        reply = b"device SERIAL123 package service unavailable\n"
        error_log = io.StringIO()
        with contextlib.redirect_stderr(error_log):
            result, _capture, write = self._invoke_installed_apk_observation(
                path_results=[BoundedResult(1, reply)],
            )
        self.assertEqual(result, BoundedResult(0, b"retryable:package-unavailable\n"))
        self.assertEqual(json.loads(error_log.getvalue()), {
            "operation": "installed-apk-path", "stage": "before-copy",
            "failure": "unavailable", "returncode": 1,
            "output_bytes": len(reply),
            "output_sha256": hashlib.sha256(reply).hexdigest(),
        })
        self.assertNotIn("SERIAL123", error_log.getvalue())
        self.assertNotIn("package service unavailable", error_log.getvalue())
        write.assert_not_called()

    def test_installed_apk_observation_retries_only_bounded_timeouts(self) -> None:
        error_log = io.StringIO()
        with (
            contextlib.redirect_stderr(error_log),
            mock.patch.object(
                commands,
                "capture_stdout",
                side_effect=commands.BoundedProcessError("timeout", "pm path timed out"),
            ),
            mock.patch.object(commands, "write_stdout_at") as write,
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
        ):
            result = commands.invoke_operation(
                commands.AndroidOperation.OBSERVE_INSTALLED_APK,
                run_id=self.layout.run_id,
                timeout_seconds=30,
            )
        self.assertEqual(result, BoundedResult(0, b"retryable:package-unavailable\n"))
        self.assertEqual(json.loads(error_log.getvalue()), {
            "operation": "installed-apk-path", "stage": "before-copy",
            "failure": "timeout",
        })
        write.assert_not_called()

        path = b"package:/data/app/run/base.apk\n"
        with (
            mock.patch.object(
                commands, "capture_stdout", return_value=BoundedResult(0, path)
            ),
            mock.patch.object(
                commands,
                "write_stdout_at",
                side_effect=commands.BoundedProcessError("timeout", "pull timed out"),
            ),
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
        ):
            result = commands.invoke_operation(
                commands.AndroidOperation.OBSERVE_INSTALLED_APK,
                run_id=self.layout.run_id,
                timeout_seconds=30,
            )
        self.assertEqual(result, BoundedResult(0, b"retryable:pull-failed\n"))
        self.assertFalse((self.work / commands.INSTALLED_APK_COPY_LEAF).exists())

    def test_installed_apk_observation_preserves_timeout_cleanup_failures(
        self,
    ) -> None:
        path_timeout = commands.BoundedProcessError("timeout", "pm path timed out")
        path_timeout.add_note("bounded process cleanup failure: reap")
        with (
            mock.patch.object(
                commands,
                "capture_stdout",
                side_effect=path_timeout,
            ),
            mock.patch.object(commands, "write_stdout_at") as write,
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
            self.assertRaises(commands.BoundedProcessError) as raised,
        ):
            commands.invoke_operation(
                commands.AndroidOperation.OBSERVE_INSTALLED_APK,
                run_id=self.layout.run_id,
                timeout_seconds=30,
            )
        self.assertIs(raised.exception, path_timeout)
        write.assert_not_called()
        self.assertFalse((self.work / commands.INSTALLED_APK_COPY_LEAF).exists())

        path = b"package:/data/app/run/base.apk\n"
        pull_timeout = commands.BoundedProcessError("timeout", "pull timed out")
        pull_timeout.add_note("bounded process cleanup failure: descriptor close")
        with (
            mock.patch.object(
                commands, "capture_stdout", return_value=BoundedResult(0, path)
            ),
            mock.patch.object(
                commands,
                "write_stdout_at",
                side_effect=pull_timeout,
            ),
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
            self.assertRaises(commands.BoundedProcessError) as raised,
        ):
            commands.invoke_operation(
                commands.AndroidOperation.OBSERVE_INSTALLED_APK,
                run_id=self.layout.run_id,
                timeout_seconds=30,
            )
        self.assertIs(raised.exception, pull_timeout)
        self.assertFalse((self.work / commands.INSTALLED_APK_COPY_LEAF).exists())

    def test_installed_apk_observation_shares_one_deadline_with_server_guards(
        self,
    ) -> None:
        path = b"package:/data/app/run/base.apk\n"

        def write_fixture(_argv: tuple[str, ...], **arguments: object) -> BoundedResult:
            output = self.work / str(arguments["output_name"])
            output.write_bytes(self.apk.read_bytes())
            output.chmod(0o600)
            return BoundedResult(0)

        with (
            mock.patch.object(commands.time, "monotonic", return_value=100.0),
            mock.patch.object(
                commands,
                "capture_stdout",
                side_effect=[BoundedResult(0, path), BoundedResult(0, path)],
            ),
            mock.patch.object(commands, "write_stdout_at", side_effect=write_fixture),
            mock.patch.object(
                commands, "_validate_owned_adb_server_for_client"
            ) as guard,
        ):
            result = commands.invoke_operation(
                commands.AndroidOperation.OBSERVE_INSTALLED_APK,
                run_id=self.layout.run_id,
                timeout_seconds=30,
            )
        self.assertRegex(result.stdout, rb"\Aexact:[0-9a-f]{64}\n\Z")
        self.assertEqual(guard.call_count, 2)
        self.assertEqual(
            [call.kwargs for call in guard.call_args_list],
            [{"deadline": 130.0}, {"deadline": 130.0}],
        )

    def test_installed_apk_observation_respects_the_shared_deadline(self) -> None:
        with (
            mock.patch.object(commands.time, "monotonic", side_effect=[100.0, 130.0]),
            mock.patch.object(commands, "capture_stdout") as capture,
            mock.patch.object(commands, "write_stdout_at") as write,
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
        ):
            result = commands.invoke_operation(
                commands.AndroidOperation.OBSERVE_INSTALLED_APK,
                run_id=self.layout.run_id,
                timeout_seconds=30,
            )
        self.assertEqual(result, BoundedResult(0, b"retryable:deadline-exhausted\n"))
        capture.assert_not_called()
        write.assert_not_called()
        self.assertFalse((self.work / commands.INSTALLED_APK_COPY_LEAF).exists())

    def test_installed_apk_observation_expired_listener_rejects_exact_copy(self) -> None:
        capability = self.load_capability()
        installed_copy = self.work / commands.INSTALLED_APK_COPY_LEAF

        def guard(_capability, *, deadline):
            commands._remaining_adb_listener_timeout(deadline)

        def observe(_layout, _capability, *, deadline):
            installed_copy.write_bytes(self.apk.read_bytes())
            installed_copy.chmod(0o600)
            return BoundedResult(0, b"exact:" + b"a" * 64 + b"\n")

        with (
            mock.patch.object(commands.time, "monotonic", side_effect=[100.0, 100.0, 105.0]),
            mock.patch.object(commands, "_validate_owned_adb_server_for_client", side_effect=guard) as check,
            mock.patch.object(commands, "_observe_installed_apk", side_effect=observe) as observation,
        ):
            result = commands._invoke_installed_apk_observation(
                self.layout, capability, timeout_seconds=5,
            )
        self.assertEqual(result, BoundedResult(0, b"retryable:deadline-exhausted\n"))
        self.assertFalse(installed_copy.exists())
        self.assertEqual([call.kwargs for call in check.call_args_list],
                         [{"deadline": 105.0}, {"deadline": 105.0}])
        observation.assert_called_once_with(self.layout, capability, deadline=105.0)

    def test_installed_apk_observation_listener_budget_returns_no_ownership_fact(self) -> None:
        capability = self.load_capability()
        installed_copy = self.work / commands.INSTALLED_APK_COPY_LEAF
        for before_expired, after_expired in ((True, True), (True, False), (False, True)):
            installed_copy.write_bytes(self.apk.read_bytes())
            installed_copy.chmod(0o600)
            effects = [
                commands.AdbValidationDeadlineExpired("original deadline") if expired else None
                for expired in (before_expired, after_expired)
            ]
            with self.subTest(before=before_expired, after=after_expired):
                with (
                    mock.patch.object(commands, "_validate_owned_adb_server_for_client", side_effect=effects) as guard,
                    mock.patch.object(commands, "_observe_installed_apk", return_value=BoundedResult(0, b"exact:" + b"a" * 64 + b"\n")) as observe,
                ):
                    result = commands._invoke_installed_apk_observation(
                        self.layout, capability, timeout_seconds=5,
                    )
                self.assertEqual(result, BoundedResult(0, b"retryable:deadline-exhausted\n"))
                self.assertFalse(installed_copy.exists())
                self.assertEqual(guard.call_count, 2)
                self.assertEqual(observe.call_count, int(not before_expired))
                self.assertEqual(guard.call_args_list[0].kwargs["deadline"],
                                 guard.call_args_list[1].kwargs["deadline"])

    def test_installed_apk_observation_budget_failure_preserves_structural_errors(self) -> None:
        capability = self.load_capability()
        for first, second, observation_error in (
            (commands.AdbValidationDeadlineExpired("deadline"), commands.AndroidCommandError("server drift"), None),
            (commands.AndroidCommandError("server drift"), commands.AdbValidationDeadlineExpired("deadline"), None),
            (None, commands.AdbValidationDeadlineExpired("deadline"), commands.AndroidCommandError("malformed APK path")),
            (commands.AndroidCommandError("owned adb server validation deadline expired"), None, None),
        ):
            with self.subTest(first=first, second=second, observation_error=observation_error):
                with (
                    mock.patch.object(commands, "_validate_owned_adb_server_for_client", side_effect=[first, second]) as guard,
                    mock.patch.object(commands, "_observe_installed_apk", side_effect=observation_error),
                    self.assertRaises(commands.AndroidCommandError) as raised,
                ):
                    commands._invoke_installed_apk_observation(
                        self.layout, capability, timeout_seconds=5,
                    )
                self.assertIs(raised.exception, first if first is not None else observation_error)
                self.assertEqual(guard.call_count, 2)
                if second is not None:
                    self.assertTrue(any("post-observation" in note and str(second) in note
                                        for note in raised.exception.__notes__))
                self.assertFalse((self.work / commands.INSTALLED_APK_COPY_LEAF).exists())

    def test_installed_apk_observation_annotated_budget_failure_remains_fatal(self) -> None:
        error = commands.AdbValidationDeadlineExpired("deadline")
        error.add_note("structural cleanup failure already attached")
        with (
            mock.patch.object(commands, "_validate_owned_adb_server_for_client", side_effect=[error, None]),
            mock.patch.object(commands, "_observe_installed_apk") as observe,
            self.assertRaises(commands.AdbValidationDeadlineExpired) as raised,
        ):
            commands._invoke_installed_apk_observation(
                self.layout, self.load_capability(), timeout_seconds=5,
            )
        self.assertIs(raised.exception, error)
        self.assertEqual(raised.exception.__notes__, ["structural cleanup failure already attached"])
        observe.assert_not_called()

    def test_installed_apk_observation_budget_failure_preserves_copy_cleanup_failure(self) -> None:
        error = commands.AdbValidationDeadlineExpired("deadline")
        with (
            mock.patch.object(commands, "_validate_owned_adb_server_for_client", side_effect=[None, error]),
            mock.patch.object(commands, "_observe_installed_apk", return_value=BoundedResult(0, b"exact:" + b"a" * 64 + b"\n")),
            mock.patch.object(commands, "_remove_installed_apk_copy", side_effect=commands.AndroidCommandError("copy removal failed")) as remove,
            self.assertRaises(commands.AdbValidationDeadlineExpired) as raised,
        ):
            commands._invoke_installed_apk_observation(
                self.layout, self.load_capability(), timeout_seconds=5,
            )
        self.assertIs(raised.exception, error)
        self.assertTrue(any("removing the rejected installed-APK copy" in note
                            and "copy removal failed" in note for note in error.__notes__))
        remove.assert_called_once_with(self.layout)

    def test_installed_apk_observation_rejects_exact_bytes_completed_after_deadline(
        self,
    ) -> None:
        path = b"package:/data/app/run/base.apk\n"

        def write_fixture(_argv: tuple[str, ...], **arguments: object) -> BoundedResult:
            output = self.work / str(arguments["output_name"])
            output.write_bytes(self.apk.read_bytes())
            output.chmod(0o600)
            return BoundedResult(0)

        with (
            mock.patch.object(
                commands.time,
                "monotonic",
                side_effect=[100.0, 100.0, 101.0, 102.0, 130.0],
            ),
            mock.patch.object(
                commands,
                "capture_stdout",
                side_effect=[BoundedResult(0, path), BoundedResult(0, path)],
            ),
            mock.patch.object(commands, "write_stdout_at", side_effect=write_fixture),
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
        ):
            result = commands.invoke_operation(
                commands.AndroidOperation.OBSERVE_INSTALLED_APK,
                run_id=self.layout.run_id,
                timeout_seconds=30,
            )
        self.assertEqual(result, BoundedResult(0, b"retryable:deadline-exhausted\n"))
        self.assertFalse((self.work / commands.INSTALLED_APK_COPY_LEAF).exists())

    def test_installed_apk_observation_postchecks_and_removes_exact_copy_on_failure(
        self,
    ) -> None:
        path = b"package:/data/app/run/base.apk\n"

        def write_fixture(_argv: tuple[str, ...], **arguments: object) -> BoundedResult:
            output = self.work / str(arguments["output_name"])
            output.write_bytes(self.apk.read_bytes())
            output.chmod(0o600)
            return BoundedResult(0)

        with (
            mock.patch.object(
                commands,
                "capture_stdout",
                side_effect=[BoundedResult(0, path), BoundedResult(0, path)],
            ),
            mock.patch.object(commands, "write_stdout_at", side_effect=write_fixture),
            mock.patch.object(
                commands,
                "_validate_owned_adb_server_for_client",
                side_effect=[None, commands.AndroidCommandError("server changed")],
            ) as guard,
            self.assertRaisesRegex(commands.AndroidCommandError, "server changed"),
        ):
            commands.invoke_operation(
                commands.AndroidOperation.OBSERVE_INSTALLED_APK,
                run_id=self.layout.run_id,
                timeout_seconds=30,
            )
        self.assertEqual(guard.call_count, 2)
        self.assertFalse((self.work / commands.INSTALLED_APK_COPY_LEAF).exists())

    def test_installed_apk_observation_preserves_primary_when_postcheck_also_fails(
        self,
    ) -> None:
        with (
            mock.patch.object(
                commands,
                "capture_stdout",
                return_value=BoundedResult(0, b"package:--help\n"),
            ),
            mock.patch.object(commands, "write_stdout_at") as write,
            mock.patch.object(
                commands,
                "_validate_owned_adb_server_for_client",
                side_effect=[None, commands.AndroidCommandError("postcheck failed")],
            ),
            self.assertRaisesRegex(
                (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                "installed Android base APK path",
            ) as raised,
        ):
            commands.invoke_operation(
                commands.AndroidOperation.OBSERVE_INSTALLED_APK,
                run_id=self.layout.run_id,
                timeout_seconds=30,
            )
        write.assert_not_called()
        self.assertTrue(
            any("post-observation" in note for note in raised.exception.__notes__)
        )

    def test_installed_apk_observation_output_limit_is_structural(self) -> None:
        path = b"package:/data/app/run/base.apk\n"
        with (
            mock.patch.object(
                commands,
                "capture_stdout",
                side_effect=[BoundedResult(0, path)],
            ),
            mock.patch.object(
                commands,
                "write_stdout_at",
                side_effect=commands.BoundedProcessError(
                    "output_limit", "installed APK exceeded the expected size"
                ),
            ),
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
            self.assertRaisesRegex(
                commands.BoundedProcessError, "exceeded the expected size"
            ),
        ):
            commands.invoke_operation(
                commands.AndroidOperation.OBSERVE_INSTALLED_APK,
                run_id=self.layout.run_id,
                timeout_seconds=30,
            )
        self.assertFalse((self.work / commands.INSTALLED_APK_COPY_LEAF).exists())

    def test_installed_apk_observation_rejects_malformed_path_structurally(self) -> None:
        hostile = (
            b"package:--help\n",
            b"package:/data/app/../other/base.apk\n",
            b"package:/data/app/run/base.apk\npackage:/data/app/other/base.apk\n",
            b"package:/data/app/run/base.apk;sh\n",
        )
        for output in hostile:
            with (
                self.subTest(output=output),
                mock.patch.object(
                    commands, "capture_stdout", return_value=BoundedResult(0, output)
                ),
                mock.patch.object(commands, "write_stdout_at") as write,
                mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
                self.assertRaises(
                    (commands.AndroidCommandError, state.AndroidRuntimeStateError)
                ),
            ):
                commands.invoke_operation(
                    commands.AndroidOperation.OBSERVE_INSTALLED_APK,
                    run_id=self.layout.run_id,
                    timeout_seconds=30,
                )
            write.assert_not_called()
            self.assertFalse((self.work / commands.INSTALLED_APK_COPY_LEAF).exists())

    def test_installed_apk_observation_removes_copy_when_after_path_is_malformed(
        self,
    ) -> None:
        path = b"package:/data/app/run/base.apk\n"

        def write_fixture(_argv: tuple[str, ...], **arguments: object) -> BoundedResult:
            output = self.work / str(arguments["output_name"])
            output.write_bytes(self.apk.read_bytes())
            output.chmod(0o600)
            return BoundedResult(0)

        with (
            mock.patch.object(
                commands,
                "capture_stdout",
                side_effect=[BoundedResult(0, path), BoundedResult(0, b"package:--help\n")],
            ),
            mock.patch.object(commands, "write_stdout_at", side_effect=write_fixture),
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
            self.assertRaises(
                (commands.AndroidCommandError, state.AndroidRuntimeStateError)
            ),
        ):
            commands.invoke_operation(
                commands.AndroidOperation.OBSERVE_INSTALLED_APK,
                run_id=self.layout.run_id,
                timeout_seconds=30,
            )
        self.assertFalse((self.work / commands.INSTALLED_APK_COPY_LEAF).exists())

    def test_runtime_start_diagnostics_are_merged_under_the_capture_limit(self) -> None:
        operation = commands.AndroidOperation.START_APP
        spec = commands.OPERATION_SPECS[operation]
        self.assertEqual(spec.mode, "capture")
        self.assertTrue(spec.stderr_to_stdout)
        with mock.patch.object(
            commands,
            "capture_stdout",
            return_value=BoundedResult(224, b"bounded adb failure\n"),
        ) as capture:
            result = self.invoke(operation)
        self.assertEqual(result.returncode, 224)
        self.assertEqual(result.stdout, b"bounded adb failure\n")
        self.assertEqual(capture.call_args.kwargs["maximum_bytes"], 65536)
        self.assertEqual(capture.call_args.kwargs["stderr"], subprocess.STDOUT)

    def test_boot_query_waits_for_full_framework_using_real_native_property_program(self) -> None:
        guest_bin = self.root / "boot-native-bin"
        guest_bin.mkdir()
        getprop = guest_bin / "getprop"
        getprop.write_text('''#!/bin/sh
case "$1" in
    sys.boot_completed) printf '%s\\n' "$BOOT_VALUE"; exit "$BOOT_STATUS" ;;
    vold.decrypt) printf '%s\\n' "$DECRYPT_VALUE"; exit "$DECRYPT_STATUS" ;;
    *) exit 9 ;;
esac
''')
        getprop.chmod(0o700)
        capability = self.load_capability()
        argv = commands._boot_completed_argv(capability)
        program = " ".join(argv[argv.index("shell") + 1:])
        environment = {"PATH": str(guest_bin) + ":/usr/bin:/bin", "BOOT_VALUE": "1", "BOOT_STATUS": "0",
                       "DECRYPT_VALUE": "trigger_restart_min_framework", "DECRYPT_STATUS": "0"}
        # Reproduce the old admission condition while encryption is still active.
        old = self.run_guest_fixture([str(getprop), "sys.boot_completed"], environment)
        self.assertEqual(old.returncode, 0, old.stderr)
        self.assertEqual(old.stdout, b"1\n")
        for decrypt in ("trigger_restart_min_framework", "trigger_encryption", "trigger_default_encryption",
                        "trigger_reset_main", "trigger_load_persist_props", "trigger_post_fs_data",
                        "trigger_shutdown_framework", "unexpected_state", "trigger_restart_framework", ""):
            raw = self.run_guest_fixture(["/bin/sh", "-c", program],
                                         dict(environment, DECRYPT_VALUE=decrypt))
            self.assertEqual(raw.returncode, 0, raw.stderr)
            with self.subTest(decrypt=decrypt), mock.patch.object(commands, "capture_stdout",
                    return_value=BoundedResult(0, raw.stdout)) as capture:
                result = self.invoke(commands.AndroidOperation.BOOT_COMPLETED)
            self.assertEqual(result, BoundedResult(0, b"1\n" if decrypt in ("", "trigger_restart_framework") else b"0\n"))
            self.assertEqual(capture.call_args.args[0], argv)
            self.assertEqual(capture.call_args.kwargs["timeout_seconds"], 15)
        for boot in ("", "0"):
            raw = self.run_guest_fixture(["/bin/sh", "-c", program],
                                         dict(environment, BOOT_VALUE=boot, DECRYPT_VALUE="trigger_restart_framework"))
            self.assertEqual(raw.returncode, 0, raw.stderr)
            self.assertEqual(commands._boot_readiness_result(BoundedResult(0, raw.stdout), self.run_id), BoundedResult(0, b"0\n"))
        for boot_status, decrypt_status, expected in ((7, 9, 7), (0, 9, 9)):
            raw = self.run_guest_fixture(["/bin/sh", "-c", program],
                                         dict(environment, BOOT_STATUS=str(boot_status), DECRYPT_STATUS=str(decrypt_status)))
            self.assertEqual(raw.returncode, expected)
            # Legacy adb reports host success; the framed guest failure survives.
            self.assertEqual(commands._boot_readiness_result(BoundedResult(0, raw.stdout), self.run_id), BoundedResult(expected))

    def test_boot_query_refuses_incomplete_malformed_and_host_failed_results(self) -> None:
        complete = (b"boot_completed=1\nvold_decrypt=trigger_restart_framework\n\n"
                    + f"QPERIAPT_BOOT_QUERY_EXIT:{self.run_id}:0\n".encode())
        for raw in (complete, complete.replace(b"\n", b"\r\n")):
            self.assertEqual(commands._boot_readiness_result(BoundedResult(0, raw), self.run_id), BoundedResult(0, b"1\n"))
        for raw in (b"1\n", complete[:-1], complete.replace(self.run_id.encode(), b"b" * 32),
                    complete.replace(b"boot_completed=1", b"boot_completed=true"), complete + b"extra\n"):
            with self.subTest(raw=raw), self.assertRaises(commands.AndroidCommandError):
                commands._boot_readiness_result(BoundedResult(0, raw), self.run_id)
        self.assertEqual(commands._boot_readiness_result(BoundedResult(7, b"1\n"), self.run_id), BoundedResult(7))

    def _framework_guest_sample(
        self, *, pid: int = 3160, started: int = 600, process_state: str = "S",
        after_started: int | None = None, provider: str = "0", provider_error: bool = False,
        boot_id: str = "aa3edfbe-8ad3-4104-859f-c1219bf21b2b", package: str = "",
        legacy_pidof: bool = False, pid_query_output: str | None = None,
        pid_query_status: int = 0, expected_guest_status: int = 0,
    ) -> BoundedResult:
        def process_stat(start: int) -> str:
            fields = [process_state] + ["0"] * 49
            fields[19] = str(start)
            return f"{pid} (system_server) " + " ".join(fields)

        # Run the real guest program against fixed native-command fixtures.
        # Settings reproduces the original exception while exiting zero, as
        # legacy SettingsCmd can do; a host/guest status-only gate admits it.
        with tempfile.TemporaryDirectory(dir=self.root) as temporary:
            directory = pathlib.Path(temporary)
            counter = directory / "counter"
            counter.write_text("0")
            script = r'''#!/bin/sh
case "${0##*/}:$*" in
  "getprop:sys.boot_completed") printf '1\n' ;;
  "getprop:vold.decrypt") printf '\n' ;;
  "pidof:system_server"|"pgrep:^system_server$")
    n=$(/bin/cat "$QPERIAPT_TEST_COUNTER")
    printf '%s\n' "$((n + 1))" >"$QPERIAPT_TEST_COUNTER"
    if [ "${0##*/}" = pidof ] && [ "$QPERIAPT_TEST_LEGACY_PIDOF" = 1 ]; then
      printf '1 1297 1659 %s\n' "$QPERIAPT_TEST_PID"
      exit 0
    fi
    printf '%s' "$QPERIAPT_TEST_PID_QUERY_OUTPUT"
    exit "$QPERIAPT_TEST_PID_QUERY_STATUS" ;;
  "cat:/proc/sys/kernel/random/boot_id") printf '%s\n' "$QPERIAPT_TEST_BOOT_ID" ;;
  "cat:/proc/"*"/stat")
    n=$(/bin/cat "$QPERIAPT_TEST_COUNTER")
    if [ "$n" = 1 ]; then printf '%s\n' "$QPERIAPT_TEST_STAT_BEFORE"
    else printf '%s\n' "$QPERIAPT_TEST_STAT_AFTER"; fi ;;
  "settings:get global device_provisioned")
    if [ "$QPERIAPT_TEST_PROVIDER_ERROR" = 1 ]; then
      printf "java.lang.IllegalStateException: Cannot access system provider: 'settings' before system providers are installed!\n" >&2
      exit 0
    fi
    printf '%s\n' "$QPERIAPT_TEST_PROVIDER" ;;
  "pm:path android") printf 'package:/system/framework/framework-res.apk\n' ;;
  "pm:list packages dev.qperiapt.androidsmoke")
    if [ -n "$QPERIAPT_TEST_PACKAGE" ]; then printf '%s\n' "$QPERIAPT_TEST_PACKAGE"; fi ;;
  *) exit 99 ;;
esac
'''
            for tool in ("getprop", "pidof", "pgrep", "cat", "settings", "pm"):
                executable = directory / tool
                executable.write_text(script)
                executable.chmod(0o700)
            argv = commands._framework_readiness_argv(self.load_capability())
            program = " ".join(argv[argv.index("shell") + 1:])
            raw = self.run_guest_fixture(["/bin/sh", "-c", program + " 2>&1"], {
                "PATH": str(directory) + ":/usr/bin:/bin",
                "QPERIAPT_TEST_COUNTER": str(counter), "QPERIAPT_TEST_PID": str(pid),
                "QPERIAPT_TEST_LEGACY_PIDOF": str(int(legacy_pidof)),
                "QPERIAPT_TEST_PID_QUERY_OUTPUT": f"{pid}\n" if pid_query_output is None else pid_query_output,
                "QPERIAPT_TEST_PID_QUERY_STATUS": str(pid_query_status),
                "QPERIAPT_TEST_STAT_BEFORE": process_stat(started),
                "QPERIAPT_TEST_STAT_AFTER": process_stat(started if after_started is None else after_started),
                "QPERIAPT_TEST_PROVIDER": provider,
                "QPERIAPT_TEST_PROVIDER_ERROR": str(int(provider_error)),
                "QPERIAPT_TEST_BOOT_ID": boot_id, "QPERIAPT_TEST_PACKAGE": package,
            })
            self.assertEqual(counter.read_text(), "2\n")
        self.assertEqual(raw.returncode, expected_guest_status, raw.stderr)
        self.assertEqual(raw.stderr, b"")
        return BoundedResult(0, raw.stdout)

    def _framework_owner_fixture(self):
        receipt = self.create_active_emulator_runtime_receipt()
        context = commands.RecoveryContext(
            layout=self.layout, capability=commands._recovery_adb_capability(self.layout, receipt),
            launcher=receipt.launcher_path, backend=receipt.backend_path, current_boot=True,
        )
        process = commands.ProcessIdentity(
            pid=receipt.pid, uid=receipt.uid, started_at=receipt.started_at,
            started_subsecond=receipt.started_subsecond, executable=receipt.backend_path,
        )
        return context, process

    def test_framework_probe_requires_services_and_a_live_process_incarnation(self) -> None:
        cases = (
            ({}, "ready"), ({"provider": "1"}, "ready"),
            ({"provider_error": True}, "settings-unavailable"),
            ({"provider": "null"}, "settings-unavailable"),
            ({"provider": "0\nextra"}, "settings-unavailable"),
            ({"process_state": "Z"}, "process-not-running"),
            ({"process_state": "X"}, "process-not-running"),
            ({"process_state": "T"}, "process-not-running"),
            ({"after_started": 601}, "process-changed"),
        )
        for arguments, expected in cases:
            raw = self._framework_guest_sample(**arguments)
            for output in (raw.stdout, raw.stdout.replace(b"\n", b"\r\n")):
                with self.subTest(arguments=arguments, crlf=b"\r\n" in output):
                    reason, identity = commands._framework_readiness_observation(BoundedResult(0, output), self.run_id)
                    self.assertEqual(reason, expected)
                    self.assertEqual(identity is not None, expected == "ready")
        present = self._framework_guest_sample(package="package:" + commands.PACKAGE)
        with self.assertRaisesRegex(commands.AndroidCommandError, "appeared before installation"):
            commands._framework_readiness_observation(present, self.run_id)
        good = self._framework_guest_sample()
        for output in (good.stdout[:-1], good.stdout.replace(self.run_id.encode(), b"b" * 32),
                       good.stdout + b"extra\n", good.stdout.replace(b"(system_server)", b"(other)")):
            with self.subTest(output=output[-100:]), self.assertRaises(commands.AndroidCommandError):
                commands._framework_readiness_observation(BoundedResult(0, output), self.run_id)

    def test_framework_probe_admits_one_exact_pid_on_legacy_android(self) -> None:
        # Android 6 pidof matches unrelated processes through two aliases of
        # Bionic's basename buffer. The exact anchored pgrep pattern uses its
        # separate regex path; the fixture intentionally keeps pidof broken.
        result = self._framework_guest_sample(legacy_pidof=True)
        self.assertEqual(
            commands._framework_readiness_observation(result, self.run_id),
            ("ready", ("aa3edfbe-8ad3-4104-859f-c1219bf21b2b", 3160, 600)),
        )

    def test_framework_probe_rejects_ambiguous_and_malformed_pid_output(self) -> None:
        for output in ("", "3160 3161\n", "3160\n3161\n", "3160 \n", "other\n"):
            with self.subTest(output=output):
                result = self._framework_guest_sample(
                    pid_query_output=output, expected_guest_status=65,
                )
                self.assertEqual(
                    commands._framework_readiness_observation(result, self.run_id),
                    ("guest-query-nonzero", None),
                )
                self.assertIn(b"QPERIAPT_STATE_STATUS:identity-before:65\n", result.stdout)
                self.assertIn(b"QPERIAPT_STATE_STATUS:identity-after:65\n", result.stdout)

    def test_framework_probe_preserves_process_query_failure(self) -> None:
        for status in (1, 2, 127):
            with self.subTest(status=status):
                result = self._framework_guest_sample(
                    pid_query_status=status, expected_guest_status=status,
                )
                self.assertEqual(
                    commands._framework_readiness_observation(result, self.run_id),
                    ("guest-query-nonzero", None),
                )
                for label in ("identity-before", "identity-after"):
                    self.assertIn(
                        f"QPERIAPT_STATE_STATUS:{label}:{status}\n".encode(), result.stdout,
                    )

    def test_framework_wait_replays_sticky_boot_crash_and_provider_exception(self) -> None:
        first = self._framework_guest_sample(pid=569, started=100)
        crashed = self._framework_guest_sample(pid=2474, started=400, provider_error=True)
        zombie = self._framework_guest_sample(pid=2474, started=400, process_state="Z")
        recovered = self._framework_guest_sample(pid=3160, started=600)
        context, process = self._framework_owner_fixture()
        clock = [0.0]
        transcript = io.StringIO()
        with (
            contextlib.redirect_stdout(transcript),
            mock.patch.object(commands, "_validate_recovery_receipt", return_value=context),
            mock.patch.object(commands, "_same_receipt_process", return_value=process),
            mock.patch.object(commands, "_verify_recovery_listeners") as listeners,
            mock.patch.object(commands.time, "monotonic", side_effect=lambda: clock[0]),
            mock.patch.object(commands.time, "sleep", side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)),
            mock.patch.object(commands, "capture_stdout", side_effect=[first, crashed, zombie] + [recovered] * 6) as capture,
            mock.patch.object(commands, "run") as install,
        ):
            self.assertEqual(self.invoke(commands.AndroidOperation.WAIT_FRAMEWORK_READY), BoundedResult(0, b"ready\n"))
        records = [json.loads(line.split(" ", 1)[1]) for line in transcript.getvalue().splitlines()
                   if line.startswith("ANDROID_FRAMEWORK_OBSERVATION ")]
        self.assertEqual([row["consecutive"] for row in records], [1, 0, 0, 1, 2, 3, 4, 5, 6])
        self.assertEqual(records[-1]["stable_seconds"], 5)
        self.assertEqual(records[-1]["identity"][1:], [3160, 600])
        self.assertIn("Cannot access system provider", transcript.getvalue())
        self.assertEqual(capture.call_count, 9)
        self.assertEqual(listeners.call_count, 18)
        self.assertTrue(all(call.kwargs["timeout_seconds"] <= 5 for call in capture.call_args_list))
        install.assert_not_called()

    def test_framework_wait_resets_the_window_for_pid_reuse_and_guest_reboot(self) -> None:
        original = self._framework_guest_sample(started=600)
        reused = self._framework_guest_sample(started=601)
        rebooted = self._framework_guest_sample(started=601, boot_id="bb3edfbe-8ad3-4104-859f-c1219bf21b2b")
        context, process = self._framework_owner_fixture()
        clock = [0.0]
        transcript = io.StringIO()
        with (
            contextlib.redirect_stdout(transcript),
            mock.patch.object(commands, "_validate_recovery_receipt", return_value=context),
            mock.patch.object(commands, "_same_receipt_process", return_value=process),
            mock.patch.object(commands, "_verify_recovery_listeners"),
            mock.patch.object(commands.time, "monotonic", side_effect=lambda: clock[0]),
            mock.patch.object(commands.time, "sleep", side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)),
            mock.patch.object(commands, "capture_stdout", side_effect=[original] * 2 + [reused] * 2 + [rebooted] * 6),
        ):
            self.assertEqual(self.invoke(commands.AndroidOperation.WAIT_FRAMEWORK_READY).returncode, 0)
        records = [json.loads(line.split(" ", 1)[1]) for line in transcript.getvalue().splitlines()
                   if line.startswith("ANDROID_FRAMEWORK_OBSERVATION ")]
        self.assertEqual([row["consecutive"] for row in records], [1, 2, 1, 2, 1, 2, 3, 4, 5, 6])
        self.assertEqual(records[-1]["stable_seconds"], 5)

    def test_framework_wait_refuses_physical_and_missing_owned_runtime(self) -> None:
        with mock.patch.object(commands, "capture_stdout") as capture:
            with self.assertRaisesRegex(commands.AndroidCommandError, "owned emulator"):
                self.invoke(commands.AndroidOperation.WAIT_FRAMEWORK_READY)
            self.create_capability(device_kind="emulator", expected_serial="emulator-5584")
            with self.assertRaises((commands.AndroidCommandError, state.AndroidRuntimeStateError)):
                self.invoke(commands.AndroidOperation.WAIT_FRAMEWORK_READY)
        capture.assert_not_called()

    def test_framework_wait_charges_queries_and_owner_guards_to_one_deadline(self) -> None:
        healthy = self._framework_guest_sample()
        context, process = self._framework_owner_fixture()
        clock = [100.0]
        deadlines = []

        def guard(_capability, *, deadline):
            deadlines.append(deadline)
            clock[0] += 0.25

        def query(_argv, **arguments):
            self.assertLessEqual(arguments["timeout_seconds"], min(5, int(108.0 - clock[0])))
            self.assertIs(arguments["stderr"], subprocess.STDOUT)
            clock[0] += 2
            return healthy

        transcript = io.StringIO()
        with (
            contextlib.redirect_stdout(transcript),
            mock.patch.object(commands, "_validate_recovery_receipt", return_value=context),
            mock.patch.object(commands, "_same_receipt_process", return_value=process),
            mock.patch.object(commands, "_verify_recovery_listeners"),
            mock.patch.object(commands, "_validate_owned_adb_server_for_client", side_effect=guard),
            mock.patch.object(commands.time, "monotonic", side_effect=lambda: clock[0]),
            mock.patch.object(commands.time, "sleep", side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)),
            mock.patch.object(commands, "capture_stdout", side_effect=query) as capture,
            mock.patch.object(commands, "run") as install,
        ):
            result = commands.invoke_operation(commands.AndroidOperation.WAIT_FRAMEWORK_READY,
                                               run_id=self.run_id, timeout_seconds=8)
        self.assertEqual(result, BoundedResult(1))
        self.assertEqual(capture.call_count, 2)
        self.assertEqual(deadlines, [108.0] * 5)
        self.assertLess(clock[0], 108.0)
        self.assertIn("ANDROID_FRAMEWORK_READINESS_DEADLINE", transcript.getvalue())
        install.assert_not_called()

    def test_framework_wait_preserves_query_timeout_and_identity_postcheck_failure(self) -> None:
        context, process = self._framework_owner_fixture()
        failure = BoundedProcessError("timeout", "framework query timed out")
        with (
            contextlib.redirect_stdout(io.StringIO()),
            mock.patch.object(commands, "_validate_recovery_receipt", return_value=context),
            mock.patch.object(commands, "_same_receipt_process", side_effect=[process, process, None]),
            mock.patch.object(commands, "_verify_recovery_listeners"),
            mock.patch.object(commands, "capture_stdout", side_effect=failure) as capture,
            self.assertRaises(BoundedProcessError) as caught,
        ):
            self.invoke(commands.AndroidOperation.WAIT_FRAMEWORK_READY)
        self.assertIs(caught.exception, failure)
        self.assertTrue(any("identity postcheck also failed" in note for note in failure.__notes__))
        self.assertEqual(capture.call_count, 1)

    def test_removed_force_stop_operation_is_rejected_before_execution(self) -> None:
        with (
            contextlib.redirect_stderr(io.StringIO()),
            mock.patch.object(commands, "invoke_operation") as invoke,
            self.assertRaises(SystemExit) as rejected,
        ):
            commands.main(["invoke", "force-stop", "--run-id", self.layout.run_id])
        self.assertEqual(rejected.exception.code, 2)
        invoke.assert_not_called()

    def _gc_guest_sample(
        self, *, configure: bool = False, collector: str = "CollectorTypeCMC",
        flag: str = "", boot_id: str = "aa3edfbe-8ad3-4104-859f-c1219bf21b2b",
        page_size: str = "16384", package: str = "", collector_pid: int = 3160,
        set_status: int = 0, put_status: int = 0, getprop_status: int = 0,
    ) -> BoundedResult:
        fields = ["S"] + ["0"] * 49
        fields[19] = "600"
        process_stat = "3160 (system_server) " + " ".join(fields)
        with tempfile.TemporaryDirectory(dir=self.root) as temporary:
            directory = pathlib.Path(temporary)
            fixture = r'''#!/bin/sh
case "${0##*/}:$*" in
  "pgrep:^system_server$") printf '3160\n' ;;
  "cat:/proc/sys/kernel/random/boot_id") printf '%s\n' "$TEST_BOOT" ;;
  "cat:/proc/3160/stat") printf '%s\n' "$TEST_STAT" ;;
  "getprop:ro.kernel.qemu") printf '1\n' ;;
  "getprop:ro.product.cpu.abi") printf 'x86_64\n' ;;
  "getprop:ro.build.version.sdk") printf '35\n' ;;
  "getprop:persist.device_config.runtime_native_boot.force_disable_uffd_gc") printf '%s\n' "$TEST_FLAG"; exit "$TEST_GETPROP_STATUS" ;;
  "getconf:PAGE_SIZE") printf '%s\n' "$TEST_PAGE" ;;
  "logcat:-d -b main -v brief --pid 3160 system_server:I *:S")
    printf '%s\n' '--------- beginning of main'
    printf 'I/system_server( %s): Using %s GC.\n' "$TEST_COLLECTOR_PID" "$TEST_COLLECTOR" ;;
  "pm:list packages dev.qperiapt.androidsmoke") printf '%s' "$TEST_PACKAGE" ;;
  "device_config:set_sync_disabled_for_tests persistent") exit "$TEST_SET_STATUS" ;;
  "device_config:put runtime_native_boot force_disable_uffd_gc true") exit "$TEST_PUT_STATUS" ;;
  "sleep:0.1") : ;;
  *) printf 'unexpected fixed probe: %s\n' "$*" >&2; exit 99 ;;
esac
'''
            for name in ("pgrep", "cat", "getprop", "getconf", "logcat", "pm", "device_config", "sleep"):
                executable = directory / name
                executable.write_text(fixture)
                executable.chmod(0o700)
            builder = commands._configure_emulator_gc_argv if configure else commands._emulator_gc_state_argv
            arguments = builder(self.load_capability())
            program = " ".join(arguments[arguments.index("shell") + 1:])
            raw = self.run_guest_fixture(["/bin/sh", "-c", program], {
                "PATH": str(directory) + ":/usr/bin:/bin", "TEST_STAT": process_stat,
                "TEST_BOOT": boot_id, "TEST_FLAG": flag, "TEST_PAGE": page_size,
                "TEST_COLLECTOR": collector, "TEST_COLLECTOR_PID": str(collector_pid),
                "TEST_PACKAGE": package, "TEST_SET_STATUS": str(set_status),
                "TEST_PUT_STATUS": str(put_status),
                "TEST_GETPROP_STATUS": str(getprop_status),
            })
            self.assertEqual(raw.stderr, b"")
            return BoundedResult(raw.returncode, raw.stdout)

    def test_emulator_gc_probe_reads_current_collector_and_keeps_runtime_constraints(self) -> None:
        for collector in ("CollectorTypeCMC", "CollectorTypeCC"):
            sample = self._gc_guest_sample(collector=collector)
            for output in (sample.stdout, sample.stdout.replace(b"\n", b"\r\n")):
                identity, observed, flag = commands._emulator_gc_observation(BoundedResult(0, output), self.run_id)
                self.assertEqual(identity, ("aa3edfbe-8ad3-4104-859f-c1219bf21b2b", 3160, 600))
                self.assertEqual(observed, collector)
                self.assertEqual(flag, b"\n")
        for fields in ({"page_size": "4096"}, {"package": "package:dev.qperiapt.androidsmoke\n"},
                       {"collector_pid": 3161}, {"collector": ""}):
            with self.subTest(fields=fields), self.assertRaises(commands.AndroidCommandError):
                commands._emulator_gc_observation(self._gc_guest_sample(**fields), self.run_id)
        sample = self._gc_guest_sample()
        for output in (sample.stdout[:-1], sample.stdout + b"trailing\n",
                       sample.stdout.replace(self.run_id.encode(), b"b" * 32),
                       sample.stdout.replace(b"device-sdk\n35\n", b"device-sdk\n36\n"),
                       sample.stdout.replace(b"device-abi\nx86_64\n", b"device-abi\narm64-v8a\n"),
                       sample.stdout.replace(b"qemu-kind\n1\n", b"qemu-kind\n0\n")):
            with self.subTest(output=output[-120:]), self.assertRaises(commands.AndroidCommandError):
                commands._emulator_gc_observation(BoundedResult(0, output), self.run_id)

    def test_emulator_gc_configuration_preserves_each_failure_and_requires_native_mirror(self) -> None:
        for arguments, expected in (({"flag": "true"}, 0), ({"flag": "false"}, 66),
                                    ({"flag": "true", "set_status": 7}, 7),
                                    ({"flag": "true", "put_status": 9}, 9),
                                    ({"flag": "true", "getprop_status": 8}, 8)):
            with self.subTest(arguments=arguments):
                sample = self._gc_guest_sample(configure=True, **arguments)
                self.assertEqual(sample.returncode, expected)
                self.assertEqual(commands._parse_guest_completion(sample.stdout, self.run_id, "gc-config"), (expected, b""))

    def _gc_owner_fixture(self):
        context, process = self._framework_owner_fixture()
        receipt = state.load_owned_runtime_receipt()
        receipt = replace(receipt, adb_profile="linux-system", device_abi="x86_64",
                          avd_name="QPeriapt_Release_16K_API_35_CI_V1")
        capability = replace(self.load_capability(), adb_profile="linux-system")
        context = replace(context, capability=replace(context.capability, adb_profile="linux-system"))
        return receipt, capability, context, process

    def test_framework_preinstall_waits_past_the_16k_restart_without_extending_the_deadline(self) -> None:
        first = self._framework_guest_sample(pid=549, started=1334)
        recovered = self._framework_guest_sample(pid=3954, started=6350)
        receipt, capability, context, process = self._gc_owner_fixture()
        for profile, restart, timeout, expected_time, expected_code in (
            ("api35-16k", 32, 120, 84, 0),
            ("api35-16k", 44, 120, 96, 0),
            ("api35-16k", 46, 120, 98, 0),
            ("api35-16k", 46, 98, 98, 1),  # equality cannot extend the deadline
            ("api35-16k", 32, 60, 60, 1),
            ("api35-16k", 120, 120, 52, 0),
            ("api23-4k", 32, 120, 5, 0),
        ):
            clock = [0.0]
            avd = state.runtime_avd_name("linux-system", "x86_64", profile)
            with (
                self.subTest(profile=profile, restart=restart, timeout=timeout),
                contextlib.redirect_stdout(io.StringIO()),
                mock.patch.object(state, "load_capability", return_value=capability),
                mock.patch.object(state, "load_owned_runtime_receipt", return_value=replace(receipt, avd_name=avd)),
                mock.patch.object(commands, "_validate_client_environment"),
                mock.patch.object(commands, "_validate_tool_and_apk"),
                mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
                mock.patch.object(commands, "_validate_recovery_receipt", return_value=context),
                mock.patch.object(commands, "_same_receipt_process", return_value=process),
                mock.patch.object(commands, "_revalidate_emulator_transport_identity") as guard,
                mock.patch.object(commands.time, "monotonic", side_effect=lambda: clock[0]),
                mock.patch.object(commands.time, "sleep", side_effect=lambda s: clock.__setitem__(0, clock[0] + s)),
                mock.patch.object(commands, "capture_stdout", side_effect=[first] * restart + [recovered] * 53) as query,
                mock.patch.object(commands, "run") as install,
            ):
                result = commands.invoke_operation(commands.AndroidOperation.WAIT_FRAMEWORK_READY,
                                                   run_id=self.run_id, timeout_seconds=timeout)
                self.assertEqual(result.returncode, expected_code)
                self.assertEqual(clock[0], expected_time)
                self.assertEqual(guard.call_count, 2 * query.call_count)
                self.assertTrue(all(call.kwargs["deadline"] == timeout for call in guard.call_args_list))
                install.assert_not_called()

    def test_emulator_gc_preparation_requires_a_new_boot_and_actual_cc_before_sdk(self) -> None:
        before = self._gc_guest_sample()
        after = self._gc_guest_sample(collector="CollectorTypeCC", flag="true",
                                      boot_id="bb3edfbe-8ad3-4104-859f-c1219bf21b2b")
        configured = self._gc_guest_sample(configure=True, flag="true")
        receipt, capability, context, process = self._gc_owner_fixture()
        transcript = io.StringIO()
        with (
            contextlib.redirect_stdout(transcript),
            mock.patch.object(state, "load_owned_runtime_receipt", return_value=receipt),
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
            mock.patch.object(commands, "_validate_recovery_receipt", return_value=context),
            mock.patch.object(commands, "_same_receipt_process", return_value=process),
            mock.patch.object(commands, "_revalidate_emulator_transport_identity") as guard,
            mock.patch.object(commands, "_wait_framework_ready", return_value=BoundedResult(0)) as ready,
            mock.patch.object(commands, "capture_stdout", side_effect=[before, configured, BoundedResult(0), after]) as capture,
            mock.patch.object(commands, "run") as install,
        ):
            result = commands._prepare_16k_emulator_gc(self.layout, capability, timeout_seconds=300)
            self.assertEqual(result.returncode, 0)
            with self.assertRaises(FileExistsError):
                commands._prepare_16k_emulator_gc(self.layout, capability, timeout_seconds=300)
        self.assertEqual(ready.call_count, 2)
        self.assertEqual(ready.call_args_list[1].kwargs["previous_boot_id"], "aa3edfbe-8ad3-4104-859f-c1219bf21b2b")
        self.assertEqual(capture.call_count, 4)
        self.assertEqual(capture.call_args_list[2].args[0], commands._device(capability, "reboot"))
        self.assertEqual(guard.call_count, 10)
        self.assertTrue(all(call.kwargs["timeout_seconds"] <= 15 for call in capture.call_args_list))
        self.assertEqual([call.kwargs["timeout_seconds"] for call in ready.call_args_list], [120, 120])
        self.assertIn('"collector": "CollectorTypeCC"', transcript.getvalue())
        self.assertIn('"preparatory_reboots": 1', transcript.getvalue())
        install.assert_not_called()

    def test_emulator_gc_preparation_never_reboots_an_already_compatible_runtime(self) -> None:
        sample = self._gc_guest_sample(collector="CollectorTypeCC")
        receipt, capability, context, process = self._gc_owner_fixture()
        with (
            contextlib.redirect_stdout(io.StringIO()),
            mock.patch.object(state, "load_owned_runtime_receipt", return_value=receipt),
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
            mock.patch.object(commands, "_validate_recovery_receipt", return_value=context),
            mock.patch.object(commands, "_same_receipt_process", return_value=process),
            mock.patch.object(commands, "_revalidate_emulator_transport_identity"),
            mock.patch.object(commands, "_wait_framework_ready", return_value=BoundedResult(0)),
            mock.patch.object(commands, "capture_stdout", return_value=sample) as capture,
        ):
            self.assertEqual(commands._prepare_16k_emulator_gc(self.layout, capability, timeout_seconds=300).returncode, 0)
        self.assertEqual(capture.call_count, 1)

    def test_emulator_gc_preparation_rejects_wrong_lane_and_owner_before_mutation(self) -> None:
        receipt, capability, context, process = self._gc_owner_fixture()
        with (
            mock.patch.object(state, "load_owned_runtime_receipt", return_value=receipt),
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
            mock.patch.object(commands, "capture_stdout") as capture,
        ):
            for rejected in (replace(capability, device_kind="physical"),
                             replace(capability, adb_profile="macos-account")):
                with self.assertRaisesRegex(commands.AndroidCommandError, "owned Linux emulator"):
                    commands._prepare_16k_emulator_gc(self.layout, rejected, timeout_seconds=300)
            with mock.patch.object(state, "load_owned_runtime_receipt", return_value=replace(receipt, avd_name="QPeriapt_SDK_4K_API_23_CI_V1")):
                with self.assertRaisesRegex(commands.AndroidCommandError, "API35/x86_64/16K"):
                    commands._prepare_16k_emulator_gc(self.layout, capability, timeout_seconds=300)
            with mock.patch.object(commands, "_validate_recovery_receipt", return_value=context), mock.patch.object(commands, "_same_receipt_process", return_value=None):
                with self.assertRaisesRegex(commands.AndroidCommandError, "live backend"):
                    commands._prepare_16k_emulator_gc(self.layout, capability, timeout_seconds=300)
        capture.assert_not_called()

    def test_emulator_gc_preparation_rejects_failed_configuration_reboot_and_unchanged_collector(self) -> None:
        before = self._gc_guest_sample()
        configured = self._gc_guest_sample(configure=True, flag="true")
        changed_boot = "bb3edfbe-8ad3-4104-859f-c1219bf21b2b"
        failures = (
            ([before, BoundedResult(7)], "configuration failed"),
            ([before, BoundedResult(0, configured.stdout.replace(b":0\n", b":66\n"))], "boot property was not applied"),
            ([before, configured, BoundedResult(1)], "reboot failed"),
            ([before, configured, BoundedResult(0), self._gc_guest_sample(collector="CollectorTypeCC", flag="true")], "did not change the boot"),
            ([before, configured, BoundedResult(0), self._gc_guest_sample(flag="true", boot_id=changed_boot)], "did not activate"),
            ([before, configured, BoundedResult(0), self._gc_guest_sample(collector="CollectorTypeCC", boot_id=changed_boot)], "did not activate"),
        )
        receipt, capability, context, process = self._gc_owner_fixture()
        for observations, expected in failures:
            (self.work / "emulator-gc-preparation.started").unlink(missing_ok=True)
            with (
                self.subTest(expected=expected), contextlib.redirect_stdout(io.StringIO()),
                mock.patch.object(state, "load_owned_runtime_receipt", return_value=receipt),
                mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
                mock.patch.object(commands, "_validate_recovery_receipt", return_value=context),
                mock.patch.object(commands, "_same_receipt_process", return_value=process),
                mock.patch.object(commands, "_revalidate_emulator_transport_identity"),
                mock.patch.object(commands, "_wait_framework_ready", return_value=BoundedResult(0)),
                mock.patch.object(commands, "capture_stdout", side_effect=observations) as capture,
                self.assertRaisesRegex(commands.AndroidCommandError, expected),
            ):
                commands._prepare_16k_emulator_gc(self.layout, capability, timeout_seconds=300)
            self.assertEqual(capture.call_count, len(observations))

    def test_prepared_framework_wait_cannot_accept_the_original_boot(self) -> None:
        original = self._framework_guest_sample()
        rebooted = self._framework_guest_sample(boot_id="bb3edfbe-8ad3-4104-859f-c1219bf21b2b")
        context, process = self._framework_owner_fixture()
        clock = [0.0]
        transcript = io.StringIO()
        with (
            contextlib.redirect_stdout(transcript),
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
            mock.patch.object(commands, "_validate_recovery_receipt", return_value=context),
            mock.patch.object(commands, "_same_receipt_process", return_value=process),
            mock.patch.object(commands, "_verify_recovery_listeners"),
            mock.patch.object(commands.time, "monotonic", side_effect=lambda: clock[0]),
            mock.patch.object(commands.time, "sleep", side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)),
            mock.patch.object(commands, "capture_stdout", side_effect=[original] * 20 + [rebooted] * 6) as capture,
        ):
            result = commands._wait_framework_ready(self.layout, self.load_capability(), timeout_seconds=120,
                                                    previous_boot_id="aa3edfbe-8ad3-4104-859f-c1219bf21b2b")
        self.assertEqual(result.returncode, 0)
        self.assertEqual(capture.call_count, 26)
        self.assertEqual(clock[0], 25)
        self.assertEqual(transcript.getvalue().count('"reason": "awaiting-prepared-reboot"'), 20)

    def test_prepared_framework_wait_reregisters_absent_transport_and_restarts_stability(self) -> None:
        rebooted = self._framework_guest_sample(boot_id="bb3edfbe-8ad3-4104-859f-c1219bf21b2b")
        context, process = self._framework_owner_fixture()
        capability = self.load_capability()
        clock = [0.0]
        counts = {"framework": 0, "register": 0, "offline": 0}
        registration = self.proof / "adb-emulator-registration.txt"
        registration.write_bytes(b"original authenticated registration\n")
        registration.chmod(0o600)

        def capture(argv, **arguments):
            self.assertLessEqual(arguments["timeout_seconds"], int(30 - clock[0]))
            self.assertEqual(arguments["environment"], commands._client_environment(capability))
            if argv == commands._framework_readiness_argv(capability):
                counts["framework"] += 1
                if counts["framework"] <= 2:
                    return rebooted
                if counts["register"] == 0:
                    return BoundedResult(1, b"device 'emulator-5584' not found\n")
                if counts["offline"] == 0:
                    counts["offline"] += 1
                    return BoundedResult(1, b"device offline\n")
                return rebooted
            if argv == commands._adb(capability, "devices"):
                if counts["register"] == 0:
                    return BoundedResult(0, b"List of devices attached\n\n")
                return BoundedResult(0, b"List of devices attached\nemulator-5584\toffline\n\n")
            if argv == commands.OPERATION_SPECS[commands.AndroidOperation.REGISTER_EMULATOR].build_argv(capability):
                counts["register"] += 1
                return BoundedResult(0, b"Connected to emulator on ports 5584,5585\n")
            if argv == commands._device(capability, "get-state"):
                return BoundedResult(1, b"device offline\n")
            self.fail(f"unexpected prepared-boot command: {argv}")

        transcript = io.StringIO()
        with (
            contextlib.redirect_stdout(transcript),
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
            mock.patch.object(commands, "_validate_recovery_receipt", return_value=context),
            mock.patch.object(commands, "_same_receipt_process", return_value=process),
            mock.patch.object(commands, "_verify_recovery_listeners"),
            mock.patch.object(commands, "_verify_owned_emulator_console_name") as console,
            mock.patch.object(commands.time, "monotonic", side_effect=lambda: clock[0]),
            mock.patch.object(commands.time, "sleep", side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)),
            mock.patch.object(commands, "capture_stdout", side_effect=capture),
            mock.patch.object(commands, "run") as install,
        ):
            result = commands._wait_framework_ready(self.layout, capability, timeout_seconds=30,
                                                    previous_boot_id="aa3edfbe-8ad3-4104-859f-c1219bf21b2b")
        self.assertEqual(result, BoundedResult(0, b"ready\n"))
        self.assertEqual(counts, {"framework": 10, "register": 1, "offline": 1})
        records = [json.loads(line.split(" ", 1)[1]) for line in transcript.getvalue().splitlines()
                   if line.startswith("ANDROID_FRAMEWORK_OBSERVATION ")]
        self.assertEqual([record["consecutive"] for record in records], [1, 2, 0, 0, 1, 2, 3, 4, 5, 6])
        self.assertEqual(records[-1]["stable_seconds"], 5)
        self.assertEqual(clock[0], 9)
        self.assertEqual(console.call_count, 2)
        self.assertIn('"outcome": "retryable:post-state-unavailable"', transcript.getvalue())
        self.assertIn('"outcome": "retryable:transport-inconclusive"', transcript.getvalue())
        self.assertEqual(registration.read_bytes(), b"original authenticated registration\n")
        install.assert_not_called()

    def test_prepared_framework_wait_observes_registration_race_without_connecting(self) -> None:
        rebooted = self._framework_guest_sample(boot_id="bb3edfbe-8ad3-4104-859f-c1219bf21b2b")
        context, process = self._framework_owner_fixture()
        capability = self.load_capability()
        clock = [0.0]
        observations = [0]

        def capture(argv, **_arguments):
            if argv == commands._framework_readiness_argv(capability):
                return rebooted if observations[0] >= 2 else BoundedResult(1, b"device not found\n")
            if argv == commands._adb(capability, "devices"):
                observations[0] += 1
                return BoundedResult(0, b"List of devices attached\n\n" if observations[0] == 1
                                     else b"List of devices attached\nemulator-5584\tdevice\n\n")
            if argv == commands._device(capability, "get-state"):
                return BoundedResult(0, b"device\n")
            self.fail(f"registration race must not execute a connect: {argv}")

        transcript = io.StringIO()
        with (
            contextlib.redirect_stdout(transcript),
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
            mock.patch.object(commands, "_validate_recovery_receipt", return_value=context),
            mock.patch.object(commands, "_same_receipt_process", return_value=process),
            mock.patch.object(commands, "_verify_recovery_listeners"),
            mock.patch.object(commands, "_verify_owned_emulator_console_name"),
            mock.patch.object(commands.time, "monotonic", side_effect=lambda: clock[0]),
            mock.patch.object(commands.time, "sleep", side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)),
            mock.patch.object(commands, "capture_stdout", side_effect=capture),
        ):
            result = commands._wait_framework_ready(self.layout, capability, timeout_seconds=20,
                                                    previous_boot_id="aa3edfbe-8ad3-4104-859f-c1219bf21b2b")
        self.assertEqual(result, BoundedResult(0, b"ready\n"))
        self.assertEqual(observations[0], 2)
        self.assertEqual(clock[0], 6)
        self.assertIn('"outcome": "race-device"', transcript.getvalue())

    def test_framework_recovery_does_not_mutate_ordinary_offline_or_unauthorized_waits(self) -> None:
        context, process = self._framework_owner_fixture()
        capability = self.load_capability()
        for prepared, transport in ((False, "absent"), (True, "offline"), (True, "unauthorized")):
            clock = [0.0]
            commands_seen = []

            def capture(argv, **_arguments):
                commands_seen.append(argv)
                if argv == commands._framework_readiness_argv(capability):
                    return BoundedResult(1, b"device unavailable\n")
                if prepared and argv == commands._adb(capability, "devices"):
                    return BoundedResult(0, f"List of devices attached\nemulator-5584\t{transport}\n\n".encode())
                self.fail(f"unavailable framework must not mutate its transport: {argv}")

            with (
                self.subTest(prepared=prepared, transport=transport),
                contextlib.redirect_stdout(io.StringIO()),
                mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
                mock.patch.object(commands, "_validate_recovery_receipt", return_value=context),
                mock.patch.object(commands, "_same_receipt_process", return_value=process),
                mock.patch.object(commands, "_verify_recovery_listeners"),
                mock.patch.object(commands, "_verify_owned_emulator_console_name"),
                mock.patch.object(commands.time, "monotonic", side_effect=lambda: clock[0]),
                mock.patch.object(commands.time, "sleep", side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)),
                mock.patch.object(commands, "capture_stdout", side_effect=capture),
            ):
                result = commands._wait_framework_ready(self.layout, capability, timeout_seconds=4,
                    previous_boot_id="aa3edfbe-8ad3-4104-859f-c1219bf21b2b" if prepared else None)
            self.assertEqual(result, BoundedResult(1))
            self.assertEqual(clock[0], 4)
            self.assertEqual(len(commands_seen), 8 if prepared else 4)

    def test_prepared_framework_recovery_keeps_outer_deadline_and_receipt_binding(self) -> None:
        context, process = self._framework_owner_fixture()
        capability = self.load_capability()
        receipt = state.load_owned_runtime_receipt()
        clock = [100.0]
        recoveries = []

        def recover(layout, selected, *, timeout_seconds, deadline, expected_receipt_sha256):
            self.assertEqual((layout, selected), (self.layout, capability))
            self.assertEqual(deadline, 107.0)
            self.assertEqual(expected_receipt_sha256, receipt.snapshot_sha256)
            self.assertLessEqual(timeout_seconds, int(deadline - clock[0]))
            recoveries.append(clock[0])
            clock[0] += 1
            return BoundedResult(0, b"retryable:registration-failed\n")

        with (
            contextlib.redirect_stdout(io.StringIO()),
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
            mock.patch.object(commands, "_validate_recovery_receipt", return_value=context),
            mock.patch.object(commands, "_same_receipt_process", return_value=process),
            mock.patch.object(commands, "_verify_recovery_listeners"),
            mock.patch.object(commands, "_recover_owned_emulator_transport", side_effect=recover),
            mock.patch.object(commands.time, "monotonic", side_effect=lambda: clock[0]),
            mock.patch.object(commands.time, "sleep", side_effect=lambda seconds: clock.__setitem__(0, clock[0] + seconds)),
            mock.patch.object(commands, "capture_stdout", return_value=BoundedResult(1, b"device not found\n")),
        ):
            result = commands._wait_framework_ready(self.layout, capability, timeout_seconds=7,
                                                    previous_boot_id="aa3edfbe-8ad3-4104-859f-c1219bf21b2b")
        self.assertEqual(result, BoundedResult(1))
        self.assertEqual(recoveries, [100.0, 102.0, 104.0, 106.0])
        self.assertEqual(clock[0], 107)

    def test_nested_transport_recovery_refuses_a_replacement_receipt_before_commands(self) -> None:
        self._framework_owner_fixture()
        with (
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
            mock.patch.object(commands, "capture_stdout") as capture,
            self.assertRaisesRegex(commands.AndroidCommandError, "prepared-boot receipt"),
        ):
            commands._recover_owned_emulator_transport(self.layout, self.load_capability(), timeout_seconds=5,
                                                       expected_receipt_sha256="0" * 64)
        capture.assert_not_called()

    def test_nested_transport_recovery_never_extends_its_outer_deadline(self) -> None:
        context, process = self._framework_owner_fixture()
        receipt = state.load_owned_runtime_receipt()
        clock = [100.0]
        with (
            mock.patch.object(commands, "_validate_owned_adb_server_for_client") as guard,
            mock.patch.object(commands, "_validate_recovery_receipt", return_value=context),
            mock.patch.object(commands, "_same_receipt_process", return_value=process),
            mock.patch.object(commands, "_verify_recovery_listeners"),
            mock.patch.object(commands, "_verify_owned_emulator_console_name"),
            mock.patch.object(commands, "_observe_expected_transport", return_value=commands.ExpectedTransportState.OTHER),
            mock.patch.object(commands.time, "monotonic", side_effect=lambda: clock[0]),
            mock.patch.object(commands, "capture_stdout") as capture,
        ):
            result = commands._recover_owned_emulator_transport(self.layout, self.load_capability(), timeout_seconds=15,
                deadline=103.5, expected_receipt_sha256=receipt.snapshot_sha256)
        self.assertEqual(result, BoundedResult(0, b"retryable:transport-inconclusive\n"))
        self.assertEqual({call.kwargs["deadline"] for call in guard.call_args_list}, {103.5})
        capture.assert_not_called()

    def test_minimum_page_probe_parses_complete_aux_vectors_and_refuses_failure(self) -> None:
        def vector(width, entries):
            return b"".join(value.to_bytes(width, "little") for entry in entries for value in entry)

        for width in (4, 8):
            for pages in (4096, 16384):
                data = vector(width, [(3, 0x12340000), (6, pages), (11, 2000), (0, 0)])
                with mock.patch.object(commands, "capture_stdout", return_value=BoundedResult(0, data)) as capture:
                    result = self.invoke(commands.AndroidOperation.PAGE_SIZE_AUXV)
                self.assertEqual(result, BoundedResult(0, f"{pages}\n".encode()))
                self.assertEqual(capture.call_args.args[0][-3:], ("exec-out", "cat", "/proc/self/auxv"))
                self.assertEqual(capture.call_args.kwargs["maximum_bytes"], 4096)
            for entries in ([(6, 4096)], [(0, 0)], [(6, 8192), (0, 0)],
                            [(6, 4096), (6, 4096), (0, 0)],
                            [(0, 0), (6, 4096), (0, 0)], [(6, 4096), (0, 1)]):
                with self.subTest(width=width, entries=entries), self.assertRaises(commands.AndroidCommandError):
                    commands._auxv_page_size(vector(width, entries))
        for data in (b"", b"permission denied\n", b"\0" * 4097, vector(8, [(6, 4096), (0, 0)])[:-1]):
            with self.assertRaises(commands.AndroidCommandError):
                commands._auxv_page_size(data)
        for result in (BoundedResult(1, b""), BoundedResult(0, b"error reading auxv\n")):
            with mock.patch.object(commands, "capture_stdout", return_value=result), self.assertRaises(commands.AndroidCommandError):
                self.invoke(commands.AndroidOperation.PAGE_SIZE_AUXV)

    def test_calendar_clock_keeps_its_format_as_one_guest_shell_argument(self) -> None:
        spec = commands.OPERATION_SPECS[commands.AndroidOperation.DEVICE_TIME_CALENDAR]
        argv = spec.build_argv(self.load_capability())
        shell_command = " ".join(argv[argv.index("shell") + 1:])
        result = self.run_guest_fixture(
            ["/bin/sh", "-c", shell_command],
            {"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b"")
        timestamp = result.stdout.decode("ascii").rstrip("\n")
        self.assertTrue(timestamp.endswith(".000"))
        self.assertEqual(commands.canonical_logcat_start_time(timestamp), timestamp)

    def test_logcat_epoch_is_validated_before_it_enters_argv(self) -> None:
        epoch_path = self.proof / "adb-device-time.txt"
        for epoch in ("1786240000.123", "09-27 21:30:01.000", "02-29 23:59:59.999"):
            epoch_path.write_text(epoch + "\n", encoding="ascii")
            epoch_path.chmod(0o600)
            with mock.patch.object(
                commands, "write_stdout_at", return_value=BoundedResult(0)
            ) as write:
                self.invoke(commands.AndroidOperation.CAPTURE_LOGCAT)
            argv = write.call_args.args[0]
            self.assertIn(epoch, argv)

        for invalid in ("1786240000.123 --help\n", "1786240000.%3N\n",
                        "02-30 21:30:01.000\n", "09-27 24:00:00.000\n",
                        "9-27 21:30:01.000\n", "09-27 21:30:01.000 --help\n"):
            epoch_path.write_text(invalid, encoding="ascii")
            epoch_path.chmod(0o600)
            with (
                mock.patch.object(commands, "write_stdout_at") as write,
                self.assertRaises(
                    (commands.AndroidCommandError, state.AndroidRuntimeStateError)
                ),
            ):
                self.invoke(commands.AndroidOperation.CAPTURE_LOGCAT)
            write.assert_not_called()

    def test_emulator_crash_logs_refuse_physical_or_missing_owner_before_read(self) -> None:
        cases = (
            ("physical", commands.AndroidCommandError, "owned emulator"),
            ("emulator", state.AndroidRuntimeStateError, "owned runtime receipt is missing"),
        )
        for kind, error_type, expected in cases:
            if kind == "emulator":
                self.create_capability(device_kind=kind, expected_serial="emulator-5584")
            for operation in (
                commands.AndroidOperation.CAPTURE_EMULATOR_DIAGNOSTICS,
                commands.AndroidOperation.CAPTURE_EMULATOR_BASELINE,
                commands.AndroidOperation.CAPTURE_EMULATOR_FAILURE_STATE,
                commands.AndroidOperation.CAPTURE_EMULATOR_APP_EXIT_INFO,
                commands.AndroidOperation.CAPTURE_EMULATOR_RECOVERY_STATE,
                commands.AndroidOperation.CAPTURE_EMULATOR_RECOVERY_LOGCAT,
                commands.AndroidOperation.CAPTURE_EMULATOR_MEMORY_RUNTIME,
            ):
                with (
                    self.subTest(kind=kind, operation=operation),
                    mock.patch.object(commands, "write_stdout_at") as write,
                    self.assertRaisesRegex(error_type, expected),
                ):
                    self.invoke(operation)
                write.assert_not_called()

    def test_emulator_crash_logs_are_bounded_and_recheck_the_same_live_owner(self) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        context = commands.RecoveryContext(
            layout=self.layout,
            capability=commands._recovery_adb_capability(self.layout, receipt),
            launcher=receipt.launcher_path,
            backend=receipt.backend_path,
            current_boot=True,
        )
        identity = commands.ProcessIdentity(
            pid=receipt.pid, uid=receipt.uid, started_at=receipt.started_at,
            started_subsecond=receipt.started_subsecond, executable=receipt.backend_path,
        )
        epoch = self.proof / "adb-device-time.txt"
        epoch.write_text("1786240000.123\n", encoding="ascii")
        epoch.chmod(0o600)
        for phase, operation in (
            (phase, operation)
            for phase in ("success", "replaced-before-read", "replaced-after-read", "read-and-postcheck-fail")
            for operation in (commands.AndroidOperation.CAPTURE_EMULATOR_DIAGNOSTICS,
                              commands.AndroidOperation.CAPTURE_EMULATOR_RECOVERY_LOGCAT)
        ):
            processes = [identity, None] if phase == "replaced-before-read" else [identity, identity, None if phase != "success" else identity]
            with (
                self.subTest(phase=phase),
                mock.patch.object(commands, "_validate_recovery_receipt", return_value=context),
                mock.patch.object(commands, "_same_receipt_process", side_effect=processes),
                mock.patch.object(commands, "_verify_recovery_listeners") as listeners,
                mock.patch.object(commands, "write_stdout_at", return_value=BoundedResult(0)) as write,
            ):
                if phase == "read-and-postcheck-fail":
                    write.side_effect = commands.BoundedProcessError("timeout", "fixture diagnostic read timeout")
                    with self.assertRaisesRegex(commands.BoundedProcessError, "diagnostic read timeout") as raised:
                        self.invoke(operation)
                    self.assertTrue(any("postcheck also failed" in note for note in raised.exception.__notes__))
                elif phase != "success":
                    with self.assertRaisesRegex(commands.AndroidCommandError, "identity changed"):
                        self.invoke(operation)
                else:
                    self.assertEqual(self.invoke(operation), BoundedResult(0))
                    argv = write.call_args.args[0]
                    self.assertEqual(argv[argv.index("logcat"):], (
                        "logcat", "-d", "-b", "main", "-b", "system", "-b", "crash", "-b", "events",
                        "-v", "threadtime",
                        "-T", "1786240000.123", "-s", "AndroidRuntime:E", "art:W",
                        "dalvikvm:E", "debuggerd:E", "Watchdog:*",
                        "ActivityManager:I", "SystemServer:E", "PackageManager:E",
                        "PackageInstaller:E", "PackageInstallerSession:E", "installd:E",
                        "Zygote:E", "lmkd:*", "lowmemorykiller:*", "killinfo:I",
                        "libc:F", "DEBUG:*",
                        "adbd:I", "adbd_auth:I", "AdbService:I", "UsbDeviceManager:I", "init:W", "*:S",
                    ))
                    self.assertLessEqual(write.call_args.kwargs["timeout_seconds"], commands.OPERATION_SPECS[operation].timeout_maximum)
                    self.assertEqual(write.call_args.kwargs["maximum_bytes"], 16777216)
                    expected_leaf = "emulator-recovery-logcat.txt" if operation is commands.AndroidOperation.CAPTURE_EMULATOR_RECOVERY_LOGCAT else "emulator-crash-logcat.txt"
                    self.assertEqual(write.call_args.kwargs["output_name"], expected_leaf)
                    self.assertEqual(listeners.call_count, 2)
                self.assertEqual(write.call_count, 0 if phase == "replaced-before-read" else 1)

    def test_emulator_state_probes_preserve_native_arguments_and_first_failure(self) -> None:
        guest_bin = self.root / "state-native-bin"
        guest_bin.mkdir()
        calls = self.root / "state-native-calls.txt"
        script = r'''#!/bin/sh
tool=${0##*/}
printf '%s %s\n' "$tool" "$*" >>"$QPERIAPT_TEST_CALLS"
printf 'native fixture %s\n' "$*"
case "$tool" in
    cat)
        case "$1" in
            /proc/vmstat) exit "$QPERIAPT_TEST_VMSTAT_STATUS" ;;
            /proc/zoneinfo) exit "$QPERIAPT_TEST_ZONEINFO_STATUS" ;;
        esac ;;
    df) exit "$QPERIAPT_TEST_DF_STATUS" ;;
    ps) exit "$QPERIAPT_TEST_PS_STATUS" ;;
esac
'''
        for name in ("cat", "df", "getprop", "ps"):
            path = guest_bin / name
            path.write_text(script)
            path.chmod(0o700)
        argv = commands._emulator_state_argv(self.load_capability())
        program = " ".join(argv[argv.index("shell") + 1:])
        for vmstat_status, zoneinfo_status, df_status, ps_status, expected in (
            (0, 0, 0, 0, 0), (0, 0, 7, 9, 7),
            (13, 5, 7, 9, 13), (0, 5, 7, 9, 5),
        ):
            calls.write_text("")
            result = self.run_guest_fixture(
                ["/bin/sh", "-c", program],
                {"PATH": str(guest_bin) + ":/usr/bin:/bin", "QPERIAPT_TEST_CALLS": str(calls),
                     "QPERIAPT_TEST_VMSTAT_STATUS": str(vmstat_status),
                     "QPERIAPT_TEST_ZONEINFO_STATUS": str(zoneinfo_status),
                     "QPERIAPT_TEST_DF_STATUS": str(df_status), "QPERIAPT_TEST_PS_STATUS": str(ps_status)},
            )
            self.assertEqual(result.returncode, expected, result.stderr)
            status, payload = commands._parse_guest_completion(result.stdout, self.run_id, "emulator-state")
            self.assertEqual(status, expected)
            self.assertIn(f"QPERIAPT_STATE_STATUS:memory-vmstat:{vmstat_status}".encode(), payload)
            self.assertIn(f"QPERIAPT_STATE_STATUS:memory-zones:{zoneinfo_status}".encode(), payload)
            self.assertEqual(payload.count(b"QPERIAPT_STATE_STATUS:"), 13)
            self.assertTrue(payload.startswith(b"QPERIAPT_EMULATOR_STATE_VERSION=2\n"))
            self.assertIn(f"QPERIAPT_STATE_STATUS:data-space:{df_status}".encode(), payload)
            self.assertIn(f"QPERIAPT_STATE_STATUS:processes:{ps_status}".encode(), payload)
            self.assertEqual(calls.read_text().splitlines(), [
                "cat /proc/sys/kernel/random/boot_id", "cat /proc/uptime", "cat /proc/meminfo",
                "cat /proc/vmstat", "cat /proc/zoneinfo",
                "df /data", "cat /proc/mounts", "getprop ro.crypto.state", "getprop vold.decrypt",
                "getprop ro.zygote", "getprop init.svc.zygote",
                "getprop init.svc.zygote_secondary", "ps ",
            ])

    def test_memory_runtime_probe_reads_fixed_inputs_and_keeps_first_failure(self) -> None:
        guest_bin = self.root / "memory-runtime-native-bin"
        guest_bin.mkdir()
        calls = self.root / "memory-runtime-native-calls.txt"
        for name in ("uname", "getconf", "getprop"):
            probe = guest_bin / name
            probe.write_text('''#!/bin/sh
name=${0##*/}
printf '%s %s\\n' "$name" "$*" >>"$QPERIAPT_TEST_CALLS"
case "$name" in
  uname) printf 'kernel fixture\\n'; exit "$QPERIAPT_TEST_KERNEL_STATUS" ;;
  getconf) printf '16384\\n' ;;
  getprop)
    case "$1" in
      ro.build.fingerprint) printf 'build fingerprint fixture\\n' ;;
      ro.system.build.fingerprint) printf 'system fingerprint fixture\\n'; exit "$QPERIAPT_TEST_BINARY_STATUS" ;;
      *) exit 64 ;;
    esac ;;
esac
''')
            probe.chmod(0o700)
        argv = commands._emulator_memory_runtime_argv(self.load_capability())
        program = " ".join(argv[argv.index("shell") + 1:])
        for kernel_status, binary_status in ((0, 0), (7, 0), (0, 11), (7, 11)):
            calls.write_text("")
            result = self.run_guest_fixture(
                ["/bin/sh", "-c", program],
                {"PATH": str(guest_bin) + ":/usr/bin:/bin", "QPERIAPT_TEST_CALLS": str(calls),
                 "QPERIAPT_TEST_KERNEL_STATUS": str(kernel_status),
                 "QPERIAPT_TEST_BINARY_STATUS": str(binary_status)},
            )
            expected = kernel_status or binary_status
            self.assertEqual(result.returncode, expected, result.stderr)
            status, body = commands._parse_guest_completion(result.stdout, self.run_id, "memory-runtime")
            self.assertEqual(status, expected)
            self.assertTrue(body.startswith(b"QPERIAPT_EMULATOR_MEMORY_RUNTIME_VERSION=2\n"))
            self.assertEqual(body.count(b"QPERIAPT_STATE_STATUS:"), 4)
            self.assertIn(f"QPERIAPT_STATE_STATUS:system-build-fingerprint:{binary_status}".encode(), body)
            self.assertEqual(calls.read_text().splitlines(), [
                "uname -r", "getconf PAGE_SIZE", "getprop ro.build.fingerprint",
                "getprop ro.system.build.fingerprint",
            ])

    def test_app_exit_info_probe_keeps_exact_package_and_native_failure(self) -> None:
        guest_bin = self.root / "exit-info-native-bin"
        guest_bin.mkdir()
        calls = self.root / "exit-info-native-calls.txt"
        probe = guest_bin / "dumpsys"
        probe.write_text('''#!/bin/sh
printf '%s\\n' "$@" >"$QPERIAPT_TEST_CALLS"
printf 'native exit history fixture\\n'
exit "$QPERIAPT_TEST_DUMP_STATUS"
''')
        probe.chmod(0o700)
        argv = commands._emulator_app_exit_info_argv(self.load_capability())
        program = " ".join(argv[argv.index("shell") + 1:])
        for status in (0, 7):
            result = self.run_guest_fixture(
                ["/bin/sh", "-c", program],
                {"PATH": str(guest_bin) + ":/usr/bin:/bin", "QPERIAPT_TEST_CALLS": str(calls),
                     "QPERIAPT_TEST_DUMP_STATUS": str(status)},
            )
            self.assertEqual(result.returncode, status, result.stderr)
            remote_status, body = commands._parse_guest_completion(result.stdout, self.run_id, "app-exit-info")
            self.assertEqual(remote_status, status)
            self.assertEqual(body, b"native exit history fixture\n")
            self.assertEqual(calls.read_text().splitlines(), ["activity", "exit-info", commands.PACKAGE])

    def test_guest_state_timeout_closes_descendants_before_directory_cleanup(self) -> None:
        guest_bin = self.root / "blocked-state-bin"
        guest_bin.mkdir()
        gate = self.root / "state-gate"
        os.mkfifo(gate, 0o600)
        ready = self.root / "state-probe-ready"
        for name in ("cat", "df", "getprop", "ps"):
            path = guest_bin / name
            path.write_text('#!/bin/sh\nif [ "${0##*/}" = df ]; then\n'
                            'printf ready > "$QPERIAPT_TEST_READY"\n'
                            'read -r release < "$QPERIAPT_TEST_GATE"\nfi\nexit 0\n')
            path.chmod(0o700)
        argv = commands._emulator_state_argv(self.load_capability())
        program = " ".join(argv[argv.index("shell") + 1:])
        try:
            with self.assertRaises(BoundedProcessError) as raised:
                self.run_guest_fixture(
                    ["/bin/sh", "-c", program],
                    {"PATH": str(guest_bin) + ":/usr/bin:/bin",
                     "QPERIAPT_TEST_READY": str(ready), "QPERIAPT_TEST_GATE": str(gate)},
                )
            self.assertEqual(raised.exception.kind, "timeout")
            self.assertFalse(raised.exception.cleanup_ambiguous)
            self.assertEqual(ready.read_text(), "ready")
        finally:
            # Release a surviving fixture even when a regression makes the
            # assertion fail; never leave it writing into the next test.
            try:
                descriptor = os.open(gate, os.O_WRONLY | os.O_NONBLOCK)
            except OSError as exc:
                if exc.errno != errno.ENXIO:
                    raise
                survived = False
            else:
                survived = True
                try:
                    os.write(descriptor, b"release\n")
                finally:
                    os.close(descriptor)
        self.assertFalse(survived, "guest descendant survived the timeout")

    def test_emulator_state_capture_requires_completion_and_keeps_distinct_files(self) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        context = commands.RecoveryContext(
            layout=self.layout, capability=commands._recovery_adb_capability(self.layout, receipt),
            launcher=receipt.launcher_path, backend=receipt.backend_path, current_boot=True,
        )
        identity = commands.ProcessIdentity(
            pid=receipt.pid, uid=receipt.uid, started_at=receipt.started_at,
            started_subsecond=receipt.started_subsecond, executable=receipt.backend_path,
        )
        for operation, leaf, kind, marker, limit in (
            (commands.AndroidOperation.CAPTURE_EMULATOR_BASELINE, "emulator-state-before.txt", "emulator-state", "QPERIAPT_EMULATOR_STATE_EXIT", 65536),
            (commands.AndroidOperation.CAPTURE_EMULATOR_FAILURE_STATE, "emulator-state-failure.txt", "emulator-state", "QPERIAPT_EMULATOR_STATE_EXIT", 65536),
            (commands.AndroidOperation.CAPTURE_EMULATOR_RECOVERY_STATE, "emulator-state-recovery.txt", "emulator-state", "QPERIAPT_EMULATOR_STATE_EXIT", 65536),
            (commands.AndroidOperation.CAPTURE_EMULATOR_APP_EXIT_INFO, "emulator-app-exit-info.txt", "app-exit-info", "QPERIAPT_APP_EXIT_INFO_EXIT", 1048576),
            (commands.AndroidOperation.CAPTURE_EMULATOR_MEMORY_RUNTIME, "emulator-memory-runtime.txt", "memory-runtime", "QPERIAPT_EMULATOR_MEMORY_RUNTIME_EXIT", 4194304),
        ):
            for remote_status, crlf in ((0, False), (0, True), (7, False), (None, False)):
                raw = b"native diagnostic body\n"
                if remote_status is not None:
                    raw += f"\n{marker}:{self.run_id}:{remote_status}\n".encode()
                if crlf:
                    raw = raw.replace(b"\n", b"\r\n")

                def write_fixture(*args, **kwargs):
                    path = self.proof / kwargs["output_name"]
                    path.write_bytes(raw)
                    path.chmod(0o600)
                    # Simulate only legacy adb's loss of the guest exit code.
                    return BoundedResult(0)

                with (
                    self.subTest(operation=operation, remote_status=remote_status, crlf=crlf),
                    mock.patch.object(commands, "_validate_recovery_receipt", return_value=context),
                    mock.patch.object(commands, "_same_receipt_process", return_value=identity),
                    mock.patch.object(commands, "_verify_recovery_listeners") as listeners,
                    mock.patch.object(commands, "write_stdout_at", side_effect=write_fixture) as write,
                ):
                    if remote_status is None:
                        with self.assertRaisesRegex(commands.AndroidCommandError, kind + " output is malformed"):
                            self.invoke(operation)
                    else:
                        self.assertEqual(self.invoke(operation), BoundedResult(remote_status))
                    self.assertEqual(write.call_args.kwargs["output_name"], leaf)
                    self.assertLessEqual(write.call_args.kwargs["timeout_seconds"], 15)
                    self.assertEqual(write.call_args.kwargs["maximum_bytes"], limit)
                    self.assertEqual(write.call_args.kwargs["stderr"], subprocess.STDOUT)
                    self.assertEqual(listeners.call_count, 2)

    def test_modern_adb_diagnostic_failure_retains_output_and_fails(self) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        context = commands.RecoveryContext(
            layout=self.layout, capability=commands._recovery_adb_capability(self.layout, receipt),
            launcher=receipt.launcher_path, backend=receipt.backend_path, current_boot=True,
        )
        identity = commands.ProcessIdentity(
            pid=receipt.pid, uid=receipt.uid, started_at=receipt.started_at,
            started_subsecond=receipt.started_subsecond, executable=receipt.backend_path,
        )
        payload = (b"native diagnostic refusal\n"
                   + f"\nQPERIAPT_EMULATOR_MEMORY_RUNTIME_EXIT:{self.run_id}:7\n".encode())
        real_write = commands.write_stdout_at

        def modern_adb_fixture(_argv, **kwargs):
            # Use the real bounded writer and a real nonzero child; only the
            # transport response is a fixture, not an emulator qualification.
            return real_write(
                [sys.executable, "-I", "-S", "-c",
                 f"import sys; sys.stdout.buffer.write({payload!r}); raise SystemExit(7)"],
                **kwargs,
            )

        with (
            mock.patch.object(commands, "_validate_recovery_receipt", return_value=context),
            mock.patch.object(commands, "_same_receipt_process", return_value=identity),
            mock.patch.object(commands, "_verify_recovery_listeners") as listeners,
            mock.patch.object(commands, "write_stdout_at", side_effect=modern_adb_fixture),
        ):
            result = self.invoke(commands.AndroidOperation.CAPTURE_EMULATOR_MEMORY_RUNTIME)
        self.assertEqual(result.returncode, 7)
        self.assertEqual((self.proof / "emulator-memory-runtime.txt").read_bytes(), payload)
        self.assertEqual(listeners.call_count, 2)

    def test_parser_rejects_unknown_operation_and_extra_arguments(self) -> None:
        diagnostics = io.StringIO()
        with (
            contextlib.redirect_stderr(diagnostics),
            self.assertRaises(SystemExit) as unknown,
        ):
            commands.main(["invoke", "shell", "--run-id", self.layout.run_id])
        self.assertEqual(unknown.exception.code, 2)
        with (
            contextlib.redirect_stderr(diagnostics),
            self.assertRaises(SystemExit) as extra,
        ):
            commands.main(
                [
                    "invoke",
                    "device-state",
                    "--run-id",
                    self.layout.run_id,
                    "--",
                    "/bin/sh",
                ]
            )
        self.assertEqual(extra.exception.code, 2)

    def test_public_isolation_action_rejects_internal_checkpoints(self) -> None:
        parser = commands._build_parser()
        for checkpoint in ("emulator_pre_exec", "runtime_post_cleanup"):
            with (
                self.subTest(checkpoint=checkpoint),
                contextlib.redirect_stderr(io.StringIO()),
                self.assertRaises(SystemExit) as rejected,
            ):
                parser.parse_args(
                    [
                        "record-adb-isolation-checkpoint",
                        "--run-id",
                        self.run_id,
                        "--checkpoint",
                        checkpoint,
                    ]
                )
            self.assertEqual(rejected.exception.code, 2)
        with self.assertRaisesRegex(commands.AndroidCommandError, "not exposed"):
            commands.record_adb_isolation_checkpoint(
                self.run_id,
                commands.AdbIsolationCheckpoint.EMULATOR_PRE_EXEC,
            )

    def test_preexec_checkpoint_has_one_internal_production_callsite(self) -> None:
        source = pathlib.Path(commands.__file__).read_text(encoding="utf-8")
        self.assertEqual(
            source.count("record_pre_exec_adb_isolation_checkpoint("),
            1,
        )

    def test_account_state_and_lane_lock_are_fixed_private_and_stable(self) -> None:
        state_path = state.account_state_directory()
        lock = state.lane_lock_path()
        self.assertEqual(state_path.parent, self.account_state_parent)
        self.assertEqual(lock, state_path / state.LANE_LOCK_LEAF)
        self.assertEqual(stat.S_IMODE(state_path.stat().st_mode), 0o700)
        lock_metadata = lock.stat()
        self.assertEqual(stat.S_IMODE(lock_metadata.st_mode), 0o600)
        self.assertEqual(lock_metadata.st_uid, os.geteuid())
        before = (lock_metadata.st_dev, lock_metadata.st_ino)
        state.ensure_account_state()
        after_metadata = lock.stat()
        self.assertEqual(before, (after_metadata.st_dev, after_metadata.st_ino))

    def test_avd_home_path_cli_prints_only_fixed_absent_leaf(self) -> None:
        expected = state.account_state_directory() / state.AVD_HOME_LEAF
        self.assertFalse(os.path.lexists(expected))
        output = io.StringIO()
        with contextlib.redirect_stdout(output):
            self.assertEqual(commands.main(["avd-home-path"]), 0)
        self.assertEqual(output.getvalue(), f"{expected}\n")
        self.assertFalse(os.path.lexists(expected))
        with (
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as rejected,
        ):
            commands.main(["avd-home-path", "--path", str(self.root / "other")])
        self.assertEqual(rejected.exception.code, 2)

    def test_runtime_avd_name_cli_prints_only_code_owned_mapping(self) -> None:
        with mock.patch.object(
            state,
            "ADB_PROFILE_PATHS",
            {
                "macos-account": self.adb,
                "linux-system": self.adb,
                "linux-opt": self.adb,
            },
        ):
            for profile, abi, expected in (
                ("macos-account", "arm64-v8a", "QPeriapt_Release_16K_API_35_V1"),
                ("linux-system", "x86_64", "QPeriapt_Release_16K_API_35_CI_V1"),
            ):
                with self.subTest(profile=profile, abi=abi):
                    output = io.StringIO()
                    with contextlib.redirect_stdout(output):
                        self.assertEqual(
                            commands.main(
                                [
                                    "runtime-avd-name",
                                    "--adb-profile",
                                    profile,
                                    "--device-abi",
                                    abi,
                                ]
                            ),
                            0,
                        )
                    self.assertEqual(output.getvalue(), f"{expected}\n")
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(commands.main([
                    "runtime-avd-name", "--adb-profile", "linux-system",
                    "--device-abi", "x86_64", "--runtime-profile", "api23-4k",
                ]), 0)
            self.assertEqual(output.getvalue(), "QPeriapt_SDK_4K_API_23_CI_V1\n")
            with self.assertRaisesRegex(
                state.AndroidRuntimeStateError,
                "no fixed AVD selection",
            ):
                commands.main(
                    [
                        "runtime-avd-name",
                        "--adb-profile",
                        "linux-opt",
                        "--device-abi",
                        "x86_64",
                    ]
                )
        with (
            contextlib.redirect_stderr(io.StringIO()),
            self.assertRaises(SystemExit) as rejected,
        ):
            commands.main(
                [
                    "emulator-nodaemon",
                    "--run-id",
                    self.layout.run_id,
                    "--device-abi",
                    "arm64-v8a",
                    "--avd-name",
                    "QPeriapt_Release_16K_API_35_V1",
                ]
            )
        self.assertEqual(rejected.exception.code, 2)

    def test_process_identity_binds_pid_uid_start_and_executable_without_environment(
        self,
    ) -> None:
        identity = commands.process_snapshot(os.getpid())
        self.assertEqual(identity.pid, os.getpid())
        self.assertEqual(identity.uid, os.geteuid())
        self.assertGreater(identity.started_at, 0)
        self.assertTrue(identity.executable.is_absolute())
        self.assertEqual(
            identity.token,
            f"{identity.pid}:{identity.uid}:{identity.started_at}:"
            f"{identity.started_subsecond}",
        )
        parsed = parse_process_identity_token(identity.token)
        self.assertEqual(
            (parsed.pid, parsed.uid, parsed.started_at, parsed.started_subsecond),
            (
                identity.pid,
                identity.uid,
                identity.started_at,
                identity.started_subsecond,
            ),
        )
        for invalid in (
            "1:0:1:0",
            "02:0:1:0",
            "2:0:0:0",
            "2:0:1:1000000",
            "2:0:1:00",
            True,
        ):
            with (
                self.subTest(invalid=invalid),
                self.assertRaises(commands.ProcessIdentityError),
            ):
                parse_process_identity_token(invalid)
        with self.assertRaises(commands.ProcessIdentityError):
            commands.process_snapshot(1)

    def test_process_execution_snapshot_is_typed_and_identity_stable(self) -> None:
        execution = commands.execution_snapshot(os.getpid())
        self.assertEqual(execution.identity.token, commands.process_snapshot(os.getpid()).token)
        self.assertTrue(execution.argv)
        self.assertTrue(dict(execution.environment))
        with self.assertRaises(TypeError):
            execution.environment["MUTATION"] = "forbidden"  # type: ignore[index]

    def test_process_execution_parser_rejects_non_utf8_and_duplicate_environment(
        self,
    ) -> None:
        identity = commands.process_snapshot(os.getpid())
        for argv, environment, message in (
            ((b"python", b"\xff"), (b"A=1",), "argument is not UTF-8"),
            ((b"python",), (b"A=1", b"A=2"), "duplicate"),
            ((b"python",), (b"MALFORMED",), "malformed"),
        ):
            with (
                self.subTest(message=message),
                self.assertRaisesRegex(commands.ProcessIdentityError, message),
            ):
                process_identity._execution_from_parts(identity, argv, environment)

    def test_emulator_routing_accepts_launcher_nonrouting_environment_only(
        self,
    ) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        capability = self.load_capability()
        identity = commands.ProcessIdentity(
            pid=receipt.pid,
            uid=receipt.uid,
            started_at=receipt.started_at,
            started_subsecond=receipt.started_subsecond,
            executable=receipt.backend_path,
        )
        argv = (
            str(receipt.backend_path),
            "-no-direct-adb",
            "-adb-path",
            str(capability.adb_snapshot_path),
        )
        environment = {
            **commands._emulator_environment(capability),
            "MESA_RGB_VISUAL": "TrueColor 24",
            "ANDROID_EMULATOR_LAUNCHER_DIR": str(receipt.launcher_path.parent),
            "DYLD_LIBRARY_PATH": "/fixed/sdk/lib64",
        }
        self.assertTrue(
            commands.FORBIDDEN_EMULATOR_AVD_SELECTOR_ENVIRONMENT.isdisjoint(
                commands._emulator_environment(capability)
            )
        )
        execution = ProcessExecutionSnapshot(identity, argv, environment)
        digest = commands._validate_emulator_execution_routing(
            execution,
            receipt=receipt,
            capability=capability,
        )
        self.assertEqual(
            digest,
            commands.emulator_routing_environment_sha256(
                commands._emulator_environment(capability)
            ),
        )
        for label, avd_environment in (
            (
                "missing",
                {
                    name: value
                    for name, value in environment.items()
                    if name != "ANDROID_AVD_HOME"
                },
            ),
            (
                "wrong",
                {
                    **environment,
                    "ANDROID_AVD_HOME": str(self.root / "ambient-avd-home"),
                },
            ),
        ):
            with (
                self.subTest(label=label),
                self.assertRaisesRegex(
                    commands.AndroidCommandError,
                    "routing environment projection differs",
                ),
            ):
                commands._validate_emulator_execution_routing(
                    ProcessExecutionSnapshot(identity, argv, avd_environment),
                    receipt=receipt,
                    capability=capability,
                )
        for name in ("ADB_TRACE", "ANDROID_ADB_SERVER_ADDRESS"):
            with (
                self.subTest(name=name),
                self.assertRaisesRegex(commands.AndroidCommandError, "forbidden"),
            ):
                commands._validate_emulator_execution_routing(
                    ProcessExecutionSnapshot(
                        identity,
                        argv,
                        {**environment, name: "forbidden"},
                    ),
                    receipt=receipt,
                    capability=capability,
                )
        for name in sorted(
            commands.FORBIDDEN_EMULATOR_AVD_SELECTOR_ENVIRONMENT
        ):
            with (
                self.subTest(name=name),
                self.assertRaisesRegex(
                    commands.AndroidCommandError,
                    "forbidden AVD selector variables",
                ),
            ):
                commands._validate_emulator_execution_routing(
                    ProcessExecutionSnapshot(
                        identity,
                        argv,
                        {**environment, name: "/unverified-avd-root"},
                    ),
                    receipt=receipt,
                    capability=capability,
                )

    def test_loopback_probe_requires_refusal_on_both_fixed_ports_and_families(
        self,
    ) -> None:
        probes: list[object] = []

        class Probe:
            def __init__(self, family: int, kind: int) -> None:
                self.family = family
                self.kind = kind
                self.timeout: float | None = None
                self.address: object = None
                probes.append(self)

            def settimeout(self, timeout: float) -> None:
                self.timeout = timeout

            def connect_ex(self, address: object) -> int:
                self.address = address
                return commands.errno.ECONNREFUSED

            def close(self) -> None:
                return None

        with mock.patch.object(commands.socket, "socket", side_effect=Probe):
            observation = commands.probe_adb_loopback_absence()
        self.assertEqual(
            observation.ports_payload(),
            {
                "5037": {"ipv4": "connection_refused", "ipv6": "connection_refused"},
                "5586": {"ipv4": "connection_refused", "ipv6": "connection_refused"},
            },
        )
        self.assertEqual(
            [(probe.family, probe.address, probe.timeout) for probe in probes],
            [
                (socket.AF_INET, ("127.0.0.1", 5037), 1.0),
                (socket.AF_INET6, ("::1", 5037, 0, 0), 1.0),
                (socket.AF_INET, ("127.0.0.1", 5586), 1.0),
                (socket.AF_INET6, ("::1", 5586, 0, 0), 1.0),
            ],
        )

    def test_loopback_probe_rejects_occupied_or_unobservable_endpoint(self) -> None:
        class Probe:
            def settimeout(self, _timeout: float) -> None:
                return None

            def connect_ex(self, _address: object) -> int:
                return 0

            def close(self) -> None:
                return None

        with (
            mock.patch.object(commands.socket, "socket", return_value=Probe()),
            self.assertRaisesRegex(commands.AndroidEmulatorControlError, "did not refuse"),
        ):
            commands.probe_adb_loopback_absence()

    def test_owned_emulator_routing_receipt_is_live_bound_and_no_replace(self) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        capability = self.load_capability()
        status = self.proof / "adb-server-status-registered.txt"
        status.write_text(
            f'executable_absolute_path: "{capability.adb_snapshot_path}"\n'
            f'keystore_path: "{capability.vendor_key}"\n'
            "mdns_enabled: false\n"
        )
        status.chmod(0o600)
        listener = self.proof / "adb-listener-registered.txt"
        listener.write_text(
            f"p{receipt.adb_server_pid}\n"
            f"u{receipt.uid}\n"
            "f7\n"
            f"n{capability.socket_path}\n"
        )
        listener.chmod(0o600)
        identity = commands.ProcessIdentity(
            pid=receipt.pid,
            uid=receipt.uid,
            started_at=receipt.started_at,
            started_subsecond=receipt.started_subsecond,
            executable=receipt.backend_path,
        )
        execution = ProcessExecutionSnapshot(
            identity,
            (
                str(receipt.backend_path),
                "-no-direct-adb",
                "-adb-path",
                str(capability.adb_snapshot_path),
            ),
            commands._emulator_environment(capability),
        )
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
            mock.patch.object(commands, "execution_snapshot", return_value=execution) as live,
        ):
            path = commands.record_owned_emulator_routing(self.run_id)
            with self.assertRaises(FileExistsError):
                commands.record_owned_emulator_routing(self.run_id)
        self.assertEqual(live.call_count, 4)
        self.assertEqual(path, self.proof / "emulator-routing.json")
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        value = json.loads(path.read_text())
        self.assertEqual(
            set(value),
            {
                "schema",
                "kind",
                "run_id",
                "mode",
                "adb_snapshot_sha256",
                "routing_environment_sha256",
                "transport_binding_sha256",
                "private_adb",
                "native_notifier_port",
                "private_socket_kind",
                "raw_paths_recorded",
            },
        )
        self.assertEqual(value["native_notifier_port"], 5586)
        self.assertFalse(value["raw_paths_recorded"])
        self.assertNotIn(str(capability.socket_path), path.read_text())

    def test_lane_lock_descriptor_requires_the_fixed_held_open_description(
        self,
    ) -> None:
        import fcntl

        lock_fd = os.open(state.lane_lock_path(), os.O_RDWR | os.O_CLOEXEC)
        self.addCleanup(os.close, lock_fd)
        with (
            mock.patch.object(state, "LANE_LOCK_FD", lock_fd),
            self.assertRaisesRegex(state.AndroidRuntimeStateError, "is not held"),
        ):
            state.validate_lane_lock_descriptor(lock_fd)

        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with mock.patch.object(state, "LANE_LOCK_FD", lock_fd):
            state.validate_lane_lock_descriptor(lock_fd)

        unlocked_same_inode_fd = os.open(
            state.lane_lock_path(), os.O_RDWR | os.O_CLOEXEC
        )
        self.addCleanup(os.close, unlocked_same_inode_fd)
        with (
            mock.patch.object(state, "LANE_LOCK_FD", unlocked_same_inode_fd),
            self.assertRaisesRegex(
                (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                "does not hold its lock",
            ),
        ):
            state.validate_lane_lock_descriptor(unlocked_same_inode_fd)

        other = self.root / "other-lock"
        other.write_bytes(b"")
        other.chmod(0o600)
        other_fd = os.open(other, os.O_RDWR | os.O_CLOEXEC)
        self.addCleanup(os.close, other_fd)
        fcntl.flock(other_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with (
            mock.patch.object(state, "LANE_LOCK_FD", other_fd),
            self.assertRaisesRegex(
                state.AndroidRuntimeStateError, "differs from the fixed"
            ),
        ):
            state.validate_lane_lock_descriptor(other_fd)

    def test_lane_lock_descriptor_survives_real_exec_as_fd9(self) -> None:
        import fcntl

        lock_fd = os.open(state.lane_lock_path(), os.O_RDWR | os.O_CLOEXEC)
        self.addCleanup(os.close, lock_fd)
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        script = (
            "import os, pathlib, sys\n"
            "import android_runtime_state as state\n"
            "source=int(sys.argv[2])\n"
            "if source != 9: os.dup2(source, 9)\n"
            "os.set_inheritable(9, False)\n"
            "state.ACCOUNT_HOME=pathlib.Path(sys.argv[1])\n"
            "state.validate_lane_lock_descriptor()\n"
        )
        result = subprocess.run(
            [sys.executable, "-B", "-c", script, str(self.root), str(lock_fd)],
            env={"PYTHONPATH": str(pathlib.Path(commands.__file__).parent)},
            pass_fds=(lock_fd,),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode("utf-8"))

    def test_lane_lock_rejects_mode_symlink_and_replaceable_parent(self) -> None:
        lock = state.lane_lock_path()
        lock.chmod(0o644)
        with self.assertRaises(
            (commands.EvidenceIOError, state.AndroidRuntimeStateError)
        ):
            state.ensure_account_state()
        lock.chmod(0o600)
        lock.unlink()
        replacement = self.root / "replacement-lock"
        replacement.write_bytes(b"")
        replacement.chmod(0o600)
        lock.symlink_to(replacement)
        with self.assertRaises(
            (OSError, commands.AndroidCommandError, state.AndroidRuntimeStateError)
        ):
            state.ensure_account_state()
        lock.unlink()
        state.ensure_account_state()
        self.account_state_parent.chmod(0o770)
        with self.assertRaisesRegex(
            state.AndroidRuntimeStateError, "not group/other writable"
        ):
            state.ensure_account_state()

    def test_recovery_rejects_group_writable_account_home_before_state_access(
        self,
    ) -> None:
        self.root.chmod(0o770)
        try:
            with (
                mock.patch.object(state, "validate_lane_lock_descriptor"),
                self.assertRaisesRegex(
                    (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                    "not group/other writable",
                ),
            ):
                commands.recover_owned_runtime()
        finally:
            self.root.chmod(0o700)

    def test_owned_runtime_receipt_is_strict_private_and_exactly_retired(self) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        path = state.owned_runtime_receipt_path()
        metadata = path.stat()
        self.assertEqual(stat.S_IMODE(metadata.st_mode), 0o600)
        self.assertEqual(metadata.st_uid, os.geteuid())
        value = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(set(value), state.OWNED_RUNTIME_RECEIPT_FIELDS)
        self.assertNotIn("private-token", path.read_text(encoding="utf-8"))
        self.assertNotIn("console_auth_token", value)
        self.assertIn("console_auth_token_sha256", value)
        self.assertEqual(receipt.run_id, self.layout.run_id)

        changed = dict(value)
        changed["unexpected"] = True
        path.write_text(json.dumps(changed), encoding="utf-8")
        path.chmod(0o600)
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            self.assertRaisesRegex(
                state.AndroidRuntimeStateError, "changed before retirement"
            ),
        ):
            state.retire_owned_runtime_receipt(receipt)
        self.assertTrue(path.exists())

    def test_owned_runtime_receipt_rejects_schema_modes_and_symlink(self) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        path = state.owned_runtime_receipt_path()
        original = path.read_bytes()
        mutations = (
            lambda value: value.update({"unexpected": True}),
            lambda value: value.update({"schema_version": True}),
            lambda value: value.update({"process_identity": "1:2:3:4"}),
            lambda value: value.update({"launcher_path": "/tmp/../tmp/emulator"}),
        )
        for mutate in mutations:
            with self.subTest(mutate=mutate):
                value = json.loads(original)
                mutate(value)
                path.write_text(json.dumps(value), encoding="utf-8")
                path.chmod(0o600)
                with self.assertRaises(
                    (commands.AndroidCommandError, state.AndroidRuntimeStateError)
                ):
                    state.load_owned_runtime_receipt()
        path.write_bytes(original)
        path.chmod(0o644)
        with self.assertRaises(
            (commands.AndroidCommandError, state.AndroidRuntimeStateError)
        ):
            state.load_owned_runtime_receipt()
        path.unlink()
        target = self.root / "receipt-target"
        target.write_bytes(original)
        target.chmod(0o600)
        path.symlink_to(target)
        with self.assertRaises(
            (commands.AndroidCommandError, state.AndroidRuntimeStateError)
        ):
            state.load_owned_runtime_receipt()
        self.assertEqual(
            receipt.process_identity, f"{os.getpid()}:{os.geteuid()}:123456:789"
        )

    def test_receipt_create_is_no_replace_and_fsync_failure_removes_partial_file(
        self,
    ) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        path = state.owned_runtime_receipt_path()
        original = path.read_bytes()
        with self.assertRaisesRegex(
            (commands.AndroidCommandError, state.AndroidRuntimeStateError),
            "already exists",
        ):
            state._write_owned_runtime_receipt({"invalid": True})
        self.assertEqual(path.read_bytes(), original)
        with mock.patch.object(state, "validate_lane_lock_descriptor"):
            state.retire_owned_runtime_receipt(receipt)

        real_fsync = os.fsync
        calls = 0

        def fail_first_fsync(descriptor: int) -> None:
            nonlocal calls
            calls += 1
            if calls == 1:
                raise OSError("injected receipt fsync failure")
            real_fsync(descriptor)

        payload_receipt = self.create_active_emulator_runtime_receipt()
        payload = json.loads(path.read_text(encoding="utf-8"))
        with mock.patch.object(state, "validate_lane_lock_descriptor"):
            state.retire_owned_runtime_receipt(payload_receipt)
        with (
            mock.patch.object(commands.os, "fsync", side_effect=fail_first_fsync),
            self.assertRaisesRegex(OSError, "injected receipt fsync failure"),
        ):
            state._write_owned_runtime_receipt(payload)
        self.assertFalse(path.exists())

    def test_recovery_removes_only_strict_private_abandoned_receipt_stages(
        self,
    ) -> None:
        state_path = state.account_state_directory()
        stages = (
            state_path / f".{state.OWNED_RUNTIME_RECEIPT_LEAF}.pending-424242",
            state_path / f".{state.OWNED_RUNTIME_RECEIPT_LEAF}.replace-424243",
        )
        for stage in stages:
            stage.write_bytes(b"abandoned receipt stage\n")
            stage.chmod(0o600)
        unrelated = state_path / ".unrelated.pending-424242"
        unrelated.write_bytes(b"keep\n")
        unrelated.chmod(0o600)
        with mock.patch.object(state, "validate_lane_lock_descriptor"):
            self.assertEqual(commands.recover_owned_runtime(), "none")
        self.assertTrue(unrelated.exists())
        self.assertTrue(all(not stage.exists() for stage in stages))

    def test_recovery_fails_closed_on_malformed_or_unsafe_receipt_stage(self) -> None:
        state_path = state.account_state_directory()
        malformed = (
            state_path / f".{state.OWNED_RUNTIME_RECEIPT_LEAF}.pending-not-a-pid"
        )
        malformed.write_bytes(b"malformed stage\n")
        malformed.chmod(0o600)
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            self.assertRaisesRegex(
                (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                "filename is malformed",
            ),
        ):
            commands.recover_owned_runtime()
        self.assertTrue(malformed.exists())
        malformed.unlink()

        unsafe = state_path / f".{state.OWNED_RUNTIME_RECEIPT_LEAF}.replace-424244"
        unsafe.write_bytes(b"unsafe stage\n")
        unsafe.chmod(0o644)
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            self.assertRaises(commands.EvidenceIOError),
        ):
            commands.recover_owned_runtime()
        self.assertTrue(unsafe.exists())

    def test_emulator_guest_logcat_does_not_replace_existing_observations(self) -> None:
        path = commands._prepare_emulator_guest_logcat(self.layout)
        self.assertEqual(path, self.proof / "emulator-guest-logcat.txt")
        self.assertEqual(path.stat().st_mode & 0o777, 0o600)
        path.write_bytes(b"retained diagnostic")
        with self.assertRaises(FileExistsError):
            commands._prepare_emulator_guest_logcat(self.layout)
        self.assertEqual(path.read_bytes(), b"retained diagnostic")

    def test_emulator_guest_logcat_cannot_truncate_a_symlink_target(self) -> None:
        canary = self.root / "unrelated-log-canary"
        canary.write_bytes(b"owned test canary")
        (self.proof / "emulator-guest-logcat.txt").symlink_to(canary)
        with self.assertRaises(FileExistsError):
            commands._prepare_emulator_guest_logcat(self.layout)
        self.assertEqual(canary.read_bytes(), b"owned test canary")

    def test_emulator_exec_advances_receipt_before_fixed_exec_and_preserves_failure(
        self,
    ) -> None:
        self._check_emulator_exec_boundary(
            "macos-account", "arm64-v8a", "api35-16k",
            "QPeriapt_Release_16K_API_35_V1", [],
        )

    def test_hosted_16k_emulator_has_explicit_ram_at_the_original_exec_boundary(self) -> None:
        with mock.patch.dict(state.ADB_PROFILE_PATHS, {"linux-system": self.adb}):
            self._check_emulator_exec_boundary(
                "linux-system", "x86_64", "api35-16k",
                "QPeriapt_Release_16K_API_35_CI_V1", ["-memory", "4096"],
            )

    def test_minimum_api_emulator_retains_its_configured_ram(self) -> None:
        with mock.patch.dict(state.ADB_PROFILE_PATHS, {"linux-system": self.adb}):
            self._check_emulator_exec_boundary(
                "linux-system", "x86_64", "api23-4k",
                "QPeriapt_SDK_4K_API_23_CI_V1", [],
            )

    def _check_emulator_exec_boundary(
        self, adb_profile: str, device_abi: str, runtime_profile: str,
        avd_name: str, extra_arguments: list[str],
    ) -> None:
        self.create_capability(
            adb_profile=adb_profile,
            device_kind="emulator",
            expected_serial="emulator-5584",
        )
        self.create_avd_fixture(avd_name)
        launcher = self.root / "fixed-emulator"
        backend = self.root / "fixed-emulator-backend"
        for executable in (launcher, backend):
            executable.write_bytes(b"exec fixture")
            executable.chmod(0o700)
        identity = commands.ProcessIdentity(
            pid=os.getpid(),
            uid=os.geteuid(),
            started_at=111,
            started_subsecond=222,
            executable=pathlib.Path(sys.executable).resolve(),
        )
        order: list[str] = []
        started, _server_identity = self.start_physical_adb_server_receipt(
            pid=os.getpid()
        )
        self.seal_test_runtime_receipt(started)

        def close_lock() -> None:
            self.assertTrue(state.owned_runtime_receipt_path().is_file())
            order.append("close-lock")

        def reject_exec(
            executable: str, argv: list[str], environment: dict[str, str]
        ) -> None:
            order.append("exec")
            self.assertEqual(executable, str(launcher))
            self.assertEqual(
                argv,
                [
                    str(launcher),
                    "-avd",
                    avd_name,
                    "-port",
                    "5584",
                    "-no-snapshot",
                    "-read-only",
                    "-no-window",
                    "-no-audio",
                    "-no-boot-anim",
                    "-show-kernel",
                    "-logcat",
                    "lmkd:V lowmemorykiller:V adbd:V init:I libc:F DEBUG:V AndroidRuntime:E ActivityManager:I system_server:I zygote64:I *:S",
                    "-logcat-output",
                    str(self.layout.proof / "emulator-guest-logcat.txt"),
                    "-no-direct-adb",
                    "-adb-path",
                    str(self.snapshot),
                    "-gpu",
                    "swiftshader",
                    *extra_arguments,
                ],
            )
            self.assertEqual(environment["HOME"], str(self.root))
            self.assertEqual(
                environment["ANDROID_AVD_HOME"],
                str(state.avd_home_directory()),
            )
            self.assertEqual(
                environment["ANDROID_ADB_SERVER_PORT"],
                str(state.NATIVE_ADB_NOTIFIER_PORT),
            )
            self.assertEqual(environment["ADB_SERVER_SOCKET"], self.environment["ADB_SERVER_SOCKET"])
            self.assertEqual(environment["ADB_USB"], "0")
            self.assertEqual(environment["ADB_EMU"], "0")
            self.assertNotIn("DYLD_INSERT_LIBRARIES", environment)
            raise RuntimeError("exec boundary")

        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands, "_fixed_emulator_paths", return_value=(launcher, backend)
            ),
            mock.patch.object(commands, "process_snapshot", return_value=identity),
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
            mock.patch.object(
                state, "record_pre_exec_adb_isolation_checkpoint"
            ) as checkpoint,
            mock.patch.object(
                state, "arm_lane_lock_close_on_exec", side_effect=close_lock
            ),
            mock.patch.object(commands, "_close_nonstandard_descriptors"),
            mock.patch.object(commands.os, "execve", side_effect=reject_exec),
            self.assertRaisesRegex(RuntimeError, "exec boundary"),
        ):
            commands.exec_emulator(self.layout.run_id, device_abi, runtime_profile)
        self.assertEqual(order, ["close-lock", "exec"])
        checkpoint.assert_called_once_with(
            self.layout.run_id,
        )
        self.assertTrue(state.owned_runtime_receipt_path().exists())
        receipt = state.load_owned_runtime_receipt()
        self.assertIs(receipt.phase, state.RuntimePhase.EMULATOR_CHILD_REGISTERED)  # type: ignore[union-attr]
        self.assertEqual(
            receipt.console_auth_token_identity,  # type: ignore[union-attr]
            state.ConsoleAuthTokenIdentity(
                device=self.console_token.stat().st_dev,
                inode=self.console_token.stat().st_ino,
                sha256=hashlib.sha256(self.console_token.read_bytes()).hexdigest(),
            ),
        )

    def test_emulator_exec_missing_token_keeps_sealed_receipt_and_never_execs(self) -> None:
        self.create_capability(device_kind="emulator", expected_serial="emulator-5584")
        self.create_avd_fixture()
        launcher = self.root / "fixed-emulator"
        backend = self.root / "fixed-emulator-backend"
        for executable in (launcher, backend):
            executable.write_bytes(b"exec fixture")
            executable.chmod(0o700)
        started, _server = self.start_physical_adb_server_receipt(pid=os.getpid())
        sealed = self.seal_test_runtime_receipt(started)
        self.console_token.unlink()
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands, "_fixed_emulator_paths", return_value=(launcher, backend)
            ),
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
            mock.patch.object(state, "arm_lane_lock_close_on_exec") as close_lock,
            mock.patch.object(commands.os, "execve") as execve,
            self.assertRaisesRegex(commands.AndroidCommandError, "cannot open"),
        ):
            commands.exec_emulator(self.layout.run_id, "arm64-v8a")
        receipt = state.load_owned_runtime_receipt()
        self.assertEqual(receipt.snapshot_sha256, sealed.snapshot_sha256)  # type: ignore[union-attr]
        self.assertIs(receipt.phase, state.RuntimePhase.ADB_SEALED)  # type: ignore[union-attr]
        close_lock.assert_not_called()
        execve.assert_not_called()

    def test_emulator_exec_rejects_unsafe_avd_before_receipt_mutation(self) -> None:
        self.create_capability(device_kind="emulator", expected_serial="emulator-5584")
        selected = self.create_avd_fixture()
        (selected / "config.ini").chmod(0o640)
        launcher = self.root / "fixed-emulator"
        backend = self.root / "fixed-emulator-backend"
        for executable in (launcher, backend):
            executable.write_bytes(b"exec fixture")
            executable.chmod(0o700)
        started, _server = self.start_physical_adb_server_receipt(pid=os.getpid())
        sealed = self.seal_test_runtime_receipt(started)
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands,
                "_fixed_emulator_paths",
                return_value=(launcher, backend),
            ),
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
            mock.patch.object(commands, "process_snapshot") as inspect_process,
            mock.patch.object(state, "register_emulator_child") as register,
            mock.patch.object(state, "arm_lane_lock_close_on_exec") as close_lock,
            mock.patch.object(commands.os, "execve") as execve,
            self.assertRaisesRegex(
                state.AndroidRuntimeStateError,
                "group/other permissions",
            ),
        ):
            commands.exec_emulator(
                self.layout.run_id,
                "arm64-v8a",
            )
        current = state.load_owned_runtime_receipt()
        self.assertIsNotNone(current)
        self.assertEqual(current.snapshot_sha256, sealed.snapshot_sha256)
        self.assertIs(current.phase, state.RuntimePhase.ADB_SEALED)
        inspect_process.assert_not_called()
        register.assert_not_called()
        close_lock.assert_not_called()
        execve.assert_not_called()

    def test_emulator_exec_missing_avd_home_never_inspects_or_mutates_runtime(
        self,
    ) -> None:
        self.create_capability(device_kind="emulator", expected_serial="emulator-5584")
        launcher = self.root / "fixed-emulator"
        backend = self.root / "fixed-emulator-backend"
        for executable in (launcher, backend):
            executable.write_bytes(b"exec fixture")
            executable.chmod(0o700)
        started, _server = self.start_physical_adb_server_receipt(pid=os.getpid())
        sealed = self.seal_test_runtime_receipt(started)
        self.assertFalse(os.path.lexists(state.avd_home_directory()))
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands,
                "_fixed_emulator_paths",
                return_value=(launcher, backend),
            ),
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
            mock.patch.object(commands, "process_snapshot") as inspect_process,
            mock.patch.object(commands, "_emulator_console_auth_token") as token,
            mock.patch.object(state, "register_emulator_child") as register,
            mock.patch.object(state, "arm_lane_lock_close_on_exec") as close_lock,
            mock.patch.object(commands.os, "execve") as execve,
            self.assertRaisesRegex(state.AndroidRuntimeStateError, "cannot open"),
        ):
            commands.exec_emulator(
                self.layout.run_id,
                "arm64-v8a",
            )
        current = state.load_owned_runtime_receipt()
        self.assertIsNotNone(current)
        self.assertEqual(current.snapshot_sha256, sealed.snapshot_sha256)
        self.assertIs(current.phase, state.RuntimePhase.ADB_SEALED)
        inspect_process.assert_not_called()
        token.assert_not_called()
        register.assert_not_called()
        close_lock.assert_not_called()
        execve.assert_not_called()

    def test_emulator_exec_replaced_token_keeps_sealed_receipt_and_never_execs(
        self,
    ) -> None:
        self.create_capability(device_kind="emulator", expected_serial="emulator-5584")
        self.create_avd_fixture()
        launcher = self.root / "fixed-emulator"
        backend = self.root / "fixed-emulator-backend"
        for executable in (launcher, backend):
            executable.write_bytes(b"exec fixture")
            executable.chmod(0o700)
        started, _server = self.start_physical_adb_server_receipt(pid=os.getpid())
        self.seal_test_runtime_receipt(started)
        identity = commands.ProcessIdentity(
            pid=os.getpid(),
            uid=os.geteuid(),
            started_at=111,
            started_subsecond=222,
            executable=pathlib.Path(sys.executable).resolve(),
        )
        real_executable_file_identity = commands._executable_file_identity
        replaced = False

        def replace_token_during_preflight(
            path: pathlib.Path, label: str
        ) -> tuple[int, int]:
            nonlocal replaced
            if not replaced:
                replaced = True
                self.console_token.unlink()
                self.console_token.write_bytes(b"replacement-token\n")
                self.console_token.chmod(0o600)
            return real_executable_file_identity(path, label)

        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands, "_fixed_emulator_paths", return_value=(launcher, backend)
            ),
            mock.patch.object(commands, "process_snapshot", return_value=identity),
            mock.patch.object(commands, "_validate_owned_adb_server_for_client"),
            mock.patch.object(
                commands,
                "_executable_file_identity",
                side_effect=replace_token_during_preflight,
            ),
            mock.patch.object(state, "arm_lane_lock_close_on_exec") as close_lock,
            mock.patch.object(commands.os, "execve") as execve,
            self.assertRaisesRegex(commands.AndroidCommandError, "token changed"),
        ):
            commands.exec_emulator(self.layout.run_id, "arm64-v8a")
        receipt = state.load_owned_runtime_receipt()
        self.assertIs(receipt.phase, state.RuntimePhase.ADB_SEALED)  # type: ignore[union-attr]
        self.assertIsNone(receipt.console_auth_token_identity)  # type: ignore[union-attr]
        close_lock.assert_not_called()
        execve.assert_not_called()

    def test_emulator_exec_never_replaces_an_existing_recovery_receipt(self) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(commands, "process_snapshot") as snapshot,
            mock.patch.object(state, "arm_lane_lock_close_on_exec") as close_lock,
            mock.patch.object(commands.os, "execve") as execve,
            self.assertRaisesRegex(
                (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                "not awaiting",
            ),
        ):
            commands.exec_emulator(receipt.run_id, receipt.device_abi)
        snapshot.assert_not_called()
        close_lock.assert_not_called()
        execve.assert_not_called()
        self.assertTrue(state.owned_runtime_receipt_path().exists())

    def test_pending_physical_runtime_receipt_recovers_without_emulator_actions(
        self,
    ) -> None:
        state._write_owned_runtime_receipt(
            state._runtime_recovery_payload(self.load_capability())
        )
        receipt = state.load_owned_runtime_receipt()
        self.assertIsNotNone(receipt)
        self.assertFalse(receipt.emulator_started)  # type: ignore[union-attr]
        self.assertEqual(receipt.device_kind, "physical")  # type: ignore[union-attr]
        self.assertEqual(receipt.expected_serial, "SERIAL123")  # type: ignore[union-attr]
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(commands, "_same_receipt_process") as process,
            mock.patch.object(commands, "_fixed_emulator_paths") as emulator_paths,
            mock.patch.object(commands, "run") as bounded_run,
        ):
            self.assertEqual(commands.recover_owned_runtime(), "stale-retired")
        process.assert_not_called()
        emulator_paths.assert_not_called()
        bounded_run.assert_not_called()
        self.assertFalse(state.owned_runtime_receipt_path().exists())
        self.assertFalse(self.state.exists())
        self.assertFalse(self.snapshot.exists())

    def test_pending_recovery_is_reentrant_across_partial_capability_cleanup(
        self,
    ) -> None:
        for missing in ("adb", "capability", "both"):
            with self.subTest(missing=missing):
                self.create_capability()
                state._write_owned_runtime_receipt(
                    state._runtime_recovery_payload(self.load_capability())
                )
                if missing in {"adb", "both"}:
                    self.snapshot.unlink()
                if missing in {"capability", "both"}:
                    self.state.unlink()
                with (
                    mock.patch.object(state, "validate_lane_lock_descriptor"),
                    mock.patch.object(commands, "run") as bounded_run,
                ):
                    self.assertEqual(commands.recover_owned_runtime(), "stale-retired")
                bounded_run.assert_not_called()
                self.assertFalse(state.owned_runtime_receipt_path().exists())
                self.assertFalse(self.state.exists())
                self.assertFalse(self.snapshot.exists())

    def start_physical_adb_server_receipt(
        self,
        *,
        pid: int = 424242,
    ) -> tuple[state.OwnedRuntimeReceipt, commands.ProcessIdentity]:
        state._write_owned_runtime_receipt(
            state._runtime_recovery_payload(self.load_capability())
        )
        pending = state.load_owned_runtime_receipt()
        self.assertIsNotNone(pending)
        identity = commands.ProcessIdentity(
            pid=pid,
            uid=os.geteuid(),
            started_at=777777,
            started_subsecond=333,
            executable=pathlib.Path(sys.executable).resolve(),
        )
        executable_metadata = identity.executable.stat()
        snapshot_metadata = self.snapshot.stat()
        with mock.patch.object(commands.os, "getpid", return_value=pid):
            with mock.patch.object(state, "validate_lane_lock_descriptor"):
                receipt = state.register_adb_child(
                    pending,  # type: ignore[arg-type]
                    state.AdbChildRegistration(
                        process=identity,
                        initial_executable_device=executable_metadata.st_dev,
                        initial_executable_inode=executable_metadata.st_ino,
                        adb_snapshot_device=snapshot_metadata.st_dev,
                        adb_snapshot_inode=snapshot_metadata.st_ino,
                    ),
                )
        return receipt, identity  # type: ignore[return-value]

    def seal_test_runtime_receipt(
        self, receipt: state.OwnedRuntimeReceipt
    ) -> state.OwnedRuntimeReceipt:
        self.private_adb_directory.chmod(0o500)
        with mock.patch.object(state, "validate_lane_lock_descriptor"):
            sealing = state.begin_adb_seal(receipt, 7)
            sealed = state.complete_adb_seal(sealing)
        return sealed  # type: ignore[return-value]

    def listener_observation(
        self,
        receipt: state.OwnedRuntimeReceipt,
        descriptor: int = 7,
    ) -> OwnedUnixListenerObservation:
        return OwnedUnixListenerObservation(
            pid=receipt.adb_server_pid,
            uid=receipt.uid,
            endpoint=self.load_capability().socket_path,
            descriptors=(OwnedUnixListenerDescriptor(descriptor, None),),
            listener_descriptor=descriptor,
        )

    def test_seal_private_adb_directory_binds_mode_and_receipt_phase(self) -> None:
        receipt, observed = self.start_physical_adb_server_receipt()
        observed = commands.dataclasses.replace(observed, executable=self.snapshot)
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands, "_wait_for_recovery_adb_server", return_value=observed
            ),
            mock.patch.object(
                commands,
                "_capture_recovery_adb_listener",
                return_value=OwnedUnixListenerObservation(
                    pid=receipt.adb_server_pid,
                    uid=receipt.uid,
                    endpoint=self.load_capability().socket_path,
                    descriptors=(
                        OwnedUnixListenerDescriptor(7, None),
                    ),
                    listener_descriptor=7,
                ),
            ),
        ):
            commands.seal_private_adb_directory(self.run_id)
        sealed = state.load_owned_runtime_receipt()
        self.assertIsNotNone(sealed)
        self.assertTrue(sealed.adb_socket_directory_sealed)  # type: ignore[union-attr]
        self.assertEqual(stat.S_IMODE(self.private_adb_directory.stat().st_mode), 0o500)
        self.assertEqual(
            (
                sealed.adb_socket_directory_device,  # type: ignore[union-attr]
                sealed.adb_socket_directory_inode,  # type: ignore[union-attr]
            ),
            (
                self.private_adb_directory.stat().st_dev,
                self.private_adb_directory.stat().st_ino,
            ),
        )

    def test_live_adb_child_is_reconciled_to_sealed_before_clients(self) -> None:
        receipt, observed = self.start_physical_adb_server_receipt()
        observed = commands.dataclasses.replace(observed, executable=self.snapshot)
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands,
                "_capture_recovery_adb_listener",
                return_value=OwnedUnixListenerObservation(
                    pid=receipt.adb_server_pid,
                    uid=receipt.uid,
                    endpoint=self.load_capability().socket_path,
                    descriptors=(
                        OwnedUnixListenerDescriptor(7, None),
                    ),
                    listener_descriptor=7,
                ),
            ),
        ):
            reconciled = commands._reconcile_live_adb_seal(
                self.load_capability(), receipt, observed
            )
        self.assertIs(reconciled.phase, state.RuntimePhase.ADB_SEALED)
        self.assertEqual(stat.S_IMODE(self.private_adb_directory.stat().st_mode), 0o500)

    def test_client_validation_passes_deadline_into_live_seal_reconciliation(
        self,
    ) -> None:
        receipt, observed = self.start_physical_adb_server_receipt()
        observed = commands.dataclasses.replace(observed, executable=self.snapshot)
        capability = self.load_capability()
        deadline = 103.0
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(state, "load_owned_runtime_receipt", return_value=receipt),
            mock.patch.object(commands, "host_boot_identity") as host_identity,
            mock.patch.object(
                commands, "_wait_for_recovery_adb_server", return_value=observed
            ),
            mock.patch.object(
                commands, "_reconcile_live_adb_seal", return_value=receipt
            ) as reconcile,
            mock.patch.object(commands.os.path, "lexists", return_value=True),
            mock.patch.object(commands.time, "monotonic", return_value=100.0),
            mock.patch.object(
                commands,
                "_capture_recovery_adb_listener",
                return_value=self.listener_observation(receipt),
            ),
        ):
            host_identity.return_value = process_identity.HostBootIdentity(
                host=receipt.host_identity,
                boot=receipt.boot_identity,
            )
            commands._validate_owned_adb_server_for_client(
                capability, deadline=deadline
            )
        reconcile.assert_called_once_with(
            capability, receipt, observed, deadline=deadline
        )

    def test_live_seal_reconciliation_recomputes_listener_deadline_budget(
        self,
    ) -> None:
        receipt, observed = self.start_physical_adb_server_receipt()
        observed = commands.dataclasses.replace(observed, executable=self.snapshot)
        listener = self.listener_observation(receipt)
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(commands.time, "monotonic", side_effect=[100.0, 102.0]),
            mock.patch.object(
                commands,
                "_capture_recovery_adb_listener",
                return_value=listener,
            ) as capture,
        ):
            reconciled = commands._reconcile_live_adb_seal(
                self.load_capability(), receipt, observed, deadline=106.0
            )
        self.assertIs(reconciled.phase, state.RuntimePhase.ADB_SEALED)
        self.assertEqual(
            [call.kwargs["timeout_seconds"] for call in capture.call_args_list],
            [5, 4],
        )

    def test_live_seal_reconciliation_rejects_exhausted_listener_budget(
        self,
    ) -> None:
        receipt, observed = self.start_physical_adb_server_receipt()
        observed = commands.dataclasses.replace(observed, executable=self.snapshot)
        with (
            mock.patch.object(commands.time, "monotonic", return_value=102.5),
            mock.patch.object(
                commands, "_capture_recovery_adb_listener"
            ) as capture,
            self.assertRaisesRegex(
                commands.AndroidCommandError, "validation deadline expired"
            ),
        ):
            commands._reconcile_live_adb_seal(
                self.load_capability(), receipt, observed, deadline=103.0
            )
        capture.assert_not_called()

    def test_in_progress_0500_seal_is_completed_before_clients(self) -> None:
        receipt, observed = self.start_physical_adb_server_receipt()
        observed = commands.dataclasses.replace(observed, executable=self.snapshot)
        with mock.patch.object(state, "validate_lane_lock_descriptor"):
            sealing = state.begin_adb_seal(receipt, 7)
        self.private_adb_directory.chmod(0o500)
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands,
                "_capture_recovery_adb_listener",
                return_value=self.listener_observation(receipt),
            ),
        ):
            reconciled = commands._reconcile_live_adb_seal(
                self.load_capability(), sealing, observed
            )
        self.assertIs(reconciled.phase, state.RuntimePhase.ADB_SEALED)
        self.assertEqual(stat.S_IMODE(self.private_adb_directory.stat().st_mode), 0o500)

    def test_in_progress_0700_seal_is_retried_before_clients(self) -> None:
        receipt, observed = self.start_physical_adb_server_receipt()
        observed = commands.dataclasses.replace(observed, executable=self.snapshot)
        with mock.patch.object(state, "validate_lane_lock_descriptor"):
            sealing = state.begin_adb_seal(receipt, 7)
        self.assertEqual(
            stat.S_IMODE(self.private_adb_directory.stat().st_mode),
            0o700,
        )
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands,
                "_capture_recovery_adb_listener",
                return_value=self.listener_observation(sealing),
            ),
        ):
            reconciled = commands._reconcile_live_adb_seal(
                self.load_capability(), sealing, observed
            )
        self.assertIs(reconciled.phase, state.RuntimePhase.ADB_SEALED)
        self.assertEqual(stat.S_IMODE(self.private_adb_directory.stat().st_mode), 0o500)

    def test_sealed_receipt_with_0700_directory_is_resealed_before_clients(
        self,
    ) -> None:
        receipt, observed = self.start_physical_adb_server_receipt()
        observed = commands.dataclasses.replace(observed, executable=self.snapshot)
        sealed = self.seal_test_runtime_receipt(receipt)
        self.private_adb_directory.chmod(0o700)
        with mock.patch.object(
            commands,
            "_capture_recovery_adb_listener",
            return_value=self.listener_observation(sealed),
        ):
            reconciled = commands._reconcile_live_adb_seal(
                self.load_capability(), sealed, observed
            )
        self.assertIs(reconciled.phase, state.RuntimePhase.ADB_SEALED)
        self.assertEqual(stat.S_IMODE(self.private_adb_directory.stat().st_mode), 0o500)

    def test_seal_publication_failure_stays_nonclient_safe_until_reconciled(
        self,
    ) -> None:
        receipt, observed = self.start_physical_adb_server_receipt()
        observed = commands.dataclasses.replace(observed, executable=self.snapshot)
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands, "_wait_for_recovery_adb_server", return_value=observed
            ),
            mock.patch.object(
                commands,
                "_capture_recovery_adb_listener",
                return_value=self.listener_observation(receipt),
            ),
            mock.patch.object(
                state,
                "complete_adb_seal",
                side_effect=OSError("injected receipt publish failure"),
            ),
            self.assertRaisesRegex(commands.AndroidCommandError, "publish failure"),
        ):
            commands.seal_private_adb_directory(self.run_id)
        self.assertEqual(stat.S_IMODE(self.private_adb_directory.stat().st_mode), 0o500)
        pending = state.load_owned_runtime_receipt()
        self.assertIs(pending.phase, state.RuntimePhase.ADB_SEALING)  # type: ignore[union-attr]
        self.assertFalse(pending.adb_socket_directory_sealed)  # type: ignore[union-attr]

    def test_post_publish_seal_failure_never_reopens_a_sealed_directory(self) -> None:
        receipt, observed = self.start_physical_adb_server_receipt()
        observed = commands.dataclasses.replace(observed, executable=self.snapshot)
        complete = state.complete_adb_seal

        def publish_then_fail(receipt: state.OwnedRuntimeReceipt) -> None:
            complete(receipt)
            raise OSError("injected post-publish fsync failure")

        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands, "_wait_for_recovery_adb_server", return_value=observed
            ),
            mock.patch.object(
                commands,
                "_capture_recovery_adb_listener",
                return_value=self.listener_observation(receipt),
            ),
            mock.patch.object(
                state, "complete_adb_seal", side_effect=publish_then_fail
            ),
            self.assertRaisesRegex(commands.AndroidCommandError, "post-publish"),
        ):
            commands.seal_private_adb_directory(self.run_id)
        receipt = state.load_owned_runtime_receipt()
        self.assertIs(receipt.phase, state.RuntimePhase.ADB_SEALED)  # type: ignore[union-attr]
        self.assertEqual(stat.S_IMODE(self.private_adb_directory.stat().st_mode), 0o500)

    def test_live_adb_server_without_socket_fails_closed_and_retains_receipt(
        self,
    ) -> None:
        receipt, observed = self.start_physical_adb_server_receipt()
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands, "_same_receipt_adb_server_process", return_value=observed
            ),
            mock.patch.object(commands.time, "monotonic", side_effect=[0.0, 6.0]),
            mock.patch.object(commands, "run") as bounded_run,
            self.assertRaisesRegex(
                (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                "socket is not ready",
            ),
        ):
            commands.recover_owned_runtime()
        bounded_run.assert_not_called()
        self.assertTrue(state.owned_runtime_receipt_path().exists())
        self.assertTrue(self.state.exists())
        self.assertTrue(self.snapshot.exists())
        self.assertTrue(receipt.adb_server_started)

    def test_dead_or_reused_adb_server_without_socket_is_retired(self) -> None:
        self.start_physical_adb_server_receipt()
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands, "_same_receipt_adb_server_process", return_value=None
            ),
        ):
            self.assertEqual(commands.recover_owned_runtime(), "stale-retired")
        self.assertFalse(state.owned_runtime_receipt_path().exists())
        self.assertFalse(self.state.exists())
        self.assertFalse(self.snapshot.exists())

    def test_adb_socket_wrong_listener_fails_closed_before_protocol_kill(self) -> None:
        receipt, observed = self.start_physical_adb_server_receipt()
        receipt = self.seal_test_runtime_receipt(receipt)
        observed = commands.dataclasses.replace(observed, executable=self.snapshot)
        socket_path = self.private_adb_socket
        real_lstat = pathlib.Path.lstat
        socket_metadata = os.stat(self.root)
        synthetic_socket = os.stat_result(
            (
                stat.S_IFSOCK | 0o600,
                socket_metadata.st_ino,
                socket_metadata.st_dev,
                1,
                os.geteuid(),
                socket_metadata.st_gid,
                0,
                0,
                0,
                0,
            )
        )

        def selective_lstat(path: pathlib.Path) -> os.stat_result:
            if path == socket_path:
                return synthetic_socket
            return real_lstat(path)

        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands, "_same_receipt_adb_server_process", return_value=observed
            ),
            mock.patch.object(commands.os.path, "lexists", return_value=True),
            mock.patch.object(
                pathlib.Path, "lstat", autospec=True, side_effect=selective_lstat
            ),
            mock.patch.object(
                commands,
                "_capture_recovery_adb_listener",
                side_effect=commands.AndroidCommandError("wrong listener pid"),
            ),
            mock.patch.object(commands, "run") as bounded_run,
            self.assertRaisesRegex(
                (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                "wrong listener pid",
            ),
        ):
            commands.recover_owned_runtime()
        bounded_run.assert_not_called()
        self.assertTrue(state.owned_runtime_receipt_path().exists())

    def test_exact_owned_adb_listener_uses_protocol_kill_and_cleans_state(self) -> None:
        receipt, observed = self.start_physical_adb_server_receipt()
        receipt = self.seal_test_runtime_receipt(receipt)
        observed = commands.dataclasses.replace(observed, executable=self.snapshot)
        socket_dir = self.private_adb_directory
        socket_path = socket_dir / "adb.sock"
        transitions = [True, True, False]

        def socket_presence(path: os.PathLike[str] | str) -> bool:
            if pathlib.Path(path) == socket_path:
                return transitions.pop(0) if transitions else False
            return False

        socket_metadata = os.stat(self.root)
        synthetic_socket = os.stat_result(
            (
                stat.S_IFSOCK | 0o600,
                socket_metadata.st_ino,
                socket_metadata.st_dev,
                1,
                os.geteuid(),
                socket_metadata.st_gid,
                0,
                0,
                0,
                0,
            )
        )
        real_lstat = pathlib.Path.lstat
        real_rmdir = pathlib.Path.rmdir

        def selective_lstat(path: pathlib.Path) -> os.stat_result:
            if path == socket_path:
                return synthetic_socket
            return real_lstat(path)

        def selective_rmdir(path: pathlib.Path) -> None:
            if path != socket_dir:
                real_rmdir(path)

        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands,
                "_same_receipt_adb_server_process",
                side_effect=[observed, None, None],
            ),
            mock.patch.object(commands.os.path, "lexists", side_effect=socket_presence),
            mock.patch.object(
                pathlib.Path, "lstat", autospec=True, side_effect=selective_lstat
            ),
            mock.patch.object(
                commands,
                "_capture_recovery_adb_listener",
                return_value=self.listener_observation(receipt),
            ),
            mock.patch.object(
                commands, "run", return_value=BoundedResult(0)
            ) as bounded_run,
            mock.patch.object(
                pathlib.Path, "rmdir", autospec=True, side_effect=selective_rmdir
            ),
        ):
            self.assertEqual(commands.recover_owned_runtime(), "stale-retired")
        bounded_run.assert_called_once()
        self.assertFalse(state.owned_runtime_receipt_path().exists())
        self.assertFalse(self.state.exists())
        self.assertFalse(self.snapshot.exists())

    def test_dead_adb_server_stale_socket_is_unlinked_offline_without_protocol(
        self,
    ) -> None:
        receipt, _observed = self.start_physical_adb_server_receipt()
        receipt = self.seal_test_runtime_receipt(receipt)
        socket_dir = self.private_adb_directory
        socket_path = socket_dir / "adb.sock"
        present = True
        metadata = os.stat(self.root)
        synthetic_socket = os.stat_result(
            (
                stat.S_IFSOCK | 0o600,
                metadata.st_ino,
                metadata.st_dev,
                1,
                os.geteuid(),
                metadata.st_gid,
                0,
                0,
                0,
                0,
            )
        )
        real_lstat = pathlib.Path.lstat
        real_unlink = pathlib.Path.unlink
        real_rmdir = pathlib.Path.rmdir

        def path_exists(path: os.PathLike[str] | str) -> bool:
            return present if pathlib.Path(path) == socket_path else False

        def path_lstat(path: pathlib.Path) -> os.stat_result:
            if path == socket_path:
                return synthetic_socket
            return real_lstat(path)

        def path_unlink(path: pathlib.Path, *args: object, **kwargs: object) -> None:
            nonlocal present
            if path == socket_path:
                present = False
                return
            real_unlink(path, *args, **kwargs)

        def path_rmdir(path: pathlib.Path) -> None:
            if path != socket_dir:
                real_rmdir(path)

        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands, "_same_receipt_adb_server_process", return_value=None
            ),
            mock.patch.object(commands.os.path, "lexists", side_effect=path_exists),
            mock.patch.object(
                pathlib.Path, "lstat", autospec=True, side_effect=path_lstat
            ),
            mock.patch.object(
                pathlib.Path, "unlink", autospec=True, side_effect=path_unlink
            ),
            mock.patch.object(
                pathlib.Path, "rmdir", autospec=True, side_effect=path_rmdir
            ),
            mock.patch.object(
                commands, "_capture_recovery_adb_listener", return_value=None
            ),
            mock.patch.object(commands, "run") as bounded_run,
        ):
            self.assertEqual(commands.recover_owned_runtime(), "stale-retired")
        bounded_run.assert_not_called()
        self.assertFalse(present)
        self.assertFalse(state.owned_runtime_receipt_path().exists())
        self.assertFalse(self.state.exists())
        self.assertFalse(self.snapshot.exists())

    def test_socket_disappearance_without_server_exit_preserves_recovery_state(
        self,
    ) -> None:
        receipt, observed = self.start_physical_adb_server_receipt()
        receipt = self.seal_test_runtime_receipt(receipt)
        observed = commands.dataclasses.replace(observed, executable=self.snapshot)
        socket_path = self.private_adb_socket
        transitions = [True, True, False]
        metadata = os.stat(self.root)
        synthetic_socket = os.stat_result(
            (
                stat.S_IFSOCK | 0o600,
                metadata.st_ino,
                metadata.st_dev,
                1,
                os.geteuid(),
                metadata.st_gid,
                0,
                0,
                0,
                0,
            )
        )
        real_lstat = pathlib.Path.lstat

        def path_exists(path: os.PathLike[str] | str) -> bool:
            if pathlib.Path(path) == socket_path:
                return transitions.pop(0) if transitions else False
            return False

        def path_lstat(path: pathlib.Path) -> os.stat_result:
            return synthetic_socket if path == socket_path else real_lstat(path)

        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands,
                "_same_receipt_adb_server_process",
                side_effect=[observed, observed],
            ),
            mock.patch.object(commands.os.path, "lexists", side_effect=path_exists),
            mock.patch.object(
                pathlib.Path, "lstat", autospec=True, side_effect=path_lstat
            ),
            mock.patch.object(
                commands,
                "_capture_recovery_adb_listener",
                return_value=self.listener_observation(receipt),
            ),
            mock.patch.object(commands, "run", return_value=BoundedResult(0)),
            mock.patch.object(commands.time, "monotonic", side_effect=[0.0, 0.0, 16.0]),
            self.assertRaisesRegex(
                (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                "did not exit",
            ),
        ):
            commands.recover_owned_runtime()
        self.assertTrue(state.owned_runtime_receipt_path().exists())
        self.assertTrue(self.state.exists())
        self.assertTrue(self.snapshot.exists())

    def test_normal_physical_runtime_retirement_requires_completed_adb_cleanup(
        self,
    ) -> None:
        state._write_owned_runtime_receipt(
            state._runtime_recovery_payload(self.load_capability())
        )
        receipt = state.load_owned_runtime_receipt()
        self.assertIsNotNone(receipt)
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            self.assertRaisesRegex(
                (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                "adb resources remain",
            ),
        ):
            commands.retire_stopped_owned_runtime(self.run_id)
        state.retire_recovery_capability(
            self.layout,
            receipt,  # type: ignore[arg-type]
        )
        self.private_adb_directory.rmdir()
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(commands, "probe_adb_loopback_absence") as probe,
            mock.patch.object(state, "record_post_cleanup_adb_isolation_checkpoint") as post,
        ):
            commands.retire_stopped_owned_runtime(self.run_id)
        probe.assert_not_called()
        post.assert_not_called()
        self.assertFalse(state.owned_runtime_receipt_path().exists())

    def test_live_private_adb_socket_without_snapshot_fails_closed(self) -> None:
        state._write_owned_runtime_receipt(
            state._runtime_recovery_payload(self.load_capability())
        )
        self.snapshot.unlink()
        socket_directory = self.private_adb_directory
        socket_path = socket_directory / "adb.sock"
        endpoint = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.addCleanup(endpoint.close)
        endpoint.bind(str(socket_path))

        def local_socket_identity(_nonce: str) -> tuple[str, str]:
            return f"localfilesystem:{socket_path}", str(socket_path)

        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                state, "_server_socket_identity", side_effect=local_socket_identity
            ),
            mock.patch.object(commands, "run") as bounded_run,
            self.assertRaisesRegex(
                (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                "lacks its started server receipt",
            ),
        ):
            commands.recover_owned_runtime()
        bounded_run.assert_not_called()
        self.assertTrue(state.owned_runtime_receipt_path().exists())
        self.assertTrue(self.state.exists())

    def test_old_boot_recovery_is_offline_only_and_skips_current_sdk_paths(
        self,
    ) -> None:
        receipt = self.create_active_emulator_runtime_receipt(
            boot_identity="prior-boot"
        )
        pstore = self.create_sdk_pstore_fixture()
        receipt.launcher_path.unlink()  # type: ignore[union-attr]
        receipt.backend_path.unlink()  # type: ignore[union-attr]
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(commands, "_same_receipt_process") as process,
            mock.patch.object(commands, "_fixed_emulator_paths") as emulator_paths,
            mock.patch.object(commands, "run") as bounded_run,
            mock.patch.object(commands, "capture_stdout") as capture,
        ):
            self.assertEqual(commands.recover_owned_runtime(), "stale-retired")
        process.assert_not_called()
        emulator_paths.assert_not_called()
        bounded_run.assert_not_called()
        capture.assert_not_called()
        self.assertFalse(state.owned_runtime_receipt_path().exists())
        self.assertFalse(self.state.exists())
        self.assertFalse(self.snapshot.exists())
        self.assertEqual(stat.S_IMODE(pstore.stat().st_mode), 0o700)

    def test_old_boot_missing_origin_checkout_retires_account_receipt_offline(
        self,
    ) -> None:
        missing_checkout = self.root / "deleted-checkout"
        self.create_active_emulator_runtime_receipt(
            boot_identity="prior-boot",
            repository_root=str(missing_checkout),
        )
        pstore = self.create_sdk_pstore_fixture()
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(commands, "_same_receipt_process") as emulator_process,
            mock.patch.object(
                commands, "_same_receipt_adb_server_process"
            ) as server_process,
            mock.patch.object(commands, "run") as bounded_run,
            mock.patch.object(commands, "capture_stdout") as capture,
        ):
            self.assertEqual(commands.recover_owned_runtime(), "stale-retired")
        emulator_process.assert_not_called()
        server_process.assert_not_called()
        bounded_run.assert_not_called()
        capture.assert_not_called()
        self.assertFalse(state.owned_runtime_receipt_path().exists())
        self.assertTrue(self.state.exists())
        self.assertTrue(self.snapshot.exists())
        self.assertEqual(stat.S_IMODE(pstore.stat().st_mode), 0o700)

    def test_old_boot_recovery_retains_receipt_when_pstore_contains_data(self) -> None:
        receipt = self.create_active_emulator_runtime_receipt(
            boot_identity="prior-boot"
        )
        pstore = self.create_sdk_pstore_fixture()
        marker = pstore / ".retained-crash-data"
        marker.write_bytes(b"preserve crash data")
        marker.chmod(0o600)
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(commands, "_same_receipt_process") as process,
            mock.patch.object(commands, "run") as bounded_run,
            mock.patch.object(
                state, "record_post_cleanup_adb_isolation_checkpoint"
            ) as checkpoint,
            self.assertRaisesRegex(state.AndroidRuntimeStateError, "not empty"),
        ):
            commands.recover_owned_runtime()
        process.assert_not_called()
        bounded_run.assert_not_called()
        checkpoint.assert_not_called()
        self.assertEqual(state.load_owned_runtime_receipt(), receipt)
        self.assertEqual(stat.S_IMODE(pstore.stat().st_mode), 0o777)
        self.assertEqual(marker.read_bytes(), b"preserve crash data")
        self.assertFalse(self.state.exists())
        self.assertFalse(self.snapshot.exists())

    def test_recovery_uses_receipt_repository_after_checkout_changes(self) -> None:
        state._write_owned_runtime_receipt(
            state._runtime_recovery_payload(self.load_capability())
        )
        other_repository = self.root / "other-checkout"
        other_target = other_repository / "target"
        other_runs = other_target / state.RUNS_ROOT_LEAF
        other_runs.mkdir(parents=True, mode=0o700)
        marker = other_runs / "unrelated"
        marker.write_bytes(b"untouched")
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(state, "REPOSITORY_ROOT", other_repository),
            mock.patch.object(state, "TARGET_ROOT", other_target),
            mock.patch.object(state, "RUNS_ROOT", other_runs),
        ):
            self.assertEqual(commands.recover_owned_runtime(), "stale-retired")
        self.assertEqual(marker.read_bytes(), b"untouched")
        self.assertFalse(state.owned_runtime_receipt_path().exists())

    def test_recovery_retires_only_dead_or_pid_reused_receipts(self) -> None:
        receipt = self.create_active_emulator_runtime_receipt(pid=424242)
        pstore = self.create_sdk_pstore_fixture()
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands,
                "_fixed_emulator_paths",
                return_value=(receipt.launcher_path, receipt.backend_path),
            ),
            mock.patch.object(
                commands,
                "process_snapshot",
                side_effect=commands.ProcessIdentityError("missing"),
            ),
            mock.patch.object(commands.os, "kill", side_effect=ProcessLookupError),
            mock.patch.object(
                commands, "_finish_recovery_resources", return_value=receipt
            ) as finish,
        ):
            self.assertEqual(commands.recover_owned_runtime(), "stale-retired")
        finish.assert_called_once_with(self.layout, mock.ANY, receipt)
        self.assertFalse(state.owned_runtime_receipt_path().exists())
        self.assertEqual(stat.S_IMODE(pstore.stat().st_mode), 0o700)

        receipt = self.create_active_emulator_runtime_receipt(pid=424242)
        pstore.chmod(0o777)
        reused = commands.ProcessIdentity(
            pid=424242,
            uid=os.geteuid(),
            started_at=999999,
            started_subsecond=0,
            executable=receipt.backend_path,
        )
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands,
                "_fixed_emulator_paths",
                return_value=(receipt.launcher_path, receipt.backend_path),
            ),
            mock.patch.object(commands, "process_snapshot", return_value=reused),
            mock.patch.object(
                commands, "_finish_recovery_resources", return_value=receipt
            ) as finish,
        ):
            self.assertEqual(commands.recover_owned_runtime(), "stale-retired")
        finish.assert_called_once_with(self.layout, mock.ANY, receipt)
        self.assertFalse(state.owned_runtime_receipt_path().exists())
        self.assertEqual(stat.S_IMODE(pstore.stat().st_mode), 0o700)

    def test_dead_current_boot_emulator_skips_removed_sdk_backend(self) -> None:
        receipt = self.create_active_emulator_runtime_receipt(pid=424242)
        pstore = self.create_sdk_pstore_fixture()
        receipt.launcher_path.unlink()  # type: ignore[union-attr]
        receipt.backend_path.unlink()  # type: ignore[union-attr]
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(commands, "_same_receipt_process", return_value=None),
            mock.patch.object(
                commands, "_same_receipt_adb_server_process", return_value=None
            ),
            mock.patch.object(commands, "_fixed_emulator_paths") as emulator_paths,
            mock.patch.object(commands, "run") as bounded_run,
        ):
            self.assertEqual(commands.recover_owned_runtime(), "stale-retired")
        emulator_paths.assert_not_called()
        bounded_run.assert_not_called()
        self.assertFalse(state.owned_runtime_receipt_path().exists())
        self.assertFalse(self.state.exists())
        self.assertFalse(self.snapshot.exists())
        self.assertEqual(stat.S_IMODE(pstore.stat().st_mode), 0o700)

    def test_missing_current_boot_origin_retires_only_when_both_processes_absent(
        self,
    ) -> None:
        missing_checkout = self.root / "deleted-checkout"
        self.create_active_emulator_runtime_receipt(
            pid=424242,
            repository_root=str(missing_checkout),
        )
        pstore = self.create_sdk_pstore_fixture()
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(commands, "_same_receipt_process", return_value=None),
            mock.patch.object(
                commands, "_same_receipt_adb_server_process", return_value=None
            ),
            mock.patch.object(commands, "run") as bounded_run,
        ):
            self.assertEqual(commands.recover_owned_runtime(), "stale-retired")
        bounded_run.assert_not_called()
        self.assertFalse(state.owned_runtime_receipt_path().exists())
        self.assertTrue(self.state.exists())
        self.assertTrue(self.snapshot.exists())
        self.assertEqual(stat.S_IMODE(pstore.stat().st_mode), 0o700)

        receipt = self.create_active_emulator_runtime_receipt(
            pid=424242,
            repository_root=str(missing_checkout),
        )
        pstore.chmod(0o777)
        observed = commands.ProcessIdentity(
            pid=receipt.pid,
            uid=receipt.uid,
            started_at=receipt.started_at,
            started_subsecond=receipt.started_subsecond,
            executable=pathlib.Path(sys.executable).resolve(),
        )
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands,
                "probe_adb_loopback_absence",
                return_value=commands.runtime_state.AdbIsolationObservation(),
            ),
            mock.patch.object(commands, "_same_receipt_process", return_value=observed),
            self.assertRaisesRegex(
                (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                "emulator is live",
            ),
        ):
            commands.recover_owned_runtime()
        self.assertTrue(state.owned_runtime_receipt_path().exists())
        self.assertEqual(stat.S_IMODE(pstore.stat().st_mode), 0o777)

    def test_recovery_preserves_receipt_when_live_identity_is_unreadable(self) -> None:
        receipt = self.create_active_emulator_runtime_receipt(pid=424242)
        pstore = self.create_sdk_pstore_fixture()
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands,
                "probe_adb_loopback_absence",
                return_value=commands.runtime_state.AdbIsolationObservation(),
            ),
            mock.patch.object(
                commands,
                "_fixed_emulator_paths",
                return_value=(receipt.launcher_path, receipt.backend_path),
            ),
            mock.patch.object(
                commands,
                "process_snapshot",
                side_effect=commands.ProcessIdentityError("denied"),
            ),
            mock.patch.object(commands.os, "kill", return_value=None),
            self.assertRaisesRegex(
                (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                "still exists",
            ),
        ):
            commands.recover_owned_runtime()
        self.assertTrue(state.owned_runtime_receipt_path().exists())
        self.assertEqual(stat.S_IMODE(pstore.stat().st_mode), 0o777)

    def test_normal_retirement_restores_empty_sdk_pstore_before_completion(
        self,
    ) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        pstore = self.create_sdk_pstore_fixture()
        before = pstore.stat()
        state.retire_recovery_capability(self.layout, receipt)
        self.private_adb_directory.rmdir()

        def checkpoint_after_restoration(exact: state.OwnedRuntimeReceipt) -> None:
            self.assertEqual(exact, receipt)
            self.assertEqual(stat.S_IMODE(pstore.stat().st_mode), 0o700)
            self.assertTrue(state.owned_runtime_receipt_path().exists())
            state.validate_runtime_avd_selection("macos-account", "arm64-v8a")

        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(commands, "_same_receipt_process", return_value=None),
            mock.patch.object(
                commands, "_same_receipt_adb_server_process", return_value=None
            ),
            mock.patch.object(
                state,
                "record_post_cleanup_adb_isolation_checkpoint",
                side_effect=checkpoint_after_restoration,
            ) as checkpoint,
        ):
            commands.retire_stopped_owned_runtime(receipt.run_id)
        checkpoint.assert_called_once_with(receipt)
        after = pstore.stat()
        self.assertEqual(stat.S_IMODE(after.st_mode), 0o700)
        self.assertEqual((after.st_dev, after.st_ino), (before.st_dev, before.st_ino))
        self.assertEqual(list(pstore.iterdir()), [])
        state.validate_runtime_avd_selection("macos-account", "arm64-v8a")
        self.assertFalse(state.owned_runtime_receipt_path().exists())

    def test_normal_retirement_requires_matching_run_and_stopped_process(self) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        pstore = self.create_sdk_pstore_fixture()
        observed = commands.ProcessIdentity(
            pid=receipt.pid,
            uid=receipt.uid,
            started_at=receipt.started_at,
            started_subsecond=receipt.started_subsecond,
            executable=receipt.backend_path,
        )
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(commands, "_same_receipt_process", return_value=observed),
            mock.patch.object(
                commands,
                "_fixed_emulator_paths",
                return_value=(receipt.launcher_path, receipt.backend_path),
            ),
            self.assertRaisesRegex(
                (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                "still live",
            ),
        ):
            commands.retire_stopped_owned_runtime(receipt.run_id)
        self.assertTrue(state.owned_runtime_receipt_path().exists())
        self.assertEqual(stat.S_IMODE(pstore.stat().st_mode), 0o777)
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(commands, "_same_receipt_process", return_value=None),
            self.assertRaisesRegex(
                (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                "different run",
            ),
        ):
            commands.retire_stopped_owned_runtime("f" * 32)
        self.assertTrue(state.owned_runtime_receipt_path().exists())
        self.assertEqual(stat.S_IMODE(pstore.stat().st_mode), 0o777)
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(commands, "_same_receipt_process", return_value=None),
            self.assertRaisesRegex(
                (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                "adb resources remain",
            ),
        ):
            commands.retire_stopped_owned_runtime(receipt.run_id)
        self.assertTrue(state.owned_runtime_receipt_path().exists())
        self.assertEqual(stat.S_IMODE(pstore.stat().st_mode), 0o777)
        state.retire_recovery_capability(self.layout, receipt)
        self.private_adb_directory.rmdir()

        def checkpoint_before_retirement(
            exact_receipt: state.OwnedRuntimeReceipt,
        ) -> None:
            self.assertEqual(exact_receipt.snapshot_sha256, receipt.snapshot_sha256)
            self.assertTrue(state.owned_runtime_receipt_path().exists())

        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(commands, "_same_receipt_process", return_value=None),
            mock.patch.object(
                state,
                "record_post_cleanup_adb_isolation_checkpoint",
                side_effect=checkpoint_before_retirement,
            ) as checkpoint,
        ):
            commands.retire_stopped_owned_runtime(receipt.run_id)
        checkpoint.assert_called_once_with(receipt)
        self.assertFalse(state.owned_runtime_receipt_path().exists())
        self.assertEqual(stat.S_IMODE(pstore.stat().st_mode), 0o700)

    def test_normal_retirement_preserves_private_pstore_ram_before_checkpoint(self) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        pstore = self.create_sdk_pstore_fixture()
        ram = pstore / "pstore.bin"
        contents = bytes(range(256)) * 256
        ram.write_bytes(contents)
        ram.chmod(0o600)
        before = state._avd_scratch_identity(ram.stat())
        state.retire_recovery_capability(self.layout, receipt)
        self.private_adb_directory.rmdir()

        def checkpoint_after_restoration(exact: state.OwnedRuntimeReceipt) -> None:
            self.assertEqual(exact, receipt)
            self.assertEqual(stat.S_IMODE(pstore.stat().st_mode), 0o700)
            self.assertEqual(ram.read_bytes(), contents)
            self.assertEqual(state._avd_scratch_identity(ram.stat()), before)
            self.assertTrue(state.owned_runtime_receipt_path().exists())
            state.validate_runtime_avd_selection("macos-account", "arm64-v8a")

        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(commands, "_same_receipt_process", return_value=None),
            mock.patch.object(commands, "_same_receipt_adb_server_process", return_value=None),
            mock.patch.object(
                state, "record_post_cleanup_adb_isolation_checkpoint",
                side_effect=checkpoint_after_restoration,
            ) as checkpoint,
        ):
            commands.retire_stopped_owned_runtime(receipt.run_id)
        checkpoint.assert_called_once_with(receipt)
        self.assertFalse(state.owned_runtime_receipt_path().exists())
        self.assertEqual(ram.read_bytes(), contents)
        self.assertEqual(state._avd_scratch_identity(ram.stat()), before)

    def test_failed_retirement_requires_primary_failure_and_omits_checkpoints(
        self,
    ) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        pstore = self.create_sdk_pstore_fixture()
        ram = pstore / "pstore.bin"
        contents = b"preserved guest RAM".ljust(65536, b"\0")
        ram.write_bytes(contents)
        ram.chmod(0o600)
        before = state._avd_scratch_identity(ram.stat())
        with self.assertRaisesRegex(
            commands.AndroidCommandError,
            "nonzero primary exit status",
        ):
            commands.retire_failed_stopped_owned_runtime(receipt.run_id, 0)
        self.assertTrue(state.owned_runtime_receipt_path().exists())
        self.assertEqual(stat.S_IMODE(pstore.stat().st_mode), 0o777)
        observed = commands.ProcessIdentity(
            pid=receipt.pid,
            uid=receipt.uid,
            started_at=receipt.started_at,
            started_subsecond=receipt.started_subsecond,
            executable=receipt.backend_path,
        )
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands,
                "_same_receipt_process",
                return_value=observed,
            ),
            self.assertRaisesRegex(
                commands.AndroidCommandError,
                "still live",
            ),
        ):
            commands.retire_failed_stopped_owned_runtime(receipt.run_id, 1)
        self.assertTrue(state.owned_runtime_receipt_path().exists())
        self.assertEqual(stat.S_IMODE(pstore.stat().st_mode), 0o777)

        state.retire_recovery_capability(self.layout, receipt)
        self.private_adb_directory.rmdir()
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(commands, "_same_receipt_process", return_value=None),
            mock.patch.object(
                commands,
                "_same_receipt_adb_server_process",
                return_value=None,
            ),
            mock.patch.object(
                state,
                "record_post_cleanup_adb_isolation_checkpoint",
            ) as checkpoint,
        ):
            commands.retire_failed_stopped_owned_runtime(receipt.run_id, 1)
        checkpoint.assert_not_called()
        self.assertFalse(
            self.proof.joinpath("adb-isolation-runtime-post-cleanup.json").exists()
        )
        self.assertFalse(state.owned_runtime_receipt_path().exists())
        self.assertEqual(stat.S_IMODE(pstore.stat().st_mode), 0o700)
        self.assertEqual(ram.read_bytes(), contents)
        self.assertEqual(state._avd_scratch_identity(ram.stat()), before)

    def test_retirement_refuses_nonempty_pstore_and_retains_recovery_receipt(
        self,
    ) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        pstore = self.create_sdk_pstore_fixture()
        marker = pstore / ".retained-crash-data"
        marker.write_bytes(b"preserve crash data")
        marker.chmod(0o600)
        state.retire_recovery_capability(self.layout, receipt)
        self.private_adb_directory.rmdir()
        for completed in (True, False):
            with (
                self.subTest(completed=completed),
                mock.patch.object(state, "validate_lane_lock_descriptor"),
                mock.patch.object(commands, "_same_receipt_process", return_value=None),
                mock.patch.object(
                    commands, "_same_receipt_adb_server_process", return_value=None
                ),
                mock.patch.object(
                    state, "record_post_cleanup_adb_isolation_checkpoint"
                ) as checkpoint,
                self.assertRaisesRegex(state.AndroidRuntimeStateError, "not empty"),
            ):
                if completed:
                    commands.retire_stopped_owned_runtime(receipt.run_id)
                else:
                    commands.retire_failed_stopped_owned_runtime(receipt.run_id, 1)
            checkpoint.assert_not_called()
            self.assertEqual(stat.S_IMODE(pstore.stat().st_mode), 0o777)
            self.assertEqual(marker.read_bytes(), b"preserve crash data")
            self.assertEqual(state.load_owned_runtime_receipt(), receipt)

    def test_failed_retirement_cli_emits_only_the_failed_marker(self) -> None:
        output = io.StringIO()
        with (
            mock.patch.object(
                commands,
                "retire_failed_stopped_owned_runtime",
            ) as retire,
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(
                commands.main(
                    [
                        "retire-failed-runtime",
                        "--run-id",
                        self.run_id,
                        "--primary-exit-status",
                        "17",
                    ]
                ),
                0,
            )
        retire.assert_called_once_with(self.run_id, 17)
        self.assertEqual(
            output.getvalue(),
            "ANDROID_FAILED_RUNTIME_RECEIPT_RETIRED primary_exit_status=17\n",
        )
        self.assertNotIn("ANDROID_OWNED_RUNTIME_RECEIPT_RETIRED", output.getvalue())

    def test_recovery_requires_exact_avd_name_before_console_kill(self) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        with mock.patch.object(
            commands,
            "_emulator_console_exchange",
            return_value=(
                receipt.avd_name.encode("ascii") + b"\nOK\n"
            ),
        ):
            commands._verify_owned_emulator_console_name(mock.ANY, receipt)
        for response, message in (
            (b"Other_AVD\nOK\n", "exact match"),
            (f"{receipt.avd_name}\nKO\n".encode("ascii"), "exact match"),
            (b"", "exact match"),
            (b"auth secret\n", "exact match"),
        ):
            with (
                mock.patch.object(
                    commands,
                    "_emulator_console_exchange",
                    return_value=response,
                ),
                self.assertRaisesRegex(
                    (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                    message,
                ),
            ):
                commands._verify_owned_emulator_console_name(mock.ANY, receipt)

    def test_recovery_rechecks_identity_and_listeners_before_shutdown(self) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        capability = self.load_capability()
        observed = commands.ProcessIdentity(
            pid=receipt.pid,
            uid=receipt.uid,
            started_at=receipt.started_at,
            started_subsecond=receipt.started_subsecond,
            executable=receipt.backend_path,
        )
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands,
                "probe_adb_loopback_absence",
                return_value=commands.runtime_state.AdbIsolationObservation(),
            ),
            mock.patch.object(
                commands,
                "_same_receipt_process",
                side_effect=[observed, None],
            ),
            mock.patch.object(
                commands,
                "_validate_recovery_receipt",
                return_value=commands.RecoveryContext(
                    layout=self.layout,
                    capability=capability,
                    launcher=receipt.launcher_path,
                    backend=receipt.backend_path,
                    current_boot=True,
                ),
            ),
            mock.patch.object(
                commands, "_wait_for_recovery_backend", return_value=observed
            ),
            mock.patch.object(commands, "_verify_recovery_listeners") as listeners,
            mock.patch.object(commands, "_verify_owned_emulator_console_name"),
            mock.patch.object(
                commands, "_request_owned_emulator_console_shutdown"
            ) as shutdown,
            self.assertRaisesRegex(
                (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                "identity changed",
            ),
        ):
            commands.recover_owned_runtime()
        listeners.assert_called_once()
        shutdown.assert_not_called()
        self.assertTrue(state.owned_runtime_receipt_path().exists())

    def test_live_emulator_recovers_after_receipt_bound_adb_server_dies(self) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        observed = commands.ProcessIdentity(
            pid=receipt.pid,
            uid=receipt.uid,
            started_at=receipt.started_at,
            started_subsecond=receipt.started_subsecond,
            executable=receipt.backend_path,
        )
        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands,
                "probe_adb_loopback_absence",
                return_value=commands.runtime_state.AdbIsolationObservation(),
            ),
            mock.patch.object(commands, "_same_receipt_process", return_value=observed),
            mock.patch.object(
                commands, "_same_receipt_adb_server_process", return_value=None
            ),
            mock.patch.object(
                commands,
                "_fixed_emulator_paths",
                return_value=(receipt.launcher_path, receipt.backend_path),
            ),
            mock.patch.object(
                commands, "_request_verified_owned_emulator_stop"
            ) as stop,
            mock.patch.object(commands, "_wait_for_recovered_emulator_exit"),
            mock.patch.object(commands, "run") as adb_protocol,
        ):
            self.assertEqual(commands.recover_owned_runtime(), "recovered")
        stop.assert_called_once_with(mock.ANY, receipt)
        adb_protocol.assert_not_called()
        self.assertFalse(state.owned_runtime_receipt_path().exists())
        self.assertFalse(self.state.exists())
        self.assertFalse(self.snapshot.exists())

    def test_console_token_is_private_and_sent_only_after_fresh_peer_recheck(
        self,
    ) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        capability = self.load_capability()
        context = commands.RecoveryContext(
            layout=self.layout,
            capability=capability,
            launcher=receipt.launcher_path,
            backend=receipt.backend_path,
            current_boot=True,
        )
        observed = commands.ProcessIdentity(
            pid=receipt.pid,
            uid=receipt.uid,
            started_at=receipt.started_at,
            started_subsecond=receipt.started_subsecond,
            executable=receipt.backend_path,
        )
        token_path = self.root / ".emulator_console_auth_token"
        token_path.write_bytes(b"private-token\n")
        token_path.chmod(0o600)
        token, token_identity = commands._emulator_console_auth_token()
        self.assertEqual(token, b"private-token")
        self.assertEqual(token_identity.device, token_path.stat().st_dev)
        self.assertEqual(token_identity.inode, token_path.stat().st_ino)
        self.assertEqual(
            token_identity.sha256,
            hashlib.sha256(token_path.read_bytes()).hexdigest(),
        )
        token_path.chmod(0o644)
        with self.assertRaisesRegex(
            (commands.AndroidCommandError, state.AndroidRuntimeStateError),
            "private regular",
        ):
            commands._emulator_console_auth_token()
        token_path.chmod(0o600)
        if sys.platform == "darwin":
            subprocess.run(
                ["/bin/chmod", "+a", "everyone allow read", str(token_path)],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                check=True,
            )
            try:
                with self.assertRaisesRegex(
                    (commands.AndroidCommandError, state.AndroidRuntimeStateError),
                    "allow ACL",
                ):
                    commands._emulator_console_auth_token()
            finally:
                subprocess.run(
                    ["/bin/chmod", "-N", str(token_path)],
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    check=True,
                )

        order: list[str] = []

        class Console:
            def __enter__(self) -> Console:
                order.append("connect")
                return self

            def __exit__(self, *_args: object) -> None:
                return None

            def settimeout(self, _seconds: int) -> None:
                order.append("timeout")
                return None

            def sendall(self, data: bytes) -> None:
                self.asserted_data = data
                order.append("send")

        console = Console()
        response = (
            commands._emulator_console_authenticated_prefix()
            + b"OK: killing emulator, bye bye\n"
        )
        with (
            mock.patch.object(
                commands.socket, "create_connection", return_value=console
            ),
            mock.patch.object(
                commands,
                "_same_receipt_process",
                side_effect=lambda _receipt: (order.append("process"), observed)[1],
            ),
            mock.patch.object(
                commands,
                "_verify_recovery_listeners",
                side_effect=lambda **_kwargs: order.append("listeners"),
            ),
            mock.patch.object(
                commands,
                "_emulator_console_auth_token",
                side_effect=lambda expected: (
                    order.append("token"),
                    (b"private-token", expected),
                )[1],
            ),
            mock.patch.object(
                commands, "_receive_emulator_console", return_value=response
            ) as receive,
        ):
            commands._request_owned_emulator_console_shutdown(context, receipt)
        self.assertEqual(order, ["connect", "process", "listeners", "token", "send"])
        self.assertEqual(console.asserted_data, b"auth private-token\nkill\n")
        receive.assert_called_once_with(
            console,
            expected_responses=(
                commands._emulator_console_authenticated_prefix()
                + b"OK: killing emulator, bye bye\n",
            ),
        )

        order.clear()
        with (
            mock.patch.object(
                commands.socket, "create_connection", return_value=console
            ),
            mock.patch.object(
                commands,
                "_same_receipt_process",
                side_effect=lambda _receipt: (order.append("process"), observed)[1],
            ),
            mock.patch.object(
                commands,
                "_verify_recovery_listeners",
                side_effect=lambda **_kwargs: order.append("listeners"),
            ),
            mock.patch.object(
                commands,
                "_emulator_console_auth_token",
                side_effect=lambda expected: (
                    order.append("token"),
                    (b"private-token", expected),
                )[1],
            ),
            mock.patch.object(commands.time, "monotonic", return_value=100.0),
            mock.patch.object(
                commands, "_receive_emulator_console", return_value=response
            ) as receive,
        ):
            commands._emulator_console_exchange(
                context, receipt, b"kill\n", deadline=103.0
            )
        self.assertEqual(
            order,
            ["connect", "process", "listeners", "token", "timeout", "send"],
        )
        receive.assert_called_once_with(
            console,
            expected_responses=(
                commands._emulator_console_authenticated_prefix()
                + b"OK: killing emulator, bye bye\n",
            ),
            deadline=103.0,
        )

        with mock.patch.object(
            commands,
            "_emulator_console_exchange",
            return_value=b"OK: killing emulator, bye bye\n",
        ):
            commands._request_owned_emulator_console_shutdown(context, receipt)
        for payload in (
            b"OK: killing emulator, bye bye",
            b"OK: killing emulator, bye bye\nOK\n",
            b"KO: kill refused\n",
            b"OK: killing emulator, bye bye\nOK\nextra\n",
            b"garbage\nOK: killing emulator, bye bye\n",
            b"OK\n",
        ):
            with (
                self.subTest(rejected_payload=payload),
                mock.patch.object(
                    commands,
                    "_emulator_console_exchange",
                    return_value=payload,
                ),
                self.assertRaisesRegex(
                    commands.AndroidCommandError,
                    "rejected its authenticated shutdown request",
                ),
            ):
                commands._request_owned_emulator_console_shutdown(context, receipt)

    def test_console_authentication_framing_is_exact(self) -> None:
        marker = commands.EMULATOR_CONSOLE_AUTHENTICATED_MARKER
        prefix = commands._emulator_console_authenticated_prefix()
        payload = b"OK: killing emulator, bye bye\nOK\n"
        self.assertEqual(
            prefix,
            commands.EMULATOR_CONSOLE_AUTHENTICATION_BANNER_PREFIX
            + os.fsencode(state.ACCOUNT_HOME / ".emulator_console_auth_token")
            + b"'"
            + marker,
        )
        self.assertEqual(
            commands._authenticated_emulator_console_payload(
                prefix + payload
            ),
            payload,
        )
        for response in (
            marker + payload,
            b"Android Console: Authentication required" + marker + payload,
            prefix.replace(b".emulator_console_auth_token", b"other-token")
            + payload,
            prefix + b"garbage\n" + marker + payload,
        ):
            with (
                self.subTest(response=response),
                self.assertRaisesRegex(
                    commands.AndroidCommandError,
                    "authentication response was not exact",
                ),
            ):
                commands._authenticated_emulator_console_payload(response)

    def test_console_terminal_frames_are_fixed_by_command_and_receipt(self) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        prefix = commands._emulator_console_authenticated_prefix()
        self.assertEqual(
            commands._expected_emulator_console_responses(
                receipt,
                b"avd name\nquit\n",
            ),
            (prefix + receipt.avd_name.encode("ascii") + b"\nOK\n",),
        )
        self.assertEqual(
            commands._expected_emulator_console_responses(receipt, b"kill\n"),
            (prefix + b"OK: killing emulator, bye bye\n",),
        )
        with self.assertRaisesRegex(
            commands.AndroidCommandError,
            "command is outside the fixed set",
        ):
            commands._expected_emulator_console_responses(
                receipt,
                b"poweroff\n",
            )

    def test_console_terminal_frames_include_the_complete_official_auth_banner(
        self,
    ) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        with mock.patch.object(state, "ACCOUNT_HOME", pathlib.Path("/home/runner")):
            banner = (
                b"Android Console: Authentication required\n"
                b"Android Console: type 'auth <auth_token>' to authenticate\n"
                b"Android Console: you can find your <auth_token> in \n"
                b"'/home/runner/.emulator_console_auth_token'\nOK\n"
                b"Android Console: type 'help' for a list of commands\nOK\n"
            )
            self.assertEqual(
                commands._expected_emulator_console_responses(
                    receipt,
                    b"avd name\nquit\n",
                ),
                (banner + receipt.avd_name.encode("ascii") + b"\nOK\n",),
            )
            self.assertEqual(
                commands._expected_emulator_console_responses(receipt, b"kill\n"),
                (banner + b"OK: killing emulator, bye bye\n",),
            )

        for unsafe_home in (
            pathlib.Path("relative-home"),
            pathlib.Path("/tmp/account'with-quote"),
            pathlib.Path("/tmp/account\0with-nul"),
            pathlib.Path("/tmp/account\rwith-return"),
            pathlib.Path("/tmp/account\nwith-newline"),
            pathlib.Path("/" + ("a" * 4096)),
        ):
            with (
                self.subTest(unsafe_home=unsafe_home),
                mock.patch.object(state, "ACCOUNT_HOME", unsafe_home),
                self.assertRaisesRegex(
                    commands.AndroidCommandError,
                    "token path bytes are invalid",
                ),
            ):
                commands._expected_emulator_console_responses(receipt, b"kill\n")

    def test_console_receive_stops_at_exact_terminal_frame_without_waiting_for_eof(
        self,
    ) -> None:
        class ChunksThen:
            def __init__(self, chunks: list[bytes], failure: BaseException) -> None:
                self.chunks = list(chunks)
                self.failure = failure
                self.calls = 0
                self.timeouts: list[float] = []

            def settimeout(self, seconds: float) -> None:
                self.timeouts.append(seconds)

            def recv(self, _maximum: int) -> bytes:
                self.calls += 1
                if self.chunks:
                    return self.chunks.pop(0)
                raise self.failure

        acknowledgement = b"OK: killing emulator, bye bye\n"
        fragmented = ChunksThen(
            [b"OK: killing emulator,", b" bye bye\r", b"\n"],
            TimeoutError("must not wait for EOF"),
        )
        self.assertEqual(
            commands._receive_emulator_console(
                fragmented,
                expected_responses=(acknowledgement,),
            ),
            acknowledgement,
        )
        self.assertEqual(fragmented.calls, 3)

        trailing = ChunksThen(
            [b"OK: killing emulator, bye bye\nextra\n"],
            AssertionError("unreachable"),
        )
        self.assertEqual(
            commands._receive_emulator_console(
                trailing,
                expected_responses=(acknowledgement,),
            ),
            acknowledgement,
        )
        self.assertEqual(trailing.calls, 1)

        incomplete_timeout = ChunksThen(
            [b"OK: killing emulator,"],
            TimeoutError("fixture timeout"),
        )

        with self.assertRaisesRegex(
            commands.AndroidCommandError,
            "response timed out",
        ):
            commands._receive_emulator_console(
                incomplete_timeout,
                expected_responses=(acknowledgement,),
            )

        incomplete_reset = ChunksThen(
            [b"OK: killing emulator,"],
            ConnectionResetError(errno.ECONNRESET, "fixture reset"),
        )
        with self.assertRaisesRegex(
            commands.AndroidCommandError,
            "ended before its terminal frame",
        ):
            commands._receive_emulator_console(
                incomplete_reset,
                expected_responses=(acknowledgement,),
            )

        with self.assertRaisesRegex(
            commands.AndroidCommandError,
            "response contract is invalid",
        ):
            commands._receive_emulator_console(
                mock.sentinel.socket,
                expected_responses=(b"x" * 16,),
                maximum=16,
            )

        invalid_prefix = ChunksThen(
            [b"NO\n"],
            AssertionError("unreachable"),
        )
        with self.assertRaisesRegex(
            commands.AndroidCommandError,
            "outside its exact grammar",
        ):
            commands._receive_emulator_console(
                invalid_prefix,
                expected_responses=(acknowledgement,),
            )

        oversized = ChunksThen(
            [b"x" * 17],
            AssertionError("unreachable"),
        )
        with self.assertRaisesRegex(
            commands.AndroidCommandError,
            "exceeded its fixed bound",
        ):
            commands._receive_emulator_console(
                oversized,
                expected_responses=(b"x\n",),
                maximum=16,
            )

        with self.assertRaisesRegex(
            commands.AndroidCommandError,
            "terminal frames must not overlap",
        ):
            commands._receive_emulator_console(
                mock.sentinel.socket,
                expected_responses=(b"OK\n", b"OK\nextra\n"),
            )

    def test_console_receive_is_chunk_invariant_for_full_protocol_frames(
        self,
    ) -> None:
        class ChunksThenTimeout:
            def __init__(self, chunks: list[bytes]) -> None:
                self.chunks = list(chunks)
                self.calls = 0
                self.timeouts: list[float] = []

            def settimeout(self, seconds: float) -> None:
                self.timeouts.append(seconds)

            def recv(self, _maximum: int) -> bytes:
                self.calls += 1
                if self.chunks:
                    return self.chunks.pop(0)
                raise TimeoutError("terminal frame must finish the read")

        receipt = self.create_active_emulator_runtime_receipt()
        for command in (b"avd name\nquit\n", b"kill\n"):
            expected = commands._expected_emulator_console_responses(
                receipt,
                command,
            )[0]
            wire = expected.replace(b"\n", b"\r\n")
            for split in range(1, len(wire)):
                with self.subTest(command=command, split=split):
                    fragmented = ChunksThenTimeout(
                        [wire[:split], wire[split:]],
                    )
                    self.assertEqual(
                        commands._receive_emulator_console(
                            fragmented,
                            expected_responses=(expected,),
                        ),
                        expected,
                    )
                    self.assertLessEqual(fragmented.calls, 2)

            same_chunk_trailer = ChunksThenTimeout([wire + b"ignored trailer"])
            self.assertEqual(
                commands._receive_emulator_console(
                    same_chunk_trailer,
                    expected_responses=(expected,),
                ),
                expected,
            )
            later_trailer = ChunksThenTimeout([wire, b"ignored trailer"])
            self.assertEqual(
                commands._receive_emulator_console(
                    later_trailer,
                    expected_responses=(expected,),
                ),
                expected,
            )
            self.assertEqual(same_chunk_trailer.calls, 1)
            self.assertEqual(later_trailer.calls, 1)

    def test_console_receive_has_one_total_response_deadline(self) -> None:
        class SlowPrefix:
            def __init__(self) -> None:
                self.timeouts: list[float] = []
                self.calls = 0

            def settimeout(self, seconds: float) -> None:
                self.timeouts.append(seconds)

            def recv(self, _maximum: int) -> bytes:
                self.calls += 1
                return b"O" if self.calls == 1 else b"K"

        stream = SlowPrefix()
        with (
            mock.patch.object(
                commands.time,
                "monotonic",
                side_effect=[100.0, 101.0, 106.0],
            ),
            self.assertRaisesRegex(
                commands.AndroidCommandError,
                "response timed out",
            ),
        ):
            commands._receive_emulator_console(
                stream,
                expected_responses=(b"OK\n",),
            )
        self.assertEqual(stream.calls, 1)
        self.assertEqual(stream.timeouts, [4.0])

    def test_console_ack_without_process_exit_keeps_recovery_receipt(self) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        with (
            mock.patch.object(
                commands, "_same_receipt_process", return_value=mock.sentinel.live
            ),
            mock.patch.object(commands.time, "monotonic", side_effect=[0.0, 21.0]),
            mock.patch.object(commands.time, "sleep") as sleep,
            self.assertRaisesRegex(
                commands.AndroidCommandError,
                "did not exit after its authenticated console shutdown",
            ),
        ):
            commands._wait_for_recovered_emulator_exit(receipt)
        sleep.assert_not_called()
        self.assertTrue(state.owned_runtime_receipt_path().exists())

    def test_complete_recovery_uses_only_verified_protocol_shutdown(self) -> None:
        receipt = self.create_active_emulator_runtime_receipt()
        pstore = self.create_sdk_pstore_fixture()
        capability = self.load_capability()
        observed = commands.ProcessIdentity(
            pid=receipt.pid,
            uid=receipt.uid,
            started_at=receipt.started_at,
            started_subsecond=receipt.started_subsecond,
            executable=receipt.backend_path,
        )
        order: list[str] = []
        restore = state.restore_owned_avd_pstore_permissions

        def restore_after_shutdown(exact: state.OwnedRuntimeReceipt) -> None:
            self.assertEqual(order[-2:], ["exit", "resources"])
            self.assertTrue(state.owned_runtime_receipt_path().exists())
            restore(exact)
            self.assertEqual(stat.S_IMODE(pstore.stat().st_mode), 0o700)
            order.append("scratch")

        def finish_resources(
            _layout: state.AndroidRunLayout,
            _capability: state.AndroidAdbCapability,
            exact: state.OwnedRuntimeReceipt,
        ) -> state.OwnedRuntimeReceipt:
            order.append("resources")
            return exact

        with (
            mock.patch.object(state, "validate_lane_lock_descriptor"),
            mock.patch.object(
                commands,
                "probe_adb_loopback_absence",
                return_value=commands.runtime_state.AdbIsolationObservation(),
            ),
            mock.patch.object(commands, "_same_receipt_process", return_value=observed),
            mock.patch.object(
                commands,
                "_validate_recovery_receipt",
                return_value=commands.RecoveryContext(
                    layout=self.layout,
                    capability=capability,
                    launcher=receipt.launcher_path,
                    backend=receipt.backend_path,
                    current_boot=True,
                ),
            ),
            mock.patch.object(
                commands, "_wait_for_recovery_backend", return_value=observed
            ),
            mock.patch.object(
                commands,
                "_verify_recovery_listeners",
                side_effect=lambda **_kwargs: order.append("listeners"),
            ),
            mock.patch.object(
                commands,
                "_verify_owned_emulator_console_name",
                side_effect=lambda _context, _receipt: order.append("avd-name"),
            ),
            mock.patch.object(
                commands,
                "_request_owned_emulator_console_shutdown",
                side_effect=lambda _context, _receipt: order.append("console-kill"),
            ),
            mock.patch.object(
                commands,
                "_wait_for_recovered_emulator_exit",
                side_effect=lambda _receipt: order.append("exit"),
            ),
            mock.patch.object(
                commands,
                "_finish_recovery_resources",
                side_effect=finish_resources,
            ),
            mock.patch.object(
                state,
                "restore_owned_avd_pstore_permissions",
                side_effect=restore_after_shutdown,
            ) as scratch,
            mock.patch.object(commands.os, "kill") as pid_signal,
        ):
            self.assertEqual(commands.recover_owned_runtime(), "recovered")
        self.assertEqual(
            order,
            [
                "listeners",
                "avd-name",
                "listeners",
                "console-kill",
                "exit",
                "resources",
                "scratch",
            ],
        )
        scratch.assert_called_once_with(receipt)
        pid_signal.assert_not_called()
        self.assertFalse(state.owned_runtime_receipt_path().exists())


if __name__ == "__main__":
    unittest.main()
