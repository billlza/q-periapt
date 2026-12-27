#!/usr/bin/env python3
"""Run the Android evidence lane's finite adb/lsof operation set."""

from __future__ import annotations

import argparse
import dataclasses
import datetime
import enum
import errno
import hashlib
import json
import math
import os
import pathlib
import re
import resource
import shlex
import signal
import socket
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import Literal, NoReturn

import android_runtime_state as runtime_state
from android_emulator_control import (
    EMULATOR_ROUTING_PRIVATE_ADB_FIELDS,
    NATIVE_ADB_NOTIFIER_PORT,
    AdbIsolationCheckpoint,
    AndroidEmulatorControlError,
    OwnedUnixListenerObservation,
    emulator_routing_environment_sha256,
    fixed_headless_backend_path,
    parse_owned_adb_server_status,
    parse_owned_lsof_listeners,
    parse_owned_single_listener,
    probe_adb_loopback_absence,
)
from bounded_process import (
    BoundedProcessError,
    BoundedResult,
    capture_stdout,
    run,
    write_stdout_at,
)
from evidence_io import (
    EvidenceIOError,
    consume_regular_snapshot,
    consume_regular_snapshot_at,
    load_json_object_snapshot,
    load_json_object_snapshot_at,
    parse_strict_json_bytes,
    read_regular_snapshot,
)
from process_identity import (
    ProcessExecutionSnapshot,
    ProcessIdentity,
    ProcessIdentityError,
    execution_snapshot,
    host_boot_identity,
)
from process_identity import (
    snapshot as process_snapshot,
)

PACKAGE = "dev.qperiapt.androidsmoke"
INSTALLED_APK_COPY_LEAF = "installed-smoke-base.apk"
RESULT_TEXT_REMOTE = "files/qperiapt-android-device-result.txt"
RESULT_JSON_REMOTE = "files/qperiapt-android-device-result.json"
REMOTE_BASE_APK = re.compile("/[A-Za-z0-9_./+=~:-]+/base\\.apk")
DEVICE_EPOCH = re.compile("[1-9][0-9]{9,12}\\.[0-9]{3}")
DEVICE_CALENDAR_TIME = re.compile(r"[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}")
_REMOTE_PATH_CHARACTERS = frozenset(
    "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_./+=~:-"
)
_EPOCH_CHARACTERS = frozenset("0123456789.")
EXACT_CLIENT_ENVIRONMENT = MappingProxyType(
    {
        "ADB_MDNS": "0",
        "ADB_MDNS_AUTO_CONNECT": "0",
        "ADB_LOCAL_TRANSPORT_MAX_PORT": "5585",
        "ADB_USB": "0",
        "ADB_EMU": "0",
    }
)
FORBIDDEN_CLIENT_ENVIRONMENT = frozenset(
    {
        "ANDROID_ADB_SERVER_ADDRESS",
        "ANDROID_ADB_SERVER_PORT",
        "ADB_MDNS_OPENSCREEN",
        "ADB_REJECT_KILL_SERVER",
        "ADB_OSX_USB_CLEAR_ENDPOINTS",
        "ANDROID_ADB_LOG_PATH",
        "ADB_TRACE",
        "ADB_INSTALL_DEFAULT_INCREMENTAL",
        "ADB_LIBUSB",
        "ADB_LIBUSB_START_DETACHED",
    }
)
FORBIDDEN_EMULATOR_AVD_SELECTOR_ENVIRONMENT = frozenset(
    {
        "ANDROID_EMULATOR_HOME",
        "ANDROID_PREFS_ROOT",
        "ANDROID_SDK_HOME",
        "ANDROID_USER_HOME",
    }
)
EMULATOR_CONSOLE_AUTHENTICATED_MARKER = (
    b"\nOK\nAndroid Console: type 'help' for a list of commands\nOK\n"
)
EMULATOR_CONSOLE_AUTHENTICATION_BANNER_PREFIX = (
    b"Android Console: Authentication required\n"
    b"Android Console: type 'auth <auth_token>' to authenticate\n"
    b"Android Console: you can find your <auth_token> in \n'"
)
EMULATOR_CONSOLE_AUTH_TOKEN_LEAF = ".emulator_console_auth_token"
EMULATOR_CONSOLE_RESPONSE_TIMEOUT_SECONDS = 5


class AndroidCommandError(RuntimeError):
    """The private Android command capability or requested operation is invalid."""


class AdbValidationDeadlineExpired(AndroidCommandError):
    """The original observation budget cannot admit another owned-listener check."""


class InstalledApkRetryReason(str, enum.Enum):
    """Safe shell-facing reasons for an inconclusive installed-APK observation."""

    PACKAGE_UNAVAILABLE = "package-unavailable"
    TRANSPORT_ABSENT = "transport-absent"
    PULL_FAILED = "pull-failed"
    PATH_CHANGED = "path-changed"
    BYTES_MISMATCH = "bytes-mismatch"
    DEADLINE_EXHAUSTED = "deadline-exhausted"


class PackageState(str, enum.Enum):
    """Safe shell-facing package-state observations."""

    ABSENT = "absent"
    PRESENT = "present"
    QUERY_NONZERO = "retryable:query-nonzero"
    QUERY_TIMEOUT = "retryable:query-timeout"
    DEVICE_UNAVAILABLE = "retryable:device-unavailable"


class ExpectedTransportState(str, enum.Enum):
    """Private classification of the expected serial in one adb device table."""

    ABSENT = "absent"
    DEVICE = "device"
    OTHER = "other"
    INCONCLUSIVE = "inconclusive"


class EmulatorTransportRecovery(str, enum.Enum):
    """Safe shell-facing outcomes from one receipt-bound recovery attempt."""

    RECOVERED = "recovered"
    RACE_DEVICE = "race-device"
    TRANSPORT_INCONCLUSIVE = "retryable:transport-inconclusive"
    REGISTRATION_FAILED = "retryable:registration-failed"
    POST_STATE_UNAVAILABLE = "retryable:post-state-unavailable"


class AndroidOperation(str, enum.Enum):
    REGISTER_EMULATOR = "register-emulator"
    LIST_DEVICES = "list-devices"
    LSOF_INITIAL = "lsof-initial"
    LSOF_BEFORE = "lsof-before"
    LSOF_REGISTERED = "lsof-registered"
    LSOF_AFTER = "lsof-after"
    SERVER_STATUS_BEFORE = "server-status-before"
    SERVER_STATUS_REGISTERED = "server-status-registered"
    SERVER_STATUS_AFTER = "server-status-after"
    DEVICE_STATE = "device-state"
    BOOT_COMPLETED = "boot-completed"
    WAIT_FRAMEWORK_READY = "wait-framework-ready"
    PREPARE_16K_EMULATOR_GC = "prepare-16k-emulator-gc"
    QEMU_KIND = "qemu-kind"
    DEVICE_ABI = "device-abi"
    PAGE_SIZE = "page-size"
    DEVICE_SDK = "device-sdk"
    DEVICE_DEVPATH = "device-devpath"
    DEVICE_MANUFACTURER = "device-manufacturer"
    DEVICE_MODEL = "device-model"
    DEVICE_RELEASE = "device-release"
    DEVICE_FINGERPRINT = "device-fingerprint"
    ADB_VERSION = "adb-version"
    PACKAGE_STATE = "package-state"
    RECOVER_EMULATOR_TRANSPORT = "recover-emulator-transport"
    OBSERVE_INSTALLED_APK = "observe-installed-apk"
    INSTALL_APK = "install-apk"
    UNINSTALL_APP = "uninstall-app"
    DEVICE_TIME = "device-time"
    DEVICE_TIME_CALENDAR = "device-time-calendar"
    PAGE_SIZE_AUXV = "page-size-auxv"
    START_APP = "start-app"
    RUN_INSTRUMENTATION = "run-instrumentation"
    READ_RESULT_TEXT = "read-result-text"
    READ_RESULT_JSON = "read-result-json"
    CAPTURE_LOGCAT = "capture-logcat"
    CAPTURE_EMULATOR_DIAGNOSTICS = "capture-emulator-diagnostics"
    CAPTURE_EMULATOR_BASELINE = "capture-emulator-baseline"
    CAPTURE_EMULATOR_FAILURE_STATE = "capture-emulator-failure-state"
    CAPTURE_EMULATOR_APP_EXIT_INFO = "capture-emulator-app-exit-info"
    CAPTURE_EMULATOR_RECOVERY_STATE = "capture-emulator-recovery-state"
    CAPTURE_EMULATOR_RECOVERY_LOGCAT = "capture-emulator-recovery-logcat"
    CAPTURE_EMULATOR_MEMORY_RUNTIME = "capture-emulator-memory-runtime"


class OutputRoot(str, enum.Enum):
    WORK = "work"
    PROOF = "proof"


@dataclasses.dataclass(frozen=True, slots=True)
class OutputSpec:
    root: OutputRoot
    leaf: str
    maximum_bytes: int


@dataclasses.dataclass(frozen=True, slots=True)
class OperationSpec:
    mode: Literal[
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
    ]
    timeout_seconds: int
    timeout_maximum: int
    output: OutputSpec | None
    build_argv: Callable[[runtime_state.AndroidAdbCapability], tuple[str, ...]]
    requires_private_server: bool = True
    stderr_to_stdout: bool = False


@dataclasses.dataclass(frozen=True, slots=True)
class RecoveryContext:
    """Protocol-layer recovery inputs reconstructed from durable state."""

    layout: runtime_state.AndroidRunLayout
    capability: runtime_state.AndroidAdbCapability
    launcher: pathlib.Path | None
    backend: pathlib.Path | None
    current_boot: bool


def _fail(message: str) -> NoReturn:
    raise AndroidCommandError(message)


def _require(condition: bool, message: str) -> None:
    if not condition:
        _fail(message)


def _close_nonstandard_descriptors(
    *,
    preserve_lane_lock: bool = False,
    listener_activation: runtime_state.AdbListenerActivation | None = None,
) -> None:
    """Close inherited descriptors except the admitted exec resources."""
    try:
        soft_limit, _hard_limit = resource.getrlimit(resource.RLIMIT_NOFILE)
    except (OSError, ValueError) as exc:
        raise AndroidCommandError(
            f"cannot determine inherited descriptor limit: {exc}"
        ) from exc
    if soft_limit == resource.RLIM_INFINITY:
        soft_limit = 1048576
    _require(
        type(soft_limit) is int and 3 <= soft_limit <= 1048576,
        "inherited descriptor limit is outside the supported bound",
    )
    if preserve_lane_lock:
        _require(
            not os.get_inheritable(runtime_state.LANE_LOCK_FD),
            "preserved Android lane lock is not close-on-exec",
        )
    preserved = [runtime_state.LANE_LOCK_FD] if preserve_lane_lock else []
    if listener_activation is not None:
        descriptor = listener_activation.descriptor
        _require(
            type(descriptor) is int
            and 3 <= descriptor < soft_limit
            and descriptor != runtime_state.LANE_LOCK_FD
            and stat.S_ISSOCK(os.fstat(descriptor).st_mode)
            and not os.get_inheritable(descriptor),
            "private adb listener is not one reserved close-on-exec socket",
        )
        preserved.append(descriptor)
    try:
        lower = 3
        for descriptor in sorted(preserved):
            os.closerange(lower, descriptor)
            lower = descriptor + 1
        os.closerange(lower, soft_limit)
    except OSError as exc:
        raise AndroidCommandError(
            f"cannot close inherited descriptors before long-lived exec: {exc}"
        ) from exc


def create_capability_with_deferred_signals(
    *,
    adb_profile: str,
    socket_nonce: str,
    device_kind: str,
    expected_serial: str,
    run_id: str,
    signed_apk_size: int,
    signed_apk_sha256: str,
) -> None:
    managed_signals = tuple(
        (
            getattr(signal, name)
            for name in ("SIGHUP", "SIGINT", "SIGTERM")
            if hasattr(signal, name)
        )
    )
    _require(
        bool(managed_signals) and hasattr(signal, "pthread_sigmask"),
        "Android capability signal handoff requires POSIX signal masks",
    )
    received_signal = 0
    original_handlers: dict[signal.Signals, object] = {}

    def record_signal(signum: int, _frame: object) -> None:
        nonlocal received_signal
        if received_signal == 0:
            received_signal = signum

    previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, managed_signals)
    setup_primary: BaseException | None = None
    installed_signals: list[signal.Signals] = []
    try:
        for managed_signal in managed_signals:
            original_handlers[managed_signal] = signal.getsignal(managed_signal)
            signal.signal(managed_signal, record_signal)
            installed_signals.append(managed_signal)
    except BaseException as exc:
        setup_primary = exc
        for installed_signal in reversed(installed_signals):
            try:
                signal.signal(installed_signal, original_handlers[installed_signal])
            except BaseException as cleanup_error:
                setup_primary.add_note(
                    f"restoring a partially installed signal handler also failed: {cleanup_error}"
                )
        raise
    finally:
        try:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
        except BaseException as cleanup_error:
            if setup_primary is not None:
                setup_primary.add_note(
                    f"restoring the signal mask after handler setup also failed: {cleanup_error}"
                )
            else:
                raise
    capability_created = False
    capability_cleanup_attempted = False
    create_primary: BaseException | None = None
    try:
        runtime_state.create_capability(
            adb_profile=adb_profile,
            socket_nonce=socket_nonce,
            device_kind=device_kind,
            expected_serial=expected_serial,
            run_id=run_id,
            signed_apk_size=signed_apk_size,
            signed_apk_sha256=signed_apk_sha256,
        )
        capability_created = True
    except BaseException as exc:
        create_primary = exc
        raise
    finally:
        handoff_errors: list[BaseException] = []

        def remove_interrupted_capability() -> None:
            nonlocal capability_cleanup_attempted
            if (
                capability_created
                and received_signal != 0
                and (not capability_cleanup_attempted)
            ):
                capability_cleanup_attempted = True
                runtime_state.destroy_capability(
                    run_id=runtime_state.canonical_run_id(run_id), missing_ok=True
                )

        try:
            remove_interrupted_capability()
        except BaseException as cleanup_error:
            handoff_errors.append(cleanup_error)
        for managed_signal, original_handler in original_handlers.items():
            try:
                signal.signal(managed_signal, original_handler)
            except BaseException as restore_error:
                handoff_errors.append(restore_error)
            try:
                remove_interrupted_capability()
            except BaseException as cleanup_error:
                handoff_errors.append(cleanup_error)
        if handoff_errors:
            if create_primary is not None:
                for handoff_error in handoff_errors:
                    create_primary.add_note(
                        f"Android capability signal handoff also failed: {handoff_error}"
                    )
            else:
                handoff_primary = handoff_errors[0]
                for handoff_error in handoff_errors[1:]:
                    handoff_primary.add_note(
                        f"an additional Android capability handoff step failed: {handoff_error}"
                    )
                raise handoff_primary
    if received_signal != 0:
        raise SystemExit(128 + received_signal)


def _lsof_path() -> str:
    for candidate in (pathlib.Path("/usr/sbin/lsof"), pathlib.Path("/usr/bin/lsof")):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    _fail("fixed-system lsof is unavailable")


def capture_owned_emulator_listeners(
    *, run_id: str, timeout_seconds: int
) -> str:
    """Capture the receipt-owned emulator's listeners and return its identity."""
    runtime_state.validate_lane_lock_descriptor()
    layout = runtime_state.AndroidRunLayout.from_run_id(run_id)
    receipt = runtime_state.load_owned_runtime_receipt()
    _require(
        receipt is not None
        and receipt.run_id == layout.run_id
        and receipt.phase is runtime_state.RuntimePhase.EMULATOR_CHILD_REGISTERED
        and receipt.pid is not None
        and receipt.process_identity is not None,
        "emulator listener capture lacks this run's registered child receipt",
    )
    context = _validate_recovery_receipt(receipt)
    _require(
        context.layout == layout,
        "emulator listener receipt belongs to a different repository run",
    )
    capability = context.capability
    _validate_client_environment(capability)
    before = _same_receipt_process(receipt)
    _require(
        before is not None
        and context.backend is not None
        and before.executable == context.backend,
        "owned emulator is not its receipt-bound live backend",
    )
    result = _capture_owned_emulator_listeners(
        layout=layout,
        capability=capability,
        emulator_pid=receipt.pid,
        timeout_seconds=timeout_seconds,
    )
    current = runtime_state.load_owned_runtime_receipt()
    _require(
        current is not None and current.snapshot_sha256 == receipt.snapshot_sha256,
        "owned emulator receipt changed during listener capture",
    )
    confirmed_context = _validate_recovery_receipt(current)
    _require(
        confirmed_context.layout == layout
        and confirmed_context.backend == context.backend,
        "owned emulator backend changed during listener capture",
    )
    after = _same_receipt_process(current)
    _require(
        after is not None
        and after.token == before.token
        and after.executable == before.executable,
        "owned emulator identity changed during listener capture",
    )
    _require(result.returncode == 0, "owned emulator listener inspection failed")
    return after.token


def _capture_owned_emulator_listeners(
    *,
    layout: runtime_state.AndroidRunLayout,
    capability: runtime_state.AndroidAdbCapability,
    emulator_pid: int,
    timeout_seconds: int,
) -> BoundedResult:
    _require(
        type(emulator_pid) is int and emulator_pid > 1, "owned emulator pid is invalid"
    )
    _require(
        type(timeout_seconds) is int and 1 <= timeout_seconds <= 5,
        "owned emulator listener timeout must be 1 through 5 seconds",
    )
    console_port, adb_port = _owned_emulator_ports(capability)
    directory_fd = runtime_state.open_private_directory(layout.work, "Android work")
    primary: BaseException | None = None
    try:
        result = write_stdout_at(
            (
                _lsof_path(),
                "-nP",
                "-a",
                "-p",
                str(emulator_pid),
                f"-iTCP:{console_port}",
                f"-iTCP:{adb_port}",
                "-sTCP:LISTEN",
                "-Fpufn",
            ),
            output_directory_fd=directory_fd,
            output_name="emulator-listeners.txt.pending",
            timeout_seconds=timeout_seconds,
            maximum_bytes=65536,
            environment={
                "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
                "LC_ALL": "C",
                "LANG": "C",
            },
        )
    except BaseException as exc:
        primary = exc
        raise
    finally:
        runtime_state.close_descriptor(
            directory_fd, label="the Android work directory", primary=primary
        )
    return result


def _adb(
    capability: runtime_state.AndroidAdbCapability, *arguments: str
) -> tuple[str, ...]:
    return (
        str(capability.adb_snapshot_path),
        "-L",
        capability.server_socket,
        *arguments,
    )


def _device(
    capability: runtime_state.AndroidAdbCapability, *arguments: str
) -> tuple[str, ...]:
    return _adb(capability, "-s", capability.expected_serial, *arguments)


def _package_state_argv(
    capability: runtime_state.AndroidCommandCapability,
) -> tuple[str, ...]:
    # Legacy adb shell omits the guest exit code. The final record proves that
    # this fixed query returned; a disconnected/aborted command cannot supply
    # an empty successful package observation merely because adb exits zero.
    program = (
        f"pm list packages {PACKAGE}; "
        "qperiapt_query_status=$?; "
        f"printf '\\nQPERIAPT_PACKAGE_QUERY_EXIT:{capability.run_id}:%d\\n' "
        '"$qperiapt_query_status"; exit "$qperiapt_query_status"'
    )
    # adb joins shell arguments before guest parsing, so sh -c needs one
    # explicitly quoted, fixed program. The run ID is capability-validated.
    return _device(capability, "shell", "sh", "-c", shlex.quote(program))


def _boot_completed_argv(
    capability: runtime_state.AndroidAdbCapability,
) -> tuple[str, ...]:
    # Android FDE can report sys.boot_completed from its temporary encryption
    # framework, before /data is replaced and the real framework is started.
    # Native property reads avoid launching ART during that transition. Keep
    # both guest statuses because old adb shell transports discard them.
    program = (
        "qperiapt_boot=$(getprop sys.boot_completed); qperiapt_boot_status=$?; "
        "qperiapt_decrypt=$(getprop vold.decrypt); qperiapt_decrypt_status=$?; "
        'if [ "$qperiapt_boot_status" -eq 0 ]; then '
        'qperiapt_boot_status=$qperiapt_decrypt_status; fi; '
        "printf 'boot_completed=%s\\nvold_decrypt=%s\\n' "
        '"$qperiapt_boot" "$qperiapt_decrypt"; '
        f"printf '\\nQPERIAPT_BOOT_QUERY_EXIT:{capability.run_id}:%d\\n' "
        '"$qperiapt_boot_status"; exit "$qperiapt_boot_status"'
    )
    return _device(capability, "shell", "sh", "-c", shlex.quote(program))


def _native_diagnostic_argv(
    capability: runtime_state.AndroidAdbCapability,
    probes: tuple[tuple[str, tuple[str, ...]], ...],
    *, header: str, completion: str, prelude: str = "",
) -> tuple[str, ...]:
    # Every fixed probe keeps its output and exit status. A later successful
    # probe cannot hide an earlier failure, including on legacy adb transports
    # that lose the guest status. Callers choose only read-only observations.
    encoded_header = shlex.quote(header + "\\n")
    program = prelude + (
        "qperiapt_state_status=0; "
        "qperiapt_state_probe() { "
        "qperiapt_probe_name=$1; shift; "
        "printf '\\nQPERIAPT_STATE_PROBE:%s\\n' \"$qperiapt_probe_name\"; "
        '\"$@\"; qperiapt_probe_status=$?; '
        "printf '\\nQPERIAPT_STATE_STATUS:%s:%d\\n' "
        '\"$qperiapt_probe_name\" \"$qperiapt_probe_status\"; '
        'if [ "$qperiapt_state_status" -eq 0 ]; then '
        'qperiapt_state_status=$qperiapt_probe_status; fi; }; '
        f"printf {encoded_header}; "
    )
    program += "; ".join(shlex.join(("qperiapt_state_probe", label, *argv)) for label, argv in probes)
    program += (
        f"; printf '\\n{completion}:{capability.run_id}:%d\\n' "
        '"$qperiapt_state_status"; exit "$qperiapt_state_status"'
    )
    return _device(capability, "shell", "sh", "-c", shlex.quote(program))


FRAMEWORK_PROBES = (
    ("identity-before", ("qperiapt_framework_identity",)),
    ("boot-before", ("getprop", "sys.boot_completed")),
    ("decrypt-before", ("getprop", "vold.decrypt")),
    ("settings-provider", ("settings", "get", "global", "device_provisioned")),
    ("package-manager", ("pm", "path", "android")),
    ("package-absence", ("pm", "list", "packages", PACKAGE)),
    ("identity-after", ("qperiapt_framework_identity",)),
    ("boot-after", ("getprop", "sys.boot_completed")),
    ("decrypt-after", ("getprop", "vold.decrypt")),
)
FRAMEWORK_STABLE_SECONDS = 5
FRAMEWORK_16K_PREINSTALL_STABLE_SECONDS = 52
FRAMEWORK_STABLE_SAMPLES = 3
FRAMEWORK_QUERY_MAX_BYTES = 16384


def _framework_readiness_argv(
    capability: runtime_state.AndroidAdbCapability,
) -> tuple[str, ...]:
    # A sticky boot-completed property survives a system_server crash. Read
    # actual provider/package services between two process identities. PID
    # alone cannot distinguish reuse, and a zombie retains its old PID.
    # Android 6 pidof compares aliases of Bionic's basename buffer and can
    # return every process. Use pgrep's anchored regex path, available on API
    # 23; do not use its old -x path, which reads offsets under REG_NOSUB.
    prelude = (
        "qperiapt_framework_identity() { "
        "qperiapt_system_pid=$(pgrep '^system_server$'); qperiapt_pid_status=$?; "
        '[ "$qperiapt_pid_status" -eq 0 ] || return "$qperiapt_pid_status"; '
        'case "$qperiapt_system_pid" in ""|*[!0-9]*) return 65;; esac; '
        "printf 'pid=%s\\n' \"$qperiapt_system_pid\"; "
        "cat /proc/sys/kernel/random/boot_id || return $?; "
        'cat "/proc/$qperiapt_system_pid/stat"; }; '
    )
    return _native_diagnostic_argv(
        capability, FRAMEWORK_PROBES,
        header="QPERIAPT_FRAMEWORK_STATE_VERSION=1",
        completion="QPERIAPT_FRAMEWORK_STATE_EXIT", prelude=prelude,
    )


EMULATOR_GC_PROBES = (
    ("identity-before", ("qperiapt_framework_identity",)),
    ("qemu-kind", ("getprop", "ro.kernel.qemu")),
    ("device-abi", ("getprop", "ro.product.cpu.abi")),
    ("device-sdk", ("getprop", "ro.build.version.sdk")),
    ("page-size", ("getconf", "PAGE_SIZE")),
    ("force-disable-uffd-gc", ("getprop", "persist.device_config.runtime_native_boot.force_disable_uffd_gc")),
    ("collector", ("qperiapt_collector",)),
    ("package-absence", ("pm", "list", "packages", PACKAGE)),
    ("identity-after", ("qperiapt_framework_identity",)),
)


def _emulator_gc_state_argv(
    capability: runtime_state.AndroidAdbCapability,
) -> tuple[str, ...]:
    prelude = (
        "qperiapt_framework_identity() { "
        "qperiapt_system_pid=$(pgrep '^system_server$'); qperiapt_pid_status=$?; "
        '[ "$qperiapt_pid_status" -eq 0 ] || return "$qperiapt_pid_status"; '
        'case "$qperiapt_system_pid" in ""|*[!0-9]*) return 65;; esac; '
        "printf 'pid=%s\\n' \"$qperiapt_system_pid\"; "
        "cat /proc/sys/kernel/random/boot_id || return $?; "
        'cat "/proc/$qperiapt_system_pid/stat"; }; '
        "qperiapt_collector() { "
        'logcat -d -b main -v brief --pid "$qperiapt_system_pid" '
        "'system_server:I' '*:S'; }; "
    )
    return _native_diagnostic_argv(
        capability, EMULATOR_GC_PROBES,
        header="QPERIAPT_EMULATOR_GC_VERSION=1",
        completion="QPERIAPT_EMULATOR_GC_EXIT", prelude=prelude,
    )


def _configure_emulator_gc_argv(
    capability: runtime_state.AndroidAdbCapability,
) -> tuple[str, ...]:
    # AOSP ART's supported boot flag selects CC instead of UFFD/CMC. Wait for
    # SettingsToPropertiesMapper's native mirror before rebooting: ART reads
    # the cached boot properties, not the live DeviceConfig database.
    program = (
        "qperiapt_gc_status=0; "
        "device_config set_sync_disabled_for_tests persistent && "
        "device_config put runtime_native_boot force_disable_uffd_gc true "
        "|| qperiapt_gc_status=$?; "
        'if [ "$qperiapt_gc_status" -eq 0 ]; then '
        "qperiapt_gc_status=66; qperiapt_gc_attempt=0; "
        'while [ "$qperiapt_gc_attempt" -lt 100 ]; do '
        "qperiapt_gc_flag=$(getprop persist.device_config.runtime_native_boot.force_disable_uffd_gc); "
        "qperiapt_gc_probe_status=$?; "
        'if [ "$qperiapt_gc_probe_status" -ne 0 ]; then '
        "qperiapt_gc_status=$qperiapt_gc_probe_status; break; fi; "
        'if [ "$qperiapt_gc_flag" = true ]; then '
        "qperiapt_gc_status=0; break; fi; "
        "qperiapt_gc_attempt=$((qperiapt_gc_attempt + 1)); sleep 0.1; done; fi; "
        f"printf '\\nQPERIAPT_EMULATOR_GC_CONFIG_EXIT:{capability.run_id}:%d\\n' "
        '\"$qperiapt_gc_status\"; exit \"$qperiapt_gc_status\"'
    )
    return _device(capability, "shell", "sh", "-c", shlex.quote(program))


def _emulator_state_argv(
    capability: runtime_state.AndroidAdbCapability,
) -> tuple[str, ...]:
    probes = (
        ("boot-id", ("cat", "/proc/sys/kernel/random/boot_id")),
        ("uptime", ("cat", "/proc/uptime")),
        ("memory", ("cat", "/proc/meminfo")),
        # MemAvailable alone does not describe per-zone watermarks or reclaim
        # pressure. Preserve the kernel's original counters and page units;
        # these snapshots are diagnostics, not peak-memory measurements.
        ("memory-vmstat", ("cat", "/proc/vmstat")),
        ("memory-zones", ("cat", "/proc/zoneinfo")),
        ("data-space", ("df", "/data")),
        ("data-mounts", ("cat", "/proc/mounts")),
        ("crypto-state", ("getprop", "ro.crypto.state")),
        ("decrypt-state", ("getprop", "vold.decrypt")),
        ("zygote-mode", ("getprop", "ro.zygote")),
        ("zygote-primary", ("getprop", "init.svc.zygote")),
        ("zygote-secondary", ("getprop", "init.svc.zygote_secondary")),
        ("processes", ("ps",)),
    )
    return _native_diagnostic_argv(
        capability, probes, header="QPERIAPT_EMULATOR_STATE_VERSION=2",
        completion="QPERIAPT_EMULATOR_STATE_EXIT",
    )


def _emulator_memory_runtime_argv(
    capability: runtime_state.AndroidAdbCapability,
) -> tuple[str, ...]:
    # Production images deny shell reads of /proc/cmdline and /system/bin/lmkd.
    # Preserve accessible guest identity here. The host image diagnostic reads
    # lmkd as data separately; neither record attests the running process bytes.
    return _native_diagnostic_argv(
        capability, (
            ("kernel-release", ("uname", "-r")),
            ("runtime-page-size", ("getconf", "PAGE_SIZE")),
            ("build-fingerprint", ("getprop", "ro.build.fingerprint")),
            ("system-build-fingerprint", ("getprop", "ro.system.build.fingerprint")),
        ),
        header="QPERIAPT_EMULATOR_MEMORY_RUNTIME_VERSION=2",
        completion="QPERIAPT_EMULATOR_MEMORY_RUNTIME_EXIT",
    )


def _emulator_app_exit_info_argv(
    capability: runtime_state.AndroidAdbCapability,
) -> tuple[str, ...]:
    # Query only the fixed smoke package. This does not restart its dead process
    # or clear exit history, and preserves the status across legacy adb shells.
    program = (
        shlex.join(("dumpsys", "activity", "exit-info", PACKAGE))
        + "; qperiapt_exit_info_status=$?; "
        + f"printf '\\nQPERIAPT_APP_EXIT_INFO_EXIT:{capability.run_id}:%d\\n' "
        + '"$qperiapt_exit_info_status"; exit "$qperiapt_exit_info_status"'
    )
    return _device(capability, "shell", "sh", "-c", shlex.quote(program))


def _owned_emulator_ports(
    capability: runtime_state.AndroidAdbCapability,
) -> tuple[int, int]:
    _require(
        capability.device_kind == "emulator",
        "emulator registration requires an emulator capability",
    )
    match = re.fullmatch("emulator-([0-9]{4})", capability.expected_serial)
    _require(match is not None, "emulator registration serial is invalid")
    console_port = int(match.group(1))
    _require(
        5554 <= console_port <= 5584 and console_port % 2 == 0,
        "emulator registration port is outside the owned AVD range",
    )
    return (console_port, console_port + 1)


def _emulator_registration_target(
    capability: runtime_state.AndroidAdbCapability,
) -> str:
    console_port, adb_port = _owned_emulator_ports(capability)
    return f"emu:{console_port},{adb_port}"


def _operation_specs() -> Mapping[AndroidOperation, OperationSpec]:
    proof = OutputRoot.PROOF
    work = OutputRoot.WORK
    specs = {
        AndroidOperation.REGISTER_EMULATOR: OperationSpec(
            "register-emulator",
            10,
            10,
            None,
            lambda cap: _adb(cap, "connect", _emulator_registration_target(cap)),
        ),
        AndroidOperation.LIST_DEVICES: OperationSpec(
            "capture", 15, 15, None, lambda cap: _adb(cap, "devices")
        ),
        AndroidOperation.LSOF_INITIAL: OperationSpec(
            "write",
            15,
            15,
            OutputSpec(proof, "adb-listener-initial.txt", 65536),
            lambda cap: (
                _lsof_path(),
                "-nP",
                "-a",
                "-U",
                "-Ts",
                "-FpufnT",
                cap.socket_path,
            ),
            False,
        ),
        AndroidOperation.LSOF_BEFORE: OperationSpec(
            "write",
            15,
            15,
            OutputSpec(proof, "adb-listener-before.txt", 65536),
            lambda cap: (
                _lsof_path(),
                "-nP",
                "-a",
                "-U",
                "-Ts",
                "-FpufnT",
                cap.socket_path,
            ),
            False,
        ),
        AndroidOperation.LSOF_REGISTERED: OperationSpec(
            "write",
            15,
            15,
            OutputSpec(proof, "adb-listener-registered.txt", 65536),
            lambda cap: (
                _lsof_path(),
                "-nP",
                "-a",
                "-U",
                "-Ts",
                "-FpufnT",
                cap.socket_path,
            ),
            False,
        ),
        AndroidOperation.LSOF_AFTER: OperationSpec(
            "write",
            15,
            15,
            OutputSpec(proof, "adb-listener-after.txt", 65536),
            lambda cap: (
                _lsof_path(),
                "-nP",
                "-a",
                "-U",
                "-Ts",
                "-FpufnT",
                cap.socket_path,
            ),
            False,
        ),
        AndroidOperation.SERVER_STATUS_BEFORE: OperationSpec(
            "write",
            15,
            15,
            OutputSpec(proof, "adb-server-status-before.txt", 65536),
            lambda cap: _adb(cap, "server-status"),
        ),
        AndroidOperation.SERVER_STATUS_REGISTERED: OperationSpec(
            "write",
            15,
            15,
            OutputSpec(proof, "adb-server-status-registered.txt", 65536),
            lambda cap: _adb(cap, "server-status"),
        ),
        AndroidOperation.SERVER_STATUS_AFTER: OperationSpec(
            "write",
            15,
            15,
            OutputSpec(proof, "adb-server-status-after.txt", 65536),
            lambda cap: _adb(cap, "server-status"),
        ),
        AndroidOperation.DEVICE_STATE: OperationSpec(
            "capture", 15, 15, None, lambda cap: _device(cap, "get-state")
        ),
        AndroidOperation.BOOT_COMPLETED: OperationSpec(
            "capture",
            15,
            15,
            None,
            _boot_completed_argv,
        ),
        AndroidOperation.WAIT_FRAMEWORK_READY: OperationSpec(
            "framework-readiness", 120, 120, None, _framework_readiness_argv,
        ),
        AndroidOperation.PREPARE_16K_EMULATOR_GC: OperationSpec(
            "emulator-gc-preparation", 300, 300, None, _emulator_gc_state_argv,
        ),
        AndroidOperation.QEMU_KIND: OperationSpec(
            "capture",
            15,
            15,
            None,
            lambda cap: _device(cap, "shell", "getprop", "ro.kernel.qemu"),
        ),
        AndroidOperation.DEVICE_ABI: OperationSpec(
            "capture",
            15,
            15,
            None,
            lambda cap: _device(cap, "shell", "getprop", "ro.product.cpu.abi"),
        ),
        AndroidOperation.PAGE_SIZE: OperationSpec(
            "capture",
            15,
            15,
            None,
            lambda cap: _device(cap, "shell", "getconf", "PAGE_SIZE"),
        ),
        AndroidOperation.PAGE_SIZE_AUXV: OperationSpec(
            "page-size-auxv", 15, 15, None,
            lambda cap: _device(cap, "exec-out", "cat", "/proc/self/auxv"),
        ),
        AndroidOperation.DEVICE_SDK: OperationSpec(
            "capture",
            15,
            15,
            None,
            lambda cap: _device(cap, "shell", "getprop", "ro.build.version.sdk"),
        ),
        AndroidOperation.DEVICE_DEVPATH: OperationSpec(
            "write",
            15,
            15,
            OutputSpec(proof, "adb-device-devpath.txt", 4096),
            lambda cap: _device(cap, "get-devpath"),
        ),
        AndroidOperation.DEVICE_MANUFACTURER: OperationSpec(
            "capture",
            15,
            15,
            None,
            lambda cap: _device(cap, "shell", "getprop", "ro.product.manufacturer"),
        ),
        AndroidOperation.DEVICE_MODEL: OperationSpec(
            "capture",
            15,
            15,
            None,
            lambda cap: _device(cap, "shell", "getprop", "ro.product.model"),
        ),
        AndroidOperation.DEVICE_RELEASE: OperationSpec(
            "capture",
            15,
            15,
            None,
            lambda cap: _device(cap, "shell", "getprop", "ro.build.version.release"),
        ),
        AndroidOperation.DEVICE_FINGERPRINT: OperationSpec(
            "capture",
            15,
            15,
            None,
            lambda cap: _device(cap, "shell", "getprop", "ro.build.fingerprint"),
        ),
        AndroidOperation.ADB_VERSION: OperationSpec(
            "capture", 15, 15, None, lambda cap: _adb(cap, "version")
        ),
        AndroidOperation.PACKAGE_STATE: OperationSpec(
            "package-state",
            15,
            15,
            None,
            _package_state_argv,
            requires_private_server=True,
            stderr_to_stdout=True,
        ),
        AndroidOperation.RECOVER_EMULATOR_TRANSPORT: OperationSpec(
            "recover-emulator",
            15,
            15,
            None,
            lambda cap: (),
        ),
        AndroidOperation.OBSERVE_INSTALLED_APK: OperationSpec(
            "observe-apk",
            45,
            60,
            None,
            lambda cap: (),
        ),
        AndroidOperation.INSTALL_APK: OperationSpec(
            "run",
            120,
            120,
            None,
            lambda cap: _device(
                cap,
                "install",
                "--no-incremental",
                str(runtime_state.AndroidRunLayout.from_run_id(cap.run_id).signed_apk),
            ),
        ),
        AndroidOperation.UNINSTALL_APP: OperationSpec(
            "run", 60, 60, None, lambda cap: _device(cap, "uninstall", PACKAGE)
        ),
        AndroidOperation.DEVICE_TIME: OperationSpec(
            "write",
            15,
            15,
            OutputSpec(proof, "adb-device-time.txt", 4096),
            lambda cap: _device(cap, "shell", "date", "+%s.%3N"),
        ),
        AndroidOperation.DEVICE_TIME_CALENDAR: OperationSpec(
            "write", 15, 15, OutputSpec(proof, "adb-device-time.txt", 4096),
            # API 23 date uses strftime; logcat accepts this local calendar
            # form. Round down to the containing second for a lower bound.
            # adb shell joins its arguments before the guest shell parses them.
            lambda cap: _device(cap, "shell", "date", "'+%m-%d %H:%M:%S.000'"),
        ),
        AndroidOperation.START_APP: OperationSpec(
            "capture",
            30,
            30,
            None,
            lambda cap: _device(
                cap,
                "shell",
                "am",
                "start",
                "-W",
                "-n",
                f"{PACKAGE}/.QPeriaptSmokeActivity",
                "--es",
                "qperiapt_run_id",
                cap.run_id,
            ),
            stderr_to_stdout=True,
        ),
        AndroidOperation.RUN_INSTRUMENTATION: OperationSpec(
            "write",
            110,
            110,
            OutputSpec(proof, "adb-instrumentation.txt", 16777216),
            lambda cap: _device(
                cap,
                "shell",
                "am",
                "instrument",
                "-w",
                "-e",
                "qperiapt_run_id",
                cap.run_id,
                f"{PACKAGE}/.QPeriaptResultInstrumentation",
            ),
            stderr_to_stdout=True,
        ),
        AndroidOperation.READ_RESULT_TEXT: OperationSpec(
            "write",
            15,
            15,
            OutputSpec(proof, "qperiapt-android-device-result.txt.tmp", 1048576),
            lambda cap: _device(
                cap, "exec-out", "run-as", PACKAGE, "cat", RESULT_TEXT_REMOTE
            ),
        ),
        AndroidOperation.READ_RESULT_JSON: OperationSpec(
            "write",
            15,
            15,
            OutputSpec(proof, "qperiapt-android-device-result.json", 4194304),
            lambda cap: _device(
                cap, "exec-out", "run-as", PACKAGE, "cat", RESULT_JSON_REMOTE
            ),
        ),
        AndroidOperation.CAPTURE_LOGCAT: OperationSpec(
            "logcat",
            30,
            30,
            OutputSpec(proof, "logcat-raw.txt", 16777216),
            lambda cap: (),
        ),
        AndroidOperation.CAPTURE_EMULATOR_DIAGNOSTICS: OperationSpec(
            "emulator-diagnostics",
            30,
            30,
            OutputSpec(proof, "emulator-crash-logcat.txt", 16777216),
            lambda cap: (),
        ),
        AndroidOperation.CAPTURE_EMULATOR_BASELINE: OperationSpec(
            "emulator-diagnostics", 15, 15,
            OutputSpec(proof, "emulator-state-before.txt", 65536),
            _emulator_state_argv, stderr_to_stdout=True,
        ),
        AndroidOperation.CAPTURE_EMULATOR_FAILURE_STATE: OperationSpec(
            "emulator-diagnostics", 15, 15,
            OutputSpec(proof, "emulator-state-failure.txt", 65536),
            _emulator_state_argv, stderr_to_stdout=True,
        ),
        AndroidOperation.CAPTURE_EMULATOR_APP_EXIT_INFO: OperationSpec(
            "emulator-diagnostics", 15, 15,
            OutputSpec(proof, "emulator-app-exit-info.txt", 1048576),
            _emulator_app_exit_info_argv, stderr_to_stdout=True,
        ),
        AndroidOperation.CAPTURE_EMULATOR_RECOVERY_STATE: OperationSpec(
            "emulator-diagnostics", 5, 5,
            OutputSpec(proof, "emulator-state-recovery.txt", 65536),
            _emulator_state_argv, stderr_to_stdout=True,
        ),
        AndroidOperation.CAPTURE_EMULATOR_RECOVERY_LOGCAT: OperationSpec(
            "emulator-diagnostics", 5, 5,
            OutputSpec(proof, "emulator-recovery-logcat.txt", 16777216),
            lambda cap: (),
        ),
        AndroidOperation.CAPTURE_EMULATOR_MEMORY_RUNTIME: OperationSpec(
            "emulator-diagnostics", 15, 15,
            OutputSpec(proof, "emulator-memory-runtime.txt", 4194304),
            _emulator_memory_runtime_argv, stderr_to_stdout=True,
        ),
    }
    return MappingProxyType(specs)


OPERATION_SPECS = _operation_specs()


def _validate_client_environment(
    capability: runtime_state.AndroidAdbCapability,
) -> None:
    exact = {
        **EXACT_CLIENT_ENVIRONMENT,
        "ADB_SERVER_SOCKET": capability.server_socket,
        "ADB_VENDOR_KEYS": str(capability.vendor_key),
    }
    for name, expected in exact.items():
        _require(
            os.environ.get(name) == expected,
            f"Android command environment changed: {name}",
        )
    for name in FORBIDDEN_CLIENT_ENVIRONMENT:
        _require(
            name not in os.environ, f"unsupported Android command environment: {name}"
        )


def _base_environment(capability: runtime_state.AndroidAdbCapability) -> dict[str, str]:
    return {
        "HOME": str(runtime_state.ACCOUNT_HOME),
        "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
        "TMPDIR": "/tmp",
        "LC_ALL": "C",
        "LANG": "C",
        "ADB_MDNS": "0",
        "ADB_MDNS_AUTO_CONNECT": "0",
        "ADB_LOCAL_TRANSPORT_MAX_PORT": "5585",
        "ADB_SERVER_SOCKET": capability.server_socket,
        "ADB_VENDOR_KEYS": str(capability.vendor_key),
    }


def _client_environment(
    capability: runtime_state.AndroidAdbCapability,
) -> dict[str, str]:
    return {**_base_environment(capability), "ADB_USB": "0", "ADB_EMU": "0"}


def _server_environment(
    capability: runtime_state.AndroidAdbCapability,
) -> dict[str, str]:
    return {
        **_base_environment(capability),
        "ADB_USB": "1" if capability.device_kind == "physical" else "0",
        "ADB_EMU": "0",
    }


def _validate_server_environment(
    capability: runtime_state.AndroidAdbCapability,
) -> None:
    server_transport = {
        "ADB_USB": "1" if capability.device_kind == "physical" else "0",
        "ADB_EMU": "0",
    }
    exact = {
        "ADB_MDNS": "0",
        "ADB_MDNS_AUTO_CONNECT": "0",
        "ADB_LOCAL_TRANSPORT_MAX_PORT": "5585",
        "ADB_SERVER_SOCKET": capability.server_socket,
        "ADB_VENDOR_KEYS": str(capability.vendor_key),
        **server_transport,
    }
    for name, expected in exact.items():
        _require(
            os.environ.get(name) == expected,
            f"Android server environment changed: {name}",
        )
    for name in FORBIDDEN_CLIENT_ENVIRONMENT:
        _require(
            name not in os.environ, f"unsupported Android server environment: {name}"
        )


def _validate_adb_at(
    directory_fd: int, capability: runtime_state.AndroidAdbCapability
) -> None:
    observed = consume_regular_snapshot_at(
        directory_fd,
        runtime_state.adb_snapshot_leaf(capability.run_id),
        display_path=capability.adb_snapshot_path,
        maximum=runtime_state.MAX_TOOL_BYTES,
        label="Android adb snapshot",
        validate_metadata=runtime_state.private_executable_metadata,
    )
    _require(
        observed.size == capability.adb_size
        and observed.sha256 == capability.adb_sha256,
        "Android adb snapshot changed after capability creation",
    )


def _validate_adb(
    layout: runtime_state.AndroidRunLayout,
    capability: runtime_state.AndroidAdbCapability,
) -> None:
    directory_fd = runtime_state.open_private_directory(layout.work, "Android work")
    primary: BaseException | None = None
    try:
        _validate_adb_at(directory_fd, capability)
    except BaseException as exc:
        primary = exc
        raise
    finally:
        runtime_state.close_descriptor(
            directory_fd, label="the Android work directory", primary=primary
        )


def _load_capability_for_layout(
    layout: runtime_state.AndroidRunLayout,
) -> runtime_state.AndroidCommandCapability:
    snapshot = load_json_object_snapshot(
        layout.capability,
        maximum=runtime_state.MAX_CAPABILITY_BYTES,
        label="Android command capability",
        validate_metadata=runtime_state.private_file_metadata,
    )
    capability = runtime_state.load_capability_snapshot_for_layout(
        snapshot, layout=layout
    )
    _validate_adb(layout, capability)
    return capability


def _validate_tool_and_apk(
    layout: runtime_state.AndroidRunLayout,
    capability: runtime_state.AndroidCommandCapability,
    operation: AndroidOperation,
) -> None:
    _validate_adb(layout, capability)
    if operation in {
        AndroidOperation.INSTALL_APK,
        AndroidOperation.OBSERVE_INSTALLED_APK,
    }:
        observed = consume_regular_snapshot(
            layout.signed_apk,
            maximum=runtime_state.MAX_APK_BYTES,
            label="signed Android smoke APK",
        )
        _require(
            observed.size == capability.signed_apk_size
            and observed.sha256 == capability.signed_apk_sha256,
            "signed Android smoke APK changed after capability creation",
        )


def _emulator_environment(
    capability: runtime_state.AndroidAdbCapability,
) -> dict[str, str]:
    sdk_root = runtime_state.ADB_PROFILE_PATHS[capability.adb_profile].parent.parent
    return {
        **_client_environment(capability),
        "ANDROID_HOME": str(sdk_root),
        "ANDROID_SDK_ROOT": str(sdk_root),
        "ANDROID_AVD_HOME": str(runtime_state.avd_home_directory()),
        "ANDROID_ADB_SERVER_PORT": str(NATIVE_ADB_NOTIFIER_PORT),
    }


def _fixed_emulator_paths(
    capability: runtime_state.AndroidAdbCapability,
    device_abi: str,
) -> tuple[pathlib.Path, pathlib.Path]:
    _require(
        capability.device_kind == "emulator",
        "owned emulator execution requires an emulator capability",
    )
    source_adb = runtime_state.ADB_PROFILE_PATHS[capability.adb_profile]
    _require(
        source_adb.parent.name == "platform-tools" and source_adb.name == "adb",
        "fixed Android SDK adb layout changed",
    )
    launcher = source_adb.parent.parent / "emulator" / "emulator"
    try:
        backend = fixed_headless_backend_path(launcher, device_abi)
        return launcher.resolve(strict=True), backend.resolve(strict=True)
    except (AndroidEmulatorControlError, OSError) as exc:
        raise AndroidCommandError(
            f"cannot resolve the fixed Android emulator executables: {exc}"
        ) from exc


def _executable_file_identity(path: pathlib.Path, label: str) -> tuple[int, int]:
    try:
        metadata = path.lstat()
    except OSError as exc:
        raise AndroidCommandError(f"cannot inspect {label}: {exc}") from exc
    _require(
        stat.S_ISREG(metadata.st_mode)
        and not path.is_symlink()
        and metadata.st_mode & 0o111 != 0,
        f"{label} must be a non-symlink executable regular file",
    )
    return metadata.st_dev, metadata.st_ino


def exec_emulator(
    run_id: str, device_abi: str,
    expected_runtime_profile: str = runtime_state.DEFAULT_RUNTIME_PROFILE,
) -> NoReturn:
    """Persist recovery identity, drop the lane lock, and exec one fixed AVD."""
    runtime_state.validate_lane_lock_descriptor()
    layout = runtime_state.AndroidRunLayout.from_run_id(run_id)
    prior_receipt = runtime_state.load_owned_runtime_receipt()
    _require(prior_receipt is not None, "runtime recovery receipt is missing")
    _require(
        prior_receipt.run_id == layout.run_id
        and prior_receipt.adb_server_started
        and prior_receipt.adb_socket_directory_sealed
        and (not prior_receipt.emulator_started),
        "runtime recovery receipt is not awaiting this emulator",
    )
    capability = runtime_state.load_capability(layout.run_id)
    _validate_adb(layout, capability)
    _validate_owned_adb_server_for_client(capability)
    canonical_abi = runtime_state.canonical_runtime_emulator_abi(device_abi)
    selection = runtime_state.validate_runtime_avd_selection(
        capability.adb_profile,
        canonical_abi,
        expected_runtime_profile,
    )
    canonical_avd = selection.name
    launcher, backend = _fixed_emulator_paths(capability, canonical_abi)
    try:
        identity = process_snapshot(os.getpid())
    except ProcessIdentityError as exc:
        raise AndroidCommandError(
            f"cannot identify the emulator exec process: {exc}"
        ) from exc
    token, token_identity = _emulator_console_auth_token()
    del token
    launcher_device, launcher_inode = _executable_file_identity(
        launcher, "Android emulator launcher"
    )
    backend_device, backend_inode = _executable_file_identity(
        backend, "Android emulator backend"
    )
    backend_snapshot = consume_regular_snapshot(
        backend,
        maximum=runtime_state.MAX_TOOL_BYTES,
        label="Android emulator backend",
        validate_metadata=runtime_state.executable_metadata,
    )
    confirmed_token, confirmed_token_identity = _emulator_console_auth_token(
        token_identity
    )
    del confirmed_token
    console_port, _adb_port = _owned_emulator_ports(capability)
    confirmed_selection = runtime_state.validate_runtime_avd_selection(
        capability.adb_profile,
        canonical_abi,
        expected_runtime_profile,
    )
    _require(
        confirmed_selection == selection,
        "fixed Android AVD selection changed before emulator registration",
    )
    guest_logcat = _prepare_emulator_guest_logcat(layout)
    receipt = runtime_state.register_emulator_child(
        receipt=prior_receipt,
        registration=runtime_state.EmulatorChildRegistration(
            process=identity,
            avd_name=canonical_avd,
            device_abi=canonical_abi,
            console_port=console_port,
            native_adb_notifier_port=NATIVE_ADB_NOTIFIER_PORT,
            console_auth_token=confirmed_token_identity,
            launcher_path=launcher,
            launcher_device=launcher_device,
            launcher_inode=launcher_inode,
            backend_path=backend,
            backend_device=backend_device,
            backend_inode=backend_inode,
            backend_sha256=backend_snapshot.sha256,
        ),
    )
    _validate_adb(layout, capability)
    _validate_owned_adb_server_for_client(capability)
    emulator_environment = _emulator_environment(capability)
    argv = [
        str(launcher),
        "-avd",
        canonical_avd,
        "-port",
        str(receipt.console_port),
        "-no-snapshot",
        "-read-only",
        "-no-window",
        "-no-audio",
        "-no-boot-anim",
        "-show-kernel",
        "-logcat",
        "lmkd:V lowmemorykiller:V adbd:V init:I libc:F DEBUG:V AndroidRuntime:E ActivityManager:I system_server:I zygote64:I *:S",
        "-logcat-output",
        str(guest_logcat),
        "-no-direct-adb",
        "-adb-path",
        str(capability.adb_snapshot_path),
        "-gpu",
        "swiftshader",
    ]
    if (capability.adb_profile == "linux-system" and canonical_abi == "x86_64"
            and expected_runtime_profile == "api35-16k"):
        # The hosted API 35 / 16 KiB image defaults to 2560 MiB and its
        # system services repeatedly hit the low-memory killer. Give this
        # fixed test profile explicit RAM; APK and cleanup admission stay exact.
        argv.extend(["-memory", "4096"])
    runtime_state.record_pre_exec_adb_isolation_checkpoint(layout.run_id)
    try:
        runtime_state.arm_lane_lock_close_on_exec()
        _close_nonstandard_descriptors(preserve_lane_lock=True)
        os.execve(str(launcher), argv, emulator_environment)
    except BaseException as primary:
        if isinstance(primary, OSError):
            raise AndroidCommandError(
                f"cannot start the owned Android emulator: {primary}"
            ) from primary
        raise


def _prepare_emulator_guest_logcat(layout: runtime_state.AndroidRunLayout) -> pathlib.Path:
    """Keep guest diagnostics available when its ADB transport has failed.

    Kernel output remains on inherited stdout (emulator.log). A separate logcat
    file avoids assigning both guest consoles to QEMU's stdio character device.
    The private run directory and exclusive leaf prevent stale-log replacement.
    """
    leaf = "emulator-guest-logcat.txt"
    directory_fd = _output_directory(layout, OutputRoot.PROOF)
    primary: BaseException | None = None
    try:
        descriptor = os.open(
            leaf,
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | os.O_NOFOLLOW
            | getattr(os, "O_CLOEXEC", 0),
            0o600,
            dir_fd=directory_fd,
        )
        os.close(descriptor)
        return layout.proof / leaf
    except BaseException as exc:
        primary = exc
        raise
    finally:
        runtime_state.close_descriptor(
            directory_fd, label="the emulator diagnostic directory", primary=primary
        )


def _same_receipt_process(
    receipt: runtime_state.OwnedRuntimeReceipt,
) -> ProcessIdentity | None:
    _require(
        receipt.emulator_started
        and receipt.pid is not None
        and (receipt.process_identity is not None),
        "pending runtime receipt has no emulator process identity",
    )
    try:
        observed = process_snapshot(receipt.pid)
    except ProcessIdentityError as exc:
        try:
            os.kill(receipt.pid, 0)
        except ProcessLookupError:
            return None
        except PermissionError as permission_error:
            raise AndroidCommandError(
                "cannot inspect the owned emulator process under the current account"
            ) from permission_error
        except OSError as probe_error:
            if probe_error.errno == errno.ESRCH:
                return None
            raise AndroidCommandError(
                f"cannot determine whether the owned emulator still exists: {probe_error}"
            ) from probe_error
        raise AndroidCommandError(
            f"owned emulator still exists but its identity cannot be read: {exc}"
        ) from exc
    if observed.token != receipt.process_identity:
        return None
    return observed


def _same_receipt_adb_server_process(
    receipt: runtime_state.OwnedRuntimeReceipt,
) -> ProcessIdentity | None:
    _require(
        receipt.adb_server_started
        and receipt.adb_server_pid is not None
        and (receipt.adb_server_process_identity is not None),
        "pending runtime receipt has no adb server process identity",
    )
    try:
        observed = process_snapshot(receipt.adb_server_pid)
    except ProcessIdentityError as exc:
        try:
            os.kill(receipt.adb_server_pid, 0)
        except ProcessLookupError:
            return None
        except PermissionError as permission_error:
            raise AndroidCommandError(
                "cannot inspect the owned adb server process under the current account"
            ) from permission_error
        except OSError as probe_error:
            if probe_error.errno == errno.ESRCH:
                return None
            raise AndroidCommandError(
                f"cannot determine whether the owned adb server still exists: {probe_error}"
            ) from probe_error
        raise AndroidCommandError(
            f"owned adb server still exists but its identity cannot be read: {exc}"
        ) from exc
    if observed.token != receipt.adb_server_process_identity:
        return None
    return observed


def _validate_receipt_adb_server_executable(
    receipt: runtime_state.OwnedRuntimeReceipt,
    capability: runtime_state.AndroidAdbCapability,
    observed: ProcessIdentity,
) -> None:
    _require(
        receipt.adb_server_initial_executable is not None
        and receipt.adb_server_initial_executable_device is not None
        and (receipt.adb_server_initial_executable_inode is not None)
        and (receipt.adb_snapshot_device is not None)
        and (receipt.adb_snapshot_inode is not None),
        "owned adb server receipt lacks executable identity",
    )
    if observed.executable == receipt.adb_server_initial_executable:
        identity = _executable_file_identity(
            observed.executable, "adb server initial executable"
        )
        _require(
            identity
            == (
                receipt.adb_server_initial_executable_device,
                receipt.adb_server_initial_executable_inode,
            ),
            "owned adb server initial executable identity changed",
        )
        return
    _require(
        observed.executable == capability.adb_snapshot_path,
        "owned adb server execed an unexpected executable",
    )
    identity = _executable_file_identity(
        capability.adb_snapshot_path, "Android adb snapshot"
    )
    _require(
        identity == (receipt.adb_snapshot_device, receipt.adb_snapshot_inode),
        "owned adb server snapshot identity changed",
    )


def _capture_recovery_adb_listener(
    capability: runtime_state.AndroidAdbCapability,
    receipt: runtime_state.OwnedRuntimeReceipt,
    *,
    timeout_seconds: int = 5,
) -> OwnedUnixListenerObservation | None:
    result = capture_stdout(
        (
            _lsof_path(),
            "-nP",
            "-a",
            "-U",
            "-Ts",
            "-FpufnT",
            capability.socket_path,
        ),
        timeout_seconds=timeout_seconds,
        maximum_bytes=65536,
        environment={
            "PATH": "/usr/bin:/bin:/usr/sbin:/sbin",
            "LC_ALL": "C",
            "LANG": "C",
        },
    )
    if result.returncode == 1 and result.stdout == b"":
        return None
    _require(result.returncode == 0, "owned adb server listener inspection failed")
    try:
        text = result.stdout.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AndroidCommandError(
            "owned adb server listener output is not UTF-8"
        ) from exc
    try:
        observation = parse_owned_single_listener(
            text,
            expected_pid=receipt.adb_server_pid,
            expected_uid=receipt.uid,
            expected_endpoint=capability.socket_path,
            dialect=runtime_state.owned_unix_listener_dialect(
                receipt.adb_profile
            ),
            expected_listener_descriptor=receipt.adb_listener_descriptor,
        )
    except AndroidEmulatorControlError as exc:
        raise AndroidCommandError(str(exc)) from exc
    return observation


def _wait_for_recovery_adb_server(
    receipt: runtime_state.OwnedRuntimeReceipt,
    capability: runtime_state.AndroidAdbCapability,
    *,
    deadline: float | None = None,
) -> ProcessIdentity | None:
    """Observe only the receipt-bound Python-to-adb exec transition."""
    effective_deadline = time.monotonic() + 5 if deadline is None else deadline
    socket_path = pathlib.Path(capability.socket_path)
    while True:
        observed = _same_receipt_adb_server_process(receipt)
        if observed is None:
            return None
        _validate_receipt_adb_server_executable(receipt, capability, observed)
        socket_present = os.path.lexists(socket_path)
        if observed.executable == capability.adb_snapshot_path and socket_present:
            receipt = runtime_state.refresh_adb_listener_activation(receipt)
            _require(
                receipt.adb_listener_activation is None
                or receipt.phase is not runtime_state.RuntimePhase.ADB_CHILD_REGISTERED,
                "owned adb exec lacks its completed listener activation",
            )
            return observed
        _require(
            not socket_present or receipt.adb_listener_activation is not None,
            "owned adb socket appeared before the receipt-bound adb exec",
        )
        if socket_present:
            _socket_directory_metadata(
                capability, receipt, allowed_modes=frozenset({0o700, 0o500})
            )
            metadata = socket_path.lstat()
            _require(
                stat.S_ISSOCK(metadata.st_mode) and metadata.st_uid == receipt.uid,
                "private adb activation endpoint changed type or owner",
            )
        remaining = effective_deadline - time.monotonic()
        _require(
            remaining > 0,
            "owned adb server is live but its private socket is not ready",
        )
        time.sleep(min(0.05, remaining))


def _wait_for_recovered_adb_server_exit(
    receipt: runtime_state.OwnedRuntimeReceipt,
) -> None:
    deadline = time.monotonic() + 15
    while True:
        if _same_receipt_adb_server_process(receipt) is None:
            return
        remaining = deadline - time.monotonic()
        _require(remaining > 0, "owned adb server did not exit after protocol shutdown")
        time.sleep(min(0.1, remaining))


def _validate_owned_adb_server_for_client(
    capability: runtime_state.AndroidAdbCapability,
    *,
    deadline: float | None = None,
) -> None:
    """Prevent adb clients from auto-starting an unowned replacement server."""
    runtime_state.validate_lane_lock_descriptor()
    receipt = runtime_state.load_owned_runtime_receipt()
    _require(
        receipt is not None
        and receipt.run_id == capability.run_id
        and receipt.adb_server_started,
        "Android client lacks this run's started adb server receipt",
    )
    try:
        current_host_boot = host_boot_identity()
    except ProcessIdentityError as exc:
        raise AndroidCommandError(
            f"cannot verify adb client runtime host: {exc}"
        ) from exc
    _require(
        receipt.uid == os.geteuid()
        and receipt.host_identity == current_host_boot.host
        and (receipt.boot_identity == current_host_boot.boot),
        "Android client adb server receipt belongs to another runtime",
    )
    observed = _wait_for_recovery_adb_server(
        receipt, capability, deadline=deadline
    )
    _require(observed is not None, "owned adb server exited before client operation")
    receipt = _reconcile_live_adb_seal(
        capability, receipt, observed, deadline=deadline
    )
    _require(
        os.path.lexists(capability.socket_path),
        "owned adb server socket disappeared before client operation",
    )
    listener_timeout = _remaining_adb_listener_timeout(deadline)
    _require(
        _capture_recovery_adb_listener(
            capability, receipt, timeout_seconds=listener_timeout
        ),
        "owned adb server listener disappeared before client operation",
    )


def _socket_directory_metadata(
    capability: runtime_state.AndroidAdbCapability,
    receipt: runtime_state.OwnedRuntimeReceipt,
    *,
    allowed_modes: frozenset[int],
) -> os.stat_result:
    directory = pathlib.Path(capability.socket_path).parent
    try:
        metadata = directory.lstat()
    except OSError as exc:
        raise AndroidCommandError(
            f"cannot inspect private adb socket directory: {exc}"
        ) from exc
    _require(
        stat.S_ISDIR(metadata.st_mode)
        and (not directory.is_symlink())
        and (metadata.st_uid == os.geteuid())
        and (
            (metadata.st_dev, metadata.st_ino)
            == (receipt.adb_socket_directory_device, receipt.adb_socket_directory_inode)
        )
        and (stat.S_IMODE(metadata.st_mode) in allowed_modes),
        "private adb socket directory identity or mode changed",
    )
    return metadata


def _remaining_adb_listener_timeout(deadline: float | None) -> int:
    """Bound one listener capture by the caller's absolute deadline."""

    if deadline is None:
        return 5
    remaining = deadline - time.monotonic()
    _require(math.isfinite(remaining), "owned adb server validation deadline is not finite")
    if remaining < 1:
        raise AdbValidationDeadlineExpired("owned adb server validation deadline expired")
    return min(5, int(remaining))


def _reconcile_live_adb_seal(
    capability: runtime_state.AndroidAdbCapability,
    receipt: runtime_state.OwnedRuntimeReceipt,
    observed: ProcessIdentity,
    *,
    deadline: float | None = None,
) -> runtime_state.OwnedRuntimeReceipt:
    """Make phase and directory mode durably safe before any adb client."""

    receipt = runtime_state.refresh_adb_listener_activation(receipt)
    _validate_receipt_adb_server_executable(receipt, capability, observed)
    _require(
        observed.executable == capability.adb_snapshot_path,
        "cannot reconcile adb sealing before the exact adb exec",
    )
    observation = _capture_recovery_adb_listener(
        capability,
        receipt,
        timeout_seconds=_remaining_adb_listener_timeout(deadline),
    )
    _require(
        observation is not None,
        "cannot reconcile adb sealing without the exact live listener",
    )
    directory = pathlib.Path(capability.socket_path).parent
    phase = receipt.phase
    if phase in {
        runtime_state.RuntimePhase.ADB_CHILD_REGISTERED,
        runtime_state.RuntimePhase.ADB_LISTENER_READY,
    }:
        _socket_directory_metadata(
            capability, receipt, allowed_modes=frozenset({0o700})
        )
        receipt = runtime_state.begin_adb_seal(
            receipt,
            observation.listener_descriptor,
        )
        rebound = _capture_recovery_adb_listener(
            capability,
            receipt,
            timeout_seconds=_remaining_adb_listener_timeout(deadline),
        )
        _require(
            rebound is not None,
            "bound adb listener changed before socket-directory sealing",
        )
        phase = receipt.phase
    if phase is runtime_state.RuntimePhase.ADB_SEALING:
        metadata = _socket_directory_metadata(
            capability, receipt, allowed_modes=frozenset({0o500, 0o700})
        )
        if stat.S_IMODE(metadata.st_mode) == 0o700:
            directory.chmod(0o500)
        _socket_directory_metadata(
            capability, receipt, allowed_modes=frozenset({0o500})
        )
        receipt = runtime_state.complete_adb_seal(receipt)
        phase = receipt.phase
    _require(
        phase
        in {
            runtime_state.RuntimePhase.ADB_SEALED,
            runtime_state.RuntimePhase.EMULATOR_CHILD_REGISTERED,
        },
        "live adb server receipt cannot reach a client-safe phase",
    )
    metadata = _socket_directory_metadata(
        capability, receipt, allowed_modes=frozenset({0o500, 0o700})
    )
    if stat.S_IMODE(metadata.st_mode) == 0o700:
        directory.chmod(0o500)
    _socket_directory_metadata(capability, receipt, allowed_modes=frozenset({0o500}))
    return receipt


def seal_private_adb_directory(run_id: str) -> None:
    """Seal the exact live server directory before any adb client can auto-start."""
    runtime_state.validate_lane_lock_descriptor()
    capability = runtime_state.load_capability(run_id)
    receipt = runtime_state.load_owned_runtime_receipt()
    _require(
        receipt is not None
        and receipt.run_id == capability.run_id
        and receipt.phase
        in {
            runtime_state.RuntimePhase.ADB_CHILD_REGISTERED,
            runtime_state.RuntimePhase.ADB_LISTENER_READY,
        },
        "private adb directory is not awaiting this run's seal",
    )
    observed = _wait_for_recovery_adb_server(receipt, capability)
    _require(
        observed is not None and observed.executable == capability.adb_snapshot_path,
        "cannot seal a private adb directory without its exact live server",
    )
    receipt = runtime_state.refresh_adb_listener_activation(receipt)
    _require(
        _capture_recovery_adb_listener(capability, receipt),
        "cannot seal a private adb directory without its exact listener",
    )
    try:
        _reconcile_live_adb_seal(capability, receipt, observed)
    except OSError as exc:
        raise AndroidCommandError(f"cannot seal private adb directory: {exc}") from exc


def _recovery_adb_capability(
    layout: runtime_state.AndroidRunLayout, receipt: runtime_state.OwnedRuntimeReceipt
) -> runtime_state.AndroidAdbCapability:
    server_socket, socket_path = runtime_state.server_socket_identity(
        receipt.socket_nonce
    )
    return runtime_state.AndroidAdbCapability(
        adb_profile=receipt.adb_profile,
        adb_snapshot_path=layout.work / runtime_state.adb_snapshot_leaf(receipt.run_id),
        adb_size=receipt.adb_size,
        adb_sha256=receipt.adb_sha256,
        socket_nonce=receipt.socket_nonce,
        native_adb_notifier_port=receipt.native_adb_notifier_port,
        server_socket=server_socket,
        socket_path=socket_path,
        vendor_key=runtime_state.ACCOUNT_HOME / ".android/adbkey",
        device_kind=receipt.device_kind,
        expected_serial=receipt.expected_serial,
        run_id=receipt.run_id,
    )


def _load_recovery_adb_capability(
    layout: runtime_state.AndroidRunLayout, receipt: runtime_state.OwnedRuntimeReceipt
) -> runtime_state.AndroidAdbCapability:
    """Validate whichever capability bytes remain and reconstruct cleanup identity."""
    recovery = _recovery_adb_capability(layout, receipt)
    directory_fd = runtime_state.open_private_directory(
        layout.work, "Android recovery work"
    )
    primary: BaseException | None = None
    try:
        capability_present = True
        try:
            snapshot = load_json_object_snapshot_at(
                directory_fd,
                runtime_state.CAPABILITY_LEAF,
                display_path=layout.capability,
                maximum=runtime_state.MAX_CAPABILITY_BYTES,
                label="Android command capability",
                validate_metadata=runtime_state.private_file_metadata,
            )
        except EvidenceIOError:
            try:
                os.stat(
                    runtime_state.CAPABILITY_LEAF,
                    dir_fd=directory_fd,
                    follow_symlinks=False,
                )
            except FileNotFoundError:
                capability_present = False
            else:
                raise
        if capability_present:
            capability = runtime_state.load_capability_snapshot_for_layout(
                snapshot, layout=layout
            )
            _require(
                capability.adb_profile == recovery.adb_profile
                and capability.adb_size == recovery.adb_size
                and (capability.adb_sha256 == recovery.adb_sha256)
                and (capability.socket_nonce == recovery.socket_nonce)
                and (capability.device_kind == recovery.device_kind)
                and (capability.expected_serial == recovery.expected_serial),
                "runtime recovery receipt differs from its run capability",
            )
        adb_present = True
        try:
            adb_snapshot = consume_regular_snapshot_at(
                directory_fd,
                runtime_state.adb_snapshot_leaf(receipt.run_id),
                display_path=recovery.adb_snapshot_path,
                maximum=runtime_state.MAX_TOOL_BYTES,
                label="Android adb snapshot",
                validate_metadata=runtime_state.private_executable_metadata,
            )
        except EvidenceIOError:
            try:
                os.stat(
                    runtime_state.adb_snapshot_leaf(receipt.run_id),
                    dir_fd=directory_fd,
                    follow_symlinks=False,
                )
            except FileNotFoundError:
                adb_present = False
            else:
                raise
        if adb_present:
            _require(
                adb_snapshot.size == recovery.adb_size
                and adb_snapshot.sha256 == recovery.adb_sha256,
                "runtime recovery adb snapshot differs from its receipt",
            )
        return recovery
    except BaseException as exc:
        primary = exc
        raise
    finally:
        runtime_state.close_descriptor(
            directory_fd, label="the Android recovery work directory", primary=primary
        )


def _validate_recovery_receipt(
    receipt: runtime_state.OwnedRuntimeReceipt, *, validate_active_emulator: bool = True
) -> RecoveryContext:
    _require(
        receipt.uid == os.geteuid(),
        "owned runtime receipt belongs to a different account",
    )
    try:
        current_host_boot = host_boot_identity()
    except ProcessIdentityError as exc:
        raise AndroidCommandError(
            f"cannot verify runtime recovery host: {exc}"
        ) from exc
    _require(
        receipt.host_identity == current_host_boot.host,
        "owned runtime receipt belongs to a different host",
    )
    current_boot = receipt.boot_identity == current_host_boot.boot
    _require(
        current_boot, "current-boot recovery validation received a prior-boot receipt"
    )
    try:
        repository_metadata = receipt.repository_root.lstat()
    except OSError as exc:
        raise AndroidCommandError(
            f"cannot inspect the recovery repository root: {exc}"
        ) from exc
    _require(
        stat.S_ISDIR(repository_metadata.st_mode)
        and (not receipt.repository_root.is_symlink()),
        "owned runtime recovery repository root changed type",
    )
    run_root = (
        receipt.repository_root
        / "target"
        / runtime_state.RUNS_ROOT_LEAF
        / receipt.run_id
    )
    try:
        run_root_metadata = run_root.lstat()
    except OSError as exc:
        raise AndroidCommandError(
            f"cannot inspect the recovery run root: {exc}"
        ) from exc
    _require(
        stat.S_ISDIR(run_root_metadata.st_mode)
        and (not run_root.is_symlink())
        and (run_root_metadata.st_uid == os.geteuid())
        and (stat.S_IMODE(run_root_metadata.st_mode) == 448)
        and (
            (run_root_metadata.st_dev, run_root_metadata.st_ino)
            == (receipt.run_root_device, receipt.run_root_inode)
        ),
        "owned runtime recovery run-root identity changed",
    )
    layout = runtime_state.AndroidRunLayout(
        run_id=receipt.run_id,
        root=run_root,
        work=run_root / "work",
        proof=run_root / "proof",
        capability=run_root / "work" / runtime_state.CAPABILITY_LEAF,
        signed_apk=run_root / "proof" / runtime_state.SIGNED_APK_LEAF,
    )
    capability = _load_recovery_adb_capability(layout, receipt)
    if not receipt.emulator_started or not validate_active_emulator:
        return RecoveryContext(
            layout=layout,
            capability=capability,
            launcher=None,
            backend=None,
            current_boot=current_boot,
        )
    launcher, backend = _fixed_emulator_paths(capability, receipt.device_abi)
    _require(
        launcher == receipt.launcher_path and backend == receipt.backend_path,
        "owned emulator executable paths changed after launch",
    )
    launcher_identity = _executable_file_identity(launcher, "Android emulator launcher")
    backend_identity = _executable_file_identity(backend, "Android emulator backend")
    backend_snapshot = consume_regular_snapshot(
        backend,
        maximum=runtime_state.MAX_TOOL_BYTES,
        label="Android emulator backend",
        validate_metadata=runtime_state.executable_metadata,
    )
    _require(
        launcher_identity == (receipt.launcher_device, receipt.launcher_inode)
        and backend_identity == (receipt.backend_device, receipt.backend_inode),
        "owned emulator executable identity changed after launch",
    )
    _require(
        backend_snapshot.sha256 == receipt.backend_sha256,
        "owned emulator backend bytes changed after launch",
    )
    return RecoveryContext(
        layout=layout,
        capability=capability,
        launcher=launcher,
        backend=backend,
        current_boot=current_boot,
    )


def _wait_for_recovery_backend(
    receipt: runtime_state.OwnedRuntimeReceipt,
    launcher: pathlib.Path,
    backend: pathlib.Path,
) -> ProcessIdentity | None:
    deadline = time.monotonic() + 10
    while True:
        observed = _same_receipt_process(receipt)
        if observed is None:
            return None
        if observed.executable == backend:
            return observed
        _require(
            observed.executable == launcher,
            "owned emulator execed an unexpected executable",
        )
        remaining = deadline - time.monotonic()
        _require(
            remaining > 0, "owned emulator launcher did not become its fixed backend"
        )
        time.sleep(min(0.05, remaining))


def _verify_recovery_listeners(
    *,
    layout: runtime_state.AndroidRunLayout,
    capability: runtime_state.AndroidAdbCapability,
    receipt: runtime_state.OwnedRuntimeReceipt,
    timeout_seconds: int = 5,
) -> None:
    capture = _capture_owned_emulator_listeners(
        layout=layout,
        capability=capability,
        emulator_pid=receipt.pid,
        timeout_seconds=timeout_seconds,
    )
    _require(
        capture.returncode == 0,
        "owned emulator listener inspection failed",
    )
    pending = layout.work / "emulator-listeners.txt.pending"
    snapshot = read_regular_snapshot(
        pending,
        maximum=65536,
        label="owned emulator recovery listeners",
        validate_metadata=runtime_state.private_file_metadata,
    )
    try:
        text = snapshot.data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AndroidCommandError(
            "owned emulator recovery listeners are not UTF-8"
        ) from exc
    try:
        parse_owned_lsof_listeners(
            text,
            expected_pid=receipt.pid,
            expected_uid=receipt.uid,
            console_port=receipt.console_port,
            adb_port=receipt.console_port + 1,
        )
    except AndroidEmulatorControlError as exc:
        raise AndroidCommandError(str(exc)) from exc


def _register_owned_emulator(
    capability: runtime_state.AndroidAdbCapability, *, timeout_seconds: int
) -> BoundedResult:
    result = capture_stdout(
        OPERATION_SPECS[AndroidOperation.REGISTER_EMULATOR].build_argv(capability),
        timeout_seconds=timeout_seconds,
        maximum_bytes=512,
        stderr=subprocess.STDOUT,
        environment=_client_environment(capability),
    )
    accepted = _accepted_emulator_registration_responses(capability)
    _require(
        result.returncode == 0 and result.stdout in accepted,
        f"owned emulator registration was not an exact success (returncode={result.returncode}, response_hex={result.stdout.hex()})",
    )
    return result


def _accepted_emulator_registration_responses(
    capability: runtime_state.AndroidAdbCapability,
) -> frozenset[bytes]:
    """Return the complete exact response grammar for the fixed port pair."""

    console_port, adb_port = _owned_emulator_ports(capability)
    return frozenset(
        {
            f"Connected to emulator on ports {console_port},{adb_port}\n".encode(
                "ascii"
            ),
            f"Emulator already registered on port {adb_port}\n".encode("ascii"),
        }
    )


def _emulator_console_auth_token_path() -> pathlib.Path:
    """Return the account-bound path shared by token I/O and banner parsing."""

    return runtime_state.ACCOUNT_HOME / EMULATOR_CONSOLE_AUTH_TOKEN_LEAF


def _emulator_console_auth_token(
    expected: runtime_state.ConsoleAuthTokenIdentity | None = None,
) -> tuple[bytes, runtime_state.ConsoleAuthTokenIdentity]:
    """Read and identify the private console token without logging its bytes."""
    token_path = _emulator_console_auth_token_path()
    try:
        descriptor = os.open(
            token_path, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        )
    except OSError as exc:
        raise AndroidCommandError(
            f"cannot open the Android emulator console authentication token: {exc}"
        ) from exc
    primary: BaseException | None = None
    try:
        metadata = os.fstat(descriptor)
        _require(
            stat.S_ISREG(metadata.st_mode)
            and metadata.st_uid == os.geteuid()
            and (metadata.st_nlink == 1)
            and (stat.S_IMODE(metadata.st_mode) == 384),
            "Android emulator console authentication token must be one private regular file",
        )
        runtime_state.reject_macos_allow_acl(
            descriptor, "Android emulator console authentication token"
        )
        chunks: list[bytes] = []
        remaining = 4097
        while remaining:
            chunk = os.read(descriptor, min(remaining, 4096))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        _require(
            1 <= len(raw) <= 4096,
            "Android emulator console authentication token size is invalid",
        )
        token = raw.rstrip(b"\r\n")
        _require(
            token
            and len(token) <= 4094
            and all((33 <= value <= 126 and value != 32 for value in token)),
            "Android emulator console authentication token bytes are invalid",
        )
        identity = runtime_state.ConsoleAuthTokenIdentity(
            device=metadata.st_dev,
            inode=metadata.st_ino,
            sha256=hashlib.sha256(raw).hexdigest(),
        )
        _require(
            expected is None or identity == expected,
            "Android emulator console authentication token changed after emulator launch",
        )
        return token, identity
    except BaseException as exc:
        primary = exc
        raise
    finally:
        runtime_state.close_descriptor(
            descriptor,
            label="the Android emulator console authentication token",
            primary=primary,
        )


def _normalize_emulator_console_response(response: bytes) -> bytes:
    return response.replace(b"\r\n", b"\n")


def _receive_emulator_console(
    sock: socket.socket,
    *,
    expected_responses: tuple[bytes, ...],
    maximum: int = 16384,
    deadline: float | None = None,
) -> bytes:
    """Read one exact terminal frame without requiring socket EOF.

    The fixed console protocol is line-delimited. Bytes received after the
    terminal line belong to no command response and are not interpreted.
    """
    _require(
        type(expected_responses) is tuple
        and expected_responses
        and type(maximum) is int
        and 1 <= maximum <= 16384
        and len(set(expected_responses)) == len(expected_responses)
        and all(
            type(expected) is bytes
            and expected
            and b"\r" not in expected
            and len(expected) < maximum
            for expected in expected_responses
        ),
        "owned emulator console response contract is invalid",
    )
    _require(
        all(
            not left.startswith(right)
            for left in expected_responses
            for right in expected_responses
            if left != right
        ),
        "owned emulator console terminal frames must not overlap",
    )
    effective_deadline = (
        time.monotonic() + EMULATOR_CONSOLE_RESPONSE_TIMEOUT_SECONDS
        if deadline is None
        else deadline
    )
    response = bytearray()
    while len(response) < maximum:
        remaining = effective_deadline - time.monotonic()
        _require(
            remaining > 0,
            "owned emulator console response timed out",
        )
        try:
            sock.settimeout(remaining)
            chunk = sock.recv(min(4096, maximum - len(response)))
        except TimeoutError as exc:
            raise AndroidCommandError(
                "owned emulator console response timed out"
            ) from exc
        except OSError as exc:
            if response and exc.errno in {errno.ECONNRESET, errno.EPIPE}:
                break
            raise AndroidCommandError(
                f"cannot read the owned emulator console response: {exc}"
            ) from exc
        if not chunk:
            break
        response.extend(chunk)
        _require(
            len(response) <= maximum,
            "owned emulator console response exceeded its fixed bound",
        )
        normalized = _normalize_emulator_console_response(bytes(response))
        for expected in expected_responses:
            if normalized.startswith(expected):
                return expected
        prefix = normalized[:-1] if normalized.endswith(b"\r") else normalized
        _require(
            any(expected.startswith(prefix) for expected in expected_responses),
            "owned emulator console response was outside its exact grammar",
        )
    normalized = _normalize_emulator_console_response(bytes(response))
    _require(
        normalized in expected_responses,
        "owned emulator console response ended before its terminal frame",
    )
    return normalized


def _expected_emulator_console_responses(
    receipt: runtime_state.OwnedRuntimeReceipt,
    command: bytes,
) -> tuple[bytes, ...]:
    authenticated_prefix = _emulator_console_authenticated_prefix()
    if command == b"avd name\nquit\n":
        _require(
            receipt.avd_name is not None,
            "owned emulator console name response lacks its receipt AVD name",
        )
        return (
            authenticated_prefix
            + receipt.avd_name.encode("ascii")
            + b"\nOK\n",
        )
    _require(
        command == b"kill\n",
        "owned emulator console response command is outside the fixed set",
    )
    return (
        authenticated_prefix + b"OK: killing emulator, bye bye\n",
    )


def _emulator_console_authenticated_prefix() -> bytes:
    """Return the exact account-bound banner through successful authentication."""

    token_path = os.fsencode(_emulator_console_auth_token_path())
    _require(
        token_path.startswith(b"/")
        and len(token_path) <= 4096
        and b"\0" not in token_path
        and b"\r" not in token_path
        and b"\n" not in token_path
        and b"'" not in token_path,
        "Android emulator console authentication token path bytes are invalid",
    )
    return (
        EMULATOR_CONSOLE_AUTHENTICATION_BANNER_PREFIX
        + token_path
        + b"'"
        + EMULATOR_CONSOLE_AUTHENTICATED_MARKER
    )


def _emulator_console_exchange(
    context: RecoveryContext,
    receipt: runtime_state.OwnedRuntimeReceipt,
    command: bytes,
    *,
    deadline: float | None = None,
) -> bytes:
    _require(
        receipt.emulator_started
        and receipt.console_port is not None
        and (receipt.avd_name is not None),
        "owned emulator console shutdown lacks its receipt identity",
    )
    _require(
        command in {b"avd name\nquit\n", b"kill\n"},
        "owned emulator console command is outside the fixed set",
    )
    try:
        connect_timeout = EMULATOR_CONSOLE_RESPONSE_TIMEOUT_SECONDS
        if deadline is not None:
            remaining = deadline - time.monotonic()
            _require(remaining > 0, "owned emulator console deadline expired")
            connect_timeout = min(connect_timeout, remaining)
        with socket.create_connection(
            ("127.0.0.1", receipt.console_port),
            timeout=connect_timeout,
        ) as console:
            fresh = _same_receipt_process(receipt)
            _require(
                context.backend is not None
                and fresh is not None
                and (fresh.executable == context.backend),
                "owned emulator identity changed after console connection",
            )
            listener_timeout = 5
            if deadline is not None:
                remaining = deadline - time.monotonic()
                _require(remaining >= 1, "owned emulator console deadline expired")
                listener_timeout = min(5, max(1, int(remaining)))
            _verify_recovery_listeners(
                layout=context.layout,
                capability=context.capability,
                receipt=receipt,
                timeout_seconds=listener_timeout,
            )
            expected_token = receipt.console_auth_token_identity
            _require(
                expected_token is not None,
                "owned emulator receipt lacks its console token identity",
            )
            token, _identity = _emulator_console_auth_token(expected_token)
            if deadline is not None:
                remaining = deadline - time.monotonic()
                _require(remaining > 0, "owned emulator console deadline expired")
                console.settimeout(remaining)
            request = b"auth " + token + b"\n" + command
            console.sendall(request)
            expected_responses = _expected_emulator_console_responses(
                receipt,
                command,
            )
            if deadline is None:
                response = _receive_emulator_console(
                    console, expected_responses=expected_responses
                )
            else:
                response = _receive_emulator_console(
                    console,
                    expected_responses=expected_responses,
                    deadline=deadline,
                )
    except AndroidCommandError:
        raise
    except OSError as exc:
        raise AndroidCommandError(
            f"cannot connect to the owned Android emulator console: {exc}"
        ) from exc
    return _authenticated_emulator_console_payload(response)


def _authenticated_emulator_console_payload(response: bytes) -> bytes:
    """Return the exact command payload after the authenticated console banner."""

    authenticated_prefix = _emulator_console_authenticated_prefix()
    _require(
        type(response) is bytes
        and response.startswith(authenticated_prefix)
        and response.count(EMULATOR_CONSOLE_AUTHENTICATED_MARKER) == 1,
        "owned emulator console authentication response was not exact",
    )
    return response[len(authenticated_prefix) :]


def _verify_owned_emulator_console_name(
    context: RecoveryContext,
    receipt: runtime_state.OwnedRuntimeReceipt,
    *,
    deadline: float | None = None,
) -> None:
    payload = _emulator_console_exchange(
        context, receipt, b"avd name\nquit\n", deadline=deadline
    )
    _require(
        payload == receipt.avd_name.encode("ascii") + b"\nOK\n",
        "owned emulator console AVD name was not an exact match",
    )


def _request_owned_emulator_console_shutdown(
    context: RecoveryContext, receipt: runtime_state.OwnedRuntimeReceipt
) -> None:
    payload = _emulator_console_exchange(context, receipt, b"kill\n")
    _require(
        payload == b"OK: killing emulator, bye bye\n",
        "owned emulator console rejected its authenticated shutdown request",
    )


def _wait_for_recovered_emulator_exit(
    receipt: runtime_state.OwnedRuntimeReceipt,
) -> None:
    deadline = time.monotonic() + 20
    while True:
        if _same_receipt_process(receipt) is None:
            return
        remaining = deadline - time.monotonic()
        _require(
            remaining > 0,
            "owned emulator did not exit after its authenticated console shutdown",
        )
        time.sleep(min(0.2, remaining))


def _request_verified_owned_emulator_stop(
    context: RecoveryContext, receipt: runtime_state.OwnedRuntimeReceipt
) -> None:
    """Use only the authenticated receipt-bound console to request shutdown."""
    _require(
        context.launcher is not None and context.backend is not None,
        "active emulator shutdown lacks its executable identity",
    )
    _require(
        receipt.native_adb_notifier_port == NATIVE_ADB_NOTIFIER_PORT,
        "active emulator shutdown lacks its native adb notifier isolation",
    )
    probe_adb_loopback_absence()
    observed = _wait_for_recovery_backend(receipt, context.launcher, context.backend)
    _require(observed is not None, "owned emulator exited before protocol shutdown")
    _verify_recovery_listeners(
        layout=context.layout, capability=context.capability, receipt=receipt
    )
    _verify_owned_emulator_console_name(context, receipt)
    fresh = _same_receipt_process(receipt)
    _require(
        fresh is not None and fresh.executable == context.backend,
        "owned emulator identity changed before protocol shutdown",
    )
    _verify_recovery_listeners(
        layout=context.layout, capability=context.capability, receipt=receipt
    )
    _request_owned_emulator_console_shutdown(context, receipt)


def request_normal_owned_emulator_stop(run_id: str) -> None:
    runtime_state.validate_lane_lock_descriptor()
    receipt = runtime_state.load_owned_runtime_receipt()
    _require(
        receipt is not None
        and receipt.run_id == runtime_state.canonical_run_id(run_id)
        and receipt.emulator_started,
        "owned emulator stop request lacks this run's active receipt",
    )
    _require(
        _same_receipt_process(receipt) is not None,
        "owned emulator exited before its normal protocol shutdown",
    )
    context = _validate_recovery_receipt(receipt, validate_active_emulator=True)
    _request_verified_owned_emulator_stop(context, receipt)


def request_owned_adb_stop(
    layout: runtime_state.AndroidRunLayout,
    capability: runtime_state.AndroidAdbCapability,
    receipt: runtime_state.OwnedRuntimeReceipt,
) -> tuple[bool, runtime_state.OwnedRuntimeReceipt]:
    socket_path = pathlib.Path(capability.socket_path)
    observed = (
        _wait_for_recovery_adb_server(receipt, capability)
        if receipt.adb_server_started
        else None
    )
    receipt = runtime_state.refresh_adb_listener_activation(receipt)
    if not os.path.lexists(socket_path):
        _require(
            observed is None,
            "owned adb server is live but its private socket is not ready",
        )
        return False, receipt
    try:
        socket_metadata = socket_path.lstat()
    except OSError as exc:
        raise AndroidCommandError(
            f"cannot inspect private adb recovery socket: {exc}"
        ) from exc
    _require(
        stat.S_ISSOCK(socket_metadata.st_mode)
        and socket_metadata.st_uid == os.geteuid(),
        "private adb recovery endpoint changed type or owner",
    )
    _socket_directory_metadata(capability, receipt, allowed_modes=frozenset({320, 448}))
    if observed is None:
        _require(
            receipt.adb_server_started,
            "private adb recovery socket lacks its started server receipt",
        )
        listener_present = _capture_recovery_adb_listener(capability, receipt)
        _require(
            not listener_present,
            "private adb recovery socket lacks its live owned server process",
        )
        pathlib.Path(capability.socket_path).parent.chmod(448)
        socket_path.unlink()
        return False, receipt
    listener_present = _capture_recovery_adb_listener(capability, receipt)
    _require(
        receipt.adb_server_started and listener_present,
        "private adb recovery socket lacks its live owned server process",
    )
    receipt = _reconcile_live_adb_seal(capability, receipt, observed)
    _validate_adb(layout, capability)
    result = run(
        _adb(capability, "kill-server"),
        timeout_seconds=15,
        environment=_client_environment(capability),
    )
    _require(result.returncode == 0, "private adb server rejected protocol shutdown")
    return True, receipt


def finalize_owned_adb_stop(
    capability: runtime_state.AndroidAdbCapability,
    receipt: runtime_state.OwnedRuntimeReceipt,
) -> None:
    """Finalize only after the receipt-bound server process is confirmed gone."""
    if receipt.adb_server_started:
        _require(
            _same_receipt_adb_server_process(receipt) is None,
            "cannot finalize private adb cleanup while its server is live",
        )
    socket_path = pathlib.Path(capability.socket_path)
    socket_directory = socket_path.parent
    if not os.path.lexists(socket_directory):
        return
    _socket_directory_metadata(capability, receipt, allowed_modes=frozenset({320, 448}))
    try:
        socket_directory.chmod(448)
        if os.path.lexists(socket_path):
            metadata = socket_path.lstat()
            _require(
                stat.S_ISSOCK(metadata.st_mode) and metadata.st_uid == os.geteuid(),
                "private adb endpoint changed before final cleanup",
            )
            socket_path.unlink()
        socket_directory.rmdir()
    except OSError as exc:
        raise AndroidCommandError(
            f"cannot finalize private adb cleanup: {exc}"
        ) from exc


def request_normal_owned_adb_stop(run_id: str) -> None:
    runtime_state.validate_lane_lock_descriptor()
    receipt = runtime_state.load_owned_runtime_receipt()
    _require(receipt is not None, "owned runtime receipt is missing")
    layout = runtime_state.AndroidRunLayout.from_run_id(run_id)
    _require(
        receipt.run_id == layout.run_id, "owned runtime receipt belongs to another run"
    )
    capability = _load_recovery_adb_capability(layout, receipt)
    requested, _receipt = request_owned_adb_stop(layout, capability, receipt)
    _require(
        requested,
        "owned adb server exited before its normal protocol shutdown",
    )


def finalize_normal_owned_adb_stop(run_id: str) -> None:
    runtime_state.validate_lane_lock_descriptor()
    receipt = runtime_state.load_owned_runtime_receipt()
    _require(receipt is not None, "owned runtime receipt is missing")
    layout = runtime_state.AndroidRunLayout.from_run_id(run_id)
    _require(
        receipt.run_id == layout.run_id, "owned runtime receipt belongs to another run"
    )
    capability = _load_recovery_adb_capability(layout, receipt)
    finalize_owned_adb_stop(capability, receipt)


def _finish_recovery_resources(
    layout: runtime_state.AndroidRunLayout,
    capability: runtime_state.AndroidAdbCapability,
    receipt: runtime_state.OwnedRuntimeReceipt,
) -> runtime_state.OwnedRuntimeReceipt:
    """Stop and remove the exact prior run's private adb recovery resources."""
    requested, receipt = request_owned_adb_stop(layout, capability, receipt)
    if requested:
        _wait_for_recovered_adb_server_exit(receipt)
    finalize_owned_adb_stop(capability, receipt)
    runtime_state.retire_recovery_capability(layout, receipt)
    return receipt


def _finish_previous_boot_resources(receipt: runtime_state.OwnedRuntimeReceipt) -> None:
    """Retire only offline files after a confirmed reboot; never signal a PID."""
    _server_socket, socket_path_text = runtime_state.server_socket_identity(
        receipt.socket_nonce
    )
    socket_directory = pathlib.Path(socket_path_text).parent
    try:
        directory_metadata = socket_directory.lstat()
    except FileNotFoundError:
        directory_metadata = None
    except OSError as exc:
        raise AndroidCommandError(
            f"cannot inspect prior-boot adb directory: {exc}"
        ) from exc
    if directory_metadata is not None:
        _require(
            stat.S_ISDIR(directory_metadata.st_mode)
            and (not socket_directory.is_symlink())
            and (directory_metadata.st_uid == os.geteuid())
            and (
                (directory_metadata.st_dev, directory_metadata.st_ino)
                == (
                    receipt.adb_socket_directory_device,
                    receipt.adb_socket_directory_inode,
                )
            )
            and (stat.S_IMODE(directory_metadata.st_mode) in {320, 448}),
            "prior-boot adb directory identity changed",
        )
        socket_directory.chmod(448)
        socket_path = pathlib.Path(socket_path_text)
        try:
            socket_metadata = socket_path.lstat()
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise AndroidCommandError(
                f"cannot inspect prior-boot adb socket: {exc}"
            ) from exc
        else:
            _require(
                stat.S_ISSOCK(socket_metadata.st_mode)
                and socket_metadata.st_uid == os.geteuid(),
                "prior-boot adb endpoint changed type or owner",
            )
            socket_path.unlink()
        socket_directory.rmdir()
    try:
        repository_metadata = receipt.repository_root.lstat()
    except FileNotFoundError:
        return
    except OSError as exc:
        raise AndroidCommandError(
            f"cannot inspect the prior-boot recovery repository root: {exc}"
        ) from exc
    if not (
        stat.S_ISDIR(repository_metadata.st_mode)
        and (not receipt.repository_root.is_symlink())
    ):
        return
    run_root = (
        receipt.repository_root
        / "target"
        / runtime_state.RUNS_ROOT_LEAF
        / receipt.run_id
    )
    try:
        run_root_metadata = run_root.lstat()
    except FileNotFoundError:
        return
    except OSError as exc:
        raise AndroidCommandError(
            f"cannot inspect the prior-boot recovery run root: {exc}"
        ) from exc
    if not (
        stat.S_ISDIR(run_root_metadata.st_mode)
        and (not run_root.is_symlink())
        and (run_root_metadata.st_uid == os.geteuid())
        and (stat.S_IMODE(run_root_metadata.st_mode) == 448)
        and (
            (run_root_metadata.st_dev, run_root_metadata.st_ino)
            == (receipt.run_root_device, receipt.run_root_inode)
        )
    ):
        return
    layout = runtime_state.AndroidRunLayout(
        run_id=receipt.run_id,
        root=run_root,
        work=run_root / "work",
        proof=run_root / "proof",
        capability=run_root / "work" / runtime_state.CAPABILITY_LEAF,
        signed_apk=run_root / "proof" / runtime_state.SIGNED_APK_LEAF,
    )
    runtime_state.retire_recovery_capability(layout, receipt)


def _current_boot_origin_is_missing(receipt: runtime_state.OwnedRuntimeReceipt) -> bool:
    """Distinguish an absent checkout/run from a changed existing identity."""
    try:
        repository_metadata = receipt.repository_root.lstat()
    except FileNotFoundError:
        return True
    except OSError as exc:
        raise AndroidCommandError(
            f"cannot inspect the recovery repository root: {exc}"
        ) from exc
    _require(
        stat.S_ISDIR(repository_metadata.st_mode)
        and (not receipt.repository_root.is_symlink()),
        "owned runtime recovery repository root changed type",
    )
    run_root = (
        receipt.repository_root
        / "target"
        / runtime_state.RUNS_ROOT_LEAF
        / receipt.run_id
    )
    try:
        run_metadata = run_root.lstat()
    except FileNotFoundError:
        return True
    except OSError as exc:
        raise AndroidCommandError(
            f"cannot inspect the recovery run root: {exc}"
        ) from exc
    _require(
        stat.S_ISDIR(run_metadata.st_mode)
        and (not run_root.is_symlink())
        and (run_metadata.st_uid == os.geteuid())
        and (stat.S_IMODE(run_metadata.st_mode) == 448)
        and (
            (run_metadata.st_dev, run_metadata.st_ino)
            == (receipt.run_root_device, receipt.run_root_inode)
        ),
        "owned runtime recovery run-root identity changed",
    )
    return False


def _finish_missing_origin_current_boot(
    receipt: runtime_state.OwnedRuntimeReceipt,
) -> runtime_state.OwnedRuntimeReceipt:
    """Narrowly retire account/socket state without protocol or PID signalling."""
    if receipt.emulator_started:
        _require(
            _same_receipt_process(receipt) is None,
            "cannot retire a missing-origin receipt while its emulator is live",
        )
    if receipt.adb_server_started:
        _require(
            _same_receipt_adb_server_process(receipt) is None,
            "cannot retire a missing-origin receipt while its adb server is live",
        )
    run_root = (
        receipt.repository_root
        / "target"
        / runtime_state.RUNS_ROOT_LEAF
        / receipt.run_id
    )
    layout = runtime_state.AndroidRunLayout(
        run_id=receipt.run_id,
        root=run_root,
        work=run_root / "work",
        proof=run_root / "proof",
        capability=run_root / "work" / runtime_state.CAPABILITY_LEAF,
        signed_apk=run_root / "proof" / runtime_state.SIGNED_APK_LEAF,
    )
    capability = _recovery_adb_capability(layout, receipt)
    requested, receipt = request_owned_adb_stop(layout, capability, receipt)
    _require(
        not requested,
        "missing-origin cleanup unexpectedly requested an adb protocol stop",
    )
    finalize_owned_adb_stop(capability, receipt)
    return receipt


def _retire_quiescent_owned_runtime(
    receipt: runtime_state.OwnedRuntimeReceipt, *, completed: bool = False
) -> None:
    """Finish fixed AVD scratch only after the caller proved owned shutdown."""

    runtime_state.restore_owned_avd_pstore_permissions(receipt)
    if completed and receipt.device_kind == "emulator":
        runtime_state.record_post_cleanup_adb_isolation_checkpoint(receipt)
    runtime_state.retire_owned_runtime_receipt(receipt)


def recover_owned_runtime() -> Literal["none", "stale-retired", "recovered"]:
    """Recover one prior SIGKILL orphan under the caller's stable lane lock."""
    runtime_state.validate_lane_lock_descriptor()
    runtime_state.cleanup_owned_runtime_receipt_staging_files()
    receipt = runtime_state.load_owned_runtime_receipt(missing_ok=True)
    if receipt is None:
        return "none"
    _require(
        receipt.uid == os.geteuid(),
        "owned runtime receipt belongs to a different account",
    )
    try:
        current_host_boot = host_boot_identity()
    except ProcessIdentityError as exc:
        raise AndroidCommandError(
            f"cannot verify runtime recovery host: {exc}"
        ) from exc
    _require(
        receipt.host_identity == current_host_boot.host,
        "owned runtime receipt belongs to a different host",
    )
    if receipt.boot_identity != current_host_boot.boot:
        _finish_previous_boot_resources(receipt)
        _retire_quiescent_owned_runtime(receipt)
        return "stale-retired"
    if _current_boot_origin_is_missing(receipt):
        receipt = _finish_missing_origin_current_boot(receipt)
        _retire_quiescent_owned_runtime(receipt)
        return "stale-retired"
    context = _validate_recovery_receipt(receipt, validate_active_emulator=False)
    layout = context.layout
    capability = context.capability
    if not receipt.emulator_started:
        receipt = _finish_recovery_resources(layout, capability, receipt)
        _retire_quiescent_owned_runtime(receipt)
        return "stale-retired"
    observed = _same_receipt_process(receipt)
    if observed is None:
        receipt = _finish_recovery_resources(layout, capability, receipt)
        _retire_quiescent_owned_runtime(receipt)
        return "stale-retired"
    active_context = _validate_recovery_receipt(receipt, validate_active_emulator=True)
    _request_verified_owned_emulator_stop(active_context, receipt)
    _wait_for_recovered_emulator_exit(receipt)
    receipt = _finish_recovery_resources(layout, capability, receipt)
    _retire_quiescent_owned_runtime(receipt)
    return "recovered"


def _stopped_owned_runtime_receipt(run_id: str) -> runtime_state.OwnedRuntimeReceipt:
    """Return the exact receipt only after every owned runtime resource is gone."""

    runtime_state.validate_lane_lock_descriptor()
    receipt = runtime_state.load_owned_runtime_receipt()
    _require(receipt is not None, "owned runtime receipt is missing")
    _require(
        receipt.run_id == runtime_state.canonical_run_id(run_id),
        "owned runtime receipt belongs to a different run",
    )
    context = _validate_recovery_receipt(receipt, validate_active_emulator=False)
    _require(
        context.current_boot,
        "runtime retirement cannot retire a prior-boot receipt",
    )
    if receipt.emulator_started:
        _require(
            _same_receipt_process(receipt) is None,
            "cannot retire an owned runtime receipt while its process is still live",
        )
    if receipt.adb_server_started:
        _require(
            _same_receipt_adb_server_process(receipt) is None,
            "cannot retire an owned runtime receipt while its adb server is still live",
        )
    socket_path = pathlib.Path(context.capability.socket_path)
    _require(
        not os.path.lexists(socket_path)
        and (not os.path.lexists(context.layout.capability))
        and (not os.path.lexists(context.capability.adb_snapshot_path)),
        "cannot retire an owned runtime receipt while private adb resources remain",
    )
    socket_directory = socket_path.parent
    _require(
        not os.path.lexists(socket_directory),
        "cannot retire an owned runtime receipt while its private adb directory remains",
    )
    return receipt


def retire_stopped_owned_runtime(run_id: str) -> None:
    """Retire a successful normal-run receipt with complete cleanup evidence."""

    receipt = _stopped_owned_runtime_receipt(run_id)
    _retire_quiescent_owned_runtime(receipt, completed=True)


def retire_failed_stopped_owned_runtime(
    run_id: str,
    primary_exit_status: int,
) -> None:
    """Retire a failed run without manufacturing successful cleanup checkpoints."""

    _require(
        type(primary_exit_status) is int and 1 <= primary_exit_status <= 255,
        "failed runtime retirement requires a nonzero primary exit status",
    )
    receipt = _stopped_owned_runtime_receipt(run_id)
    _retire_quiescent_owned_runtime(receipt)


def owned_emulator_backend_identity(run_id: str) -> str:
    """Return the pre-exec backend inode and digest bound by this run's receipt."""
    runtime_state.validate_lane_lock_descriptor()
    receipt = runtime_state.load_owned_runtime_receipt()
    _require(receipt is not None, "owned runtime receipt is missing")
    _require(
        receipt.run_id == runtime_state.canonical_run_id(run_id),
        "owned runtime receipt belongs to a different run",
    )
    return f"{receipt.backend_device}:{receipt.backend_inode}:{receipt.backend_sha256}"


def record_adb_isolation_checkpoint(
    run_id: str, checkpoint: AdbIsolationCheckpoint
) -> pathlib.Path:
    """Durably record one admitted non-final isolation checkpoint."""

    _require(
        checkpoint
        in {
            AdbIsolationCheckpoint.EMULATOR_POST_REGISTRATION,
            AdbIsolationCheckpoint.RUNTIME_PRE_CLEANUP,
        },
        "checkpoint is not exposed by the bounded isolation action",
    )
    return runtime_state.record_adb_isolation_checkpoint(run_id, checkpoint)


def _registered_private_adb_evidence(
    layout: runtime_state.AndroidRunLayout,
    capability: runtime_state.AndroidCommandCapability,
    receipt: runtime_state.OwnedRuntimeReceipt,
) -> dict[str, str]:
    status = read_regular_snapshot(
        layout.proof / "adb-server-status-registered.txt",
        maximum=65536,
        label="registered private adb server status",
        validate_metadata=runtime_state.private_file_metadata,
    )
    listener = read_regular_snapshot(
        layout.proof / "adb-listener-registered.txt",
        maximum=65536,
        label="registered private adb listener snapshot",
        validate_metadata=runtime_state.private_file_metadata,
    )
    try:
        status_fields = parse_owned_adb_server_status(status.data.decode("utf-8"))
        listener_text = listener.data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AndroidCommandError(
            "registered private adb evidence is not UTF-8"
        ) from exc
    _require(
        status_fields["executable_absolute_path"] == str(capability.adb_snapshot_path)
        and status_fields["keystore_path"] == str(capability.vendor_key)
        and status_fields["mdns_enabled"] is False,
        "registered private adb server status differs from this run",
    )
    try:
        observation = parse_owned_single_listener(
            listener_text,
            expected_pid=receipt.adb_server_pid,
            expected_uid=receipt.uid,
            expected_endpoint=capability.socket_path,
            dialect=runtime_state.owned_unix_listener_dialect(
                receipt.adb_profile
            ),
            expected_listener_descriptor=receipt.adb_listener_descriptor,
        )
    except AndroidEmulatorControlError as exc:
        raise AndroidCommandError(str(exc)) from exc
    _require(
        receipt.adb_server_process_identity is not None
        and receipt.adb_listener_descriptor is not None
        and observation.listener_descriptor == receipt.adb_listener_descriptor,
        "registered private adb receipt lacks its bound listener identity",
    )
    return {
        "identity_sha256": hashlib.sha256(
            receipt.adb_server_process_identity.encode("ascii")
        ).hexdigest(),
        "server_status_sha256": status.sha256,
        "listener_snapshot_sha256": listener.sha256,
        "listener_descriptor_sha256": hashlib.sha256(
            str(receipt.adb_listener_descriptor).encode("ascii")
        ).hexdigest(),
        "adb_profile": receipt.adb_profile,
    }


def _validate_emulator_execution_routing(
    execution: ProcessExecutionSnapshot,
    *,
    receipt: runtime_state.OwnedRuntimeReceipt,
    capability: runtime_state.AndroidCommandCapability,
) -> str:
    _require(
        execution.identity.token == receipt.process_identity
        and execution.identity.pid == receipt.pid
        and execution.identity.uid == receipt.uid,
        "owned emulator process identity changed before routing receipt",
    )
    _require(
        execution.identity.executable == receipt.backend_path,
        "owned emulator has not reached its receipt-bound backend",
    )
    expected_environment = _emulator_environment(capability)
    _require(
        all(
            execution.environment.get(name) == value
            for name, value in expected_environment.items()
        ),
        "owned emulator routing environment projection differs",
    )
    forbidden_routing_names = sorted(
        name
        for name in execution.environment
        if (
            name.startswith("ADB_") or name.startswith("ANDROID_ADB_")
        )
        and name not in expected_environment
    )
    _require(
        not forbidden_routing_names,
        "owned emulator inherited forbidden adb routing variables: "
        + ", ".join(forbidden_routing_names),
    )
    forbidden_avd_selector_names = sorted(
        FORBIDDEN_EMULATOR_AVD_SELECTOR_ENVIRONMENT
        & execution.environment.keys()
    )
    _require(
        not forbidden_avd_selector_names,
        "owned emulator inherited forbidden AVD selector variables: "
        + ", ".join(forbidden_avd_selector_names),
    )
    _require(
        execution.argv.count("-no-direct-adb") == 1,
        "owned emulator lacks native direct-adb suppression",
    )
    try:
        adb_path_index = execution.argv.index("-adb-path")
    except ValueError as exc:
        raise AndroidCommandError(
            "owned emulator lacks its external adb path"
        ) from exc
    _require(
        execution.argv.count("-adb-path") == 1
        and execution.argv.index("-no-direct-adb") < adb_path_index
        and adb_path_index + 1 < len(execution.argv)
        and execution.argv[adb_path_index + 1] == str(capability.adb_snapshot_path),
        "owned emulator external adb route differs",
    )
    return emulator_routing_environment_sha256(expected_environment)


def record_owned_emulator_routing(run_id: str) -> pathlib.Path:
    """Verify the live child and publish its raw-value-omitting route receipt."""

    runtime_state.validate_lane_lock_descriptor()
    layout = runtime_state.AndroidRunLayout.from_run_id(run_id)
    capability = runtime_state.load_capability(layout.run_id)
    receipt = runtime_state.load_owned_runtime_receipt()
    _require(
        receipt is not None
        and receipt.run_id == layout.run_id
        and receipt.phase is runtime_state.RuntimePhase.EMULATOR_CHILD_REGISTERED
        and receipt.native_adb_notifier_port == NATIVE_ADB_NOTIFIER_PORT,
        "emulator routing lacks this run's registered child receipt",
    )
    _require(
        capability.device_kind == "emulator"
        and capability.native_adb_notifier_port == NATIVE_ADB_NOTIFIER_PORT,
        "emulator routing lacks its capability",
    )
    _validate_adb(layout, capability)
    _validate_owned_adb_server_for_client(capability)
    _require(receipt.pid is not None, "emulator routing receipt lacks its child pid")
    try:
        before = execution_snapshot(receipt.pid)
    except ProcessIdentityError as exc:
        raise AndroidCommandError(
            f"cannot inspect owned emulator routing: {exc}"
        ) from exc
    environment_sha256 = _validate_emulator_execution_routing(
        before,
        receipt=receipt,
        capability=capability,
    )
    private_adb = _registered_private_adb_evidence(
        layout,
        capability,
        receipt,
    )
    _require(
        set(private_adb) == EMULATOR_ROUTING_PRIVATE_ADB_FIELDS,
        "emulator routing private adb fields changed",
    )
    try:
        after = execution_snapshot(receipt.pid)
    except ProcessIdentityError as exc:
        raise AndroidCommandError(
            f"cannot recheck owned emulator routing: {exc}"
        ) from exc
    _require(
        after == before,
        "owned emulator routing changed while its receipt was created",
    )
    _validate_owned_adb_server_for_client(capability)
    return runtime_state.record_emulator_routing_receipt(
        layout.run_id,
        adb_snapshot_sha256=capability.adb_sha256,
        routing_environment_sha256=environment_sha256,
        private_adb=private_adb,
    )


def _activate_private_adb_listener(
    listener: socket.socket,
    capability: runtime_state.AndroidAdbCapability,
    receipt: runtime_state.OwnedRuntimeReceipt,
) -> runtime_state.OwnedRuntimeReceipt:
    """Bind one receipt-owned socket without replacing any existing endpoint."""

    activation = receipt.adb_listener_activation
    _require(
        activation is not None
        and activation.descriptor == listener.fileno()
        and receipt.phase is runtime_state.RuntimePhase.ADB_CHILD_REGISTERED,
        "private adb listener lacks its registered activation intent",
    )
    _socket_directory_metadata(capability, receipt, allowed_modes=frozenset({0o700}))
    _require(
        not os.path.lexists(capability.socket_path),
        "private adb listener endpoint already exists",
    )
    listener.bind(capability.socket_path)
    os.chmod(capability.socket_path, 0o600, follow_symlinks=False)
    bound_metadata = pathlib.Path(capability.socket_path).lstat()
    listener.listen(activation.backlog)
    _require(
        listener.getsockname() == capability.socket_path
        and listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM,
        "private adb listener did not enter its selected listening state",
    )
    _socket_directory_metadata(capability, receipt, allowed_modes=frozenset({0o700}))
    ready = runtime_state.complete_adb_listener_activation(receipt)
    current = runtime_state.load_owned_runtime_receipt()
    _require(
        current is not None and current.snapshot_sha256 == ready.snapshot_sha256,
        "private adb activation receipt changed before exec",
    )
    _socket_directory_metadata(capability, ready, allowed_modes=frozenset({0o700}))
    final_metadata = pathlib.Path(capability.socket_path).lstat()
    _require(
        stat.S_ISSOCK(final_metadata.st_mode)
        and final_metadata.st_uid == ready.uid
        and stat.S_IMODE(final_metadata.st_mode) == 0o600
        and (final_metadata.st_dev, final_metadata.st_ino)
        == (bound_metadata.st_dev, bound_metadata.st_ino)
        and listener.getsockname() == capability.socket_path
        and listener.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) == socket.SOCK_STREAM
        and process_snapshot(os.getpid()).token == ready.adb_server_process_identity,
        "private adb activation socket or process changed before exec",
    )
    return ready


def exec_server(run_id: str) -> NoReturn:
    runtime_state.validate_lane_lock_descriptor()
    layout = runtime_state.AndroidRunLayout.from_run_id(run_id)
    prior_receipt = runtime_state.load_owned_runtime_receipt()
    _require(prior_receipt is not None, "runtime recovery receipt is missing")
    capability = runtime_state.load_capability(layout.run_id)
    _validate_server_environment(capability)
    _validate_adb(layout, capability)
    try:
        identity = process_snapshot(os.getpid())
    except ProcessIdentityError as exc:
        raise AndroidCommandError(
            f"cannot identify the adb server exec process: {exc}"
        ) from exc
    initial_device, initial_inode = _executable_file_identity(
        identity.executable, "adb server initial executable"
    )
    adb_device, adb_inode = _executable_file_identity(
        capability.adb_snapshot_path, "Android adb snapshot"
    )
    listener: socket.socket | None = None
    primary: BaseException | None = None
    try:
        activation = None
        if (
            capability.adb_profile == "macos-account"
            and prior_receipt.schema_version == runtime_state.OWNED_RUNTIME_RECEIPT_SCHEMA_VERSION
        ):
            listener = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            activation = runtime_state.AdbListenerActivation(listener.fileno())
        registered = runtime_state.register_adb_child(
            prior_receipt,
            runtime_state.AdbChildRegistration(
                process=identity,
                initial_executable_device=initial_device,
                initial_executable_inode=initial_inode,
                adb_snapshot_device=adb_device,
                adb_snapshot_inode=adb_inode,
                listener_activation=activation,
            ),
        )
        runtime_state.arm_lane_lock_close_on_exec()
        _close_nonstandard_descriptors(
            preserve_lane_lock=True, listener_activation=activation
        )
        server_address = capability.server_socket
        if listener is not None:
            _activate_private_adb_listener(listener, capability, registered)
            listener.set_inheritable(True)
            server_address = f"acceptfd:{listener.fileno()}"
        argv = [str(capability.adb_snapshot_path), "-L", server_address]
        if capability.device_kind == "physical":
            argv.extend(("--one-device", capability.expected_serial))
        argv.extend(("server", "nodaemon"))
        os.execve(
            str(capability.adb_snapshot_path), argv, _server_environment(capability)
        )
    except OSError as exc:
        primary = AndroidCommandError(f"cannot start the owned adb server: {exc}")
        raise primary from exc
    except BaseException as exc:
        primary = exc
        raise
    finally:
        if listener is not None:
            try:
                listener.close()
            except BaseException as exc:
                if primary is None:
                    if isinstance(exc, OSError):
                        raise AndroidCommandError("cannot close private adb listener") from exc
                    raise
                primary.add_note(f"closing private adb listener also failed: {exc}")


def wait_owned_emulator_backend(*, run_id: str, timeout_seconds: int) -> str:
    """Wait for this run's registered emulator child to reach its fixed backend."""
    runtime_state.validate_lane_lock_descriptor()
    layout = runtime_state.AndroidRunLayout.from_run_id(run_id)
    _require(
        type(timeout_seconds) is int and 1 <= timeout_seconds <= 30,
        "owned emulator backend timeout must be 1 through 30 seconds",
    )
    try:
        controller = process_snapshot(os.getpid())
    except ProcessIdentityError as exc:
        raise AndroidCommandError(
            f"cannot identify the Android control interpreter: {exc}"
        ) from exc
    deadline = time.monotonic() + timeout_seconds
    observed_stage = -1
    while True:
        receipt = runtime_state.load_owned_runtime_receipt()
        _require(receipt is not None, "runtime recovery receipt is missing")
        _require(
            receipt.run_id == layout.run_id,
            "runtime recovery receipt belongs to another emulator spawn",
        )
        if receipt.phase is runtime_state.RuntimePhase.ADB_SEALED:
            remaining = deadline - time.monotonic()
            _require(
                remaining > 0,
                "spawned emulator child did not advance its recovery receipt",
            )
            time.sleep(min(0.02, remaining))
            continue
        _require(
            receipt.phase is runtime_state.RuntimePhase.EMULATOR_CHILD_REGISTERED
            and receipt.pid is not None
            and receipt.process_identity is not None,
            "runtime receipt is not this run's registered emulator child",
        )
        context = _validate_recovery_receipt(receipt)
        _require(
            context.layout == layout
            and receipt.launcher_path is not None
            and receipt.backend_path is not None,
            "emulator backend receipt belongs to a different repository run",
        )
        stages = (controller.executable, receipt.launcher_path, receipt.backend_path)
        _require(
            len(set(stages)) == len(stages),
            "emulator control interpreter, launcher, and backend must differ",
        )
        observed = _same_receipt_process(receipt)
        _require(observed is not None, "spawned emulator child exited before backend exec")
        try:
            current_stage = stages.index(observed.executable)
        except ValueError as exc:
            raise AndroidCommandError(
                "spawned emulator child execed an unexpected executable"
            ) from exc
        _require(
            current_stage >= observed_stage,
            "spawned emulator executable regressed during backend transition",
        )
        observed_stage = current_stage
        if observed.executable == receipt.backend_path:
            current = runtime_state.load_owned_runtime_receipt()
            _require(
                current is not None
                and current.snapshot_sha256 == receipt.snapshot_sha256,
                "emulator receipt changed during backend transition",
            )
            confirmed_context = _validate_recovery_receipt(current)
            _require(
                confirmed_context.layout == layout
                and confirmed_context.backend == receipt.backend_path,
                "emulator backend identity changed during backend transition",
            )
            confirmed = _same_receipt_process(current)
            _require(
                confirmed is not None
                and confirmed.token == observed.token
                and confirmed.executable == receipt.backend_path,
                "emulator identity changed at the backend transition",
            )
            _require(
                time.monotonic() <= deadline,
                "spawned emulator child reached its fixed backend after the deadline",
            )
            return confirmed.token
        remaining = deadline - time.monotonic()
        _require(
            remaining > 0,
            "spawned emulator child did not reach its fixed backend",
        )
        time.sleep(min(0.05, remaining))


def wait_owned_adb_server_start(*, run_id: str, timeout_seconds: int) -> str:
    """Wait until this run's exact adb child durably advances its receipt."""
    runtime_state.validate_lane_lock_descriptor()
    layout = runtime_state.AndroidRunLayout.from_run_id(run_id)
    _require(
        type(timeout_seconds) is int and 1 <= timeout_seconds <= 15,
        "owned adb startup handshake timeout must be 1 through 15 seconds",
    )
    deadline = time.monotonic() + timeout_seconds
    while True:
        receipt = runtime_state.load_owned_runtime_receipt()
        _require(receipt is not None, "runtime recovery receipt is missing")
        _require(
            receipt.run_id == layout.run_id,
            "runtime recovery receipt belongs to another server spawn",
        )
        if receipt.adb_server_started:
            context = _validate_recovery_receipt(
                receipt, validate_active_emulator=False
            )
            _require(
                context.layout == layout,
                "adb server receipt belongs to a different repository run",
            )
            observed = _same_receipt_adb_server_process(receipt)
            _require(
                observed is not None,
                "spawned adb server child exited after its receipt advance",
            )
            capability = context.capability
            _validate_receipt_adb_server_executable(receipt, capability, observed)
            if (
                receipt.adb_listener_activation is not None
                and (
                    receipt.phase is runtime_state.RuntimePhase.ADB_CHILD_REGISTERED
                    or observed.executable != capability.adb_snapshot_path
                )
            ):
                remaining = deadline - time.monotonic()
                _require(remaining > 0, "activated adb listener did not reach adb exec")
                time.sleep(min(0.02, remaining))
                continue
            current = runtime_state.load_owned_runtime_receipt()
            _require(
                current is not None
                and current.snapshot_sha256 == receipt.snapshot_sha256,
                "adb server receipt changed during startup handoff",
            )
            confirmed_context = _validate_recovery_receipt(
                current, validate_active_emulator=False
            )
            _require(
                confirmed_context.layout == layout,
                "adb server recovery context changed during startup handoff",
            )
            confirmed = _same_receipt_adb_server_process(current)
            _require(
                confirmed is not None
                and confirmed.token == observed.token
                and confirmed.executable == observed.executable,
                "adb server identity changed during startup handoff",
            )
            _validate_receipt_adb_server_executable(
                current, confirmed_context.capability, confirmed
            )
            _require(
                time.monotonic() <= deadline,
                "spawned adb server child advanced its recovery receipt after the deadline",
            )
            return confirmed.token
        remaining = deadline - time.monotonic()
        _require(
            remaining > 0,
            "spawned adb server child did not advance its recovery receipt",
        )
        time.sleep(min(0.02, remaining))


def _output_directory(layout: runtime_state.AndroidRunLayout, root: OutputRoot) -> int:
    return runtime_state.open_private_directory(
        layout.work if root is OutputRoot.WORK else layout.proof,
        f"Android {root.value}",
    )


def _write_operation(
    layout: runtime_state.AndroidRunLayout,
    capability: runtime_state.AndroidCommandCapability,
    spec: OperationSpec,
    argv: tuple[str, ...],
    timeout_seconds: int,
) -> BoundedResult:
    output = spec.output
    if output is None:
        _fail("Android write operation lacks a fixed output")
    directory_fd = _output_directory(layout, output.root)
    primary: BaseException | None = None
    try:
        return write_stdout_at(
            argv,
            output_directory_fd=directory_fd,
            output_name=output.leaf,
            timeout_seconds=timeout_seconds,
            maximum_bytes=output.maximum_bytes,
            stderr=subprocess.STDOUT if spec.stderr_to_stdout else None,
            environment=_client_environment(capability),
            # Completed diagnostics and instrumentation remain failed on
            # nonzero exit, but retain their merged error text for the existing
            # bounded failure archive. Interrupted/partial writes stay atomic.
            retain_nonzero=(spec.mode == "emulator-diagnostics"
                            or spec == OPERATION_SPECS[AndroidOperation.RUN_INSTRUMENTATION]),
        )
    except BaseException as exc:
        primary = exc
        raise
    finally:
        runtime_state.close_descriptor(
            directory_fd, label="the Android output directory", primary=primary
        )


def _parse_remote_base_apk_output(output: bytes) -> str:
    try:
        text = output.decode("utf-8").replace("\r", "")
    except UnicodeDecodeError as exc:
        raise AndroidCommandError(
            f"installed Android package path is not UTF-8: {exc}"
        ) from exc
    lines = text.splitlines()
    _require(
        len(lines) == 1 and lines[0].startswith("package:"),
        "installed Android package path is ambiguous",
    )
    remote = runtime_state.canonical_ascii_atom(
        lines[0][len("package:") :],
        characters=_REMOTE_PATH_CHARACTERS,
        minimum=len("/a/base.apk"),
        maximum=4096,
        label="installed Android base APK path",
    )
    _require(
        REMOTE_BASE_APK.fullmatch(remote) is not None,
        "installed Android base APK path is unsafe",
    )
    _require(
        all(part not in {".", ".."} for part in pathlib.PurePosixPath(remote).parts),
        "installed Android base APK path is non-canonical",
    )
    return remote


def _remaining_observation_timeout(deadline: float) -> int | None:
    remaining = deadline - time.monotonic()
    if remaining < 1:
        return None
    return min(15, int(remaining))


def _remove_installed_apk_copy(layout: runtime_state.AndroidRunLayout) -> None:
    directory_fd = _output_directory(layout, OutputRoot.WORK)
    primary: BaseException | None = None
    try:
        try:
            metadata = os.stat(
                INSTALLED_APK_COPY_LEAF,
                dir_fd=directory_fd,
                follow_symlinks=False,
            )
        except FileNotFoundError:
            return
        _require(
            stat.S_ISREG(metadata.st_mode)
            and metadata.st_uid == os.geteuid()
            and metadata.st_nlink == 1
            and stat.S_IMODE(metadata.st_mode) == 0o600,
            "installed Android smoke APK copy is not one private regular file",
        )
        os.unlink(INSTALLED_APK_COPY_LEAF, dir_fd=directory_fd)
        os.fsync(directory_fd)
    except BaseException as exc:
        primary = exc
        raise
    finally:
        runtime_state.close_descriptor(
            directory_fd, label="the Android work directory", primary=primary
        )


def _capture_installed_apk_path(
    capability: runtime_state.AndroidCommandCapability,
    *,
    timeout_seconds: int,
    stage: Literal["before-copy", "after-copy"],
) -> tuple[BoundedResult, str | None]:
    try:
        result = capture_stdout(
            _device(capability, "shell", "pm", "path", PACKAGE),
            timeout_seconds=timeout_seconds,
            maximum_bytes=65536,
            stderr=subprocess.STDOUT,
            environment=_client_environment(capability),
        )
    except BoundedProcessError as exc:
        if exc.kind != "timeout" or getattr(exc, "__notes__", None):
            raise
        _report_package_command_failure(
            capability, operation="installed-apk-path", stage=stage,
            failure="timeout", result=None,
        )
        return BoundedResult(1), None
    if result.returncode != 0 or not result.stdout:
        _report_package_command_failure(
            capability, operation="installed-apk-path", stage=stage,
            failure="unavailable", result=result,
        )
        return result, None
    return result, _parse_remote_base_apk_output(result.stdout)


def _report_package_command_failure(
    capability: runtime_state.AndroidCommandCapability,
    *,
    operation: Literal["installed-apk-path", "package-state"],
    stage: Literal["before-copy", "after-copy", "observation"],
    failure: Literal["timeout", "unavailable", "malformed"],
    result: BoundedResult | None,
    remote_returncode: int | None = None,
) -> None:
    # The producer already retains this operation's stderr per attempt. Keep
    # its typed stdout unchanged. Both queries have a 64 KiB combined-output bound;
    # JSON escaping prevents guest text from becoming terminal/log commands.
    diagnostic: dict[str, object] = {
        "operation": operation,
        "stage": stage,
        "failure": failure,
    }
    if remote_returncode is not None:
        diagnostic["remote_returncode"] = remote_returncode
    if result is not None:
        diagnostic.update(
            returncode=result.returncode,
            output_bytes=len(result.stdout),
            output_sha256=hashlib.sha256(result.stdout).hexdigest(),
        )
        # Only the disposable, receipt-owned emulator exposes guest errors.
        # Physical-device identifiers and responses remain outside this log.
        if capability.device_kind == "emulator":
            diagnostic["output"] = result.stdout.decode("utf-8", errors="backslashreplace")
    print(json.dumps(diagnostic, sort_keys=True, separators=(",", ":")), file=sys.stderr)


def _package_unavailable_observation(
    capability: runtime_state.AndroidCommandCapability, *, deadline: float,
) -> BoundedResult:
    """Keep package absence distinct from an observed missing emulator transport."""
    timeout = _remaining_observation_timeout(deadline)
    reason = InstalledApkRetryReason.PACKAGE_UNAVAILABLE
    if timeout is None:
        reason = InstalledApkRetryReason.DEADLINE_EXHAUSTED
    elif capability.device_kind == "emulator" and _observe_expected_transport(
        capability, timeout_seconds=timeout
    ) is ExpectedTransportState.ABSENT:
        reason = InstalledApkRetryReason.TRANSPORT_ABSENT
    return BoundedResult(0, f"retryable:{reason.value}\n".encode("ascii"))


def _observe_installed_apk(
    layout: runtime_state.AndroidRunLayout,
    capability: runtime_state.AndroidCommandCapability,
    *,
    deadline: float,
) -> BoundedResult:
    """Observe one path-stable installed APK without accepting non-exact bytes."""

    _remove_installed_apk_copy(layout)

    before_timeout = _remaining_observation_timeout(deadline)
    if before_timeout is None:
        return BoundedResult(
            0,
            f"retryable:{InstalledApkRetryReason.DEADLINE_EXHAUSTED.value}\n".encode(
                "ascii"
            ),
        )
    before_result, before_path = _capture_installed_apk_path(
        capability, timeout_seconds=before_timeout, stage="before-copy"
    )
    if before_result.returncode != 0 or before_path is None:
        return _package_unavailable_observation(capability, deadline=deadline)

    pull_timeout = _remaining_observation_timeout(deadline)
    if pull_timeout is None:
        return BoundedResult(
            0,
            f"retryable:{InstalledApkRetryReason.DEADLINE_EXHAUSTED.value}\n".encode(
                "ascii"
            ),
        )
    pull_spec = OperationSpec(
        "write",
        pull_timeout,
        pull_timeout,
        OutputSpec(
            OutputRoot.WORK,
            INSTALLED_APK_COPY_LEAF,
            capability.signed_apk_size,
        ),
        lambda cap: (),
    )
    try:
        pull_result = _write_operation(
            layout,
            capability,
            pull_spec,
            _device(capability, "exec-out", "cat", before_path),
            pull_timeout,
        )
    except BoundedProcessError as exc:
        if exc.kind != "timeout" or getattr(exc, "__notes__", None):
            raise
        _remove_installed_apk_copy(layout)
        return BoundedResult(
            0,
            f"retryable:{InstalledApkRetryReason.PULL_FAILED.value}\n".encode("ascii"),
        )
    if pull_result.returncode != 0:
        _remove_installed_apk_copy(layout)
        return BoundedResult(
            0,
            f"retryable:{InstalledApkRetryReason.PULL_FAILED.value}\n".encode("ascii"),
        )

    # Raw exec-out can return zero after a truncated stream. Establish that
    # failure before a later package query can replace it with "unavailable".
    # This is an early rejection only: the final snapshot below must still
    # recheck the copy after the path observation before admitting exact bytes.
    copied = consume_regular_snapshot(
        layout.work / INSTALLED_APK_COPY_LEAF,
        maximum=runtime_state.MAX_APK_BYTES,
        label="installed Android smoke APK copy",
        validate_metadata=runtime_state.private_file_metadata,
    )
    if not (
        copied.size == capability.signed_apk_size
        and copied.sha256 == capability.signed_apk_sha256
    ):
        if capability.device_kind == "emulator":
            print(json.dumps({
                "operation": "installed-apk-copy",
                "failure": "bytes-mismatch",
                "observed_bytes": copied.size,
                "observed_sha256": copied.sha256,
                "expected_bytes": capability.signed_apk_size,
                "expected_sha256": capability.signed_apk_sha256,
            }, sort_keys=True, separators=(",", ":")), file=sys.stderr)
        _remove_installed_apk_copy(layout)
        return BoundedResult(
            0,
            f"retryable:{InstalledApkRetryReason.BYTES_MISMATCH.value}\n".encode("ascii"),
        )

    after_timeout = _remaining_observation_timeout(deadline)
    if after_timeout is None:
        _remove_installed_apk_copy(layout)
        return BoundedResult(
            0,
            f"retryable:{InstalledApkRetryReason.DEADLINE_EXHAUSTED.value}\n".encode(
                "ascii"
            ),
        )
    after_result, after_path = _capture_installed_apk_path(
        capability, timeout_seconds=after_timeout, stage="after-copy"
    )
    if after_result.returncode != 0 or after_path is None:
        _remove_installed_apk_copy(layout)
        return _package_unavailable_observation(capability, deadline=deadline)
    if after_path != before_path:
        _remove_installed_apk_copy(layout)
        return BoundedResult(
            0,
            f"retryable:{InstalledApkRetryReason.PATH_CHANGED.value}\n".encode("ascii"),
        )

    observed = consume_regular_snapshot(
        layout.work / INSTALLED_APK_COPY_LEAF,
        maximum=runtime_state.MAX_APK_BYTES,
        label="installed Android smoke APK copy",
        validate_metadata=runtime_state.private_file_metadata,
    )
    if not (
        observed.size == capability.signed_apk_size
        and observed.sha256 == capability.signed_apk_sha256
    ):
        _remove_installed_apk_copy(layout)
        return BoundedResult(
            0,
            f"retryable:{InstalledApkRetryReason.BYTES_MISMATCH.value}\n".encode(
                "ascii"
            ),
        )
    path_sha256 = hashlib.sha256(before_path.encode("ascii")).hexdigest()
    if _remaining_observation_timeout(deadline) is None:
        _remove_installed_apk_copy(layout)
        return BoundedResult(
            0,
            f"retryable:{InstalledApkRetryReason.DEADLINE_EXHAUSTED.value}\n".encode(
                "ascii"
            ),
        )
    return BoundedResult(0, f"exact:{path_sha256}\n".encode("ascii"))


def _invoke_installed_apk_observation(
    layout: runtime_state.AndroidRunLayout,
    capability: runtime_state.AndroidCommandCapability,
    *,
    timeout_seconds: int,
) -> BoundedResult:
    """Run the composite observation and preserve both primary and cleanup failures."""

    deadline = time.monotonic() + timeout_seconds
    result: BoundedResult | None = None
    primary: BaseException | None = None
    deadline_only = False
    try:
        _validate_owned_adb_server_for_client(capability, deadline=deadline)
        result = _observe_installed_apk(layout, capability, deadline=deadline)
    except BaseException as exc:
        primary = exc
        deadline_only = isinstance(exc, AdbValidationDeadlineExpired) and not getattr(
            exc, "__notes__", None
        )
    try:
        _validate_owned_adb_server_for_client(capability, deadline=deadline)
    except BaseException as postcheck_error:
        postcheck_deadline = isinstance(
            postcheck_error, AdbValidationDeadlineExpired
        ) and not getattr(postcheck_error, "__notes__", None)
        if primary is None:
            primary = postcheck_error
            deadline_only = postcheck_deadline
        else:
            deadline_only = deadline_only and postcheck_deadline
            primary.add_note(
                "owned adb server post-observation validation also failed: "
                f"{postcheck_error}"
            )

    keep_copy = (
        primary is None
        and result is not None
        and re.fullmatch(b"exact:[0-9a-f]{64}\n", result.stdout) is not None
    )
    if not keep_copy:
        try:
            _remove_installed_apk_copy(layout)
        except BaseException as cleanup_error:
            deadline_only = False
            if primary is None:
                primary = cleanup_error
            else:
                primary.add_note(
                    "removing the rejected installed-APK copy also failed: "
                    f"{cleanup_error}"
                )
    if primary is not None:
        if deadline_only:
            return BoundedResult(
                0,
                f"retryable:{InstalledApkRetryReason.DEADLINE_EXHAUSTED.value}\n".encode(
                    "ascii"
                ),
            )
        raise primary
    _require(result is not None, "installed Android APK observation produced no result")
    return result


def _observe_expected_transport(
    capability: runtime_state.AndroidAdbCapability,
    *,
    timeout_seconds: int,
) -> ExpectedTransportState:
    """Classify only the expected serial in the private server's exact device table."""

    try:
        raw = capture_stdout(
            _adb(capability, "devices"),
            timeout_seconds=timeout_seconds,
            maximum_bytes=65536,
            stderr=subprocess.STDOUT,
            environment=_client_environment(capability),
        )
    except BoundedProcessError as exc:
        if exc.kind != "timeout" or getattr(exc, "__notes__", None):
            raise
        return ExpectedTransportState.INCONCLUSIVE
    if raw.returncode != 0:
        return ExpectedTransportState.INCONCLUSIVE
    try:
        text = raw.stdout.decode("ascii")
    except UnicodeDecodeError as exc:
        raise AndroidCommandError("Android device table is not ASCII") from exc
    header = "List of devices attached\n"
    _require(text.startswith(header), "Android device table header is malformed")
    body = text[len(header) :]
    if body == "\n":
        return ExpectedTransportState.ABSENT
    _require(
        body.endswith("\n\n")
        and body.count("\n") == 2
        and all(character not in body for character in ("\x00", "\r", "\v", "\f")),
        "Android private device table is ambiguous",
    )
    record = body[:-2]
    fields = record.split("\t")
    _require(
        len(fields) == 2 and fields[0] == capability.expected_serial,
        "Android private device table contains an unexpected serial",
    )
    state = fields[1]
    _require(
        re.fullmatch("[a-z][a-z0-9_-]{0,31}", state) is not None,
        "Android private device state is malformed",
    )
    if state == "device":
        return ExpectedTransportState.DEVICE
    return ExpectedTransportState.OTHER


def _observe_exact_device_state(
    capability: runtime_state.AndroidAdbCapability,
    *,
    timeout_seconds: int,
) -> bool:
    """Return true only for the exact authorized online state of the fixed serial."""

    try:
        raw = capture_stdout(
            _device(capability, "get-state"),
            timeout_seconds=timeout_seconds,
            maximum_bytes=65536,
            stderr=subprocess.STDOUT,
            environment=_client_environment(capability),
        )
    except BoundedProcessError as exc:
        if exc.kind != "timeout" or getattr(exc, "__notes__", None):
            raise
        return False
    if raw.returncode != 0:
        return False
    _require(
        raw.stdout == b"device\n",
        "Android device-state success was not exact authorized/device",
    )
    return True


def _parse_guest_completion(
    output: bytes, run_id: str, kind: Literal["package-state", "emulator-state", "boot-state", "framework-state", "app-exit-info", "memory-runtime", "gc-state", "gc-config"],
) -> tuple[int, bytes]:
    marker = {
        "package-state": b"QPERIAPT_PACKAGE_QUERY_EXIT:",
        "emulator-state": b"QPERIAPT_EMULATOR_STATE_EXIT:",
        "boot-state": b"QPERIAPT_BOOT_QUERY_EXIT:",
        "framework-state": b"QPERIAPT_FRAMEWORK_STATE_EXIT:",
        "app-exit-info": b"QPERIAPT_APP_EXIT_INFO_EXIT:",
        "memory-runtime": b"QPERIAPT_EMULATOR_MEMORY_RUNTIME_EXIT:",
        "gc-state": b"QPERIAPT_EMULATOR_GC_EXIT:",
        "gc-config": b"QPERIAPT_EMULATOR_GC_CONFIG_EXIT:",
    }[kind]
    parts = output.rsplit(b"\n", 2)
    _require(
        len(parts) == 3 and parts[2] == b"",
        f"Android {kind} output is malformed: incomplete query",
    )
    payload, completion, _ = parts
    # Remove only the framing newline. Keep the payload unchanged; the package
    # observer still requires one exact LF/CRLF line without extra controls.
    if completion.endswith(b"\r"):
        _require(
            payload.endswith(b"\r"),
            f"Android {kind} output is malformed: mixed completion framing",
        )
        payload, completion = payload[:-1], completion[:-1]
    matched = re.fullmatch(
        marker + run_id.encode("ascii")
        + rb":(0|[1-9][0-9]{0,2})",
        completion,
    )
    _require(
        matched is not None and int(matched[1]) <= 255,
        f"Android {kind} output is malformed: invalid query completion",
    )
    return int(matched[1]), payload


def _boot_readiness_result(result: BoundedResult, run_id: str) -> BoundedResult:
    if result.returncode != 0:
        return BoundedResult(result.returncode)
    status, payload = _parse_guest_completion(result.stdout, run_id, "boot-state")
    if status != 0:
        return BoundedResult(status)
    matched = re.fullmatch(
        rb"boot_completed=([01]?)\r?\nvold_decrypt=([a-z_]{0,92})\r?\n", payload,
    )
    _require(matched is not None, "Android boot-state properties are malformed")
    # An empty vold.decrypt is valid when the FDE flow is not used (including
    # modern FBE). Every active encryption/decryption transition waits within
    # the existing boot deadline; only the full-framework trigger admits FDE.
    ready = matched[1] == b"1" and matched[2] in (b"", b"trigger_restart_framework")
    return BoundedResult(0, b"1\n" if ready else b"0\n")


def _framework_process_identity(raw: bytes) -> tuple[tuple[str, int, int], bool]:
    matched = re.fullmatch(
        rb"pid=([1-9][0-9]{0,9})\n"
        rb"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\n"
        rb"([1-9][0-9]{0,9}) \(system_server\) ([^\n]+)\n", raw,
    )
    _require(matched is not None, "Android framework process identity is malformed")
    pid = int(matched[1])
    _require(pid == int(matched[3]), "Android framework process PID differs")
    fields = matched[4].split(b" ")
    # stat fields 3 through 52 exist on both supported emulator kernels.
    # Identity uses starttime (field 22), never mutable CPU/memory counters.
    _require(
        50 <= len(fields) <= 64 and fields[0] in (b"R", b"S", b"D", b"I", b"T", b"t", b"Z", b"X", b"x", b"W", b"P")
        and all(re.fullmatch(rb"-?(?:0|[1-9][0-9]{0,19})", value) for value in fields[1:])
        and int(fields[19]) > 0,
        "Android framework process stat is malformed",
    )
    return ((matched[2].decode("ascii"), pid, int(fields[19])),
            fields[0] in (b"R", b"S", b"D", b"I"))


def _framework_readiness_observation(
    result: BoundedResult, run_id: str,
) -> tuple[str, tuple[str, int, int] | None]:
    if result.returncode != 0:
        return "query-nonzero", None
    status, payload = _parse_guest_completion(result.stdout, run_id, "framework-state")
    payload = payload.replace(b"\r\n", b"\n")
    pattern = rb"QPERIAPT_FRAMEWORK_STATE_VERSION=1\n"
    for label, _ in FRAMEWORK_PROBES:
        name = label.encode("ascii")
        pattern += (rb"\nQPERIAPT_STATE_PROBE:" + name + rb"\n(.*?)"
                    rb"\nQPERIAPT_STATE_STATUS:" + name + rb":(0|[1-9][0-9]{0,2})\n")
    matched = re.fullmatch(pattern, payload, re.DOTALL)
    _require(matched is not None, "Android framework query framing is malformed")
    values = {label: matched[2 * index + 1] for index, (label, _) in enumerate(FRAMEWORK_PROBES)}
    statuses = [int(matched[2 * index + 2]) for index in range(len(FRAMEWORK_PROBES))]
    _require(all(value <= 255 for value in statuses), "Android framework query status is malformed")
    _require(status == next((value for value in statuses if value), 0),
             "Android framework query completion differs from its probes")
    if status:
        return "guest-query-nonzero", None
    before, before_live = _framework_process_identity(values["identity-before"])
    after, after_live = _framework_process_identity(values["identity-after"])
    if not before_live or not after_live:
        return "process-not-running", None
    if before != after:
        return "process-changed", None
    if any(values[name] != b"1\n" for name in ("boot-before", "boot-after")):
        return "boot-incomplete", None
    if any(values[name] not in (b"\n", b"trigger_restart_framework\n")
           for name in ("decrypt-before", "decrypt-after")):
        return "framework-transition", None
    # SettingsCmd on older Android catches exceptions without a nonzero exit.
    # A provider invocation must therefore return one exact boolean value;
    # an unprovisioned fresh image's legitimate zero is ready too.
    if values["settings-provider"] not in (b"0\n", b"1\n"):
        return "settings-unavailable", None
    package = values["package-manager"]
    if (re.fullmatch(rb"package:/(?:[A-Za-z0-9_+-]+/)+framework-res\.apk\n", package) is None):
        return "package-manager-unavailable", None
    _require(values["package-absence"] == b"", "Android smoke package appeared before installation")
    return "ready", after


def _wait_framework_ready(
    layout: runtime_state.AndroidRunLayout,
    capability: runtime_state.AndroidCommandCapability,
    *, timeout_seconds: int,
    previous_boot_id: str | None = None,
    preinstall: bool = False,
) -> BoundedResult:
    """Admit one owned emulator after a bounded, stable service observation."""
    _require(capability.device_kind == "emulator", "framework readiness requires an owned emulator")
    deadline = time.monotonic() + timeout_seconds
    _validate_owned_adb_server_for_client(capability, deadline=deadline)
    receipt = runtime_state.load_owned_runtime_receipt()
    _require(
        receipt is not None and receipt.run_id == layout.run_id
        and receipt.device_kind == "emulator"
        and receipt.phase is runtime_state.RuntimePhase.EMULATOR_CHILD_REGISTERED,
        "framework readiness lacks this run's active emulator receipt",
    )
    context = _validate_recovery_receipt(receipt)
    _require(
        context.layout == layout
        and _command_capability_adb_identity(context.capability) == _command_capability_adb_identity(capability),
        "framework readiness capability differs from its receipt",
    )
    process = _same_receipt_process(receipt)
    _require(process is not None and context.backend is not None and process.executable == context.backend,
             "framework readiness requires the receipt-bound live backend")
    stable_window = FRAMEWORK_STABLE_SECONDS
    # On API 35 x86 16K the same system_server died 44 and 46 s after
    # BOOT_COMPLETED in jobs 154222748038 and 153852514722. Both had
    # passed 35 s of probes. Keep one continuous incarnation through
    # this startup interval, within the original 120 s budget.
    if (preinstall and receipt.adb_profile == "linux-system" and receipt.device_abi == "x86_64"
            and runtime_state.owned_avd_profile(receipt.adb_profile, receipt.device_abi,
                                                receipt.avd_name) == "api35-16k"):
        stable_window = FRAMEWORK_16K_PREINSTALL_STABLE_SECONDS
    identity: tuple[str, int, int] | None = None
    stable_since: float | None = None
    consecutive = 0
    attempt = 0
    while _remaining_observation_timeout(deadline) is not None:
        _revalidate_emulator_transport_identity(layout, capability, context, receipt, process, deadline=deadline)
        remaining = _remaining_observation_timeout(deadline)
        if remaining is None:
            break
        attempt += 1
        raw: BoundedResult | None = None
        primary: BaseException | None = None
        try:
            raw = capture_stdout(
                _framework_readiness_argv(capability), timeout_seconds=min(5, remaining),
                maximum_bytes=FRAMEWORK_QUERY_MAX_BYTES, stderr=subprocess.STDOUT,
                environment=_client_environment(capability),
            )
        except BaseException as exc:
            primary = exc
        # Retain bounded original guest errors, including a SettingsCmd
        # exception that reports host success. JSON escapes workflow commands.
        print("ANDROID_FRAMEWORK_SAMPLE " + json.dumps({
            "attempt": attempt, "returncode": None if raw is None else raw.returncode,
            "output": "" if raw is None else raw.stdout.decode("utf-8", "replace"),
        }, sort_keys=True), flush=True)
        try:
            _revalidate_emulator_transport_identity(layout, capability, context, receipt, process, deadline=deadline)
        except BaseException as exc:
            if primary is None:
                primary = exc
            else:
                primary.add_note(f"framework readiness identity postcheck also failed: {exc}")
        if primary is not None:
            if not (isinstance(primary, BoundedProcessError) and primary.kind == "timeout"
                    and not getattr(primary, "__notes__", None)):
                raise primary
            reason, observed = "query-timeout", None
        else:
            _require(raw is not None, "Android framework query produced no result")
            reason, observed = _framework_readiness_observation(raw, capability.run_id)
        if observed is not None and observed[0] == previous_boot_id:
            reason, observed = "awaiting-prepared-reboot", None
        if previous_boot_id is not None and reason in {"query-nonzero", "query-timeout"}:
            # This private server deliberately disables emulator auto-scanning.
            # A preparatory reboot can therefore remove its sole transport.
            # The existing recovery path reconnects only after authenticated
            # ownership checks and two exact absence observations; an offline
            # or unauthorized device is left untouched. Recovery never counts
            # as a ready sample or refreshes this boot's observation budget.
            recovery_timeout = _remaining_observation_timeout(deadline)
            if recovery_timeout is not None:
                recovery = _recover_owned_emulator_transport(
                    layout, capability, timeout_seconds=recovery_timeout,
                    deadline=deadline, expected_receipt_sha256=receipt.snapshot_sha256,
                )
                _require(
                    recovery.returncode == 0 and recovery.stdout in {
                        (outcome.value + "\n").encode("ascii") for outcome in EmulatorTransportRecovery
                    },
                    "prepared-boot transport recovery returned an invalid result",
                )
                print("ANDROID_FRAMEWORK_TRANSPORT_RECOVERY " + json.dumps({
                    "attempt": attempt, "outcome": recovery.stdout.decode("ascii").rstrip("\n"),
                }, sort_keys=True), flush=True)
        now = time.monotonic()
        if observed is None:
            identity, stable_since, consecutive = None, None, 0
        elif observed != identity:
            identity, stable_since, consecutive = observed, now, 1
        else:
            consecutive += 1
        stable_seconds = 0.0 if stable_since is None else now - stable_since
        print("ANDROID_FRAMEWORK_OBSERVATION " + json.dumps({
            "attempt": attempt, "reason": reason, "identity": identity,
            "consecutive": consecutive, "stable_seconds": stable_seconds,
        }, sort_keys=True), flush=True)
        if now >= deadline:
            break
        if consecutive >= FRAMEWORK_STABLE_SAMPLES and stable_seconds >= stable_window:
            return BoundedResult(0, b"ready\n")
        time.sleep(min(1.0, deadline - now))
    print("ANDROID_FRAMEWORK_READINESS_DEADLINE", flush=True)
    return BoundedResult(1)


def _emulator_gc_observation(
    result: BoundedResult, run_id: str,
) -> tuple[tuple[str, int, int], str, bytes]:
    _require(result.returncode == 0, "owned emulator GC query failed")
    status, payload = _parse_guest_completion(result.stdout, run_id, "gc-state")
    pattern = rb"QPERIAPT_EMULATOR_GC_VERSION=1\n"
    for label, _ in EMULATOR_GC_PROBES:
        name = label.encode("ascii")
        pattern += (rb"\nQPERIAPT_STATE_PROBE:" + name + rb"\n(.*?)"
                    rb"\nQPERIAPT_STATE_STATUS:" + name + rb":(0|[1-9][0-9]{0,2})\n")
    matched = re.fullmatch(pattern, payload.replace(b"\r\n", b"\n"), re.DOTALL)
    _require(matched is not None, "owned emulator GC query framing is malformed")
    values = {label: matched[2 * index + 1] for index, (label, _) in enumerate(EMULATOR_GC_PROBES)}
    statuses = [int(matched[2 * index + 2]) for index in range(len(EMULATOR_GC_PROBES))]
    _require(status == 0 and all(value == 0 for value in statuses), "owned emulator GC guest query failed")
    before, before_live = _framework_process_identity(values["identity-before"])
    after, after_live = _framework_process_identity(values["identity-after"])
    _require(before_live and after_live and before == after,
             "Android framework changed during its GC observation")
    for label, expected in (("qemu-kind", b"1\n"), ("device-abi", b"x86_64\n"),
                            ("device-sdk", b"35\n"), ("page-size", b"16384\n")):
        _require(values[label] == expected, f"owned emulator GC {label} differs from API35/x86_64/16K")
    _require(values["package-absence"] == b"", "Android smoke package appeared before GC preparation")
    collectors = re.findall(
        rb"^I/system_server\(\s*([1-9][0-9]{0,9})\): Using (CollectorType[A-Za-z]+) GC\.$",
        values["collector"], re.MULTILINE,
    )
    _require(len(collectors) == 1 and int(collectors[0][0]) == before[1],
             "current Android system_server collector is missing or ambiguous")
    return before, collectors[0][1].decode("ascii"), values["force-disable-uffd-gc"]


def _prepare_16k_emulator_gc(
    layout: runtime_state.AndroidRunLayout,
    capability: runtime_state.AndroidCommandCapability,
    *, timeout_seconds: int,
) -> BoundedResult:
    """Explicitly probe ART CC once on the owned x86 16K image.

    AOSP kernel 38447e018c92f6ae182067a02a6954fa92b33a73 disables UFFD for
    x86's 16K emulation. API35 image r5 still carries the older 2024-10-18
    kernel. ART's force_disable_uffd_gc boot flag provides the same collector
    selection without replacing the image/kernel or changing guest privileges.
    This diagnostic is not part of normal SDK qualification: the r5 image has
    exhibited system_server crashes after the switch, before SDK installation.
    """
    _require(capability.device_kind == "emulator" and capability.adb_profile == "linux-system",
             "GC preparation requires the owned Linux emulator")
    deadline = time.monotonic() + timeout_seconds
    _validate_owned_adb_server_for_client(capability, deadline=deadline)
    receipt = runtime_state.load_owned_runtime_receipt()
    _require(receipt is not None and receipt.run_id == layout.run_id
             and receipt.phase is runtime_state.RuntimePhase.EMULATOR_CHILD_REGISTERED
             and receipt.adb_profile == "linux-system" and receipt.device_abi == "x86_64"
             and runtime_state.owned_avd_profile(receipt.adb_profile, receipt.device_abi,
                                                 receipt.avd_name) == "api35-16k",
             "GC preparation requires this run's active API35/x86_64/16K emulator receipt")
    context = _validate_recovery_receipt(receipt)
    _require(context.layout == layout and _command_capability_adb_identity(context.capability)
             == _command_capability_adb_identity(capability),
             "GC preparation capability differs from its receipt")
    process = _same_receipt_process(receipt)
    _require(process is not None and context.backend is not None and process.executable == context.backend,
             "GC preparation requires the receipt-bound live backend")

    def guard() -> None:
        _revalidate_emulator_transport_identity(layout, capability, context, receipt, process, deadline=deadline)

    def remaining(maximum: int) -> int:
        # The package-observation helper caps individual ADB probes at 15s.
        # A framework boot window retains its existing 120s bound instead.
        seconds = deadline - time.monotonic()
        _require(math.isfinite(seconds) and seconds >= 1,
                 "owned emulator GC preparation deadline expired")
        return min(int(seconds), maximum)

    def capture(label: str, arguments: tuple[str, ...], maximum_bytes: int = 65536) -> BoundedResult:
        guard()
        raw: BoundedResult | None = None
        primary: BaseException | None = None
        try:
            raw = capture_stdout(arguments, timeout_seconds=remaining(15),
                                 maximum_bytes=maximum_bytes, stderr=subprocess.STDOUT,
                                 environment=_client_environment(capability))
            return raw
        except BaseException as exc:
            primary = exc
            raise
        finally:
            print("ANDROID_EMULATOR_GC_COMMAND " + json.dumps({
                "phase": label, "returncode": None if raw is None else raw.returncode,
                "output": "" if raw is None else raw.stdout.decode("utf-8", "replace"),
            }, sort_keys=True), flush=True)
            try:
                guard()
            except BaseException as exc:
                if primary is None:
                    raise
                primary.add_note(f"emulator GC preparation identity postcheck also failed: {exc}")

    # This exclusive marker is retained on failure. A second invocation cannot
    # reset the boot or turn a failed SDK run into a new observation.
    guard()
    directory_fd = _output_directory(layout, OutputRoot.WORK)
    try:
        descriptor = os.open("emulator-gc-preparation.started",
                             os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                             0o600, dir_fd=directory_fd)
        os.close(descriptor)
    finally:
        os.close(directory_fd)
    ready = _wait_framework_ready(layout, capability, timeout_seconds=remaining(120))
    _require(ready.returncode == 0, "Android framework unavailable before GC preparation")
    before, collector, _flag = _emulator_gc_observation(
        capture("before", _emulator_gc_state_argv(capability), 1048576), capability.run_id,
    )
    _require(collector in {"CollectorTypeCC", "CollectorTypeCMC"}, "unexpected Android emulator collector")
    if collector == "CollectorTypeCC":
        print("ANDROID_EMULATOR_GC_READY " + json.dumps({
            "collector": collector, "identity": before, "preparatory_reboots": 0,
        }, sort_keys=True), flush=True)
        return BoundedResult(0)
    configured = capture("configure", _configure_emulator_gc_argv(capability))
    _require(configured.returncode == 0, "Android emulator GC configuration failed")
    status, _ = _parse_guest_completion(configured.stdout, capability.run_id, "gc-config")
    _require(status == 0, "Android emulator GC boot property was not applied")
    restarted = capture("reboot", _device(capability, "reboot"))
    _require(restarted.returncode == 0, "Android emulator preparation reboot failed")
    ready = _wait_framework_ready(layout, capability, timeout_seconds=remaining(120), previous_boot_id=before[0])
    _require(ready.returncode == 0, "Android emulator did not reach its prepared boot")
    after, collector, flag = _emulator_gc_observation(
        capture("after", _emulator_gc_state_argv(capability), 1048576), capability.run_id,
    )
    _require(after[0] != before[0], "Android emulator preparation did not change the boot identity")
    _require(flag == b"true\n" and collector == "CollectorTypeCC",
             "Android emulator did not activate the prepared CC collector")
    print("ANDROID_EMULATOR_GC_READY " + json.dumps({
        "collector": collector, "identity": after, "preparatory_reboots": 1,
    }, sort_keys=True), flush=True)
    return BoundedResult(0)


def _observe_package_state(
    capability: runtime_state.AndroidCommandCapability,
    spec: OperationSpec,
    *,
    timeout_seconds: int,
    deadline: float | None = None,
) -> BoundedResult:
    """Map the fixed raw package query to one exact, non-diagnostic token."""

    effective_deadline = (
        time.monotonic() + timeout_seconds if deadline is None else deadline
    )
    query_timeout = _remaining_observation_timeout(effective_deadline)
    if query_timeout is None:
        return BoundedResult(0, f"{PackageState.QUERY_TIMEOUT.value}\n".encode("ascii"))
    try:
        raw = capture_stdout(
            spec.build_argv(capability),
            timeout_seconds=query_timeout,
            maximum_bytes=65536,
            stderr=subprocess.STDOUT,
            environment=_client_environment(capability),
        )
    except BoundedProcessError as exc:
        if exc.kind != "timeout" or getattr(exc, "__notes__", None):
            raise
        return BoundedResult(0, f"{PackageState.QUERY_TIMEOUT.value}\n".encode("ascii"))
    if raw.returncode != 0:
        if capability.device_kind == "emulator":
            transport_timeout = _remaining_observation_timeout(effective_deadline)
            if transport_timeout is None:
                return BoundedResult(
                    0, f"{PackageState.QUERY_TIMEOUT.value}\n".encode("ascii")
                )
            transport = _observe_expected_transport(
                capability, timeout_seconds=transport_timeout
            )
            if transport is ExpectedTransportState.ABSENT:
                return BoundedResult(
                    0,
                    f"{PackageState.DEVICE_UNAVAILABLE.value}\n".encode("ascii"),
                )
        return BoundedResult(0, f"{PackageState.QUERY_NONZERO.value}\n".encode("ascii"))
    try:
        remote_status, payload = _parse_guest_completion(
            raw.stdout, capability.run_id, "package-state",
        )
    except AndroidCommandError:
        _report_package_command_failure(
            capability, operation="package-state", stage="observation",
            failure="malformed", result=raw,
        )
        raise
    if remote_status != 0:
        _report_package_command_failure(
            capability, operation="package-state", stage="observation",
            failure="unavailable", result=raw, remote_returncode=remote_status,
        )
        return BoundedResult(0, f"{PackageState.QUERY_NONZERO.value}\n".encode("ascii"))
    # API 23 adbd uses a PTY for shell commands, which maps the final LF to
    # CRLF. Accept exactly these two complete lines, without stripping controls
    # or whitespace that could conceal extra packages or command diagnostics.
    if payload == b"":
        state = PackageState.ABSENT
    elif payload in (
        f"package:{PACKAGE}\n".encode("ascii"),
        f"package:{PACKAGE}\r\n".encode("ascii"),
    ):
        state = PackageState.PRESENT
    else:
        _report_package_command_failure(
            capability, operation="package-state", stage="observation",
            failure="malformed", result=raw,
        )
        _fail("Android package-state output is malformed")
    return BoundedResult(0, f"{state.value}\n".encode("ascii"))


def _invoke_package_state(
    capability: runtime_state.AndroidCommandCapability,
    spec: OperationSpec,
    *,
    timeout_seconds: int,
) -> BoundedResult:
    """Run one typed package query and preserve primary/postcheck attribution."""

    deadline = time.monotonic() + timeout_seconds
    result: BoundedResult | None = None
    primary: BaseException | None = None
    deadline_only = False
    try:
        _validate_owned_adb_server_for_client(capability, deadline=deadline)
        result = _observe_package_state(
            capability,
            spec,
            timeout_seconds=timeout_seconds,
            deadline=deadline,
        )
    except BaseException as exc:
        primary = exc
        deadline_only = isinstance(exc, AdbValidationDeadlineExpired) and not getattr(exc, "__notes__", None)
    try:
        _validate_owned_adb_server_for_client(capability, deadline=deadline)
    except BaseException as postcheck_error:
        postcheck_deadline = isinstance(postcheck_error, AdbValidationDeadlineExpired) and not getattr(postcheck_error, "__notes__", None)
        if primary is None:
            primary = postcheck_error
            deadline_only = postcheck_deadline
        else:
            deadline_only = deadline_only and postcheck_deadline
            primary.add_note(
                "owned adb server post-package-state validation also failed: "
                f"{postcheck_error}"
            )
    if primary is not None:
        if deadline_only:
            return BoundedResult(0, f"{PackageState.QUERY_TIMEOUT.value}\n".encode("ascii"))
        raise primary
    _require(result is not None, "Android package-state observation produced no result")
    return result


def _command_capability_adb_identity(
    capability: runtime_state.AndroidAdbCapability,
) -> tuple[object, ...]:
    """Project only the receipt-bound ADB fields shared by both capability types."""

    return (
        capability.adb_profile,
        capability.adb_snapshot_path,
        capability.adb_size,
        capability.adb_sha256,
        capability.socket_nonce,
        capability.native_adb_notifier_port,
        capability.server_socket,
        capability.socket_path,
        capability.vendor_key,
        capability.device_kind,
        capability.expected_serial,
        capability.run_id,
    )


def _revalidate_emulator_transport_identity(
    layout: runtime_state.AndroidRunLayout,
    capability: runtime_state.AndroidCommandCapability,
    context: RecoveryContext,
    original_receipt: runtime_state.OwnedRuntimeReceipt,
    original_process: ProcessIdentity,
    *,
    deadline: float,
) -> runtime_state.OwnedRuntimeReceipt:
    """Rebind one recovery step to the unchanged process, listeners, and server."""

    _validate_owned_adb_server_for_client(capability, deadline=deadline)
    current = runtime_state.load_owned_runtime_receipt()
    _require(
        current is not None
        and current.snapshot_sha256 == original_receipt.snapshot_sha256,
        "owned emulator receipt changed during transport recovery",
    )
    observed = _same_receipt_process(current)
    _require(
        observed is not None
        and observed.token == original_process.token
        and observed.executable == original_process.executable,
        "owned emulator identity changed during transport recovery",
    )
    listener_timeout = _remaining_observation_timeout(deadline)
    _require(
        listener_timeout is not None,
        "emulator transport recovery deadline expired before listener validation",
    )
    _verify_recovery_listeners(
        layout=layout,
        capability=context.capability,
        receipt=current,
        timeout_seconds=min(5, listener_timeout),
    )
    return current


def _recover_owned_emulator_transport(
    layout: runtime_state.AndroidRunLayout,
    capability: runtime_state.AndroidCommandCapability,
    *,
    timeout_seconds: int,
    deadline: float | None = None,
    expected_receipt_sha256: str | None = None,
) -> BoundedResult:
    """Attempt one authenticated re-registration without changing proof evidence."""

    attempt_deadline = time.monotonic() + timeout_seconds
    deadline = attempt_deadline if deadline is None else min(attempt_deadline, deadline)
    _validate_owned_adb_server_for_client(capability, deadline=deadline)
    result: BoundedResult | None = None
    primary: BaseException | None = None
    try:
        receipt = runtime_state.load_owned_runtime_receipt()
        _require(
            receipt is not None
            and receipt.run_id == layout.run_id
            and receipt.phase is runtime_state.RuntimePhase.EMULATOR_CHILD_REGISTERED
            and receipt.device_kind == "emulator",
            "emulator transport recovery lacks this run's active emulator receipt",
        )
        _require(
            expected_receipt_sha256 is None or receipt.snapshot_sha256 == expected_receipt_sha256,
            "emulator transport recovery differs from the prepared-boot receipt",
        )
        context = _validate_recovery_receipt(receipt)
        _require(
            context.layout == layout
            and _command_capability_adb_identity(context.capability)
            == _command_capability_adb_identity(capability),
            "emulator transport recovery capability differs from its receipt",
        )
        before = _same_receipt_process(receipt)
        _require(
            before is not None
            and context.backend is not None
            and before.executable == context.backend,
            "owned emulator is not its receipt-bound live backend",
        )
        listener_timeout = _remaining_observation_timeout(deadline)
        _require(
            listener_timeout is not None,
            "emulator transport recovery deadline expired before listener validation",
        )
        _verify_recovery_listeners(
            layout=layout,
            capability=context.capability,
            receipt=receipt,
            timeout_seconds=min(5, listener_timeout),
        )
        _verify_owned_emulator_console_name(context, receipt, deadline=deadline)

        transport_timeout = _remaining_observation_timeout(deadline)
        _require(
            transport_timeout is not None,
            "emulator transport recovery deadline expired before its race check",
        )
        transport = _observe_expected_transport(
            capability, timeout_seconds=transport_timeout
        )
        outcome = EmulatorTransportRecovery.TRANSPORT_INCONCLUSIVE
        if transport is ExpectedTransportState.DEVICE:
            outcome = EmulatorTransportRecovery.RACE_DEVICE
        elif transport is ExpectedTransportState.ABSENT:
            _revalidate_emulator_transport_identity(
                layout,
                capability,
                context,
                receipt,
                before,
                deadline=deadline,
            )
            transport_timeout = _remaining_observation_timeout(deadline)
            _require(
                transport_timeout is not None,
                "emulator transport recovery deadline expired before its final race check",
            )
            transport = _observe_expected_transport(
                capability, timeout_seconds=transport_timeout
            )
            if transport is ExpectedTransportState.DEVICE:
                outcome = EmulatorTransportRecovery.RACE_DEVICE
            elif transport is ExpectedTransportState.ABSENT:
                _revalidate_emulator_transport_identity(
                    layout,
                    capability,
                    context,
                    receipt,
                    before,
                    deadline=deadline,
                )
                registration_timeout = _remaining_observation_timeout(deadline)
                _require(
                    registration_timeout is not None,
                    "emulator transport recovery deadline expired before registration",
                )
                try:
                    registration = capture_stdout(
                        OPERATION_SPECS[
                            AndroidOperation.REGISTER_EMULATOR
                        ].build_argv(capability),
                        timeout_seconds=registration_timeout,
                        maximum_bytes=512,
                        stderr=subprocess.STDOUT,
                        environment=_client_environment(capability),
                    )
                except BoundedProcessError as exc:
                    if exc.kind != "timeout" or getattr(exc, "__notes__", None):
                        raise
                    registration = None
                if registration is None or registration.returncode != 0:
                    outcome = EmulatorTransportRecovery.REGISTRATION_FAILED
                else:
                    _require(
                        registration.stdout
                        in _accepted_emulator_registration_responses(capability),
                        "emulator transport recovery returned a malformed success",
                    )
                    outcome = EmulatorTransportRecovery.RECOVERED

        _revalidate_emulator_transport_identity(
            layout,
            capability,
            context,
            receipt,
            before,
            deadline=deadline,
        )
        if outcome in {
            EmulatorTransportRecovery.RECOVERED,
            EmulatorTransportRecovery.RACE_DEVICE,
        }:
            state_timeout = _remaining_observation_timeout(deadline)
            _require(
                state_timeout is not None,
                "emulator transport recovery deadline expired before post-state validation",
            )
            if not _observe_exact_device_state(
                capability, timeout_seconds=state_timeout
            ):
                outcome = EmulatorTransportRecovery.POST_STATE_UNAVAILABLE
        result = BoundedResult(0, f"{outcome.value}\n".encode("ascii"))
    except BaseException as exc:
        primary = exc
    try:
        _validate_owned_adb_server_for_client(capability, deadline=deadline)
    except BaseException as postcheck_error:
        if primary is None:
            primary = postcheck_error
        else:
            primary.add_note(
                "owned adb server post-transport-recovery validation also failed: "
                f"{postcheck_error}"
            )
    if primary is not None:
        raise primary
    _require(result is not None, "emulator transport recovery produced no result")
    return result


def canonical_logcat_start_time(value: object) -> str:
    _require(isinstance(value, str) and 14 <= len(value) <= 18,
             "Android logcat start time has invalid type or length")
    if DEVICE_EPOCH.fullmatch(value) is not None:
        return runtime_state.canonical_ascii_atom(
            value, characters=_EPOCH_CHARACTERS, minimum=14, maximum=17,
            label="Android logcat start time",
        )
    _require(DEVICE_CALENDAR_TIME.fullmatch(value) is not None,
             "Android logcat start time is non-canonical")
    try:
        # A leap year admits Feb 29; the guest logcat resolves its local year.
        parsed = datetime.datetime.strptime("2000-" + value, "%Y-%m-%d %H:%M:%S.%f")
    except ValueError as error:
        raise AndroidCommandError("Android logcat calendar time is invalid") from error
    return (f"{parsed.month:02d}-{parsed.day:02d} {parsed.hour:02d}:"
            f"{parsed.minute:02d}:{parsed.second:02d}.{parsed.microsecond // 1000:03d}")


def _device_logcat_start_time(layout: runtime_state.AndroidRunLayout) -> str:
    snapshot = read_regular_snapshot(
        layout.proof / "adb-device-time.txt",
        maximum=4096,
        label="Android logcat start time",
        validate_metadata=runtime_state.private_file_metadata,
    )
    try:
        raw_value = snapshot.data.decode("ascii").replace("\r", "").strip()
    except UnicodeDecodeError as exc:
        raise AndroidCommandError(
            f"Android logcat start time is not ASCII: {exc}"
        ) from exc
    return canonical_logcat_start_time(raw_value)


def _auxv_page_size(data: bytes) -> int:
    """Read AT_PAGESZ from one complete little-endian Android ELF aux vector.

    The minimum x86_64 profile can run a 32- or 64-bit cat. Require one valid
    interpretation, a final AT_NULL pair and exactly one supported page size.
    This measures kernel pages and is not the API 35 16 KiB libc emulation probe.
    """
    _require(0 < len(data) <= 4096, "Android aux vector size differs")
    candidates = []
    for width in (4, 8):
        stride = width * 2
        if len(data) % stride != 0:
            continue
        entries = [(int.from_bytes(data[i:i + width], "little"),
                    int.from_bytes(data[i + width:i + stride], "little"))
                   for i in range(0, len(data), stride)]
        if entries[-1] != (0, 0) or any(kind == 0 for kind, _ in entries[:-1]):
            continue
        pages = [value for kind, value in entries if kind == 6]  # Linux AT_PAGESZ
        if len(pages) == 1 and pages[0] in (4096, 16384):
            candidates.append(pages[0])
    _require(len(candidates) == 1, "Android aux vector lacks one unambiguous page size")
    return candidates[0]


def _capture_emulator_diagnostics(
    layout: runtime_state.AndroidRunLayout,
    capability: runtime_state.AndroidCommandCapability,
    *,
    operation: AndroidOperation,
    timeout_seconds: int,
) -> BoundedResult:
    """Read bounded diagnostic data only from this run's live owned emulator."""
    _require(
        capability.device_kind == "emulator",
        "system diagnostics require an owned emulator",
    )
    deadline = time.monotonic() + timeout_seconds
    _validate_owned_adb_server_for_client(capability, deadline=deadline)
    receipt = runtime_state.load_owned_runtime_receipt()
    _require(
        receipt is not None
        and receipt.run_id == layout.run_id
        and receipt.device_kind == "emulator"
        and receipt.phase is runtime_state.RuntimePhase.EMULATOR_CHILD_REGISTERED,
        "system diagnostics lack this run's active emulator receipt",
    )
    context = _validate_recovery_receipt(receipt)
    _require(
        context.layout == layout
        and _command_capability_adb_identity(context.capability)
        == _command_capability_adb_identity(capability),
        "system diagnostic capability differs from its receipt",
    )
    process = _same_receipt_process(receipt)
    _require(
        process is not None
        and context.backend is not None
        and process.executable == context.backend,
        "system diagnostics require the receipt-bound live backend",
    )
    _revalidate_emulator_transport_identity(
        layout, capability, context, receipt, process, deadline=deadline
    )
    remaining = _remaining_observation_timeout(deadline)
    _require(remaining is not None, "system diagnostic deadline expired")
    spec = OPERATION_SPECS[operation]
    state_capture = operation not in {
        AndroidOperation.CAPTURE_EMULATOR_DIAGNOSTICS,
        AndroidOperation.CAPTURE_EMULATOR_RECOVERY_LOGCAT,
    }
    argv = spec.build_argv(capability) if state_capture else _device(
        capability,
        "logcat", "-d", "-b", "main", "-b", "system", "-b", "crash", "-b", "events",
        "-v", "threadtime",
        "-T", _device_logcat_start_time(layout), "-s",
        "AndroidRuntime:E", "art:W", "dalvikvm:E", "debuggerd:E",
        "Watchdog:*", "ActivityManager:I", "SystemServer:E",
        "PackageManager:E", "PackageInstaller:E", "PackageInstallerSession:E", "installd:E",
        "Zygote:E", "lmkd:*", "lowmemorykiller:*", "killinfo:I", "libc:F", "DEBUG:*",
        # LMKD's events-buffer killinfo record includes the kill-time meminfo
        # counters; adjacent point snapshots alone cannot explain a watermark
        # decision. Add this fixed tag to the existing allowlist, keeping the
        # same live-owner, run-start time, byte and deadline limits.
        # An offline transport need not restart the guest or its adbd process.
        # Keep daemon/service evidence within the same owned-emulator/time bound.
        "adbd:I", "adbd_auth:I", "AdbService:I", "UsbDeviceManager:I", "init:W", "*:S",
    )
    primary: BaseException | None = None
    try:
        result = _write_operation(
            layout,
            capability,
            spec,
            argv,
            remaining,
        )
        if state_capture and result.returncode == 0:
            _require(spec.output is not None, "emulator state output is missing")
            raw = read_regular_snapshot(
                layout.proof / spec.output.leaf,
                maximum=spec.output.maximum_bytes, label="owned emulator state",
            ).data
            if operation is AndroidOperation.CAPTURE_EMULATOR_APP_EXIT_INFO:
                kind = "app-exit-info"
            elif operation is AndroidOperation.CAPTURE_EMULATOR_MEMORY_RUNTIME:
                kind = "memory-runtime"
            else:
                kind = "emulator-state"
            status, _ = _parse_guest_completion(raw, capability.run_id, kind)
            return BoundedResult(status)
        return result
    except BaseException as exc:
        primary = exc
        raise
    finally:
        try:
            _revalidate_emulator_transport_identity(
                layout, capability, context, receipt, process, deadline=deadline
            )
        except BaseException as exc:
            if primary is None:
                raise
            primary.add_note(f"system diagnostic postcheck also failed: {exc}")


def invoke_operation(
    operation: AndroidOperation, *, run_id: str, timeout_seconds: int | None = None
) -> BoundedResult:
    layout = runtime_state.AndroidRunLayout.from_run_id(run_id)
    capability = runtime_state.load_capability(layout.run_id)
    _validate_client_environment(capability)
    _validate_tool_and_apk(layout, capability, operation)
    spec = OPERATION_SPECS[operation]
    timeout = spec.timeout_seconds if timeout_seconds is None else timeout_seconds
    _require(
        type(timeout) is int and 1 <= timeout <= spec.timeout_maximum,
        f"{operation.value} timeout must be 1 through {spec.timeout_maximum} seconds",
    )
    if spec.mode == "recover-emulator":
        return _recover_owned_emulator_transport(
            layout, capability, timeout_seconds=timeout
        )
    if spec.mode == "emulator-diagnostics":
        return _capture_emulator_diagnostics(
            layout, capability, operation=operation, timeout_seconds=timeout
        )
    if spec.mode == "framework-readiness":
        return _wait_framework_ready(layout, capability, timeout_seconds=timeout, preinstall=True)
    if spec.mode == "emulator-gc-preparation":
        return _prepare_16k_emulator_gc(layout, capability, timeout_seconds=timeout)
    if spec.mode == "package-state":
        return _invoke_package_state(
            capability,
            spec,
            timeout_seconds=timeout,
        )
    if spec.mode == "observe-apk":
        return _invoke_installed_apk_observation(
            layout, capability, timeout_seconds=timeout
        )
    if spec.requires_private_server:
        _validate_owned_adb_server_for_client(capability)
    if spec.mode == "logcat":
        argv = _device(
            capability,
            "logcat",
            "-d",
            "-v",
            "tag",
            "-T",
            _device_logcat_start_time(layout),
            "-s",
            "QPeriaptSmoke:*",
            "*:S",
        )
        result = _write_operation(layout, capability, spec, argv, timeout)
        if spec.requires_private_server:
            _validate_owned_adb_server_for_client(capability)
        return result
    if spec.mode == "register-emulator":
        result = _register_owned_emulator(capability, timeout_seconds=timeout)
        _validate_owned_adb_server_for_client(capability)
        return result
    argv = spec.build_argv(capability)
    if spec.mode == "page-size-auxv":
        result = capture_stdout(
            argv, timeout_seconds=timeout, maximum_bytes=4096,
            stderr=subprocess.STDOUT, environment=_client_environment(capability),
        )
        _validate_owned_adb_server_for_client(capability)
        _require(result.returncode == 0, "Android kernel page-size query failed")
        return BoundedResult(0, f"{_auxv_page_size(result.stdout)}\n".encode("ascii"))
    if spec.mode == "run":
        if operation is AndroidOperation.INSTALL_APK:
            # APK/tool bytes have passed capability validation above. Flush
            # their public identity before adb can fail or time out; its log is
            # retained even when instrumentation never starts. Omit private
            # routing/key paths and do not infer adb's guest session arguments.
            print("ANDROID_INSTALL_INPUT " + json.dumps({
                "schema_version": 1,
                "run_id": capability.run_id,
                "device_kind": capability.device_kind,
                "apk_bytes": capability.signed_apk_size,
                "apk_sha256": capability.signed_apk_sha256,
                "adb_sha256": capability.adb_sha256,
                "adb_command": [*argv[-3:-1], layout.signed_apk.name],
                "timeout_seconds": timeout,
                "guest_session_arguments_observed": False,
            }, sort_keys=True), flush=True)
        result = run(
            argv, timeout_seconds=timeout, environment=_client_environment(capability)
        )
        _validate_owned_adb_server_for_client(capability)
        return result
    if spec.mode == "capture":
        result = capture_stdout(
            argv,
            timeout_seconds=timeout,
            maximum_bytes=65536,
            stderr=subprocess.STDOUT if spec.stderr_to_stdout else None,
            environment=_client_environment(capability),
        )
        _validate_owned_adb_server_for_client(capability)
        if operation == AndroidOperation.BOOT_COMPLETED:
            return _boot_readiness_result(result, capability.run_id)
        return result
    if spec.mode == "write":
        result = _write_operation(layout, capability, spec, argv, timeout)
        if spec.requires_private_server:
            _validate_owned_adb_server_for_client(capability)
        return result
    _fail(f"unsupported Android command mode: {spec.mode}")



FAILURE_DIAGNOSTIC_INPUT_LIMIT = 256 * 1024
FAILURE_DIAGNOSTIC_OUTPUT_LIMIT = 8192
FAILURE_DIAGNOSTIC_LINE_LIMIT = 16
_FAILURE_OBSERVATION_LEAF = re.compile(
    r"adb-package-(?:postinstall|cleanup-[1-9][0-9]{0,5})-attempt-[1-9][0-9]{0,5}\.err"
)
_FAILURE_JOURNAL_LEAF = "adb-package-state-observation.log"
_FAILURE_PUBLIC_REASONS = frozenset({
    "owned adb server validation deadline expired",
    "owned adb server validation deadline is not finite",
    "owned adb server exited before client operation",
    "owned adb server socket disappeared before client operation",
    "owned adb server listener disappeared before client operation",
    "owned adb server listener inspection failed",
    "owned adb server listener output is not UTF-8",
    "owned adb server receipt lacks executable identity",
    "owned adb server initial executable identity changed",
    "owned adb server execed an unexpected executable",
    "owned adb server snapshot identity changed",
    "private adb socket directory identity or mode changed",
    "cannot reconcile adb sealing before the exact adb exec",
    "cannot reconcile adb sealing without the exact live listener",
    "bound adb listener changed before socket-directory sealing",
    "installed Android package path is ambiguous",
    "installed Android base APK path is unsafe",
    "installed Android base APK path is non-canonical",
    "installed Android smoke APK copy is not one private regular file",
    "installed Android APK observation produced no result",
    "Android device table is not ASCII",
    "Android device table header is malformed",
    "Android private device table is ambiguous",
    "Android private device table contains an unexpected serial",
    "Android private device state is malformed",
})
_FAILURE_FIELD_PATTERNS = {
    "phase": r"preinstall|postinstall|cleanup",
    "invocation": r"[1-9][0-9]{0,5}",
    "attempt": r"[1-9][0-9]{0,5}",
    "consecutive": r"[0-9]{1,6}",
    "exit": r"[0-9]{1,3}",
    "state": r"absent|present|exact|retryable|structural-error",
    "path_sha256": r"[0-9a-f]{64}",
    "reason": (
        r"query-nonzero|query-timeout|device-unavailable|package-unavailable|"
        r"transport-absent|pull-failed|path-changed|bytes-mismatch|deadline-exhausted|"
        r"transport-inconclusive|registration-failed|post-state-unavailable"
    ),
    "uninstall": r"still-present-after-request|unknown-or-failed|request-returned-zero",
    "transport-recovery": r"recovered|race-device|retryable|structural-error",
    "recovery-observation": (
        r"deadline-exhausted|capture-emulator-recovery-state|capture-emulator-recovery-logcat"
    ),
}


def _failure_diagnostic_entry(line: bytes, *, journal: bool) -> dict[str, object] | None:
    """Select public, code-owned reasons; never print arbitrary guest output."""
    if journal:
        try:
            fields: dict[str, str] = {}
            for token in line.decode("ascii").split(" "):
                key, value = token.split("=", 1)
                if key in fields or key not in _FAILURE_FIELD_PATTERNS:
                    return None
                if re.fullmatch(_FAILURE_FIELD_PATTERNS[key], value) is None:
                    return None
                fields[key] = value
            if not {"phase", "invocation", "attempt"} <= fields.keys():
                return None
            return fields
        except (UnicodeError, ValueError):
            return None
    prefix = b"error: Android bounded command: "
    if line.startswith(prefix):
        reason = line[len(prefix):].decode("ascii", errors="replace")
        if reason in _FAILURE_PUBLIC_REASONS or re.fullmatch(
            r"command timed out after [1-9][0-9]{0,3} seconds", reason
        ):
            return {"error": reason}
        return None
    try:
        record = parse_strict_json_bytes(line, label="Android failure diagnostic")
    except EvidenceIOError:
        return None
    if not isinstance(record, dict):
        return None
    allowed_text = {
        "operation": {"installed-apk-path", "package-state", "installed-apk-copy"},
        "stage": {"before-copy", "after-copy", "observation"},
        "failure": {"timeout", "unavailable", "malformed", "bytes-mismatch"},
    }
    selected: dict[str, object] = {}
    for key, value in record.items():
        if key in allowed_text and type(value) is str and value in allowed_text[key]:
            selected[key] = value
        elif key in {"returncode", "remote_returncode"} and type(value) is int:
            if -(2 ** 31) <= value < 2 ** 31:
                selected[key] = value
        elif key in {"output_bytes", "observed_bytes", "expected_bytes"} and type(value) is int:
            if 0 <= value <= runtime_state.MAX_APK_BYTES:
                selected[key] = value
        elif key in {"output_sha256", "observed_sha256", "expected_sha256"}:
            if type(value) is str and re.fullmatch(r"[0-9a-f]{64}", value):
                selected[key] = value
    if not {"operation", "failure"} <= selected.keys():
        return None
    if set(selected) != set(record):
        selected["fields_redacted"] = True
    return selected


def report_failure_diagnostic(run_id: str, leaf: str) -> None:
    """Emit at most 8 KiB from fixed emulator diagnostic leaves, without adb."""
    _require(
        leaf == _FAILURE_JOURNAL_LEAF or _FAILURE_OBSERVATION_LEAF.fullmatch(leaf) is not None,
        "unsupported Android failure diagnostic leaf",
    )
    layout = runtime_state.AndroidRunLayout.from_run_id(run_id)
    capability = runtime_state.load_capability(run_id)
    if capability.device_kind != "emulator":
        return
    chunks: list[bytes] = []
    descriptor = runtime_state.open_private_directory(layout.proof, "Android failure proof")
    primary: BaseException | None = None
    try:
        snapshot = consume_regular_snapshot_at(
            descriptor, leaf, display_path=layout.proof / leaf,
            maximum=FAILURE_DIAGNOSTIC_INPUT_LIMIT,
            label="Android failure diagnostic",
            consume=chunks.append,
            validate_metadata=runtime_state.private_file_metadata,
        )
    except BaseException as error:
        primary = error
        raise
    finally:
        runtime_state.close_descriptor(
            descriptor, label="Android failure proof", primary=primary
        )
    lines = b"".join(chunks).splitlines()
    entries = []
    redacted = 0
    for line in lines:
        entry = _failure_diagnostic_entry(line, journal=leaf == _FAILURE_JOURNAL_LEAF)
        if entry is None:
            redacted += 1
            entry = {
                "redacted": True, "bytes": len(line),
                "sha256": hashlib.sha256(line).hexdigest(),
            }
        entries.append(entry)
    omitted = max(0, len(entries) - FAILURE_DIAGNOSTIC_LINE_LIMIT)
    entries = entries[-FAILURE_DIAGNOSTIC_LINE_LIMIT:]
    report = {
        "schema": 1, "run_id": run_id, "leaf": leaf,
        "input_bytes": snapshot.size, "input_sha256": snapshot.sha256,
        "redacted_lines": redacted, "omitted_entries": omitted,
        "truncated": omitted > 0, "entries": entries,
    }
    while True:
        encoded = "ANDROID_FAILURE_DIAGNOSTIC " + json.dumps(
            report, ensure_ascii=True, sort_keys=True, separators=(",", ":")
        ) + "\n"
        if len(encoded.encode("ascii")) <= FAILURE_DIAGNOSTIC_OUTPUT_LIMIT:
            break
        entries.pop(0)
        report["omitted_entries"] += 1
        report["truncated"] = True
    sys.stdout.write(encoded)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    create = sub.add_parser("create-capability")
    create.add_argument(
        "--adb-profile",
        choices=["auto", *runtime_state.ADB_PROFILE_PATHS],
        default="auto",
    )
    create.add_argument("--socket-nonce", required=True)
    create.add_argument(
        "--device-kind", choices=["physical", "emulator"], required=True
    )
    create.add_argument("--expected-serial", required=True)
    create.add_argument("--run-id", required=True)
    create.add_argument("--signed-apk-size", required=True, type=int)
    create.add_argument("--signed-apk-sha256", required=True)
    invoke = sub.add_parser("invoke")
    invoke.add_argument(
        "operation", choices=[operation.value for operation in AndroidOperation]
    )
    invoke.add_argument("--run-id", required=True)
    invoke.add_argument("--timeout-seconds", type=int)
    emulator_listeners = sub.add_parser("capture-emulator-listeners")
    emulator_listeners.add_argument("--run-id", required=True)
    emulator_listeners.add_argument(
        "--timeout-seconds", required=True, type=int, choices=range(1, 6)
    )
    create_run = sub.add_parser("create-run")
    create_run.add_argument("--run-id", required=True)
    create_recovery = sub.add_parser("create-runtime-recovery")
    create_recovery.add_argument("--run-id", required=True)
    path = sub.add_parser("adb-path")
    path.add_argument(
        "--adb-profile",
        choices=["auto", *runtime_state.ADB_PROFILE_PATHS],
        default="auto",
    )
    capability_path = sub.add_parser("capability-adb-path")
    capability_path.add_argument("--run-id", required=True)
    server = sub.add_parser("server-nodaemon")
    server.add_argument("--run-id", required=True)
    wait_server = sub.add_parser("wait-owned-adb-server-start")
    wait_server.add_argument("--run-id", required=True)
    wait_server.add_argument(
        "--timeout-seconds", required=True, type=int, choices=range(1, 16)
    )
    wait_emulator = sub.add_parser("wait-owned-emulator-backend")
    wait_emulator.add_argument("--run-id", required=True)
    wait_emulator.add_argument(
        "--timeout-seconds", required=True, type=int, choices=range(1, 31)
    )
    emulator = sub.add_parser("emulator-nodaemon")
    emulator.add_argument("--run-id", required=True)
    emulator.add_argument(
        "--device-abi", required=True, choices=["arm64-v8a", "x86_64"]
    )
    runtime_avd = sub.add_parser("runtime-avd-name")
    runtime_avd.add_argument(
        "--adb-profile",
        choices=[*runtime_state.ADB_PROFILE_PATHS],
        required=True,
    )
    runtime_avd.add_argument(
        "--device-abi", required=True, choices=["arm64-v8a", "x86_64"]
    )
    for command in (emulator, runtime_avd):
        command.add_argument("--runtime-profile", choices=tuple(runtime_state.RUNTIME_PROFILES),
                             default=runtime_state.DEFAULT_RUNTIME_PROFILE)
    failure_diagnostic = sub.add_parser("report-failure-diagnostic")
    failure_diagnostic.add_argument("--run-id", required=True)
    failure_diagnostic.add_argument("--leaf", required=True)
    sub.add_parser("avd-home-path")
    isolation = sub.add_parser("record-adb-isolation-checkpoint")
    isolation.add_argument("--run-id", required=True)
    isolation.add_argument(
        "--checkpoint",
        required=True,
        choices=[
            AdbIsolationCheckpoint.EMULATOR_POST_REGISTRATION.value,
            AdbIsolationCheckpoint.RUNTIME_PRE_CLEANUP.value,
        ],
    )
    routing = sub.add_parser("record-owned-emulator-routing")
    routing.add_argument("--run-id", required=True)
    sub.add_parser("lane-lock-path")
    sub.add_parser("recover-owned-runtime")
    seal_adb = sub.add_parser("seal-private-adb-directory")
    seal_adb.add_argument("--run-id", required=True)
    request_adb_stop = sub.add_parser("request-owned-adb-stop")
    request_adb_stop.add_argument("--run-id", required=True)
    request_emulator_stop = sub.add_parser("request-owned-emulator-stop")
    request_emulator_stop.add_argument("--run-id", required=True)
    finalize_adb_stop = sub.add_parser("finalize-owned-adb-stop")
    finalize_adb_stop.add_argument("--run-id", required=True)
    retire_runtime = sub.add_parser("retire-stopped-runtime")
    retire_runtime.add_argument("--run-id", required=True)
    retire_failed_runtime = sub.add_parser("retire-failed-runtime")
    retire_failed_runtime.add_argument("--run-id", required=True)
    retire_failed_runtime.add_argument(
        "--primary-exit-status",
        required=True,
        type=int,
        choices=range(1, 256),
    )
    backend_identity = sub.add_parser("owned-emulator-backend-identity")
    backend_identity.add_argument("--run-id", required=True)
    destroy = sub.add_parser("destroy-capability")
    destroy.add_argument("--run-id", required=True)
    destroy.add_argument("--missing-ok", action="store_true")
    return parser


def main(argv: list[str]) -> int:
    args = _build_parser().parse_args(argv)
    if args.action == "report-failure-diagnostic":
        report_failure_diagnostic(args.run_id, args.leaf)
        return 0
    if args.action == "create-capability":
        create_capability_with_deferred_signals(
            adb_profile=args.adb_profile,
            socket_nonce=args.socket_nonce,
            device_kind=args.device_kind,
            expected_serial=args.expected_serial,
            run_id=args.run_id,
            signed_apk_size=args.signed_apk_size,
            signed_apk_sha256=args.signed_apk_sha256,
        )
        return 0
    if args.action == "create-run":
        layout = runtime_state.create_run_layout(args.run_id)
        print(layout.root)
        return 0
    if args.action == "create-runtime-recovery":
        runtime_state.create_runtime_recovery_receipt(args.run_id)
        print("ANDROID_RUNTIME_RECOVERY_RECEIPT_CREATED")
        return 0
    if args.action == "capture-emulator-listeners":
        identity = capture_owned_emulator_listeners(
            run_id=args.run_id,
            timeout_seconds=args.timeout_seconds,
        )
        print(identity)
        return 0
    if args.action == "adb-path":
        print(runtime_state.resolve_adb_profile(args.adb_profile))
        return 0
    if args.action == "lane-lock-path":
        runtime_state.ensure_account_state()
        print(runtime_state.lane_lock_path())
        return 0
    if args.action == "avd-home-path":
        runtime_state.ensure_account_state()
        print(runtime_state.avd_home_directory())
        return 0
    if args.action == "runtime-avd-name":
        print(runtime_state.runtime_avd_name(args.adb_profile, args.device_abi, args.runtime_profile))
        return 0
    if args.action == "capability-adb-path":
        layout = runtime_state.AndroidRunLayout.from_run_id(args.run_id)
        capability = runtime_state.load_capability(layout.run_id)
        _validate_adb(layout, capability)
        print(capability.adb_snapshot_path)
        return 0
    if args.action == "destroy-capability":
        runtime_state.destroy_capability(run_id=args.run_id, missing_ok=args.missing_ok)
        return 0
    if args.action == "server-nodaemon":
        exec_server(args.run_id)
    if args.action == "wait-owned-adb-server-start":
        identity = wait_owned_adb_server_start(
            run_id=args.run_id,
            timeout_seconds=args.timeout_seconds,
        )
        print(identity)
        return 0
    if args.action == "wait-owned-emulator-backend":
        identity = wait_owned_emulator_backend(
            run_id=args.run_id,
            timeout_seconds=args.timeout_seconds,
        )
        print(identity)
        return 0
    if args.action == "emulator-nodaemon":
        exec_emulator(args.run_id, args.device_abi, args.runtime_profile)
    if args.action == "record-adb-isolation-checkpoint":
        checkpoint = AdbIsolationCheckpoint(args.checkpoint)
        record_adb_isolation_checkpoint(args.run_id, checkpoint)
        print(
            "ANDROID_ADB_ISOLATION_CHECKPOINT_RECORDED "
            f"checkpoint={checkpoint.value}"
        )
        return 0
    if args.action == "record-owned-emulator-routing":
        record_owned_emulator_routing(args.run_id)
        print("ANDROID_OWNED_EMULATOR_ROUTING_RECORDED")
        return 0
    if args.action == "recover-owned-runtime":
        status = recover_owned_runtime().upper().replace("-", "_")
        print(f"ANDROID_OWNED_RUNTIME_RECOVERY_{status}")
        return 0
    if args.action == "seal-private-adb-directory":
        seal_private_adb_directory(args.run_id)
        print("ANDROID_PRIVATE_ADB_DIRECTORY_SEALED")
        return 0
    if args.action == "request-owned-adb-stop":
        request_normal_owned_adb_stop(args.run_id)
        print("ANDROID_OWNED_ADB_STOP_REQUESTED")
        return 0
    if args.action == "request-owned-emulator-stop":
        request_normal_owned_emulator_stop(args.run_id)
        print("ANDROID_OWNED_EMULATOR_STOP_REQUESTED")
        return 0
    if args.action == "finalize-owned-adb-stop":
        finalize_normal_owned_adb_stop(args.run_id)
        print("ANDROID_OWNED_ADB_STOP_FINALIZED")
        return 0
    if args.action == "retire-stopped-runtime":
        retire_stopped_owned_runtime(args.run_id)
        print("ANDROID_OWNED_RUNTIME_RECEIPT_RETIRED")
        return 0
    if args.action == "retire-failed-runtime":
        retire_failed_stopped_owned_runtime(
            args.run_id,
            args.primary_exit_status,
        )
        print(
            "ANDROID_FAILED_RUNTIME_RECEIPT_RETIRED "
            f"primary_exit_status={args.primary_exit_status}"
        )
        return 0
    if args.action == "owned-emulator-backend-identity":
        print(owned_emulator_backend_identity(args.run_id))
        return 0
    if args.action == "invoke":
        operation = AndroidOperation(args.operation)
        result = invoke_operation(
            operation, run_id=args.run_id, timeout_seconds=args.timeout_seconds
        )
        if result.stdout:
            view = memoryview(result.stdout)
            while view:
                written = os.write(sys.stdout.fileno(), view)
                view = view[written:]
        return result.returncode
    _fail(f"unsupported Android command action: {args.action}")


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (
        AndroidCommandError,
        runtime_state.AndroidRuntimeStateError,
        AndroidEmulatorControlError,
        BoundedProcessError,
        EvidenceIOError,
    ) as exc:
        print(f"error: Android bounded command: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
