#!/usr/bin/env python3
"""Run a release-written responder on the selected physical Android device over USB-forwarded TLS."""

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import time
import runpy

HERE = Path(__file__).resolve().parent
suite = runpy.run_path(str(HERE / "run.py"))


def adb(*args, check=True, timeout=90):
    return subprocess.run(
        [os.environ["QPC_ADB"], "-s", os.environ["QPC_SERIAL"], *map(str, args)],
        capture_output=True,
        check=check,
        timeout=timeout,
    )


def save(folder, name, data):
    temp = folder / ("device-public-" + secrets.token_hex(12))
    try:
        with temp.open("xb") as f:
            os.fchmod(f.fileno(), 0o600)
            f.write(data)
        os.link(temp, folder / name)
    finally:
        temp.unlink(missing_ok=True)


def send_inputs(folder, remote, names):
    for name in names:
        file = folder / name
        if not file.is_file() or file.is_symlink() or file.stat().st_size > 1024 * 1024:
            raise ValueError("unexpected enrollment input " + name)
    adb("push", *[str(folder / name) for name in names], remote + "/")
    adb("shell", "chmod", "600", *[remote + "/" + name for name in names])


def genesis(stage, local):
    root = os.environ["QPC_PHONE_ROOT"]
    if not re.fullmatch(r"/data/local/tmp/qperiapt-upgrade-[0-9a-f]{24}", root) or local.name != "responder":
        raise ValueError("invalid fixture path")
    remote = root + "/responder"
    if stage == "request":
        adb("shell", "mkdir", "-m", "700", remote)
        names = ["lab-root", "lab-time", "lab-from", "lab-until", "lab-device", "family"]
        actual, copy = "request", "lab-request"
    elif stage == "advertise":
        names = [
            "sdk-policy",
            "sdk-signature",
            "sdk-root",
            "role",
            "owner-mode",
            "protocol-policy",
            "policy-version",
            "policy-digest",
            "policy-root",
            "directory",
            "enrollment-validity",
            "reopen-test-time",
            "renewal-roster-2",
            "renewal-digest-2",
            "local-certificate",
            "local-roster",
            "lab-ad-from",
            "lab-ad-until",
            "lab-initiator-certificate",
            "lab-initiator-roster",
        ]
        names += [
            prefix + "-" + field
            for prefix in ("local", "initiator", "responder")
            for field in ("account", "root", "roster-version", "roster-digest", "device", "generation")
        ]
        actual, copy = "bootstrap.bundle", "lab-bundle"
    else:
        raise ValueError("unknown native enrollment stage")
    send_inputs(local, remote, names)
    result = adb(
        "shell",
        "env",
        "TMPDIR=" + root,
        "QPC_GENESIS_ROOT=" + remote,
        "QPC_GENESIS_PHASE=" + stage,
        root + "/release",
        "--exact",
        "remote_genesis::original_device_genesis",
        "--nocapture",
        check=False,
    )
    if result.returncode or b"1 passed; 0 failed;" not in result.stdout:
        raise RuntimeError("device enrollment: " + (result.stdout + result.stderr).decode()[-1500:])
    save(local, copy, adb("exec-out", "cat", remote + "/" + actual).stdout)


def remote_peer():
    # Child of the archive test harness. It reports only the TCP address and public
    # application records the original host validator needs.
    root = os.environ["QPC_PHONE_ROOT"]
    if not re.fullmatch(r"/data/local/tmp/qperiapt-upgrade-[0-9a-f]{24}", root):
        raise ValueError("invalid temporary fixture path")
    local = Path(os.environ["QPERIAPT_PUBLIC_SERVICE_ROOT"])
    attempt = int(os.environ["QPERIAPT_PUBLIC_SERVICE_ATTEMPT"])
    mode = os.environ["QPERIAPT_PUBLIC_SERVICE_MODE"]
    if (attempt, mode) not in (
        (0, "bootstrap"),
        (1, "crash-after-application"),
        (2, "reopen-application"),
    ) or local.name != "responder":
        raise ValueError("unexpected device scenario")
    path = root + "/responder"
    if attempt == 0:
        send_inputs(local, path, ["tls-cert", "tls-key", "tls-peer", "tls-peer-name"])
    binary = root + ("/candidate" if attempt == 2 else "/release")
    if attempt == 2:
        refreshed = adb(
            "shell",
            "env",
            "TMPDIR=" + root,
            "QPC_UPGRADE_REMOTE_RESPONDER=" + path,
            binary,
            "--exact",
            "reopen::refresh_upgraded_responder",
            "--nocapture",
        )
        if b"1 passed; 0 failed;" not in refreshed.stdout:
            raise ValueError("remote roster refresh not executed")
    command = [
        "shell",
        "env",
        "TMPDIR=" + root,
        "QPERIAPT_PUBLIC_SERVICE_ROOT=" + path,
        "QPERIAPT_PUBLIC_SERVICE_ATTEMPT=" + str(attempt),
        "QPERIAPT_PUBLIC_SERVICE_MODE=" + mode,
        binary,
        "--exact",
        "service_peer_process",
        "--nocapture",
    ]
    marker = f"ready-{attempt}"
    address = None
    with subprocess.Popen(
        [os.environ["QPC_ADB"], "-s", os.environ["QPC_SERIAL"], *command],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proc:
        try:
            deadline = time.monotonic() + 22
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError(
                        "device peer exited before readiness: "
                        + (proc.stdout.read() + proc.stderr.read()).decode()[-1800:]
                    )
                status = adb("shell", "cat", path + "/" + marker, check=False, timeout=3)
                if status.returncode == 0:
                    port = re.fullmatch(rb"127\.0\.0\.1:([0-9]+)\s*", status.stdout)
                    if not port:
                        raise ValueError("invalid remote TCP address")
                    localport = adb("forward", "tcp:0", "tcp:" + port[1].decode()).stdout.decode().strip()
                    if not localport.isdecimal() or not 0 < int(localport) < 65536:
                        raise ValueError("unexpected allocated host port")
                    address = "tcp:" + localport
                    save(local, marker, ("127.0.0.1:" + localport).encode())
                    break
                time.sleep(0.05)
            if address is None:
                raise TimeoutError("device peer readiness")
            output, err = proc.communicate(timeout=35)
            if proc.returncode != (77 if attempt == 1 else 0):
                raise RuntimeError("device workload failed: " + (output + err).decode()[-1500:])
            if attempt == 0:
                session = adb("exec-out", "cat", path + "/session").stdout
                if len(session) != 32:
                    raise ValueError("missing remote session")
                save(local, "session", session)
            else:
                files = adb("shell", "ls", "-1", path).stdout.decode().splitlines()
                names = [name for name in files if re.fullmatch("application-[a-f0-9]{64}", name)]
                if len(names) != 1:
                    raise ValueError("expected exactly one remote application effect")
                data = adb("exec-out", "cat", path + "/" + names[0]).stdout
                if attempt == 1:
                    save(local, names[0], data)
                elif (local / names[0]).read_bytes() != data:
                    raise ValueError("durable effect changed after device upgrade")
            return proc.returncode
        finally:
            if address is not None:
                adb("forward", "--remove", address)
            if proc.poll() is None:
                proc.kill()


def qualify(a):
    if not re.fullmatch(r"[A-Za-z0-9_.-]+", a.serial):
        raise ValueError("invalid device serial")
    os.environ.update(QPC_ADB=str(a.adb.resolve(strict=True)), QPC_SERIAL=a.serial)
    if adb("get-state").stdout.strip() != b"device":
        raise ValueError("selected device unavailable")
    abi = adb("shell", "getprop", "ro.product.cpu.abi").stdout.decode().strip()
    api = adb("shell", "getprop", "ro.build.version.sdk").stdout.decode().strip()
    if abi != "arm64-v8a" or int(api) < 23:
        raise ValueError("unsupported device")
    root = "/data/local/tmp/qperiapt-upgrade-" + secrets.token_hex(12)
    proof = a.proof.resolve()
    proof.mkdir(mode=0o700)
    data = proof / "owned-session-reopen"
    hosts = a.work.resolve()
    pins = json.loads((hosts / "binaries.json").read_bytes())
    mobile = json.loads((hosts / "android-binaries.json").read_bytes())
    src = Path(__file__).resolve()
    env = {k: v for k, v in os.environ.items() if not k.startswith(("QPC_", "QPERIAPT_"))}
    env.update(
        QPC_ADB=os.environ["QPC_ADB"],
        QPC_SERIAL=a.serial,
        QPC_PHONE_ROOT=root,
        QPC_UPGRADE_PEER=str(src),
        QPC_UPGRADE_TRANSPORT=str(src),
        QPC_UPGRADE_REMOTE_RESPONDER=root + "/responder",
        QPERIAPT_PUBLIC_SERVICE_EVIDENCE=str(proof / "owned"),
        QPC_UPGRADE_ROOT=str(data),
    )
    adb("shell", "mkdir", "-m", "700", root)
    try:
        for stage in ("release", "candidate"):
            exe = hosts / stage / "android-consumer"
            if suite["sha"](hosts / stage / "consumer") != pins[stage] or suite["sha"](exe) != mobile[stage]:
                raise ValueError("workload identity drift")
            remote = root + "/" + stage
            adb("push", exe, remote)
            adb("shell", "chmod", "700", remote)
            if adb("shell", "sha256sum", remote).stdout.decode().split()[0] != mobile[stage]:
                raise ValueError("installed device binary mismatch")
        suite["execute"](hosts / "release/consumer", suite["FIRST"], proof / "before", env)
        suite["execute"](hosts / "candidate/consumer", suite["SECOND"], proof / "after", env)
        record = json.loads((data / "public-reopen-result.json").read_bytes())
        if not (
            record["original_context"]
            and record["exact_outbox"]
            and record["unknown_commit_reconciled"]
            and record["application_readbacks"] == 2
            and (data / "original-outbox").read_bytes() == (data / "restored-outbox").read_bytes()
        ):
            raise ValueError("physical recovery evidence incomplete")
        record.update(
            android_api=api,
            android_abi=abi,
            host_binaries=pins,
            android_binaries=mobile,
            carrier="TLS over a temporary USB adb TCP forward",
            remote_effect_records=1,
            responder_roster_refreshed_on_device=True,
        )
    finally:
        adb("shell", "rm", "-r", root)
    (proof / "RESULTS.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    if len(sys.argv) == 4 and sys.argv[1] == "genesis":
        genesis(sys.argv[2], Path(sys.argv[3]))
        sys.exit(0)
    if "QPERIAPT_PUBLIC_SERVICE_ROOT" in os.environ:
        sys.exit(remote_peer())
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("proof", type=Path)
    p.add_argument("--adb", required=True, type=Path)
    p.add_argument("--serial", required=True)
    qualify(p.parse_args())
