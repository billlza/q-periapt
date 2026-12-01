"""Exercise application ENOSPC over real TLS using a newly created 32 MiB macOS disk image."""

import argparse
import errno
import json
import os
import plistlib
import re
import runpy
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
upgrade = runpy.run_path(str(HERE.parent / "upgrade/run.py"))
CASE = "full_volume::original_outbox_recovers_after_a_full_application_volume"


def attach_effect_volume(engine, version):
    p = engine / "tests/owned_connection.rs"
    text = p.read_text()
    key = """    let mut app = Application {
        path: root.into(),
        mode,
    };"""
    if text.count(key) != 1:
        raise ValueError("original application driver changed")
    text += '\n#[path = "owned_connection/full_volume.rs"]\nmod full_volume;\n'
    text = text.replace(
        key,
        key.replace(
            "root.into()",
            'std::env::var_os("QPC_TEST_EFFECT_VOLUME").map(PathBuf::from).unwrap_or_else(|| root.into())',
        ),
    )
    expected = (
        "publish_private_bytes(&self.path.join(&name)"
        if version == "candidate"
        else "provision_private_file(&self.path.join(&name)"
    )
    if text.count(expected) != 1:
        raise ValueError("installed application effect writer differs")
    p.write_text(text)
    shutil.copyfile(HERE / "full_volume.rs", engine / "tests/owned_connection/full_volume.rs")


def build(work, output):
    output.mkdir(mode=0o700)
    for version in ("release", "candidate"):
        source = work / version
        out = output / version
        shutil.copytree(source / "q-periapt-continuity-0.2.0", out / "engine")
        shutil.copytree(source / ".cargo", out / ".cargo")
        engine = out / "engine"
        attach_effect_volume(engine, version)
        upgrade["compile_one"](
            engine, work / "build", "owned_connection", ["--test", "owned_connection"], out / "consumer"
        )


def run(work, output, headroom):
    output.mkdir(mode=0o700)
    records = {}
    for version in ("release", "candidate"):
        owner = output / version
        owner.mkdir(mode=0o700)
        mount = owner / "mounted"
        mount.mkdir()
        image = owner / "fixture.sparseimage"
        subprocess.run(
            [
                "hdiutil",
                "create",
                "-quiet",
                "-size",
                "32m",
                "-fs",
                "HFS+",
                "-volname",
                "QPeriaptFixture",
                "-type",
                "SPARSE",
                image,
            ],
            check=True,
        )
        attached = subprocess.check_output(
            ["hdiutil", "attach", "-plist", "-nobrowse", "-owners", "on", "-mountpoint", mount, image]
        )
        try:
            devices = [
                r for r in plistlib.loads(attached)["system-entities"] if r.get("mount-point") == str(mount)
            ]
            if (
                len(devices) != 1
                or mount.stat().st_dev == owner.stat().st_dev
                or shutil.disk_usage(mount).total > 32 * 1024**2
            ):
                raise ValueError("unexpected scratch filesystem")
            volume = mount / "effects"
            volume.mkdir(mode=0o700)
            filled = 0
            with (volume / "ballast").open("xb", buffering=0) as f:
                for size in (65536, 4096):
                    while True:
                        try:
                            filled += f.write(bytes(size))
                            if filled > 32 * 1024**2:
                                raise ValueError("scratch capacity exceeded")
                        except OSError as exc:
                            if exc.errno != errno.ENOSPC:
                                raise
                            break
                if headroom:
                    f.truncate(f.tell() - headroom)
                    os.fsync(f.fileno())
            env = {k: v for k, v in os.environ.items() if not k.startswith(("QPC_", "QPERIAPT_"))}
            env.update(QPC_TEST_EFFECT_VOLUME=str(volume))
            result = subprocess.run(
                [work / version / "consumer", "--exact", CASE, "--nocapture", "--test-threads=1"],
                capture_output=True,
                env=env,
                timeout=180,
                check=False,
            )
            (owner / "stdout").write_bytes(result.stdout)
            (owner / "stderr").write_bytes(result.stderr)
            residue = re.search(rb"FULL_VOLUME_PARTIAL_EFFECT bytes=(\d+)", result.stderr)
            records[version] = {
                "capacity": shutil.disk_usage(mount).total,
                "filled": filled,
                "released_before_attempt": headroom,
                "ballast_errno": errno.ENOSPC,
                "code": result.returncode,
                "partial_effect_bytes": int(residue[1]) if residue else None,
                "effect_absent_after_failure": b"FULL_VOLUME_EFFECT_ABSENT" in result.stderr,
                "confirmed_after_retry": b"confirmed_effects=1" in result.stderr,
            }
            if version == "candidate" and not (
                result.returncode == 0
                and b"1 passed; 0 failed" in result.stdout
                and records[version]["confirmed_after_retry"]
                and records[version]["effect_absent_after_failure"]
            ):
                raise ValueError("candidate full-volume recovery failed")
            if (
                version == "release"
                and result.returncode
                and (residue is None or b"1 failed" not in result.stdout)
            ):
                raise ValueError("release failure did not exercise the partial effect")
        finally:
            subprocess.run(["hdiutil", "detach", mount], check=True)
    (output / "RESULTS.json").write_text(json.dumps(records, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("mode", choices=["build", "run"])
    p.add_argument("work", type=Path)
    p.add_argument("output", type=Path)
    p.add_argument("--headroom", type=int, choices=(0, 8192), default=0)
    a = p.parse_args()
    if a.mode == "build":
        build(a.work.resolve(), a.output.resolve())
    else:
        run(a.work.resolve(), a.output.resolve(), a.headroom)
