"""Cross-compile the same two archive consumers for a physical arm64 Android test."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess

TARGET = "aarch64-linux-android"


def build(work, ndk, cache):
    (bins,) = (ndk / "toolchains/llvm/prebuilt").glob("*/bin")
    cc = bins / "aarch64-linux-android23-clang"
    if not cc.is_file() or "Pkg.Revision = 29.0.14206865" not in (ndk / "source.properties").read_text():
        raise ValueError("select the recorded NDK r29")
    env = dict(
        os.environ,
        ANDROID_NDK_HOME=str(ndk),
        CARGO_TARGET_DIR=str(cache),
        CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=str(cc),
        CC_aarch64_linux_android=str(cc),
        CXX_aarch64_linux_android=str(bins / "aarch64-linux-android23-clang++"),
        AR_aarch64_linux_android=str(bins / "llvm-ar"),
        RANLIB_aarch64_linux_android=str(bins / "llvm-ranlib"),
    )
    hashes = {}
    for version in ("release", "candidate"):
        owner = work / version
        run = subprocess.run(
            [
                "cargo",
                "+1.98.1",
                "test",
                "--locked",
                "--target",
                TARGET,
                "--features",
                "connection-tls,anchor-tls,control-tls",
                "--test",
                "owned_connection",
                "--no-run",
                "--message-format=json",
            ],
            cwd=owner / "q-periapt-continuity-0.2.0",
            env=env,
            check=True,
            stdout=subprocess.PIPE,
            timeout=1800,
        )
        (artifact,) = [
            Path(r["executable"])
            for l in run.stdout.splitlines()
            if (r := json.loads(l)).get("executable") and r["target"]["name"] == "owned_connection"
        ]
        output = owner / "android-consumer"
        if output.exists():
            raise ValueError("mobile executable already exists")
        subprocess.run([bins / "llvm-strip", "--strip-debug", "-o", output, artifact], check=True)
        hashes[version] = hashlib.sha256(output.read_bytes()).hexdigest()
    if len(set(hashes.values())) != 2:
        raise ValueError("identical Android executables")
    with (work / "android-binaries.json").open("x") as f:
        json.dump(hashes, f, indent=2, sort_keys=True)
        f.write("\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for field in ("work", "ndk", "cache"):
        p.add_argument(field, type=Path)
    opts = p.parse_args()
    build(opts.work.resolve(), opts.ndk.resolve(), opts.cache.resolve())
