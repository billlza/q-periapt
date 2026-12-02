"""Cross-compile the same two archive consumers for a physical arm64 Android test."""

import argparse
import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path

TARGET = "aarch64-linux-android"


def build_consumer(package, output, ndk, cache, *, offline=False):
    package = package.resolve(strict=True)
    report = output.with_suffix(".build.json")
    if any(path.exists() or path.is_symlink() for path in (output, report)):
        raise ValueError("mobile executable already exists")
    (bins,) = (ndk / "toolchains/llvm/prebuilt").glob("*/bin")
    cc = bins / "aarch64-linux-android23-clang"
    if (
        not cc.is_file()
        or "Pkg.Revision = 29.0.14206865" not in (ndk / "source.properties").read_text()
    ):
        raise ValueError("select the recorded NDK r29")
    cache.mkdir(parents=True, exist_ok=True)
    target = Path(tempfile.mkdtemp(dir=cache.resolve(), prefix="android-consumer-"))
    env = dict(
        os.environ,
        ANDROID_NDK_HOME=str(ndk),
        CARGO_TARGET_DIR=str(target),
        CARGO_BUILD_BUILD_DIR=str(target),
        CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER=str(cc),
        CC_aarch64_linux_android=str(cc),
        CXX_aarch64_linux_android=str(bins / "aarch64-linux-android23-clang++"),
        AR_aarch64_linux_android=str(bins / "llvm-ar"),
        RANLIB_aarch64_linux_android=str(bins / "llvm-ranlib"),
    )
    run = subprocess.run(
        [
            "cargo",
            "+1.98.1",
            "test",
            "--locked",
            *(["--offline"] if offline else []),
            "--target",
            TARGET,
            "--features",
            "connection-tls,anchor-tls,control-tls",
            "--test",
            "owned_connection",
            "--no-run",
            "--message-format=json",
        ],
        cwd=package,
        env=env,
        check=True,
        stdout=subprocess.PIPE,
        timeout=1800,
    )
    records = [json.loads(line) for line in run.stdout.splitlines()]
    products = [r for r in records if r["reason"] == "compiler-artifact"]
    (consumer,) = [
        r for r in products if r.get("executable") and r["target"]["name"] == "owned_connection"
    ]
    artifact = Path(consumer["executable"]).resolve(strict=True)
    if (
        consumer["fresh"]
        or not artifact.is_relative_to(target)
        or Path(consumer["manifest_path"]).resolve() != package / "Cargo.toml"
    ):
        raise ValueError("Android consumer was not built from the selected source in its own target")
    rebuilt = {}
    for name in ("q_periapt_host_store", "q_periapt_continuity_identity_candidate"):
        (owner,) = [
            r for r in products
            if r["target"]["name"] == name and {"lib", "rlib"}.intersection(r["target"]["kind"])
        ]
        if not owner["filenames"] or owner["fresh"] or not all(
            Path(f).resolve(strict=True).is_relative_to(target) for f in owner["filenames"]
        ):
            raise ValueError(f"Android compiler reused an outside {name} artifact")
        rebuilt[name] = hashlib.sha256(Path(owner["manifest_path"]).read_bytes()).hexdigest()
    with tempfile.TemporaryDirectory(dir=output.parent) as directory:
        stripped = Path(directory) / "consumer"
        subprocess.run([bins / "llvm-strip", "--strip-debug", "-o", stripped, artifact], check=True)
        digest = hashlib.sha256(stripped.read_bytes()).hexdigest()
        info = {
            "target": TARGET,
            "isolated_cargo_target": True,
            "ndk_revision": "29.0.14206865",
            "rebuilt_manifests": rebuilt,
            "fixture_sha256": hashlib.sha256((package / "tests/owned_connection.rs").read_bytes()).hexdigest(),
            "unstripped_sha256": hashlib.sha256(artifact.read_bytes()).hexdigest(),
            "binary_sha256": digest,
        }
        observation = Path(directory) / "build.json"
        observation.write_text(json.dumps(info, sort_keys=True, indent=2) + "\n")
        os.link(stripped, output)
        try:
            os.link(observation, report)
        except OSError:
            if output.samefile(stripped):
                output.unlink()
            raise
    return digest


def build(work, ndk, cache):
    hashes = {}
    for version in ("release", "candidate"):
        owner = work / version
        hashes[version] = build_consumer(
            owner / "q-periapt-continuity-0.2.0", owner / "android-consumer", ndk, cache
        )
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
