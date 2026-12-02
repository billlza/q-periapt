"""Check the scoped Keccak treatment against hash vectors and the product ML-DSA suites."""

import argparse
import hashlib
import json
import os
import runpy
import shutil
import ssl
import subprocess
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
BUILD = runpy.run_path(str(HERE / "build.py"))
PROVIDER = runpy.run_path(str(HERE / "permutation.py"))


def qualify(args):
    work = args.out.resolve()
    work.mkdir(mode=0o700)
    product = work / "product"
    BUILD["archive_source"](args.revision, product, work)
    original = work / "original.lock"
    shutil.copyfile(product / "Cargo.lock", original)
    changes = PROVIDER["install"](args.archive, work, product / "Cargo.toml")
    if changes != BUILD["info"](HERE / "permutation-inputs.json"):
        raise ValueError("unregistered crypto source")
    env = os.environ | {
        "CARGO_TARGET_DIR": str(args.cache.resolve()),
        "CARGO_BUILD_JOBS": "2",
        "RUSTFLAGS": "-Dwarnings",
    }

    def call(command, label, cwd=product):
        with (
            (work / (label + ".stdout")).open("xb") as out,
            (work / (label + ".stderr")).open("xb") as err,
        ):
            subprocess.run(
                command,
                cwd=cwd,
                env=env,
                stdout=out,
                stderr=err,
                check=True,
                timeout=2400,
            )

    cargo = ["cargo", "+1.98.1"]
    call([*cargo, "metadata", "--offline", "--format-version", "1"], "metadata")
    PROVIDER["check_lock_and_features"](
        original, product / "Cargo.lock", BUILD["info"](work / "metadata.stdout"), work
    )
    call(
        [
            *cargo,
            "test",
            "--offline",
            "--locked",
            "--release",
            "-p",
            "q-periapt-backends",
            "--lib",
            "--no-run",
            "--message-format=json",
        ],
        "library",
    )
    (exe,) = [
        Path(row["executable"])
        for l in (work / "library.stdout").read_bytes().splitlines()
        if (row := json.loads(l)).get("executable")
        and row["target"]["name"] == "q_periapt_backends"
    ]
    inventory = {
        l.removesuffix(": test")
        for l in subprocess.check_output([exe, "--list"], text=True).splitlines()
        if l.endswith(": test")
    }
    call([exe, "--test-threads=2"], "native-tests")
    text = (work / "native-tests.stdout").read_text()
    passed = {
        l[len("test ") : -len(" ... ok")].removesuffix(" - should panic")
        for l in text.splitlines()
        if l.startswith("test ") and l.endswith(" ... ok")
    }
    if passed != inventory or "0 failed; 0 ignored;" not in text:
        raise ValueError("incomplete cryptographic controls")
    for bits in (44, 65, 87):
        if not any(n.endswith(f"acvp_ml_dsa_{bits}_conformance") for n in passed):
            raise ValueError("missing ACVP parameter set")
    if not any(
        n.endswith("ml_dsa_65_byte_identical_to_independent_rustcrypto") for n in passed
    ):
        raise ValueError("missing independent ML-DSA differential")
    runner = work / "vectors"
    (runner / "src").mkdir(parents=True)
    shutil.copyfile(HERE / "shake_vectors.rs", runner / "src/main.rs")
    (runner / "Cargo.toml").write_text(
        '[package]\nname="shake-vectors"\nversion="0.0.0"\nedition="2021"\n[workspace]\n[dependencies.sha3]\nversion="=0.10.9"\nfeatures=["zeroize"]\n[patch.crates-io.sha3]\npath="../permutation-source/sha3-0.10.9"\n'
    )
    call([*cargo, "generate-lockfile", "--offline"], "vector-lock", runner)
    call([*cargo, "run", "--offline", "--locked", "--release"], "vectors", runner)
    expected = {}
    for size in (0, 1, 135, 136, 137, 167, 168, 169, 272, 336, 4096):
        data = bytes((i * 17 + 3) % 251 for i in range(size))
        for width, shake in ((128, hashlib.shake_128), (256, hashlib.shake_256)):
            for length in (0, 1, 32, 64, 135, 136, 137, 168, 169, 500):
                expected[(width, size, length)] = shake(data).hexdigest(length)
    observed = {}
    for line in (work / "vectors.stdout").read_text().splitlines():
        alg, length, out, value = line.split(",")
        key = (int(alg), int(length), int(out))
        if key in observed:
            raise ValueError("repeated SHAKE vector")
        observed[key] = value
    if observed != expected:
        raise ValueError("independent SHAKE readings disagree")
    lock = tomllib.loads((runner / "Cargo.lock").read_text())
    (current,) = [
        x for x in lock["package"] if x["name"] == "keccak" and x["version"] == "0.2.2"
    ]
    if current["checksum"] != PROVIDER["KECCAK"]:
        raise ValueError("wrong hardware provider")
    caps = subprocess.check_output(
        ["sysctl", "-n", "hw.optional.arm.FEAT_SHA3"], text=True
    ).strip()
    if caps != "1":
        raise ValueError("selected CPU does not report FEAT_SHA3")
    binary = args.cache.resolve() / "release/shake-vectors"
    asm = subprocess.check_output(["otool", "-tvV", binary])
    if not all(op in asm for op in (b"eor3", b"xar", b"bcax")):
        raise ValueError("expected SHA-3 instructions missing from vector binary")
    BUILD["emit"](
        work / "RESULTS.json",
        {
            "source": args.revision,
            "provider_sources": changes,
            "apple_feat_sha3": True,
            "shake_vectors": len(observed),
            "independent_hash_provider": "Python hashlib SHAKE128/SHAKE256",
            "hashlib_shake_module": hashlib.shake_128.__module__,
            "python_ssl_library": ssl.OPENSSL_VERSION,
            "native_tests": len(passed),
            "backend_executable_sha256": BUILD["sha"](exe),
            "vector_binary_sha256": BUILD["sha"](binary),
            "vector_output_sha256": BUILD["sha"](work / "vectors.stdout"),
            "vectors_code_sha256": BUILD["sha"](HERE / "shake_vectors.rs"),
            "native_log_sha256": BUILD["sha"](work / "native-tests.stdout"),
            "original_cargo_lock_sha256": BUILD["sha"](original),
            "research_cargo_lock_sha256": BUILD["sha"](product / "Cargo.lock"),
        },
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for arg in ("out", "cache", "archive"):
        p.add_argument(arg, type=Path)
    p.add_argument("--revision", required=True)
    qualify(p.parse_args())
