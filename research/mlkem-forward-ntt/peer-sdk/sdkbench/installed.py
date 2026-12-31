#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Check one-dependency SDK installs from local .crates on Linux x86-64 GNU.

Requires cached Cargo dependencies. Non-host targets are resolution-only.
Pass --qemu qemu-x86_64 for additional same-binary functional checks.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
HOST = "x86_64-unknown-linux-gnu"
OTHER = ("x86_64-unknown-linux-musl", "x86_64-pc-windows-msvc", "aarch64-apple-darwin",
         "aarch64-unknown-linux-gnu", "aarch64-unknown-linux-musl", "wasm32-unknown-unknown")
CRATES = ["q-periapt-" + s for s in ("core", "kem", "sig", "policy", "mlkem-native-sys", "backends", "sdk")]
AVX, ONE, SPLIT = "linux-x86_64-avx2", "portable-one-shot", "linux-x86_64-split"
AWS = ("aws-lc-policy", "aws-lc-x25519")
PORTABLE = "portable-c"
NATIVE = "x86_64-avx2+portable-dispatch"
SEND = "portable-c+qp-768-one-shot"
MIX = "x86_64-avx2+qp-768-one-shot-dispatch"
# Ordinary additive feature unification must not implicitly select split.
CASES = {
    "default": ([], PORTABLE),
    "no-default": ([], PORTABLE),
    "one-shot": ([ONE], SEND),
    "avx2": ([AVX], NATIVE),
    "unified": ([AVX, ONE], NATIVE),
    "split": ([SPLIT], MIX),
    "both": ([SPLIT, *AWS], MIX),
}


def run(cwd, *args):
    return subprocess.check_output(args, cwd=cwd, text=True)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def package(root, work):
    commit = run(root, "git", "rev-parse", "HEAD").strip()
    out = work / "dist"
    run(root, "cargo", "package", "--offline", "--locked", "--registry", "crates-io",
        "--no-verify", "--target-dir", out, *[a for name in CRATES for a in ("-p", name)])
    patches = {}
    for name in CRATES:
        (archive,) = (out / "package").glob(name + "-[0-9]*.crate")
        folder = archive.stem
        with tarfile.open(archive) as tf:
            for item in tf:
                path = Path(item.name)
                require(item.isfile() and path.parts[0] == folder and ".." not in path.parts,
                        f"unexpected package entry {path}")
                dest = work / path
                dest.parent.mkdir(exist_ok=True, parents=True)
                with dest.open("xb") as f:
                    shutil.copyfileobj(tf.extractfile(item), f)
        info = json.loads((work / folder / ".cargo_vcs_info.json").read_bytes())
        require(info["git"] == {"sha1": commit} and info["path_in_vcs"] == f"crates/{name}",
                f"wrong package source for {name}")
        patches[name] = folder
    fixture = json.loads(run(root, "git", "show", commit + ":bindings/signed-policy-vectors.json"))
    src = work / "src"
    src.mkdir()
    shutil.copyfile(HERE / "installed.rs.in", src / "main.rs")
    (src / "policy.toml").write_text(fixture["policy_toml"])
    (src / "signature.bin").write_bytes(bytes.fromhex(fixture["signature"]))
    (src / "root.bin").write_bytes(bytes.fromhex(fixture["verification_key"]))
    shutil.copyfile(root / "Cargo.lock", work / "workspace.lock")
    print(json.dumps({"commit": commit, "packages": patches, "cc": os.environ.get("CC", "cc"),
                      "rustc": run(work, "rustc", "--version").strip()}), flush=True)
    return patches


def external_ids(directory):
    metadata = json.loads(run(directory, "cargo", "metadata", "--offline", "--locked",
                              "--all-features", "--format-version=1"))
    return {p["id"] for p in metadata["packages"] if p["source"] is not None}


def configure(work, patches, case):
    # Each standalone manifest starts with the full workspace pins. Cargo
    # prunes optional dependencies when producing a narrower consumer lock.
    shutil.copyfile(work / "workspace.lock", work / "Cargo.lock")
    features, _ = CASES[case]
    version = patches["q-periapt-sdk"].removeprefix("q-periapt-sdk-")
    dependency = f'{{ version = "={version}", features = {json.dumps(features)}'
    if case == "no-default":
        dependency += ", default-features = false"
    patch = "".join(f'{name} = {{ path = "{folder}" }}\n' for name, folder in patches.items())
    (work / "Cargo.toml").write_text(f"""[package]
name = "installed-sdk"
version = "0.0.0"
edition = "2021"
publish = false

[profile.release]
lto = "thin"
codegen-units = 1
overflow-checks = true

[dependencies]
q-periapt-sdk = {dependency} }}

[patch.crates-io]
{patch}""")


def app_profile(work, patches):
    # Consumer-only dry run. Cargo features are additive. Use an optional
    # dependency under the exact target triple, not a global SDK default.
    configure(work, patches, "no-default")
    with (work / "Cargo.toml").open("a") as manifest:
        manifest.write(f"""
[features]
default = ["dep:profile"]
avx2 = ["q-periapt-sdk/{AVX}"]
one-shot = ["q-periapt-sdk/{ONE}"]

[target.{HOST}.dependencies]
profile = {{ path = "profile", optional = true }}
""")
    folder = work / "profile"
    folder.mkdir()
    (folder / "lib.rs").touch()
    version = patches["q-periapt-sdk"].removeprefix("q-periapt-sdk-")
    (folder / "Cargo.toml").write_text(f"""[package]
name = "profile"
version = "0.0.0"
edition = "2021"
publish = false

[lib]
path = "lib.rs"

[dependencies]
q-periapt-sdk = {{ version = "={version}", default-features = false, features = {json.dumps(CASES["both"][0])} }}
""")


def graph(work, patches, target, *args):
    tree = run(work, "cargo", "tree", "--offline", "--target", target, "-e", "normal",
               "--prefix", "none", "--no-dedupe", "--format", "{p}|{f}", *args)
    lines = {s for s in tree.splitlines() if not s.startswith(("installed-sdk ", "profile "))}
    local = {p.split("|")[0] for p in lines if p.startswith("q-periapt-")}
    expected = {f"{name} v{folder.removeprefix(name + '-')} ({work / folder})"
                for name, folder in patches.items()}
    require(local == expected, f"{target} {args} unexpected source: {local ^ expected}")
    return lines


def build(work, case, provider, qemu, small=None):
    if small is not None:
        os.environ["AWS_LC_SYS_SMALL"] = str(small)
    cargo = run(work, "cargo", "build", "--release", "--offline", "--locked", "--quiet",
                "--message-format=json-render-diagnostics")
    messages = [json.loads(m) for m in cargo.splitlines()]
    ids = [v for m in messages for k, v in m.get("env", []) if k == "QPN_MLKEM_IMPLEMENTATION_ID"]
    require(ids == ["mlkem-native-2.1.0/" + provider], f"unexpected provider for {case}: {ids}")
    if small is not None:
        (out,) = [Path(m["out_dir"]) for m in messages if "out_dir" in m and "aws-lc-sys" in m["package_id"]]
        log = (out.parent / "output").read_text()
        require(("Size-optimized AWS-LC build enabled" in log) == bool(small),
                f"AWS_LC_SYS_SMALL={small} was not applied")
    exe = work / "target/release/installed-sdk"
    stripped = work / (case + "-stripped")
    run(work, "strip", "-o", stripped, exe)
    require(run(work, stripped) == "installed-sdk-pass\n", f"failed native run of {case}")
    models = ("Nehalem", "Haswell-v4,-bmi2", "Haswell-v4") if qemu else ()
    for cpu in models:
        require(run(work, qemu, "-cpu", cpu, stripped) == "installed-sdk-pass\n",
                f"failed {case} on {cpu}")
    print(json.dumps({"case": case, "build_id": ids[0], "bytes": exe.stat().st_size,
                      "stripped": stripped.stat().st_size, "qemu": models, "AWS_LC_SYS_SMALL": small,
                      "sha256": hashlib.sha256(stripped.read_bytes()).hexdigest()}), flush=True)


def check(work, patches, qemu, pins):
    baseline, refs = {}, {}
    for case, (_, provider) in CASES.items():
        configure(work, patches, case)
        refs[case] = graph(work, patches, HOST)
        require(external_ids(work) <= pins, f"external dependency drift for {case}")
        aws = {p.split()[0] for p in refs[case] if p.startswith("aws-lc-")}
        require(aws == ({"aws-lc-rs", "aws-lc-sys"} if case == "both" else set()),
                f"unexpected AWS-LC graph for {case}")
        if case == "default":
            baseline = {t: graph(work, patches, t) for t in OTHER}
            require(not any(line.startswith("aws-lc-") for rows in baseline.values() for line in rows),
                    "default unexpectedly enables AWS-LC on another target")
        if case != "both":
            build(work, case, provider, qemu)
    require(refs["default"] == refs["no-default"], "current default dependency graph changed")

    # Compare the external application's effective package and feature sets
    # with direct installs. Explicit route choices require declining defaults.
    app_profile(work, patches)
    for target in OTHER:
        require(graph(work, patches, target) == baseline[target], f"default leaked onto {target}")
    for route in ("avx2", "one-shot"):
        explicit = ("--features", route)
        require(graph(work, patches, HOST, *explicit) == refs["both"], "unexpected feature merge")
        require(graph(work, patches, HOST, "--no-default-features", *explicit) == refs[route],
                f"explicit {route} unavailable after opt-out")
    require(graph(work, patches, HOST, "--no-default-features") == refs["no-default"], "opt-out leaked")
    require(graph(work, patches, HOST) == refs["both"], "GNU application default differs from direct install")
    print(json.dumps({"resolution_only": {"unchanged_targets": OTHER, "opt_out": "portable",
                                         "explicit_after_opt_out": ["avx2", "one-shot"],
                                         "additive_without_opt_out": "split+both"}}), flush=True)
    require(external_ids(work) <= pins, "application dependency drift")
    for small in (0, 1):
        build(work, f"app-split-both-{small}", MIX, qemu, small)


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--root", type=Path, default=Path.cwd())
    p.add_argument("--qemu", help="absolute path or command name for qemu-x86_64")
    a = p.parse_args()
    root = a.root.resolve()
    require("host: " + HOST in run(root, "rustc", "-vV").splitlines(), f"requires {HOST}")
    with tempfile.TemporaryDirectory(prefix="installed-sdk-") as tmp:
        work = Path(tmp).resolve()
        require(not work.is_relative_to(root), "consumer must be outside checkout")
        os.environ["CARGO_TARGET_DIR"] = str(work / "target")
        check(work, package(root, work), a.qemu, external_ids(root))


if __name__ == "__main__":
    main()
