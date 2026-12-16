"""Paired compiler-only experiment. No database, query or publication step."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time

import codeql_rust_profile as profile


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode()).hexdigest()


def tool(name):
    binary = shutil.which(name)
    if not binary:
        raise RuntimeError(f"missing {name}")
    return str(Path(binary).absolute())


def inventory(data):
    units = []
    for line in data.splitlines():
        item = json.loads(line)
        if item["reason"] == "compiler-artifact":
            p = item["profile"]
            units.append([item["package_id"], item["target"], item["features"],
                          p["test"], p["debug_assertions"], p["overflow_checks"], p["opt_level"]])
    if not units:
        raise ValueError("empty compiler inventory")
    return sorted(units, key=lambda unit: json.dumps(unit, sort_keys=True))


def main():
    root = profile.ROOT
    temp = Path(os.environ["RUNNER_TEMP"]).resolve(strict=True)
    output = temp / "preflight-results"
    output.mkdir()
    name = os.environ["RUST_PROFILE"]
    if name not in {"windows", "wasm"}:
        raise ValueError(name)
    target = profile.TARGETS[name]
    version = profile.COMPILER
    env = dict(os.environ, CARGO_HOME=str(temp / "preflight-cargo"), RUSTFLAGS="-D warnings",
               RUSTUP_TOOLCHAIN=version, RUSTUP_AUTO_INSTALL="0")
    flags = {"CARGO_INCREMENTAL": "0", "CARGO_PROFILE_DEV_DEBUG": "0"}
    if name == "windows":
        flags["CARGO_PROFILE_TEST_DEBUG"] = "0"
        cc = tool("x86_64-w64-mingw32-gcc-posix")
        env.update(CC_x86_64_pc_windows_gnu=cc, AR_x86_64_pc_windows_gnu=tool("x86_64-w64-mingw32-ar"),
                   CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=cc)
    else:
        env["CC_wasm32_unknown_unknown"] = tool("clang")
    for key in (*flags, "CARGO_PROFILE_TEST_DEBUG"):
        env.pop(key, None)
    git_sha = os.environ["GITHUB_SHA"]
    profile.quality.require_clean_checkout(git_sha)
    source = {p: profile.sdk.snapshot(root / p, maximum=5 * 1024**2).sha256
              for p in sorted(profile.quality.tracked_rust_paths())}
    lockfiles = profile.tracked_lockfiles(root)
    commands = profile.compiler_commands(root, name)
    metadata = dict(commit=git_sha, target=target, compiler=subprocess.check_output(
        ["rustc", "+" + version, "-vV"], env=env, text=True),
        cpu=subprocess.check_output(["lscpu"], text=True), flags=flags, source=digest(source),
        locks={p: profile.sdk.snapshot(root / p).sha256 for p in lockfiles})
    profile.sdk.write_json(output / "inputs.json", metadata)
    for lock in lockfiles:
        subprocess.run(["cargo", "+" + version, "fetch", "--manifest-path",
                        str((root / lock).with_name("Cargo.toml")), "--locked"], env=env, check=True)
    env["CARGO_NET_OFFLINE"] = "true"
    baseline = None
    for index, arm in enumerate("ABBA"):
        with tempfile.TemporaryDirectory(dir=temp) as tmp:
            work = Path(tmp)
            settings = dict(env, CARGO_TARGET_DIR=str(work / "compile"))
            if arm == "B":
                settings.update(flags)
            run = profile.ProfileRun(root, work, Path("/unused"), settings)
            label = str(index) + arm
            units, sources, timings = {}, {}, {}
            start = time.monotonic()
            try:
                with profile.prepared_consumers(run, name):
                    timings["host"] = time.monotonic() - start
                    for task, cwd, opts in commands:
                        argv = ["cargo", "+" + version, *opts, "--target", target, "--locked",
                                "--offline", "--message-format=json-render-diagnostics"]
                        t = time.monotonic()
                        data = run.command("compile-" + task, argv, cwd=cwd)
                        sources[task] = profile.collect_compiled_sources(root, cwd, data, source)
                        timings[task] = time.monotonic() - t
                        units[task] = inventory(data)
            finally:
                shutil.copytree(run.evidence, output / label)
                for log in (work / "consumers").glob("*.stderr"):
                    shutil.copy2(log, output / label / log.name)
            profile.quality.require_clean_checkout(git_sha)
            checks = {"units": digest(units), "sources": digest(sources)}
            sizes = {d.name: sum(f.stat().st_size for f in d.rglob("*") if f.is_file())
                     for d in [work / "consumers/build", work / "compile"]}
            row = dict(label=label, seconds=timings, total=sum(timings.values()), bytes=sizes,
                       counts={k: len(v) for k, v in sources.items()}, **checks)
            profile.sdk.write_json(output / (label + ".json"), row)
            profile.sdk.write_json(output / label / "sources.json", sources)
            print("Paired preflight", json.dumps(row, sort_keys=True), flush=True)
            if baseline is None:
                baseline = checks
            if checks != baseline or not all(sizes.values()):
                raise ValueError("cross-target compiler units, depfiles or outputs differ")


if __name__ == "__main__":
    main()
