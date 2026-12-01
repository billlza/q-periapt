"""Build the published writer and a pinned reader for real volume or iPad recovery."""

import argparse
import json
import os
import runpy
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
upgrade = runpy.run_path(str(HERE.parent / "upgrade/run.py"))
current = runpy.run_path(str(HERE / "current.py"))
disk = runpy.run_path(str(HERE.parent / "disk/run.py"))


def build(assets, work, cache, mode, revision):
    work.mkdir(mode=0o700)
    release = work / "release"
    release.mkdir()
    original = upgrade["first_use"]["continuity_source"](release, assets)
    for name in ("consumer.patch", "remote-genesis.patch"):
        upgrade["overlay"](original, HERE.parent / "upgrade" / name)
    shutil.copyfile(
        HERE.parent / "upgrade/remote_genesis.rs", original / "tests/owned_connection/remote_genesis.rs"
    )
    candidate = work / "candidate"
    product = current["snapshot"](candidate, revision) / "research/continuity-identity-candidate"
    shutil.copytree(
        original / "tests/owned_connection", product / "tests/owned_connection", dirs_exist_ok=True
    )
    shutil.copyfile(original / "tests/owned_connection.rs", product / "tests/owned_connection.rs")
    upgrade["overlay"](product, HERE.parent / "upgrade/application.patch")

    identities = {}
    for variant, package, out in (("release", original, release), ("candidate", product, candidate)):
        env = dict(os.environ, CARGO_TARGET_DIR=str(cache))
        command = ["cargo", "+1.98.1", "test", "--locked", "--offline"]
        if mode == "ipad":
            with (package / "tests/owned_connection.rs").open("a") as src:
                src.write('\n#[path = "owned_connection/ipad_fixture.rs"]\nmod ipad_fixture;\n')
            shutil.copyfile(HERE / "ipad_fixture.rs", package / "tests/owned_connection/ipad_fixture.rs")
            command.extend(["--target", "aarch64-apple-ios"])
            env["IPHONEOS_DEPLOYMENT_TARGET"] = "16.0"
        else:
            disk["attach_effect_volume"](package, variant)
        command.extend(
            [
                "--features",
                "connection-tls,anchor-tls,control-tls",
                "--test",
                "owned_connection",
                "--no-run",
                "--message-format=json",
            ]
        )
        events = out / "build.jsonl"
        with events.open("xb") as stdout, (out / "build.stderr").open("xb") as stderr:
            subprocess.run(
                command, cwd=package, env=env, stdout=stdout, stderr=stderr, check=True, timeout=1800
            )
        (exe,) = [
            row["executable"]
            for line in events.read_bytes().splitlines()
            if (row := json.loads(line)).get("executable") and row["target"]["name"] == "owned_connection"
        ]
        if mode == "ipad":
            binary = out / "ServiceRecovery"
            subprocess.run(["xcrun", "strip", "-S", "-o", binary, exe], check=True)
        else:
            binary = out / "consumer"
            shutil.copy2(exe, binary)
        identities[variant] = upgrade["sha"](binary)
    (work / "BUILD.json").write_text(
        json.dumps({"mode": mode, "candidate_revision": revision, "sha256": identities}, indent=2) + "\n"
    )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=["ipad", "disk"])
    for arg in ("assets", "work", "cache"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("revision", help="immutable candidate commit")
    args = parser.parse_args()
    commit = subprocess.check_output(
        ["git", "rev-parse", "--verify", args.revision + "^{commit}"], cwd=HERE, text=True
    ).strip()
    build(args.assets.resolve(), args.work.resolve(), args.cache.resolve(), args.mode, commit)
