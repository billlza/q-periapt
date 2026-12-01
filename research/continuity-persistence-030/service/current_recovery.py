"""Recover state written by the released package using the dependency-updated product."""

import argparse
import json
import os
import runpy
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
current = runpy.run_path(str(HERE / "current.py"))
assurance = runpy.run_path(str(HERE / "assurance.py"))
baseline = assurance["old"]


def qualify(work, old_work, cache, revision=None):
    work.mkdir(mode=0o700)
    pin = revision or json.loads((HERE / "dependencies/source.json").read_bytes())["revision"]
    pin = subprocess.check_output(
        ["git", "rev-parse", "--verify", pin + "^{commit}"], cwd=HERE, text=True
    ).strip()
    product = current["snapshot"](work, pin)
    engine = product / "research/continuity-identity-candidate"
    old_engine = old_work / "candidate/q-periapt-continuity-0.2.0"
    for f in ("owned_connection.rs", "owned_connection"):
        src = old_engine / "tests" / f
        target = engine / "tests" / f
        if src.is_dir():
            shutil.copytree(src, target, dirs_exist_ok=True)
        else:
            shutil.copyfile(src, target)
    release = work / "release"
    candidate = work / "candidate"
    release.mkdir()
    candidate.mkdir()
    reference = old_work / "release/consumer"
    expected = json.loads((old_work / "binaries.json").read_bytes())["release"]
    if baseline["sha"](reference) != expected:
        raise ValueError("released writer changed")
    shutil.copy2(reference, release / "consumer")
    for selector, args, dest in (
        ("owned_connection", ["--test", "owned_connection"], "consumer"),
        ("q_periapt_continuity_identity_candidate", ["--lib"], "unit"),
    ):
        argv = [
            "cargo",
            "+1.98.1",
            "test",
            "--locked",
            "--offline",
            "--features",
            "connection-tls,anchor-tls,control-tls",
            *args,
            "--no-run",
            "--message-format=json",
        ]
        with (
            (candidate / (dest + ".jsonl")).open("xb") as out,
            (candidate / (dest + ".stderr")).open("xb") as err,
        ):
            subprocess.run(
                argv,
                cwd=engine,
                env=dict(os.environ, CARGO_TARGET_DIR=str(cache)),
                check=True,
                stdout=out,
                stderr=err,
                timeout=1800,
            )
        (exe,) = [
            Path(r["executable"])
            for s in (candidate / (dest + ".jsonl")).read_bytes().splitlines()
            if (r := json.loads(s)).get("executable") and r["target"]["name"] == selector
        ]
        shutil.copy2(exe, candidate / dest)
    ids = {v: baseline["sha"](work / v / "consumer") for v in ("release", "candidate")}
    (work / "binaries.json").write_text(json.dumps(ids, indent=2) + "\n")
    assurance["run"](work, work / "proof", request_memo=False)
    path = work / "proof/RESULTS.json"
    result = json.loads(path.read_bytes())
    result["product_revision"] = pin
    path.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("work", "released_workload", "cache"):
        p.add_argument(name, type=Path)
    p.add_argument("--revision", help="test a later product commit against the same released workload")
    a = p.parse_args()
    qualify(a.work.resolve(), a.released_workload.resolve(), a.cache.resolve(), a.revision)
