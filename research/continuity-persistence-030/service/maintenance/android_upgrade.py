"""Recover the release-written phone journal using a source-qualified maintenance consumer."""

import argparse
import hashlib
import json
import runpy
import shutil
from pathlib import Path


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(args):
    work, old = args.work.resolve(), args.released_workload.resolve()
    local = json.loads((work / "proof/RESULTS.json").read_bytes())
    host_bins = {
        stage: sha(work / stage / "consumer") for stage in ("release", "candidate")
    }
    if local["product_revision"] != args.revision or local["binaries"] != host_bins:
        raise ValueError(
            "local mixed-version proof identifies a different revision or consumer"
        )
    old_binary = old / "release/android-consumer"
    original = json.loads((old / "android-binaries.json").read_bytes())["release"]
    if (
        sha(old_binary) != original
        or sha(old / "release/consumer") != host_bins["release"]
    ):
        raise ValueError("released Android or host writer changed")
    release = work / "release/android-consumer"
    with old_binary.open("rb") as src, release.open("xb") as dst:
        shutil.copyfileobj(src, dst)
    release.chmod(0o700)
    upgrade = Path(__file__).resolve().parents[2] / "upgrade"
    compiler = runpy.run_path(str(upgrade / "build_android.py"))
    candidate = compiler["build_consumer"](
        work / "product/research/continuity-identity-candidate",
        work / "candidate/android-consumer",
        args.ndk.resolve(),
        args.cache.resolve(),
        offline=True,
    )
    build_report = work / "candidate/android-consumer.build.json"
    build = json.loads(build_report.read_bytes())
    if not (
        build["isolated_cargo_target"] and build["target"] == "aarch64-linux-android"
        and build["binary_sha256"] == candidate
        and set(build["rebuilt_manifests"]) == {"q_periapt_host_store", "q_periapt_continuity_identity_candidate"}
    ):
        raise ValueError("Android compiler receipt differs from the selected consumer")
    mobile = {"release": original, "candidate": candidate}
    if candidate == original:
        raise ValueError("the two mobile versions have identical executable identities")
    with (work / "android-binaries.json").open("x") as report:
        json.dump(mobile, report, indent=2)
        report.write("\n")
    device = runpy.run_path(str(upgrade / "device.py"))
    device["qualify"](args)
    proof = args.proof / "RESULTS.json"
    evidence = json.loads(proof.read_bytes())
    if evidence["host_binaries"] != host_bins or evidence["android_binaries"] != mobile:
        raise ValueError("physical run did not use the selected programs")
    evidence["product_revision"] = args.revision
    evidence["android_build_receipt_sha256"] = sha(build_report)
    proof.write_text(json.dumps(evidence, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("work", "released_workload", "ndk", "cache", "proof"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--adb", required=True, type=Path)
    parser.add_argument("--serial", required=True)
    run(parser.parse_args())
