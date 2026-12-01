"""Materialize a native packaging checkout whose SDK sources match the verified 0.2.1 crates."""
import argparse
from pathlib import Path
import subprocess
import tomllib

from evidence_io import load_json_object_snapshot
import rust_sdk_profile as sdk
from rust_sdk_maintenance import GENERATED, VERSION


DETACHED = ("fuzz", "research/continuity-identity-candidate", "research/continuity-openssl-peer/native",
            "research/continuity-reference-app", "research/hqc-fips207-candidate")


def prepare(report_path, pin, target):
    record = load_json_object_snapshot(report_path, maximum=1024 * 1024, label="0.2.1 cohort")
    receipt = record.value
    sdk.require(record.file.sha256 == pin and receipt["version"] == VERSION
                and set(receipt["archives"]) == set(sdk.COHORT), "incorrect Rust maintenance cohort")
    sdk.require(not target.exists(), "maintenance checkout must be fresh")
    selected = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=sdk.ROOT, text=True).strip()
    subprocess.run(["git", "merge-base", "--is-ancestor", receipt["source_commit"], selected], cwd=sdk.ROOT, check=True)
    subprocess.run(["git", "clone", "--shared", "--no-checkout", str(sdk.ROOT), str(target)], check=True)
    subprocess.run(["git", "checkout", "--detach", selected], cwd=target, check=True)
    workspace = tomllib.loads((target / "Cargo.toml").read_text())["workspace"]
    sdk.require(workspace["package"]["version"] == VERSION, "checkout has the wrong SDK version")
    for name in sdk.COHORT:
        item = receipt["archives"][name]
        archive = sdk.snapshot(report_path.parent / "crates" / f"{name}-{VERSION}.crate")
        sdk.require(archive.sha256 == item["sha256"], "maintenance archive differs: " + name)
        payload = sdk.archive_files(archive.data, name, version=VERSION)
        source = target / "crates" / name
        sdk.require((source / "Cargo.toml").read_bytes() == payload["Cargo.toml.orig"],
                    "platform source manifest differs: " + name)
        for rel, data in payload.items():
            if rel not in GENERATED:
                sdk.require(sdk.snapshot(source / rel).data == data, "platform source differs: " + name + "/" + rel)
    for graph in [target, *(target / path for path in DETACHED)]:
        subprocess.run(["cargo", "metadata", "--format-version", "1", "--locked"], cwd=graph,
                       check=True, stdout=subprocess.DEVNULL, timeout=180)
    sdk.require(not subprocess.check_output(["git", "status", "--porcelain"], cwd=target),
                "native packaging input changed during verification")
    print(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=target, text=True).strip())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-report", type=Path, required=True)
    parser.add_argument("--rust-report-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    prepare(args.rust_report.resolve(), args.rust_report_sha256, args.output.resolve())
