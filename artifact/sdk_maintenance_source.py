"""Materialize a native packaging checkout whose SDK sources match the verified 0.2.1 crates."""
import argparse
import hashlib
import os
from pathlib import Path
import subprocess
import tomllib

from evidence_io import load_json_object_snapshot
import rust_sdk_profile as sdk
from rust_sdk_maintenance import GENERATED, VERSION, external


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
    root = target / "Cargo.toml"
    before = root.read_text()
    version_field = f'\nversion = "{sdk.VERSION}"'
    sdk.require(before.count(version_field) == 1, "workspace version field differs")
    root.write_text(before.replace(version_field, f'\nversion = "{VERSION}"'))
    members = tomllib.loads(before)["workspace"]["members"]
    for member in [*members, "research/continuity-identity-candidate"]:
        manifest = target / member / "Cargo.toml"
        lines = manifest.read_text().splitlines(keepends=True)
        # The standalone Continuity engine retains its original semantic version.
        # Only edges to packages in the coordinated workspace are updated.
        lines = [line.replace(f'"={sdk.VERSION}"', f'"={VERSION}"') if line.startswith("q-periapt")
                 and 'package = "q-periapt-continuity"' not in line else line for line in lines]
        manifest.write_text("".join(lines))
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
    lock = target / "Cargo.lock"
    accepted = external(lock.read_bytes())
    subprocess.run(["cargo", "metadata", "--format-version", "1", "--offline"], cwd=target,
                   check=True, stdout=subprocess.DEVNULL, timeout=180)
    sdk.require(external(lock.read_bytes()) == accepted, "native dependency graph drift")
    for path in (target / "bindings/android/smoke/sdk/dev/qperiapt/androidsmoke/QPeriaptSDKWorkload.java",
                 target / "bindings/android/smoke/sdk-minimal/dev/qperiapt/androidsmoke/QPeriaptSmokeActivity.java"):
        text = path.read_text()
        expected = '"' + sdk.VERSION + '".equals('
        sdk.require(text.count(expected) == 1, "Android native version assertion differs")
        path.write_text(text.replace(expected, '"' + VERSION + '".equals('))
    subprocess.run(["git", "add", "-u"], cwd=target, check=True)
    subprocess.run(["git", "commit", "-m", "Select verified 0.2.1 SDK sources for platform packaging"], cwd=target,
                   env=os.environ, check=True)
    print(subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=target, text=True).strip())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rust-report", type=Path, required=True)
    parser.add_argument("--rust-report-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    prepare(args.rust_report.resolve(), args.rust_report_sha256, args.output.resolve())
