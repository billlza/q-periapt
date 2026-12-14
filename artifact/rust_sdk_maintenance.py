"""Build the twelve 0.2.1 Rust candidates from a verified maintenance source cohort."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib

import rust_sdk_profile as sdk
from crates_io_registry_metadata import registry_metadata
from evidence_io import load_json_object_snapshot, parse_strict_json_bytes
from installed_rust_graph import verify_resolution

VERSION = "0.2.1"
GENERATED = {"Cargo.toml", "Cargo.toml.orig", "Cargo.lock", ".cargo_vcs_info.json"}


def write_files(directory, files):
    for relative, content in files.items():
        dest = directory / relative
        dest.parent.mkdir(parents=True, exist_ok=True)
        with dest.open("xb") as stream:
            stream.write(content)


def external(lock):
    return {(p["name"], p["version"], p["source"], p["checksum"])
            for p in tomllib.loads(lock.decode())["package"] if "source" in p}


def exercise_cli(cli, work):
    lock = work / "sample.lock"
    report = work / "sample.json"
    lock.write_text('version=4\n[[package]]\nname="sample"\nversion="1.0.0"\n'
                    'source="registry+https://github.com/rust-lang/crates.io-index"\n')
    subprocess.run([cli, "sbom", "--lock", lock, "--out", report], check=True, capture_output=True, timeout=30)
    saved = report.read_bytes()
    sdk.require([c["purl"] for c in parse_strict_json_bytes(saved, label="installed SBOM")["components"]] == ["pkg:cargo/sample@1.0.0"],
                "installed CLI lost a package")
    lock.write_text('version=4\n[[package]]\nname="unterminated\n')
    failure = subprocess.run([cli, "sbom", "--lock", lock, "--out", report], capture_output=True, timeout=30)
    sdk.require(failure.returncode == 1 and failure.stderr and not failure.stdout and report.read_bytes() == saved,
                "installed CLI failed to preserve a previous SBOM")
    absent = work / "absent.rs"
    text = subprocess.run([cli, "scan", absent], capture_output=True, timeout=30)
    structured = subprocess.run([cli, "scan", absent, "--json"], capture_output=True, timeout=30)
    sdk.require(text.returncode == structured.returncode == 1 and b"scan incomplete" in text.stderr
                and b"no legacy" not in text.stdout and parse_strict_json_bytes(structured.stdout, label="installed scan")["complete"] is False,
                "installed scan reports disagree on incomplete input")


def build(source_report, pin, out):
    record = load_json_object_snapshot(source_report, maximum=4 * 1024 * 1024, label="Rust cohort report")
    receipt = record.value
    sdk.require(record.file.sha256 == pin and receipt["version"] == sdk.VERSION
                and receipt["profile"] == sdk.PROFILE and receipt["git_dirty"] is False
                and receipt["sources_unchanged"] is True and receipt["diagnostic_only"] is False
                and receipt["source_inputs"] == sdk.source_identity()
                and set(receipt["crates"]) == set(sdk.COHORT), "qualified maintenance source differs")
    for audit in [*receipt["dependency_audits"].values(), receipt["consumer"]["audit"]]:
        sdk.require(audit["vulnerabilities"] == audit["warnings"] == 0, "source dependency audit incomplete")
    out.mkdir(parents=True, exist_ok=False)
    archives = out / "crates"
    archives.mkdir()
    lock = sdk.snapshot(sdk.ROOT / "Cargo.lock").data
    approved = external(lock)
    env = dict(os.environ, CARGO_TERM_COLOR="never", CARGO_TARGET_DIR=str(out / "build"),
               CARGO_NET_OFFLINE="true", RUSTFLAGS="-D warnings")
    qualified = {}
    with tempfile.TemporaryDirectory(prefix="qperiapt-sdk-maintenance-") as temp:
        work = Path(temp).resolve(strict=True)
        source = work / "source"
        source.mkdir()
        root_manifest = (sdk.ROOT / "Cargo.toml").read_text()
        inherited = root_manifest[root_manifest.index("[workspace.package]"):]
        inherited = inherited.replace(f'version = "{sdk.VERSION}"', f'version = "{VERSION}"', 1)
        (source / "Cargo.toml").write_text('[workspace]\nresolver="2"\nmembers=["crates/*"]\n' + inherited)
        for name in sdk.COHORT:
            original = receipt["crates"][name]
            artifact = sdk.snapshot(source_report.parent / "crates" / f"{name}-{sdk.VERSION}.crate")
            sdk.require(artifact.sha256 == original["sha256"], f"source archive changed: {name}")
            files = sdk.archive_files(artifact.data, name)
            sdk.require(set(files) == set(original["files"]), f"source member set differs: {name}")
            material = {p:b for p,b in files.items() if p not in GENERATED}
            qualified[name] = material
            manifest = files["Cargo.toml.orig"].decode().replace(f'"={sdk.VERSION}"', f'"={VERSION}"')
            write_files(source / "crates" / name, {**material, "Cargo.toml": manifest.encode()})
        (source / "Cargo.lock").write_bytes(lock)
        sdk.command(["cargo", "metadata", "--format-version", "1", "--offline"], out / "resolve", source, environment=env)
        sdk.require(external((source / "Cargo.lock").read_bytes()) <= approved, "unqualified dependency in source")
        sdk.command(["cargo", "package", "--workspace", "--locked", "--offline", "--registry", "crates-io"],
                    out / "package", source, environment=env)

        installed = work / "installed"
        installed.mkdir()
        patches, identities = [], {}
        for name in sdk.COHORT:
            filename = f"{name}-{VERSION}.crate"
            path = out / "build/package" / filename
            item = sdk.snapshot(path)
            contents = sdk.archive_files(item.data, name, version=VERSION)
            sdk.require({p:b for p,b in contents.items() if p not in GENERATED} == qualified[name],
                        f"packaged source or inventory changed: {name}")
            sdk.validate_readme_links(contents["README.md"], set(contents))
            meta = registry_metadata(item.data)
            sdk.require((meta["name"], meta["vers"]) == (name, VERSION), f"wrong crate identity: {name}")
            sdk.require(all(d["version_req"] == f"={VERSION}" for d in meta["deps"] if d["name"] in sdk.COHORT),
                        f"uncoordinated dependency in {name}")
            # The packaged lock includes the other not-yet-published cohort
            # crates as registry entries. Their exact archive hashes are checked below.
            for dep, ver, origin, checksum in external(contents["Cargo.lock"]):
                if dep in sdk.COHORT:
                    sdk.require(ver == VERSION and origin == "registry+https://github.com/rust-lang/crates.io-index"
                                and checksum == sdk.snapshot(out / "build/package" / f"{dep}-{VERSION}.crate").sha256,
                                f"cohort lock digest differs: {dep}")
                else:
                    sdk.require((dep, ver, origin, checksum) in approved, f"unqualified external dependency: {dep}")
            write_files(installed / name, contents)
            sdk.copy(path, archives / filename)
            identities[name] = {"file": filename, "sha256": item.sha256, "bytes": item.size}
            patches.append(f'{name} = {{ path = "{name}" }}')
        (installed / "Cargo.toml").write_text('[workspace]\nresolver="3"\nmembers=' +
            json.dumps(list(sdk.COHORT)) + '\n[patch.crates-io]\n' + '\n'.join(patches) + '\n')
        (installed / "Cargo.lock").write_bytes((source / "Cargo.lock").read_bytes())
        sdk.command(["cargo", "build", "--offline", "--release", "-p", "q-periapt-cli"],
                    out / "installed-cli", installed, environment=env)
        cli = out / "build/release" / ("qperiapt.exe" if os.name == "nt" else "qperiapt")
        sdk.require(sdk.command([str(cli), "--version"], out / "cli-version", installed, environment=env)
                    .decode().strip() == "qperiapt " + VERSION, "installed CLI reports wrong version")
        exercise_cli(cli, work)
        consumer = work / "consumer"
        consumer.mkdir()
        sdk.prepare_consumer_fixture(consumer)
        manifest = consumer / "Cargo.toml"
        manifest.write_text(manifest.read_text().replace(f'"={sdk.VERSION}"', f'"={VERSION}"') +
            '\n[patch.crates-io]\n' + '\n'.join(f'{n} = {{ path = "packages/{n}-{VERSION}" }}'
                                                  for n in sdk.CONSUMER_CRATES) + '\n')
        for name in sdk.CONSUMER_CRATES:
            shutil.copytree(installed / name, consumer / "packages" / f"{name}-{VERSION}")
        (consumer / "Cargo.lock").write_bytes(lock)
        stdout = sdk.command(["cargo", "test", "--offline"], out / "consumer-test", consumer, environment=env)
        sdk.verify_consumer_tests(stdout)
        metadata = parse_strict_json_bytes(sdk.command(["cargo", "metadata", "--locked", "--offline", "--format-version", "1"],
                                          out / "consumer-metadata", consumer, environment=env), label="installed Cargo metadata")
        resolution = verify_resolution(metadata, consumer, (consumer / "Cargo.lock").read_bytes(), lock,
                                      consumer_name=sdk.CONSUMER_NAME,
                                      versions={n:VERSION for n in sdk.CONSUMER_CRATES})
        sdk.command(["cargo", "clippy", "--locked", "--offline", "--all-targets", "--", "-D", "warnings"],
                    out / "consumer-clippy", consumer, environment=env)
    sdk.write_json(out / "REPORT.json", {"version": VERSION, "source_commit":receipt["base_commit"],
        "input_report_sha256":pin, "archives":identities, "consumer_tests":len(sdk.CONSUMER_TESTS),
        "external_consumer_packages":resolution["external_packages"],
        "cli_sha256":hashlib.sha256(cli.read_bytes()).hexdigest(), "installed_cli_reports":"passed",
        "publication_performed":False})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-report", type=Path, required=True)
    parser.add_argument("--source-report-sha256", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    build(args.source_report.resolve(), args.source_report_sha256, args.output.resolve())
