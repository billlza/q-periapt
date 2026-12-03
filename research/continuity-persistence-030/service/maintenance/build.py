"""Build the unchanged public service workloads against the maintenance or research engine."""

import argparse
import hashlib
import json
import os
import runpy
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICE = HERE.parent
ROOT = SERVICE.parents[2]
ENGINE = "q-periapt-continuity"
VERSION = "0.2.1"
STORAGE = "crates/q-periapt-host-store/src/filesystem/media/drains.rs"
BASE_STORAGE = "70253061bc6c45f9265902f5bf441c6351f0f363872590848c992341afd7abe0"
RESEARCH_STORAGE = "8b48b88b2b4c58740730a7679f7426d051e58e205a47ff5c50715e33637476c4"
PATCH_SHA256 = "979a72d86d4eb554dff7c2cb20d046cb4dc779e9cb94ff8c885252f3dd21faf2"
NAMES = ("journal_lifecycle", "concurrent_service", "shared_service")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def info(path):
    return json.loads(path.read_bytes())


def fresh_target(parent, label):
    parent.mkdir(parents=True, exist_ok=True)
    return Path(tempfile.mkdtemp(dir=parent.resolve(), prefix=label + "-"))


def emit(path, value):
    with path.open("x") as target:
        json.dump(value, target, indent=2, sort_keys=True)
        target.write("\n")


def replace(path, old, new):
    source = path.read_text()
    require(source.count(old) == 1, f"unexpected observer input in {path.name}")
    path.write_text(source.replace(old, new))


def prepare_observer(source, dest):
    inputs = info(HERE / "observer-inputs.json")
    frozen = info(SERVICE / "dependencies/coalescing-sources.json")["merged"][
        "observers"
    ]
    require(
        all(inputs.get(k) == v for k, v in frozen.items()),
        "registered workload differs",
    )
    for name, digest in inputs.items():
        src = source / name
        require(sha(src) == digest, "changed workload file " + name)
        path = dest / name
        path.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, path)
    for name in ("concurrent_service", "shared_service"):
        path = dest / "tests" / (name + ".rs")
        replace(
            path,
            "let io = q_periapt_host_store::filesystem::research_io_counts();",
            "let io = q_periapt_host_store::filesystem::research_io_counts();\n        let media_before = q_periapt_host_store::filesystem::service_media_counts();",
        )
        replace(
            path,
            "let after = q_periapt_host_store::filesystem::research_io_counts();",
            "let after = q_periapt_host_store::filesystem::research_io_counts();\n        let media_after = q_periapt_host_store::filesystem::service_media_counts();",
        )
        replace(
            path,
            "            before,\n            end,",
            "            before,\n            end,\n            media_after.iter().zip(media_before).map(|(a,b)| a-b).collect::<Vec<_>>(),",
        )
        replace(
            path,
            "let (elapsed, io, before, after) = timed?;",
            "let (elapsed, io, before, after, media) = timed?;",
        )
        replace(path, '"backend_io":io,', '"backend_io":io,"media_io":media,')
    manifest = dest / "Cargo.toml"
    manifest.write_text(
        manifest.read_text().replace('version="=0.2.0"', 'version="=0.2.1"')
    )


def archive_source(revision, product, work):
    required = [
        "Cargo.toml",
        "Cargo.lock",
        "crates",
        "research/continuity-identity-candidate",
        "ctstats",
        "models",
        "services",
    ]
    with (work / "source.tar").open("xb") as output:
        subprocess.run(
            ["git", "archive", revision, *required], check=True, cwd=ROOT, stdout=output
        )
    with tarfile.open(work / "source.tar") as source:
        source.extractall(product, filter="data")


def installed_source(args, product):
    sdk, engine = info(args.sdk_report), info(args.engine_report)
    require(
        sha(args.sdk_report) == args.sdk_sha
        and sha(args.engine_report) == args.engine_sha,
        "installed report pin differs",
    )
    require(
        sdk["base_commit"] == args.revision
        and sdk["version"] == VERSION
        and sdk["profile"] == "sdk-021"
        and sdk["git_dirty"] is False
        and sdk["diagnostic_only"] is False
        and sdk["sources_unchanged"] is True
        and engine["completed"] is True
        and engine["source_commit"] == args.revision,
        "installed packages have a different source or qualification status",
    )
    pins = {}
    for name, record in [*sdk["crates"].items(), (ENGINE, engine["archive"])]:
        filename = f"{name}-{VERSION}.crate"
        require(record["file"] == filename, "wrong archive name")
        path = (
            args.engine_report.parent
            if name == ENGINE
            else args.sdk_report.parent / "crates"
        ) / filename
        require(sha(path) == record["sha256"], "archive differs: " + name)
        pins[name] = sha(path)
        prefix = filename.removesuffix(".crate") + "/"
        directory = product / (
            "research/continuity-identity-candidate"
            if name == ENGINE
            else "crates/" + name
        )
        directory.mkdir(parents=True)
        with tarfile.open(path) as archive:
            for member in archive.getmembers():
                require(
                    member.isfile() and member.name.startswith(prefix),
                    "unexpected archive member",
                )
                relative = member.name.removeprefix(prefix)
                require(
                    relative in record["files"]
                    and not Path(relative).is_absolute()
                    and ".." not in Path(relative).parts,
                    "archive member not in report",
                )
                target = directory / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                with archive.extractfile(member) as source, target.open("xb") as dest:
                    shutil.copyfileobj(source, dest)
    return pins


def install_file_completion(product, name, filename):
    inputs = info(HERE / (name + "-inputs.json"))
    patch = SERVICE / filename
    require(sha(patch) == inputs["patch"], "file completion treatment changed")
    for path, expected in inputs["base"].items():
        require(
            sha(product / path) == expected, "unexpected maintenance source " + path
        )
    subprocess.run(["patch", "-f", "-p1", "-i", str(patch)], cwd=product, check=True)
    actual = {path: sha(product / path) for path in inputs["base"]}
    require(actual == inputs[name], "file completion inputs differ")
    return actual


def install_terminal_full(product):
    return install_file_completion(product, "terminal", "terminal-full.patch")


def install_terminal_direct(product):
    install_terminal_full(product)
    return install_file_completion(product, "terminal-direct", "terminal-direct.patch")


def install_direct_full(product):
    return install_file_completion(product, "direct", "direct-database-flush.patch")

def install_mixed_order(product):
    return install_file_completion(product, "mixed-order", "mixed-order-flush.patch")


def install_preenrolled(product):
    require(sha(product / STORAGE) == BASE_STORAGE, "unexpected maintenance scheduler")
    patch = SERVICE / "preenrolled-drains.patch"
    require(sha(patch) == PATCH_SHA256, "unregistered research patch")
    subprocess.run(["patch", "-f", "-p1", "-i", str(patch)], cwd=product, check=True)
    require(
        sha(product / STORAGE) == RESEARCH_STORAGE,
        "different early-enrolment implementation",
    )
    return {STORAGE: RESEARCH_STORAGE}


def run(args):
    work = args.work.resolve()
    work.mkdir(mode=0o700)
    observer = work / "observer"
    prepare_observer(args.observer, observer)
    product = work / "product"
    require(
        len(args.revision) == 40
        and subprocess.check_output(
            ["git", "rev-parse", args.revision + "^{commit}"], cwd=ROOT, text=True
        ).strip()
        == args.revision,
        "select an exact source commit",
    )
    pins = {}
    if args.sdk_report:
        pins = installed_source(args, product)
    else:
        archive_source(args.revision, product, work)
    require(
        sha(product / STORAGE) == BASE_STORAGE, "unregistered maintenance scheduler"
    )
    if args.preenrolled:
        install_preenrolled(product)
    expected_storage = RESEARCH_STORAGE if args.preenrolled else BASE_STORAGE
    require(sha(product / STORAGE) == expected_storage, "wrong compiled scheduler")
    treatment = "preenrolled" if args.preenrolled else "maintenance"
    completion_sources = None
    roster_sources = None
    basepoint = getattr(args, "precomputed_p256", False)
    mixed_witness = getattr(args, "mixed_witness", False) or basepoint
    mixed_inputs = None
    if getattr(args, "request_rosters", False) or mixed_witness:
        import request_roster_service as rosters

        baseline = rosters.mac_controls()["candidate"]
        require(args.revision == baseline["product_revision"] and pins == baseline["product_archives"],
                "request-roster comparison requires the registered Mac distribution")
        treatment = "request-rosters"
        roster_sources = rosters.configure_arm(product, observer, treatment)
        if mixed_witness:
            import mixed_witness_service as mixed

            treatment = mixed.MODE
            mixed_inputs = mixed.install(product, observer)
            roster_sources = mixed.current_engine()
            if basepoint:
                import basepoint_feature

                basepoint_feature.enable(product)
                treatment = basepoint_feature.MODE
    if args.terminal_full:
        treatment = "terminal-full"
        completion_sources = install_terminal_full(product)
    if getattr(args, "terminal_direct", False):
        treatment = "terminal-direct"
        completion_sources = install_terminal_direct(product)
    if getattr(args, "direct_full", False):
        treatment = "direct-full"
        completion_sources = install_direct_full(product)
    if getattr(args, "mixed_order", False):
        treatment = "mixed-order"
        completion_sources = install_mixed_order(product)
    lock = product / "research/continuity-identity-candidate/Cargo.lock"
    permutation = None
    permutation_sources = None
    if getattr(args, "permutation_archive", None):
        permutation = runpy.run_path(str(HERE / "permutation.py"))
        permutation_sources = permutation["install"](
            args.permutation_archive, work, observer / "Cargo.toml"
        )
        require(
            permutation_sources == info(HERE / "permutation-inputs.json"),
            "the hash implementation differs from the registered treatment",
        )
        lock = args.control_lock
    shutil.copyfile(lock, observer / "Cargo.lock")
    target = fresh_target(args.cache, args.revision[:12] + "-" + treatment)
    environment = dict(
        os.environ,
        CARGO_TARGET_DIR=str(target),
        CARGO_BUILD_BUILD_DIR=str(target),
        RUSTFLAGS="-Dwarnings --cfg qperiapt_performance_evidence",
    )

    def cargo(command, stem):
        with (
            (work / (stem + ".jsonl")).open("xb") as out,
            (work / (stem + ".log")).open("xb") as err,
        ):
            subprocess.run(
                ["cargo", "+1.98.1", *command],
                cwd=observer,
                env=environment,
                check=True,
                stdout=out,
                stderr=err,
            )

    cargo(["metadata", "--offline", "--format-version", "1"], "resolution")
    metadata = info(work / "resolution.jsonl")
    internal = {
        p["name"]: p
        for p in metadata["packages"]
        if p["name"].startswith("q-periapt-")
        and p["name"] != "q-periapt-continuity-throughput-observer"
    }
    expected = set(
        tomllib.loads((observer / "Cargo.toml").read_text())["patch"]["crates-io"]
    )
    if permutation:
        expected.remove(permutation["SELECTION"])
        permutation["check_lock_and_features"](
            lock, observer / "Cargo.lock", metadata, work
        )
    require(set(internal) == expected, "different Q-Periapt dependency closure")
    for name, p in internal.items():
        folder = (
            "research/continuity-identity-candidate"
            if name == ENGINE
            else "crates/" + name
        )
        require(
            p["source"] is None
            and p["version"] == VERSION
            and Path(p["manifest_path"]).resolve() == product / folder / "Cargo.toml",
            "unbound product " + name,
        )
    cargo(
        [
            "test",
            "--release",
            "--locked",
            "--offline",
            "--no-run",
            "--message-format=json",
            *[part for name in NAMES for part in ("--test", name)],
        ],
        "build",
    )
    binaries = {}
    rebuilt = set()
    product_ids = {p["id"] for p in internal.values()}
    for line in (work / "build.jsonl").read_bytes().splitlines():
        row = json.loads(line)
        if row.get("reason") == "compiler-artifact" and row["package_id"] in product_ids:
            require(not row["fresh"], "expected fresh product compilation")
            rebuilt.add(row["package_id"])
        if row.get("executable") and row["target"]["name"] in NAMES:
            executable = Path(row["executable"]).resolve(strict=True)
            require(not row["fresh"] and executable.is_relative_to(target),
                    "workload was not built in its private target directory")
            binaries[row["target"]["name"]] = executable
    require(set(binaries) == set(NAMES), "missing workload executable")
    provider = None
    if basepoint:
        require(sha(lock) == basepoint_feature.spec()["package_lock"]
                and sha(observer / "Cargo.lock") == baseline["release_lock"],
                "basepoint selection changed the registered package or observer lock")
        provider = basepoint_feature.receipt("mac", work / "resolution.jsonl", work / "build.jsonl")
    core_packages = {internal[name]["id"] for name in (ENGINE, "q-periapt-host-store")}
    require(core_packages <= rebuilt, "missing freshly compiled storage or engine")
    emit(work / "build-provenance.json", {
        "revision": args.revision, "isolated_target": True,
        "product_packages_rebuilt": sorted(p["name"] for p in internal.values() if p["id"] in rebuilt),
        "binaries": {name: sha(binary) for name, binary in binaries.items()},
        "cargo_output_sha256": sha(work / "build.jsonl"),
    })
    for mode in ("qualification", "shared"):
        directory = work / mode / "qual-candidate"
        directory.mkdir(parents=True)
        files = {}
        for name in NAMES[:2]:
            compiled = binaries[
                "shared_service"
                if mode == "shared" and name == "concurrent_service"
                else name
            ]
            shutil.copy2(compiled, directory / name)
            files[name] = sha(directory / name)
        emit(
            directory / "identity.json",
            {
                "mode": mode,
                "variant": "candidate",
                "binaries": files,
                "release_lock": sha(observer / "Cargo.lock"),
                "rustc": subprocess.check_output(
                    ["rustc", "+1.98.1", "-V"], text=True
                ).strip(),
                "product_revision": args.revision,
                "product_archives": pins,
                "workload_sources": sha(HERE / "observer-inputs.json"),
                "scheduler": sha(product / STORAGE),
                "sink": "files",
                "treatment": "current-keccak" if permutation else treatment,
                **({"roster_sources": roster_sources} if roster_sources else {}),
                **({"mixed_witness": mixed_inputs} if mixed_inputs else {}),
                **({"basepoint": provider} if provider else {}),
                **(
                    {
                        "permutation_sources": permutation_sources,
                        "original_observer_lock": sha(lock),
                    }
                    if permutation
                    else {}
                ),
                **(
                    {"file_completion_sources": completion_sources}
                    if completion_sources
                    else {}
                ),
            },
        )


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for key in ("observer", "work", "cache"):
        parser.add_argument(key, type=Path)
    parser.add_argument("--revision", required=True)
    parser.add_argument("--sdk-report", type=Path)
    parser.add_argument("--sdk-sha")
    parser.add_argument("--engine-report", type=Path)
    parser.add_argument("--engine-sha")
    treatment = parser.add_mutually_exclusive_group()
    treatment.add_argument("--preenrolled", action="store_true")
    treatment.add_argument("--terminal-full", action="store_true")
    treatment.add_argument("--direct-full", action="store_true")
    treatment.add_argument("--terminal-direct", action="store_true")
    treatment.add_argument("--mixed-order", action="store_true")
    treatment.add_argument("--request-rosters", action="store_true")
    treatment.add_argument("--mixed-witness", action="store_true")
    treatment.add_argument("--precomputed-p256", action="store_true")
    treatment.add_argument("--permutation-archive", type=Path)
    parser.add_argument("--control-lock", type=Path)
    args = parser.parse_args()
    if bool(args.permutation_archive) != bool(args.control_lock):
        parser.error(
            "the permutation treatment requires its source archive and measured control lock"
        )
    credentials = (args.sdk_report, args.sdk_sha, args.engine_report, args.engine_sha)
    if any(credentials) and not all(credentials):
        parser.error(
            "installed builds require both source reports and their independently supplied digests"
        )
    run(args)
