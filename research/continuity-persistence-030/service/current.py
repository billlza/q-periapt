"""Build the updated product revision with the same released application workloads."""

import argparse
import json
import os
import re
import runpy
import shutil
import subprocess
import tarfile
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[2]
original = runpy.run_path(str(HERE / "build.py"))


def snapshot(work, revision):
    dest = work / "product"
    dest.mkdir(parents=True)
    archive = work / "product.tar"
    with archive.open("xb") as out:
        subprocess.run(
            [
                "git",
                "archive",
                revision,
                "Cargo.toml",
                "Cargo.lock",
                "crates",
                "ctstats",
                "models",
                "services",
                "research/continuity-identity-candidate",
            ],
            cwd=REPO,
            stdout=out,
            check=True,
        )
    with tarfile.open(archive) as tar:
        tar.extractall(dest, filter="data")
    return dest


def build(control, assets, work, cache, revision, *, ordered_storage=False, grouped_storage=False):
    source = original["original"]["verify_control"](control, assets)
    work.mkdir(mode=0o700)
    product = snapshot(work, revision)
    observer = work / "observer"
    shutil.copytree(source, observer)
    original["patch"](observer, HERE.parent / "delta/counters.patch")
    original["explicit_fixture_root"](observer)
    original["edit"](
        observer / "tests/journal_lifecycle.rs",
        "fixture::setup_enrolled_with_witness(pin)?",
        "fixture::service_setup_at(&private,pin)?",
    )
    host = product / "crates/q-periapt-host-store/src"
    shutil.copyfile(HERE.parent / "delta/io_counts.rs", host / "filesystem/io_counts.rs")
    edit = original["edit"]
    edit(
        host / "filesystem.rs",
        "impl StorageBackend for LockedFileBackend {",
        "mod io_counts;\npub use io_counts::research_io_counts;\nimpl StorageBackend for LockedFileBackend {",
    )
    edit(
        host / "filesystem.rs",
        "        self.inner.write(offset, data)\n",
        "        self.inner.write(offset, data)?;\n        io_counts::written(data.len());\n        Ok(())\n",
    )
    edit(
        host / "filesystem.rs",
        "        self.inner.sync_data()\n",
        "        let start = std::time::Instant::now();\n        self.inner.sync_data()?;\n        io_counts::synced(start.elapsed());\n        Ok(())\n",
    )
    concurrent = observer / "tests/concurrent_service.rs"
    shutil.copyfile(HERE / "concurrent.rs", concurrent)
    original["patch"](observer, HERE / "shared.patch")
    concurrent.rename(observer / "tests/shared_service.rs")
    shutil.copyfile(HERE / "concurrent.rs", concurrent)
    shutil.copyfile(HERE / "shared_queue.rs", observer / "tests/shared_queue.rs")
    engine = product / "research/continuity-identity-candidate"
    versions = {}
    for path in (product / "Cargo.lock", engine / "Cargo.lock"):
        for pkg in tomllib.loads(path.read_text())["package"]:
            if pkg.get("source", "").startswith("registry+"):
                versions.setdefault(pkg["name"], set()).add(pkg["version"])
    manifest = observer / "Cargo.toml"
    lines = []
    for line in manifest.read_text().splitlines(True):
        if line.startswith("exclude="):
            continue
        if line.startswith("edition="):
            lines.append('rust-version="1.90"\n')
        line = re.sub(
            r"packages/(q-periapt-[a-z-]+)-0\.2\.0",
            lambda m: (
                "../product/"
                + (
                    "research/continuity-identity-candidate"
                    if m[1] == "q-periapt-continuity"
                    else "crates/" + m[1]
                )
            ),
            line,
        )
        dep = re.match(r'([a-z0-9_-]+)\s*=.*?"=([^"]+)"', line)
        if dep and dep[1] in versions:
            matching = [v for v in versions[dep[1]] if v.split(".")[0] == dep[2].split(".")[0]]
            if len(matching) > 1:
                matching = [v for v in matching if v.split(".")[:2] == dep[2].split(".")[:2]]
            (version,) = matching
            line = line.replace('"=' + dep[2] + '"', '"=' + version + '"', 1)
        lines.append(line)
    for name in ("concurrent_service", "shared_service"):
        lines.extend(["\n[[test]]\n", f'name="{name}"\n', f'path="tests/{name}.rs"\n'])
    manifest.write_text("".join(lines))
    shutil.copyfile(HERE / "dependencies/observer.lock", observer / "Cargo.lock")
    if ordered_storage or grouped_storage:
        ordered = runpy.run_path(str(HERE / "ordered.py"))
        ordered["prepare"](work, manifest, observer / "Cargo.lock", original["patch"])
        ordered["instrument"](host, [concurrent, observer / "tests/shared_service.rs"], edit)
    group_sources = None
    if grouped_storage:
        group = runpy.run_path(str(HERE / "grouped.py"))
        group_sources = group["install"](work, host, edit, measured=True)
    names = ("journal_lifecycle", "concurrent_service", "shared_service")
    argv = [
        "cargo",
        "+1.98.1",
        "test",
        "--locked",
        "--offline",
        "--release",
        "--no-run",
        "--message-format=json",
    ]
    for name in names:
        argv.extend(["--test", name])
    with (work / "build.jsonl").open("xb") as out, (work / "build.stderr").open("xb") as err:
        subprocess.run(
            argv,
            cwd=observer,
            env=dict(os.environ, CARGO_TARGET_DIR=str(cache), RUSTFLAGS="-Dwarnings"),
            check=True,
            timeout=1800,
            stdout=out,
            stderr=err,
        )
    bins = {}
    for raw in (work / "build.jsonl").read_bytes().splitlines():
        event = json.loads(raw)
        if event.get("executable") and event["target"]["name"] in names:
            bins[event["target"]["name"]] = Path(event["executable"])
    if set(bins) != set(names):
        raise ValueError("incomplete current product build")
    for mode in ("qualification", "shared"):
        out = work / mode / "qual-candidate"
        out.mkdir(parents=True)
        ids = {}
        for target in ("journal_lifecycle", "concurrent_service"):
            src = bins["shared_service" if mode == "shared" and target == "concurrent_service" else target]
            shutil.copy2(src, out / target)
            ids[target] = original["sha"](out / target)
        ident = {
            "variant": "candidate",
            "mode": mode,
            "sink": "files",
            "product_revision": revision,
            "release_lock": original["sha"](observer / "Cargo.lock"),
            "binaries": ids,
            "rustc": subprocess.check_output(["rustc", "+1.98.1", "-V"], text=True).strip(),
        }
        if ordered_storage or grouped_storage:
            ident["ordered_redb_patch_sha256"] = original["sha"](work / "ordered-redb.patch")
            ident["storage_adapter_sha256"] = original["sha"](host / "filesystem.rs")
        if group_sources:
            ident["media_group_sources"] = group_sources
        (out / "identity.json").write_text(json.dumps(ident, indent=2) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for key in ("control", "assets", "work", "cache"):
        p.add_argument(key, type=Path)
    p.add_argument("--revision", help="full product revision to measure")
    p.add_argument("--ordered-storage", action="store_true", help="enable the internal Apple SSD experiment")
    p.add_argument("--grouped-storage", action="store_true", help="combine same-device full media drains")
    args = p.parse_args()
    revision = json.loads((HERE / "dependencies/source.json").read_bytes())["revision"]
    build(
        args.control.resolve(),
        args.assets.resolve(),
        args.work.resolve(),
        args.cache.resolve(),
        args.revision or revision,
        ordered_storage=args.ordered_storage,
        grouped_storage=args.grouped_storage,
    )
