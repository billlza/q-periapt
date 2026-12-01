"""Build matched release and incremental-intent workload executables and collect their observations."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import zipfile

HERE = Path(__file__).resolve().parent
CAPSULE = HERE.parents[1] / "sdk-alpha1/evidence/20261106-installed-throughput/CAPTURE.zip"
LOCK = "1797c4db63bae69db6f9f7ae9256a1c6266322a3119fa26f52b1aaff52a5fecc"
SUMS = "41728e1d81d8036af2838754748451759e1696707cfcb1dd95e2238e453bda11"
KINDS = ("lifecycle", "fanout")


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require(value, message):
    if not value:
        raise ValueError(message)


def write(path, obj):
    with path.open("x") as stream:
        json.dump(obj, stream, indent=2, sort_keys=True)
        stream.write("\n")


def verify_control(control, assets):
    project = control / "observer"
    check = json.loads((control / "build-identity.json").read_bytes())
    require(sha(project / "Cargo.lock") == check["cargo_lock_sha256"] == LOCK, "release dependency graph differs")
    require(sha(assets / "SHA256SUMS") == SUMS, "release asset index differs")
    sums = {name:dig for dig,name in (line.split() for line in (assets / "SHA256SUMS").read_text().splitlines())}
    for name, digest in check["packages"].items():
        path = assets / name
        require(sha(path) == sums[name] == digest, "release input differs: " + name)
        with tarfile.open(path) as tar:
            for member in tar.getmembers():
                if member.isfile():
                    require((project / "packages" / member.name).read_bytes() == tar.extractfile(member).read(),
                            "materialized release member differs: " + member.name)
    require(len(check["packages"]) == 10 and sha(CAPSULE) == check["observer_capsule_sha256"]
            == "febe57f043c78f09a77ec36a2694cdb156b3e184e287ff62871712f54b1ebdde",
            "release observer identity differs")
    with zipfile.ZipFile(CAPSULE) as z:
        for name in z.namelist():
            if name.startswith("observer/source/") and name.endswith((".rs", ".c")):
                original = z.read(name)
                relative = name.removeprefix("observer/source/")
                if relative in ("tests/journal_lifecycle.rs", "tests/journal_fanout.rs"):
                    old = b"q-periapt-continuity-identity-candidate-0.0.0"
                    require(original.count(old) == 1, "observer engine import differs")
                    original = original.replace(old, b"q-periapt-continuity-0.2.0")
                require((project / relative).read_bytes() == original,
                        "observer source differs: " + name)
    return project


def build(control, assets, work):
    source = verify_control(control, assets)
    work.mkdir(parents=True, exist_ok=False)
    binaries = {}
    for variant in ("control", "delta"):
        project = work / variant / "observer"
        shutil.copytree(source, project)
        patches = ["counters.patch"] + (["engine.patch"] if variant == "delta" else [])
        for patch in patches:
            subprocess.run(["patch", "--batch", "-F", "0", "-p1", "-i", HERE / patch], cwd=project, check=True)
        host = project / "packages/q-periapt-host-store-0.2.0/src/filesystem/io_counts.rs"
        host.parent.mkdir(exist_ok=True)
        shutil.copyfile(HERE / "io_counts.rs", host)
        if variant == "delta":
            engine = project / "packages/q-periapt-continuity-0.2.0/src/durable/write_intent/pending_delta.rs"
            shutil.copyfile(HERE / "pending_delta.rs", engine)
        argv = ["cargo", "+1.98.1", "test", "--locked", "--offline", "--release",
                "--test", "journal_lifecycle", "--test", "journal_fanout", "--no-run", "--message-format=json"]
        with (work / variant / "build.jsonl").open("x") as stream, (work / variant / "build.stderr").open("x") as err:
            subprocess.run(argv, cwd=project, env=dict(os.environ, CARGO_TARGET_DIR=str(work / "build"),
                           RUSTFLAGS="-Dwarnings"), stdout=stream, stderr=err, check=True, timeout=1800)
        bins = {}
        for line in (work / variant / "build.jsonl").read_text().splitlines():
            event = json.loads(line)
            if event.get("executable") and event["target"]["name"].startswith("journal_"):
                kind = event["target"]["name"].removeprefix("journal_")
                path = work / variant / kind
                shutil.copy2(event["executable"], path)
                bins[kind] = sha(path)
        require(set(bins) == set(KINDS), "missing measurement executable")
        binaries[variant] = bins
    write(work / "binaries.json", binaries)


def measure(work, output):
    binaries = json.loads((work / "binaries.json").read_bytes())
    output.mkdir(parents=True, exist_ok=False)
    rows = []
    for block in range(4):
        order = ("control", "delta") if block in (0, 3) else ("delta", "control")
        for kind in KINDS:
            for profile in ("local", "witness"):
                for variant in order:
                    case = f"{block}-{kind}-{profile}-{variant}"
                    directory = output / case
                    directory.mkdir(mode=0o700)
                    exe = work / variant / kind
                    require(sha(exe) == binaries[variant][kind], "workload binary changed")
                    env = {k:v for k,v in os.environ.items() if not k.startswith(("QPC_", "QPERIAPT_", "DYLD_", "LD_"))}
                    env.update(QPC_JOURNAL_PROFILE=profile, QPC_JOURNAL_OUTPUT=str(directory / "result.json"),
                               QPERIAPT_PUBLIC_SERVICE_EVIDENCE=str(directory / "private"))
                    if kind == "fanout":
                        env["QPC_FANOUT_LAYOUT"] = "peer"
                    cmd = [exe, "--exact", f"measure_installed_{kind}", "--nocapture", "--test-threads=1"]
                    with (directory / "stdout").open("x") as log, (directory / "stderr").open("x") as err:
                        subprocess.run(cmd, env=env, stdout=log, stderr=err, check=True, timeout=240)
                    result = json.loads((directory / "result.json").read_bytes())
                    ordinary, = [p for p in result["phases"] if p.get("phase", p.get("name")) == "ordinary-workload"]
                    metric, = [line.split()[2:] for line in (directory / "stdout").read_text().splitlines()
                               if line.startswith("STUDY_REDB_IO ordinary-workload ")]
                    require(result["completed"] and ordinary["confirmed_deliveries"] == (48 if kind == "lifecycle" else 24),
                            "incomplete application workload")
                    row = {"block":block, "kind":kind, "profile":profile, "variant":variant, "phase":ordinary,
                           "redb":dict(zip(("write_bytes","write_calls","sync_calls","sync_ns"),map(int,metric),strict=True)),
                           "result_sha256":sha(directory / "result.json")}
                    rows.append(row)
                    write(directory / "measurement.json", row)
                    print(case, row["redb"], flush=True)
    write(output / "measurements.json", rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="mode", required=True)
    prepare = sub.add_parser("build")
    for field in ("control", "assets", "work"):
        prepare.add_argument(field, type=Path)
    collect = sub.add_parser("measure")
    for field in ("work", "output"):
        collect.add_argument(field, type=Path)
    args = parser.parse_args()
    if args.mode == "build":
        build(args.control.resolve(), args.assets.resolve(), args.work.resolve())
    else:
        measure(args.work.resolve(), args.output.resolve())
