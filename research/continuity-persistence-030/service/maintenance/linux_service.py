"""Run the registered one- and four-pair service experiment on a single native Linux node."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import runpy
import shutil
import struct
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
COMPARE = runpy.run_path(str(HERE / "compare.py"))


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(path):
    with path.open("rb") as reader:
        return hashlib.file_digest(reader, "sha256").hexdigest()


def write(path, data):
    with path.open("x") as stream:
        json.dump(data, stream, indent=2, sort_keys=True)
        stream.write("\n")


def storage_readback(row, identity):
    require(identity["platform"] == "x86_64-linux" and identity["storage"] == "native-local-block",
            "incorrect platform or storage scope")
    require("media_io" not in row, "Darwin device counters appeared in a Linux capture")
    # The common reader has already checked four positive native backend I/O counters.
    return None


def verify(out, kind, pin):
    args = argparse.Namespace(inputs=out / "inputs.json", pin=pin, archive=out / (kind + ".zip"))
    return COMPARE["verify"](args, storage_readback=storage_readback)


def command(argv, directory, env, output):
    with output.open("xb") as stdout, output.with_suffix(".stderr").open("xb") as stderr:
        subprocess.run(argv, cwd=directory, env=env, stdout=stdout, stderr=stderr, check=True)


def build(source, work, records, output, *, compiled_identity=None):
    identities = {}
    rustc = subprocess.check_output(["rustc", "-vV"], text=True).strip()
    require("host: x86_64-unknown-linux-gnu" in rustc and "release: 1.98.1" in rustc,
            "wrong compiler or target")
    for arm, registered in records["arms"].items():
        obs = source / arm / "observer"
        target = work / ("build-" + arm)
        target.mkdir(mode=0o700)
        env = dict(os.environ, CARGO_TARGET_DIR=str(target),
                   CARGO_BUILD_BUILD_DIR=str(target / "intermediates"),
                   RUSTFLAGS="-Dwarnings --cfg qperiapt_performance_evidence", CARGO_INCREMENTAL="0")
        for name in ("RUSTC_WRAPPER", "RUSTC_WORKSPACE_WRAPPER", "CARGO_ENCODED_RUSTFLAGS"):
            require(not env.get(name), "inherited compiler override " + name)
        require(digest(obs / "Cargo.lock") == registered["lock"], "wrong arm lockfile")
        command(["cargo", "fetch", "--locked"], obs, env, output / (arm + "-fetch.log"))
        command(["cargo", "metadata", "--locked", "--offline", "--format-version=1"],
                obs, env, output / (arm + "-metadata.json"))
        packages = json.loads((output / (arm + "-metadata.json")).read_bytes())["packages"]
        product = {p["name"]: p for p in packages if p["name"] in registered["resolved"]}
        require(set(product) == set(registered["resolved"]), "partial installed dependency resolution")
        for name, p in product.items():
            manifest = (source / arm / registered["resolved"][name] / "Cargo.toml").resolve()
            require(Path(p["manifest_path"]).resolve() == manifest and p["source"] is None,
                    "Cargo selected a different product package: " + name)
        command(["cargo", "test", "--locked", "--offline", "--release", "--test", "concurrent_service",
                 "--no-run", "--message-format=json"], obs, env, output / (arm + "-compiler.jsonl"))
        artifacts = [j for line in (output / (arm + "-compiler.jsonl")).read_bytes().splitlines()
                     if (j := json.loads(line)).get("reason") == "compiler-artifact"]
        for name in ("q-periapt-host-store", "q-periapt-continuity"):
            require(any(a["package_id"] == product[name]["id"] and not a["fresh"] for a in artifacts),
                    "missing fresh compiled product " + name)
        executables = [Path(a["executable"]) for a in artifacts
                       if a.get("executable") and a["target"]["name"] == "concurrent_service"]
        require(len(executables) == 1 and executables[0].is_relative_to(target), "unexpected test executable")
        exe = executables[0]
        with exe.open("rb") as src:
            header = src.read(20)
        require(header[:6] == b"\x7fELF\x02\x01" and struct.unpack_from("<H", header, 18)[0] == 62,
                "not native x86-64 ELF")
        dest = output / ("qual-" + arm)
        dest.mkdir(mode=0o700)
        shutil.copy2(exe, dest / "concurrent_service")
        identities[arm] = dict(registered, platform="x86_64-linux", storage="native-local-block",
                               mode="qualification", variant=arm, rustc=rustc,
                               source_inventory=digest(source / "SOURCES.json"),
                               binaries={"concurrent_service": digest(exe)})
        if compiled_identity is not None:
            additional = compiled_identity(output / (arm + "-metadata.json"), output / (arm + "-compiler.jsonl"))
            require(identities[arm].keys().isdisjoint(additional), "duplicate compiler identity field")
            identities[arm].update(additional)
        require(digest(dest / "concurrent_service") == digest(exe), "copied ELF differs")
        write(dest / "identity.json", identities[arm])
    write(output / "inputs.json", identities)


def run(source, work, out):
    require(platform.system() == "Linux" and platform.machine() == "x86_64", "native Linux required")
    cpus = sorted(os.sched_getaffinity(0))
    requested = int(os.environ["SLURM_CPUS_PER_TASK"])
    require(len(cpus) == requested, "different requested CPU affinity")
    mounts = subprocess.check_output(["findmnt", "-n", "-T", work, "-o", "SOURCE,FSTYPE"], text=True).strip().split()
    require(len(mounts) == 2 and mounts[0].startswith("/dev/") and mounts[1] in {"ext4", "xfs", "btrfs"},
            "node-local block filesystem required: " + repr(mounts))
    records = json.loads((source / "SOURCES.json").read_bytes())
    for name, expected in records["files"].items():
        require(digest(source / name) == expected, "different registered source " + name)
    write(out / "allocation.json", dict(node=platform.node(), kernel=platform.release(), job=os.environ["SLURM_JOB_ID"],
                                       cpus=cpus, requested=requested, mount=mounts, cwd=str(work)))
    build(source, work, records, out)
    pin = digest(out / "inputs.json")
    write(out / "PREMEASUREMENT.json", {"inputs_sha256": pin, "source_inventory": digest(source / "SOURCES.json")})
    for kind in ("offered", "throughput"):
        args = argparse.Namespace(inputs=out / "inputs.json", pin=pin, archive=out / (kind + ".zip"),
                                  raw=work / (kind + "-raw"), workload=kind)
        COMPARE["record"](args)
        result = verify(out, kind, pin)
        write(out / (kind + ".json"), result)
    effects = sum(json.loads((out / (kind + ".json")).read_bytes())["effects"] for kind in ("offered", "throughput"))
    require(effects == 3840, "incomplete original application-effect census")
    write(out / "COMPLETED.json", {"effects": effects, "inputs_sha256": pin, "job": os.environ["SLURM_JOB_ID"]})


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("out", type=Path)
    p.add_argument("--source", type=Path)
    p.add_argument("--work", type=Path)
    p.add_argument("--replay", choices=("offered", "throughput"))
    p.add_argument("--pin")
    a = p.parse_args()
    if a.replay:
        require(a.pin is not None and a.source is None and a.work is None, "use the independently retained pin")
        print(json.dumps(verify(a.out.resolve(), a.replay, a.pin), sort_keys=True, indent=2))
    else:
        require(a.source is not None and a.work is not None and a.pin is None, "dedicated source and work required")
        run(a.source.resolve(), a.work.resolve(), a.out.resolve())
