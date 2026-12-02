"""Measure retaining the canonical P-256 verifier with the original signed read-only Witness dispatch."""

import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
READS = runpy.run_path(str(HERE / "ready_reads.py"))
LINUX, READY, require, digest, write, read = (READS[n] for n in ("LINUX", "READY", "require", "digest", "write", "read"))
MODE = "ready-reads-point"
PAIRS = {"reads-point": ("ready-reads", MODE), "020-point": ("released", MODE), "021-point": ("maintenance", MODE)}


def check_pair(directory, pin):
    require(digest(directory / "inputs.json") == pin, "changed paired native identities")
    for arm, row in read(directory / "inputs.json").items():
        folder = directory / ("qual-" + arm)
        require(row == read(folder / "identity.json") and digest(folder / "concurrent_service") == row["binaries"]["concurrent_service"],
                "changed native executable")


def prepare(source, work, previous, out):
    spec = read(HERE / "prepared-point-inputs.json")
    earlier = read(HERE / "ready-read-inputs.json")
    require(spec["pairs"] == {n: list(v) for n, v in PAIRS.items()} and spec["source"] == earlier["source"],
            "different point-reuse experiment")
    original = read(source / "SOURCES.json")
    require(digest(source / "SOURCES.json") == earlier["original_source_inventory"]
            and read(previous / "PREMEASUREMENT.json") == spec["previous_inputs"], "wrong source or control run")
    for name, expected in original["files"].items():
        require(digest(source / name) == expected, "different original file " + name)
    write(out / "BUILD_ENVIRONMENT.json", READS["allocation"](work))
    product = source / "candidate/product"
    require(digest(product / spec["path"]) == spec["before"], "different original public key type")
    for patch, expected in (("ready-observations.patch", spec["read_only_engine"]), ("prepared-public-point.patch", spec["patch"])):
        path = HERE.parent / patch
        require(digest(path) == expected, "different registered treatment")
        subprocess.run(["patch", "-p1", "-f", "-i", str(path)], cwd=product, check=True)
    wire = READS["observer"](source / "candidate/observer", "ready-reads")
    require(wire == earlier["wires"]["ready-reads"] and digest(product / spec["path"]) == spec["after"],
            "different tested verifier or transport")
    for name, expected in earlier["engine"]["ready-reads"].items():
        require(digest(product / name) == expected, "changed Witness implementation")
    ident = dict(original["arms"]["candidate"], treatment=MODE, point_source=spec["after"], wire=wire,
                 witness_sources=earlier["engine"]["ready-reads"], original_source=earlier["original_source_inventory"])
    compiler = out / "compiler"
    compiler.mkdir()
    LINUX["build"](source, work, {"arms": {"candidate": ident}}, compiler)
    bins = {MODE: compiler / "qual-candidate"}
    for key in ("020-reads", "021-reads"):
        check_pair(previous / key, spec["previous_inputs"][key])
    bins.update({"ready-reads": previous / "020-reads/qual-candidate", "released": previous / "020-reads/qual-control",
                 "maintenance": previous / "021-reads/qual-control"})
    pins = {}
    for name, pair in PAIRS.items():
        directory = out / name
        directory.mkdir()
        records = {}
        for arm, mode in zip(("control", "candidate"), pair, strict=True):
            old = bins[mode]
            new = directory / ("qual-" + arm)
            new.mkdir()
            records[arm] = dict(read(old / "identity.json"), variant=arm)
            write(new / "identity.json", records[arm])
            shutil.copy2(old / "concurrent_service", new / "concurrent_service")
        write(directory / "inputs.json", records)
        pin = digest(directory / "inputs.json")
        check_pair(directory, pin)
        pins[name] = pin
    write(out / "PREMEASUREMENT.json", pins)


def replay(directory, kind, pin):
    def validate(row, ident):
        LINUX["storage_readback"](row, ident)
        if row["profile"] == "witness" and ident.get("treatment") in {"ready-reads", MODE}:
            READY["check_dispatch"](row, "grouped-advances")
    args = argparse.Namespace(inputs=directory / "inputs.json", pin=pin, archive=directory / (kind + ".zip"))
    return LINUX["COMPARE"]["verify"](args, storage_readback=validate)


def measure(work, out):
    environment = READS["allocation"](work)
    build = read(out / "BUILD_ENVIRONMENT.json")
    require(all(environment[k] == build[k] for k in ("cpus", "node", "mount")), "different prepared node")
    write(out / "ENVIRONMENT.json", environment)
    pins = read(out / "PREMEASUREMENT.json")
    require(set(pins) == set(PAIRS), "incomplete control cohort")
    for name, pin in pins.items():
        check_pair(out / name, pin)
    total = 0
    for name in PAIRS:
        directory = out / name
        for kind in ("offered", "throughput"):
            request = argparse.Namespace(inputs=directory / "inputs.json", pin=pins[name], archive=directory / (kind + ".zip"),
                                         raw=work / (name + "-" + kind), workload=kind)
            LINUX["COMPARE"]["record"](request)
            result = replay(directory, kind, pins[name])
            write(directory / (kind + ".json"), result)
            total += result["effects"]
    require(total == 11520, "incomplete original application census")
    write(out / "COMPLETED.json", {"effects": total, "pins": pins, "job": os.environ["SLURM_JOB_ID"]})


def review(out):
    spec = read(HERE / "prepared-point-inputs.json")
    earlier = read(HERE / "ready-read-inputs.json")
    original = HERE / "evidence" / ("20261202-hamilton-reads-" + spec["source"][:8])
    pins = read(out / "PREMEASUREMENT.json")
    require(pins == read(out / "COMPLETED.json")["pins"] and set(pins) == set(PAIRS), "different timing pins")
    expected = {"reads-point": ("020-reads", "candidate"), "020-point": ("020-reads", "control"),
                "021-point": ("021-reads", "control")}
    rows = []
    effects = 0
    for name, (previous, side) in expected.items():
        directory = out / name
        pin = digest(directory / "inputs.json")
        prior = original / previous / "inputs.json"
        require(pins[name] == pin and digest(prior) == spec["previous_inputs"][previous], "different control registration")
        identities = read(directory / "inputs.json")
        left, right = identities["control"], identities["candidate"]
        require(left == dict(read(prior)[side], variant="control") and right["source_revision"] == spec["source"]
                and right["point_source"] == spec["after"] and right["wire"] == earlier["wires"]["ready-reads"]
                and right["witness_sources"] == earlier["engine"]["ready-reads"] and right["treatment"] == MODE,
                "different control, public point or Witness engine")
        for kind in ("offered", "throughput"):
            result = replay(directory, kind, pin)
            require(result == read(directory / (kind + ".json")), "changed original record")
            effects += result["effects"]
            for group, data in result["groups"].items():
                metric = "offered_1k_epoch1_median_ms" if kind == "offered" else "confirmed_per_second"
                rows.append({"comparison": name, "profile": group, "metric": metric, "control": data["control"][metric],
                             "candidate": data["candidate"][metric], "gate": data["offered_latency_comparison" if kind == "offered" else "paired"]})
    require(effects == read(out / "COMPLETED.json")["effects"] == 11520, "incomplete diagnostic")
    return {"effects": effects, "source": spec["source"], "rows": rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    cmd = parser.add_subparsers(dest="stage", required=True)
    for stage, params in (("prepare", ("source", "work", "previous", "out")), ("measure", ("work", "out")), ("review", ("out",))):
        sub = cmd.add_parser(stage)
        for param in params:
            sub.add_argument(param, type=Path)
    args = parser.parse_args()
    if args.stage == "prepare":
        prepare(args.source.resolve(), args.work.resolve(), args.previous.resolve(), args.out.resolve())
    elif args.stage == "measure":
        measure(args.work.resolve(), args.out.resolve())
    else:
        print(json.dumps(review(args.out.resolve()), indent=2, sort_keys=True))
