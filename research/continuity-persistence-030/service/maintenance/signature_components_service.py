"""Measure concurrent execution of the two original signing algorithms against three frozen controls."""

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

import prepared_point_service as point

HERE = Path(__file__).resolve().parent
read, write, digest, require = point.read, point.write, point.digest, point.require
SPEC = read(HERE / "signature-components-inputs.json")
POINT = read(HERE / "prepared-point-inputs.json")
READS = read(HERE / "ready-read-inputs.json")
CONTROLS = {"point-components": ("020-point", "candidate"), "020-components": ("020-point", "control"),
            "021-components": ("021-point", "control")}
MODE = "concurrent-components"


def identities(directory):
    return read(directory / "inputs.json")


def registered_controls(previous):
    require(read(previous / "PREMEASUREMENT.json") == SPEC["previous_inputs"]
            and SPEC["source"] == POINT["source"] == READS["source"]
            and digest(HERE / "prepared-point-inputs.json") == SPEC["previous_point_design"]
            and SPEC["pairs"] == {"point-components": ["ready-reads-point", MODE], "020-components": ["released", MODE],
                                  "021-components": ["maintenance", MODE]}, "different comparison registration")
    for name, pin in SPEC["previous_inputs"].items():
        require(digest(previous / name / "inputs.json") == pin, "different frozen control inputs")


def prepare(source, work, previous, out):
    registered_controls(previous)
    for folder, _ in set(CONTROLS.values()):
        point.check_pair(previous / folder, SPEC["previous_inputs"][folder])
    inventory = read(source / "SOURCES.json")
    require(digest(source / "SOURCES.json") == READS["original_source_inventory"], "different complete source")
    for path, pin in inventory["files"].items():
        require(digest(source / path) == pin, "different original file " + path)
    write(out / "BUILD_ENVIRONMENT.json", point.READS["allocation"](work))
    product = source / "candidate/product"
    crypto = product / SPEC["path"]
    require(digest(crypto) == POINT["before"], "different released signing engine")
    for name, pin in (("ready-observations.patch", POINT["read_only_engine"]), ("prepared-public-point.patch", POINT["patch"]),
                      ("concurrent-signature-components.patch", SPEC["patch"])):
        patch = HERE.parent / name
        require(digest(patch) == pin, "different signing or Witness patch")
        if name == "concurrent-signature-components.patch":
            require(digest(crypto) == SPEC["before"] == POINT["after"], "different direct signing control")
        subprocess.run(["patch", "-p1", "-f", "-i", str(patch)], cwd=product, check=True)
    wire = point.READS["observer"](source / "candidate/observer", "ready-reads")
    require(wire == READS["wires"]["ready-reads"] and digest(crypto) == SPEC["after"], "different signing or ingress")
    for name, expected in READS["engine"]["ready-reads"].items():
        require(digest(product / name) == expected, "different common Witness store")
    ident = dict(inventory["arms"]["candidate"], treatment=MODE, signing_source=SPEC["after"], wire=wire,
                 witness_sources=READS["engine"]["ready-reads"], original_source=READS["original_source_inventory"])
    compiler = out / "compiler"
    compiler.mkdir()
    point.LINUX["build"](source, work, {"arms": {"candidate": ident}}, compiler)
    pins = {}
    for name, (folder, side) in CONTROLS.items():
        directory = out / name
        directory.mkdir()
        pair = {}
        for arm, origin in (("control", previous / folder / ("qual-" + side)), ("candidate", compiler / "qual-candidate")):
            target = directory / ("qual-" + arm)
            target.mkdir()
            pair[arm] = dict(read(origin / "identity.json"), variant=arm)
            write(target / "identity.json", pair[arm])
            shutil.copy2(origin / "concurrent_service", target / "concurrent_service")
        write(directory / "inputs.json", pair)
        pins[name] = digest(directory / "inputs.json")
        point.check_pair(directory, pins[name])
    write(out / "PREMEASUREMENT.json", pins)


def replay(directory, kind, pin):
    def validate(row, identity):
        point.LINUX["storage_readback"](row, identity)
        if row["profile"] == "witness" and identity.get("treatment") in {"ready-reads-point", MODE}:
            point.READY["check_dispatch"](row, "grouped-advances")
    args = argparse.Namespace(inputs=directory / "inputs.json", pin=pin, archive=directory / (kind + ".zip"))
    return point.LINUX["COMPARE"]["verify"](args, storage_readback=validate)


def measure(work, out):
    observed = point.READS["allocation"](work)
    built = read(out / "BUILD_ENVIRONMENT.json")
    require(all(observed[n] == built[n] for n in ("cpus", "node", "mount")), "different reserved node or filesystem")
    write(out / "ENVIRONMENT.json", observed)
    pins = read(out / "PREMEASUREMENT.json")
    require(pins.keys() == CONTROLS.keys(), "missing comparison")
    for name, pin in pins.items():
        point.check_pair(out / name, pin)
    count = 0
    for name in CONTROLS:
        directory = out / name
        for kind in ("offered", "throughput"):
            args = argparse.Namespace(inputs=directory / "inputs.json", pin=pins[name], workload=kind,
                                      archive=directory / (kind + ".zip"), raw=work / (name + "-" + kind))
            point.LINUX["COMPARE"]["record"](args)
            result = replay(directory, kind, pins[name])
            write(directory / (kind + ".json"), result)
            count += result["effects"]
    require(count == 11520, "incomplete application confirmations")
    write(out / "COMPLETED.json", {"effects": count, "pins": pins, "job": os.environ["SLURM_JOB_ID"]})


def review(out):
    previous = HERE / "evidence" / ("20261202-hamilton-point-" + SPEC["source"][:8])
    registered_controls(previous)
    pins = read(out / "PREMEASUREMENT.json")
    require(read(out / "COMPLETED.json")["pins"] == pins and pins.keys() == CONTROLS.keys(), "different timing pins")
    rows = []
    count = 0
    for name, (folder, side) in CONTROLS.items():
        directory = out / name
        pair = identities(directory)
        right = pair["candidate"]
        require(digest(directory / "inputs.json") == pins[name]
                and pair["control"] == dict(identities(previous / folder)[side], variant="control")
                and right["signing_source"] == SPEC["after"] and right["source_revision"] == SPEC["source"]
                and right["wire"] == READS["wires"]["ready-reads"] and right["treatment"] == MODE
                and right["witness_sources"] == READS["engine"]["ready-reads"], "incorrect signing or control identity")
        for kind, metric, gate in (("offered", "offered_1k_epoch1_median_ms", "offered_latency_comparison"),
                                   ("throughput", "confirmed_per_second", "paired")):
            result = replay(directory, kind, pins[name])
            require(result == read(directory / (kind + ".json")), "different raw service result")
            count += result["effects"]
            for profile, values in result["groups"].items():
                rows.append({"comparison": name, "profile": profile, "metric": metric, "control": values["control"][metric],
                             "candidate": values["candidate"][metric], "gate": values[gate]})
    require(count == read(out / "COMPLETED.json")["effects"] == 11520, "incomplete original readbacks")
    return {"source": SPEC["source"], "effects": count, "rows": rows}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    stages = cli.add_subparsers(dest="action", required=True)
    for stage, params in (("prepare", ("source", "work", "previous", "out")), ("measure", ("work", "out")), ("review", ("out",))):
        sub = stages.add_parser(stage)
        for arg in params:
            sub.add_argument(arg, type=Path)
    parsed = cli.parse_args()
    if parsed.action == "prepare":
        prepare(parsed.source.resolve(), parsed.work.resolve(), parsed.previous.resolve(), parsed.out.resolve())
    elif parsed.action == "measure":
        measure(parsed.work.resolve(), parsed.out.resolve())
    else:
        print(json.dumps(review(parsed.out.resolve()), sort_keys=True, indent=2))
