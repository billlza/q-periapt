"""Compare verification reuse within a complete transport invocation on the selected release's packages."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

import prepared_point_service as prior

HERE = Path(__file__).resolve().parent
SPEC = prior.read(HERE / "request-roster-inputs.json")
PAIRS = {"signature-rosters": ("current-components", "request-rosters"), "020-rosters": ("released", "request-rosters"),
         "021-rosters": ("maintenance", "request-rosters")}
read, write, digest, require = prior.read, prior.write, prior.digest, prior.require


def apply(product, name, pin):
    path = HERE.parent / name
    require(digest(path) == pin, "different experimental patch " + name)
    subprocess.run(["patch", "-p1", "-f", "-i", path], cwd=product, check=True)


def prepare(source, work, baseline, out):
    registered = read(source / "SOURCES.json")
    require(digest(source / "SOURCES.json") == SPEC["source_inventory_sha256"]
            and SPEC["pairs"] == {name: list(pair) for name, pair in PAIRS.items()}, "different registered service")
    for name, expected in registered["files"].items():
        require(digest(source / name) == expected, "different original input " + name)
    require(read(baseline / "COMPLETED.json")["effects"] == 3840, "unfinished maintenance comparison")
    prior.check_pair(baseline, SPEC["baseline_inputs_sha256"])
    controls = read(baseline / "inputs.json")
    require({arm: row["binaries"]["concurrent_service"] for arm, row in controls.items()}
            == SPEC["original_control_executables"], "different released service controls")
    write(out / "BUILD_ENVIRONMENT.json", prior.READS["allocation"](work))
    arms = work / "arms"
    arms.mkdir()
    records = {}
    for mode in PAIRS["signature-rosters"]:
        dest = arms / mode
        shutil.copytree(source / "candidate", dest)
        product = dest / "product"
        for name in ("ready-observations.patch", "prepared-public-point.patch", "concurrent-signature-components.patch"):
            apply(product, name, SPEC["common_patches"][name])
        for name, versions in SPEC["runtime_files"].items():
            require(digest(product / name) == versions["before"], "different shipping roster input " + name)
        if mode == "request-rosters":
            apply(product, "transport-roster-reuse.patch", SPEC["patch_sha256"])
        version = "after" if mode == "request-rosters" else "before"
        rosters = {name: digest(product / name) for name in SPEC["runtime_files"]}
        require(rosters == {name: v[version] for name, v in SPEC["runtime_files"].items()}, "different roster treatment")
        wire = prior.READS["observer"](dest / "observer", "ready-reads")
        require(wire == SPEC["common_wire"], "different signed ingress")
        expected_signer = read(HERE / "signature-components-inputs.json")["after"]
        require(digest(product / "research/continuity-identity-candidate/src/crypto.rs") == expected_signer
                and all(digest(product / name) == pin for name, pin in SPEC["common_witness"].items()), "different common engine")
        records[mode] = dict(registered["arms"]["candidate"], treatment=mode, roster_files=rosters, signing_source=expected_signer,
                             wire=wire, witness_sources=SPEC["common_witness"], original_source=SPEC["source_inventory_sha256"])
    compiler = out / "compiler"
    compiler.mkdir()
    prior.LINUX["build"](arms, work, {"arms": records}, compiler)
    bins = {name: compiler / ("qual-" + name) for name in records}
    bins.update(released=baseline / "qual-control", maintenance=baseline / "qual-candidate")
    pins = {}
    for label, pair in PAIRS.items():
        directory = out / label
        directory.mkdir()
        identities = {}
        for arm, name in zip(("control", "candidate"), pair, strict=True):
            old = bins[name]
            dest = directory / ("qual-" + arm)
            dest.mkdir()
            identities[arm] = dict(read(old / "identity.json"), variant=arm)
            write(dest / "identity.json", identities[arm])
            shutil.copy2(old / "concurrent_service", dest / "concurrent_service")
        write(directory / "inputs.json", identities)
        pins[label] = digest(directory / "inputs.json")
        prior.check_pair(directory, pins[label])
    write(out / "PREMEASUREMENT.json", pins)


def verify_window(directory, label, kind, pin):
    def validate(row, identity):
        prior.LINUX["storage_readback"](row, identity)
        if row["profile"] == "witness" and identity.get("treatment") in PAIRS["signature-rosters"]:
            prior.READY["check_dispatch"](row, "grouped-advances")
    return prior.LINUX["COMPARE"]["verify"](argparse.Namespace(inputs=directory / "inputs.json", pin=pin,
                                              archive=directory / (kind + ".zip")), storage_readback=validate)


def measure(work, out):
    observed = prior.READS["allocation"](work)
    built = read(out / "BUILD_ENVIRONMENT.json")
    require(all(observed[k] == built[k] for k in ("cpus", "node", "mount")), "different build and timing allocations")
    write(out / "ENVIRONMENT.json", observed)
    pins = read(out / "PREMEASUREMENT.json")
    require(pins.keys() == PAIRS.keys(), "incomplete cohort")
    for label, pin in pins.items():
        prior.check_pair(out / label, pin)
    total = 0
    for label in PAIRS:
        directory = out / label
        for kind in ("offered", "throughput"):
            prior.LINUX["COMPARE"]["record"](argparse.Namespace(inputs=directory / "inputs.json", pin=pins[label],
                workload=kind, archive=directory / (kind + ".zip"), raw=work / (label + "-" + kind)))
            result = verify_window(directory, label, kind, pins[label])
            write(directory / (kind + ".json"), result)
            total += result["effects"]
    require(total == 11520, "incomplete original file effects")
    write(out / "COMPLETED.json", {"effects": total, "pins": pins, "job": os.environ["SLURM_JOB_ID"]})


def review(out):
    release = HERE / "evidence" / ("20261202-hamilton-" + SPEC["source"][:8])
    require(digest(release / "inputs.json") == SPEC["baseline_inputs_sha256"]
            and digest(release / "SOURCES.json") == SPEC["source_inventory_sha256"], "different maintenance source or binaries")
    originals = read(release / "inputs.json")
    pins = read(out / "PREMEASUREMENT.json")
    require(read(out / "COMPLETED.json")["pins"] == pins and pins.keys() == PAIRS.keys(), "different measured pairs")
    rows, total, candidate = [], 0, None
    for label, pair in PAIRS.items():
        directory = out / label
        require(digest(directory / "inputs.json") == pins[label], "different binary registration")
        identities = read(directory / "inputs.json")
        for arm, name in zip(("control", "candidate"), pair, strict=True):
            item = identities[arm]
            if name in ("released", "maintenance"):
                ref = originals["control" if name == "released" else "candidate"]
                require(item == dict(ref, variant=arm), "different frozen production control")
            else:
                index = "after" if name == "request-rosters" else "before"
                require(item["treatment"] == name and item["source_revision"] == SPEC["source"] and
                        item["original_source"] == SPEC["source_inventory_sha256"] and item["wire"] == SPEC["common_wire"]
                        and item["witness_sources"] == SPEC["common_witness"]
                        and item["signing_source"] == read(HERE / "signature-components-inputs.json")["after"]
                        and item["roster_files"] == {k: v[index] for k, v in SPEC["runtime_files"].items()},
                        "different verification or signing implementation")
        binary = identities["candidate"]["binaries"]["concurrent_service"]
        require(candidate in (None, binary), "different candidate between controls")
        candidate = binary
        for kind, metric, gate in (("offered", "offered_1k_epoch1_median_ms", "offered_latency_comparison"),
                                   ("throughput", "confirmed_per_second", "paired")):
            result = verify_window(directory, label, kind, pins[label])
            require(result == read(directory / (kind + ".json")), "different service readback")
            total += result["effects"]
            for profile, values in result["groups"].items():
                rows.append({"comparison": label, "profile": profile, "metric": metric, "control": values["control"][metric],
                             "candidate": values["candidate"][metric], "gate": values[gate]})
    require(total == read(out / "COMPLETED.json")["effects"] == 11520, "incomplete original effects")
    return {"source": SPEC["source"], "effects": total, "rows": rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    cmds = parser.add_subparsers(dest="stage", required=True)
    for name, fields in (("prepare", ("source", "work", "baseline", "out")), ("measure", ("work", "out")), ("review", ("out",))):
        command = cmds.add_parser(name)
        for field in fields:
            command.add_argument(field, type=Path)
    args = parser.parse_args()
    if args.stage == "prepare":
        prepare(args.source.resolve(), args.work.resolve(), args.baseline.resolve(), args.out.resolve())
    elif args.stage == "measure":
        measure(args.work.resolve(), args.out.resolve())
    else:
        print(json.dumps(review(args.out.resolve()), sort_keys=True, indent=2))
