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


def engine_inputs(mode):
    column = {"current-components": "before", "request-rosters": "after"}[mode]
    return {"roster_files": {name: row[column] for name, row in SPEC["runtime_files"].items()},
            "signing_source": read(HERE / "signature-components-inputs.json")["after"],
            "wire": SPEC["common_wire"], "witness_sources": SPEC["common_witness"]}


def source_selection(original):
    records = {mode: dict(original, treatment=mode, original_source=SPEC["source_inventory_sha256"],
                          **engine_inputs(mode)) for mode in PAIRS["signature-rosters"]}
    return {"arms": records, "design_sha256": digest(HERE / "request-roster-inputs.json")}


def configure_arm(product, observer, mode):
    expected = engine_inputs(mode)
    for name in ("ready-observations.patch", "prepared-public-point.patch", "concurrent-signature-components.patch"):
        apply(product, name, SPEC["common_patches"][name])
    for name, versions in SPEC["runtime_files"].items():
        require(digest(product / name) == versions["before"], "different shipping roster input " + name)
    if mode == "request-rosters":
        apply(product, "transport-roster-reuse.patch", SPEC["patch_sha256"])
    require(all(digest(product / name) == pin for name, pin in expected["roster_files"].items()),
            "different roster treatment")
    require(prior.READS["observer"](observer, "ready-reads") == expected["wire"], "different signed ingress")
    require(digest(product / "research/continuity-identity-candidate/src/crypto.rs") == expected["signing_source"]
            and all(digest(product / name) == pin for name, pin in expected["witness_sources"].items()),
            "different common engine")
    return expected


def mac_controls():
    path = HERE / "evidence/20261202-release-25c009c5/020-maintenance/inputs.json"
    require(digest(path) == "ce8bdaffd4150668d0219ec1592af42b744cb9d9a61e4dd25435acd44c1ab2e3",
            "different original Mac release or maintenance control")
    return read(path)


def check_mac_pair(pair, control):
    original = mac_controls()
    require(pair["control"] == dict(original[control], variant="control"), "different native Mac control")
    candidate = pair["candidate"]
    maintenance = original["candidate"]
    require(candidate["treatment"] == "request-rosters" and candidate["variant"] == "candidate"
            and candidate["roster_sources"] == engine_inputs("request-rosters")
            and all(candidate[key] == maintenance[key] for key in
                    ("product_revision", "product_archives", "release_lock", "rustc", "scheduler", "workload_sources", "sink", "mode")),
            "different Mac package sources, workload or engine")


def stage_sources(source, arms):
    registered = read(source / "SOURCES.json")
    require(digest(source / "SOURCES.json") == SPEC["source_inventory_sha256"]
            and SPEC["pairs"] == {name: list(pair) for name, pair in PAIRS.items()}, "different registered service")
    for name, expected in registered["files"].items():
        require(digest(source / name) == expected, "different original input " + name)
    selection = source_selection(registered["arms"]["candidate"])
    arms.mkdir()
    for mode in selection["arms"]:
        dest = arms / mode
        shutil.copytree(source / "candidate", dest)
        configure_arm(dest / "product", dest / "observer", mode)
    write(arms / "SOURCES.json", selection)
    return selection


def prepare(source, work, baseline, out):
    require(read(baseline / "COMPLETED.json")["effects"] == 3840, "unfinished maintenance comparison")
    prior.check_pair(baseline, SPEC["baseline_inputs_sha256"])
    controls = read(baseline / "inputs.json")
    require({arm: row["binaries"]["concurrent_service"] for arm, row in controls.items()}
            == SPEC["original_control_executables"], "different released service controls")
    write(out / "BUILD_ENVIRONMENT.json", prior.READS["allocation"](work))
    arms = work / "arms"
    selection = stage_sources(source, arms)
    shutil.copyfile(arms / "SOURCES.json", out / "SOURCES.json")
    compiler = out / "compiler"
    compiler.mkdir()
    prior.LINUX["build"](arms, work, selection, compiler)
    bins = {name: compiler / ("qual-" + name) for name in selection["arms"]}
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


def review(out, *, frozen=False):
    release = HERE / "evidence" / ("20261202-hamilton-" + SPEC["source"][:8])
    require(digest(release / "inputs.json") == SPEC["baseline_inputs_sha256"]
            and digest(release / "SOURCES.json") == SPEC["source_inventory_sha256"], "different maintenance source or binaries")
    originals = read(release / "inputs.json")
    selected = source_selection(read(release / "SOURCES.json")["arms"]["candidate"])
    require(read(out / "SOURCES.json") == selected, "different experimental build inventory")
    source_pin = digest(out / "SOURCES.json")
    pins = read(out / "PREMEASUREMENT.json")
    require(read(out / "COMPLETED.json")["pins"] == pins and pins.keys() == PAIRS.keys(), "different measured pairs")
    if frozen:
        registration = read(HERE / "request-roster-replication.json")
        require(pins == registration["premeasurement"] and source_pin == registration["inventory_sha256"]
                and SPEC["source"] == registration["source"], "changed frozen experiment inputs")
    rows, total, candidate = [], 0, None
    for label, pair in PAIRS.items():
        directory = out / label
        require(digest(directory / "inputs.json") == pins[label], "different binary registration")
        identities = read(directory / "inputs.json")
        if frozen:
            require({arm: item["binaries"]["concurrent_service"] for arm, item in identities.items()}
                    == registration["executables"][label], "changed frozen executable")
        for arm, name in zip(("control", "candidate"), pair, strict=True):
            item = identities[arm]
            if name in ("released", "maintenance"):
                ref = originals["control" if name == "released" else "candidate"]
                require(item == dict(ref, variant=arm), "different frozen production control")
            else:
                require(item["variant"] == arm and item["source_inventory"] == source_pin
                        and all(item[key] == value for key, value in selected["arms"][name].items()),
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


def replay_all():
    from lane_budget import calculate
    from results import summarize
    from roster_work import review as count_work
    from witness_time import timings

    evidence = HERE / "evidence"
    suffix = SPEC["source"][:8]
    runs = {}
    for host, folder in (("hamilton", "hamilton-request-rosters"), ("hamilton-repeat", "hamilton-request-rosters-repeat"),
                         ("macos", "macos-request-rosters")):
        root = evidence / f"20261203-{folder}-{suffix}"
        linux = host != "macos"
        if linux:
            result = review(root, frozen=True)
            require(result == read(root / "READBACK.json"), "changed Linux readback")
            runs[host] = result["effects"]
            throughput = root / "021-rosters/throughput.zip"
        else:
            result = summarize(root, "request-rosters")
            require(result == read(root / "results.json"), "changed Mac readback")
            runs[host] = result["independently_reopened_effects"]
            throughput = root / "021-rosters-throughput.zip"
        require(timings(root, "021-rosters", roster_linux=linux) == read(root / "WITNESS_TIME.json"),
                "changed Witness accounting for " + host)
        require(calculate(throughput) == read(root / "LANE_BUDGET.json"), "changed lane accounting for " + host)
    counts = evidence / f"20261203-hamilton-roster-work-{suffix}"
    work = count_work(counts)
    require(work == read(counts / "COUNTS.json") and work["effects"] == read(HERE / "roster-count-inputs.json")["expected_effects"],
            "changed diagnostic receiver effects or counters")
    return {"source": SPEC["source"], "timed_effects_by_run": runs, "timed_effects": sum(runs.values()),
            "diagnostic_effects": work["effects"], "measured_roster_work": work["rows"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    cmds = parser.add_subparsers(dest="stage", required=True)
    cmds.add_parser("replay", help="reopen the frozen Linux, Mac and work-count evidence")
    for name, fields in (("prepare", ("source", "work", "baseline", "out")), ("measure", ("work", "out")), ("review", ("out",))):
        command = cmds.add_parser(name)
        for field in fields:
            command.add_argument(field, type=Path)
        if name == "review":
            command.add_argument("--frozen", action="store_true", help="check the registered Hamilton binaries")
    args = parser.parse_args()
    if args.stage == "prepare":
        prepare(args.source.resolve(), args.work.resolve(), args.baseline.resolve(), args.out.resolve())
    elif args.stage == "measure":
        measure(args.work.resolve(), args.out.resolve())
    elif args.stage == "review":
        print(json.dumps(review(args.out.resolve(), frozen=args.frozen), sort_keys=True, indent=2))
    else:
        print(json.dumps(replay_all(), sort_keys=True, indent=2))
