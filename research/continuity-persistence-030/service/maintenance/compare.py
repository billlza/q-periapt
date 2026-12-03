"""Run and independently replay the registered one- and four-pair comparisons."""

import argparse
import hashlib
import json
import re
import runpy
import shutil
import sys
import zipfile
from collections import defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
SERVICE = HERE.parent
# The historical reader shares the repository's strict evidence decoder.
sys.dont_write_bytecode = True
sys.path.insert(0, str(SERVICE.parents[2] / "artifact"))
COLLECT = runpy.run_path(str(SERVICE / "collect.py"))
READ = runpy.run_path(str(SERVICE / "readback.py"))
WORKLOADS = {"offered": (1, "offered"), "throughput": (4, "primary")}
BUILD = runpy.run_path(str(HERE / "build.py"))
PROFILES = ("local", "witness")


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def load(path):
    return READ["read_json"](path.read_bytes(), path.name)


def save(path, value):
    with path.open("x") as out:
        json.dump(value, out, indent=2, sort_keys=True)
        out.write("\n")


def pin(args):
    directory = args.out.resolve()
    directory.mkdir(mode=0o700)
    identities = {}
    released = load(SERVICE / "dependencies/coalescing-sources.json")["merged"][
        "binaries"
    ]["qualification"]["control"]
    package_names = {
        "q-periapt-" + part
        for part in (
            "mlkem-native-sys",
            "core",
            "kem",
            "sig",
            "backends",
            "policy",
            "sdk",
            "host-store",
            "rustls",
            "ffi",
            "wasm",
            "cli",
            "continuity",
        )
    }
    for label, source in (("control", args.control), ("candidate", args.candidate)):
        identity = load(source / "identity.json")
        require(
            identity["mode"] == "qualification", "use the independently enrolled pairs"
        )
        if "treatment" not in identity:
            require(
                identity["variant"] == "control" and identity["binaries"] == released,
                "the released control does not match its known digests",
            )
        else:
            source_pin = {
                "maintenance": BUILD["BASE_STORAGE"],
                "preenrolled": BUILD["RESEARCH_STORAGE"],
                "terminal-full": BUILD["BASE_STORAGE"],
                "terminal-direct": BUILD["BASE_STORAGE"],
                "mixed-order": load(HERE / "mixed-order-inputs.json")["mixed-order"][BUILD["STORAGE"]],
                "direct-full": BUILD["BASE_STORAGE"],
                "current-keccak": BUILD["BASE_STORAGE"],
                "request-rosters": BUILD["BASE_STORAGE"],
            }
            require(
                identity["scheduler"] == source_pin[identity["treatment"]],
                "unregistered storage source",
            )
            completion = {"terminal-full": "terminal", "direct-full": "direct", "terminal-direct": "terminal-direct", "mixed-order": "mixed-order"}.get(
                identity["treatment"]
            )
            expected_files = (
                load(HERE / (completion + "-inputs.json"))[completion] if completion else None
            )
            require(
                identity.get("file_completion_sources") == expected_files,
                "unregistered file-completion source",
            )
            if identity["treatment"] == "current-keccak":
                require(
                    identity.get("permutation_sources")
                    == load(HERE / "permutation-inputs.json")
                    and re.fullmatch(
                        r"[0-9a-f]{64}", identity.get("original_observer_lock", "")
                    ),
                    "unregistered SHAKE permutation source or base lock",
                )
            require(
                set(identity.get("product_archives", {})) == package_names
                and all(
                    re.fullmatch(r"[a-f0-9]{64}", sha)
                    for sha in identity["product_archives"].values()
                ),
                "the measurement needs installed 0.2.1 archives",
            )
            require(
                identity["workload_sources"] == digest(HERE / "observer-inputs.json"),
                "unregistered workloads",
            )
        identity["variant"] = label
        dest = directory / ("qual-" + label)
        dest.mkdir()
        for name, expected in identity["binaries"].items():
            require(
                name in ("concurrent_service", "journal_lifecycle")
                and digest(source / name) == expected,
                "different workload executable",
            )
            shutil.copy2(source / name, dest / name)
        save(dest / "identity.json", identity)
        identities[label] = identity
    left, right = identities["control"], identities["candidate"]
    pair = (left.get("treatment", "released"), right.get("treatment", "released"))
    require(
        pair
        in (
            ("released", "maintenance"),
            ("maintenance", "preenrolled"),
            ("released", "preenrolled"),
            ("released", "terminal-full"),
            ("maintenance", "terminal-full"),
            ("released", "direct-full"),
            ("maintenance", "direct-full"),
            ("released", "terminal-direct"),
            ("maintenance", "terminal-direct"),
            ("released", "mixed-order"),
            ("maintenance", "mixed-order"),
            ("released", "current-keccak"),
            ("maintenance", "current-keccak"),
            ("released", "request-rosters"),
            ("maintenance", "request-rosters"),
        ),
        "invalid pair of service implementations",
    )
    require(left["rustc"] == right["rustc"], "different compilers")
    if pair[1] == "request-rosters":
        import request_roster_service as rosters

        rosters.check_mac_pair(identities, "control" if pair[0] == "released" else "candidate")
    elif pair == ("maintenance", "current-keccak"):
        require(
            left["product_archives"] == right["product_archives"]
            and left["release_lock"] == right["original_observer_lock"]
            and left["scheduler"] == right["scheduler"]
            and left["release_lock"] != right["release_lock"],
            "the permutation treatment is not isolated",
        )
    elif pair[0] == "maintenance":
        require(
            left["product_archives"] == right["product_archives"]
            and left["release_lock"] == right["release_lock"]
            and (left["scheduler"], left.get("file_completion_sources"))
            != (right["scheduler"], right.get("file_completion_sources")),
            "the storage treatment is not isolated",
        )
    save(directory / "inputs.json", identities)


def validate_media(result, identity):
    if "treatment" not in identity:
        require("media_io" not in result, "legacy observer unexpectedly changed")
        return
    metrics = result["media_io"]
    require(
        len(metrics) == 4 and all(type(n) is int and n >= 0 for n in metrics),
        "invalid media counts",
    )
    ordered, returned, requested, flushed = metrics
    require(
        0 < returned <= ordered and returned <= requested and 0 < flushed <= requested,
        "the physical default or its completion did not execute",
    )
    if result["profile"] == "witness" and identity["treatment"] == "request-rosters":
        import request_roster_service as rosters

        rosters.prior.READY["check_dispatch"](result, "grouped-advances")
    return metrics


def record(args):
    require(digest(args.inputs) == args.pin, "comparison inputs have changed")
    pins = load(args.inputs)
    lanes, _ = WORKLOADS[args.workload]
    binaries = args.inputs.parent
    for variant, expected in pins.items():
        require(
            load(binaries / ("qual-" + variant) / "identity.json") == expected,
            "binary identity differs",
        )
    # The collector starts one measured process at a time and stops at every failure.
    COLLECT["run"](binaries.resolve(), args.raw.resolve(), "qualification", 8, [lanes])
    collect = READ["collect"]
    # This registration names a new archive. Legacy design definitions are untouched.
    collect.__globals__["DESIGNS"][args.workload] = (
        "qualification",
        8,
        [lanes],
        "files",
    )
    collect(args.archive, args.raw, args.workload, binaries)


def verify(args, *, storage_readback=validate_media):
    require(digest(args.inputs) == args.pin, "wrong pinned inputs")
    pins = load(args.inputs)
    result_groups = defaultdict(lambda: defaultdict(dict))
    negatives = {}
    evidence_count = 0
    media = defaultdict(list)
    with zipfile.ZipFile(args.archive) as archive:
        names = archive.namelist()
        expected = {"design.json", "schedule.json"}
        require(
            archive.testzip() is None and len(names) == len(set(names)),
            "damaged archive or repeated member",
        )
        design = READ["read_json"](archive.read("design.json"), "design")
        workload = design["name"]
        lanes, summary = WORKLOADS[workload]
        require(
            design["binaries"] == pins,
            "archive inputs differ from the pre-run selection",
        )
        schedule = READ["read_json"](archive.read("schedule.json"), "schedule")
        require(
            schedule == COLLECT["make_schedule"]("qualification", 8, [lanes]),
            "paired schedules differ",
        )
        for row in schedule:
            arm = row["variant"]
            profile = row["profile"]
            block = row["block"]
            pre = READ["tag"](row) + "/"
            for n in ("stdout", "stderr", "run.json", "result.json"):
                expected.add(pre + n)
            run = READ["read_json"](archive.read(pre + "run.json"), pre + "run")
            res = READ["read_json"](archive.read(pre + "result.json"), pre + "result")
            require(
                all(run[k] == v for k, v in row.items())
                and run["test"] == "measure_concurrent_service"
                and run["exit"] == 0
                and run["binary_sha256"] == pins[arm]["binaries"]["concurrent_service"]
                and not archive.read(pre + "stderr")
                and b"1 passed; 0 failed; 0 ignored;" in archive.read(pre + "stdout")
                and res["lanes"] == lanes
                and res["profile"] == profile,
                "failed or relabelled run",
            )
            treatment = "treatment" in pins[arm]
            values = READ["concurrent"](archive, names, pre, res, False, treatment)
            effects = {name for name in names if name.startswith(pre + "effects/")}
            require(
                len(effects) == values["effects"]
                and all(
                    re.fullmatch(re.escape(pre) + r"effects/[0-9]+/[a-f0-9]{64}", n)
                    for n in effects
                ),
                "receiver effect inventory differs",
            )
            expected.update(effects)
            evidence_count += len(effects)
            storage = storage_readback(res, pins[arm])
            if storage is not None:
                media[profile + "-" + arm].append(storage)
            if (arm, profile) not in negatives:
                negatives[(arm, profile)] = READ["changed_concurrent_records"](
                    archive, names, pre, res, False, treatment
                )
            result_groups[(lanes, profile)][arm][block] = values
        require(set(names) == expected, "unexpected public evidence member")
    groups = READ["summarize"](result_groups, summary)
    return {
        "workload": workload,
        "pin": args.pin,
        "archive_sha256": digest(args.archive),
        "cohorts": len(schedule),
        "effects": evidence_count,
        "groups": groups,
        "media_per_block": dict(media),
        "changed_record_controls": {
            arm + "-" + profile: checks for (arm, profile), checks in negatives.items()
        },
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    prepare = commands.add_parser("pin")
    for key in ("control", "candidate", "out"):
        prepare.add_argument(key, type=Path)
    for mode in ("record", "verify"):
        command = commands.add_parser(mode)
        command.add_argument("inputs", type=Path)
        command.add_argument("--pin", required=True)
        command.add_argument("archive", type=Path)
        if mode == "record":
            command.add_argument("raw", type=Path)
            command.add_argument("workload", choices=WORKLOADS)
    args = parser.parse_args()
    if args.command == "pin":
        pin(args)
    elif args.command == "record":
        record(args)
    else:
        print(json.dumps(verify(args), sort_keys=True, indent=2))
