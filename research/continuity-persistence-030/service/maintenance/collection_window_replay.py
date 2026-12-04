"""Replay the single bounded collection experiment on the integrated signed Witness dispatcher."""
import argparse
import hashlib
import json
import math
import re
import sys
from pathlib import Path
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
DATA = HERE / "evidence/20261204-dispatch-collection"
PRODUCT = "e30340ed6edcd78f43b9e57e278ce1227af5ce44"


def read(path):
    return json.loads(path.read_bytes())


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def require(value, message):
    if not value:
        raise ValueError(message)


def tests(root):
    records = read(root / "native-regressions.json")
    require({r["label"] for r in records} == {"engine-library", "reference-witness"}, "native test suites")
    runs = {}
    with ZipFile(root / "native-regressions.zip") as archive:
        require(sorted(archive.namelist()) == sorted(r["label"] + ".log" for r in records),
                "native test transcript inventory")
        for r in records:
            log = archive.read(r["label"] + ".log")
            require(digest(log) == r["log_sha256"] and r["source"] == PRODUCT and r["exit"] == 0,
                    "native test run")
            totals = re.findall(rb"test result: ok\. (\d+) passed; (\d+) failed; (\d+) ignored; "
                                rb"(\d+) measured; (\d+) filtered out;", log)
            eligible = [tuple(map(int, row)) for row in totals if int(row[0]) > 5]
            expected = (1471, 0, 0, 0, 0) if r["label"] == "engine-library" else (15, 0, 0, 0, 119)
            require(eligible == [expected], "native test census")
            runs[r["label"]] = expected[0]
    return runs


def orders(ratios, schedule, profile):
    orders = {"control_first": [], "candidate_first": []}
    for block in range(8):
        variants = [r["variant"] for r in schedule if r["block"] == block and r["profile"] == profile]
        require(sorted(variants) == ["candidate", "control"], "paired order")
        orders[variants[0] + "_first"].append(ratios[block])
    require(all(len(values) == 4 for values in orders.values()), "counterbalanced order")
    return orders


def verify(data, readers):
    pins = read(data / "INVENTORY.json")
    require(set(pins) == {p.relative_to(data).as_posix() for p in data.rglob("*")
                          if p.is_file() and p.name != "INVENTORY.json"}, "input inventory")
    for name, ref in pins.items():
        binary = (data / name).read_bytes()
        require(len(binary) == ref["bytes"] and digest(binary) == ref["sha256"], name)
    design = read(data / "DESIGN.json")
    require(design["product"] == PRODUCT and design["limits"] == {
        "frames": 4, "polls_per_ready_group": 1, "microseconds_requested": 1000,
        "minimum_complete_frames_before_poll": 2}, "collection design")
    pair = data / "pair"
    inputs = read(pair / "inputs.json")
    with ZipFile(data / "dispatcher-sources.zip") as src:
        require(set(src.namelist()) == {"control.rs", "candidate.rs"}, "dispatcher file set")
        before, after = src.read("control.rs"), src.read("candidate.rs")
        for side, blob in (("control", before), ("candidate", after)):
            require(digest(blob) == design["observer_sha256"][side]
                    == inputs[side]["collection_policy"]["observer"], "dispatcher bytes")
        definition = b"const COLLECTION_WINDOW: Duration = Duration::from_micros(0);"
        require(before.count(definition) == 1 and before.replace(definition,
                b"const COLLECTION_WINDOW: Duration = Duration::from_micros(1000);") == after,
                "control and candidate differ outside the registered duration")
    for side, pin in inputs.items():
        require(pin["product_revision"] == PRODUCT and pin["collection_policy"]["design"] == digest(
                (data / "DESIGN.json").read_bytes()), "product selection")
    sys.path.insert(0, str(readers))
    import mixed_witness_service as study

    readback = []
    counts = {}
    effects = 0
    compared = digest((pair / "inputs.json").read_bytes())
    for kind, metric, decision in (("offered", "offered_1k_epoch1_median_ms", "offered_latency_comparison"),
                                   ("throughput", "confirmed_per_second", "paired")):
        result = study.window("mac", pair, kind, compared, candidate_mode="p256-basepoint")
        require(result == read(pair / (kind + ".json")) and result["cohorts"] == 32, "real service replay")
        effects += result["effects"]
        environment = read(pair / (kind + "-environment.json"))
        require(all("AC Power" in environment[k]["power"] for k in ("before", "after")), "AC power")
        names = ("collection_waits", "collection_poll_ns", "additional_frames", "selections_saved",
                 "group_selections")
        totals = {side: dict.fromkeys(names, 0) for side in inputs}
        with ZipFile(pair / (kind + ".zip")) as archive:
            schedule = json.loads(archive.read("schedule.json"))
            for run in schedule:
                if run["profile"] != "witness":
                    continue
                side = run["variant"]
                entry = study.COMPARE["READ"]["tag"](run) + "/result.json"
                row = json.loads(archive.read(entry))
                start, end = row["witness_before"], row["witness_after"]
                waits = end["collection_waits"] - start["collection_waits"]
                added = end["additional_frames"] - start["additional_frames"]
                non_singleton = sum(end["ready_widths"][1:]) - sum(start["ready_widths"][1:])
                require(0 <= waits <= non_singleton and 0 <= added <= 2 * waits,
                        "additional collection exceeded its group bounds")
                for key in ("collection_waits", "collection_poll_ns", "additional_frames", "group_selections"):
                    delta = end[key] - start[key]
                    require(type(delta) is int and delta >= 0, "queue counter " + key)
                    if (side == "control" or kind == "offered") and key != "group_selections":
                        require(delta == 0, "singleton or immediate dispatcher waited")
                    totals[side][key] += delta
                totals[side]["selections_saved"] += study.command_counts(row)["selections_saved"]
            for label, group in result["groups"].items():
                comparison = group[decision]
                a, b = group["control"][metric], group["candidate"][metric]
                require(math.isclose(b / a, comparison["pooled_ratio"], rel_tol=1e-12),
                        "pooled comparison")
                profile = label.split("-")[0]
                readback.append({"profile": label, "metric": metric, "control": a, "candidate": b,
                                 "ratio": comparison["pooled_ratio"],
                                 "blocks_at_target": comparison["blocks_meeting_target"],
                                 "order_ratios": orders(comparison["block_ratios"], schedule, profile)})
        counts[kind] = totals
    require(effects == 3840 and counts == read(data / "COLLECTION.json"), "effects or collection census")
    require(counts["throughput"]["candidate"]["collection_waits"] > 0, "new policy did not execute")
    return {"product": PRODUCT, "effects": effects, "native_tests": tests(data),
            "rows": readback, "counts": counts}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=DATA)
    parser.add_argument("--readers", type=Path, default=HERE)
    args = parser.parse_args()
    print(json.dumps(verify(args.data.resolve(), args.readers.resolve()), indent=2, sort_keys=True))
