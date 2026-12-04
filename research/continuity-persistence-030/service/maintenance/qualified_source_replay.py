"""Replay the source-qualified macOS deadline, service and dispatcher observations."""
import argparse
import hashlib
import json
import math
import subprocess
import sys
import tempfile
from pathlib import Path
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
DATA = HERE / "evidence/20261204-qualified-mac"
CONTROL = "189463d2eb15cb536f8760231a7c60b075f5da29"
CANDIDATE = "e30340ed6edcd78f43b9e57e278ce1227af5ce44"


def require(ok, message):
    if not ok:
        raise ValueError(message)


def read(path):
    return json.loads(path.read_bytes())


def digest(data):
    return hashlib.sha256(data).hexdigest()


def check_observers(data, design):
    with ZipFile(data / "observer-sources.zip") as archive:
        expected = {}
        for variant, members in design["workload"]["arms"].items():
            for name, sha in members.items():
                expected[variant + "/observer/" + name] = sha
        require(sorted(archive.namelist()) == sorted(expected), "observer input inventory")
        for name, sha in expected.items():
            require(digest(archive.read(name)) == sha, "observer source changed: " + name)
    require(set(design["workload"]["differences"]) == {"tests/observer_io.rs"},
            "registered application workloads differ")


def deadline_results(data, inventory):
    package = data / "deadlines.zip"
    with ZipFile(package) as archive:
        reader = archive.read("replay_deadlines.py")
    require(digest(reader) == inventory["deadline_reader_sha256"], "deadline reader identity")
    with tempfile.TemporaryDirectory() as td:
        path = Path(td) / "replay_deadlines.py"
        path.write_bytes(reader)
        output = subprocess.check_output([sys.executable, "-I", "-S", "-B", str(path), str(package)])
    result = json.loads(output)
    require(result["prior-030"]["exit"] != 0 and len(result) == 5, "missing timeout control")
    return result


def verify_phases(data, study, phase_names):
    reports = read(data / "phases/PHASES.json")
    plan = read(data / "phases/PLAN.json")
    require(reports["source"] == CANDIDATE and plan["source"] == CANDIDATE
            and reports["plan_sha256"] == digest((data / "phases/PLAN.json").read_bytes()),
            "phase source")
    durations = dict.fromkeys(phase_names, 0)
    handler, confirmed = 0, 0
    require([r["lanes"] for r in reports["windows"]] == [1, 4, 4, 1], "phase design")
    with ZipFile(data / "phases/transcripts.zip") as archive:
        names = [f"{i}/{name}" for i in range(4) for name in ("stdout", "stderr")]
        require(sorted(archive.namelist()) == sorted(names), "phase transcript inventory")
        transcripts = {name: archive.read(name) for name in names}
    for record in reports["windows"]:
        folder = data / "phases" / str(record["index"])
        row = read(folder / "result.json")
        require(record["result_sha256"] == digest((folder / "result.json").read_bytes())
                and record["receiver_archive_sha256"] == digest((folder / "effects.zip").read_bytes()),
                "phase input bytes")
        require(row["profile"] == "witness" and row["lanes"] == record["lanes"]
                and "AC Power" in record["environment"]["before"]["power"]
                and "AC Power" in record["environment"]["after"]["power"], "phase host or profile")
        require(not transcripts[f"{record['index']}/stderr"]
                and b"1 passed; 0 failed; 0 ignored;" in transcripts[f"{record['index']}/stdout"],
                "phase execution")
        with ZipFile(folder / "effects.zip") as archive:
            files = archive.namelist()
            count = study.COMPARE["READ"]["concurrent"](archive, files, "", row, False, True)["effects"]
            require(count == len(set(files)) == len(files) == 24 * row["lanes"] == record["effects"],
                    "phase receiver readback")
        study.roster.prior.READY["check_dispatch"](row, "grouped-advances")
        require(study.command_counts(row) == record["groups"], "phase command inventory")
        delta = row["witness_after"]["handle_ns"] - row["witness_before"]["handle_ns"]
        require(delta == record["handler_ns"] and row["elapsed_ns"] == record["service_ns"],
                "phase handler interval")
        accum = 0
        for name, start, end in zip(phase_names, *row["witness_phases"], strict=True):
            calls, ns = end[0] - start[0], end[1] - start[1]
            require(calls > 0 and ns > 0 and record["phases"][name] == {"calls": calls, "ns": ns},
                    "phase counter " + name)
            accum += ns
            if row["lanes"] == 4:
                durations[name] += ns
        require(accum <= delta <= row["elapsed_ns"], "overlapping phase intervals")
        if row["lanes"] == 4:
            handler += delta
            confirmed += count
    require(reports["effects"] == 240 and confirmed == 192, "phase effect census")
    return {name: {"ms_per_confirmation": time / 1e6 / confirmed, "handler_share": time / handler}
            for name, time in durations.items()}


def verify(data, readers):
    inventory = read(data / "INVENTORY.json")
    for name, identity in inventory["files"].items():
        payload = (data / name).read_bytes()
        require(len(payload) == identity["bytes"] and digest(payload) == identity["sha256"], name)
    require({p.relative_to(data).as_posix() for p in data.rglob("*") if p.is_file()}
            == set(inventory["files"]) | {"INVENTORY.json"}, "input file inventory")
    for name, sha in inventory["readers"].items():
        require(digest((readers / name).read_bytes()) == sha, "registered reader " + name)
    sys.path.insert(0, str(readers))
    import mixed_witness_service as study
    from witness_time import handler_times

    design = read(data / "DESIGN.json")
    require(design["source"]["control"]["revision"] == CONTROL
            and design["source"]["candidate"]["revision"] == CANDIDATE, "product sources")
    require((design["blocks"], design["qualifying_blocks"], design["p50_ratio_maximum"],
             design["rate_ratio_minimum"]) == (8, 7, 0.70, 2.0), "decision thresholds")
    check_observers(data, design)
    deadlines = deadline_results(data, inventory)
    cohort = data / "pair"
    pin = digest((cohort / "inputs.json").read_bytes())
    binaries = read(cohort / "inputs.json")
    for side in ("control", "candidate"):
        require(binaries[side]["product_revision"] == design["source"][side]["revision"]
                and binaries[side]["product_tree"] == design["source"][side]["tree"]
                and binaries[side]["workload_sources"] == digest((data / "DESIGN.json").read_bytes()),
                "compiled cohort metadata")
    rows, effects = [], 0
    for kind, metric, decision in (("offered", "offered_1k_epoch1_median_ms", "offered_latency_comparison"),
                                   ("throughput", "confirmed_per_second", "paired")):
        current = study.window("mac", cohort, kind, pin, candidate_mode="p256-basepoint")
        require(current == read(cohort / (kind + ".json")) and current["cohorts"] == 32,
                "service archive replay " + kind)
        environment = read(cohort / (kind + "-environment.json"))
        require(all("AC Power" in environment[endpoint]["power"] for endpoint in ("before", "after"))
                and environment["before"]["model"] == environment["after"]["model"],
                "service power and host observation")
        effects += current["effects"]
        for profile, values in current["groups"].items():
            result = values[decision]
            control, candidate = values["control"][metric], values["candidate"][metric]
            require(math.isclose(candidate / control, result["pooled_ratio"], rel_tol=1e-12),
                    "pooled ratio")
            qualifies = (lambda v: v <= 0.7) if kind == "offered" else (lambda v: v >= 2)
            count = sum(qualifies(v) for v in result["block_ratios"])
            require(len(result["block_ratios"]) == 8 and count == result["blocks_meeting_target"]
                    and result["gate"] == (qualifies(result["pooled_ratio"]) and count >= 7),
                    "paired gate")
            rows.append({"profile": profile, "metric": metric, "control": control, "candidate": candidate,
                         "ratio": result["pooled_ratio"], "blocks_at_target": count, "passed": result["gate"]})
    require(effects == 3840, "service effect census")
    handler = handler_times(cohort / "throughput.zip", "021", read(cohort / "throughput.json"))
    require(handler == read(cohort / "handler.json"), "serialized handler readback")
    arms = handler["arms"]
    target = 2 * arms["control"]["actual_confirmed_per_second"]
    ceiling = arms["candidate"]["ceiling_at_observed_handler_cost_per_second"]
    return {"control": CONTROL, "candidate": CANDIDATE, "service_effects": effects,
            "service": rows, "deadlines": deadlines, "witness_target_per_second": target,
            "ceiling_at_observed_handler_cost_per_second": ceiling,
            "minimum_handler_reduction": max(0, 1 - ceiling / target),
            "phase_effects": 240, "four_pair_phases": verify_phases(
                data, study, ("image", "authentication", "persistence", "reply_signing"))}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=DATA)
    parser.add_argument("--readers", type=Path, default=HERE, help="maintenance reader source directory")
    args = parser.parse_args()
    print(json.dumps(verify(args.data.resolve(), args.readers.resolve()), indent=2, sort_keys=True))
