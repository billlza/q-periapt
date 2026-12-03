"""Replay the original receiver records, Witness accounting and qualification evidence offline."""
from datetime import datetime
from math import isclose
from pathlib import Path
from statistics import median
from zipfile import ZipFile
import json

import mixed_witness_phases as phases
import mixed_witness_service as study
from witness_time import handler_times

HERE = Path(__file__).resolve().parent
CAPTURE = HERE / "evidence/20261203-mixed-witness"
read, require, digest = study.read, study.require, study.digest
TESTS = {
    "mixed_receipts_bind_each_attempt_and_reopen_both_original_advances": 1,
    "ineligible_duplicate_unauthorized_and_expired_members_leave_prior_state": 1,
    "cancellation_and_lost_signer_reconcile_at_opposite_sides_of_selection": 1,
    "process_kill_before_and_after_commit_recovers_the_complete_selection": 1,
    "each_sync_fault_reopens_either_all_selected_heads_or_all_predecessors": 1,
    "ready_observations_": 2,
}


def inventory(folder):
    return {str(path.relative_to(folder)): digest(path) for path in sorted(folder.rglob("*"))
            if path.is_file() and path != folder / "PROVENANCE.json"}


def check_inventory(folder):
    record = read(folder / "PROVENANCE.json")
    require(record["files"] == inventory(folder), "capture inventory mismatch in " + folder.name)
    return record


def slurm(record, job, cpus):
    require(len(record) == 6 and record[:3] == [job, "COMPLETED", "0:0"]
            and record[4] == str(cpus) and record[5].startswith("cn"), "unexpected Slurm receipt")


def environment(data, host, job, labels=study.LABELS):
    initial = read(data / "ENVIRONMENT.json")
    last = initial
    for label in labels:
        for kind in ("offered","throughput"):
            ends = read(data / label / (kind + "-environment.json"))
            require(set(ends) == {"before","after"}, "missing environment boundary")
            for current in (ends["before"], ends["after"]):
                if host == "linux":
                    require(current == initial and current["job"] == job and len(set(current["cpus"])) == 128
                            and current["mount"][1] == "xfs" and current["node"].split(".")[0] == "cn120",
                            "different timing allocation")
                else:
                    require(current["model"] == initial["model"] and current["system"] == initial["system"]
                            and "AC Power" in current["power"] and current["available_bytes"] > 0
                            and len(current["load"]) == 3 and all(x >= 0 for x in current["load"])
                            and datetime.fromisoformat(current["time"]) > datetime.fromisoformat(last["time"]),
                            "different Mac environment or boundary order")
                last = current
    if host == "linux":
        built = read(data / "BUILD_ENVIRONMENT.json")
        require(all(built[k] == initial[k] for k in ("node","mount","cpus")), "different native build host")


def handler(data):
    result = {}
    for label in study.LABELS:
        path = data / label / "throughput.zip"
        result[label] = handler_times(path,label,read(path.with_suffix(".json")))
    return result


def compare_raw_times(data, rows):
    """Recompute paired decisions directly from the original per-message and wall clocks."""
    spec = study.SPEC
    for row in rows:
        profile, workload = row["profile"].split("-")
        offered = workload == "C1"
        lanes = 1 if offered else 4
        counts = spec["paired_blocks"]
        kind = "offered" if offered else "throughput"
        rates, blocks = {}, {}
        with ZipFile(data / row["control_name"] / (kind + ".zip")) as raw:
            for arm in ("control","candidate"):
                times, elapsed, window_rates = [], [], []
                for block in range(counts):
                    value = json.loads(raw.read(f"{block}-{profile}-{lanes}-{arm}/result.json"))
                    require(value["confirmed"] == 24 * lanes and value["lanes"] == lanes
                            and all(lane["rekey_ns"] > 0 for lane in value["workloads"]), "different work in paired interval")
                    deltas = [event["confirmed_ns"] - event["offered_ns"] for lane in value["workloads"]
                              for event in lane["rows"] if (event["epoch"],event["payload"],event["ad"]) == (1,1024,32)]
                    require(len(deltas) == 4 * lanes and min(deltas) > 0 and value["elapsed_ns"] > 0,
                            "different clock or application sample")
                    times.extend(deltas)
                    elapsed.append(value["elapsed_ns"])
                    window_rates.append(median(deltas) / 1e6 if offered else 24 * lanes * 1e9 / elapsed[-1])
                rates[arm] = median(times) / 1e6 if offered else 24 * lanes * counts * 1e9 / sum(elapsed)
                blocks[arm] = window_rates
        def meets(ratio):
            return ratio <= spec["offered_latency_ratio_max"] if offered else ratio >= spec["four_pair_throughput_ratio_min"]
        paired = [a/b for a,b in zip(blocks["candidate"],blocks["control"],strict=True)]
        pooled = rates["candidate"] / rates["control"]
        successes = sum(meets(r) for r in paired)
        gate = row["decision"]
        require(all(isclose(rates[k],row[k],rel_tol=1e-12) for k in rates)
                and isclose(pooled,gate["pooled_ratio"],rel_tol=1e-12)
                and all(isclose(a,b,rel_tol=1e-12) for a,b in zip(paired,gate["block_ratios"],strict=True))
                and successes == gate["blocks_meeting_target"]
                and (meets(pooled) and successes >= spec["minimum_qualifying_blocks"]) == gate["gate"],
                "independent raw intervals give a different decision")


def qualifications(data, expected_host):
    info = read(data / "QUALIFIED.json")
    require(info["source"] == study.SPEC["source"] and info["tests"] == TESTS
            and info["engine_patch"] == digest(HERE.parent / "mixed-witness-commands.patch")
            and info["tests_patch"] == digest(HERE.parent / "mixed-witness-tests.patch")
            and info["strict_clippy"] == info["fmt"] == "passed" and expected_host in info["rustc"],
            "different native qualification")
    expected = {task + "." + stream for task in (*TESTS, "fmt", "clippy") for stream in ("stdout","stderr")}
    with ZipFile(data / "transcripts.zip") as raw:
        require(sorted(raw.namelist()) == sorted(expected), "different test census")
        for name, count in TESTS.items():
            output = raw.read(name + ".stdout").decode()
            require(f"test result: ok. {count} passed; 0 failed; 0 ignored;" in output
                    and sum(line.startswith("test ") and line.endswith(" ... ok") for line in output.splitlines()) >= count,
                    "incomplete native qualification " + name)
        require(b"Finished" in raw.read("clippy.stderr") and not raw.read("fmt.stdout")
                and not raw.read("fmt.stderr"), "missing native tool result")
    return sum(TESTS.values())


def worker_limit(data):
    report = read(data / "KERNEL_LIMIT.json")
    require([c["phase"] for c in report["cases"]] == ["before-verification","after-verification"], "missing limit case")
    with ZipFile(data / "transcripts.zip") as logs:
        names = ["clippy.stdout","clippy.stderr"]
        for case in report["cases"]:
            original = case["original"]
            require(original == case["restored"] == report["parent_before_and_after"] and original[0] != 0
                    and case["restricted"] == [0, original[1]] and case["exit"] == 0, "different child limit")
            prefix = case["phase"] + "/"
            markers = {"ready": b"ready", "restricted": b"read back", "signed": b"four verified replies",
                       "restored": b"read back", "complete": b"two exact advances"}
            names.extend(prefix + name for name in (*markers, "stdout", "stderr"))
            require(all(logs.read(prefix + name) == value for name,value in markers.items())
                    and b"1 passed; 0 failed; 0 ignored;" in logs.read(prefix + "stdout") and not logs.read(prefix + "stderr"),
                    "missing child experiment evidence")
        require(sorted(logs.namelist()) == sorted(names) and b"Finished" in logs.read("clippy.stderr"),
                "incomplete child qualification")
    return len(report["cases"])


def handler_budget(root, diagnostic):
    costs = {}
    for lanes in (1,4):
        windows = [w for w in diagnostic["windows"] if w["lanes"] == lanes]
        effects = sum(w["effects"] for w in windows)
        handler_ns = sum(w["handler_ns"] for w in windows)
        service_ns = sum(w["service_ns"] for w in windows)
        parts = {}
        for phase in phases.PHASES:
            ns = sum(w["phases"][phase]["ns"] for w in windows)
            parts[phase] = {"ms_per_confirmation": ns / (effects * 1e6), "share_of_handler": ns / handler_ns}
        costs[str(lanes)] = {"effects": effects, "ms_per_confirmation": handler_ns / (effects * 1e6),
                             "share_of_service": handler_ns / service_ns, "phases": parts}
    targets, batches = {}, {}
    for tag in ("linux","linux-repeat","mac"):
        arms = read(root / tag / "HANDLER.json")["021"]["arms"]
        required = 2 * arms["control"]["actual_confirmed_per_second"]
        ceiling = arms["candidate"]["ceiling_at_observed_handler_cost_per_second"]
        targets[tag] = {"target_confirmed_per_second": required, "observed_handler_ceiling_per_second": ceiling,
                        "target_handler_ms_at_perfect_overlap": 1000 / required,
                        "observed_handler_ms_per_confirmation": arms["candidate"]["handler_ms_per_confirmed"],
                        "minimum_handler_reduction_fraction": max(0.0, 1 - ceiling / required)}
        requests, groups = 0, [0]*4
        with ZipFile(root / tag / "roster/throughput.zip") as raw:
            for block in range(study.SPEC["paired_blocks"]):
                row = json.loads(raw.read(f"{block}-witness-4-candidate/result.json"))
                require(row["confirmed"] == 96, "incomplete grouped service window")
                requests += row["witness_after"]["requests"] - row["witness_before"]["requests"]
                widths = study.roster.prior.READY["check_dispatch"](row,"grouped-advances")["group_widths"]
                groups = [a+b for a,b in zip(groups,widths,strict=True)]
        singles = requests - sum(width*group for width,group in enumerate(groups,1))
        require(groups[0] == 0 and singles >= 0, "overcounted grouped dispatches")
        batches[tag] = {"requests": requests, "dispatches_by_width": [singles, *groups[1:]]}
    return {"against_maintenance": targets, "diagnostic_hamilton": costs, "four_pair_dispatch": batches}


def replay(root=CAPTURE):
    design = read(root / "STUDY.json")
    require(design["design"] == study.mixed_inputs()["design"]
            and design["source"] == study.SPEC["source"]
            and design["cohort"] == digest(HERE / "mixed-witness-cohorts.json"), "different registered experiment")
    for name, key in (("mixed-witness-commands.patch","engine_patch"),("mixed-witness-ingress.patch","ingress_patch")):
        require(digest(HERE.parent / name) == study.SPEC[key], "different measured patch")
    results = {}
    for tag in ("linux","linux-repeat","mac"):
        data = root / tag
        provenance = check_inventory(data)
        job = design["jobs"].get(tag)
        if tag != "mac":
            slurm(provenance["slurm"], job, 128)
            slurm(provenance["build_slurm"], design["jobs"]["build"], 128)
            require(read(data/"BUILD_ENVIRONMENT.json")["job"] == design["jobs"]["build"]
                    and read(data/"COMPLETED.json")["job"] == job, "different native timing job")
        summary = study.review(data, frozen=True)
        environment(data, summary["host"], job)
        compare_raw_times(data, summary["rows"])
        for label in study.LABELS:
            require(not any(summary["candidate_commands"][label+"-offered"].values()), "unexpected one-pair group")
        require(summary == read(data / "SUMMARY.json") and handler(data) == read(data / "HANDLER.json"),
                "different performance or handler summary")
        results[tag] = summary
    require(design["jobs"]["linux"] != design["jobs"]["linux-repeat"], "duplicate timing allocation")
    data = root / "phases"
    slurm(check_inventory(data)["slurm"], design["jobs"]["phases"], 128)
    diagnostic = phases.review(data)
    phase_environment = read(data / "ENVIRONMENT.json")
    timing_environment = read(root / "linux/ENVIRONMENT.json")
    require(all(phase_environment[k] == timing_environment[k] for k in ("node","cpus","mount")),
            "different phase measurement host or filesystem")
    require(diagnostic == read(data / "PHASES.json") and diagnostic["effects"] == 240
            and phase_environment["job"] == design["jobs"]["phases"], "different phase accounting")
    require(handler_budget(root,diagnostic) == read(root/"BUDGET.json"), "different remaining handler cost or phase shares")
    tests = {}
    for host, target in (("mac","aarch64-apple-darwin"),("linux","x86_64-unknown-linux-gnu")):
        unit = root / "qualification" / host
        record = check_inventory(unit)
        if host == "linux":
            slurm(record["slurm"], design["jobs"]["unit"], 24)
        tests[host] = qualifications(unit, target)
    limited = root / "qualification/worker-limit"
    receipt = check_inventory(limited)
    slurm(receipt["slurm"], design["jobs"]["worker_limit"], 24)
    for name in ("mixed_witness_worker_limit.rs","mixed_witness_worker_limit.py"):
        require(receipt["source_files"][name] == digest(HERE / name),
                "different worker refusal qualification source")
    return {"timed_effects": sum(r["effects"] for r in results.values()), "diagnostic_effects": diagnostic["effects"],
            "native_tests": tests, "worker_limit_cases": worker_limit(limited),
            "gates": {tag: {row["control_name"] + "/" + row["profile"]: row["decision"]["gate"] for row in item["rows"]}
                      for tag,item in results.items()}}


if __name__ == "__main__":
    print(json.dumps(replay(), indent=2, sort_keys=True))
