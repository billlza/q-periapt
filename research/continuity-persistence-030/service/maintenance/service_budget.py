"""Recompute latency budgets from the unchanged, instrumented full-service workload."""

import argparse
import json
import runpy
from pathlib import Path

TRACE = runpy.run_path(str(Path(__file__).with_name("trace_readback.py")))


def minimum_snapshots(times, max_wait_ns):
    """Fewest instantaneous flush starts covering these releases at this maximum wait."""
    count = 0
    last_start = -1
    for timestamp in times:
        if timestamp > last_start:
            # No later snapshot could serve this earliest still-uncovered caller.
            last_start = timestamp + max_wait_ns
            count += 1
    return count


def required_wait(times, limit):
    low, high = 0, times[-1] - times[0]
    while low < high:
        mid = (low + high) // 2
        if minimum_snapshots(times, mid) <= limit:
            high = mid
        else:
            low = mid + 1
    if minimum_snapshots(times, low) > limit:
        raise ValueError("failed to cover the arrivals")
    return low


def calculate(directory):
    observed = TRACE["review"](directory)
    if observed["verified_effects"] != 480:
        raise ValueError("incomplete diagnostic cohort")
    summary = json.loads((directory / "SUMMARY.json").read_bytes())
    rows = []
    for case in sorted(summary["cases"], key=lambda c: (c["profile"], c["lanes"], c["repeat"])):
        name = "{repeat}-{profile}-{lanes}".format(**case)
        data = json.loads((directory / name / "result.json").read_bytes())
        confirmed = data["confirmed"]
        elapsed = data["elapsed_ns"]
        if sum(w["confirmed"] for w in data["workloads"]) != confirmed:
            raise ValueError("lane confirmations do not match the measured interval")
        application = 0
        for w in data["workloads"]:
            server = w["server"]
            if not (server["closed"] and server["effects"] == server["calls"] == w["confirmed"]
                    and 0 < server["application_ns"] <= w["lane_ns"] <= elapsed):
                raise ValueError("unexpected host application observations")
            application += server["application_ns"]
        times = [t for t, _thread, event in data["diagnostic"] if event == 1]
        full = case["full"]
        if times != sorted(times) or len(times) != case["eligible"] or full < 2:
            raise ValueError("missing media arrival stream")
        row = {
            "run": name,
            "confirmed": confirmed,
            "elapsed_ns": elapsed,
            "application_ns_sum_across_lanes": application,
            "eligible_calls": len(times),
            "actual_full_calls": full,
            "minimum_snapshots_at_wait_us": {
                str(us): minimum_snapshots(times, us * 1000) for us in (250, 500, 1000, 2000)
            },
            "minimum_max_wait_ns_to_halve_actual_call_count": required_wait(times, full // 2),
        }
        if case["profile"] == "witness":
            writable = case["witness_phase_ns"]["write"]
            sums = writable["sum_ns"]
            reads = case["witness_phase_ns"]["read_only"]
            # One measured server handles all requests serially. Only changed-state persistence
            # is treated as potentially removable for this budget. All other phases retain cost.
            handler_ns = sum(sums) + sum(reads["sum_ns"])
            persist_ns = sums[TRACE["PHASES"].index("persistence")]
            if not (0 < persist_ns < handler_ns <= elapsed):
                raise ValueError("handler phases cannot exceed the service interval")
            row["serialized_witness"] = {
                "read_only_requests": reads["requests"],
                "updates": writable["requests"],
                "handler_ns": handler_ns,
                "update_persistence_ns": persist_ns,
                # Twice the row's measured service rate allows half its actual elapsed time.
                # Using twice the deficit avoids rounding odd wall-clock intervals.
                "twice_required_saving_ns_for_double_observed_rate": max(0, 2 * handler_ns - elapsed),
                "twice_available_update_persistence_ns": 2 * persist_ns,
            }
        rows.append(row)
    return {"observed_effects": observed["verified_effects"], "runs": rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    print(json.dumps(calculate(parser.parse_args().directory), indent=2, sort_keys=True))
