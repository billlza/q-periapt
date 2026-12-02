"""Count contiguous mutation runs in the original single-writer Witness observations."""
import argparse
from collections import Counter
import hashlib
from itertools import groupby
import json
from pathlib import Path
import runpy


HERE = Path(__file__).resolve().parent
REVIEW = runpy.run_path(str(HERE / "trace_readback.py"))["review"]


def calculate(directory):
    checked = REVIEW(directory)
    if checked["verified_effects"] != 480:
        raise ValueError("unexpected application readback count")
    result = []
    for repetition in (0, 1):
        path = directory / f"{repetition}-witness-4/result.json"
        raw = path.read_bytes()
        record = json.loads(raw)
        # The original trace reader checks all seven event types in every request.
        events = [event for event in record["diagnostic"] if event[2] >= 7]
        requests = list(zip(*[iter(events)] * 7, strict=True))
        operations = [(group[4][2] == 14, group[5][0] - group[4][0]) for group in requests]
        run_lengths = Counter()
        update_ns = shared_eligible_ns = minimum_snapshots = 0
        for changed, parts in groupby(operations, key=lambda item: item[0]):
            group = list(parts)
            if not changed:
                continue
            run_lengths[len(group)] += 1
            duration = sum(ns for _, ns in group)
            update_ns += duration
            if len(group) >= 2:
                shared_eligible_ns += duration
            minimum_snapshots += (len(group) + 3) // 4
        updates = sum(width * count for width, count in run_lengths.items())
        delta = record["witness_after"]["requests"] - record["witness_before"]["requests"]
        if delta != len(operations) or updates != 524 or record["confirmed"] != 96:
            raise ValueError("four-pair workload or terminal requests differ")
        result.append({
            "repeat": repetition,
            "source_sha256": hashlib.sha256(raw).hexdigest(),
            "confirmed": record["confirmed"],
            "requests": len(operations),
            "changed_state_requests": updates,
            "contiguous_changed_run_lengths": dict(sorted(run_lengths.items())),
            "updates_in_runs_of_at_least_two": updates - run_lengths[1],
            "minimum_selections_with_contiguous_groups_of_four": minimum_snapshots,
            "all_update_persistence_ns": update_ns,
            "update_persistence_ns_in_runs_of_at_least_two": shared_eligible_ns,
        })
    return {
        "assumptions": "Original request order. Independent subjects and simultaneous readiness are assumed for each contiguous changed-state run. A group has at most four members; a read-only request ends it.",
        "repetitions": result,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    print(json.dumps(calculate(parser.parse_args().directory), indent=2, sort_keys=True))
