"""Replay each registered service comparison and tabulate its release or maintenance control."""

import argparse
import json
import runpy
import statistics
from pathlib import Path
from types import SimpleNamespace

COMPARE = runpy.run_path(str(Path(__file__).with_name("compare.py")))
PAIRS = (
    "020-021",
    "021-preenrolled",
    "020-preenrolled",
    "021-terminal",
    "020-terminal",
)
SUITES = {
    "storage": PAIRS,
    "permutation": ("020-final", "021-permutation", "020-permutation"),
    "database": ("020-selected", "021-direct", "020-direct"),
    "release": ("020-maintenance",),
    "interaction": ("021-terminal-direct", "020-terminal-direct"),
    "mixed-order": ("021-mixed-order", "020-mixed-order"),
    "request-rosters": ("020-rosters", "021-rosters"),
}


def summarize(root, suite="storage"):
    pairs = SUITES[suite]
    pins = COMPARE["load"](root / "registered-inputs.json")
    if set(pins) != set(pairs):
        raise ValueError("the registered set of comparisons differs")
    rows = []
    effects = 0
    roster_candidate = None
    for pair in pairs:
        if suite == "request-rosters":
            import request_roster_service as rosters

            identities = COMPARE["load"](root / pair / "inputs.json")
            rosters.check_mac_pair(identities, "control" if pair == "020-rosters" else "candidate")
            if roster_candidate is not None and identities["candidate"] != roster_candidate:
                raise ValueError("different Mac candidate between controls")
            roster_candidate = identities["candidate"]
        results = {}
        for workload in ("offered", "throughput"):
            stem = pair + "-" + workload
            record = COMPARE["verify"](
                SimpleNamespace(
                    inputs=root / pair / "inputs.json",
                    pin=pins[pair],
                    archive=root / (stem + ".zip"),
                )
            )
            if record != COMPARE["load"](root / (stem + ".json")):
                raise ValueError(
                    "fresh replay disagrees with its original receipt: " + stem
                )
            if record["workload"] != workload or record["cohorts"] != 32:
                raise ValueError("wrong workload or incomplete paired blocks")
            results[workload] = record
            effects += record["effects"]
        for profile in ("local", "witness"):
            offered = results["offered"]["groups"][profile + "-C1"]
            throughput = results["throughput"]["groups"][profile + "-C4"]
            latency = offered["offered_latency_comparison"]
            rate = throughput["paired"]
            media = results["throughput"]["media_per_block"]
            counts = {}
            for arm in ("control", "candidate"):
                observation = media.get(profile + "-" + arm)
                if observation:
                    counts[arm] = [
                        statistics.median(values)
                        for values in zip(*observation, strict=True)
                    ]
            rows.append(
                {
                    "comparison": pair,
                    "profile": profile,
                    "offered_p50_ms": [
                        offered[arm]["offered_1k_epoch1_median_ms"]
                        for arm in ("control", "candidate")
                    ],
                    "offered_samples_per_arm": offered["candidate"][
                        "offered_1k_samples"
                    ],
                    "latency_reduction_percent": (1 - latency["pooled_ratio"]) * 100,
                    "latency_blocks_meeting_target": latency["blocks_meeting_target"],
                    "latency_gate": latency["gate"],
                    "confirmed_per_second": [
                        throughput[arm]["confirmed_per_second"]
                        for arm in ("control", "candidate")
                    ],
                    "confirmed_per_arm": throughput["candidate"]["confirmed"],
                    "throughput_ratio": rate["pooled_ratio"],
                    "throughput_blocks_meeting_target": rate["blocks_meeting_target"],
                    "throughput_gate": rate["gate"],
                    "median_media_counts_per_four_pair_window": counts,
                }
            )
    return {
        "pairs": list(pairs),
        "independently_reopened_effects": effects,
        "rows": rows,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", type=Path)
    parser.add_argument("--suite", choices=SUITES, default="storage")
    args = parser.parse_args()
    print(json.dumps(summarize(args.root, args.suite), indent=2, sort_keys=True))
