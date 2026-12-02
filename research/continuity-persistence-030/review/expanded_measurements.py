"""Independently recalculate the expanded manuscript's paired delivery and latency tables."""
import argparse
from collections import Counter
import csv
from fractions import Fraction
import hashlib
import itertools
import json
import math
from pathlib import Path
import statistics


def require(condition, message):
    if not condition:
        raise ValueError(message)


def ratios(directory):
    with (directory / "sweep-summary.csv").open(newline="") as f:
        rows = list(csv.DictReader(f))
    published = json.loads((directory / "sweep-summary.json").read_bytes())
    features = ("budget", "retry_age", "loss_percent", "reorder_window", "schedule_seed")
    counts = ("offered", "uncommitted", "committed", "delivered", "committed_not_delivered")
    grid = list(itertools.product((32, 64), (0, 2, 4, 8, 16), (0, 10, 20), (1, 4, 7), (101, 202, 303, 404)))
    runtime_rows = {r["case"]: r for r in published["cases"]}
    cases = {}
    totals = Counter()
    pending = []
    for row in rows:
        key = tuple(int(row[f]) for f in features)
        require(key not in cases and key in grid, "duplicate or unexpected sweep case")
        require(row["status"] == "passed" and row["case"] in runtime_rows, "native case incomplete")
        original = runtime_rows[row["case"]]
        require(all(int(row[f]) == original[f] for f in (*features, *counts, "opportunities", "emitted_bytes")), "CSV and retained case disagree")
        offered, uncommitted, committed, delivered, remaining = (int(row[f]) for f in counts)
        require(offered == int(row["opportunities"]) == 1024 and offered == uncommitted + committed
                and committed == delivered + remaining and delivered > 0, "request inventory differs")
        require(int(row["first_post_capture_new_epoch_delivery_opportunity"]) >= 1, "missing new-epoch delivery")
        cost = Fraction(int(row["emitted_bytes"]), delivered)
        require(math.isclose(float(row["bytes_per_delivery"]), float(cost), rel_tol=1e-12), "cost denominator differs")
        cases[key] = delivered, cost
        totals.update(dict(zip(counts, (offered, uncommitted, committed, delivered, remaining), strict=True)))
        if remaining:
            pending.append(remaining)
    require(set(cases) == set(grid) and len(rows) == len(runtime_rows) == 360, "incomplete factorial grid")
    expected = {(r["budget"], r["retry_age"]): r for r in published["by_age"]}
    groups = []
    for budget, age in itertools.product((32, 64), (2, 4, 8, 16)):
        changes, costs = [], []
        for loss, window, seed in itertools.product((0, 10, 20), (1, 4, 7), (101, 202, 303, 404)):
            baseline, unit_cost = cases[budget, 0, loss, window, seed]
            deliveries, cost = cases[budget, age, loss, window, seed]
            changes.append(Fraction(deliveries - baseline, baseline))
            costs.append(cost / unit_cost - 1)
        record = expected[budget, age]
        wins, ties, losses = (sum(x > 0 for x in changes), changes.count(0), sum(x < 0 for x in changes))
        require((wins, ties, losses) == tuple(record[k] for k in ("delivery_wins", "delivery_ties", "delivery_losses")), "paired direction counts differ")
        for values, prefix in ((changes, "delivery"), (costs, "bytes_per_delivery")):
            for tag, fn in (("min", min), ("max", max), ("median", statistics.median)):
                require(math.isclose(float(fn(values)), record[f"{prefix}_relative_{tag}"], abs_tol=1e-12), "paired change differs")
        groups.append({"budget": budget, "retry_age": age, "more_equal_fewer": [wins, ties, losses],
                       "median_delivery_change_percent": float(100 * statistics.median(changes)),
                       "median_bytes_per_delivery_change_percent": float(100 * statistics.median(costs))})
    return {"executions": len(rows), "baseline_comparisons": sum(sum(g["more_equal_fewer"]) for g in groups),
            "request_counts": dict(totals), "incomplete_committed_cases": len(pending),
            "maximum_committed_pending": max(pending), "groups": groups}


def timings(directory):
    path = directory / "latency/delivery-raw.csv"
    published = json.loads((directory / "latency-summary.json").read_bytes())
    require(hashlib.sha256(path.read_bytes()).hexdigest() == published["raw_sha256"], "latency input hash differs")
    with path.open(newline="") as f:
        rows = list(csv.DictReader(f))
    expected = list(itertools.product(range(64), range(64)))
    require([(int(r["pair"]), int(r["sample"])) for r in rows] == expected, "incomplete ordered timing cohort")
    directions = Counter(r["direction"] for r in rows)
    require(sorted(directions.values()) == [2048, 2048] and len(directions) == 2, "unbalanced directions")
    require(all(int(r["payload_bytes"]) == 1024 and int(r["ad_bytes"]) == 32 and int(r["wall_ns"]) == int(r["sender_wall_ns"]) + int(r["receiver_wall_ns"]) for r in rows), "timing boundary differs")
    calculated = {}
    for name in ("wall_ns", "process_cpu_ns", "sender_wall_ns", "receiver_wall_ns"):
        samples = sorted(int(r[name]) for r in rows)
        require(samples[0] > 0, "nonpositive timing")
        metrics = {"mean_ms": float(Fraction(sum(samples), len(samples) * 1_000_000)),
                   "median_ms": float(Fraction(samples[2047] + samples[2048], 2_000_000)),
                   "p95_ms": samples[(95 * len(samples) + 99) // 100 - 1] / 1_000_000,
                   "p99_ms": samples[(99 * len(samples) + 99) // 100 - 1] / 1_000_000,
                   "maximum_ms": samples[-1] / 1_000_000, "minimum_ms": samples[0] / 1_000_000}
        require(all(math.isclose(value, published["metrics"][name][k], abs_tol=1e-12) for k, value in metrics.items()), "published timing metric differs")
        calculated[name] = metrics
    return {"native_messages": len(rows), "native_session_pairs": 64, "directions": dict(directions),
            "payload_bytes": 1024, "associated_data_bytes": 32, "metrics": calculated}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    target = parser.parse_args().directory
    print(json.dumps({"retry_sweep": ratios(target), "latency": timings(target)}, indent=2, sort_keys=True))
