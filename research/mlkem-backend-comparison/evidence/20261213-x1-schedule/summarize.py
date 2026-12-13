#!/usr/bin/env python3
"""Recompute mixed-profile paired results and verify the retained source identities."""
import hashlib
import json
import math
from pathlib import Path
import random
import statistics

HERE = Path(__file__).resolve().parent
TARGET = "research-scheduled-upstream-x1"


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def interval(samples):
    rng = random.Random(20261213)
    medians = sorted(statistics.median(rng.choices(samples, k=len(samples))) for _ in range(20000))
    return [medians[499], medians[19499]]


def summarize(report):
    names = report["backend_order"]
    target = names.index(TARGET)
    result = {}
    rows = dict(report["benchmark"]["operations"])
    rows["four-state-permutation"] = report["permutation_benchmark"]
    for operation, row in rows.items():
        batches = row["batches_in_backend_order"]
        require(len(batches) == 31 and all(len(batch) == len(names) for batch in batches), "paired block shape")
        require(all(math.isfinite(value) and value > 0 for batch in batches for value in batch), "positive finite timings")
        result[operation] = {}
        for index, name in enumerate(names):
            if index == target:
                continue
            ratios = [batch[index] / batch[target] for batch in batches]
            median = statistics.median(ratios)
            wins = sum(value > 1 for value in ratios)
            if operation != "four-state-permutation":
                reported = row["single_state_comparisons"][name]
                require(reported["median_baseline_over_mixed"] == median, "retained median mismatch")
                require(reported["mixed_wins"] == wins, "retained win count mismatch")
            result[operation][name] = {
                "median_reference_over_candidate": median,
                "paired_median_bootstrap_95_percent": interval(ratios),
                "candidate_wins": wins,
                "reference_median_ns": statistics.median(batch[index] for batch in batches),
                "candidate_median_ns": statistics.median(batch[target] for batch in batches),
            }
    return result


def main():
    reports = [json.loads((HERE / f"benchmark-{index}.json").read_text()) for index in (1, 2)]
    validation = json.loads((HERE / "ubsan.json").read_text())
    for report in [*reports, validation]:
        require(len(report["backend_order"]) == 8 and len(set(report["backend_order"])) == 8, "eight distinct profiles")
        require(report["acvp_cases_per_backend"] == 180, "ACVP census")
        require(set(report["shake_boundary_cases_per_backend"].values()) == {154}, "SHAKE census")
        require(set(report["research_keccak_four_state_cases"].values()) == {1634}, "research permutation census")
        require(set(report["upstream_keccak_four_state_cases"].values()) == {1634}, "upstream permutation census")
        for key in ("source_identity", "comparison_input_sha256", "vector_sha256", "backend_order",
                    "generated_fixture_sha256", "unchanged_upstream_x4_assembly_sha256",
                    "unchanged_upstream_x1_assembly_sha256"):
            require(report[key] == reports[0][key], f"cohort identity mismatch: {key}")
    require(reports[0]["library_sha256"] == reports[1]["library_sha256"], "timing binary identity")
    require(reports[0]["cpu_affinity"] == reports[1]["cpu_affinity"] == [8], "CPU affinity")
    require(validation["integrated_keccak_x1_calls"]["upstream-avx512-x1"] ==
            validation["integrated_keccak_x1_calls"]["mixed-upstream-avx512-x1"], "x1 integration counts")
    require(validation["integrated_keccak_x4_calls"]["research-transpose-inplace"] ==
            validation["integrated_keccak_x4_calls"][TARGET], "x4 integration counts")
    result = {
        "ratio_definition": "reference time / research-scheduled-upstream-x1 time in the same randomized block",
        "bootstrap": {"replicates": 20000, "seed": 20261213, "interval": "percentile 95%, paired blocks"},
        "source_identity": reports[0]["source_identity"],
        "comparison_input_sha256": reports[0]["comparison_input_sha256"],
        "library_sha256": reports[0]["library_sha256"],
        "raw_report_sha256": {name: hashlib.sha256((HERE / name).read_bytes()).hexdigest()
                              for name in ("benchmark-1.json", "benchmark-2.json", "ubsan.json")},
        "recomputed_complete_kem_medians": 126,
        "repetitions": {str(index): summarize(report) for index, report in enumerate(reports, 1)},
    }
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
