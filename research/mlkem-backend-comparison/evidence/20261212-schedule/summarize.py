#!/usr/bin/env python3
"""Check the retained cohort identities and recompute paired median intervals."""
import hashlib
import json
from pathlib import Path
import random
import statistics

HERE = Path(__file__).resolve().parent
TARGET = "research-transpose-inplace"


def interval(samples):
    rng = random.Random(20261212)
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
        assert len(batches) == 31 and all(len(batch) == len(names) for batch in batches)
        result[operation] = {}
        for index, name in enumerate(names):
            if index == target:
                continue
            ratios = [batch[index] / batch[target] for batch in batches]
            result[operation][name] = {
                "median_reference_over_candidate": statistics.median(ratios),
                "paired_median_bootstrap_95_percent": interval(ratios),
                "candidate_wins": sum(value > 1 for value in ratios),
                "reference_median_ns": statistics.median(batch[index] for batch in batches),
                "candidate_median_ns": statistics.median(batch[target] for batch in batches),
            }
    return result


def main():
    reports = [json.loads((HERE / f"benchmark-{index}.json").read_text()) for index in (1, 2)]
    validation = json.loads((HERE / "ubsan.json").read_text())
    for report in [*reports, validation]:
        assert report["acvp_cases_per_backend"] == 180
        assert set(report["shake_boundary_cases_per_backend"].values()) == {154}
        assert set(report["research_keccak_four_state_cases"].values()) == {1634}
        assert report["source_identity"] == reports[0]["source_identity"]
        assert report["comparison_input_sha256"] == reports[0]["comparison_input_sha256"]
        assert report["vector_sha256"] == reports[0]["vector_sha256"]
    assert reports[0]["library_sha256"] == reports[1]["library_sha256"]
    result = {
        "ratio_definition": "reference time / research-transpose-inplace time in the same randomized block",
        "bootstrap": {"replicates": 20000, "seed": 20261212, "interval": "percentile 95%, paired blocks"},
        "source_identity": reports[0]["source_identity"],
        "comparison_input_sha256": reports[0]["comparison_input_sha256"],
        "library_sha256": reports[0]["library_sha256"],
        "raw_report_sha256": {name: hashlib.sha256((HERE / name).read_bytes()).hexdigest()
                              for name in ("benchmark-1.json", "benchmark-2.json", "ubsan.json")},
        "repetitions": {str(index): summarize(report) for index, report in enumerate(reports, 1)},
    }
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
