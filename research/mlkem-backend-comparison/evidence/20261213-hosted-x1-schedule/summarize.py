#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Recompute retained hosted measurements without running test or benchmark binaries."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import random
import statistics
import zipfile

HERE = Path(__file__).resolve().parent
OPERATIONS = {f"{level}-{operation}" for level in (512, 768, 1024)
              for operation in ("keyGen", "encap", "decap")}


def require(condition, message):
    if not condition:
        raise ValueError(message)


def map_digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def interval(values):
    rng = random.Random(20261213)
    medians = sorted(statistics.median(rng.choices(values, k=len(values))) for _ in range(20000))
    return [medians[499], medians[19499]]


def analyze(provenance, artifact):
    raw = (HERE / artifact["file"]).read_bytes()
    require(len(raw) == artifact["size_in_bytes"], "artifact size")
    require(hashlib.sha256(raw).hexdigest() == artifact["sha256"], "artifact digest")
    with zipfile.ZipFile(HERE / artifact["file"]) as archive:
        timing = json.loads(archive.read("timings.json"))
        ubsan = json.loads(archive.read("ubsan.json"))
        revisions = archive.read("revisions.txt").decode().splitlines()
        features = (json.loads(archive.read("native-features.json"))
                    if "native-features.json" in archive.namelist() else None)
    checkout = provenance["checkout"]
    require(revisions == [checkout["merge_commit"], checkout["tree"]], "checkout identity")
    require(checkout["published_head"] == provenance["run"]["head_sha"], "published head")
    require(checkout["tree"] == provenance["head_tree"], "published tree")
    cohort = provenance["cohorts"][artifact["cohort"]]
    prior = provenance["prior_published_evidence"]
    target = cohort["target"]
    names = timing["backend_order"]
    native = artifact["cohort"] == "native-avx512"
    require(len(names) == len(set(names)) == cohort["profiles"] and target in names, "profile census")
    identity = timing.get("source_identity", timing)
    sanitizer_identity = ubsan.get("source_identity", ubsan)
    for report, source in ((timing, identity), (ubsan, sanitizer_identity)):
        require(report["reported_cpu"] == cohort["cpu"], "CPU cohort")
        require(report["compiler"] == cohort["compiler"], "compiler cohort")
        require(report["cpu_affinity"] == cohort["cpu_affinity"], "CPU affinity")
        require(report["backend_order"] == names, "backend identity")
        require(report["acvp_cases_per_backend"] == 180, "ACVP census")
        require(report["shake_boundary_cases_per_backend"] == dict.fromkeys(names, 154), "SHAKE census")
        require(source["base_commit"] == checkout["merge_commit"], "measured commit")
        require(len(source["input_sha256"]) == prior["original_input_count"], "source input census")
        require(source["input_manifest_sha256"] == prior["original_input_manifest_sha256"], "source manifest")
        require(map_digest(source["input_sha256"]) == prior["original_input_map_sha256"], "original source map")
    require(identity["input_sha256"] == sanitizer_identity["input_sha256"], "timing and UBSan source")
    require(timing["vector_sha256"] == ubsan["vector_sha256"], "vector identity")
    source_checks = {
        "original_input_count": len(identity["input_sha256"]),
        "original_input_map_matches_prior": True,
        "timing_and_ubsan_inputs_match": True,
        "input_manifest_sha256": identity["input_manifest_sha256"],
    }
    if native:
        require(features and all(features.get(name) == 1 for name in (
            "avx2", "bmi2", "popcnt", "ssse3", "sse4.1", "avx512f", "avx512vl", "avx512dq",
            "native_admitted")), "native CPU and OS admission")
        for key in ("source_identity", "comparison_input_sha256", "generated_fixture_sha256",
                    "unchanged_upstream_x4_assembly_sha256", "unchanged_upstream_x1_assembly_sha256"):
            require(timing[key] == ubsan[key], "timing and UBSan identity: " + key)
        require(len(timing["comparison_input_sha256"]) == prior["comparison_input_count"], "comparison input census")
        require(map_digest(timing["comparison_input_sha256"]) == prior["comparison_input_map_sha256"], "comparison source map")
        upstream_names = {"upstream-avx512-x4", "upstream-avx512-x1-x4"}
        research_names = set(names) - upstream_names - {"upstream-avx2"}
        for report in (timing, ubsan):
            require(report["upstream_keccak_four_state_cases"] == dict.fromkeys(upstream_names, 1634), "upstream permutation census")
            require(report["research_keccak_four_state_cases"] == dict.fromkeys(research_names, 1634), "research permutation census")
        x1 = ubsan["integrated_keccak_x1_calls"]
        x4 = ubsan["integrated_keccak_x4_calls"]
        require(set(x1["upstream-avx512-x1"]) == OPERATIONS, "x1 operation census")
        require(set(x4[target]) == OPERATIONS, "x4 operation census")
        require(x1["upstream-avx512-x1"] == x1["mixed-upstream-avx512-x1"], "x1 call counts")
        require(x4["research-transpose-inplace"] == x4[target], "x4 call counts")
        source_checks.update(comparison_input_map_matches_prior=True,
                             x1_call_counts_match_upstream=True,
                             x4_call_counts_match_scheduled=True)
    else:
        for report in (timing, ubsan):
            require(report["polynomial_cases"] == 324, "polynomial census")
            require(report["exhaustive_twiddle_products"] == 8323072, "twiddle census")
    benchmark = timing["benchmark"]
    require(benchmark["pairs"] == 31 and benchmark["calls_per_batch"] == 512, "batch census")
    require(set(benchmark["operations"]) == OPERATIONS, "complete KEM operation census")
    result = {
        "artifact_file": artifact["file"], "artifact_sha256": artifact["sha256"],
        "cpu": cohort["cpu"], "compiler": cohort["compiler"], "cpu_affinity": cohort["cpu_affinity"],
        "backend_order": names, "target_profile": target,
        "pairs": 31, "calls_per_batch": 512, "source_checks": source_checks,
        "acvp_cases_per_backend": 180, "shake_boundary_cases_per_backend": 154,
        "library_sha256": timing["library_sha256"], "operations": {},
    }
    if native:
        result.update(four_state_cases_per_research_or_upstream_avx512_profile=1634,
                      native_features=features)
    else:
        result.update(polynomial_cases=324, exhaustive_twiddle_products=8323072)
    target_index = names.index(target)
    checked = 0
    for operation, row in benchmark["operations"].items():
        batches = row["batches_in_backend_order"]
        require(row["unit"] == "ns/call", "measurement unit")
        require(len(batches) == 31 and all(len(batch) == len(names) for batch in batches), "paired block shape")
        require(all(math.isfinite(value) and value > 0 for batch in batches for value in batch), "positive finite timings")
        summary = {"median_ns_per_call": {name: statistics.median(batch[i] for batch in batches)
                                          for i, name in enumerate(names)}, "comparisons": {}}
        for index, name in enumerate(names):
            if name == target:
                continue
            ratios = [batch[index] / batch[target_index] for batch in batches]
            median = statistics.median(ratios)
            wins = sum(value > 1 for value in ratios)
            summary["comparisons"][name] = {
                "median_baseline_over_target": median, "paired_wins": wins,
                "bootstrap_95pct_ci": interval(ratios), "latency_reduction_pct": 100 * (1 - 1 / median),
            }
            if native:
                expected = row["single_state_comparisons"][name]
                require(expected["median_baseline_over_mixed"] == median and expected["mixed_wins"] == wins,
                        "retained mixed paired statistics")
                checked += 1
            else:
                field = {"portable": "median_portable_over_combined", "candidate": "median_shoup_over_combined",
                         "montgomery": "median_montgomery_over_combined", "keccak-sse2": "median_keccak_over_combined"}.get(name)
                if field:
                    require(row[field] == median, "retained combined paired ratio")
                    checked += 1
                if name == "portable":
                    require(row["combined_wins_over_portable"] == wins, "retained combined win count")
        result["operations"][operation] = summary
    result["retained_ratios_recomputed"] = checked
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="compare recomputation to retained summary.json")
    args = parser.parse_args()
    provenance = json.loads((HERE / "github-provenance.json").read_text())
    result = {
        "workflow_run": provenance["run"]["id"], "head_sha": provenance["run"]["head_sha"],
        "checkout": provenance["checkout"],
        "method": {"ratio": "baseline time / target time within the same paired block",
                   "bootstrap": "paired percentile 95% interval", "bootstrap_seed": 20261213,
                   "bootstrap_replicates": 20000, "bootstrap_sorted_indices": [499, 19499],
                   "cohorts_pooled": False},
        "cohorts": {artifact["cohort"]: analyze(provenance, artifact) for artifact in provenance["artifacts"]},
    }
    if args.check:
        require(result == json.loads((HERE / "summary.json").read_text()), "retained summary differs")
        print("Verified both original ZIPs, source binding, all nine operations per cohort, and retained paired statistics.")
    else:
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
