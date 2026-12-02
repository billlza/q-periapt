"""Evaluate the original paired gates jointly for one implementation at a time."""

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent


def cell(row, statistic, comparison, *, latency):
    entry = row[comparison]
    threshold = 0.70 if latency else 2.00
    ratios = entry["block_ratios"]
    if len(ratios) != 8:
        raise ValueError("the gate requires eight paired blocks")
    hits = sum(r <= threshold if latency else r >= threshold for r in ratios)
    a, b = [row[arm][statistic] for arm in ("control", "candidate")]
    ratio = b / a
    passed = hits >= 7 and (ratio <= threshold if latency else ratio >= threshold)
    if (ratio, hits, passed) != (entry["pooled_ratio"], entry["blocks_meeting_target"], entry["gate"]):
        raise ValueError("inconsistent pooled and paired evidence")
    return {"control": a, "candidate": b, "ratio": ratio, "blocks_meeting_target": hits, "passed": passed}


def summarize(evidence):
    result = {}
    for family in ("merged", "ordered", "grouped"):
        primary, offered, shared = [
            json.loads((evidence / f"{family}-{design}.json").read_bytes())
            for design in ("primary", "offered", "shared")
        ]
        profiles = {}
        for profile in ("local", "witness"):
            p, o, s = [report["groups"] for report in (primary, offered, shared)]
            profiles[profile] = {
                "application_offer_ms": cell(
                    o[profile + "-C1"],
                    "offered_1k_epoch1_median_ms",
                    "offered_latency_comparison",
                    latency=True,
                ),
                "existing_id_ms": cell(p[profile + "-serial"], "median_ms", "paired", latency=True),
                "four_pair_confirmations_per_s": cell(
                    p[profile + "-C4"], "confirmed_per_second", "paired", latency=False
                ),
                "shared_owner_confirmations_per_s": cell(
                    s[profile + "-shared-4"], "confirmed_per_second", "paired", latency=False
                ),
            }
        latency = all(p["application_offer_ms"]["passed"] for p in profiles.values())
        throughput = all(p["four_pair_confirmations_per_s"]["passed"] for p in profiles.values())
        result[family] = {
            "profiles": profiles,
            "cohorts": sum(r["cohorts"] for r in (primary, offered, shared)),
            "original_effect_records": sum(r["physical_effect_records"] for r in (primary, offered, shared)),
            "application_latency_passed_in_both_profiles": latency,
            "four_pair_throughput_passed_in_both_profiles": throughput,
            "both_application_targets_passed_in_both_profiles": latency and throughput,
            "existing_id_latency_passed_in_both_profiles": all(
                p["existing_id_ms"]["passed"] for p in profiles.values()
            ),
            "shared_owner_throughput_passed_in_both_profiles": all(
                p["shared_owner_confirmations_per_s"]["passed"] for p in profiles.values()
            ),
        }
    return result


if __name__ == "__main__":
    print(json.dumps(summarize(HERE / "evidence"), indent=2))
