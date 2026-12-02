"""Measure how much of a four-pair window lies outside the application callback and rekey."""

import argparse
import hashlib
import json
from pathlib import Path
from zipfile import ZipFile


def require(condition, message):
    if not condition:
        raise ValueError(message)


def calculate(archive):
    receipt = json.loads(archive.with_suffix(".json").read_bytes())
    with archive.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
    require(receipt["archive_sha256"] == digest and receipt["effects"] == 3072,
            "expected the verified four-pair service archive")
    blocks = {}
    with ZipFile(archive) as z:
        schedule = json.loads(z.read("schedule.json"))
        require(len(schedule) == 32 and json.loads(z.read("design.json"))["name"] == "throughput",
                "unexpected four-pair design")
        for item in schedule:
            block, profile, arm = item["block"], item["profile"], item["variant"]
            require(item["lanes"] == 4 and 0 <= block < 8 and profile in ("local", "witness")
                    and arm in ("control", "candidate"), "unexpected scheduled run")
            label = f"{block}-{profile}-4-{arm}"
            run = json.loads(z.read(label + "/result.json"))
            wall = run["elapsed_ns"]
            require(run["completed"] and run["profile"] == profile and run["confirmed"] == 96
                    and wall > 0 and {row["lane"] for row in run["workloads"]} == set(range(4))
                    and len(run["workloads"]) == 4, "incomplete service run")
            bounds = []
            for lane in run["workloads"]:
                application = lane["server"]["application_ns"]
                rekey, span = lane["rekey_ns"], lane["lane_ns"]
                require(lane["confirmed"] == lane["server"]["effects"] == lane["server"]["calls"] == 24
                        and 0 < application < span <= wall and 0 < rekey < span - application,
                        "overlapping or incomplete per-lane work")
                bounds.append((span - application, span - rekey, span - application - rekey))
            pair = blocks.setdefault((profile, block), {})
            require(arm not in pair, "duplicate scheduled arm")
            pair[arm] = dict(wall_ns=wall, without_callback_ns=max(t[0] for t in bounds),
                             without_rekey_ns=max(t[1] for t in bounds),
                             without_both_ns=max(t[2] for t in bounds))
    report = {}
    for profile in ("local", "witness"):
        rows = [blocks[profile, block] for block in range(8)]
        baseline = sum(row["control"]["wall_ns"] for row in rows)
        candidate = sum(row["candidate"]["wall_ns"] for row in rows)
        observed = receipt["groups"][profile + "-C4"]["paired"]["pooled_ratio"]
        require(abs(baseline / candidate - observed) < 1e-12, "pooled throughput differs from original readback")
        dimensions = {}
        for field in ("without_callback_ns", "without_rekey_ns", "without_both_ns"):
            remaining = sum(row["candidate"][field] for row in rows)
            dimensions[field] = {
                "optimistic_ratio_with_other_work_fixed": baseline / remaining,
                "blocks_still_over_half_baseline": sum(2 * r["candidate"][field] > r["control"]["wall_ns"]
                                                       for r in rows),
                "remaining_shortfall_seconds_across_eight_windows": max(0, 2 * remaining - baseline) / 2e9,
            }
        report[profile] = {"observed_ratio": observed, "eight_paired_blocks": rows, "budgets": dimensions}
    return {"archive_sha256": digest, "profiles": report}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path)
    print(json.dumps(calculate(parser.parse_args().archive), sort_keys=True, indent=2))
