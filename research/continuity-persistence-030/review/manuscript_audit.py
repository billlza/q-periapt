"""Cross-check the published manuscript's delivery numbers, denominators and measurement scope."""

import csv
import gzip
import hashlib
import json
import math
import runpy
import statistics
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PAPER = "2d360085c7265ef549992c9b856c53bdfc37ea23"


def alternating_budgets(artifacts):
    retry = json.loads((artifacts / "retry-readiness/analysis.json").read_bytes())
    budgets = {row["budget"]: row for row in retry["rows"] if row["scenario"] == "alternating"}
    small, large = [budgets[b]["immediate"] for b in (32, 64)]
    opportunities = large["opportunities"]
    if small["opportunities"] != opportunities or small["offered"] != large["offered"]:
        raise ValueError("alternating budget comparison has different workloads")
    lost = large["delivered"] - small["delivered"]
    return {
        "immediate_deliveries_at_32_and_64": [small["delivered"], large["delivered"]],
        "common_opportunities": opportunities,
        "relative_delivery_reduction_percent": 100 * lost / large["delivered"],
        "opportunity_yield_reduction_percentage_points": 100 * lost / opportunities,
        "backend_sync_calls": {
            str(b): [row[policy]["physical_sync_data"] for policy in ("immediate", "age4")]
            for b, row in sorted(budgets.items())
        },
    }


def verify(paper):
    artifacts = paper / "artifacts"
    results = {}
    for family, script in (
        ("latency", "analyze_latency"),
        ("matched-comparison", "analyze_matched"),
        ("retry-readiness", "analyze_retry"),
        ("reference-comparison", "analyze_reference"),
    ):
        raw = subprocess.check_output([sys.executable, artifacts / family / f"{script}.py", "--check"])
        results[family] = json.loads(raw)
    root = artifacts / "latency/results/358b"
    environment = json.loads((root / "delivery-environment.json").read_bytes())
    (mount,) = json.loads(environment["mount"]["output"])["filesystems"]
    raw = (root / "delivery-raw.csv").read_bytes()
    rows = list(csv.DictReader(raw.decode().splitlines()))
    ordered = sorted(rows, key=lambda r: int(r["wall_ns"]))
    rank = math.ceil(0.99 * len(rows))
    if (
        len(rows) != 256
        or len({r["pair"] for r in rows}) != 16
        or any(int(r["sender_wall_ns"]) + int(r["receiver_wall_ns"]) != int(r["wall_ns"]) for r in rows)
    ):
        raise ValueError("wall-clock phase accounting or paired inventory differs")
    latency = {
        "source_sha256": hashlib.sha256(raw).hexdigest(),
        "n": len(rows),
        "pairs": 16,
        "mean_ms": statistics.mean(int(r["wall_ns"]) for r in rows) / 1e6,
        "median_ms": statistics.median(int(r["wall_ns"]) for r in rows) / 1e6,
        "p99_rank_one_based": rank,
        "p99_ms": int(ordered[rank - 1]["wall_ns"]) / 1e6,
        "max_ms": int(ordered[-1]["wall_ns"]) / 1e6,
        "instrumented_sync_status": json.loads((root / "sync-audit.json").read_bytes())["status"],
        "findmnt_filesystem": mount["fstype"],
        "stat_filesystem_label": environment["filesystem"]["output"].strip(),
    }
    table = (paper / "delivery-latency-table.tex").read_text()
    for key in ("mean_ms", "median_ms", "p99_ms", "max_ms"):
        if f"{latency[key]:.3f}" not in table:
            raise ValueError(f"missing wall-clock value {key} in the delivery table")
    match = runpy.run_path(str(HERE / "matched.py"))
    if match["PAPER"] != PAPER:
        raise ValueError("different manuscript comparison")
    report = artifacts / "matched-comparison/sources/matched-report.json.gz"
    common = match["compare"](gzip.decompress(report.read_bytes()))
    if common != json.loads((HERE / "COMMON_REQUESTS.json").read_bytes()):
        raise ValueError("common request intersection differs")
    return {
        "manuscript": PAPER,
        "pdf_sha256": hashlib.sha256((paper / "continuity.pdf").read_bytes()).hexdigest(),
        "checks": results,
        "delivery": latency,
        "matched_rows": len(common["rows"]),
        "alternating_budgets": alternating_budgets(artifacts),
        "common_request_counts": {
            r["schedule"]: r["common_admitted"] for r in common["rows"] if r["profile"] == "continuity-32"
        },
        "latency_readme_mentions_42": "42 matched-service" in (artifacts / "latency/README.md").read_text(),
    }


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).resolve()), indent=2, sort_keys=True))
