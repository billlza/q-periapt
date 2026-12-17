"""Benchmark Rust extraction only. Preserve the two original qualification receipts."""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path


def require(ok, message):
    if not ok:
        raise ValueError(message)


def census(path):
    rows = json.loads(path.read_bytes())
    require(isinstance(rows, list) and rows, "empty table")
    return Counter(json.dumps(row, sort_keys=True, separators=(",", ":")) for row in rows)


def compare(a, b):
    counts = {}
    for table in ("ExtractedPaths", "MacroCalls", "Metrics"):
        rows = census(a / (table + ".json"))
        require(rows == census(b / (table + ".json")), "different rows: " + table)
        counts[table] = {"rows": sum(rows.values()),
                         "sha256": hashlib.sha256(json.dumps(sorted(rows.items())).encode()).hexdigest()}
    first, second = (json.loads((p / "PROFILE.json").read_bytes()) for p in (a, b))
    for field in ("source_commit", "run_id", "run_attempt", "codeql_version", "compiler", "profile",
                  "target", "source_sha256", "compiled_sources", "quality_queries_sha256",
                  "quality_lock_sha256", "quality_pack_sha256", "metrics"):
        require(first[field] == second[field], "profile mismatch: " + field)
    for receipt in (first, second):
        require(receipt["active_target_quality_passed"] is True and
                receipt["paired_target_quality_passed"] is False, "expected single-profile receipt")
    return counts


def main():
    temp = Path(os.environ["RUNNER_TEMP"])
    f = temp / "mac-targets"
    require(f.is_dir(), "expected both runs")
    a, b = f / "A", f / "B"
    tables = compare(a, b)
    times = {}
    for label, folder in (("A", a), ("B", b)):
        profile = json.loads((folder / "PROFILE.json").read_bytes())
        require(profile["target"] == "aarch64-apple-darwin" and profile["quality_host"] == "linux"
                and profile["source_commit"] == os.environ["GITHUB_SHA"], "target receipt")
        item = json.loads((folder / "extract.json").read_bytes())
        require(item["returncode"] == 0 and item["elapsed_seconds"] > 0, "incomplete extraction")
        times[label] = item["elapsed_seconds"]
    result = dict(times=times, tables=tables, source=os.environ["GITHUB_SHA"],
                  extraction_reduction_pct=100*(1-times["B"]/times["A"]))
    print(json.dumps(result))
    (f / "result.json").write_text(json.dumps(result, indent=2)+"\n")


if __name__ == "__main__":
    main()
