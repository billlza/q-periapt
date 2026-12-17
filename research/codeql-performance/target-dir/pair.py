"""Benchmark Rust extraction only. Preserve the two original qualification receipts."""
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import time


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
    profile = os.environ["RUST_PROFILE"]
    require(profile in ("native", "windows", "wasm"), "unknown target")
    order = "BA" if profile == "windows" else "AB"
    temp = Path(os.environ["RUNNER_TEMP"])
    require(temp == Path("/home/runner/work/_temp"), "runner layout")
    output = temp / ("qperiapt-codeql-" + profile)
    db = temp / "qperiapt-codeql-database"
    dest = temp / "extract-pair"
    dest.mkdir()
    times = {}
    option = "CODEQL_EXTRACTOR_RUST_OPTION_CARGO_TARGET_DIR"
    require(option not in os.environ, "unexpected extractor override")
    for label in order:
        require(all(not p.exists() and not p.is_symlink() for p in (output, db)), "dirty worker")
        env = os.environ.copy()
        if label == "B":
            env[option] = str(output / "compile")
        print("BEGIN", profile, order, label, flush=True)
        start = time.monotonic()
        subprocess.run(["sh", "artifact/python-run.sh", "artifact/codeql_rust_profile.py",
                        "prepare", "--profile", profile], check=True, timeout=3300, env=env)
        wall = time.monotonic() - start
        receipt = dest / label
        (output / "evidence").rename(receipt)
        logs = list((db / "rust/log").glob("database-index-files*.log"))
        require(len(logs) == 1, "missing or ambiguous extractor log")
        shutil.copyfile(logs[0], receipt / "index.log")
        log = logs[0].read_text()
        if label == "A":
            require("cargo_target_dir: None" in log, "control directory override")
        else:
            require("cargo_target_dir: Some(" in log and env[option] in log, "candidate was ignored")
        elapsed = json.loads((receipt / "extract.json").read_bytes())["elapsed_seconds"]
        require(0 < elapsed < wall, "clock")
        times[label] = dict(extract=elapsed, prepare=wall,
                            phases=re.findall(r"total duration [(](\w+)[)]: (\S+)", log))
        print("RESULT", label, times[label], flush=True)
        # Both paths were absent before this invocation. Delete only the
        # temporary compiler and database outputs of this completed prepare.
        for tree in (db, output):
            require(tree.is_dir() and not tree.is_symlink() and tree.resolve() == tree, "invalid scratch")
            shutil.rmtree(tree)
    results = dict(target=profile, order=order, times=times, source=os.environ["CODEQL_EXPECTED_COMMIT"],
                   tables=compare(dest / "A", dest / "B"),
                   reduction_pct={k: 100 * (1 - times["B"][k] / times["A"][k]) for k in ("extract", "prepare")})
    (dest / "result.json").write_text(json.dumps(results, indent=2) + "\n")
    print("MATCH", results, flush=True)


if __name__ == "__main__":
    main()
