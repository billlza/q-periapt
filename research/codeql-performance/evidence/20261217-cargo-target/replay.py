"""Recompute table identities, timings, Cargo target activation and fixed revision."""
from collections import Counter
import json
import hashlib
import math
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent
SOURCE = "7c56165b33a2f136642f6354fc3da9b3f75d25f9"
RUN = "50033919871"


def require(value, message):
    if not value:
        raise ValueError(message)


def read(name):
    return json.loads(name.read_bytes())


def digest(value):
    return hashlib.sha256(value).hexdigest()


def contents(folder, label):
    d = folder / label
    profile = read(d / "PROFILE.json")
    extract = read(d / "extract.json")
    for receipt in (extract, profile):
        require(receipt["source_commit"] == SOURCE and receipt["run_id"] == RUN
                and receipt["run_attempt"] == "1", "experiment identity")
    require(profile["profile"] == folder.name and profile["active_target_quality_passed"] is True
            and profile["paired_target_quality_passed"] is False, "profile")
    require(extract["returncode"] == 0 and extract["elapsed_seconds"] > 0, "clock")
    log = (d / "activation.txt").read_text()
    option = "cargo_target_dir: "
    expected = "None" if label == "A" else 'Some("/home/runner/work/_temp/qperiapt-codeql-' + folder.name + '/compile")'
    log = re.sub(r"(?m)^\[\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\] \[build-stdout\] +", "", log)
    normalized = "".join(log.splitlines()).replace('",)', '")')
    require(option + expected == normalized, "extractor setting")
    tables = {}
    for title, field in (("MacroCalls", "macro_census_sha256"), ("ExtractedPaths", "extracted_paths_sha256"),
                         ("Metrics", None)):
        table = d / (title + ".json")
        if field:
            require(profile[field] == digest(table.read_bytes()), title + " original hash")
        rows = read(table)
        require(isinstance(rows, list) and rows, "missing table")
        counts = Counter(json.dumps(row, sort_keys=True, separators=(",", ":")) for row in rows)
        tables[title] = {"rows": len(rows), "sha256": digest(json.dumps(sorted(counts.items())).encode())}
    return profile, extract, tables


def check(folder):
    result = read(folder / "result.json")
    require(result["target"] == folder.name and result["source"] == SOURCE, "target or revision")
    order = "BA" if folder.name == "windows" else "AB"
    require(result["order"] == order, "execution order")
    a, ea, ca = contents(folder, "A")
    b, eb, cb = contents(folder, "B")
    require(ca == cb == result["tables"], "table multiset mismatch")
    for key in ("codeql_version", "compiler", "compiler_host", "target", "source_sha256", "compiled_sources",
                "quality_queries_sha256", "quality_lock_sha256", "quality_pack_sha256", "metrics",
                "query_threads", "query_ram_mb"):
        require(a[key] == b[key], "profile mismatch " + key)
    require(ea["argv"] == eb["argv"], "extraction commands differ")
    require((ea["finished_at_utc"] < eb["invoked_at_utc"]) if order == "AB" else
            (eb["finished_at_utc"] < ea["invoked_at_utc"]), "timestamp order")
    clock = result["times"]
    for side, record in (("A", ea), ("B", eb)):
        require(clock[side]["extract"] == record["elapsed_seconds"] < clock[side]["prepare"], "elapsed")
    print(folder.name, order, {k: v["rows"] for k, v in ca.items()})
    for key in ("extract", "prepare"):
        base, candidate = (clock[label][key] for label in "AB")
        reduction = 100 * (1 - candidate / base)
        require(math.isclose(reduction, result["reduction_pct"][key], abs_tol=1e-9), "incorrect timing")
        print(" ", key, round(base, 3), round(candidate, 3), round(reduction, 4), "% saved")


if __name__ == "__main__":
    for profile in ("native", "windows", "wasm"):
        check(ROOT / profile)
