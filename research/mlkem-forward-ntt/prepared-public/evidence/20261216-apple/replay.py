"""Check the packet and rebuild summary cells from the original public measurements."""
import csv
import hashlib
import json
import math
from pathlib import Path
from statistics import median

root = Path(__file__).resolve().parent


def require(value, detail):
    if not value:
        raise ValueError(detail)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def records(path):
    with path.open() as stream:
        return list(csv.DictReader(stream))


def same(values, expected):
    require(len(values) == len(expected) and all(math.isclose(float(a), b, rel_tol=1e-12)
            for a, b in zip(values, expected)), (values, expected))


def verify(path, rc=False, raw=False):
    data = records(path)
    uses = [0] if rc else [0, 1, 2, 4, 8]
    require(len(data) == 96 * len(uses), path)
    summary = [] if raw else records(path.with_suffix(".summary.csv"))
    require(raw or len(summary) == 3 * len(uses), path)
    for i, level in enumerate((512, 768, 1024)):
        for j, reuse in enumerate(uses):
            rows = [r for r in data if int(r["level"]) == level and int(r.get("uses", 0)) == reuse]
            require(sorted(int(r["block"]) for r in rows) == list(range(32)), path)
            order = [r["qp_first"] if rc else r["prepared_first"] for r in rows]
            sides = ["true", "false"] if rc else ["1", "0"]
            require(all(order.count(v) == 16 for v in sides), path)
            require(all(int(r["calls"]) == 256 for r in rows), path)
            x, y = ([int(r[k]) for r in rows] for k in
                    (["qp_ns", "rustcrypto_ns"] if rc else ["baseline_ns", "prepared_ns"]))
            require(min(x + y) > 0, path)
            ratios = [b / a for a, b in zip(x, y)]
            times = [median(x)/256000, median(y)/256000]
            if rc:
                by_order = [median(v for k, v in zip(order, ratios) if k == side) for side in sides]
                values = [level, *times, median(ratios), *by_order, sum(r > 1 for r in ratios), 32]
            else:
                size = int(rows[0]["context_bytes"])
                require(all(int(r["context_bytes"]) == size for r in rows), path)
                values = [level, reuse, size, *times, 100*(1-median(ratios)), sum(r < 1 for r in ratios), 32]
            if not raw:
                same(list(summary[i*len(uses)+j].values()), values)
                if level == 768:
                    print(path.name, *values)


def main():
    files = set()
    for line in (root/"SHA256SUMS").read_text().splitlines():
        checksum, name = line.split("  ", 1)
        p = (root / name).resolve()
        require(p.is_relative_to(root) and p not in files and digest(p) == checksum, name)
        files.add(p)
    require({p.resolve() for p in root.rglob("*") if p.is_file() and p != root/"SHA256SUMS"} == files,
            "manifest coverage")
    for tier in ("arm", "portable"):
        for seed in (203040, 203041):
            verify(root/"one-shot"/f"{tier}-release-{seed}.csv")
            verify(root/"rustcrypto"/f"{tier}-{seed}.csv", rc=True)
        verify(root/"one-shot"/f"{tier}-ubsan-203040.csv", raw=True)
    verify(root/"one-shot"/"apple-first-203040.csv", raw=True)
    rows = [json.loads(line) for line in (root/"codeql/runs.jsonl").read_text().splitlines()]
    require([r["arm"] for r in rows] == list("ABBA"), "CLI order")
    require(all(r["units"] == digest(root/"codeql/units.json") and r["count"] == 153 for r in rows),
            "compiler inputs")
    require(len(json.loads((root/"codeql/units.json").read_text())) == 153, "unit count")
    for field in ("seconds", "logical_bytes"):
        a, b = (median(r[field] for r in rows if r["arm"] == k) for k in "AB")
        print(field, a, b, 100*(1-b/a))
    print("PASS", len(files), "files and 72 paired release cells")


if __name__ == "__main__":
    main()
