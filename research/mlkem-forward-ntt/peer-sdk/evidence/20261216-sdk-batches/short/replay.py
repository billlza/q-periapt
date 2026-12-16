"""Summarize complete Compact batches against two separate controls."""
import csv
from pathlib import Path
from statistics import median
import sys

folder = Path(sys.argv[1])
target = sys.argv[2]
provider = {"x86_64": "portable-c", "aarch64": "aarch64-native-arith+fips202-v8a-scalar"}[target]
rows = {}
for seed in (203048, 203049):
    lines = (folder / f"short-{seed}.log").read_text().splitlines()
    headers = [line for line in lines if line.startswith(("QP_SIZES,", "QP_TABLE,", "QP_BACKEND,"))]
    if headers != ["QP_TABLE,Compact", "QP_SIZES,6184,20480", "QP_BACKEND,mlkem-native-2.1.0/" + provider]:
        raise ValueError("unexpected backend, size or table")
    for row in csv.reader(line for line in lines if line.startswith("QP_ROW,")):
        tag, key, mode, size, block, order, x, y = row
        n, idx, x, y = map(int, (size, block, x, y))
        slot = (seed, mode, idx)
        if (int(key) != seed or order not in ("true", "false") or n not in range(1, 9)
                or mode not in (f"direct{n}", f"basic{n}") or idx not in range(64)
                or min(x, y) <= 0 or slot in rows):
            raise ValueError(row)
        rows[slot] = (order, x / n, y / n, 100 * (1 - y / x))
if len(rows) != 2048:
    raise ValueError("incomplete experiment")
print("backend", provider, "blocks", len(rows), "paired_encapsulations", 2 * 2 * 64 * sum(range(1, 9)))
for ref in ("direct", "basic"):
    for n in range(1, 9):
        for seed in (203048, 203049):
            g = [rows[(seed, f"{ref}{n}", i)] for i in range(64)]
            halves = [[v[3] for v in g if v[0] == order] for order in ("false", "true")]
            if [len(q) for q in halves] != [32, 32]:
                raise ValueError("unbalanced order")
            print(f"{ref} n={n} seed={seed} control_ns={median(v[1] for v in g):.1f} "
                  f"compact_ns={median(v[2] for v in g):.1f} "
                  f"reduction_pct={median(v[3] for v in g):.3f} "
                  f"control_first_pct={median(halves[0]):.3f} compact_first_pct={median(halves[1]):.3f} "
                  f"wins={sum(v[3] > 0 for v in g)}/64")
