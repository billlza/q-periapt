"""Replay balanced public SDK calls. The Rust test checks all round trips."""
from csv import reader
from itertools import permutations
from pathlib import Path
from statistics import median
import sys

path = Path(sys.argv[1])
rows = [r for r in reader(path.read_text().splitlines()) if r and r[0] == "LIVE"]
orders = sorted("".join(v) for v in permutations("0123"))
calls = (1, 2, 8, 32, 64, 128, 512)
if len(rows) != 2 * len(calls) * len(orders):
    raise ValueError("unexpected block count")
total = 0
print("seed uses mode baseline_us mode_us paired_saving_pct wins blocks")
for seed in [203044, 203045]:
    for n in calls:
        cell = [r for r in rows if int(r[1]) == seed and int(r[2]) == n]
        if (sorted(r[4] for r in cell) != orders or
                sorted(int(r[3]) for r in cell) != list(range(24)) or
                any(len(r) != 9 or min(map(int, r[5:])) <= 0 for r in cell)):
            raise ValueError("invalid rows, orders or timings")
        total += 4 * n * len(cell)
        baseline = [int(r[5]) for r in cell]
        for i, mode in enumerate(["basic", "compact", "full"], 6):
            sample = [int(r[i]) for r in cell]
            savings = [100*(1-b/a) for a,b in zip(baseline, sample)]
            print(seed, n, mode, round(median(baseline)/n/1000, 3),
                  round(median(sample)/n/1000, 3), round(median(savings), 3),
                  sum(s>0 for s in savings), len(cell))
print("Verified roundtrips", total)
