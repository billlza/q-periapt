"""Recompute all medians from measurements of the four portable ML-KEM paths."""
from collections import Counter
from itertools import permutations
from pathlib import Path
from statistics import median
import sys

lines = Path(sys.argv[1]).read_text().splitlines()
blocks = [s.split() for s in lines if s.startswith("BLOCK ")]
labels = ["current", "fold", "split", "both"]
if len(blocks) != 96 or sum(s.startswith("PASS ") for s in lines) != 8:
    raise ValueError("incomplete paired runs or correctness checks")
if [s.split()[1] for s in lines if s.startswith("BINARY ")] != labels:
    raise ValueError("unexpected builds")
results = []
for seed in ("203042", "203043"):
    rows = [r for r in blocks if r[1] == seed]
    orders = Counter(r[3] for r in rows)
    if [int(r[2]) for r in rows] != list(range(48)) or orders != Counter(
        {"".join(p): 2 for p in permutations("0123")}
    ):
        raise ValueError("order or block identity")
    if any(len(r) != 9 or int(r[4]) != 256 or min(map(int, r[5:])) <= 0 for r in rows):
        raise ValueError("invalid block")
    for j, name in enumerate(labels):
        samples = [int(r[5 + j]) for r in rows]
        ratios = [v / int(r[5]) for r, v in zip(rows, samples)]
        results.append(f"RESULT {seed} {name} {round(median(samples)/256000,4)} "
                       f"{round(100*(1-median(ratios)),3)} {sum(v < 1 for v in ratios)} 48")
if results != [s for s in lines if s.startswith("RESULT ")]:
    raise ValueError("host and replay disagree")
print(*results, sep="\n")
