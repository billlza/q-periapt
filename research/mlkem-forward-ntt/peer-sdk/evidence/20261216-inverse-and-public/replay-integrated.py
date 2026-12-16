"""Verify the two source identities, block order and paired timing summaries."""
from pathlib import Path
import random
from statistics import median
import sys

lines = Path(sys.argv[1]).read_text().splitlines()
expected = {
    "control": "1012f37f1c6753a13943d6016da2f49132ebd5b8a26dc3fb410c6c6b5f41c722",
    "candidate": "14ab7f89b1597e4a5bb8d88099b0ae708ff33a9cb8e53018f5cf3612ca47c1be",
}
if [l for l in lines if l.startswith("HEADER ")] != [f"HEADER {k} {v}" for k, v in expected.items()]:
    raise ValueError("source identities differ")
bins = [l.split() for l in lines if l.startswith("BINARY ")]
if [b[1] for b in bins] != list(expected) or len(set(b[2] for b in bins)) != 2:
    raise ValueError("binary identities differ or missing")
for b in bins:
    if len(b) != 3 or len(bytes.fromhex(b[2])) != 32:
        raise ValueError("binary digest")
blocks = [l.split() for l in lines if l.startswith("BLOCK ")]
if len(blocks) != 128:
    raise ValueError("incomplete comparison")
results = []
for seed in [203046, 203047]:
    rows = [b for b in blocks if b[1] == str(seed)]
    order = ["01", "10"] * 32
    random.Random(seed).shuffle(order)
    if [int(b[2]) for b in rows] != list(range(64)) or [b[3] for b in rows] != order:
        raise ValueError("unbalanced order or missing sample")
    if any(len(b) != 7 or b[4] != "512" or min(map(int, b[5:])) <= 0 for b in rows):
        raise ValueError("malformed block")
    for i, mode in enumerate(expected):
        samples = [int(r[5+i]) for r in rows]
        ratios = [v / int(r[5]) for v, r in zip(samples, rows)]
        results.append(f"RESULT {seed} {mode} {round(median(samples)/512/1000,4)} "
                       f"{round(100*(1-median(ratios)),3)} {sum(v<1 for v in ratios)} 64")
if results != [l for l in lines if l.startswith("RESULT ")]:
    raise ValueError("recomputed medians disagree")
print(*results, sep="\n")
