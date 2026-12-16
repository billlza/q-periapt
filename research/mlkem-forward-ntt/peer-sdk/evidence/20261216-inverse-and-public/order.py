"""Describe the sensitivity to execution order of each paired timing median."""
from pathlib import Path
from statistics import median
import sys

lines = Path(sys.argv[1]).read_text().splitlines()
print("seed order blocks saving_pct wins")
for seed in (203046,203047):
    blocks = [l.split() for l in lines if l.startswith(f"BLOCK {seed} ")]
    if len(blocks) != 64:
        raise ValueError("missing comparison")
    for order in ("01", "10"):
        deltas = [100*(1-int(r[6])/int(r[5])) for r in blocks if r[3] == order]
        if len(deltas) != 32:
            raise ValueError("missing order")
        print(seed,order,len(deltas),round(median(deltas),3),sum(d > 0 for d in deltas))
