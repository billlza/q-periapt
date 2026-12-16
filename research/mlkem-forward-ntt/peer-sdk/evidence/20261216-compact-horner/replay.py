"""Validate the full paired experiment and report median elapsed-time reductions."""
import sys
from pathlib import Path
from statistics import median

lines = Path(sys.argv[1]).read_text(encoding="utf-8").splitlines()
if len(lines) != 385 or lines[0] != "PASS points=24 entries=3072 products=12288":
    raise ValueError("missing conformance results or incomplete block set")
rows = {}
for line in lines[1:]:
    tag, seed, uses, block, order, batch, old, new = line.split()
    seed, uses, block, batch, old, new = map(int, (seed, uses, block, batch, old, new))
    key = (seed, uses, block)
    first = (block + block // 2 + seed // 32) % 2 == 0
    if (tag != "BLOCK" or key in rows or seed not in (107, 223) or uses not in (0, 2, 8)
            or block not in range(64) or batch != 256 // (uses + 1) or min(old, new) <= 0
            or order != ("AB" if first else "BA")):
        raise ValueError(line)
    rows[key] = (order, old / batch, new / batch, 100 * (1 - new / old))
for n in (0, 2, 8):
    for s in (0, 107, 223):
        for which in ("all", "AB", "BA"):
            group = [r for (seed, uses, _), r in rows.items() if uses == n
                     and (not s or seed == s) and (which == "all" or r[0] == which)]
            gains = [r[3] for r in group]
            print(f"uses={n or 'hot'} seed={s or 'all'} order={which} "
                  f"old_ns={median(r[1] for r in group):.1f} "
                  f"new_ns={median(r[2] for r in group):.1f} "
                  f"reduction_pct={median(gains):.4f} "
                  f"wins={sum(g > 0 for g in gains)}/{len(gains)}")
