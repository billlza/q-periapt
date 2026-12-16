"""Verify the archived inventories, totals and ABBA estimate."""
from pathlib import Path
import json
import math

data = json.loads(Path(__file__).with_name("samples.json").read_bytes())
rows = data["rows"]
if [r["label"] for r in rows] != ["0A", "1B", "2B", "3A"]:
    raise ValueError("incomplete ABBA run")
for key in ("sources", "units", "counts"):
    if not all(r[key] == rows[0][key] for r in rows):
        raise ValueError(key)
for r in rows:
    if not math.isclose(r["total"], sum(r["seconds"].values())):
        raise ValueError("time mismatch")
for name, fn in {
    "seconds": lambda r: r["total"],
    "host": lambda r: r["seconds"]["host"],
    "target": lambda r: r["total"] - r["seconds"]["host"],
    "bytes": lambda r: sum(r["bytes"].values()),
}.items():
    x, y, z, w = map(fn, rows)
    a, b = (x + w) / 2, (y + z) / 2
    actual = [a, b, 100 * (1 - b / a)]
    if not all(math.isclose(u, v) for u, v in zip(actual, data["stats"][name], strict=True)):
        raise ValueError(name)
    print(name, *actual)

