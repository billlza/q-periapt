"""Run with the path of the unpacked experiment-branch directory."""
import csv, json, statistics, sys
from collections import defaultdict
from pathlib import Path
p = Path(sys.argv[1])
metadata = {str(x["artifact"]):x for x in json.loads((p/"artifacts.json").read_text())}
totals = defaultdict(list)
with (p/"paired.csv").open() as f:
    for r in csv.DictReader(f):
        rec = metadata[r["artifact"]]
        cc = "gcc" if "-gcc-" in rec["name"] else "clang"
        arch = "aarch64" if "-arm-" in rec["name"] else "x86_64"
        v = "" if r["variant"] in ("prun","hrun") else r["variant"]
        key = (rec["phase"], arch, cc, v, ["one_shot","prepared"][int(r["mode"])])
        assert int(r["block"])==len(totals[key])
        assert r["order"] in ("ABBA","BAAB")
        a,b = [sum(int(r[f"time{i+1}_ns"]) for i,s in enumerate(r["order"]) if s==side) for side in "AB"]
        totals[key].append((1-b/a)*100)
for rec in json.loads((p/"results.json").read_text())["portable"]:
    cc = "gcc" if rec["compiler"].startswith("gcc") else "clang"
    key = (rec["phase"], rec["arch"], cc, rec["variant"], rec["mode"])
    times = totals.pop(key)
    assert len(times) == rec["blocks"]
    assert round(statistics.median(times),3) == rec["paired_reduction_pct"]
    assert sum(v>0 for v in times) == rec["faster_blocks"]
assert not totals
print("All paired rows reconcile with results.json")
