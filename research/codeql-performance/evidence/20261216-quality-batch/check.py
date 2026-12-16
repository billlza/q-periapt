"""Recheck the two reported pairs, including all input and result digests."""
from pathlib import Path
import re
root = Path(__file__).resolve().parent
expected = {"ExtractedPaths": 1266, "Metrics": 27, "MacroCalls": 44911}
previous = None
for order in ("AB", "BA"):
    lines = (root / (order+".txt")).read_text().splitlines()
    inputs = [x for x in lines if x.startswith(("DATABASE ", "SOURCE "))]
    if len(inputs) != 7 or len(set(inputs)) != 7:
        raise ValueError("missing database or query digests")
    if any(not re.fullmatch("[0-9a-f]{64}", s.split()[-1]) for s in inputs):
        raise ValueError("input digest")
    times, outputs = {}, {}
    for label in order:
        rows = [r.split() for r in lines if r.startswith("ROWS "+order+" "+label+" ")]
        if len(rows)!=3 or {r[3]:int(r[4]) for r in rows} != expected:
            raise ValueError("row counts")
        outputs[label] = {r[3]:r[5] for r in rows}
        if any(not re.fullmatch("[0-9a-f]{64}", s) for s in outputs[label].values()):
            raise ValueError("row digest")
        records = [r.split() for r in lines if r.startswith("TIMING_NS "+order+" "+label+" ")]
        if [r[3] for r in records] != (list(expected) if label=="A" else ["Combined"]):
            raise ValueError("query coverage")
        ns = [int(r[4]) for r in records]
        times[label] = sum(ns)
        if min(ns)<=0 or lines.count(f"TOTAL_NS {order} {label} {sum(ns)}")!=1:
            raise ValueError("time")
    if outputs["A"]!=outputs["B"] or (previous and previous!=(inputs,outputs["A"])):
        raise ValueError("input or row multiset mismatch")
    previous = inputs, outputs["A"]
    pct=round(100*(1-times["B"]/times["A"]),4)
    if lines.count(f"MATCH {order} paired_pct {pct}")!=1:
        raise ValueError("derived percentage")
    print(order, sum(expected.values()), "rows", times["A"]/1e9, times["B"]/1e9, pct, "%")
