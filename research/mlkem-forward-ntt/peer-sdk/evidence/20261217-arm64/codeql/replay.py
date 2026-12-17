"""Check CodeQL comparison logs without re-running queries. Standard library only."""
from pathlib import Path
import re
import ast
root=Path(__file__).resolve().parent
tables={"Metrics","ExtractedPaths","MacroCalls"}
def require(value,description):
    if not value:
        raise ValueError(description)
for target,order in (("native","AB"),("windows","BA"),("wasm","AB")):
    raw=(root/(target+".log")).read_text().splitlines()
    rows={"A":{},"B":{}}
    elapsed={"A":{},"B":{}}
    totals={}
    checked=[]
    for line in raw:
        if line.startswith("PROFILE "):
            checked.append(dict(ast.literal_eval(line[8:])))
        if line.startswith("TIMING_NS "):
            _,tag,arm,query,ns,size,*rest=line.split()
            require(tag==order and query not in elapsed[arm] and int(size)>0 and int(ns)>0,line)
            elapsed[arm][query]=int(ns)
        if line.startswith("ROWS "):
            _,tag,arm,table,count,digest=line.split()
            require(tag==order and table not in rows[arm] and int(count)>0 and re.fullmatch("[0-9a-f]{64}",digest),line)
            rows[arm][table]=(int(count),digest)
        if line.startswith("TOTAL_NS "):
            _,tag,arm,ns=line.split()
            require(tag==order and arm not in totals and int(ns)==sum(elapsed[arm].values()),line)
            totals[arm]=int(ns)
    require("".join(totals)==order and set(elapsed["A"])==tables and set(elapsed["B"])=={"Combined"},target)
    require(set(rows["A"])==tables and rows["A"]==rows["B"],target)
    require(checked==[{k:x[0] for k,x in rows["A"].items()}],target)
    pct=round(100*(1-totals["B"]/totals["A"]),4)
    require([line for line in raw if line.startswith("MATCH ")]==[f"MATCH {order} paired_pct {pct}"],target)
    print(target,order,sum(checked[0].values()),round(totals["A"]/1e9,3),round(totals["B"]/1e9,3),pct)
