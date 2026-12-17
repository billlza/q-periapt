"""Recompute paired medians for prior, independently seeded and reverse-load tests."""
import json
from pathlib import Path
from statistics import median
from hashlib import sha256
root=Path(__file__).resolve().parent
if not __debug__:
    raise RuntimeError("run without -O")
data=json.loads((root/"artifacts.json").read_bytes())
refs={}
for r in data:
    payload=(root/(str(r["id"])+".json")).read_bytes()
    assert sha256(payload).hexdigest()==r["record_sha256"]
    v=json.loads(payload)
    m=v["meta"]
    assert m["revision"]==r["sha"] and m["n"]==64 and m["blocks"]==96
    assert len(v["raw"])==192 and v["check"].count("PASS 25 ACVP vectors")==2
    assert r["run"]==50052263380 or v["check"].count("PASS 65 x 55797")==2
    output=[]
    for mode in (0,1):
        d=[]
        for row in (row for row in v["raw"] if row["mode"]==mode):
            order,ns=row["order"],row["ns"]
            i=len(d)
            assert row["block"]==i and order==("ABBA" if (i//2+mode)%2==0 else "BAAB")
            assert refs.setdefault((r["run"],i),row["sha256"])==row["sha256"]
            assert len(ns)==4 and all(type(t) is int and t>0 for t in ns)
            a,b=[sum(t for c,t in zip(order,ns) if c==s) for s in "AB"]
            d.append(100*(1-b/a))
        assert len(d)==96
        output.append(round(median(d),4))
    print(r["run"],r["name"],v["cpu"],*output)
assert len(data)==12 and len(set(refs.values()))==len(refs)==288
