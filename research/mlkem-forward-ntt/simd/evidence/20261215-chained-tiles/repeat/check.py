# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Replay retained Linux measurements and check the native manifest against the original."""
import hashlib
import json
import math
from pathlib import Path
from statistics import median
import zipfile

ROOT = Path(__file__).resolve().parent
SOURCE = "93f96db9cc9b1548e161cb20a8533757f1ddc583"
MERGE = "bf6b8ceb1139fff8363648e28bd363273ea7dfc6"
TREE = "49451ce4cd4b000abd28043c3f57c1a69a1a4759"
CANDIDATE = "matched-chained"

def check(ok, label):
    if not ok:
        raise ValueError(label)

def stats(rows, names, left, right, n):
    a,b = names.index(left), names.index(right)
    check(len(rows) == n and all(len(r)==len(names) and all(
        math.isfinite(v) and v>0 for v in r) for r in rows), "measurements")
    reductions = sorted(100*(1-r[b]/r[a]) for r in rows)
    bound = {31:10, 101:41}[n]
    return {"median_ns":median(r[b] for r in rows),"wins":sum(x>0 for x in reductions),
            "ratio":median(r[a]/r[b] for r in rows), "latency_pct":median(reductions),
            "interval":[reductions[bound-1],reductions[-bound]]}

def run():
    for line in (ROOT/"SHA256SUMS").read_text().splitlines():
        h, name=line.split("  ",1)
        check(hashlib.sha256((ROOT/name).read_bytes()).hexdigest()==h,name)
    result={}
    first = json.loads((ROOT.parent/"hosted/paired-benchmark.json").read_bytes())
    inv = json.loads((ROOT/"inverse.json").read_bytes())
    check(first["identity"]==inv["source"], "inverse source")
    result["inverse_local"]=stats(inv["batches"],inv["profiles"],"parent","chained",101)
    check(result["inverse_local"]["ratio"] == inv["median_speedup"], "inverse result")
    for a in json.loads((ROOT/"artifacts.json").read_bytes()):
        path=ROOT/"archives"/(a["name"]+".zip")
        check(a["workflow_run"]["head_sha"]==SOURCE and a["workflow_run"]["id"]==49631710556,
              "unexpected workflow")
        check("sha256:"+hashlib.sha256(path.read_bytes()).hexdigest()==a["digest"] and
              path.stat().st_size==a["size_in_bytes"],a["name"])
        with zipfile.ZipFile(path) as z:
            check(z.testzip() is None and z.read("revisions.txt").decode().splitlines()==[MERGE,TREE],
                  "merge tree")
            if "avx512" not in a["name"]:
                continue
            verified = json.loads(z.read("paired-ubsan.json"))
            x = json.loads(z.read("paired-benchmark.json"))
        check(verified["ubsan"] and not x["ubsan"] and
              verified["chained_complete"]==verified["complete"] and
              sum(v["acvp_cases"] for v in verified["complete"].values())==180,
              "integrated checks")
        for k in ("identity","matched_inputs"):
            check(first[k]==x[k]==verified[k], "source drift")
        t=x["timing"]
        names=t["backend_order"]
        check(t["pairs"]==31 and t["calls_per_batch"]==512 and
              set(t["operations"])==set(first["timing"]["operations"]), "cohort")
        result["cpu"]=x["cpu_model"]
        result["compiler"]=x["compiler"]
        result["same_binaries"]=x["build"]["library_sha256"]==first["build"]["library_sha256"]
        k=t["chained_forward"]
        result["forward"]=stats(k["batches_in_backend_order"],k["backend_order"],
                                "matched-codec",CANDIDATE,31)
        result["operations"]={}
        for name, op in t["operations"].items():
            check(len(op["orders"])==31 and all(sorted(o)==list(range(len(names)))
                                                for o in op["orders"]), name)
            row=[]
            for base in ("matched-codec","upstream-avx2-registers"):
                s=stats(op["batches"],names,base,CANDIDATE,31)
                check(s["ratio"]==op["chained_ratios"][base]["median_control_over_target"], name)
                row.append(s)
            result["operations"][name]=row
    check("forward" in result, "missing hosted comparison")
    print(json.dumps(result,indent=2))

if __name__ == "__main__":
    run()
