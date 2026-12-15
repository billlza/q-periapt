# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Offline replay of the retained timing reports. No compiler or Git required."""
import hashlib
import json
import math
import zipfile
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
OLD, NEW, UP = "matched-codec", "matched-chained", "upstream-avx2-registers"
OPS = [f"{level}-{op}" for level in (512,768,1024) for op in ("keyGen","encap","decap")]

def require(value, label):
    if not value:
        raise ValueError(label)

def read(file):
    return json.loads((HERE/file).read_bytes())

def stats(rows, names, old, new, n):
    require(len(rows)==n and len(set(names))==len(names), "block count")
    require(all(len(row)==len(names) and all(math.isfinite(x) and x>0 for x in row)
                for row in rows), "invalid time")
    i, j = names.index(old), names.index(new)
    ratios = [row[i]/row[j] for row in rows]
    reductions = sorted(100*(1-1/x) for x in ratios)
    lower = {31:10, 101:41}[n]
    return {"median_control_ns": median(row[i] for row in rows),
            "median_candidate_ns": median(row[j] for row in rows),
            "median_speedup": median(ratios), "paired_reduction_pct": median(reductions),
            "wins": sum(v>0 for v in reductions), "pairs": n,
            "pointwise_interval_pct": [reductions[lower-1], reductions[-lower]]}

def check_order(data, names, n):
    require(len(data["orders"]) == n and all(sorted(order)==list(range(len(names)))
            for order in data["orders"]), "incomplete block")

def verify_checked(x):
    require(x["ubsan"] and x["forward_polynomials"]==324 and x["ring_cases"]==36
            and x["operators"]=={"cached_rank_products":108,"direct_inverse":292}, "direct tests")
    require(x["bounds"]["compiled_endpoints"]==512 and x["bounds"]["layer_abs_max"][-1]==16117,
            "bounds")
    require(set(x["complete"])==set(OPS) and x["chained_complete"]==x["complete"]
            and sum(r["acvp_cases"] for r in x["complete"].values())==180, "complete cases")
    require(all(s["distinct_inputs"]==3 for s in x["public_schedule"]["schedules"].values()),
            "schedule")

def replay(x):
    t = x["timing"]
    names = t["backend_order"]
    require(not x["ubsan"] and t["calls_per_batch"]==512 and t["pairs"]==31, "timed build")
    k = t["chained_forward"]
    result = {"forward":stats(k["batches_in_backend_order"], k["backend_order"], OLD, NEW, 31)}
    require(k["calls_per_batch"] == 4096, "forward batch")
    for op in OPS:
        data = t["operations"][op]
        check_order(data,names,31)
        result[op] = {}
        for control in (OLD, UP):
            v = stats(data["batches"], names, control, NEW,31)
            src = data["chained_ratios"][control]
            require(v["median_speedup"]==src["median_control_over_target"]
                    and v["wins"]==src["target_wins"], op)
            result[op][control] = v
    return result

def main():
    for line in (HERE/"SHA256SUMS").read_text().splitlines():
        expected, path = line.split("  ", 1)
        require(hashlib.sha256((HERE/path).read_bytes()).hexdigest()==expected,path)
    src = read("sources.json")
    for item in read("artifacts.json"):
        path = HERE/"archives"/(item["name"]+".zip")
        require(item["size_in_bytes"]==path.stat().st_size and
                "sha256:"+hashlib.sha256(path.read_bytes()).hexdigest()==item["digest"],"artifact")
        with zipfile.ZipFile(path) as z:
            require(z.testzip() is None and z.read("revisions.txt").decode().splitlines()==
                    [src["merge"],src["tree"]], "archive provenance")
            if "avx512" in item["name"]:
                for key in ("paired-ubsan.json","paired-benchmark.json"):
                    require(z.read(key)==(HERE/"hosted"/key).read_bytes(), key)
    checked = read("checked.json")
    verify_checked(checked)
    p = read("parent-pair.json")
    base = read("baseline.json")
    results = {}
    for seed in (203030,203031):
        t = read(f"paired-{seed}.json")
        require(t["timing"]["seed"] == seed and t["identity"]==checked["identity"]==p["source"]
                and t["matched_inputs"]==p["matched"]==checked["matched_inputs"], "inputs")
        for name in (OLD,NEW,UP):
            src = base if name==OLD else t
            require(p["library_sha256"][name]==src["build"]["library_sha256"][name],name)
        results[str(seed)] = replay(t)
    require(p["pairs"]==101 and p["calls"]==256 and p["seed"]==203032, "parent pairs")
    results["parent"] = {}
    for op in OPS:
        d = p["operations"][op]
        check_order(d,p["order"],101)
        results["parent"][op] = {clock:{name:stats(d[clock],p["order"],name,NEW,101)
                                 for name in (OLD,UP)} for clock in ("wall","thread")}
    k = p["forward"]
    results["parent"]["forward"] = stats(k["batches_in_backend_order"],k["backend_order"],OLD,NEW,31)
    ab = read("ablation.json")["forward"]
    results["ablation"] = {name:stats(ab["batches_in_backend_order"],ab["backend_order"],
                                      "control", name,31) for name in ab["backend_order"][1:]}
    if (HERE/"hosted/paired-benchmark.json").is_file():
        ch = read("hosted/paired-ubsan.json")
        verify_checked(ch)
        t = read("hosted/paired-benchmark.json")
        require(t["identity"]==ch["identity"]==p["source"] and
                t["matched_inputs"]==ch["matched_inputs"]==p["matched"], "hosted identity")
        results["hosted"] = replay(t)
    print(json.dumps(results,indent=2))

if __name__ == "__main__":
    main()
