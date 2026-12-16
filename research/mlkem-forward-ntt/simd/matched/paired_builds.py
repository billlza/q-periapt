# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Pin both CI native libraries and time complete ACVP operations in random order on a single processor."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import random
import statistics
import shutil
import subprocess
import sys
import tempfile
import time
import zipfile

HERE = Path.cwd()/"release-ci"
ROOT = Path(sys.argv[1]).resolve()
SCRIPTS = ROOT/"research/mlkem-forward-ntt/simd/matched"
spec = importlib.util.spec_from_file_location("verify", SCRIPTS/"verify_archive.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
q = v.q
cpu = min(os.sched_getaffinity(0))
os.sched_setaffinity(0,{cpu})
output = HERE/"cross"
output.mkdir(exist_ok=True)
info = Path("/proc/cpuinfo").read_text().split("\n\n")
section = next(p for p in info if p and p.splitlines()[0].split(":")[1].strip()==str(cpu))
(output/"cpuinfo.txt").write_text(section)
record = {"cpu":cpu, "model":next(l.split(":")[1].strip() for l in section.splitlines() if l.startswith("model name")),
          "python":platform.python_version(), "kernel":platform.release(),
          "cc":subprocess.check_output([q.CC,"--version"],text=True).splitlines()[0],
          "fixtures":{f.name:q.sha(f) for f in q.v.VECTORS.glob("acvp-ml-kem-*.json")},
          "adapter":q.sha(SCRIPTS/"verify_archive.py"), "builds":{}, "measurements":{}}
with tempfile.TemporaryDirectory() as tmp:
    work=Path(tmp)
    spec = importlib.util.spec_from_file_location("hosts", SCRIPTS/"archive_host.py")
    host = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(host)
    record["features"] = host.features(work)
    record["target"] = host.choose(record["features"])
    if record["target"]=="chained":
        v.sampler.admit(work)
    print(record["model"], record["target"], flush=True)
    libs={}
    for tag, number, expected in [
        ("g13",16963037614,"ee73d13c43093596918e3a159ea2efcf2df06491e4bb959f7dcc841bb054acc5"),
        ("g15",16962279576,"2ae6fb87e889f9a80840a360d63dadbc8a1750237cb9e9fea036f8a1fd306bb6")]:
        folder=work/tag
        folder.mkdir()
        archive=folder/"native.a"
        with zipfile.ZipFile(HERE/f"{number}.zip") as z:
            archive.write_bytes(z.read("native.a"))
            q.require(q.sha(archive)==expected,"input digest")
            upstream=json.loads(z.read("archive-203032.json"))
        images, image_hash=v.link(folder,archive,False)
        shutil.copyfile(folder/"bridges.so",output/(tag+"-bridges.so"))
        record["builds"][tag]={"archive":expected,"image":image_hash,"source":upstream["sources"],"build_cc":upstream["compiler"]}
        if record["target"] == "avx2":
            del images["chained"]
        v.public_keys(images)
        for tier in images:
            libs[tag+"-"+tier]=images[tier]
    q.require(record["builds"]["g13"]["source"]==record["builds"]["g15"]["source"],"different bridge sources")
    record["acvp"], calls = q.operations(libs,"g13-chained",False)
    record["order"]=list(libs)
    record["calls_per_batch"]=512
    for seed in (203036,203037):
        rng=random.Random(seed)
        report={}
        for name, group in calls.items():
            rows=[]
            for f,inputs in group:
                for j in range(64):
                    q.require(f(*inputs[j%len(inputs)])==0,"warmup")
            for block in range(31):
                order=list(range(len(group)))
                rng.shuffle(order)
                batch=[0]*len(group)
                for idx in order:
                    f,inputs=group[idx]
                    start=time.perf_counter_ns()
                    for j in range(512):
                        if f(*inputs[j%len(inputs)])!=0:
                            raise RuntimeError("timing call failed")
                    batch[idx]=time.perf_counter_ns()-start
                rows.append({"order":order,"ns":batch})
            report[name]=rows
        record["measurements"][seed]=report
        (output/"blocks.json").write_text(json.dumps(record,sort_keys=True)+"\n")
        print(record["model"],seed,len(report),flush=True)

summaries={}
for tag in ("g13","g15"):
    if record["target"]!="chained":
        break
    i=record["order"].index(tag+"-avx2")
    j=record["order"].index(tag+"-chained")
    reductions=[]
    wins=0
    for seed, report in record["measurements"].items():
        for name, rows in report.items():
            ratios=[r["ns"][j]/r["ns"][i] for r in rows]
            q.require(len(rows)==31 and min(ratios)>0, "incomplete pairs")
            reductions.append(100*(1-statistics.median(ratios)))
            wins+=sum(x<1 for x in ratios)
    q.require(len(reductions)==18, "missing medians")
    summaries[tag]={"min":min(reductions),"max":max(reductions),"wins":wins,"blocks":558}
receipt={"cpu":record["model"],"target":record["target"],"chained_vs_avx2_pct":summaries,
         "blocks_sha256":q.sha(output/"blocks.json")}
(output/"summary.json").write_text(json.dumps(receipt,indent=2)+"\n")
print(receipt)
