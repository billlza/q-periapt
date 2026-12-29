import csv
import os
from pathlib import Path
from statistics import median
import subprocess
import sys

modes = ("single_runtime","dual_runtime")
blocks = 12
roles = ("base","trimmed")
data = Path("results/calls.csv")


def order(b):
    return roles + roles[::-1] if b%2 == 0 else roles[::-1] + roles


if sys.argv[1] == "run":
    with data.open("x") as out, Path("results/loaded.txt").open("x") as log:
        out.write("block,position,role,mode,index,ns\n")
        for b in range(blocks):
            for i, role in enumerate(order(b)):
                lib = Path(role).resolve(strict=True)
                p = subprocess.run(["java","-Xms96m","-Xmx96m","-XX:+UseSerialGC",
                      f"-Djava.library.path={lib}", "-cp", "classes", "dev.qperiapt.android.QPeriaptSDKTest",
                      "src/bindings/signed-policy-vectors.json"], text=True, capture_output=True,
                      env={**os.environ,"LD_DEBUG":"libs"},timeout=60)
                if p.returncode:
                    raise RuntimeError(p.stderr[-2000:])
                loaded = [Path(line.split("calling init: ",1)[1].strip()).resolve(strict=True)
                          for line in p.stderr.splitlines() if "calling init: " in line and
                          any(x in line for x in ["libq_periapt_ffi", "libqperiapt_jni"])]
                assert sorted(loaded) == sorted([lib/"libq_periapt_ffi.so.2",lib/"libqperiapt_jni_abi2.so"]), loaded
                log.write(f"{b},{i},{role},{loaded}\n")
                header,*lines = p.stdout.splitlines()
                assert header == "mode,index,ns"
                for row in lines:
                    out.write(f"{b},{i},{role},{row}\n")

times = {}
with data.open() as stream:
    rows = csv.reader(stream)
    next(rows)
    for b in range(blocks):
        for i,role in enumerate(order(b)):
            for mode in modes:
                samples=[]
                for j in range(-1,768):
                    *meta, ns = next(rows)
                    assert meta == [str(b),str(i),role,mode,str(j)] and int(ns)>0
                    if j >= 0:
                        samples.append(int(ns))
                times[b,i,mode,"mean"] = sum(samples)/768
                times[b,i,mode,"p95"] = sorted(samples)[729]
    assert next(rows,None) is None
lines=["mode,metric,base_us,trimmed_us,paired_saved_pct,wins,blocks"]
for m in modes:
    for metric in ("mean","p95"):
        a, z = [[sum(times[b,i,m,metric] for i,r in enumerate(order(b)) if r==role)/2000
                 for b in range(blocks)] for role in roles]
        gains=[100*(1-y/x) for x,y in zip(a,z)]
        lines.append(f"{m},{metric},{median(a):.3f},{median(z):.3f},{median(gains):+.3f},{sum(g>0 for g in gains)},{blocks}")
text = "\n".join(lines)+"\n"
if sys.argv[1]=="run":
    Path("results/summary.csv").write_text(text)
print(text,end="")
