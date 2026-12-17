"""Offline replay for the Q-Periapt 0.3.0 ARM64 native and portable experiments. Python 3.11+."""
from pathlib import Path
from hashlib import sha256
import re
import subprocess
import sys

root = Path(__file__).resolve().parent
def require(value, message):
    if not value:
        raise ValueError(message)
def run(cwd, script, *args):
    return subprocess.check_output([sys.executable, "-ISB", script, *args], cwd=root/cwd, text=True)
def contents(p):
    return (root/p).read_text(encoding="utf-8")
def digest(p):
    return sha256(p.read_bytes()).hexdigest()
def manifest():
    return "".join(f"{digest(p)}  {p.relative_to(root).as_posix()}\n" for p in sorted(root.rglob("*"))
                   if p.is_file() and p != root/"SHA256SUMS" and p.name!=".DS_Store" and "__pycache__" not in p.parts)
require(manifest()==contents("SHA256SUMS"), "file integrity or inventory mismatch")
print("SHA256SUMS OK")
from statistics import median
import csv, json, io
csvrows = [("study","platform","comparison","control_us","candidate_us","median_reduction_pct","order_1_pct","order_2_pct","wins","blocks")]
def record(study, platform, label, xs):
    require(len(xs)==7,"summary width")
    csvrows.append((study,platform,label,*xs))
for study,count in [("arm",6),("linear",6),("native",3)]:
    folders=sorted((root/study).glob("*/AB.log"))
    require(len(folders)==count,study)
    for path in folders:
        name=path.parent.name
        text=run(study,"replay.py",name+"/AB.log",name+"/BA.log")
        require(text==(path.parent/"summary.txt").read_text(),name)
        for row in text.splitlines()[1:]:
            label,layout,*xs=row.split()
            if layout=="both":
                record(study,name,label,xs)
for study in ["sdk","native-sdk"]:
    for cc in ["gcc","clang"]:
        raw=run(study,"replay.py",cc+".log")
        require(raw==contents(study+"/"+cc+"-summary.txt"),cc)
        for row in raw.splitlines()[:-1]:
            label,seed,first,second,*xs=row.split()
            if seed=="all":
                record(study,"linux-"+cc,label,[second,first,*xs])

def public_api(f, repeated=False):
    lines=f.read_text().splitlines()
    ready=[s.split()[1] for s in lines if s.startswith("READY ") and s.endswith(" 128")]
    require(len(ready)==2 and ready[0].startswith("mlkem-native-2.1.0/aarch64-native-arith+fips202-")
            and ready[1]==ready[0]+"+qp-768-one-shot", str(f))
    program="darwin/repeat.py" if repeated else "run.py"
    summary=run("real",program,str(f))
    require([s for s in lines if s.startswith("RESULT ")]==[summary.strip()],str(f))
    if not repeated:
        record("public",f.parent.name,"default",summary.strip().split()[1:])
    return lines

def repeat(folder,count):
    parts=[]
    for i in range(1,count+1):
        path=root/"real"/folder/f"round-{i}.log"
        lines=public_api(path,True)
        require("REVERSE "+str(i%2) in lines,"round order")
        require(lines[0]==contents("real/darwin/pairs.log").splitlines()[0],"corpus mismatch")
        for row in lines:
            if not row.startswith("PAIR "): continue
            k,flag,a,b,c,d=map(int,row.split()[1:])
            x,y=(a+d,b+c) if flag==0 else (b+c,a+d)
            parts.append((flag,x/128000,y/128000,100*(1-y/x)))
    record("public",folder,"pooled repeats",
           [round(median(x[i] for x in parts),4) for i in [1,2,3]]
           +[round(median(x[3] for x in parts if x[0]==f),4) for f in [0,1]]
           +[sum(x[3]>0 for x in parts),len(parts)])
for f in sorted((root/"real").glob("*/pairs.log")):
    public_api(f)
repeat("darwin",8)
repeat("darwin-hash",4)
quality=run("codeql","replay.py")
require(quality==contents("codeql/results.txt"),"CodeQL result receipt")
buf=io.StringIO()
csv.writer(buf,lineterminator="\n").writerows(csvrows)
if sys.argv[1:]==["--csv"]:
    print(buf.getvalue(),end="")
else:
    require(buf.getvalue()==contents("results.csv"),"results.csv")
    print("Replayed",len(csvrows)-1,"timing summaries and three CodeQL comparisons")
