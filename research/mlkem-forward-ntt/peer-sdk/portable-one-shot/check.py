"""Replay both C workloads and all six SDK processes. Verify every retained summary."""
from hashlib import sha256
from pathlib import Path
from statistics import median
import subprocess
import sys
import tempfile

p=Path(__file__).resolve().parent
for folder in [p,p/"fresh",p/"sdk",p/"sdk/repetitions"]:
    for line in (folder/"SHA256SUMS").read_text().splitlines():
        digest,name=line.split("  ")
        if Path(name).name!=name or sha256((folder/name).read_bytes()).hexdigest()!=digest:
            raise ValueError(name)

def check(program,args,expected):
    out=subprocess.check_output([sys.executable,"-ISB",program,*args])
    if out!=expected.read_bytes():
        raise ValueError(str(expected))

for folder in [p,p/"fresh"]:
    check(p/"replay.py",[folder/"AB.log",folder/"BA.log"],folder/"summary.txt")
    print(folder.name,(folder/"summary.txt").read_text().splitlines()[-1])
sdk=p/"sdk"
extra=sdk/"repetitions"
stats={}
for i in range(1,7):
    log=sdk/"apple.log" if i==1 else extra/f"apple-{i}.log"
    summary=sdk/"apple-summary.txt" if i==1 else extra/f"summary-{i}.txt"
    check(sdk/"replay.py",[log],summary)
    for row in summary.read_text().splitlines():
        if " all " in row:
            k,_,_,_,r,a,b,w,n=row.split()
            if n!="64":
                raise ValueError(n)
            stats.setdefault(k,[]).append((float(r),float(a),float(b),int(w)))
for k,v in stats.items():
    rates=[x[0] for x in v]
    print(k,"median",round(median(rates),4),"range",min(rates),max(rates),
          "wins",sum(x[3] for x in v),"of",64*len(v),"lowest order median",min(min(x[1:3]) for x in v))

def rejects(script,record,other=()):
    raw=record.read_text()
    row=next(x for x in raw.splitlines() if x.startswith(("PORT,","PAIR,")))
    fields=row.split(",")
    i=4 if fields[0]=="PORT" else 5
    flip={"true":"false","false":"true","0":"1","1":"0"}[fields[i]]
    alt=fields[:i]+[flip]+fields[i+1:]
    for changed in [raw.replace(row,""),raw+row+"\n",raw.replace(row,",".join(alt)),
                    raw.replace(row,row.rsplit(",",1)[0]+",0"),raw.replace("PASS ","MISSING ").replace("VERIFIED ","MISSING ")]:
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/"changed.log"
            path.write_text(changed)
            result=subprocess.run([sys.executable,"-ISB",script,path,*other],capture_output=True)
            if result.returncode==0 or b"ValueError" not in result.stderr:
                raise ValueError("negative control")
rejects(p/"replay.py",p/"AB.log",[p/"BA.log"])
rejects(sdk/"replay.py",sdk/"apple.log")
print("10/10 invalid records rejected")
