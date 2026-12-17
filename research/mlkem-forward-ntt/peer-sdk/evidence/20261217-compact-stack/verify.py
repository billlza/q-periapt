"""Independent offline audit of the compact setup evidence. Python 3.11+, standard library."""
from pathlib import Path
import csv, hashlib, io, subprocess, sys
from statistics import median
from collections import defaultdict
root=Path(__file__).resolve().parent
def require(cond,msg):
    if not cond:
        raise ValueError(msg)
def contents():
    return {p.relative_to(root).as_posix():hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file() and p.name not in {"SHA256SUMS",".DS_Store"} and "__pycache__" not in p.parts}
def manifest():
    return "".join(f"{digest}  {path}\n" for path,digest in contents().items())
def execute():
    fmt=io.StringIO()
    out=csv.writer(fmt,lineterminator="\n")
    out.writerow(["platform","set","operation","base_median","candidate_median","unit","median_paired_reduction_pct","base_outer_pct","candidate_outer_pct","wins","pairs"])
    for folder in sorted(root.iterdir()):
        if not (folder/"blocks.log").exists():continue
        groups={"initial":[(folder/"blocks.log",False)]}
        if folder.name=="darwin":
            groups["balanced"]=[(folder/f"repeat-{i}.log",i%2==1) for i in range(1,5)]
        inputs=set()
        for batch,pairs in groups.items():
            series=defaultdict(list)
            for file,reverse in pairs:
                replay=subprocess.check_output([sys.executable,"-ISB",str(root/"run.py"),str(file)],text=True)
                receipt=file.with_suffix(".txt") if file.name!="blocks.log" else folder/"summary.txt"
                require(receipt.read_text()==replay,f"summary mismatch {file.name}")
                rows=file.read_text().splitlines()
                inputs.add(rows[0])
                a=[list(map(int,row.split()[4:])) for row in rows if row.startswith("STACK before ")]
                b=[list(map(int,row.split()[4:])) for row in rows if row.startswith("STACK after ")]
                if reverse:a,b=b,a
                for s,t in zip(a,b,strict=True):
                    for k,name in enumerate(["idle","calibration","compact","repeat","switch_to_full"]):
                        series[name].append((s[k],t[k],100*(1-t[k]/s[k]),None))
                for row in rows:
                    if not row.startswith("PAIR "):continue
                    _,op,i,flag,*ns=row.split()
                    a,b,c,d=map(int,ns)
                    order=int(flag)^int(reverse)
                    x,y=(a+d,b+c) if order==0 else (b+c,a+d)
                    series[op].append((x/128000,y/128000,100*(1-y/x),order))
            for name,vals in series.items():
                timed=name in ("setup","eight")
                require(len(vals)==(64 if timed else 8)*len(pairs),"row count")
                order=[round(median(v[2] for v in vals if v[3]==k),4) for k in (0,1)] if timed else ["",""]
                out.writerow([folder.name,batch,name,*[round(median(v[k] for v in vals),4) for k in (0,1)],
                    "us/recipient" if timed else "bytes",round(median(v[2] for v in vals),4),*order,sum(v[2]>0 for v in vals),len(vals)])
        require(len(inputs)==1,"public key set changed")
    return fmt.getvalue()
if __name__=="__main__":
    if sys.argv[1:]==["--csv"]:
        print(execute(),end="")
    else:
        require((root/"SHA256SUMS").read_text()==manifest(),"inventory or digest mismatch")
        require(execute()==(root/"results.csv").read_text(),"numerical mismatch")
        print("PASS",len(contents()),"files plus manifest. All stack samples and timing summaries replayed.")
