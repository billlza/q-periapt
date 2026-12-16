from pathlib import Path
from statistics import median
import sys
from csv import reader
names=dict(pq=64,digest=64,x25519=64,warm=64,two=2,short=8,medium=32,long=128,extended=512)

def check(path,seed):
    rows=[r for r in reader(Path(path).read_text().splitlines()) if r and r[0]=="QP_ROW"]
    if len(rows)!=len(names)*32:
        raise ValueError("missing experiment rows")
    count=0
    for name,n in names.items():
        v=[r for r in rows if r[2]==name]
        if sorted(int(r[4]) for r in v)!=list(range(32)) or sorted(r[5] for r in v)!=["false"]*16+["true"]*16:
            raise ValueError("unbalanced experiment")
        if not all(len(r)==8 and int(r[1])==seed and int(r[3])==n and min(int(r[6]),int(r[7]))>0 for r in v):
            raise ValueError("wrong seed, calls or elapsed time")
        x,y=([int(r[k])/1000/n for r in v] for k in [6,7])
        q=[100*(1-b/a) for a,b in zip(x,y)]
        cuts=[median(p for p,r in zip(q,v) if r[5]==s) for s in ["false","true"]]
        print(seed,name,n,*[round(t,3) for t in (median(x),median(y),median(q),*cuts)],sum(t>0 for t in q))
        count+=n*32
    return count
if __name__=="__main__":
    print("Matched pairs",sum(check(f"{sys.argv[1]}-{seed}.log",seed) for seed in (203040,203041)))
