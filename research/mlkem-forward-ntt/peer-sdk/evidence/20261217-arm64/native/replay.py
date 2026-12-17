"""Check every row before reporting median paired time savings."""
from pathlib import Path
from statistics import median
import sys

def load(path,layout):
    lines=Path(path).read_text().splitlines()
    host=next(x for x in lines if x.startswith("HOST ")).split()
    if len(host)!=5 or host[3]!=layout or host[4] not in ("gcc","clang"):
        raise ValueError("layout")
    if [x for x in lines if x.startswith("PASS ")] != [
        "PASS 2048 nine-entry matrices, 3072 coefficient boundary cases",
        "PASS 25 ACVP, 12800 three-way matches, 25 noncanonical keys"]*2:
        raise ValueError("correctness checks")
    mode=[x.split()[1] for x in lines if x.startswith("MODE ")]
    if len(mode)!=1 or mode[0] not in ("neon","sha3"):
        raise ValueError("mode")
    runs={}
    for row in lines:
        if not row.startswith("PORT,"):
            continue
        a,b,i,f,x1,x2,x3,x4=map(int,row.split(",")[1:])
        key=a,b,i
        case=[(0,1),(0,2),(1,2)].index((a,b))
        if (key in runs or i not in range(1,65) or f!=(i+case)%2 or min(x1,x2,x3,x4)<=0):
            raise ValueError(row)
        x,y=(x2+x3,x1+x4) if f else (x1+x4,x2+x3)
        runs[key]=(x/128000,y/128000,100*(1-y/x),f)
    if len(runs)!=192:
        raise ValueError("expected three comparisons, each with 64 blocks")
    return host[1:3]+host[4:]+mode,runs

if len(sys.argv)!=3:
    raise ValueError("AB and BA required")
left,x=load(sys.argv[1],"AB")
right,y=load(sys.argv[2],"BA")
if left!=right:
    raise ValueError("toolchain or platform mismatch")
print(*left)
for (a,b),name in [((0,1),"decode"),((1,2),"relative"),((0,2),"combined")]:
    for label,parts in [("AB",[x]),("BA",[y]),("both",[x,y])]:
        values=[v for part in parts for (c,d,_),v in part.items() if (a,b)==(c,d)]
        print(name,label,*[round(median(v[k] for v in values),4) for k in (0,1,2)],
              *[round(median(v[2] for v in values if v[3]==f),4) for f in (0,1)],
              sum(v[2]>0 for v in values),len(values))
