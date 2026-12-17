"""Check SDK timing blocks, including seed, order, counts and test identity."""
from pathlib import Path
from statistics import median
import sys

rows=Path(sys.argv[1]).read_text().splitlines()
for needle in ("VERIFIED 2048 timed and 64 warm-up keys","test tests::portable_trial::portable_sdk ... ok"):
    if rows.count(needle)!=1:
        raise ValueError(needle)
if sum(x.startswith("test result: ok. 1 passed; 0 failed;") for x in rows)!=1:
    raise ValueError("test result")
data={}
for row in rows:
    if row.startswith("PAIR,"):
        _,label,s,n,i,f,a,b,c,d=row.split(",")
        s,n,i,a,b,c,d=map(int,(s,n,i,a,b,c,d))
        key=label,s,i
        if (key in data or n!=32 or s not in (203040,203041) or i not in range(1,33)
                or f!=str((s+i)%2==0).lower() or min(a,b,c,d)<=0
                or label not in ("single","default","rustcrypto","libcrux")):
            raise ValueError(row)
        x,y=(a+d,b+c) if f=="true" else (b+c,a+d)
        data[key]=(x/64000,y/64000,100*(1-x/y),f)
if len(data)!=256:
    raise ValueError("incomplete record")
for name in ("single","default","rustcrypto","libcrux"):
    for seed in (203040,203041,0):
        vv=[v for (label,s,i),v in data.items() if label==name and (not seed or seed==s)]
        print(name,seed or "all",*[round(median(v[k] for v in vv),4) for k in range(3)],
              *[round(median(v[2] for v in vv if v[3]==f),4) for f in ("true","false")],
              sum(v[2]>0 for v in vv),len(vv))
print("verified 256 blocks, 32768 SDK calls")
