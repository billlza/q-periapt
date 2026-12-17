"""Produce comparable paired blocks, with the run and compiler kept separate."""
from pathlib import Path
from statistics import median, quantiles
import csv, sys
base=Path(__file__).resolve().parent
out=csv.writer(sys.stdout,lineterminator="\n")
summary=sys.argv[1:]==["--summary"]
if summary:
    out.writerow(["entry","round","compiler","reference","blocks","faster","reference_median_us","candidate_median_us","reduction_q1_pct","reduction_median_pct","reduction_q3_pct"])
else:
    out.writerow(["entry","round","compiler","reference","seed","block","order","reference_us","candidate_us","reduction_pct"])
for cc in ("gcc","clang"):
    for n,prefix in enumerate(("","repeat-"),1):
        name=prefix+cc
        values={}
        def add(kind,ref,seed,block,first,r,c):
            if min(r,c)<=0:
                raise ValueError("duration")
            pct=100*(1-c/r)
            values.setdefault((kind,ref),[]).append((r,c,pct))
            if not summary:
                out.writerow([kind,n,cc,ref,seed,block,"ABBA" if first else "BAAB",f"{r:.9f}",f"{c:.9f}",f"{pct:.7f}"])
        for line in (base/"sdk"/(name+".log")).read_text().splitlines():
            if not line.startswith("PAIR "):
                continue
            _,i,reverse,a,b,c,d=line.split()
            edge=(int(a)+int(d))/128000
            mid=(int(b)+int(c))/128000
            first=reverse=="0"
            add("public", "single-decode","",i,first,edge if first else mid,mid if first else edge)
        for line in (base/"peers"/name/"pairs.log").read_text().splitlines():
            if not line.startswith("PAIR,"):
                continue
            _,ref,seed,count,i,candidate_first,a,b,c,d=line.split(",")
            edge=(int(a)+int(d))/(2000*int(count))
            mid=(int(b)+int(c))/(2000*int(count))
            first=candidate_first=="false"
            add("fixture",ref,seed,i,first,edge if first else mid,mid if first else edge)
        if len(values)!=4 or any(len(v)!=64 for v in values.values()):
            raise ValueError("incomplete cohort")
        for (kind,ref),rows in values.items():
            r,c,pct=zip(*rows)
            q=quantiles(pct,n=4,method="inclusive")
            if summary:
                out.writerow([kind,n,cc,ref,len(rows),sum(x>0 for x in pct),*[f"{x:.4f}" for x in (median(r),median(c),*q)]])
