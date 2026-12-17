"""Run independent release builds with the same corpus of fresh public keys."""
from pathlib import Path
from statistics import median
from subprocess import Popen, PIPE
import hashlib
import platform
import os
import sys

def summary(records,reverse):
    if len(records) != 64:
        raise ValueError("64 paired blocks required")
    groups = [[], []]
    for i, row in enumerate(records, 1):
        tag, block, flag, *times = row.split()
        if tag!="PAIR" or int(block)!=i or int(flag)!=(i+reverse)%2 or len(times)!=4:
            raise ValueError(row)
        a,b,c,d = map(int,times)
        if min(a,b,c,d)<=0:
            raise ValueError(row)
        x,y = (a+d,b+c) if int(flag)==0 else (b+c,a+d)
        groups[int(flag)].append((x/128000,y/128000,100*(1-y/x)))
    all_rows = groups[0]+groups[1]
    print("RESULT",*[round(median(v[j] for v in all_rows),4) for j in range(3)],
          *[round(median(v[2] for v in group),4) for group in groups],
          sum(v[2]>0 for v in all_rows),len(all_rows))

def main():
    if len(sys.argv)==2:
        lines=Path(sys.argv[1]).read_text().splitlines()
        summary([line for line in lines if line.startswith("PAIR ")],int(next(line for line in lines if line.startswith("REVERSE ")).split()[1]))
        return
    _,old,new,corpus = sys.argv
    data=Path(corpus).read_bytes()
    if len(data)!=4160*1216 or len({data[i:i+1184] for i in range(0,len(data),1216)})!=4160:
        raise ValueError("public recipient count")
    print("CORPUS",hashlib.sha256(data).hexdigest())
    records=[]
    with Popen([old,corpus],stdin=PIPE,stdout=PIPE,text=True) as a, Popen([new,corpus],stdin=PIPE,stdout=PIPE,text=True) as b:
        profile = "v84a" if platform.system()=="Darwin" else "v8a-scalar"
        for proc,suffix in [(a,""),(b,"+qp-768-one-shot")]:
            row=proc.stdout.readline().strip()
            print(row,flush=True)
            if row!=f"READY mlkem-native-2.1.0/aarch64-native-arith+fips202-{profile}{suffix} 128":
                raise ValueError(row)
        reverse=int(os.environ['REVERSE'])
        if reverse not in (0,1): raise ValueError(reverse)
        print('REVERSE',reverse,flush=True)
        for i in range(65):
            times=[]
            for proc in ((a,b,b,a) if (i+reverse)%2==0 else (b,a,a,b)):
                print(i,file=proc.stdin,flush=True)
                label,duration=map(int,proc.stdout.readline().split())
                if label!=i or duration<=0:
                    raise ValueError("invalid block")
                times.append(duration)
            if i:
                row=" ".join(map(str,["PAIR",i,(i+reverse)%2,*times]))
                print(row,flush=True)
                records.append(row)
        for proc in (a,b):
            proc.stdin.close()
            if proc.wait(timeout=10)!=0 or proc.stdout.read():
                raise ValueError("unexpected child output or failure")
    summary(records,reverse)
if __name__=="__main__":
    main()
