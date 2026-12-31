"""Recompute both orders, enforce exact trial counts and match the release implementation."""
import sys
from pathlib import Path
from statistics import median

def replay(lines,provider):
    expected={"kem_rc":64,"direct_rc":32,"kem_lc":64,"direct_lc":32,
              "warm_rc":32,"compact_rc":32,"full_rc":32}
    if [x for x in lines if x.startswith('BOUND,')] != [f'BOUND,{s},{provider}' for s in (203040,203041)]:
        raise ValueError("provider mismatch")
    if [x for x in lines if x.startswith('test tests::comparison::')] != ['test tests::comparison::compare_providers ... ok']:
        raise ValueError("test not executed")
    if sum(x.startswith("test result: ok. 1 passed; 0 failed;") for x in lines)!=1:
        raise ValueError("missing success")
    data={}
    for row in lines:
        if not row.startswith("PAIR,"):
            continue
        _,name,s,n,i,f,a,b,c,d=row.split(',')
        s,n,i,a,b,c,d=map(int,(s,n,i,a,b,c,d))
        key=name,s,i
        if (key in data or expected[name]!=n or s not in (203040,203041) or not 1<=i<=32
                or min(a,b,c,d)<=0 or f!=str((s+i)%2==0).lower()):
            raise ValueError(row)
        q,r=(a+d,b+c) if f=='true' else (b+c,a+d)
        data[key]=(q/(2000*n),r/(2000*n),100*(1-q/r),f)
    if len(data)!=448:
        raise ValueError("missing blocks")
    for label in expected:
        for seed in (203040,203041,0):
            vals=[v for (k,s,_),v in data.items() if k==label and (s==seed or not seed)]
            def med(j,order=None):
                return round(median(x[j] for x in vals if order is None or x[3]==order),4)
            print(label,seed or 'all',med(0),med(1),med(2),med(2,'true'),med(2,'false'),sum(x[2]>0 for x in vals),len(vals))
    print('verified',len(data),'blocks',sum(expected.values())*64,'unique workload inputs',sum(expected.values())*64*4,'timed operations')

def identity(line,mode):
    tag,provider,keys,compact,full,total=line.strip().split(',')
    profile=provider.removeprefix('mlkem-native-2.1.0/')
    allowed={'portable':{'portable-c'},'linux-arm':{'aarch64-native-arith+fips202-v8a-scalar'},
             'apple':{'aarch64-native-arith+fips202-v84a'},
             'dispatch':{'portable-c','x86_64-native-arith+fips202-avx2','x86_64-chained-avx512'}}
    if (profile==provider or profile not in allowed[mode] or
            (tag,keys,compact,full,total)!=('RELEASE','16','512','256','768')):
        raise ValueError('unexpected execution mode or count')
    print('provider',provider,mode)
    return provider

if __name__=='__main__':
    if len(sys.argv) != 2 or sys.argv[1] not in ("portable", "dispatch", "linux-arm", "apple"):
        raise SystemExit("run verify.py MODE in the extracted profile directory")
    sys.path.append(str(Path(__file__).resolve().parents[4] / "artifact"))
    from evidence_io import read_regular_snapshot

    release = read_regular_snapshot(Path("release.log"), maximum=1024**2, label="release identity")
    pairs = read_regular_snapshot(Path("pairs.log"), maximum=16 * 1024**2, label="paired results")
    actual = identity(release.data.decode(), sys.argv[1])
    replay(pairs.data.decode().splitlines(), actual)
