"""Recompute both orders, enforce exact trial counts and match the release implementation."""
import sys
from pathlib import Path
from statistics import median

def normalize_libtest(lines, provider):
    # With one available CPU libtest prints the test name before the first
    # --nocapture line and its verdict after the last. Validate both layouts.
    rows = [line for line in lines if line]
    prefix = "test tests::comparison::compare_providers ... "
    first, second = (f"BOUND,{seed},{provider}" for seed in (203040, 203041))
    if (len(rows) != 453 or rows[0] != "running 1 test"
            or not rows[-1].startswith("test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured;")):
        raise ValueError("incomplete libtest report")
    if (rows[1], rows[-2]) == (prefix + first, "ok"):
        rows[1], rows[-2] = first, prefix + "ok"
    if (rows[1], rows[226], rows[-2]) != (first, second, prefix + "ok"):
        raise ValueError("provider or test verdict mismatch")
    for seed, start in ((203040, 2), (203041, 227)):
        for row in rows[start:start + 224]:
            fields = row.split(",")
            if len(fields) != 10 or fields[0] != "PAIR" or fields[2] != str(seed):
                raise ValueError("wrong trial group")
    return rows

def replay(lines,provider):
    lines = normalize_libtest(lines,provider)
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
    if mode == 'portable-one-shot':
        provider = 'mlkem-native-2.1.0/portable-c+qp-768-one-shot'
        if line.splitlines() != [f'RELEASE,{provider},16,512,256,768', f'ONE_SHOT,{provider},16']:
            raise ValueError('expected the portable one-shot provider and 16 Direct round trips')
        print('provider', provider, mode)
        return provider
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
    path=Path(sys.argv[1])
    if sys.argv[2] == 'portable-one-shot' and (path/'features.txt').read_text().splitlines() != [
            'prepared-peer,portable-one-shot']:
        raise ValueError('unexpected one-shot feature selection')
    actual=identity((path/'release.log').read_text(),sys.argv[2])
    replay((path/'pairs.log').read_text().splitlines(),actual)
