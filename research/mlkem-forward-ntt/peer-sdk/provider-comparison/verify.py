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

ONE_SHOT_PROFILES = {
    'portable-one-shot': ('prepared-peer,portable-one-shot', 'mlkem-native-2.1.0/portable-c+qp-768-one-shot'),
    'split': ('prepared-peer,linux-x86_64-split', 'mlkem-native-2.1.0/x86_64-avx2+qp-768-one-shot'),
}


def identity(line,mode):
    if mode in ONE_SHOT_PROFILES:
        provider = ONE_SHOT_PROFILES[mode][1]
        if line.splitlines() != [f'RELEASE,{provider},16,512,256,768', f'ONE_SHOT,{provider},16']:
            raise ValueError(f'expected {provider} and 16 Direct round trips')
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

def verify(path, mode):
    sys.path.append(str(Path(__file__).resolve().parents[4] / "artifact"))
    from evidence_io import read_regular_snapshot

    if mode in ONE_SHOT_PROFILES:
        expected = ONE_SHOT_PROFILES[mode][0]
        features = read_regular_snapshot(path / "features.txt", maximum=4096, label="features")
        if features.data.decode().splitlines() != [expected]:
            raise ValueError(f'expected features {expected}')
    release = read_regular_snapshot(path / "release.log", maximum=1024**2, label="release identity")
    pairs = read_regular_snapshot(path / "pairs.log", maximum=16 * 1024**2, label="paired results")
    actual = identity(release.data.decode(), mode)
    replay(pairs.data.decode().splitlines(), actual)


if __name__ == '__main__':
    modes = ("portable", "dispatch", "linux-arm", "apple", *ONE_SHOT_PROFILES)
    if len(sys.argv) not in (2, 3) or sys.argv[-1] not in modes:
        raise SystemExit("run verify.py [PROFILE_DIRECTORY] MODE")
    verify(Path(sys.argv[1]) if len(sys.argv) == 3 else Path.cwd(), sys.argv[-1])
