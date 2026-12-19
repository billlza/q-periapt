"""Same public recipients, live SDK randomness and release consumers. No private material is saved."""
from pathlib import Path
import csv, os, sys, random, statistics as stats, hashlib, itertools, subprocess
here=Path(os.environ.get('QP_OUT',Path(__file__).resolve().parent)).resolve()
labels=('base18','base23','new18','new23')
cases=('Direct','Compact','Full','Batch8','Batch32')
def schedule(i):
    rng=random.Random(4331+i)
    for j in range(33):
        seq=list(cases);rng.shuffle(seq)
        for case in seq:
            order=list(labels)
            rng.shuffle(order)
            yield j,case,order+order[::-1]
def digest(file):return hashlib.sha256(file.read_bytes()).hexdigest()
def verify(bin_root):
    for s in labels:
        build=(here/(s+'.build')).read_text().splitlines()
        if build[1]!=('129f843ee49027aacc8bed8a15cbff36d60f4921' if s.startswith('base') else '97d1c2b851c9025a5e6c5655e9af01ce66f0f905'):
            raise ValueError('tree')
        if not any(('clang version '+s[-2:]+'.') in row for row in build):raise ValueError('compiler')
        if not any(row.startswith(digest(here/'compact.rs')+' ') for row in build):raise ValueError('consumer')
        if bin_root is not None and not any(row.startswith(digest(bin_root/s)+' ') for row in build):raise ValueError('binary')
def run(bin_root):
    if len(os.sched_getaffinity(0))!=1:raise ValueError('pin one logical CPU')
    verify(bin_root)
    with (here/'raw.csv').open('x',newline='') as f, (here/'init.log').open('x') as init:
        w=csv.writer(f,lineterminator='\n')
        w.writerow(['key','block','case','position','binary','n','ns'])
        print('CPU',min(os.sched_getaffinity(0)),file=init)
        for i in range(8):
            path=here/f'recipient-{i}.bin'
            if not path.exists():
                pk=subprocess.check_output([bin_root/'new23','--generate'])
                if len(pk)!=1216:raise ValueError('public key')
                path.write_bytes(pk)
            print(i,digest(path),file=init)
            procs={}
            try:
                for s in labels:
                    p=procs[s]=subprocess.Popen([bin_root/s,path],stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,bufsize=1)
                    header=p.stdout.readline().strip()
                    if header!='READY mlkem-native-2.1.0/aarch64-native-arith+fips202-v8a-scalar+qp-768-one-shot 32':raise ValueError(header)
                    print(i,s,header,file=init)
                for j,case,order in schedule(i):
                    for pos,variant in enumerate(order):
                        p=procs[variant]
                        p.stdin.write(case+'\n')
                        p.stdin.flush()
                        c,n,ns=p.stdout.readline().split()
                        if c!=case or int(n)!=(8 if case=='Batch8' else 32) or int(ns)<=0:raise ValueError(c)
                        w.writerow((i,j,c,pos,variant,n,ns))
                for p in procs.values():
                    p.stdin.close()
                    if p.stdout.read() or p.wait()!=0: raise ValueError('exit')
            finally:
                for p in procs.values():
                    if p.poll() is None:p.kill()
                    p.wait()
    verify(bin_root)
def analysis():
    verify(None)
    records=iter(csv.DictReader((here/'raw.csv').open()))
    samples={k:[] for k in cases}
    init=(here/'init.log').read_text().splitlines()
    for i in range(8):
        pk=here/f'recipient-{i}.bin'
        assert pk.stat().st_size==1216 and f'{i} {digest(pk)}' in init
        for s in labels:
            assert f'{i} {s} READY mlkem-native-2.1.0/aarch64-native-arith+fips202-v8a-scalar+qp-768-one-shot 32' in init
        for j,c,order in schedule(i):
            q={s:0 for s in labels}
            for pos,s in enumerate(order):
                r=next(records)
                assert (int(r['key']),int(r['block']),r['case'],int(r['position']),r['binary'])==(i,j,c,pos,s)
                assert int(r['n'])==(8 if c=='Batch8' else 32) and int(r['ns'])>0
                q[s]+=int(r['ns'])/(2000*int(r['n']))
            if j:samples[c].append(q)
    assert next(records,None) is None
    with (here/'summary.csv').open('w',newline='') as f:
        w=csv.writer(f,lineterminator='\n');w.writerow(['before','after','case','median_before_us','median_after_us','paired_saving_pct','low','high','key_wins','wins','n'])
        for a,b in [('base18','new18'),('base23','new23'),('new18','new23'),('base18','new23')]:
            for c,rs in samples.items():
                assert len(rs)==256
                delta=[100*(1-r[b]/r[a]) for r in rs]
                m=stats.median
                rng=random.Random(4394)
                groups=[delta[j:j+32] for j in range(0,256,32)]
                sim=sorted(m(list(itertools.chain.from_iterable(rng.choices(groups,k=8)))) for _ in range(3000))
                row=[a,b,c]+[round(v,5) for v in (m(r[a] for r in rs),m(r[b] for r in rs),m(delta),sim[74],sim[2924])]+[sum(m(g)>0 for g in groups),sum(v>0 for v in delta),len(delta)]
                w.writerow(row)
                if c in ('Direct','Compact'):print(*row)
if not __debug__:raise ValueError('Do not use -O')
if len(sys.argv)==2: run(Path(sys.argv[1]).resolve())
analysis()
