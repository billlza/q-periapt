"""Replay the actual public SDK fixture. Each shuffled block uses the reverse order on its second half."""
import csv, hashlib, os, random, statistics as st, subprocess, sys
from pathlib import Path
base=Path(__file__).resolve().parent
roles=('direct','basic','compact')
provs=('default','aws')
nblocks=18
cases={'keygen','encap','decap','fresh','reuse'}|{'batch_'+str(i) for i in (1,2,3,4,5,6,7,8,32,128)}|{'cycle_'+str(i) for i in (1,2,3,4,5,6,7,8,9,10,12,16,24,32)}
def seq():
    # A balanced latin square, plus reverse. Every profile occupies every position equally.
    for b in range(nblocks):
        order=tuple(roles[(i+b)%3] for i in [0,1,2])
        for p in (provs[::-1] if b%2 else provs):
            for i,r in enumerate(order+order[::-1]):
                yield b,p,i,r
def run():
    d=base/'proof'
    h={Path(x.split()[-1]).name:x.split()[0] for x in (d/'SHA256-binaries').read_text().splitlines()}
    for name in h: assert hashlib.sha256((base/'bin'/name).read_bytes()).hexdigest()==h[name]
    with (d/'raw.csv').open('x',newline='') as stream:
        w=csv.writer(stream,lineterminator='\n')
        w.writerow(['block','provider','ordinal','route','implementation','case','repeats','n','total_ns'])
        for b,p,i,r in seq():
            binary=base/'bin'/(('plain' if r=='plain' else 'prepared')+'-'+p)
            raw=subprocess.check_output([binary,r],text=True,timeout=15).splitlines()
            assert raw[0].startswith('provider,') and raw[1]=='profile,'+r and len(raw)==len(cases)+2, raw[:2]
            for row in raw[2:]: w.writerow([b,p,i,r,raw[0].partition(',')[2],*row.split(',')])
            stream.flush()
        print('done',nblocks*len(provs)*6,'independent launches')
def replay(d):
    times={}
    providers=set()
    with (d/'raw.csv').open() as f:
        rd=csv.DictReader(f)
        for b,p,i,r in seq():
            seen=set()
            for _ in cases:
                row=next(rd)
                assert [row[x] for x in ('block','provider','ordinal','route')]==[str(b),p,str(i),r]
                c=row['case']
                assert c in cases and c not in seen
                seen.add(c)
                n=int(row['n'])
                assert n==(int(c.split('_')[1]) if '_' in c else 1)
                reps=int(row['repeats'])
                assert reps==({'keygen':64,'encap':64,'decap':64,'fresh':16,'reuse':32}.get(c) or (max(2,128//n) if c.startswith('batch') else max(4,128//n)))
                val=int(row['total_ns'])/reps/n/1000
                assert val>0
                providers.add(row['implementation'])
                times.setdefault((p,r,c,b),[]).append(val)
        assert next(rd,None) is None
    assert len(providers)==1,providers
    w=csv.writer(sys.stdout,lineterminator='\n')
    w.writerow(['provider','base','candidate','case','base_us','candidate_us','saving_pct','lo95','hi95','wins','blocks'])
    for p in provs:
        for first,last in [('direct','basic'),('direct','compact'),('basic','compact')]:
            for c in sorted(cases):
                a,z=[[st.mean(times[p,r,c,b]) for b in range(nblocks)] for r in (first,last)]
                dif=[100*(1-y/x) for x,y in zip(a,z)]
                rng=random.Random(315)
                boot=sorted(st.median(rng.choices(dif,k=nblocks)) for _ in range(4000))
                w.writerow([p,first,last,c,*[round(t,4) for t in [st.median(a),st.median(z),st.median(dif),boot[100],boot[3899]]],sum(g>0 for g in dif),nblocks])
if __name__=='__main__':
    assert __debug__
    if sys.argv[1:] == ['run']:run()
    elif sys.argv[1:] == ['replay']:replay(base)
    else:raise SystemExit("expected run or replay")
