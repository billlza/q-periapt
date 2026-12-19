"""Interleave setup + N sends including table teardown and verify the paired outputs."""
from pathlib import Path
import sys,subprocess,os,csv,json,statistics
ns = (1,4,8,12,16,24,32,64,128)
seeds=(203040,203041)
slots='AaBb'
orders=('ABba','BAab','abBA','baAB')
def check(flag,msg):
    if not flag: raise ValueError(str(msg))
def plan(seed):
    for i,n in enumerate(ns):
        for b in range(32):
            yield f'{seed},batch{n},{n},{b}',orders[(seed+i+b)%4]
def run(o,seed):
    out=o/str(seed)
    out.mkdir()
    env=dict(os.environ,QP_PUBLIC_ORDER=str(seed),QP_TABLE='compact')
    files={s:(out/(s+'.log')).open('w') for s in slots}
    procs={}
    try:
        for s in slots:
            exe=(o.parent/s.upper()/'setup.sha256').read_text().split(maxsplit=1)[1].strip()
            procs[s]=subprocess.Popen([exe,'tests::prepared_peer_measurements','--exact','--nocapture'],env=env,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True,bufsize=1)
        def line(s):
            row=procs[s].stdout.readline()
            check(row,'unexpected EOF '+s)
            files[s].write(row)
            return row.strip()
        def ready(s,k):
            while True:
                row=line(s)
                if row.startswith('READY,'):
                    check(row=='READY,'+k,row)
                    return
                check('QP_ROW,' not in row,row)
        batch=list(plan(seed))
        for s in slots:ready(s,batch[0][0])
        with (out/'order.csv').open('w') as f:
            for i,(k,order) in enumerate(batch):
                for s in order:
                    p=procs[s]
                    p.stdin.write(k+'\n')
                    p.stdin.flush()
                    check(line(s).startswith('QP_ROW,'+k+','),k)
                    if i+1<len(batch): ready(s,batch[i+1][0])
                print(k,order,sep=',',file=f)
        for s,p in procs.items():
            p.stdin.close()
            files[s].write(p.stdout.read())
            check(p.wait(timeout=30)==0,s)
    finally:
        for p in procs.values():
            if p.poll() is None: p.kill()
            p.wait()
        for f in files.values(): f.close()
def replay(o):
    results=[]
    for seed in seeds:
        d=o/str(seed)
        schedule=list(plan(seed))
        check((d/'order.csv').read_text().splitlines()==[k+','+order for k,order in schedule],d)
        rows={}
        for s in slots:
            lines=(d/(s+'.log')).read_text().splitlines()
            check(sum('test result: ok. 1 passed; 0 failed;' in line for line in lines)==1,s)
            check(sum('QP_TABLE,Compact' in line for line in lines)==1,s)
            check('QP_BACKEND,mlkem-native-2.1.0/portable-c+qp-768-one-shot' in lines,s)
            check('QP_SIZES,6184,'+('20480' if s.upper()=='A' else '15360') in lines,s)
            check([r[6:] for r in lines if r.startswith('READY,')]==[k for k,_ in schedule],s)
            rows[s]=[r.split(',') for r in lines if r.startswith('QP_ROW,')]
            check(len(rows[s])==len(schedule),s)
        for i,(k,order) in enumerate(schedule):
            data={}
            for s in slots:
                t=rows[s][i]
                check(len(t)==8 and ','.join(t[1:5])==k and t[5]==rows['A'][i][5] and min(map(int,t[6:]))>0,t)
                data[s]=tuple(int(x)/1000/int(t[3]) for x in t[6:])
            def avg(s,j):return (data[s][j]+data[s.lower()][j])/2
            da,a,db,b=avg('A',0),avg('A',1),avg('B',0),avg('B',1)
            results.append(dict(seed=seed,n=int(t[3]),block=int(t[4]),order=order,first=t[5],old=a,new=b,direct_old=da,direct_new=db,saving=100*(1-b/a),versus_direct=100*(1-b/db)))
    with (o/'setup.csv').open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(results[0]),lineterminator='\n')
        w.writeheader()
        w.writerows(results)
    for n in ns:
        group=[r for r in results if r['n']==n]
        check(len(group)==64 and sum(r['first']=='true' for r in group)==32,n)
        print(n,*[round(statistics.median(r[k] for r in group),4) for k in ['old','new','saving','versus_direct']])
if __name__=='__main__':
    o=Path(sys.argv[2])
    if sys.argv[1]=='run':
        o.mkdir()
        check(len(os.sched_getaffinity(0))==1,'pin taskset')
        for seed in seeds: run(o,seed)
    elif sys.argv[1]!='replay': raise ValueError('mode')
    replay(o)
