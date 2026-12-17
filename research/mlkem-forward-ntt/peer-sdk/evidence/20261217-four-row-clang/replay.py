"""Offline replay. Run python3 -B replay.py from the unzipped directory."""
import csv, hashlib, io, json, re
from collections import defaultdict
from contextlib import redirect_stdout
from pathlib import Path
from statistics import median, mean
from zipfile import ZipFile
import verify

ROOT=Path(__file__).resolve().parent
def check(value, msg):
    if not value:
        raise ValueError(msg)
def sha(data):
    return hashlib.sha256(data).hexdigest()
def report(name, rows):
    with (ROOT/name).open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=rows[0].keys(),lineterminator='\n')
        w.writeheader()
        w.writerows(rows)
def comparison(a,b):
    return round(100*(1-b/a),5)
def processor(raw):
    return re.search(r'model name\s*:\s*([^\n]+)',raw).group(1)

def replay_c(z,prefix,label,cpu,digests=None):
    for order in ('AB','BA'):
        meta=json.loads(z.read(prefix+order+'/meta.json'))
        check(meta['load_order']==order and meta['n']==64 and meta['blocks']==96 and not meta['same_binary'],label)
        if digests:
            for side in 'AB':
                for k,v in digests[side].items():
                    check(meta['sources'][side][k]==v,(side,k))
        rows=json.loads(z.read(prefix+order+'/raw.json'))
        check(len(rows)==384 and {(r['mode'],r['block']) for r in rows}=={(m,b) for m in (0,1,3,4) for b in range(96)},label)
        recorded=z.read(prefix+order+'.log').decode().splitlines()
        for m,task in [(0,'one-shot'),(1,'prepared'),(3,'public matrix'),(4,'prepare key')]:
            data=[]
            for r in rows:
                if r['mode']!=m: continue
                check(r['order']==('ABBA' if (r['block']//2+m)%2==0 else 'BAAB'),r)
                check(len(r['ns'])==4 and min(r['ns'])>0 and re.fullmatch('[0-9a-f]{64}',r['sha256']),r)
                t=[sum(ns for c,ns in zip(r['order'],r['ns']) if c==s)/128 for s in 'AB']
                data.append((t[0],t[1],100*(1-t[1]/t[0]),r['order']))
            a,b,g=[median(r[j] for r in data) for j in range(3)]
            line,=[x for x in recorded if x.startswith(str(m)+' ')]
            check([a,b,g]==[float(line.split()[i]) for i in (3,4,-1)],line)
            ctable.append(dict(series=label,host=cpu,placement=order,task=task,blocks=len(data),a_ns=a,b_ns=b,
                reduction_pct=round(g,5),abba_pct=round(median(r[2] for r in data if r[3]=='ABBA'),5),
                baab_pct=round(median(r[2] for r in data if r[3]=='BAAB'),5),wins=sum(t[2]>0 for t in data)))
def sdk(z,label,cpu):
    def get(p):return z.read('opt/'+p).decode()
    cbd=label.startswith('cbd2-sdk-')
    expected_a='5ef46f986971e15002765699925d75e06de04ded' if cbd else 'b1bea18d1a70f65566ee0a444b79b8d4d739495a'
    check(get('A.txt').splitlines()[0]==expected_a,label)
    v='ea95d09e805f85a881d0aa6296ad20a02ff57aaf' if label.startswith('clang-18-vs') else 'bdbbb95ca48157fb65668b48fa9e5ac62087f949'
    if cbd: v='5d7f864980591fc63d9c9932815c0a6ddf838583'
    check(get('B.txt').splitlines()[0]==v,label)
    digests={s:{Path(line.split()[1]).name:line.split()[0] for line in get(s+'.txt').splitlines()[2:]} for s in 'AB'}
    check((digests['A']==digests['B'])==label.startswith('clang-18-vs'),label)
    if cbd:
        check(digests['B']['prepared_peer.h']=='89c4134f39aea7f8b39164ab10f68050e72937f05f7847ff0b6bde8f94bd4b08',label)
        check([p for p in digests['A'] if digests['A'][p]!=digests['B'][p]]==['prepared_peer.h'],label)
    series=defaultdict(list)
    for slot in ['A','B']+[str(i)+'-'+s for i,s in enumerate('ABBABAAB',1)]:
        captured=io.StringIO()
        with redirect_stdout(captured):
            provider=verify.identity(get(slot+'/release.log'),'opt')
            verify.replay(get(slot+'/pairs.log').splitlines(),provider)
        check(captured.getvalue()==get(slot+'/summary.txt'),(slot,label))
        if slot in ('A','B'): continue
        data=defaultdict(list)
        for line in get(slot+'/pairs.log').splitlines():
            if not line.startswith('PAIR,'):continue
            _,name,seed,n,i,f,*times=line.split(',')
            a,b,c,d=map(int,times)
            q,r=(a+d,b+c) if f=='true' else (b+c,a+d)
            data[name].append((q/(2000*int(n)),q/r,100*(1-q/r)))
        for name,items in data.items():
            for seed in ('203040','203041'):
                summary,=[line.split() for line in captured.getvalue().splitlines() if line.startswith(name+' '+seed+' ')]
                strata.append(dict(series=label,host=cpu,slot=slot,task=name,seed=seed,
                    candidate_outer_pct=summary[5],candidate_inner_pct=summary[6],wins=summary[7],blocks=summary[8]))
            series[name].append([median(t[j] for t in items) for j in range(3)])
    for name,values in series.items():
        def means(j,sl=slice(None)):
            return [mean(t[j] for side,t in list(zip('ABBABAAB',values))[sl] if side==s) for s in 'AB']
        a,b=means(0)
        sdk_rows.append(dict(series=label,host=cpu,task=name,a_us=round(a,6),b_us=round(b,6),
          reduction_pct=comparison(a,b),ref_normalized_pct=comparison(*means(1)),
          abba_pct=comparison(*means(0,slice(0,4))),baab_pct=comparison(*means(0,slice(4,8))),
          baseline_vs_reference_pct=round(means(2)[0],5),candidate_vs_reference_pct=round(means(2)[1],5)))
    if 'AB/raw.json' in z.namelist(): replay_c(z,'',label,cpu,digests)

ctable,sdk_rows,strata=[],[],[]
for item in json.loads((ROOT/'manifest.json').read_bytes()):
    path=ROOT/'archives'/(str(item['artifact'])+'.zip')
    check(path.stat().st_size==item['size_in_bytes'] and 'sha256:'+sha(path.read_bytes())==item['digest'],path)
    with ZipFile(path) as z:
        check(z.testzip() is None and len(set(z.namelist()))==len(z.namelist()),path)
        if 'opt/A.txt' in z.namelist():
            sdk(z,item['name'],processor(z.read('opt/processor.txt').decode()))
        elif 'archive.log' in z.namelist():
            check('PASS Cargo release archive, 25 ACVP and 25 noncanonical keys in each of two modes' in z.read('archive.log').decode(),path)
        elif 'experiment.txt' in z.namelist():
            check(z.read('control.txt').decode().splitlines()[0]=='3fda9c19f631e26beda7324fe35446b8bd14b1d0',path)
            check(z.read('experiment.txt').decode().splitlines()[0]=='f6fb31d1466a6764511dc3232512c0d828da93ed',path)
            for v in ('cbd','pair'):
                check(z.read(v+'/check.txt').count(b'PASS 25 ACVP vectors, 12800 three-way outputs and 25 noncanonical public keys')==4,v)
                replay_c(z,v+'/',item['name']+'-'+v,processor(z.read(v+'/AB/cpu.txt').decode()))
        else:
            raise ValueError(path)
    print('verified',item['artifact'],item['name'])
check(len(sdk_rows)>=49 and len(ctable)>=88,'matrix incomplete')
for a,b in [('17172047792','17175160305')]:
    with ZipFile(ROOT/'archives'/(a+'.zip')) as left, ZipFile(ROOT/'archives'/(b+'.zip')) as right:
        for p in ('archive.sha256','consumer.sha256'):
            check(left.read(p).split()[0]==right.read(p).split()[0],p)
report('provider-strata.csv',strata)
report('sdk.csv',sdk_rows)
report('c.csv',ctable)
print('PASS',len(sdk_rows),'SDK summaries and',len(ctable),'C summaries')
