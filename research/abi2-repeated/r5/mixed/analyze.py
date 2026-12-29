"""Recompute the two contention comparisons from raw observations."""
import csv, gzip, hashlib, io, itertools, json, math, random, sys
from collections import defaultdict
from pathlib import Path
from statistics import mean, median

if not __debug__:
    raise RuntimeError('enable assertions')
here=Path(__file__).resolve().parent
root=here.parent
out=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else root
out.mkdir(parents=True, exist_ok=True)
def sha(data): return hashlib.sha256(data).hexdigest()
meta=json.loads((root/'manifest.json').read_text())
roles=list(meta['libraries'])
n=len(roles)
orders=list(itertools.permutations(roles))
blocks=meta['blocks']
assert meta['suite']=='writer-cpu' and meta['cases']==[3,4] and meta['started']<=meta['finished']
assert n in (2,3,4) and blocks>0 and blocks%len(orders)==0
assert sha((here/'concurrent.c').read_bytes())==meta['source']['sha256']
assert len({lib['sha256'] for lib in meta['libraries'].values()})==n
def save(name,header,rows):
    with (out/(name+'.csv')).open('w',newline='') as f:
        w=csv.writer(f,lineterminator='\n')
        w.writerow(header.split())
        for row in rows:
            w.writerow(round(x,6) if isinstance(x,float) else x for x in row)
def latency(times):
    wall,cpu=zip(*times)
    result={}
    for metric,series in [('wall',wall),('cpu',cpu),('wall_minus_cpu',[a-b for a,b in times])]:
        data=sorted(series)
        for name,f in [('p50',500),('p95',950),('p99',990),('p999',999),('max',1000)]:
            result[f'{metric}_{name}_us']=data[math.ceil(len(data)*f/1000)-1]/1000
    result['cpu_at_wall_max_us']=cpu[wall.index(max(wall))]/1000
    result['wall_gt100us']=sum(v>100000 for v in wall)
    result['wall_gt1ms']=sum(v>1000000 for v in wall)
    result['cpu_gt1ms']=sum(v>1000000 for v in cpu)
    result['wall_minus_cpu_gt1ms']=sum(a-b>1000000 for a,b in times)
    return result
with (root/'raw/processes.csv').open() as f:
    records=list(csv.reader(f))[1:]
assert len(records)==blocks*2*n
packed=defaultdict(lambda:defaultdict(list))
pool=defaultdict(list)
throughput=defaultdict(lambda:[0,0,0,0,0])
byprocess=[]; overlap=[]; clocks=[]
for k,record in enumerate(records):
    b,i=divmod(k,2*n)
    first=orders[b%len(orders)]
    role=(first+first[::-1])[i]
    rev=(i>=n)^(b%2==1)
    assert record[:7]==[str(b),str(i),role,str(int(rev)),role,meta['libraries'][role]['sha256'],'0']
    name,digest=record[7:]
    assert name==f'b{b:03}-{i}-{role}.csv.gz'
    raw=(root/'raw'/name).read_bytes()
    assert sha(raw)==digest
    lines=csv.reader(io.StringIO(gzip.decompress(raw).decode('ascii')))
    def row(tag):
        kind,*fields=next(lines)
        assert kind==tag
        return list(map(int,fields))
    cost,ccost=row('timers')
    assert cost>0 and ccost>=0
    clocks.append([b,i,role,cost/2048,ccost/2048])
    for readers in ([4,3] if rev else [3,4]):
        assert row('case')==[readers]
        group=f'mix_{readers}r1w'
        counts=[]; spans=[]
        for t in range(readers):
            idx,r0,r1,s,e,ts,te=row('reader')
            assert idx==t and min(r0,r1)>0 and r0%16==r1%16==0
            counts.append(r0)
            spans.append((s,e,ts,te))
        writes,s,e,ts,te=row('writer')
        cpu0,cpu1=row('cpu')
        assert writes==2048 and min(cpu0,cpu1)>0
        spans.append((s,e,ts,te))
        assert all(0<a<z<=c<d for a,z,c,d in spans)
        start,end,tstart,tend=zip(*spans)
        assert max(end)<=min(tstart) and e==min(end) and te==min(tend)
        overlap.append([b,i,role,group,(e-max(start))/(e-s),(te-max(tstart))/(te-ts)])
        assert e>max(start) and te>max(tstart)
        times=[]
        for j in range(writes):
            ix,wall,cpu=row('elapsed')
            assert j==ix and wall>0 and cpu>=0
            times.append((wall,cpu))
        assert sum(a for a,c in times)<=te-ts and sum(c for a,c in times)<=cpu1
        pool[group,role].extend(times)
        dur=max(end[:-1])-min(start[:-1])
        p=throughput[group,role]
        for ix,val in enumerate((sum(counts),dur,writes,e-s,cpu0)):
            p[ix]+=val
        values=latency(times)
        values.update(reader_ops_per_s=sum(counts)*1e9/dur,writer_ops_per_s=writes*1e9/(e-s),
                      writer_cpu_pct=100*cpu0/(e-s),writer_cpu_mean_us=cpu0/writes/1000,
                      writer_wall_mean_us=(e-s)/writes/1000)
        for key,value in values.items():
            packed[group,key][role,b].append(value)
            byprocess.append([b,i,role,group,key,value])
    assert next(lines,None) is None
save('timer','block position role wall_ns cpu_ns',clocks)
save('overlap','block position role group throughput_overlap sample_overlap',overlap)
save('byprocess','block position role group metric value',byprocess)
pooled=[]
for (group,role),times in sorted(pool.items()):
    assert len(times)==blocks*2*2048
    rc,rt,wc,wt,cpu=throughput[group,role]
    values=latency(times)
    values.update(reader_ops_per_s=rc*1e9/rt,writer_ops_per_s=wc*1e9/wt,writer_cpu_pct=100*cpu/wt)
    for key,value in values.items():
        pooled.append([group,role,len(times),key,value])
save('pooled','group role samples metric value',pooled)
pairs=[]; summary=[]
for (group,metric),data in sorted(packed.items()):
    assert len(data)==blocks*n and all(len(v)==2 for v in data.values())
    for ref,candidate in itertools.combinations(roles,2):
        names=[group,metric,ref,candidate]
        left,right=([mean(data[role,b]) for b in range(blocks)] for role in (ref,candidate))
        direction=1 if metric.endswith('per_s') else -1
        # CPU share, residuals and CPU-at-peak are explanatory only.
        if metric in ('writer_cpu_pct','cpu_at_wall_max_us') or metric.startswith('wall_minus_cpu_'):
            direction=0
        gain=[]; wins=ties=0
        for b,(x,y) in enumerate(zip(left,right)):
            delta=direction*(y-x)
            pct=delta*100/x if x>0 and direction else None
            if pct is not None: gain.append(pct)
            wins+=int(delta>0); ties+=int(x==y)
            pairs.append([*names,b,x,y,pct])
        stats=[None]*3
        if len(gain)==blocks:
            rng=random.Random(317)
            res=sorted(median(rng.choices(gain,k=blocks)) for _ in range(5000))
            stats=[median(gain),res[125],res[4874]]
        summary.append([*names,blocks,wins if direction else None,ties,median(left),median(right),*stats])
save('paired','group metric reference candidate block reference_value candidate_value gain_pct',pairs)
save('summary','group metric reference candidate blocks wins ties reference_value candidate_value gain_pct low95 high95',summary)
print(f'Verified {len(records)} processes and {len(records)*2*2048} writer samples.')
