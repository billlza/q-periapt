"""Replay paired Mac/Linux ABI measurements. Use a fresh output directory to compare with the archived tables."""
import csv, gzip, hashlib, io, itertools, json, math, random, sys
from pathlib import Path
from collections import Counter, defaultdict
from statistics import mean, median

if not __debug__:raise RuntimeError("run without -O")
here=Path(__file__).resolve().parent
out=Path(sys.argv[1]) if len(sys.argv)>1 else here.parent
out.mkdir(parents=True,exist_ok=True)
root=here.parent
meta=json.loads((root/'manifest.json').read_text())
roles=list(meta['libraries'])
rounds=meta['blocks']; n=len(roles)
orders=list(itertools.permutations(roles))
assert n in (2,3,4) and rounds%len(orders)==0 and rounds>0 and meta['finished']>=meta['started']
assert len({a['sha256'] for a in meta['libraries'].values()})==n
assert meta['source']['sha256']==hashlib.sha256((here/meta['source']['name']).read_bytes()).hexdigest()
cases=[tuple(x) for x in meta['cases']]
assert (not cases)==(meta['suite']=='close')
def save(name,headers,rows):
    with (out/name).open('w',newline='') as f:
        w=csv.writer(f,lineterminator='\n')
        w.writerow(headers.split());w.writerows(rows)
def rounded(values):return [round(x,6) for x in values]
def quantiles(hist):
    weights=sum(hist.values())
    result=[]
    targets=[math.ceil(weights*f/1000) for f in (500,950,990,999)]
    rank=0
    for ns,c in sorted(hist.items()):
        rank+=c
        while len(result)<len(targets) and rank>=targets[len(result)]:
            result.append(ns/1000)
    assert len(result)==4
    return result
def ci(values):
    rng=random.Random(314311)
    res=sorted(median(rng.choices(values,k=rounds)) for _ in range(5000))
    return res[125],res[4874]
def pct(key,x,y):
    direction=1 if key.endswith('per_s') else -1
    if x==0:return None
    return direction*100*(y/x-1)
def add(b,i,r,group,metric,value):
    packed[group,metric][r,b].append(value)
    byprocess.append([b,i,r,group,metric,round(value,6)])
with (root/'raw/processes.csv').open() as f:
    records=list(csv.reader(f))[1:]
assert len(records)==rounds*2*n
packed=defaultdict(lambda:defaultdict(list));byprocess=[];timers=[];overlap=[];workers=[]
total_calls=0;total_samples=0;loads=[]
for k,rec in enumerate(records):
    b,i=divmod(k,2*n)
    first=orders[b%len(orders)]
    r=(first+first[::-1])[i]
    rev=(i>=n)^(b%2==1)
    assert rec[:7]==[str(b),str(i),r,str(int(rev)),r,meta['libraries'][r]['sha256'],'0']
    filename,digest=rec[-2:]
    assert filename==f'b{b:03}-{i}-{r}.csv.gz'
    data=(root/'raw'/filename).read_bytes()
    assert hashlib.sha256(data).hexdigest()==digest
    lines=csv.reader(io.StringIO(gzip.decompress(data).decode('ascii')))
    if not cases:
        trial=defaultdict(list)
        for op,place,num,idx,ns in lines:
            name=f'{op}_{place}_{num}'
            assert int(idx)==len(trial[name]) and int(ns)>=0
            trial[name].append(int(ns)/1000)
        total_samples+=sum(map(len,trial.values()))
        assert {k:len(v) for k,v in trial.items()}=={
            'single_key_alone_1':128,'empty_runtime_alone_0':128,'after_explicit_alone_0':128,
            **{f'{op}_{place}_{num}':1 for op in ('explicit_plus_parent','cascade')
               for place in ('front','tail') for num in (1,32,128,256)}}
        for name,values in trial.items():add(b,i,r,name,'time_us',median(values))
        continue
    clock=next(lines)
    assert clock[0]=='timer' and len(clock)==4
    timers.append([b,i,r,*clock[1:]])
    if meta['suite']=='mixed':
        spans=[];reads=[]
        for t in range(4):
            tag,worker,call_count,timed_count,*times=next(lines)
            assert tag=='reader' and int(worker)==t
            assert int(call_count)>0 and int(timed_count)>0 and int(call_count)%16==int(timed_count)%16==0
            reads.append(int(call_count));spans.append([int(t) for t in times])
        tag,nwrites,*times=next(lines)
        assert tag=='writer' and int(nwrites)==2048
        spans.append([int(t) for t in times])
        assert all(0<s<e<=ts<te for s,e,ts,te in spans)
        s,e,ts,te=zip(*spans)
        assert min(ts)>=max(e) and min(e)>max(s) and min(te)>max(ts)
        assert min(e)==e[-1] and min(te)==te[-1]
        overlap.append([b,i,r,'mix_4r1w',*rounded([(min(e)-max(s))/(max(e)-min(s)),
                                                    (min(te)-max(ts))/(max(te)-min(ts))])])
        hist=Counter()
        for idx in range(2048):
            tag,j,time=next(lines)
            assert tag=='elapsed' and int(j)==idx and int(time)>0
            hist[int(time)]+=1
        assert next(lines,None) is None and sum(t*w for t,w in hist.items())<=te[-1]-ts[-1]
        total_calls+=2048;total_samples+=2048
        add(b,i,r,'mix_4r1w','writer_ops_per_s',2048*1e9/(e[-1]-s[-1]))
        add(b,i,r,'mix_4r1w','reader_ops_per_s',sum(reads)*1e9/(max(e[:-1])-min(s[:-1])))
        for key,value in zip(('writer_p50_us','writer_p95_us','writer_p99_us','writer_p999_us'),quantiles(hist)):
            add(b,i,r,'mix_4r1w',key,value)
        add(b,i,r,'mix_4r1w','writer_max_us',max(hist)/1000)
        continue

    periods={};stops={};counts=defaultdict(Counter)
    for tag,*row in lines:
        busy,threads,trip,t,*fields=[int(x) for x in row]
        c=busy,threads,trip
        assert c in cases and 0<=t<threads
        label=c,t
        if tag=='load':
            assert label in periods and label not in stops
            end,extra=fields
            assert extra>=0 and extra%16==0
            stops[label]=(end,extra)
            continue
        if tag=='worker':
            assert label not in periods
            samples,start,stop,beg,end=fields
            assert 0<start<stop<=beg<end and samples==(512 if trip else 8192)
            periods[label]=start,stop,beg,end
        else:
            assert tag=='sample' and label in periods
            ns,freq=fields
            assert ns>=0 and freq>0 and ns not in counts[label]
            counts[label][ns]=freq
    assert list(periods)==[(c,t) for c in (cases[::-1] if rev else cases) for t in range(c[1])]
    for c in cases:
        busy,threads,trip=c
        group=('trip' if trip else 'read')+f'_{threads}t_{busy}'
        samples=512 if trip else 8192
        calls=samples*(1 if trip else 16)*threads
        total_calls+=calls;total_samples+=samples*threads
        span=[periods[c,t] for t in range(threads)]
        begin,stop,tbegin,tstop=zip(*span)
        assert min(tbegin)>=max(stop)
        kept=[stops[c,t] for t in range(threads)]
        last,extra=zip(*kept)
        assert min(last)>=max(tstop) and max(tbegin)<min(tstop)
        loads.append([b,i,r,group,*rounded([(min(last)-max(tbegin))/(max(last)-min(tbegin))]),sum(extra),min(last)-max(tstop)])
        elapsed=max(stop)-min(begin)
        overlap.append([b,i,r,group,*rounded([(min(stop)-max(begin))/elapsed,
                                              (min(tstop)-max(tbegin))/(max(tstop)-min(tbegin))])])
        all_times=Counter()
        for t in range(threads):
            h=counts[c,t]
            assert sum(h.values())==samples
            all_times.update(h)
            workers.append([b,i,r,group,t,*span[t],*quantiles(h)])
        add(b,i,r,group,'ops_per_s',calls*1e9/elapsed)
        for key,value in zip(('p50_us','p95_us','p99_us','p999_us'),quantiles(all_times)):
            add(b,i,r,group,key,value)
if timers:
    save('timer.csv','block position role p50_ns p95_ns p99_ns',timers)
    save('overlap.csv','block position role group common_fraction timed_common_fraction',overlap)
    if workers:save('workers.csv','block position role group worker start_ns stop_ns timed_start_ns timed_end_ns p50_us p95_us p99_us p999_us',workers)
save('sustained.csv','block position role group load_overlap extra_reads last_sample_gap_ns',loads)
save('byprocess.csv','block position role group metric value',byprocess)
paired=[];summary=[]
for (group,key),values in sorted(packed.items()):
    assert len(values)==rounds*n and all(len(v)==2 for v in values.values())
    for ref,candidate in itertools.combinations(roles,2):
        left,right=([mean(values[name,b]) for b in range(rounds)] for name in (ref,candidate))
        improvements=[pct(key,x,y) for x,y in zip(left,right)]
        names=[group,key,ref,candidate]
        for b in range(rounds):
            paired.append([*names,b,*rounded([left[b],right[b]]),None if improvements[b] is None else round(improvements[b],6)])
        direction=1 if key.endswith('per_s') else -1
        changes=[direction*(y-x) for x,y in zip(left,right)]
        stats=[None]*3 if None in improvements else rounded([median(improvements),*ci(improvements)])
        summary.append([*names,rounds,sum(c>0 for c in changes),sum(c==0 for c in changes),
                        *rounded([median(left),median(right),median(changes)]),*stats])
save('paired.csv','group metric reference candidate block reference_value candidate_value gain_pct',paired)
save('summary.csv','group metric reference candidate blocks wins ties reference_value candidate_value gain_native_units gain_pct low95 high95',summary)
print(f'{len(records)} verified launches, {total_calls} operations per pass, {total_samples} measured samples')
if timers:
    print('median timer p50 p95 p99 ns',*[median(int(row[k]) for row in timers) for k in (3,4,5)])
    print('minimum common fractions',*[min(row[k] for row in overlap) for k in (4,5)])
