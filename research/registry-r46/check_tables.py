"""Verify paired tables recovered from the native registry run log without raw histograms."""
from collections import defaultdict
import csv
import itertools
import json
import math
from pathlib import Path
from statistics import median
import sys

def check_tables(root):
    if not __debug__:
        raise RuntimeError('enable assertions')
    root=Path(root)
    def records(name):
        with (root/(name+'.csv')).open(newline='',encoding='utf8') as f:
            return list(csv.DictReader(f))
    def eq(got, expected):
        if expected is None:
            assert got=='',got
        else:
            assert math.isclose(float(got),expected,rel_tol=1e-10,abs_tol=2e-6), (got,expected)
    m=json.loads((root/'manifest.json').read_text(encoding='utf8'))
    clock={'Linux':'CLOCK_THREAD_CPUTIME_ID','Windows':'GetThreadTimes'}.get(m['host'],'unavailable')
    assert m['writer_clock']==clock
    roles=list(m['libraries'])
    blocks=m['blocks']
    assert 2 <= len(roles) <= 3
    orders=list(itertools.permutations(roles))
    assert blocks>0 and blocks%len(orders)==0
    rawnames=set()
    table={}
    cpus=None
    freq=None
    for row in records('byprocess'):
        b,pos,r,g=int(row['block']),int(row['position']),row['role'],row['group']
        assert 0 <= b < blocks and 0 <= pos < 2*len(roles)
        order=orders[b%len(orders)]
        assert r==(order+order[::-1])[pos]
        assert int(row['reverse'])==int((pos>=len(roles))^bool(b%2))
        rawname=f'b{b:03}-{pos}-{r}.csv.gz'
        rawname_digest=m['results'][rawname]
        assert len(rawname_digest)==64
        rawnames.add(rawname)
        if cpus is None:
            cpus=int(row['cpus'])
            freq=int(row['qpc_hz'])
        assert 0<cpus<64 and int(row['cpus'])==cpus and int(row['qpc_hz'])==freq
        assert (freq>0)==(m['host']=='Windows')
        assert 0<=float(row['overlap'])<=1 and 0<=float(row['timed_overlap'])<=1
        assert float(row['ops_s'])>0 and math.isfinite(float(row['ops_s']))
        assert (float(row['reader_ops_s'])>0)==g.startswith('mixed_')
        cpu0,cpu1,wall0,wall1=(int(row[k]) for k in ('writer_cpu0_ns','writer_cpu1_ns','writer_wall0_ns','writer_wall1_ns'))
        assert min(cpu0,cpu1,wall0,wall1)>=0
        if g.startswith('mixed_'):
            assert min(wall0,wall1)>0
            eq(row['ops_s'],1024*1_000_000_000/wall0)
            if clock=='CLOCK_THREAD_CPUTIME_ID':
                assert min(cpu0,cpu1)>0
            elif clock=='unavailable':
                assert cpu0==cpu1==0
        else:
            assert cpu0==cpu1==wall0==wall1==0
        assert (b,pos,g) not in table
        table[b,pos,g]=row
    assert set(m['results'])==rawnames
    groups={f'independent_{n}t':n*8192 for n in (1,4,8)}
    groups.update({f'shared_{n}t':n*8192 for n in (4,8)})
    groups.update({f'mixed_{n}r1w':1024 for n in (3,4,max(cpus,5))})
    assert set(table)==set(itertools.product(range(blocks),range(2*len(roles)),groups))
    def quantiles(row,count):
        assert int(row['samples'])==count
        qs=[int(row[k]) for k in ['p50_ns','p99_ns','p999_ns','max_ns']]
        assert 0<=qs[0]<=qs[1]<=qs[2]<=qs[3]
        gt=int(row['gt1ms'])
        assert 0<=gt<=count and (gt>0)==(qs[3]>1000000)
        for q,k in zip(qs,(500,990,999)):
            assert (q>1000000)==(gt>count-(k*count+999)//1000)
    procs=defaultdict(list)
    for (b,pos,g),row in table.items():
        quantiles(row,groups[g])
        procs[g,row['role'],b].append(row)
    pool=set()
    for row in records('pooled'):
        g,r=row['group'],row['role']
        assert (g,r) not in pool
        pool.add((g,r))
        quantiles(row,groups[g]*2*blocks)
        observed=[p for b in range(blocks) for p in procs[g,r,b]]
        assert int(row['gt1ms'])==sum(int(p['gt1ms']) for p in observed)
        assert int(row['max_ns'])==max(int(p['max_ns']) for p in observed)
        for k in ('p50_ns','p99_ns','p999_ns'):
            qs=[int(p[k]) for p in observed]
            assert min(qs)<=int(row[k])<=max(qs)
    assert pool==set(itertools.product(groups,roles))
    pairs=records('paired')
    summary=records('summary')
    def key(row):
        return tuple(row[k] for k in ['group','metric','reference','candidate'])
    small={key(x):x for x in summary}
    large={(key(x),int(x['block'])):x for x in pairs}
    assert len(small)==len(summary) and len(large)==len(pairs)
    for group in groups:
        metrics=['ops_s','p50_ns','p99_ns','p999_ns','gt1ms']
        if group.startswith('mixed_'):
            metrics.append('reader_ops_s')
        for metric in metrics:
            for ref,cand in itertools.combinations(roles,2):
                k=group,metric,ref,cand
                s=small.pop(k)
                a,b,gains=[],[],[]
                for idx in range(blocks):
                    x,y=(median(float(p[metric]) for p in procs[group,r,idx]) for r in (ref,cand))
                    row=large.pop((k,idx))
                    eq(row['ref_value'],x)
                    eq(row['cand_value'],y)
                    a.append(x)
                    b.append(y)
                    if metric=='gt1ms':
                        gain=x-y
                    elif metric.endswith('_s'):
                        gain=100*(y/x-1)
                    else:
                        gain=100*(1-y/x) if x else None
                    eq(row['gain'],gain)
                    if gain is not None:
                        gains.append(gain)
                eq(s['ref_value'],median(a))
                eq(s['cand_value'],median(b))
                eq(s['gain'],median(gains) if len(gains)==blocks else None)
                assert int(s['blocks'])==blocks and int(s['valid'])==len(gains)
                assert int(s['wins'])==sum(g>0 for g in gains)
                assert int(s['ties'])==sum(g==0 for g in gains)
                assert s['unit']==('events_saved' if metric=='gt1ms' else 'pct')
    assert not small and not large
    print('Verified process, paired, pooled counts and summary tables',root.name,len(table),len(pairs),len(summary))

if __name__=='__main__':
    for path in sys.argv[1:]:
        check_tables(path)
