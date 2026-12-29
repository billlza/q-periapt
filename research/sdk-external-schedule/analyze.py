"""Check every raw test output and report per-launch and aggregate paired comparisons."""
import csv
import re
import statistics as stats
from pathlib import Path

here = Path(__file__).resolve().parent
def save(name, rows):
    with (here / name).open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
def summary(v, digits=4):
    return round(v, digits)

per_run = []
scores = []
for conf in ('default', 'aws'):
    for variant in ('baseline','pq','trad'):
        for caller in ('external','installed'):
            sub = []
            for trial in range(1,4):
                log=(here / 'raw' / f'{variant}-{conf}-{trial}.log').read_text()
                assert 'test result: ok. 1 passed' in log
                pool_ns,first_ns=map(int,re.search(r'# pool_build_ns=(\d+) first_external_parallel_ns=(\d+)',log).groups())
                serial95,parallel95=map(int,re.search(rf'# {caller} serial_p95_ns=(\d+) parallel_p95_ns=(\d+)',log).groups())
                sums={k:[] for k in ['serial','parallel']}
                rows=[r for r in csv.reader(log.splitlines()) if r and r[0]==caller]
                assert len(rows)==128
                for block in range(32):
                    seq=['serial','parallel','parallel','serial']
                    if block%2:
                        seq=['parallel','serial','serial','parallel']
                    vals={'serial':0,'parallel':0}
                    for pos,kind in enumerate(seq):
                        r=rows[block*4+pos]
                        assert r[:5]==[caller,str(block),str(pos),kind,'256']
                        assert int(r[5])>0 and int(r[6])>0
                        vals[kind]+=int(r[5])
                    for k in sums:
                        sums[k].append(vals[k])
                a,b=sums['serial'],sums['parallel']
                s,p=sum(a)/16384/1000,sum(b)/16384/1000
                sub.append(dict(provider=conf,variant=variant,caller=caller,trial=trial,
                                serial_mean_us=s,parallel_mean_us=p,
                                time_saved_pct=(1-p/s)*100,
                                wins_vs_serial=sum(y<x for x,y in zip(a,b)),
                                serial_p95_us=serial95/1000,parallel_p95_us=parallel95/1000,
                                pool_construction_us=pool_ns/1000,
                                first_external_parallel_us=first_ns/1000))
            per_run.extend(sub)
            a,b=[stats.mean(r[k] for r in sub) for k in ('serial_mean_us','parallel_mean_us')]
            sa,sb=[stats.median(r[k] for r in sub) for k in ('serial_p95_us','parallel_p95_us')]
            changes=[r['time_saved_pct'] for r in sub]
            base=b if variant=='baseline' else next(r['parallel_mean_us'] for r in scores if r['provider']==conf and r['variant']=='baseline' and r['caller']==caller)
            scores.append(dict(provider=conf,variant=variant,caller=caller,
                               serial_mean_us=a,parallel_mean_us=b,time_saved_pct=(1-b/a)*100,
                               min_launch_pct=min(changes),max_launch_pct=max(changes),
                               wins_vs_serial_of_96=sum(r['wins_vs_serial'] for r in sub),
                               median_serial_p95_us=sa,median_parallel_p95_us=sb,
                               time_saved_vs_original_parallel_pct=(1-b/base)*100))
for name,rows in [('launches.csv',per_run),('summary.csv',scores)]:
    save(name,[{k: summary(v) if isinstance(v,float) else v for k,v in row.items()} for row in rows])
print((here/'summary.csv').read_text())
