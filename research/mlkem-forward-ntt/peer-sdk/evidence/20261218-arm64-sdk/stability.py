"""Recompute spread and sign consistency for each runner without pooling blocks across hosts."""
import csv
from collections import defaultdict
import io
import json
from pathlib import Path
from statistics import median,quantiles
from zipfile import ZipFile

import replay

root=Path(__file__).resolve().parent


def save(key,data):
    if not data:
        return
    with (root/(key+'.csv')).open('w',newline='') as f:
        w=csv.DictWriter(f,fieldnames=data[0].keys(),lineterminator='\n')
        w.writeheader()
        w.writerows(data)


def analyze():
    with (root/'sdk.csv').open() as f:
        sdk=list(csv.DictReader(f))
    trials=[]
    processes=[]
    spread=[]
    by_group=defaultdict(list)
    journal={}
    for row in sdk:
        ident=row['artifact']
        if ident not in journal:
            with ZipFile(root/'archives'/(ident+'.zip')) as z:
                mem=replay.Member(z)
                with replay.redirect_stdout(io.StringIO()):
                    replay.rules['replay'](mem)
                journal[ident]=list(csv.DictReader(io.StringIO(mem.out['paired.csv'])))
                for rep in range(2):
                    raw={s:replay.rules['read'](mem/str(rep)/(s+'.log'),replay.QPN) for s in 'AaBb'}
                    for task in replay.rules['model']['CASES']:
                        keys=[k for k in raw['A'] if k.split(',')[0]==task]
                        if len(keys)!=64:
                            raise ValueError('process blocks')
                        def pct(a,b):
                            return round(median(100*(1-raw[b][k][0]/raw[a][k][0]) for k in keys),6)
                        medians={s:round(median(raw[s][k][0] for k in keys),6) for s in 'AaBb'}
                        pairs=[pct(a,b) for a in 'Aa' for b in 'Bb']
                        processes.append(dict(artifact=ident,host=row['host'],job=row['job'],replay_only=row['replay_only'],
                            rep=rep,case=task,base_0=medians['A'],base_1=medians['a'],
                            new_0=medians['B'],new_1=medians['b'],repeat_a=pct('A','a'),repeat_b=pct('B','b'),
                            p00=pairs[0],p01=pairs[1],p10=pairs[2],p11=pairs[3],
                            min_pair=min(pairs),max_pair=max(pairs)))
        rows=[x for x in journal[ident] if x['case']==row['case']]
        if len(rows)!=128:
            raise ValueError(row)
        source='NEON vs #273' if 'musl' in row['job'] else '#273 vs #272'
        tags=dict(comparison=source,artifact=ident,host=row['host'],job=row['job'],replay_only=row['replay_only'])
        trials.extend(dict(**tags,**x) for x in rows)
        def values(k,rs=rows):
            return [float(x[k]) for x in rs]
        def pct(k):
            return round(quantiles(values(k),n=20,method='inclusive')[18],6)
        def split(field,k='saving'):
            groups=defaultdict(list)
            for x in rows:
                groups[x[field]].append(float(x[k]))
            if len(groups)!={'seed':2,'rep':2,'order':4}[field] or len(set(map(len,groups.values())))!=1:
                raise ValueError(field)
            return [round(median(v),6) for v in groups.values()]
        band=split('order')+split('rep')+split('seed')
        saving=round(median(values('saving')),5)
        if saving!=float(row['saving']):
            raise ValueError('inconsistent median')
        a,b=pct('a_us'),pct('b_us')
        r=dict(**tags,case=row['case'],saving=saving,normalized=float(row['normalized']),
               min_stratum=min(band),max_stratum=max(band),positive_strata=sum(x>0 for x in band),
               a_p95_us=a,b_p95_us=b,p95_reduction=round(100*(1-b/a),5),
               aa_median=float(row['aa']),bb_median=float(row['bb']),wins=int(row['wins']))
        spread.append(r)
        by_group[source,row['case']].append(r)
    summary=[]
    for (source,case),rows in sorted(by_group.items()):
        for scope in ('complete raw logs','CI passed'):
            rs=[r for r in rows if scope!='CI passed' or r['replay_only']=='False']
            if not rs:
                continue
            summary.append(dict(comparison=source,case=case,scope=scope,jobs=len(rs),cpu_models=len({r['host'] for r in rs}),
                min_saving=min(r['saving'] for r in rs),max_saving=max(r['saving'] for r in rs),
                min_normalized=min(r['normalized'] for r in rs),max_normalized=max(r['normalized'] for r in rs),
                positive=sum(r['saving']>0 for r in rs),all_strata_positive=sum(r['min_stratum']>0 for r in rs),
                min_p95_reduction=min(r['p95_reduction'] for r in rs),max_p95_reduction=max(r['p95_reduction'] for r in rs)))
    save('processes',processes)
    save('matched',trials)
    save('spread',spread)
    save('groups',summary)
    print('Matched blocks',len(trials),'in',len(journal),'jobs')


if __name__=='__main__':
    replay.replay()
    analyze()
