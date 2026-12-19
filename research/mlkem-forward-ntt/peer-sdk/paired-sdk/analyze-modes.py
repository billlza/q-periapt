"""Replay the four-process timing journal and both independent oracle orders."""
import csv
from pathlib import Path
import runpy
from statistics import median
import sys

here = Path(__file__).resolve().parent/'paired-sdk'
model = runpy.run_path(str(here / 'sync.py'))


def require(ok, why):
    if not ok:
        raise ValueError(why)


def read(log, expected):
    rows = {}
    bounds = []
    lines = log.read_text().splitlines()
    # With one libtest thread, the harness prints the test prefix without
    # a newline. The first BOUND line follows it and 'ok' is on its own.
    prefix = 'test tests::comparison::compare_providers ... '
    names = [i for i,line in enumerate(lines) if line.startswith('test tests::')]
    require(len(names)==1,log)
    index = names[0]
    if lines[index] == prefix + 'BOUND,203040,' + expected:
        require(lines.count('ok')==1 and lines.index('ok')>index,log)
        lines[index] = lines[index][len(prefix):]
    else:
        require(lines[index]==prefix+'ok' and 'ok' not in lines,log)
    tickets = [key for key,_ in model['plan'](0)]
    require([l[6:] for l in lines if l.startswith('READY,')]==tickets,log)
    require([l[5:] for l in lines if l.startswith('WARM,')]==[t for t in tickets if t.endswith(',0')],log)
    require(sum("test result: ok. 1 passed; 0 failed;" in l for l in lines)==1,log)
    for line in lines:
        if line.startswith('BOUND,'):
            bounds.append(line)
        if not line.startswith('PAIR,'):
            continue
        _,case,seed,n,b,first,*ts = line.split(',')
        key = ','.join((case,seed,n,b))
        require(key not in rows and first == str((int(seed)+int(b))%2==0).lower(),line)
        a,b1,c,d = map(int,ts)
        require(min(a,b1,c,d)>0,line)
        q,r = (a+d,b1+c) if first=='true' else (b1+c,a+d)
        rows[key] = q/(2000*int(n)), r/(2000*int(n)), q/r
    require(bounds==[f"BOUND,{i},{expected}" for i in (203040,203041)],log)
    require(len(rows)==448,log)
    return rows


def replay(base):
    provider='mlkem-native-2.1.0/portable-c+qp-768-one-shot'
    expected={'native':'x86_64-chained-avx512','portable':'portable-c'}
    if base.name=='native':
        reported=(base/'A'/'release.log').read_text().split(',')[1].removeprefix('mlkem-native-2.1.0/')
        require(reported in {'x86_64-chained-avx512','x86_64-native-arith+fips202-avx2','portable-c'}, reported)
        expected['native']=reported
    profiles={'A':'mlkem-native-2.1.0/'+expected[base.name], 'B':provider}
    for side in 'AB':
        provider=profiles[side]
        release=(base/side/'release.log').read_text().strip()
        require(release==f'RELEASE,{provider},16,512,256,768',release)
    data = []
    for rep in range(2):
        sub = base / str(rep)
        rows = {s:read(sub/(s+'.log'),profiles[s.upper()]) for s in model['SLOTS']}
        order_rows=(sub/'order.csv').read_text().splitlines()
        schedule=list(model['plan'](rep))
        require(order_rows==[key+','+order for key,order in schedule],'journal')
        for key,order in schedule:
            if key.endswith(',0'):
                continue
            case,seed,_,b=key.split(',')
            def avg(s,j):
                return (rows[s][key][j]+rows[s.lower()][key][j])/2
            def delta(j):
                return 100*(1-avg('B',j)/avg('A',j))
            def repeat(s):
                return 100*(1-rows[s.lower()][key][0]/rows[s][key][0])
            data.append(dict(rep=rep,case=case,seed=seed,block=b,order=order,
                a_us=avg('A',0),b_us=avg('B',0),saving=delta(0),
                reference=delta(1),normalized=delta(2),aa=repeat('A'),bb=repeat('B')))
    summary=[]
    for case in model['CASES']:
        group=[r for r in data if r['case']==case]
        require(len(group)==128,case)
        def med(col,sub=group):
            return round(median(r[col] for r in sub),5)
        def by_order(outer):
            sub=[r for r in group if r['order'][0].upper()==outer]
            require(len(sub)==64 and sum((int(r['seed'])+int(r['block']))%2 for r in sub)==32,case)
            return med('saving',sub)
        row=dict(case=case,a_us=med('a_us'),b_us=med('b_us'),saving=med('saving'),
                 abba=by_order('A'),baab=by_order('B'),ref=med('reference'),
                 normalized=med('normalized'),aa=med('aa'),bb=med('bb'),
                 rep0=med('saving',group[:64]),rep1=med('saving',group[64:]),
                 wins=sum(r['saving']>0 for r in group),blocks=len(group))
        summary.append(row)
        print(case,row['saving'],row['abba'],row['baab'],row['ref'],row['normalized'],row['wins'])
    for name,records in [('paired',data),('summary',summary)]:
        with (base/(name+'.csv')).open('w',newline='') as f:
            w=csv.DictWriter(f,fieldnames=records[0].keys(),lineterminator='\n')
            w.writeheader()
            w.writerows(records)


if __name__=='__main__':
    replay(Path(sys.argv[1]))
