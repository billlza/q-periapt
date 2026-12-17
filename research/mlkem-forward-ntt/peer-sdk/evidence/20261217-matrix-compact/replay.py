"""Offline paired latency replay. No external dependencies or binary execution."""
from pathlib import Path
from statistics import median
import hashlib,json,sys
if not __debug__:raise RuntimeError("Run without optimization")
root=Path(__file__).resolve().parent
expected=json.loads((root/'results.json').read_bytes())
records=json.loads((root/'artifacts.json').read_bytes())
for key,info in sorted(records.items()):
    group=key.split('-')[0]
    base=root/key
    name=info['name']
    host=('arm64' if '-arm-' in name else 'x86_64')+'-'+name.split('-')[-2]
    if group=='four':host='x86_64-'+name.split('-')[-1]
    for file in sorted(base.rglob('*')):
        if not file.is_file():continue
        path=str(file.relative_to(base))
        content=file.read_bytes()
        if path=='compact/summary.log':
            assert b'ERROR SUMMARY: 0 errors from 0 contexts (suppressed: 0 from 0)' in content
            continue
        if path.endswith('/raw.jsonl'):
            rows=[json.loads(line) for line in content.splitlines()]
            path=path[:-1]
            content=(json.dumps(rows,indent=1)+'\n').encode()
            variant=path.split('/')[0]
            for mode,label in [(0,'oneshot'),(1,'reuse'),(3,'matrix'),(4,'prepare')]:
                values=[]
                for row in rows:
                    if row['mode']!=mode:continue
                    block=row['block']
                    assert block==len(values)
                    order='ABBA' if (block//2+mode)%2==0 else 'BAAB'
                    assert row['order']==order and len(row['ns'])==4
                    a,b=[sum(ns for ns,s in zip(row['ns'],order) if side==s)/128 for side in 'AB']
                    values.append(100*(1-b/a))
                ref=expected[group][host][variant][label]
                assert ref['blocks']==len(values) and ref['wins']==sum(x>0 for x in values)
                assert round(median(values),5)==ref['paired_pct']
                print(key,host,variant,label,ref['paired_pct'])
        assert hashlib.sha256(content).hexdigest()==info['files'][path],file
    if group not in ('sdk','four'):continue
    def get(index,side):
        d=base/f'{index}-{side}'
        assert (d/'release.log').read_text().strip()=='RELEASE,mlkem-native-2.1.0/portable-c+qp-768-one-shot,16,512,256,768'
        rows={}
        for row in (d/'pairs.log').read_text().splitlines():
            if not row.startswith('PAIR,'):continue
            _,label,seed,n,i,f,a,b,c,d=row.split(',')
            a,b,c,d=map(int,(a,b,c,d))
            assert f==str((int(seed)+int(i))%2==0).lower()
            rows[label,seed,n,i,f]=(a+d if f=='true' else b+c)/(2000*int(n))
        assert len(rows)==448
        return rows
    samples={}
    for i,j in ((1,2),(4,3),(6,5),(7,8)):
        old,new=get(i,'A'),get(j,'B')
        assert old.keys()==new.keys()
        for k in old:samples.setdefault(k[0],[]).append(100*(1-new[k]/old[k]))
    ref=expected['sdk'] if group=='sdk' else expected['four_sdk'][name.split('-')[-1]]
    for label,values in sorted(samples.items()):
        assert len(values)==256 and ref[label]['paired_pct']==round(median(values),4)
        print(key,label,ref[label]['paired_pct'])
print("PASS retained C and SDK measurements")
