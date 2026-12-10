#!/usr/bin/env python3
"""Pack every case without losing raw data into fixed-order, bounded ZIP volumes."""
import argparse
import hashlib
import json
from pathlib import Path
import zipfile
from analyze_sweep import ROOT, cases, case_id

def sha(data):return hashlib.sha256(data).hexdigest()
def main():
    parser=argparse.ArgumentParser();parser.add_argument('--max-mib',type=int,default=12);args=parser.parse_args()
    source=ROOT/'sweep';summary=json.loads((source/'execution-summary.json').read_text())
    if summary['executed']!=360:raise ValueError('cannot pack an incomplete native inventory')
    limit=args.max_mib*1024*1024
    groups=[];group=[];size=0
    for name in sorted(case_id(*x) for x in cases()):
        directory=source/name
        entries=[p for p in sorted(directory.rglob('*')) if p.is_file() and 'journals' not in p.relative_to(directory).parts]
        if not entries:raise ValueError('case has no retained evidence: '+name)
        amount=sum(p.stat().st_size for p in entries)+len(entries)*256
        if group and size+amount>limit:groups.append(group);group=[];size=0
        group.extend(entries);size+=amount
    if group:groups.append(group)
    index={'schema':'qperiapt-native-sweep-archive-v1','complete_cases':360,'volumes':[]}
    for number,entries in enumerate(groups,1):
        path=source/f'corpus-{number:02d}.zip'
        if path.exists():raise ValueError('archive already exists: '+str(path))
        members=[]
        with zipfile.ZipFile(path,'w',allowZip64=True) as archive:
            for p in entries:
                name=p.relative_to(source).as_posix();data=p.read_bytes()
                info=zipfile.ZipInfo(name,date_time=(1980,1,1,0,0,0));info.create_system=3
                info.external_attr=0o100644<<16;info.compress_type=zipfile.ZIP_STORED if p.suffix=='.gz' else zipfile.ZIP_DEFLATED
                archive.writestr(info,data,compresslevel=9)
                members.append({'path':name,'bytes':len(data),'sha256':sha(data)})
        # Verify every archived member against its exact retained source bytes.
        with zipfile.ZipFile(path) as archive:
            if archive.namelist()!=[m['path'] for m in members]:raise ValueError('ZIP member order mismatch')
            for item in members:
                data=archive.read(item['path'])
                if len(data)!=item['bytes'] or sha(data)!=item['sha256']:raise ValueError('ZIP round trip mismatch')
        index['volumes'].append({'path':path.name,'bytes':path.stat().st_size,'sha256':sha(path.read_bytes()),'members':members})
    (source/'archives.json').write_text(json.dumps(index,indent=2)+'\n')
    print(json.dumps({'volumes':[{k:v[k] for k in ['path','bytes','sha256']} for v in index['volumes']],
        'members':sum(len(v['members']) for v in index['volumes']),'bytes':sum(v['bytes'] for v in index['volumes'])},indent=2))
if __name__=='__main__':main()
