# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Offline SDK registry profile, matching sdk-registry.yml. See README.md."""
import argparse, csv, datetime, hashlib, io, itertools, json, os, platform, re
import shutil, statistics, subprocess, sys, tempfile
from pathlib import Path

if not __debug__:
    raise RuntimeError("enable checks; do not pass -O")
HERE = Path(__file__).resolve().parent
EXAMPLE = 'crates/q-periapt-ffi/examples/sdk_registry_perf.rs'
IDENTITY = '73396ee743a1af2941822ac923eefbf92dc4c651738c5abf8b8c136330d2233d'
CARGO = ['cargo','build','--locked','--release','-p','q-periapt-ffi','--example','sdk_registry_perf']
FIELDS = 'layout children repeats generate_ns parent_close_ns child_close_ns public_reads public_ns'.split()
EXPECTED = [
    ('dense',0,16,0), ('dense',1,16,16*2048), ('dense',2,16,0),
    ('dense',16,1,0), ('dense',128,1,2048), ('dense',512,1,0),
    ('dense',1023,1,2048), ('sparse',1,16,0),
    ('refill',128,1,8192), ('refill',1023,1,8192), ('mixed',1023,1,8192),
    ('churn',1023,1,8192)]
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()
def utc():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()
def get(repo,*argv):
    return subprocess.check_output(argv,cwd=repo,text=True).strip()
def source(repo):
    assert digest(repo/EXAMPLE)==IDENTITY, 'Use the exact #311 registry example in each tree.'
    tracked=['Cargo.toml','Cargo.lock','rust-toolchain.toml',EXAMPLE]
    for sub in ['crates/q-periapt-ffi','crates/q-periapt-sdk']:
        tracked += [str(p.relative_to(repo)) for p in sorted((repo/sub/'src').rglob('*.rs'))]
        tracked.append(sub+'/Cargo.toml')
    return {k:digest(repo/k) for k in tracked}
def build(role,repo,features,cache):
    src=source(repo)
    rust=get(repo,'rustc','-vV')
    assert 'release: 1.98.1\n' in rust
    target=cache
    target.mkdir(exist_ok=True,parents=True)
    env={k:v for k,v in os.environ.items() if k not in (
        'CARGO_ENCODED_RUSTFLAGS','CARGO_BUILD_TARGET','RUSTC_WRAPPER','RUSTC_WORKSPACE_WRAPPER','RUSTC')}
    env.update(CARGO_TARGET_DIR=str(target),RUSTFLAGS='-D warnings')
    env.setdefault('CARGO_BUILD_JOBS','4')
    args=CARGO+(['--features',features] if features else [])
    subprocess.run(['cargo','clean','--release','-p','q-periapt-ffi','-p','q-periapt-sdk'],env=env,cwd=repo,check=True)
    subprocess.run(args,env=env,cwd=repo,check=True)
    exe=target/'release/examples'/('sdk_registry_perf.exe' if os.name=='nt' else 'sdk_registry_perf')
    if platform.system()=='Darwin':
        subprocess.run(['codesign','--verify','--strict',exe],check=True)
    assert source(repo)==src
    git=get(repo,'git','rev-parse','HEAD') if (repo/'.git').exists() else None
    saved=repo/exe.name
    shutil.copyfile(exe,saved)
    saved.chmod(0o755)
    assert digest(saved)==digest(exe)
    return saved,dict(head=git,rust=rust,cargo=get(repo,'cargo','-V'),command=args,sources=src,
                    sha256=digest(exe),size=exe.stat().st_size)
def parse(data):
    rows=list(csv.reader(io.StringIO(data.decode('ascii')),delimiter='\t'))
    assert rows[0]==FIELDS and len(rows)==1+len(EXPECTED)
    result={}
    for row,(layout,n,r,reads) in zip(rows[1:],EXPECTED):
        assert len(row)==8 and row[:3]==[layout,str(n),str(r)] and row[6]==str(reads)
        assert all(x.isdecimal() for x in row[1:])
        assert (int(row[3])>0)==(layout=='dense' and n>0)
        assert (int(row[4])>0)==(layout in ('dense','sparse'))
        assert (int(row[5])>0)==(layout=='dense' and n>0)
        assert (int(row[7])>0)==(reads>0)
        if reads: result[(layout,n)]=(reads,int(row[7]))
    return result
def sequence(roles,blocks):
    orders=list(itertools.permutations(roles))
    assert len(roles) in (1,2,3,4)
    assert blocks>0 and blocks%len(orders)==0
    for role in roles: yield -1,0,role,'warm-'+role+'.tsv'
    for i in range(blocks):
        forward=orders[i%len(orders)]
        for j,role in enumerate(forward+forward[::-1]):
            yield i,j,role,f'{i}-{j}-{role}.tsv'
def write(path,columns,rows):
    with path.open('w',newline='') as f:
        w=csv.writer(f,lineterminator='\n')
        w.writerow(columns.split())
        w.writerows(rows)
def pct(left,right): return 100*(1-sum(right)/sum(left))
def q95(x):return statistics.quantiles(x,n=100,method='inclusive')[94]
def f(x):return f'{x:.9f}'
def reduce(src,out):
    meta=json.loads((src/'manifest.json').read_text())
    assert meta['script_sha256']==digest(src/'run.py')==digest(Path(__file__))
    assert digest(src/'sdk_registry_perf.rs')==IDENTITY
    roles=list(meta['builds'])
    assert len({v['rust'] for v in meta['builds'].values()})==1
    assert all(v['sources'][EXAMPLE]==IDENTITY for v in meta['builds'].values())
    plan=list(sequence(roles,meta['blocks']))
    assert set(p.name for p in (src/'raw').iterdir())=={name for _,_,_,name in plan}
    assert len(meta['launches'])==len(plan)
    cases=[(layout,n) for layout,n,_,reads in EXPECTED if reads]
    obs={(k,r):[] for k in cases for r in roles}
    raw=[]
    for (b,j,r,name),record in zip(plan,meta['launches']):
        path=src/'raw'/name
        assert record==[name,r,meta['builds'][r]['sha256'],digest(path),0]
        data=parse(path.read_bytes())
        if b<0:continue
        for k,(cnt,total) in data.items():
            raw.append([b,j,r,*k,cnt,total,f(total/cnt)])
            obs[k,r].append(total/cnt)
    n=meta['blocks']
    assert all(len(v)==2*n for v in obs.values())
    pairs=[]; summary=[]
    med=statistics.median
    for ref,trial in itertools.combinations(roles,2):
        for k in cases:
            a,b=obs[k,ref],obs[k,trial]
            ds=[]
            for block in range(n):
                i=2*block
                x,y=a[i:i+2],b[i:i+2]
                d=pct(x,y); ds.append(d)
                pairs.append([ref,trial,*k,block,f(sum(x)/2),f(sum(y)/2),f(d)])
            summary.append([ref,trial,*k,n,sum(d>0 for d in ds),sum(d==0 for d in ds),
                            *map(f,(med(a),med(b),med(ds),med(ds[::2]),med(ds[1::2]),q95(a),q95(b)))])
    write(out/'processes.csv','block position role layout children reads total_ns mean_ns',raw)
    write(out/'paired.csv','reference candidate layout children block reference_ns candidate_ns saved_pct',pairs)
    write(out/'summary.csv','reference candidate layout children blocks wins ties reference_ns candidate_ns saved_pct even_pct odd_pct reference_p95_ns candidate_p95_ns',summary)
def replay(src):
    with tempfile.TemporaryDirectory() as temp:
        folder=Path(temp)
        reduce(src,folder)
        for path in folder.iterdir():
            assert path.read_bytes()==(src/path.name).read_bytes(),path.name
    print('Verified exact TSV shape, all input hashes, and all three CSV reports.',flush=True)
def main():
    ap=argparse.ArgumentParser(description=__doc__)
    cmd=ap.add_subparsers(dest='action',required=True)
    r=cmd.add_parser('replay')
    r.add_argument('path',type=Path)
    for key in ['measure','build','smoke']:
        p=cmd.add_parser(key)
        p.add_argument('--repo',action='append',required=True,metavar='name=checkout')
        p.add_argument('--features',action='append',default=[],metavar='name=feature1,feature2')
        p.add_argument('--cache',type=Path,default=HERE/'targets')
        if key!='build':p.add_argument('--out',type=Path,required=True)
        if key=='measure':p.add_argument('--blocks',type=int,default=12)
    args=ap.parse_args()
    if args.action=='replay':
        replay(args.path)
        return
    repos={}; flags=dict(x.split('=',1) for x in args.features)
    for arg in args.repo:
        role,path=arg.split('=',1)
        assert re.fullmatch(r'[A-Za-z][A-Za-z0-9_-]*',role) and role not in repos
        repos[role]=Path(path).resolve(strict=True)
    assert 1<=len(repos)<=4 and flags.keys()<=repos.keys()
    if args.action=='measure':
        assert len(repos)>=2 and args.blocks>=2
        list(sequence(list(repos),args.blocks))
    if args.action=='smoke':assert len(repos)==1
    cache=args.cache.resolve()
    programs={};builds={}
    for role,repo in repos.items():
        programs[role],builds[role]=build(role,repo,flags.get(role,''),cache)
        print(role,builds[role]['sha256'],flush=True)
    assert len({v['rust'] for v in builds.values()})==1
    if args.action=='build':return
    assert len({digest(x) for x in programs.values()})==len(programs)
    dest=args.out.resolve()
    dest.mkdir(parents=True,exist_ok=False)
    raw=dest/'raw';raw.mkdir()
    shutil.copyfile(__file__,dest/'run.py')
    shutil.copyfile(next(iter(repos.values()))/EXAMPLE,dest/'sdk_registry_perf.rs')
    if (HERE/'README.md').exists():shutil.copyfile(HERE/'README.md',dest/'README.md')
    blocks=getattr(args,'blocks',1)
    machine=platform.machine()
    if platform.system()=='Darwin':
        machine=next(x.split(':',1)[1].strip() for x in get(HERE,'/usr/sbin/system_profiler','SPHardwareDataType').splitlines() if 'Chip:' in x)
    elif shutil.which('lscpu'):
        machine=next((x.split(':',1)[1].strip() for x in get(HERE,'lscpu').splitlines() if 'Model name:' in x),machine)
    records=[]
    meta=dict(script_sha256=digest(Path(__file__)),host=platform.platform(),cpu=machine,
              python=platform.python_version(),rustflags='-D warnings',builds=builds,
              mode=args.action,blocks=blocks,started=utc(),launches=records)
    for b,j,role,name in sequence(list(repos),blocks):
        exe=programs[role]
        if j==0 and b>=0:print(f'block {b+1}/{blocks}',flush=True)
        assert digest(exe)==builds[role]['sha256']
        cp=subprocess.run([exe],stdout=subprocess.PIPE,check=True,timeout=240)
        path=raw/name;path.write_bytes(cp.stdout)
        parse(cp.stdout)
        records.append([name,role,digest(exe),digest(path),cp.returncode])
    assert all(digest(exe)==builds[k]['sha256'] for k,exe in programs.items())
    meta['finished']=utc()
    (dest/'manifest.json').write_text(json.dumps(meta,indent=2)+'\n')
    reduce(dest,dest)
    replay(dest)
    print((dest/'summary.csv').read_text(),end='')
if __name__=='__main__':main()
