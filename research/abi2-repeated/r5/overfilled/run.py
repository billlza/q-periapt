"""Pair public ABI clients against supplied libraries. Examples in README.md."""
import argparse, csv, datetime, gzip, hashlib, itertools, json, os
from pathlib import Path
import platform, re, shutil, subprocess, sys, tempfile

if not __debug__:
    raise RuntimeError("run without -O")
root=Path(__file__).resolve().parent
p=argparse.ArgumentParser()
p.add_argument('--repo',type=Path,required=True)
p.add_argument('--out',type=Path,required=True)
p.add_argument('--lib',action='append',required=True,metavar='name=/path/to/lib')
p.add_argument('--suite',choices=['reads','core','wide','close','mixed'],default='core')
p.add_argument('--blocks',type=int,default=12)
args=p.parse_args()
libs={}
for arg in args.lib:
    r,path=arg.split('=',1)
    assert re.fullmatch(r'[a-zA-Z0-9_-]+',r) and r not in libs
    libs[r]=Path(path).resolve(strict=True)
n=len(libs)
assert 2<=n<=4
orders=list(itertools.permutations(libs))
assert args.blocks>0 and args.blocks%len(orders)==0
cases=[(0,4,0)]
if args.suite in ('core','wide'):cases += [(0,8,1),(640,8,1)]
if args.suite=='wide':cases += [(0,1,0),(0,2,0),(0,8,0),(640,4,0),(640,8,0),(0,1,1),(640,1,1)]
if args.suite=='close':cases=[]
if args.suite=='mixed':cases=[(0,4,2)]
host=platform.system()
assert host in ('Darwin','Linux')
cc=os.environ.get('CC','cc')
flags=['-O3','-std=c11','-Wall','-Wextra','-Wpedantic','-Werror','-pthread']
inc=args.repo.resolve()/'crates/q-periapt-ffi/include'
fixture=args.repo.resolve()/'bindings/c'
source=root/('close.c' if args.suite=='close' else 'concurrent.c')
out=args.out.resolve()
out.mkdir(parents=True,exist_ok=False)
raw=out/'raw';raw.mkdir()
scripts=out/'scripts';scripts.mkdir()
for fname in ('run.py','analyze.py','concurrent.c','close.c'):
    shutil.copyfile(root/fname,scripts/fname)
def sha(data):return hashlib.sha256(data).hexdigest()
def fileinfo(path):
    return dict(name=path.name,size=path.stat().st_size,sha256=sha(path.read_bytes()))
def get(*args):
    return subprocess.check_output(args,text=True,env={**os.environ,'LC_ALL':'C'}).strip()
def utc():return datetime.datetime.now(datetime.timezone.utc).isoformat()
if host=='Darwin':
    for path in libs.values():
        subprocess.run(['codesign','--verify','--strict',path],check=True)
    cpu=next(line.partition(':')[2].strip() for line in get('/usr/sbin/system_profiler','SPHardwareDataType').splitlines() if 'Chip:' in line)
else:
    cpu=next((line.partition(':')[2].strip() for line in get('lscpu').splitlines() if 'Model name:' in line),'unknown')
meta=dict(started=utc(),host=host,release=platform.release(),arch=platform.machine(),cpu=cpu,
          threads=os.cpu_count(),compiler=get(cc,'--version').splitlines()[0],flags=flags,
          libraries={r:fileinfo(path) for r,path in libs.items()},blocks=args.blocks,
          suite=args.suite,cases=cases,headers=[fileinfo(inc/'q_periapt.h'),fileinfo(fixture/'signed_policy_fixture.h')],
          source=fileinfo(source),python=platform.python_version())
assert len({v['sha256'] for v in meta['libraries'].values()})==n
def save():
    (out/'manifest.json').write_text(json.dumps(meta,indent=2)+'\n')
with tempfile.TemporaryDirectory(dir=out) as temp:
    folder=Path(temp)
    exe=folder/'client'
    ref=next(iter(libs))
    soname='libq_periapt_ffi.2.dylib' if host=='Darwin' else 'libq_periapt_ffi.so.2'
    for role,path in libs.items():
        rd=folder/role
        rd.mkdir()
        (rd/soname).symlink_to(path)
        if host=='Linux':
            for line in get('readelf','-d',str(path)).splitlines():
                if '(SONAME)' not in line:continue
                name=line.split('[')[1].split(']')[0]
                assert name.startswith('libq_periapt_ffi') and '/' not in name
                if name!=soname:(rd/name).symlink_to(path)
    link=[folder/ref/soname,'-Wl,-rpath,@executable_path/'+ref] if host=='Darwin' else ['-L'+str(folder/ref),'-l:'+soname]
    subprocess.run([cc,*flags,'-I'+str(inc),'-I'+str(fixture),source,*link,'-o',exe],check=True)
    meta['client']=fileinfo(exe)
    save()
    with (raw/'processes.csv').open('x',newline='') as log:
        w=csv.writer(log,lineterminator='\n')
        w.writerow(['block','position','role','reverse','loaded_role','sha256','rc','samples','sample_sha256'])
        for b in range(args.blocks):
            first=orders[b%len(orders)]
            for i,r in enumerate(first+first[::-1]):
                rev=(i>=n)^(b%2==1)
                env={**os.environ}
                if host=='Darwin':
                    env.update(DYLD_LIBRARY_PATH=str(folder/r),DYLD_PRINT_LIBRARIES='1')
                else:
                    env.update(LD_LIBRARY_PATH=str(folder/r),LD_DEBUG='libs')
                proc=subprocess.run([exe,str(int(rev)),*(str(x) for case in cases for x in case)],
                                    env=env,capture_output=True,timeout=120)
                lines=proc.stderr.decode().splitlines()
                if proc.returncode:
                    raise RuntimeError((proc.returncode,[l for l in lines if 'failed' in l][-3:]))
                if host=='Darwin':
                    seen=[Path(l.split('> ',1)[1]).resolve(strict=True) for l in lines if 'libq_periapt_ffi' in l]
                else:
                    seen=[Path(l.split('calling init:',1)[1].strip()).resolve(strict=True) for l in lines
                          if 'calling init:' in l and 'libq_periapt_ffi' in l]
                assert seen==[libs[r]],(r,seen)
                if args.suite=='mixed':
                    assert proc.stdout.count(b'reader,')==4 and proc.stdout.count(b'writer,')==1 and proc.stdout.count(b'elapsed,')==2048
                elif cases:
                    assert proc.stdout.count(b'worker,')==sum(c[1] for c in cases) and proc.stdout.count(b'timer,')==1
                else:
                    assert len(proc.stdout.splitlines())==400
                name=f'b{b:03}-{i}-{r}.csv.gz'
                data=gzip.compress(proc.stdout,compresslevel=3,mtime=0)
                (raw/name).write_bytes(data)
                actual=next(key for key,v in libs.items() if v==seen[0])
                w.writerow([b,i,r,int(rev),actual,meta['libraries'][actual]['sha256'],proc.returncode,name,sha(data)])
                log.flush()
            print(f"{args.suite} block {b+1}/{args.blocks}",flush=True)
    assert meta['client']==fileinfo(exe)
assert all(meta['libraries'][r]==fileinfo(path) for r,path in libs.items())
meta['finished']=utc()
save()
subprocess.run([sys.executable,'-IB',scripts/'analyze.py',out],check=True)
