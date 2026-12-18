"""Offline benchmark and control replay with Python 3.11+. No archive code is run."""
from pathlib import Path
from statistics import median
from collections import defaultdict
import json,csv,sys,re,hashlib,io,runpy
from zipfile import ZipFile
from contextlib import redirect_stdout

root=Path(__file__).resolve().parent
rules=runpy.run_path(str(root/'paired/analyze.py'))
independent=runpy.run_path(str(root/'paired/independent.py'))
NEON='50d7a926cd903528a60af1a1bad2cd0a7e4e56e6'
CLANG='53d133970739b3e00c47201d49ad02711e801219'
BASE='5ef46f986971e15002765699925d75e06de04ded'
QPN='mlkem-native-2.1.0/portable-c+qp-768-one-shot'
COLUMNS=['artifact','host','compiler','order','workload','a_ns','b_ns','saving_pct','abba','baab','wins','blocks']


def require(condition,why):
    if not condition: raise ValueError(why)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def host(cpu):
    part=re.search(r'CPU part\s*:\s*(0x[0-9a-fA-F]+)',cpu)
    if part:
        return {'0xd49':'Neoverse N2','0xd84':'Neoverse V3'}.get(part[1],part[1])
    name=re.search(r'(?:model name|Model name)\s*:\s*([^\n]+)',cpu)
    if not name: raise ValueError('CPU identity missing')
    return name[1].strip()


def check_sha(z,filename):
    for line in z.read(filename).decode().splitlines():
        digest,name=line.split(maxsplit=1)
        require(name in z.namelist() and sha(z.read(name))==digest,name)


def screen(z,m):
    rev=z.read('revisions.txt').decode().splitlines()
    require(rev[0]==m['sha'] and rev[2]==CLANG,rev)
    log=z.read('check.log').decode()
    for marker in ['NEON portable peer','PASS SIMD: 40001 centered inputs','PASS 4096 x 4 x 256 exact dot-product coefficients','PASS 25 ACVP vectors, 12800 three-way outputs and 25 noncanonical public keys']:
        require(log.count(marker)==4,marker)
    for cc in ('clang','gcc'):
        for order in ('AB','BA'):
            prefix=f'{cc}/{order}/'
            meta=json.loads(z.read(prefix+'meta.json'))
            require(meta['arch']=='aarch64' and meta['revision']==m['sha'] and meta['load_order']==order and meta['n']==64 and meta['blocks']==96 and not meta['same_binary'],prefix)
            for h in ('prepared_peer.h','peer_inverse.h'):
                digest=sha((root/'local'/h).read_bytes())
                require(meta['sources']['B'][h]==digest,h)
                require(meta['sources']['A'][h]==sha((root/'inputs/original'/h).read_bytes()),h)
            require(meta['script']==sha((root/'screen/bench.py').read_bytes()) and meta['unit']==sha((root/'screen/unit.c').read_bytes()),'C harness')
            model=host(z.read(prefix+'cpu.txt').decode())
            data=json.loads(z.read(prefix+'raw.json'))
            require(len(data)==384 and {(r['block'],r['mode']) for r in data}=={(b,k) for b in range(96) for k in (0,1,3,4)},'C blocks')
            for k,label in [(0,'direct'),(1,'prepared'),(3,'matrix'),(4,'expand')]:
                samples=[]
                for row in data:
                    if row['mode']!=k: continue
                    sides=row['order']
                    require(sides==('ABBA' if (row['block']//2+k)%2==0 else 'BAAB'),row)
                    require(len(row['ns'])==4 and min(row['ns'])>0 and re.fullmatch('[0-9a-f]{64}',row['sha256']),row)
                    a,b=(sum(t for s,t in zip(sides,row['ns']) if s==side)/128 for side in 'AB')
                    samples.append((a,b,100*(1-b/a),sides))
                stats=[median(x[j] for x in samples) for j in range(3)]
                line,=[s for s in z.read(prefix[:-1]+'.log').decode().splitlines() if s.startswith(str(k)+' ')]
                require(stats==[float(line.split()[i]) for i in (3,4,-1)],line)
                orders=[median(x[2] for x in samples if x[3]==o) for o in ('ABBA','BAAB')]
                yield dict(zip(COLUMNS,[m['id'],model,cc,order,label,*[round(x,6) for x in stats+orders],sum(x[2]>0 for x in samples),len(samples)]))


class Member:
    # Serve names explicitly. Upper- and lower-case process IDs stay distinct
    # even on case-insensitive filesystems. Write summaries into memory only.
    def __init__(self,z,name='',out=None):
        self.z,self.name,self.out=z,name,{} if out is None else out
    def __truediv__(self,s):
        return Member(self.z,(self.name+'/'+s).strip('/'),self.out)
    def read_text(self):
        return self.z.read(self.name).decode()
    def open(self,mode,newline=None):
        require(mode=='w' and self.name in ('paired.csv','summary.csv'),self.name)
        outputs=self.out
        name=self.name
        class Writer(io.StringIO):
            def __exit__(self,*args):
                outputs[name]=self.getvalue()
                super().__exit__(*args)
        return Writer(newline=newline)


def sdk(z,m):
    require(z.read('harness.txt').decode().strip()==m['sha'],'harness revision')
    recovered = m.get('replayed_offline',False)
    if recovered:
        require('checksums' not in z.namelist() and m['label'] in ('paired','pairedV'),m)
    else:
        check_sha(z,'checksums')
    model=host(z.read('processor.txt').decode())
    cpu=z.read('cpu.txt').decode()
    if 'Model name:' in cpu:
        require(model.replace(' ','-')==host(cpu).replace(' ','-'),model)
    else:
        # The Jammy lscpu version may lack the model translation.
        info=z.read('processor.txt').decode()
        require('musl-gcc-2' in m['name'] and re.search(r'Architecture:\s+aarch64',cpu)
                and re.search(r'CPU implementer\s*:\s*0x41',info)
                and re.search(r'CPU part\s*:\s*0x(d49|d84)',info),model)
    cc=z.read('cc.txt').decode().splitlines()[0]
    arm='musl' in m['name']
    revisions=(CLANG,NEON) if arm else (BASE,CLANG)
    for file in (('hosted/sync.py' if m['label']=='paired' else 'sync.py'),('hosted/analyze.py' if recovered else 'analyze.py')):
        expected=sha((root/'paired'/file).read_bytes())
        require(expected in z.read('drivers.sha256').decode(),file)
    for s,rev in zip('AB',revisions):
        for line in z.read(s+'/SHA256SUMS').decode().splitlines():
            digest,name=line.split(maxsplit=1)
            if recovered and name=='comparison.sha256':
                name='original.sha256'
            require(sha(z.read(s+'/'+name))==digest,name)
        require(z.read(s+'.txt').decode().splitlines()[0]==rev,'source')
        if arm:
            path = root/('local' if s=='B' else 'inputs/original')
            for h in ('peer_inverse.h','prepared_peer.h'):
                require(sha((path/h).read_bytes()) in z.read(s+'.txt').decode(),h)
        require(z.read(s+'/release.log').decode().strip()==f'RELEASE,{QPN},16,512,256,768','release')
        require(z.read(s+'/comparison.sha256')[:64]!=z.read(s+'/original.sha256')[:64],'fixture')
        out=io.StringIO()
        with redirect_stdout(out):
            print('provider',QPN,'opt')
            independent['replay'](z.read(s+'/pairs.log').decode().splitlines(),QPN)
        require(out.getvalue()==z.read(s+'/summary.txt').decode(),'baseline replay')
    require(z.read('A/test-source.sha256')[:64]==z.read('B/test-source.sha256')[:64],'SDK test sources differ')
    members=Member(z)
    with redirect_stdout(io.StringIO()):
        rules['replay'](members)
    for file in (() if recovered else ('paired.csv','summary.csv')):
        require(members.out[file].encode()==z.read(file),'summary: '+file)
    for row in csv.DictReader(io.StringIO(members.out['summary.csv'])):
        yield dict(artifact=m['id'],host=model,job=m['name'],compiler=cc,replay_only=recovered,**row)


def guard(z,m):
    check_sha(z,'SHA256SUMS')
    require(z.read('revisions.txt').decode().splitlines()[0]==m['sha'],'probe revision')
    profile=z.read('profile.txt').decode().splitlines()[0]
    ident='mlkem-native-2.1.0/aarch64-native-arith+fips202-v8a-scalar' if profile=='arm-native' else QPN
    require(z.read('receipt.log').decode().strip()==f'RELEASE,{ident},16,512,256,768',profile)
    require(z.read('status.txt').decode().splitlines()==['control 99','direct 0','prepared 0'],'statuses')
    sources=z.read('sources.sha256').decode()
    path=root/('local' if profile=='arm-musl' or m['label']=='prarm' else 'inputs/excluded')
    for h in ('peer_inverse.h','prepared_peer.h'):
        require(sha((path/h).read_bytes()) in sources,h)
    require(sha((root/'inputs/provider/release.rs.in').read_bytes()) in sources,'release receipt source')
    if profile=='clang-23':
        require('clang version 23.' in z.read('compiler.txt').decode().lower(),'Clang 23')
    for f in ['mark.c','driver.c','run.sh']:
        require(sha((root/'flow'/f).read_bytes()) in z.read('sources.sha256').decode(),f)
    for mode in ('control','direct','prepared'):
        log=z.read(mode+'.log').decode()
        err=1 if mode=='control' else 0
        match=re.findall(r'^==\d+== ERROR SUMMARY: (\d+) errors from (\d+) contexts \(suppressed: 0 from 0\)$',log,re.M)
        require(match==[(str(err),str(err))] and log.count('ERROR SUMMARY:')==1,mode)
        marker='CONTROL marked=32' if err else f'MATCH mode={mode} vectors=25 marked=32 result_flow=25'
        require(log.splitlines().count(marker)==1,marker)
        if err: require('Uninitialised byte(s) found during client check request' in log,mode)
    files=z.read('release.sha256').decode().splitlines()
    require(len(files)==2 and 'libq_periapt_mlkem_native.a' in files[0] and 'qp_receipt' in files[1],'binaries')
    return dict(artifact=m['id'],profile=profile,host=host(z.read("cpu.txt").decode()),provider=ident,control_rc=99,direct=25,prepared=25,
                archive_sha256=files[0][:64],consumer_sha256=files[1][:64],probe_sha256=z.read('probe.sha256').decode()[:64])


class Subdir:
    def __init__(self,z,prefix):
        self.z,self.prefix=z,prefix
    def read(self,key):
        return self.z.read(self.prefix+key)
    def namelist(self):
        return [k[len(self.prefix):] for k in self.z.namelist() if k.startswith(self.prefix)]


def integrated(z,m,records,run):
    from tempfile import TemporaryDirectory
    tree='922a973cfd63d06469b1a5319d3e9ec22c31959e'
    def rev(key):
        require(z.read(key).decode().splitlines()==[m['sha'],tree],key)
    job='qualify' if m['name'].startswith('sdk-peers-') else 'compact'
    arm='-arm-' in m['name']
    clang='clang-23' in m['name']
    title='clang-23' if clang else job+(' (ubuntu-24.04-arm)' if arm else ' (ubuntu-24.04)')
    require(sum(t['name']==title and t['conclusion']=='success' for t in run['jobs'])==1,title)
    if m['name'].startswith('peer-flow-'):
        for profile in (('arm-native','arm-musl') if arm else ('clang-23',) if clang else ('gcc',)):
            pre='' if clang else profile+'/peer-flow/'
            rev(pre+'revisions.txt')
            r=guard(Subdir(z,pre),m)
            require(r['profile']==profile,profile)
            records['integrated_binary'].append(r)
    elif m['name'].startswith('compact-dataflow-'):
        rev('compact/revisions.txt')
        sub=Subdir(z,'compact/')
        for name in ('SHA256SUMS','executable.sha256'):
            check_sha(sub,name)
        require(sub.read('status.txt').splitlines()==[b'control 99',b'verify 0'],'compact status')
        for name,marker,n in [('control','COMPACT_CONTROL bytes=32',1),
                              ('verify','COMPACT_MATCH scalars=1024 matches=1024 marked_bytes=32 output_flow=1024',0)]:
            log=sub.read(name+'.log').decode()
            require(log.splitlines().count(marker)==1 and log.count('ERROR SUMMARY:')==1,name)
            require(f'ERROR SUMMARY: {n} errors from {n} contexts (suppressed: 0 from 0)' in log,name)
        require(z.read('bounded/functional.log').decode().strip()=='PASS 1024 Compact shared results and public keys, 128 untouched rejections','compact functional')
        require('test result: ok. 31 passed; 0 failed;' in z.read('bounded/release.log').decode(),'SDK tests')
        with TemporaryDirectory() as t:
            p=Path(t)/'public.log'
            p.write_bytes(sub.read('verify.log'))
            independent_result=runpy.run_path(str(root/'flow/reference.py'))['verify'](p)
        require(json.loads(z.read('bounded/independent.log'))==independent_result,'public ladder')
        records['compact'].append(dict(artifact=m['id'],job=title,unmodified_rejections=128,**independent_result))
    elif m['name'].startswith('sdk-peers-'):
        rev('revisions.txt')
        require(z.read('portable.log').decode().splitlines().count('NEON portable peer')==4,'NEON executions')
        sub=Subdir(z,'linux-arm/')
        check_sha(sub,'SHA256SUMS')
        out=io.StringIO()
        with redirect_stdout(out):
            name=independent['identity'](sub.read('release.log').decode(),'linux-arm')
            independent['replay'](sub.read('pairs.log').decode().splitlines(),name)
        require(out.getvalue()==sub.read('summary.txt').decode(),'provider timings')
        for line in out.getvalue().splitlines():
            if ' all ' not in line:continue
            case,_,us,control,saving,abba,baab,wins,count=line.split()
            records['native_providers'].append(dict(artifact=m['id'],case=case,qp_us=us,control_us=control,saving=saving,abba=abba,baab=baab,wins=wins,count=count))
    else:
        raise ValueError(m)


def binary_ct(z,m,records,run):
    check_sha(z,'SHA256SUMS')
    env=z.read('environment.txt').decode().splitlines()
    require(env[:4]==['commit='+m['sha'],'tree=922a973cfd63d06469b1a5319d3e9ec22c31959e','run='+str(m['run']),'attempt=1'],'binary CT identity')
    scope=dict(line.split('=',1) for line in z.read('scope.txt').decode().splitlines())
    arch=scope['gate']
    require(arch in ('aarch64-native','x86_64-portable') and arch in m['name'],arch)
    require(scope['scope']=='ct_eq,ct_select32,ContextBound,ML-KEM-512/768/1024-expanded-decapsulation',scope)
    require(scope['excluded']=='PreparedPeer-encapsulation,Compact-X25519',scope)
    require(z.read('result.txt').decode().strip()=='BINARY_CT_PASS '+arch,arch)
    require(sum(t['name']==f'Binary CT [{arch}]' and t['conclusion']=='success' for t in run['jobs'])==1,arch)
    def summary(log,n):
        require(log.count('ERROR SUMMARY:')==1 and
                f'ERROR SUMMARY: {n} errors from {n} contexts (suppressed: 0 from 0)' in log,arch)
    comp=z.read('composition.log').decode()
    require('ct_verify: exercised the constant-time paths' in comp,arch)
    summary(comp,0)
    for k in (512,768,1024):
        for mode in ('control','probe'):
            log=z.read(f'{mode}-{k}.log').decode()
            require(f'ct_decaps_gap {k} {mode}' in log and 'MLKEM_ACTIVE_IMPLEMENTATION='+scope['implementation'] in log,mode)
            summary(log,int(mode=='control'))
            if mode=='probe': require('over valid and invalid ciphertexts' in log,k)
        records['decapsulation'].append(dict(artifact=m['id'],arch=arch,provider=scope['implementation'],
            mlkem=k,control=1,probe=0,composition=0,suppressed=0))


def replay():
    manifest=json.loads((root/'manifest.json').read_text())
    records=defaultdict(list)
    runs=json.loads((root/'runs.json').read_text())
    require(len(manifest)==len({m['id'] for m in manifest}),'duplicate artifact')
    for m in manifest:
        run=runs[m['label']]
        require(m['sha']==run['commit'] and m['run']==run['run'],m['id'])
        path=root/'archives' /f"{m['id']}.zip"
        require(path.stat().st_size==m['size'] and 'sha256:'+sha(path.read_bytes())==m['digest'],path)
        with ZipFile(path) as z:
            require(z.testzip() is None and len(z.namelist())==len(set(z.namelist())),path)
            if m.get('incomplete'):
                print('CHECKSUM ONLY',m['id'],m['incomplete'])
                continue
            if m['label']=='prbin':
                binary_ct(z,m,records,run)
                print('PASS BINARY CT',m['id'],m['name'])
                continue
            if m['label']=='prarm':
                integrated(z,m,records,run)
                print('PASS PR 274',m['id'],m['name'])
                continue
            if m['name'].startswith('neon-screen-'):
                needle='compare ('+m['name'].split('neon-screen-')[1].rsplit('-',1)[0]+')'
            elif m['name'].startswith('peer-flow-'):
                needle='Archive flow ('+m['name'].split('peer-flow-')[1].rsplit('-',1)[0]+')'
            else:
                cc,rep=m['name'].split('paired-sdk-')[1].rsplit('-',1)
                needle=', '+cc+', '+rep+', '
            job,=[j for j in run['jobs'] if needle in j['name']]
            if not m.get('replayed_offline'):
                require(job['conclusion']=='success',job)
            else:
                require(job['conclusion']=='failure',job)
            if m['name'].startswith('neon-screen-'):
                records['primitive'].extend(screen(z,m))
            elif m['name'].startswith('paired-sdk-'):
                records['sdk'].extend(sdk(z,m))
            elif m['name'].startswith('peer-flow-'):
                records['binary'].append(guard(z,m))
            else:
                raise ValueError(m['name'])
            print('PASS',m['id'],m['name'])
    for pr in records['integrated_binary']:
        prior,=[r for r in records['binary'] if r['profile']==pr['profile']]
        pr['prior_hashes_match']=all(pr[k]==prior[k] for k in ('archive_sha256','consumer_sha256','probe_sha256'))
        require(pr['prior_hashes_match'],pr['profile'])
        if pr['profile'].startswith('arm-'):
            require({prior['host'],pr['host']}=={'Neoverse-N2','Neoverse-V3'},pr['host'])
    require({r['profile'] for r in records['integrated_binary']}=={'arm-native','arm-musl','gcc','clang-23'},'missing release profile')
    require({(r['arch'],r['mlkem']) for r in records['decapsulation']}=={(a,k) for a in ('x86_64-portable','aarch64-native') for k in (512,768,1024)},'missing decapsulation gate')
    require(len(records['compact'])==2 and len({r['digest'] for r in records['compact']})==1,'Compact digest')
    require(len(records['primitive'])==32 and len(records['native_providers'])==7,'workloads')
    require(len(records['sdk'])==84 and sum(not x['replay_only'] for x in records['sdk'])==42,'paired measurements')
    for key,rows in records.items():
        with (root/(key+'.csv')).open('w',newline='') as f:
            w=csv.DictWriter(f,fieldnames=rows[0].keys(),lineterminator='\n')
            w.writeheader()
            w.writerows(rows)
        print(key,len(rows),'rows')


if __name__=='__main__': replay()
