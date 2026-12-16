"""Use the same SDK fixture before and after binding the provider record."""
import hashlib,json,sys,os,subprocess
from pathlib import Path
from statistics import median

d=Path(__file__).absolute().parent
workloads=dict(pq=64,digest=64,x25519=64,warm=64,two=2,short=8,medium=32,long=128,extended=512)
def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()

def take(base,concept):
    args=['cargo','+1.98.1','--offline','--config',f'patch.crates-io.fips204.path="{(d/"../../upstream/fips204").resolve()}"',
          'test','--locked','--release','-p','q-periapt-sdk','--features','prepared-peer','--lib',
          '--no-run','--message-format=json-render-diagnostics']
    data=subprocess.check_output(args,cwd=base,env=dict(os.environ,RUSTFLAGS='--cfg qperiapt_performance_evidence -D warnings'),text=True)
    paths=[Path(x['executable']) for x in map(json.loads,data.splitlines()) if x['reason']=='compiler-artifact' and x['target']['name']=='q_periapt_sdk' and x['profile']['test'] and x['executable']]
    if len(paths)!=1:
        raise ValueError('executable')
    items=['Cargo.lock','crates/q-periapt-sdk/src/lib.rs','crates/q-periapt-sdk/src/tests.rs','crates/q-periapt-mlkem-native-sys/src/raw.rs']
    own={x:sha(base/x) for x in items}
    own['executable']=sha(paths[0])
    return paths[0],own

def collect(before,after):
    exe={}
    digests={}
    for label,root in zip('AB',(before,after)):
        exe[label],digests[label]=take(root,label)
    if digests['A']['Cargo.lock']!=digests['B']['Cargo.lock'] or digests['A']['executable']==digests['B']['executable']:
        raise ValueError("unexpected builds")
    (d/'inputs.json').write_text(json.dumps(digests,indent=2)+'\n')
    for i in range(8):
        seed=203042+i//2
        order='ABBA' if i%2==0 else 'BAAB'
        with (d/f'block-{i}.csv').open('w') as f:
            for j,tag in enumerate(order):
                if sha(exe[tag])!=digests[tag]['executable']:
                    raise ValueError('changed executable')
                log=subprocess.check_output([str(exe[tag]),'tests::prepared_peer_measurements','--exact','--nocapture'],
                        env=dict(os.environ,QP_PUBLIC_ORDER=str(seed),QP_TABLE='compact'),text=True)
                if (log.count('test result: ok. 1 passed; 0 failed;')!=1 or log.count('QP_TABLE,Compact')!=1 or
                    log.count('QP_BACKEND,mlkem-native-2.1.0/aarch64-native-arith+fips202-v84a')!=1 or
                    sha(exe[tag])!=digests[tag]['executable']):
                    raise ValueError('run metadata')
                for row in log.splitlines():
                    if row.startswith('QP_ROW,'):
                        print(j,tag,row,sep=',',file=f)
        print('block',i,order,seed,flush=True)

def replay():
    groups={k:[] for k in workloads}
    for i in range(8):
        order='ABBA' if i%2==0 else 'BAAB'
        data={}
        for line in (d/f'block-{i}.csv').read_text().splitlines():
            j,tag,marker,seed,label,n,k,f,x,y=line.split(',')
            j,n,k,x,y=map(int,(j,n,k,x,y))
            key=j,label,k
            if (not 0<=j<4 or order[j]!=tag or marker!='QP_ROW' or int(seed)!=203042+i//2 or
                 n!=workloads[label] or k not in range(32) or f not in ('false','true') or
                 min(x,y)<=0 or key in data):
                raise ValueError(line)
            data[key]=(f,x,y)
        if len(data)!=4*32*len(workloads):
            raise ValueError('incomplete')
        for label,n in workloads.items():
            if sum(data[0,label,k][0]=='true' for k in range(32))!=16:
                raise ValueError('order')
            for k in range(32):
                if len({data[j,label,k][0] for j in range(4)})!=1:
                    raise ValueError('order mismatch')
            # Use one per-process median per endpoint, then average the two positions.
            def cost(tag,side):
                return sum(median(data[j,label,k][side] for k in range(32)) for j in range(4) if order[j]==tag)/2/n
            a,b=cost('A',2),cost('B',2)
            groups[label].append((100*(1-b/a),100*(1-(b/cost('B',1))/(a/cost('A',1)))))
    for k in workloads:
        x,y=zip(*groups[k])
        print(k,*[round(v,4) for v in (median(x),median(x[::2]),median(x[1::2]),median(y),min(x),max(x))],sum(v>0 for v in x))

if len(sys.argv)==3:
    collect(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
replay()
