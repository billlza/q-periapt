import ctypes as c,hashlib,os,random,csv,statistics
from pathlib import Path
os.sched_setaffinity(0,{min(os.sched_getaffinity(0))})
def load(i,j):
    lib=c.CDLL(f'./sponge/{i}-{j}.so')
    lib.bench.argtypes=[c.c_char_p,c.POINTER(c.c_uint),c.c_uint,c.c_void_p,c.c_uint]
    lib.bench.restype=c.c_uint64
    return lib.bench
fs=[load(i,j) for i,j in [(0,0),(0,1),(0,2),(0,3)]]
def hashes(data,sizes,n=1):
    a=(c.c_uint*len(sizes))(*sizes)
    out=c.create_string_buffer(n*32)
    expect=hashlib.sha3_256(data).digest()*n
    for f in fs:
        f(data,a,len(sizes),out,n)
        assert out.raw==expect
def lp(d):return [len(d).to_bytes(8,'big'),d]
def ctx(n,seed):
    r=random.Random(seed)
    tail=lp(b"Q-PERIAPT-POLICY-CONTEXT/v1")+lp(r.randbytes(32))+lp(r.randbytes(n))
    fields=[b"Q-PERIAPT-HYBRID-KEM/v1",b"ML-KEM-768+X25519",(2).to_bytes(4,'big')]+[r.randbytes(i) for i in (32,32,1088,1184,32,32)]
    parts=sum(map(lp,fields),[])+[sum(map(len,tail)).to_bytes(8,'big')]+tail
    return b''.join(parts),list(map(len,parts))
rng=random.Random(672311)
cases=0
for offset in range(136):
    for n in (0,1,7,8,32,135,136,137,271,272,273,1088,1184):
        sizes=[offset,n,0,136,23]
        hashes(rng.randbytes(sum(sizes)),sizes)
        cases+=1
for n in [1,20,135,136,137,4096,65536]:
    hashes(*ctx(n,n))
    cases+=1
print('public SHA3-256 vectors per variant',cases,flush=True)
with open('sponge/raw.csv','w',newline="") as stream:
    w=csv.writer(stream)
    w.writerow(['context','block','order','count','control','bmi1','bmi2','both'])
    for length,count in [(20,128),(4096,64),(65536,6)]:
        rows=[]
        for block in range(-4,96):
            data,sizes=ctx(length,92436+block)
            a=(c.c_uint*len(sizes))(*sizes)
            out=c.create_string_buffer(count*32)
            expect=hashlib.sha3_256(data).digest()*count
            order=list(range(4))
            rng.shuffle(order)
            t=[0]*4
            for i in order+order[::-1]:
                t[i]+=fs[i](data,a,len(sizes),out,count)
                assert out.raw==expect
            if block>=0:
                rows.append(t)
                w.writerow([length,block,''.join(map(str,order)),count,*t])
        print(length,'ns',*[round(statistics.median(t[i]/(2*count) for t in rows),1) for i in range(4)],'reduction',*[round(statistics.median(100*(1-t[i]/t[0]) for t in rows),3) for i in range(1,4)],'wins',*[sum(t[0]>t[i] for t in rows) for i in range(1,4)],flush=True)
