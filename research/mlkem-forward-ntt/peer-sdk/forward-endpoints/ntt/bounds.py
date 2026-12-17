"""Exact per-coordinate images of the ML-KEM-768 forward butterflies, independent input box."""
from functools import lru_cache
from pathlib import Path
from hashlib import sha256
import re, json
here=Path(__file__).resolve().parent
q=3329
R=65536
def require(cond):
    if not cond:
        raise ValueError("forward image check")
def root(i):
    z=(R*pow(17,int(f"{i:07b}"[::-1],2),q))%q
    return z-q if 2*z>q else z
zetas=[root(i) for i in range(128)]
table=(here/"zetas.inc").read_text().split("= {")[1].split("}")[0]
require(zetas==list(map(int,re.findall("-?[0-9]+",table))))
require((q*62209)%R==1)
def mul(x,z):
    v=x*z
    t=(v*62209+32768)%R-32768
    return (v-t*q)//R
# Each set is a minimum and a mask, with bit i representing minimum + i.
def elements(s):
    low,bits=s
    for i in range(bits.bit_length()):
        if (bits>>i)&1:
            yield low+i
def interval(s):
    return s[0],s[0]+s[1].bit_length()-1
def inside(s,x):
    return x>=s[0] and (s[1]>>(x-s[0]))&1
@lru_cache(None)
def products(s,z):
    return sorted({mul(x,z) for x in elements(s)})
@lru_cache(None)
def step(a,b,z,sign):
    p=products(b,z)
    offset=p[0] if sign==1 else -p[-1]
    bits=0
    for y in p:
        bits|=a[1]<<(sign*y-offset)
    return a[0]+offset,bits
def butterfly(i,level):
    length=256>>level
    return i&~length, i|length, zetas[(128//length)+i//(2*length)], -1 if i&length else 1
def images(B):
    prev=[(-B,(1<<(2*B+1))-1)]*256
    levels=[prev]
    ranges=[]
    for level in range(1,8):
        out=[]
        for i in range(256):
            a,b,z,sign=butterfly(i,level)
            out.append(step(prev[a],prev[b],z,sign))
        bounds=[interval(x) for x in out]
        lo=min(x[0] for x in bounds)
        hi=max(x[1] for x in bounds)
        ranges.append([lo,hi])
        require(-32768<=lo<=hi<=32767)
        prev=out
        levels.append(prev)
    values=[products(prev[2*i+1],zetas[64+i//2]*(-1 if i%2 else 1)) for i in range(128)]
    cache=[min(p[0] for p in values),max(p[-1] for p in values)]
    require(-32768<=cache[0]<=cache[1]<=32767)
    def witness(level,i,v,assign):
        if level==0:
            require(i not in assign and -B<=v<=B)
            assign[i]=v
            return
        a,b,z,sign=butterfly(i,level)
        for y in elements(levels[level-1][b]):
            x=v-sign*mul(y,z)
            if inside(levels[level-1][a],x):
                witness(level-1,a,x,assign)
                witness(level-1,b,y,assign)
                return
        raise ValueError("no witness")
    examples=[]
    for v in ranges[-1]:
        i=next(i for i,s in enumerate(prev) if inside(s,v))
        assigned={}
        witness(7,i,v,assigned)
        require(len(assigned)==128)
        examples.append(dict(index=i,expected=v,coeffs=[assigned.get(j,0) for j in range(256)]))
    return dict(box=B,ranges=ranges,cache=cache,witnesses=examples)
print(json.dumps(dict(header=sha256((here.parent/"sdk"/"candidate.h").read_bytes()).hexdigest(),
                      cases=[images(2),images(3328)]),sort_keys=True,indent=2))
