"""Replay the observed stack, setup and eight-use public SDK measurements."""
from pathlib import Path
from statistics import median
from subprocess import Popen, PIPE
import hashlib, sys

def require(test, why):
    if not test:
        raise ValueError(why)

def replay(lines):
    it=iter(lines)
    header=next(it).split()
    require(len(header)==2 and header[0]=="CORPUS" and len(bytes.fromhex(header[1]))==32,"corpus")
    profiles=[]
    schema=None
    for label in ("before","after"):
        tag,who,profile,n=next(it).split()
        require((tag,who,n)==("READY",label,"32") and profile.startswith("mlkem-native-"),"roundtrips")
        profiles.append(profile)
        rows=[]
        for index in range(4):
            for pattern in (165,90):
                fields=next(it).split()
                if schema is None:
                    schema=fields[0]
                width={"STACK":9,"STACK2":10}.get(schema)
                require(fields[:4]==[schema,label,str(index),str(pattern)] and len(fields)==width,"stack row")
                data=list(map(int,fields[4:]))
                require(0<min(data) and max(data)<2097152,"range")
                if schema=="STACK2":
                    idle,pad,large=data[:3]
                    require(idle<pad and pad>=65536 and large>=131072 and 64000<=large-pad<=68000,"calibration")
                else:
                    require(64000<=data[1]-data[0]<=68000,"calibration")
                rows.append(data)
        controls="idle pad64 pad128" if schema=="STACK2" else "idle calibration"
        print(schema,label,controls+" compact repeat switch_to_full",*[f"{min(v)}..{max(v)}" for v in zip(*rows)])
    require(profiles[0]==profiles[1],"provider mismatch")
    results={"setup":[[],[]],"eight":[[],[]]}
    for i in range(1,65):
        for tag in (("setup","eight") if (i//2)%2 else ("eight","setup")):
            fields=next(it).split()
            require(fields[:4]==["PAIR",tag,str(i),str(i%2)] and len(fields)==8,"order")
            a,b,c,d=map(int,fields[4:])
            require(min(a,b,c,d)>0,"duration")
            x,y=(a+d,b+c) if i%2==0 else (b+c,a+d)
            results[tag][i%2].append((x/128000,y/128000,100*(1-y/x)))
    require(not list(it),"trailing data")
    for tag,(ab,ba) in results.items():
        rows=ab+ba
        print("RESULT",tag,*[round(median(v[j] for v in rows),4) for j in range(3)],
              *[round(median(v[2] for v in group),4) for group in (ab,ba)],sum(v[2]>0 for v in rows),len(rows))

def main():
    if len(sys.argv)==2:
        return replay(Path(sys.argv[1]).read_text().splitlines())
    _,old,new,corpus=sys.argv
    buf=Path(corpus).read_bytes()
    require(len(buf)==4160*1216 and len({buf[i:i+1216] for i in range(0,len(buf),1216)})==4160,"distinct public keys")
    records=[]
    def emit(*values):
        rec=" ".join(map(str,values))
        records.append(rec)
        print(rec,flush=True)
    emit("CORPUS",hashlib.sha256(buf).hexdigest())
    procs=[]
    try:
        for label,binary in (("before",old),("after",new)):
            p=Popen([binary,corpus],stdin=PIPE,stdout=PIPE,text=True)
            procs.append(p)
            for tag in ["READY"]+["STACK2"]*8:
                row=p.stdout.readline().split()
                require(row and row[0]==tag,"missing receipt")
                emit(tag,label,*row[1:])
        a,b=procs
        for i in range(65):
            for tag in (("setup","eight") if (i//2)%2 else ("eight","setup")):
                times=[]
                for p in ((a,b,b,a) if i%2==0 else (b,a,a,b)):
                    print(i,tag,file=p.stdin,flush=True)
                    fields=p.stdout.readline().split()
                    require(len(fields)==3 and fields[:2]==[str(i),tag],"unexpected response")
                    times.append(int(fields[2]))
                if i: emit("PAIR",tag,i,i%2,*times)
        for p in procs:
            p.stdin.close()
            require(p.wait(timeout=15)==0 and not p.stdout.read(),"child error")
        import io
        from contextlib import redirect_stdout
        with redirect_stdout(io.StringIO()): replay(records)
    finally:
        for p in procs:
            if p.poll() is None: p.kill()
            p.wait()
if __name__=="__main__":
    main()
