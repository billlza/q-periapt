"""Recompute Linux measurements from retained job output, with no external downloads."""
from pathlib import Path
import subprocess
import sys
import tempfile

p=Path(__file__).resolve().parent
def run(program, *args):
    return subprocess.check_output([sys.executable,"-ISB",program,*args],text=True).splitlines()
def replay(path):
    with tempfile.TemporaryDirectory() as tmp:
        tmp=Path(tmp)
        lines=path.read_text().splitlines()
        arch="aarch64" if path.name.endswith("arm64.txt") else "x86_64"
        if path.name.startswith("sdk-"):
            if lines.count(f"host: {arch}-unknown-linux-gnu")!=1 or sum(x.startswith("PAIR,") for x in lines)!=384:
                raise ValueError("host or SDK record count")
            starts=[i for i,row in enumerate(lines) if row.startswith("PAIR,stock,203040,32,1,")]
            if len(starts)!=2:
                raise ValueError("compiler trials")
            for compiler,start in zip(("gcc","clang"),starts):
                end=next(i for i,row in enumerate(lines) if i>start and row.startswith("test result: "))
                f=tmp/"pairs.log"
                f.write_text("\n".join(lines[start:end+1])+"\n")
                actual=run(p.parent/"sdk/replay.py",f)
                j=lines.index("verified 192 blocks, 24576 SDK calls",end)
                if lines[j-len(actual)+1:j+1]!=actual:
                    raise ValueError("SDK summary mismatch")
                print(path.stem,compiler,*[x for x in actual if " all " in x])
        else:
            if sum(x.startswith("PORT,") for x in lines)!=768:
                raise ValueError("C record count")
            for cc in ("gcc","clang"):
                names=[]
                for order in ("AB","BA"):
                    start=lines.index(f"HOST Linux {arch} {order} {cc}")
                    end=next(i for i,r in enumerate(lines) if i>start and r.startswith("HOST Linux " if order=="AB" else "Linux "))
                    dest=tmp/(order+".log")
                    dest.write_text("\n".join(lines[start:end])+"\n")
                    names.append(dest)
                actual=run(p.parent/"replay.py",*names)
                if lines[end:end+len(actual)]!=actual:
                    raise ValueError("C summary mismatch")
                print(path.stem,cc,actual[-1])

records=sorted(p.glob("*.txt"))
if {x.stem for x in records}!={f"{profile}-{arch}" for profile in ("cycling","fresh","sdk") for arch in ("arm64","x86_64")}:
    raise ValueError("require all six records")
for path in records:
    replay(path)
