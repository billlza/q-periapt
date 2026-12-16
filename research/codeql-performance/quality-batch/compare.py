"""Measure three separate quality queries vs one module. Never publish results."""
from collections import Counter
from pathlib import Path
import hashlib
import json
import shutil
import subprocess
import sys
import time
import zipfile

cli, order, work = sys.argv[1:]
work = Path(work).resolve()
root = Path(__file__).resolve().parent
pack = Path("artifact/codeql-rust-quality").resolve()
names = ["ExtractedPaths", "Metrics", "MacroCalls"]
if order not in ("AB", "BA"):
    raise ValueError(order)
if subprocess.check_output([cli, "version", "--format=terse"], text=True).strip() != "2.27.7":
    raise ValueError("unexpected CodeQL version")
out = work / "receipt"
out.mkdir()
with zipfile.ZipFile(work / "transfer.zip") as source:
    meta = json.loads(source.read("TRANSFER.json"))
    if source.getinfo("database.zip").file_size != meta["database"]["bytes"]:
        raise ValueError("database size")
    with source.open("database.zip") as src, (work / "database.zip").open("xb") as dest:
        shutil.copyfileobj(src, dest)
with (work / "database.zip").open("rb") as fp:
    digest = hashlib.file_digest(fp, "sha256").hexdigest()
if digest != meta["database"]["sha256"]:
    raise ValueError("database hash")
print("DATABASE", digest, flush=True)
for p in [pack/(name+".ql") for name in names]+[root/"Combined.ql",pack/"qlpack.yml",pack/"codeql-pack.lock.yml"]:
    print("SOURCE", p.name, hashlib.sha256(p.read_bytes()).hexdigest(), flush=True)

def run(label):
    folder = work / label
    folder.mkdir()
    subprocess.run([cli,"database","unbundle",work/"database.zip","--target="+str(folder),"--name=rust"],check=True,timeout=600)
    tree = folder / "query"
    shutil.copytree(pack,tree)
    shutil.copyfile(root/"Combined.ql",tree/"Combined.ql")
    result = {}
    elapsed = 0
    for name in (names if label=="A" else ["Combined"]):
        output = folder/(name+".bqrs")
        start = time.monotonic_ns()
        subprocess.run([cli,"query","run","--warnings=error","--threads=4","--ram=14000",
                        "--database="+str(folder/"rust"),"--output="+str(output),"--",tree/(name+".ql")],
                       check=True,timeout=1800)
        raw = subprocess.check_output([cli,"bqrs","decode","--format=json",output],timeout=300)
        decoded = json.loads(raw)
        duration = time.monotonic_ns()-start
        elapsed += duration
        print("TIMING_NS",order,label,name,duration,len(raw),sorted(decoded),flush=True)
        if name=="Combined":
            keys = {"extractedPaths":"ExtractedPaths","metrics":"Metrics","#select":"MacroCalls"}
        else:
            keys = {"#select":name}
        if set(keys)!=set(decoded):
            raise ValueError(sorted(decoded))
        for key,target in keys.items():
            rows = decoded[key]["tuples"]
            if not rows or not all(len(r)==dict(ExtractedPaths=1,Metrics=2,MacroCalls=7)[target] for r in rows):
                raise ValueError(target)
            result[target] = Counter(json.dumps(r,sort_keys=True,separators=(",",":")) for r in rows)
            sha = hashlib.sha256(json.dumps(sorted(result[target].items())).encode()).hexdigest()
            print("ROWS",order,label,target,len(rows),sha,flush=True)
    print("TOTAL_NS",order,label,elapsed,flush=True)
    return result, elapsed

runs = {label:run(label) for label in order}
if runs["A"][0]!=runs["B"][0]:
    raise ValueError("quality rows or multiplicity changed")
print("MATCH",order,"paired_pct",round(100*(1-runs["B"][1]/runs["A"][1]),4),flush=True)
