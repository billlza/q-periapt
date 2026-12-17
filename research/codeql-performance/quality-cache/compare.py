"""Compare identical Rust quality checks with and without same-job compilation.
Report compilation separately. No overlap is assumed or credited in total cost.
"""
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
proof = work / "proof"
pack = Path("artifact/codeql-rust-quality").resolve()
names = ["ExtractedPaths", "Metrics", "MacroCalls"]
if order not in ("AB", "BA"):
    raise ValueError(order)
if subprocess.check_output([cli, "version", "--format=terse"], text=True).strip() != "2.27.7":
    raise ValueError("unexpected CodeQL version")

def one(z,leaf):
    matches=[x for x in z.infolist() if x.filename.split("/")[-1]==leaf]
    if len(matches)!=1 or matches[0].file_size>1500000000:
        raise ValueError(leaf)
    return matches[0]

def census(rows):
    return Counter(json.dumps(r,sort_keys=True,separators=(",",":")) for r in rows)

with zipfile.ZipFile(work / "profile.zip") as receipt:
    expected={name:census(json.loads(receipt.read(one(receipt,name+".json")))) for name in names}
    print("PROFILE",[(n,sum(x.values())) for n,x in expected.items()],flush=True)
with zipfile.ZipFile(work / "transfer.zip") as source:
    with source.open(one(source,"database.zip")) as src, (work / "database.zip").open("xb") as dest:
        shutil.copyfileobj(src, dest)
with (work / "database.zip").open("rb") as fp:
    digest = hashlib.file_digest(fp, "sha256").hexdigest()
print("DATABASE", digest, flush=True)
for p in [pack/(name+".ql") for name in names]+[pack/"Combined.ql",pack/"qlpack.yml",pack/"codeql-pack.lock.yml"]:
    print("SOURCE", p.name, hashlib.sha256(p.read_bytes()).hexdigest(), flush=True)

def run(label):
    folder = work / label
    folder.mkdir()
    subprocess.run([cli,"database","unbundle",work/"database.zip","--target="+str(folder),"--name=rust"],check=True,timeout=600)
    tree = folder / "query"
    shutil.copytree(pack,tree)
    subprocess.run([cli,"database","cleanup","--mode=clear",folder/"rust"],check=True,timeout=600)
    result = {}
    elapsed = 0
    cache = folder / "plan-cache"
    cache.mkdir()
    flags = ["--no-default-compilation-cache", "--compilation-cache="+str(cache),
             "--warnings=error", "--threads=4"]
    compile_ns = 0
    if label == "B":
        started = time.monotonic_ns()
        subprocess.run([cli, "query", "compile", *flags, "--ram=4096",
                        "--", tree / "Combined.ql"], check=True, timeout=900)
        compile_ns = time.monotonic_ns()-started
        size = sum(p.stat().st_size for p in cache.rglob("*") if p.is_file())
        print("COMPILE_NS", label, compile_ns, "CACHE_BYTES", size, flush=True)
        if not size or list(tree.rglob("*.qlx")):
            raise ValueError("expected a private cache and source-only pack")
    for name in ["Combined"]:
        output = folder/(name+".bqrs")
        start = time.monotonic_ns()
        subprocess.run([cli,"query","run",*flags,"--ram=14000",
                        "--database="+str(folder/"rust"),"--output="+str(output),"--",tree/(name+".ql")],
                       check=True,timeout=1800)
        raw = subprocess.check_output([cli,"bqrs","decode","--format=json",output],timeout=300)
        decoded = json.loads(raw)
        duration = time.monotonic_ns()-start
        elapsed += duration
        (proof/(label+".json")).write_bytes(raw)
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
    return result, elapsed, compile_ns

runs = {label:run(label) for label in order}
if runs["A"][0]!=runs["B"][0] or runs["A"][0]!=expected:
    raise ValueError("control, candidate or retained profile rows differ")
print("MATCH",order,"query_and_decode_pct",round(100*(1-runs["B"][1]/runs["A"][1]),4),
      "serial_total_pct",round(100*(1-sum(runs["B"][1:])/runs["A"][1]),4),flush=True)
