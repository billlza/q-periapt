"""Verify the combined profile against an independently published extraction profile."""
from pathlib import Path
from collections import Counter
import time, hashlib, json, sys, subprocess, zipfile, shutil
import codeql_rust_profile as profile
import codeql_rust_quality as quality

cli, temp=sys.argv[1:]
temp=Path(temp).resolve()
root=Path.cwd()
if Path(cli).resolve()!=quality.FIXED_CODEQL_BINARY.resolve(): raise ValueError("CLI")
if subprocess.check_output([cli, "version", "--format=terse"], text=True).strip()!="2.27.7":
    raise ValueError("CLI version")
print("REFERENCES 49731646719 17028356511 17033930203", flush=True)
with zipfile.ZipFile(temp/"profile.zip") as prior:
    def single(name):
        match=[n for n in prior.namelist() if Path(n).name==name]
        if len(match)!=1: raise ValueError(name)
        return prior.read(match[0])
    record=json.loads(single("PROFILE.json"))
    refs={name:single(name+".json") for name in ["ExtractedPaths","Metrics","MacroCalls"]}
    for name,field in (("MacroCalls","macro_census_sha256"),("ExtractedPaths","extracted_paths_sha256")):
        if hashlib.sha256(refs[name]).hexdigest()!=record[field]: raise ValueError(field)
    if record["metrics"]!=dict(json.loads(refs["Metrics"])): raise ValueError("metrics")
    if not record["active_target_quality_passed"]: raise ValueError("prior quality")
    for path,digest in record["quality_queries_sha256"].items():
        if hashlib.sha256((quality.QUERY_DIR/path).read_bytes()).hexdigest()!=digest: raise ValueError(path)
print("INPUTS", len(record["source_sha256"]),len(record["compiled_sources"]),flush=True)
with zipfile.ZipFile(temp / "transfer.zip") as source:
    meta = json.loads(source.read("TRANSFER.json"))
    if source.getinfo("database.zip").file_size != meta["database"]["bytes"]:
        raise ValueError("database size")
    with source.open("database.zip") as src, (temp / "database.zip").open("xb") as dest:
        shutil.copyfileobj(src, dest)
with (temp / "database.zip").open("rb") as fp:
    digest = hashlib.file_digest(fp, "sha256").hexdigest()
if digest != meta["database"]["sha256"]:
    raise ValueError("database hash")
print("DATABASE", digest, flush=True)
dbroot=quality.FIXED_CODEQL_DATABASE.parent
dbroot.mkdir(mode=0o700)
subprocess.run([cli,"database","unbundle",temp/"database.zip","--target="+str(dbroot),"--name=rust"],check=True,timeout=600)
run=profile.ProfileRun(root,temp/"output",Path(cli),{})
start=time.monotonic_ns()
metrics=profile.collect_quality(run,record["compiled_sources"],record["source_sha256"],"macos")
print("COLLECT_NS", time.monotonic_ns()-start,flush=True)
if metrics!=record["metrics"]: raise ValueError("metrics mismatch")
for name,ref in refs.items():
    got=(run.evidence/(name+".json")).read_bytes()
    def multiset(data):
        return Counter(json.dumps(row,sort_keys=True,separators=(",",":")) for row in json.loads(data))
    rows=multiset(got)
    if rows!=multiset(ref): raise ValueError(name+" rows or multiplicity")
    print("MATCH",name,sum(rows.values()),hashlib.sha256(got).hexdigest(),hashlib.sha256(ref).hexdigest(),got==ref,flush=True)
print("VERIFIED full profile row equality",flush=True)
