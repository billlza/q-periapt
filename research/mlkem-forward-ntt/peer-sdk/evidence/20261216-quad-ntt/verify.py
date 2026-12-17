"""Offline replay for the Q-Periapt 0.3.0 quad matrix and forward NTT experiments. Python 3.11+."""
from pathlib import Path
from hashlib import sha256
import re
import subprocess
import sys

root = Path(__file__).resolve().parent
def require(value, message):
    if not value:
        raise ValueError(message)
def run(cwd, script, *args):
    return subprocess.check_output([sys.executable, "-ISB", script, *args], cwd=root/cwd, text=True)
def contents(p):
    return (root/p).read_text(encoding="utf-8")
def digest(p):
    return sha256(p.read_bytes()).hexdigest()
def manifest():
    return "".join(f"{digest(p)}  {p.relative_to(root).as_posix()}\n" for p in sorted(root.rglob("*"))
                   if p.is_file() and p != root/"SHA256SUMS" and p.name!=".DS_Store" and "__pycache__" not in p.parts)
require(manifest()==contents("SHA256SUMS"), "file integrity or inventory mismatch")
print("SHA256SUMS OK")
import json
for study in ("ntt","matrix"):
    for profile in ("apple-arm64-clang","linux-aarch64-gcc","linux-aarch64-clang","linux-x86_64-gcc","linux-x86_64-clang"):
        result=run(study,"replay.py",profile+"/AB.log",profile+"/BA.log")
        require(result==contents(f"{study}/{profile}/summary.txt"),profile)
        print(*[v for v in result.splitlines() if v.startswith(("forward both","quad both"))],profile)
candidate="35712c388bab96121aec90fa9c5da9153bccb31d694d7ad5b4acaa68eb62e32c"
baseline="643ad2033d812db9cc941e84d1653f5266d6fd68e7aff0edb32a336bbc2ef361"
require(digest(root/"sdk/candidate.h")==candidate and digest(root/"sdk/control.h")==baseline,"header")
for cc in ("gcc","clang"):
    for prefix in ("","repeat-"):
        name=prefix+cc
        summary=run("peers","replay.py",name+"/pairs.log")
        require(summary==contents(f"peers/{name}/summary.txt"), name)
        require(candidate+" trial/candidate.h" in contents(f"peers/{name}/origin.txt"),name)
        print(name,*[line for line in summary.splitlines() if " all " in line])
        log=f"sdk/{name}.log"
        lines=contents(log).splitlines()
        require([v for v in lines if v.startswith("RESULT ")]==[run("sdk","run.py",name+".log").strip()],name)
        require(lines.count("READY mlkem-native-2.1.0/portable-c+qp-768-one-shot 128")==2,name)
        for h in (candidate,baseline):
            require(any(line.startswith(h+"  ") for line in lines),name)
        require(sum(line.startswith("PASS 25 ACVP") for line in lines)==4,name)
        if name=="clang":
            require("Job conclusion failure" in lines and lines.count("Chained differential qualification requires CPU and OS support")==3,name)
        else:
            require("Job conclusion success" in lines and not any(v.startswith("test result: FAILED") for v in lines),name)
        print(name,*[v for v in lines if v.startswith(("RESULT ","Job conclusion "))])
quality=contents("codeql/quality.txt").splitlines()
require(quality[-1]=="VERIFIED full profile row equality","CodeQL receipt")
seen={}
for line in quality:
    if line.startswith("MATCH "):
        _,label,count,new,old,exact=line.split()
        require(label not in seen and all(re.fullmatch("[a-f0-9]{64}",h) for h in [new,old]),label)
        require(str(new==old)==exact,label)
        seen[label]=int(count),exact
require(seen=={"ExtractedPaths":(1266,"True"),"Metrics":(27,"True"),"MacroCalls":(44911,"False")},"profile counts")
print("CodeQL receipt, 46204 rows verified on hosted worker")
android=json.loads(contents("android/receipts.json"))
require(len(android["jobs"])==len(set(x["url"] for x in android["jobs"]))==6 and all(x["conclusion"]=="success" for x in android["jobs"]),"Android")
print("Android isolated replay receipts, six successful jobs")
report=run("codeql/paired","check.py")
require(digest(root/"codeql/Combined.ql") in contents("codeql/paired/AB.txt"),"query pin")
print(report.strip())
linux=contents("codeql/linux-test.log").splitlines()
require(len([v for v in linux if v.startswith("test_")])==500 and linux[-1]=="OK","tooling checks")
require("24f0fafab77f33ae0af8e0755908cacd32663485" in linux,"tested tree")
print("CodeQL tooling on Linux, 500 passed")
for name in ["gcc","clang","repeat-gcc","repeat-clang"]:
    lines=contents(f"sdk/{name}.log").splitlines()
    for row in lines:
        match=re.fullmatch(r"([a-f0-9]{64})  research/mlkem-forward-ntt/peer-sdk/quad-forward/([^/]+)",row)
        if match:
            require(digest(root/"sdk"/match[2])==match[1],match[2])
require(run("ntt","bounds.py")==contents("ntt/bounds.json"),"exact forward images")
boxes=json.loads(contents("ntt/bounds.json"))
require(boxes["header"]==candidate,"NTT candidate")
for box in boxes["cases"]:
    for w in box["witnesses"]:
        line=f"PASS index {w['index']} value {w['expected']}, full polynomial and cache match"
        require(contents("ntt/endpoints.log").splitlines().count(line)==2,"endpoint")
    print("NTT input radius",box["box"],"ranges",box["ranges"],"cache",box["cache"])
if (root/"sdk/dispatch.json").exists():
    record=json.loads(contents("sdk/dispatch.json"))
    require(len(record["qualified"])>=1,"dispatch tests")
    print("GitHub aggregation at capture",record["gate"])
    for worker in record["qualified"]:
        for k in [512,768,1024]:
            require(worker["checks"].count(f"test raw::chained_{k}::matches_portable_bytes_and_failures ... ok")==2,"missing differential test")
    print("Native dispatch receipts",len(record["qualified"]))
require(digest(root/"ci/ci_apt.sh")=="a78d38da7e232ab76e76cd7ca2476ea52614b2e3e4bb656ddc94aa102ca84cd8","apt source")
transcript=json.loads(contents("ci/transcript.json"))
require([(v["commands"],v["exit"]) for v in transcript]==[(["update"],100)]*3+
        [(["update","update","install"],0),(["update","update"],100),(["update"],100)],"DNS transcripts")
print("Six before/after transcript records verified")
if (root/"ci/linux.log").is_file():
    log=contents("ci/linux.log")
    require("Ran 19 tests in " in log and "OK" in log.splitlines(),"Linux APT tests")
    require(log.count("full polynomial and cache match")==16,"GCC and Clang endpoint receipts")
    print("Linux verified 19 APT tests and both endpoint implementations")
require(run(".","paired.py")==contents("paired.csv"),"paired table")
require(run(".","paired.py","--summary")==contents("quartiles.csv"),"quartile table")
print("1024 SDK pairs and 16 group summaries verified")
print("Offline replay OK")
