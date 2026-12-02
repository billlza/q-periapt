"""Observe successful file-sync intervals on the existing role-labelled Linux service binary."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import time
from zipfile import ZIP_DEFLATED, ZipFile

ROLES = {"qp-client", "qp-receiver", "qp-witness"}
CLOCK = re.compile(r"(\d+)\.(\d{6}) (.*)")
SYNC = re.compile(r"(fsync|fdatasync|syncfs)\((\d+)<(.+)>\)\s+= (\d+) <(\d+)\.(\d{6})>")
NAMED = re.compile(r'prctl\(PR_SET_NAME, "(qp-client|qp-receiver|qp-witness)"\)\s+= 0')

def require(ok, why):
    if not ok:
        raise ValueError(why)

def read(path):
    return json.loads(path.read_bytes())

def write(path, data):
    with path.open("x") as stream:
        json.dump(data, stream, sort_keys=True, indent=2)
        stream.write("\n")

def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream,"sha256").hexdigest()

def offset_range():
    first = time.monotonic_ns()
    utc = time.time_ns()
    last = time.monotonic_ns()
    return [utc-last, utc-first]

def parsed(files, window, clocks):
    offsets = clocks["before"] + clocks["after"]
    require(max(offsets) - min(offsets) < 100_000, "unstable conversion between monotonic and realtime")
    offset = (min(offsets) + max(offsets)) // 2
    begin, end = window["begin"]+offset, window["end"]+offset
    rows = []
    subjects = {}
    original = {}
    for thread, file in enumerate(sorted(files)):
        original[file.name] = sha(file)
        role = "other"
        for line in file.read_text().splitlines():
            matched = CLOCK.fullmatch(line)
            if matched is None:
                require(not re.search(r"\b(fsync|fdatasync|syncfs)\(",line), "unparsed sync event")
                continue
            seconds, micros, body = matched.groups()
            if label := NAMED.match(body):
                role = label.group(1)
            if not re.match(r"(fsync|fdatasync|syncfs)\(",body):
                continue
            call = SYNC.fullmatch(body)
            require(call, "unexpected sync completion: " + body[-100:])
            operation, _, filename, success, duration_sec, duration_us = call.groups()
            require(success == "0", "a file-sync operation failed")
            start = int(seconds)*10**9 + int(micros)*1000
            stop = start + int(duration_sec)*10**9 + int(duration_us)*1000
            if start >= end or stop <= begin:
                continue
            # strace -yy reports the kernel-resolved descriptor. No private paths are needed for interval replay.
            target = subjects.setdefault(filename, len(subjects))
            rows.append([max(start,begin)-begin, min(stop,end)-begin, thread, role, operation, target])
    return sorted(rows), original

def statistics(rows, width):
    require(rows and all(isinstance(n,int) and 0 <= n <= width for r in rows for n in r[:2]),"invalid clock interval")
    events = []
    roles = Counter()
    operations = Counter()
    subjects = set()
    for start,stop,_,role,operation,subject in rows:
        require(stop>=start and role in ROLES|{"other"} and operation in {"fsync","fdatasync","syncfs"},"invalid sync row")
        roles[role] += 1; operations[operation] += 1; subjects.add(subject)
        if stop > start:
            events.extend(((start,1,subject),(stop,-1,subject)))
    active=Counter()
    at_last=union=two=all_work=0
    for at,change,subject in sorted(events):
        length=at-at_last
        if active:
            union+=length
            all_work+=length*active.total()
            if len(active)>=2: two+=length
        active[subject]+=change
        require(active[subject]>=0,"interval end before its start")
        if not active[subject]: del active[subject]
        at_last=at
    require(not active and all_work==sum(r[1]-r[0] for r in rows),"unbalanced sync intervals")
    return {"calls": len(rows), "roles":dict(roles),"operations":dict(operations),"distinct_targets":len(subjects),
            "wall_window_ns":width,"summed_sync_ns":all_work,"any_sync_ns":union,"different_files_overlap_ns":two}

def review(folder, original):
    result = read(folder/"RESULT.json")
    reader = runpy.run_path(str(original/"linux_service.py"))["COMPARE"]["READ"]["concurrent"]
    cases = {}
    effects = 0
    for label in ("0-local","0-witness","1-witness","1-local"):
        part=folder/label; raw=read(part/"result.json"); clock=read(part/"clock.json"); saved=result["cases"][label]
        require(raw["profile"]==label.split("-")[1] and raw["lanes"]==4 and raw["elapsed_ns"]==clock["elapsed"]
                and 0<=clock["end"]-clock["begin"]-clock["elapsed"]<=1_000_000,"different service boundary")
        require(all(sha(part/name)==digest for name,digest in saved["files"].items()),"different trace inputs")
        with ZipFile(part/"effects.zip") as z:
            n=reader(z,z.namelist(),"",raw,False,True)["effects"]
            require(n==96==len(z.namelist()),"incomplete original application effects")
            effects+=n
        values=statistics(read(part/"intervals.json"),clock["end"]-clock["begin"])
        require(values==saved["statistics"],"different sync interval accounting")
        require(values["roles"].get("qp-client",0)>0 and values["roles"].get("qp-receiver",0)>0
                and (values["roles"].get("qp-witness",0)>0)==(raw["profile"]=="witness"),"missing role observations")
        cases[label]=values
    return {"source":result["source"],"effects":effects,"cases":cases}

def capture(prior, work, out, source, binary_pin):
    engine=prior/"qual-candidate/concurrent_service"; identity=read(prior/"qual-candidate/identity.json")
    require(sha(engine)==binary_pin==identity["binaries"]["concurrent_service"] and identity["source_revision"]==source,
            "different original source or executable")
    require(len(os.sched_getaffinity(0))==int(os.environ["SLURM_CPUS_PER_TASK"])==128
            and subprocess.check_output(["findmnt","-n","-T",work,"-o","FSTYPE"],text=True).strip()=="xfs",
            "different CPU allocation or filesystem")
    result={"source":source,"binary":binary_pin,"job":os.environ["SLURM_JOB_ID"],"cases":{}}
    for label in ("0-local","0-witness","1-witness","1-local"):
        mode = label.split("-")[1]
        scratch=work/label;part=out/label
        scratch.mkdir(mode=0o700);part.mkdir()
        env={k:v for k,v in os.environ.items() if not k.startswith(("QPC_","QPERIAPT_","LD_","DYLD_"))}
        env.update(QPC_JOURNAL_PROFILE=mode,QPC_JOURNAL_OUTPUT=str(part/"result.json"),QPC_SERVICE_LANES="4",
                   QPERIAPT_PUBLIC_SERVICE_EVIDENCE=str(scratch/"effects"))
        argv=["/usr/bin/strace","-ff","-ttt","-T","-yy","-qq","-o",str(scratch/"syscalls"),"-e",
              "trace=prctl,fsync,fdatasync,syncfs","--",str(engine),"--exact","measure_concurrent_service","--nocapture","--test-threads=1"]
        clocks={"before":offset_range()}
        with (part/"stdout").open("xb")as stdout,(part/"stderr").open("xb")as stderr:
            subprocess.run(argv,cwd=scratch,env=env,stdout=stdout,stderr=stderr,check=True,timeout=180)
        clocks["after"]=offset_range()
        require(b"1 passed; 0 failed; 0 ignored;" in (part/"stdout").read_bytes(),"incomplete real service")
        window=read(part/"clock.json");files=list(scratch.glob("syscalls.*"))
        require(files and (part/"result.json").is_file(),"missing service capture")
        with ZipFile(part/"original-traces.zip","x",ZIP_DEFLATED)as z:
            for file in files:z.write(file,file.name)
        rows,original=parsed(files,window,clocks)
        write(part/"intervals.json",rows);write(part/"clock-offsets.json",clocks)
        with ZipFile(part/"effects.zip","x",ZIP_DEFLATED)as z:
            for lane in range(4):
                effect=scratch/f"effects/lane-{lane}/responder/measured-effects"
                for file in sorted(effect.iterdir()):
                    require(file.is_file() and not file.is_symlink(),"different application effect")
                    z.write(file,f"effects/{lane}/{file.name}")
        data=statistics(rows,window["end"]-window["begin"])
        result["cases"][label]={"statistics":data,"original_traces":original,"original_archive_sha256":sha(part/"original-traces.zip"),
                                "files":{n:sha(part/n) for n in ("intervals.json","result.json","clock.json","clock-offsets.json","effects.zip")}}
    write(out/"RESULT.json",result)

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    sub=parser.add_subparsers(dest="action",required=True)
    run=sub.add_parser("capture")
    for field in ("prior","work","out"):run.add_argument(field,type=Path)
    for field in ("source","binary"):run.add_argument(field)
    sub.add_parser("review").add_argument("folder",type=Path)
    args=parser.parse_args()
    if args.action=="capture":
        capture(args.prior.resolve(),args.work.resolve(),args.out.resolve(),args.source,args.binary)
    else:
        print(json.dumps(review(args.folder.resolve(),Path(__file__).resolve().parent),indent=2,sort_keys=True))
