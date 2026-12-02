#!/usr/bin/env python3
"""Collect a fresh 64-pair by 64-message run without concurrent sweep workloads."""
import argparse
import datetime
import hashlib
import json
import os
from pathlib import Path
import platform
import subprocess

ROOT=Path(__file__).resolve().parent
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def read(path):
    p=Path(path)
    return p.read_text() if p.exists() else None
def capture(command):
    p=subprocess.run(command,capture_output=True,text=True)
    return {'command':command,'exit_code':p.returncode,'stdout':p.stdout,'stderr':p.stderr}
def state():
    return {'utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),'loadavg':os.getloadavg(),
        'proc_stat':read('/proc/stat'),'cpu_pressure':read('/proc/pressure/cpu'),'io_pressure':read('/proc/pressure/io')}
def main():
    p=argparse.ArgumentParser();p.add_argument('--binary',type=Path,required=True);p.add_argument('--work-dir',type=Path,required=True)
    p.add_argument('--cpu',type=int);args=p.parse_args();binary=args.binary.resolve();work=args.work_dir.resolve()
    output=ROOT/'latency';output.mkdir(exist_ok=False);journals=output/'journals';journals.mkdir(mode=0o700)
    available=sorted(os.sched_getaffinity(0));cpu=available[-1] if args.cpu is None else args.cpu
    if cpu not in available:raise ValueError('CPU is outside admitted affinity')
    meta={'schema':'qperiapt-expanded-native-delivery-v1','source_commit':'358b921ab3469ce49f166633fc9a762ff6ed7e3d',
        'origin':'fresh measurement in the resumed task; former 4,096-sample transient capture was unavailable',
        'binary_sha256':sha(binary),'harness_sha256':sha(ROOT/'harness/delivery_main.rs'),
        'lock_sha256':sha(work/'protocol-driver/Cargo.lock'),'cpu_affinity':[cpu],'available_cpu_affinity':available,
        'platform':platform.platform(),'uname':list(platform.uname()),'os_release':read('/etc/os-release'),
        'lscpu':capture(['lscpu','--json']),'cpuinfo':read('/proc/cpuinfo'),
        'cgroup_cpu_max':read('/sys/fs/cgroup/cpu.max'),'cgroup_memory_max':read('/sys/fs/cgroup/memory.max'),
        'filesystem':capture(['stat','-f','-c','%T',str(journals)]),
        'mount':capture(['findmnt','--json','-T',str(journals),'-o','TARGET,SOURCE,FSTYPE,OPTIONS']),
        'cc':capture(['cc','--version']),
        'workload':{'pairs':64,'samples_per_pair':64,'warmup_per_pair':2,'total_samples':4096,
            'directions':'alternating, 2048 each','payload_bytes':1024,'associated_data_bytes':32,
            'network':False,'rekey_in_interval':False},
        'timing':'CLOCK_MONOTONIC_RAW wall; CLOCK_PROCESS_CPUTIME_ID process CPU; no overhead subtraction',
        'interval':'next_message_id entry through authenticated CommittedPlaintext return, two distinct real FileBackend journals',
        'outside_interval':['provisioning','initial handshake','chain activation','correctness checks','consume','ACK creation and acceptance','cleanup'],
        'durability':'unchanged immediate redb durability, two-phase commit and FileBackend sync calls',
        'host_control':'CPU affinity only; no demonstrated exclusive hardware, thermal, frequency or host scheduler control',
        'compiler_overrides':{k:os.environ.get(k) for k in ['RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS','CC','CFLAGS','AR']},
        'start':state()}
    with (output/'delivery-raw.csv').open('w') as out,(output/'execution-stderr.txt').open('w') as err:
        result=subprocess.run([str(binary),str(journals)],stdout=out,stderr=err,preexec_fn=lambda:os.sched_setaffinity(0,{cpu}))
    meta.update({'end':state(),'exit_code':result.returncode,'raw_sha256':sha(output/'delivery-raw.csv'),
                 'stderr':read(output/'execution-stderr.txt')})
    (output/'environment.json').write_text(json.dumps(meta,indent=2)+'\n')
    print(json.dumps({'exit_code':result.returncode,'cpu':cpu,'raw_sha256':meta['raw_sha256'],'stderr':meta['stderr']},indent=2),flush=True)
    if result.returncode:raise SystemExit(result.returncode)
if __name__=='__main__':main()
