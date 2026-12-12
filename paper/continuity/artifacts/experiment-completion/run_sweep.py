#!/usr/bin/env python3
"""Execute every predeclared case, retain failures and archive exact raw traces."""
import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import datetime
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import time
from analyze_sweep import PLAN, ROOT, analyze_trace, case_id, cases

TEST='durable::messages::tests::experiment_completion::run_parameter_sweep_case'

def execute(binary, parameters, output, binary_digest):
    name=case_id(*parameters);directory=output/name;directory.mkdir(parents=True,exist_ok=False)
    env=os.environ.copy();env['QPERIAPT_MATCHED_OUTPUT']=str(directory)
    journals=directory/'journals';journals.mkdir(mode=0o700);env['TMPDIR']=str(journals)
    for key,value in zip(('BUDGET','AGE','LOSS','WINDOW','SEED'),parameters):env['QPERIAPT_SWEEP_'+key]=str(value)
    start=time.monotonic();stamp=datetime.datetime.now(datetime.timezone.utc).isoformat()
    cmd=[str(binary),'--exact',TEST,'--nocapture','--test-threads=1']
    with (directory/'execution.log').open('w') as log:
        result=subprocess.run(cmd,env=env,stdout=log,stderr=subprocess.STDOUT)
    receipt={'schema':'qperiapt-native-sweep-execution-v1','case':name,'parameters':list(parameters),'command':cmd,
        'binary_sha256':binary_digest,'start_utc':stamp,'end_utc':datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'elapsed_seconds':time.monotonic()-start,'exit_code':result.returncode,'status':'failed' if result.returncode else 'executed'}
    receipt['journal_filesystem']=subprocess.check_output(['stat','-f','-c','%T',str(journals)],text=True).strip()
    trace=directory/f'continuity-{parameters[0]}-parameter_sweep.jsonl'
    if trace.exists():
        data=trace.read_bytes();receipt['trace_sha256']=hashlib.sha256(data).hexdigest();receipt['trace_bytes']=len(data)
        (directory/'trace.jsonl.gz').write_bytes(gzip.compress(data,compresslevel=9,mtime=0))
    (directory/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    if result.returncode:
        return receipt
    try:
        metrics=analyze_trace(trace,parameters)
        (directory/'recount.json').write_text(json.dumps(metrics,indent=2,sort_keys=True)+'\n')
        receipt['status']='passed'
    except Exception as error:
        receipt['status']='audit_failed';receipt['audit_error']=str(error)
    (directory/'receipt.json').write_text(json.dumps(receipt,indent=2)+'\n')
    # The gzip contains identical raw bytes, hash-bound above; it is the archive.
    if trace.exists():trace.unlink()
    return receipt

def main():
    parser=argparse.ArgumentParser();parser.add_argument('--binary',type=Path,required=True);parser.add_argument('--workers',type=int,default=7)
    parser.add_argument('--pilot',action='store_true');args=parser.parse_args();binary=args.binary.resolve()
    digest=hashlib.sha256(binary.read_bytes()).hexdigest()
    inventory=cases()
    if args.pilot:inventory=[(32,0,0,1,101),(64,4,20,7,202)]
    output=ROOT/('pilot' if args.pilot else 'sweep');output.mkdir(exist_ok=False)
    completed=[];start=time.monotonic()
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futures={pool.submit(execute,binary,parameters,output,digest):parameters for parameters in inventory}
        for future in as_completed(futures):
            receipt=future.result();completed.append(receipt)
            print(json.dumps({'completed':len(completed),'planned':len(inventory),'case':receipt['case'],
                'status':receipt['status'],'elapsed_seconds':time.monotonic()-start}),flush=True)
    bad=[r['case'] for r in completed if r['status']!='passed']
    summary={'planned':len(inventory),'executed':len(completed),'passed':len(completed)-len(bad),'failed':bad,
        'binary_sha256':digest,'workers':args.workers,'elapsed_seconds':time.monotonic()-start,
        'plan_sha256':hashlib.sha256((ROOT/'plan.json').read_bytes()).hexdigest(),
        'driver_sha256':hashlib.sha256((ROOT/'harness/parameter_sweep.rs').read_bytes()).hexdigest()}
    (output/'execution-summary.json').write_text(json.dumps(summary,indent=2)+'\n');print(json.dumps(summary),flush=True)
    if bad:raise SystemExit(1)
if __name__=='__main__':main()
