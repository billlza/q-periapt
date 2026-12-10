#!/usr/bin/env python3
"""Verify the final artifact inventory and its declared native execution counts."""
import argparse
import hashlib
import json
from pathlib import Path

ROOT=Path(__file__).resolve().parent
def need(ok,message):
    if not ok:raise ValueError(message)
def sha(path):return hashlib.sha256(path.read_bytes()).hexdigest()
def files():
    return sorted(p for p in ROOT.rglob('*') if p.is_file() and '__pycache__' not in p.parts
        and p.suffix!='.pyc' and p.name!='artifact-manifest.json')
def main():
    parser=argparse.ArgumentParser();parser.add_argument('--write-manifest',action='store_true');args=parser.parse_args()
    frozen=json.loads((ROOT/'sources/preexecution-manifest.json').read_text())
    for entry in frozen['files']:need(sha(ROOT/entry['path'])==entry['sha256'],'pre-execution input changed: '+entry['path'])
    helpers=json.loads((ROOT/'sources/helper-dependencies.json').read_text())
    expected_helpers={'../matched-comparison/audit_matched_traces.py','../latency/prepare_sources.py',
        '../latency/sources/upstream-358b.tar.gz','../latency/sources/inventory-358b.json'}
    need({entry['path'] for entry in helpers['files']}==expected_helpers,'helper dependency inventory')
    for entry in helpers['files']:need(sha(ROOT/entry['path'])==entry['sha256'],'helper dependency changed: '+entry['path'])
    for name in ('delivery','sweep'):
        receipt=json.loads((ROOT/'build'/f'{name}-receipt.json').read_text())
        need(receipt['exit_code']==0 and not receipt['diagnostics'],'final build diagnostics: '+name)
    receipt=json.loads((ROOT/'sweep/execution-summary.json').read_text())
    need(receipt['planned']==360 and receipt['executed']==360 and receipt['passed']==360 and receipt['failed']==[],
        'full native execution inventory')
    summary=json.loads((ROOT/'sweep-summary.json').read_text())
    need(len(summary['cases'])==360 and len(summary['paired_comparisons'])==288,'full analysis inventory')
    latency=json.loads((ROOT/'latency-summary.json').read_text())
    need(latency['samples']==4096 and latency['session_pairs']==64 and latency['all_samples_retained'], 'expanded latency inventory')
    identity=json.loads((ROOT/'sources/production-identity-check.json').read_text())
    need(receipt['binary_sha256']==identity['binaries']['sweep']['sha256'],'sweep binary mismatch')
    timing=json.loads((ROOT/'latency/environment.json').read_text())
    need(timing['exit_code']==0 and timing['binary_sha256']==identity['binaries']['delivery']['sha256'],'delivery binary mismatch')
    actual=[{'path':p.relative_to(ROOT).as_posix(),'bytes':p.stat().st_size,'sha256':sha(p)} for p in files()]
    manifest={'schema':'qperiapt-experiment-completion-artifact-v1','source_commit':'358b921ab3469ce49f166633fc9a762ff6ed7e3d',
        'collection':'fresh 2026-12-02 resumed-task execution','native_sweep_cases':360,'delivery_samples':4096,'files':actual}
    if args.write_manifest:(ROOT/'artifact-manifest.json').write_text(json.dumps(manifest,indent=2)+'\n')
    else:need(json.loads((ROOT/'artifact-manifest.json').read_text())==manifest,'artifact files or digests changed')
    print(json.dumps({'status':'passed','files':len(actual),'native_sweep_cases':360,'paired_comparisons':288,'delivery_samples':4096,
        'bytes':sum(x['bytes'] for x in actual),'final_build_warnings':0},indent=2))
if __name__=='__main__':main()
