"""Measure fresh-process RSS for the two exact tracked-blob implementations."""
from pathlib import Path
import argparse, hashlib, importlib.util, json, os, platform, resource, subprocess, sys, time, tracemalloc

def digest(path):
    h=hashlib.sha256()
    with path.open('rb') as f:
        while data:=f.read(1024*1024): h.update(data)
    return h.hexdigest()

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input',type=Path,required=True)
    p.add_argument('--artifacts',type=Path,required=True)
    p.add_argument('--baseline-module',type=Path,required=True)
    p.add_argument('--output',type=Path)
    p.add_argument('--worker',choices=['baseline','streaming'])
    a=p.parse_args()
    sys.path.insert(0,str(a.artifacts.resolve()))
    if a.worker:
        import git_provenance
        from evidence_io import read_regular_snapshot
        source=a.baseline_module if a.worker=='baseline' else a.artifacts/'git_provenance.py'
        if a.worker=='baseline':
            spec=importlib.util.spec_from_file_location('baseline_git_provenance',source)
            module=importlib.util.module_from_spec(spec);sys.modules[spec.name]=module;spec.loader.exec_module(module)
        else: module=git_provenance
        before=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        tracemalloc.start();start=time.monotonic()
        if a.worker=='baseline':
            snapshot=read_regular_snapshot(a.input,maximum=module.MAX_TRACKED_FILE_BYTES,label='tracked source archive')
            result=module._blob_id(snapshot.data,'sha1')
        else:
            result=module._tracked_blob_id(a.input,'source-archive.zip','sha1')
        elapsed=time.monotonic()-start
        current,peak=tracemalloc.get_traced_memory()
        record={'mode':a.worker,'git_blob_sha1':result,'wall_seconds':elapsed,
                'initial_max_rss_kib':before,'max_rss_kib':resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                'traced_python_peak_bytes':peak,'module_sha256':digest(source)}
        print(json.dumps(record));return
    result={'schema':1,'platform':platform.platform(),'cpu_affinity':sorted(os.sched_getaffinity(0)),
            'input':{'bytes':a.input.stat().st_size,'sha256':digest(a.input)},'runs':[]}
    for mode in ['baseline','streaming']:
        cmd=[sys.executable,'-B',str(Path(__file__).resolve()),'--input',str(a.input.resolve()),'--artifacts',str(a.artifacts.resolve()),
             '--baseline-module',str(a.baseline_module.resolve()),'--worker',mode]
        run=subprocess.run(cmd,check=True,capture_output=True,text=True,timeout=120)
        record=json.loads(run.stdout);record['command']=cmd;result['runs'].append(record)
    result['same_git_blob']=len({r['git_blob_sha1'] for r in result['runs']})==1
    result['git_blob_sha1']=subprocess.check_output(['git','hash-object','--',str(a.input.resolve())],text=True).strip()
    result['matches_git']=all(r['git_blob_sha1']==result['git_blob_sha1'] for r in result['runs'])
    if not result['same_git_blob'] or not result['matches_git']:
        raise RuntimeError('The two implementations or the independent Git identity disagree')
    if a.output: a.output.write_text(json.dumps(result,indent=2)+'\n')
    print(json.dumps(result,indent=2))

if __name__=='__main__': main()
