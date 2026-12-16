"""Measure the exact tracked corpus and full worktree on a clean worker."""
import os
from pathlib import Path
from statistics import median
import subprocess
import sys
from time import perf_counter_ns
root=Path.cwd()
here=Path(__file__).resolve().parent
sys.path.insert(0,str(root/'artifact'))
from git_provenance import inspect_worktree, _parse_index, _tracked_reasons

def git(*args):
    return subprocess.check_output(['git',*args]).decode().strip()

def timed(call):
    start=perf_counter_ns()
    result=call()
    duration=perf_counter_ns()-start
    return result,duration

def summary(lines):
    for label in ('archives','worktree'):
        rows=[s.split() for s in lines if s.startswith('PAIR '+label+' ')]
        if len(rows)!=8:
            raise ValueError('incomplete sample')
        values=[]
        for i,(_,_,k,first,a,b) in enumerate(rows):
            if (int(k),int(first))!=(i,i%2) or min(int(a),int(b))<=0:
                raise ValueError('invalid pair')
            values.append((int(a),int(b),100*(1-int(b)/int(a))))
        print('RESULT',label,*[round(median(x[j] for x in values)/(1e6 if j<2 else 1),4) for j in range(3)],
              *[round(median(x[2] for x in values[i::2]),4) for i in range(2)],sum(x[2]>0 for x in values))

def run():
    head=git('rev-parse','HEAD')
    if head!=os.environ['GITHUB_SHA'] or git('rev-parse','HEAD^')!='75d56aff1bc62a99fa3e97304fd6d0043a4f1e84':
        raise ValueError('revision')
    for path in git('diff','--name-only','HEAD^','HEAD').splitlines():
        if path!='.github/workflows/compare-archive-inspection.yml' and not path.startswith(here.relative_to(root).as_posix()+'/'):
            raise ValueError(path)
    entries=_parse_index(root)
    archives={p:entries[p] for p in sorted(entries) if p.endswith('.zip')}
    lengths=[(root/p).stat().st_size for p in archives]
    if lengths!=list(map(int,(here/'lengths.txt').read_text().splitlines())):
        raise ValueError('archive inventory')
    fmt=git('rev-parse','--show-object-format')
    print('SOURCE',head,git('rev-parse','HEAD^{tree}'),len(entries),len(lengths),sum(lengths),flush=True)
    def trial(label,par):
        if label=='archives':
            errors,t=timed(lambda:_tracked_reasons(root,archives,fmt,par))
            if errors:
                raise ValueError(errors[:2])
        else:
            result,t=timed(lambda:inspect_worktree(root,parallel_archives=par))
            if result.commit!=head or result.dirty or result.reasons:
                raise ValueError(result)
        return t
    lines=[]
    for label in ('archives','worktree'):
        trial(label,False)
        trial(label,True)
        for i in range(8):
            if i%2:
                b=trial(label,True)
                a=trial(label,False)
            else:
                a=trial(label,False)
                b=trial(label,True)
            lines.append(f'PAIR {label} {i} {i%2} {a} {b}')
            print(lines[-1],flush=True)
    summary(lines)
if __name__=='__main__':
    if len(sys.argv)==2:
        summary(Path(sys.argv[1]).read_text().splitlines())
    else:
        run()
