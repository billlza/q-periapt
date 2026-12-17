"""Measure complete Git worktree inspection with identical checks on both sides."""
import json
from pathlib import Path
import os
import sys
from time import perf_counter_ns
from statistics import median
import hashlib
import platform
import subprocess

root = Path(sys.argv[1]).resolve()
out = Path(sys.argv[2]).resolve()
sys.path.insert(0, str(Path(__file__).resolve().parent/'artifact'))
import git_provenance as gp
import evidence_io as io

streams = {"A":io.consume_regular_snapshot,"B":io.stream_regular_file}
expected = gp.git_commit(root)
if os.environ.get("GITHUB_SHA",expected)!=expected:
    raise RuntimeError("wrong checkout")
paths = gp._parse_head(root)
total = sum((root/p).stat().st_size for p in paths)
print(len(paths),total,expected,flush=True)
def test(side):
    gp.stream_regular_file = streams[side]
    start = perf_counter_ns()
    result = gp.inspect_worktree(root,parallel_archives=True)
    elapsed = perf_counter_ns()-start
    if result.commit!=expected or result.dirty:
        raise RuntimeError(result.reasons[:5])
    return elapsed

try:
    warm=[test(s) for s in "AB"]
    samples=[]
    for i in range(6):
        order = "ABBA" if i%2==0 else "BAAB"
        ns = [test(s) for s in order]
        a,b = (sum(v for s,v in zip(order,ns) if s==side)/2 for side in "AB")
        samples.append({"order":order,"ns":ns,"reduction_pct":100*(1-b/a)})
        print(i,order,a/1e9,b/1e9,100*(1-b/a),flush=True)
finally:
    gp.stream_regular_file=streams["B"]
report=dict(files=len(paths),bytes=total,revision=expected,warmup_ns=warm,pairs=samples,
    reduction_pct=median(v["reduction_pct"] for v in samples),platform=platform.platform(),
    python=sys.version,versions={Path(module.__file__).name:hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest() for module in (gp,io)})
out.write_text(json.dumps(report,indent=2)+"\n")
print("median reduction",report["reduction_pct"])
