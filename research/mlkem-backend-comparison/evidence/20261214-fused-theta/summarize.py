"""Paired latency reduction and distribution-free pointwise median intervals."""
import json, math, statistics as st
from pathlib import Path
def read(name):
    return json.loads(Path(__file__).with_name(name+'.json').read_text())
u=read("1-ubsan")
mixed, fused = u['backend_order'][7:]
for kind, a, b in [('x1','mixed-upstream-avx512-x1','fused-upstream-avx512-x1'), ('x4',mixed,fused)]:
    counts=u['integrated_keccak_'+kind+'_calls']
    assert counts[a] == counts[b]
def stats(rows,i):
    assert len(rows)==31 and all(len(r)==9 for r in rows)
    diffs=sorted(100*(1-r[8]/r[i]) for r in rows)
    return dict(reduction_pct=diffs[15],lower=diffs[9],upper=diffs[21],wins=sum(d>0 for d in diffs))
summary={'coverage':1-2*sum(math.comb(31,i) for i in range(10))/2**31}
for run in ['2-benchmark','3-benchmark']:
    d=read(run)
    for field in ['source_identity','comparison_input_sha256','backend_order','compiler','reported_cpu','cpu_affinity','vector_sha256','acvp_cases_per_backend','research_keccak_four_state_cases','shake_boundary_cases_per_backend']:
        assert d[field]==u[field]
    names=d['backend_order']
    summary[run]={}
    for op,data in dict(x4=d['permutation_benchmark'],**d['benchmark']['operations']).items():
        rows=data['batches_in_backend_order']
        summary[run][op]=dict(median_ns={name:st.median(row[i] for row in rows) for i,name in enumerate(names)},
                              versus={names[i]:stats(rows,i) for i in [0,3,7]})
print(json.dumps(summary,indent=2))
