"""Check block pairing, both placements and both seeds before summarizing."""
from pathlib import Path
from statistics import median
import sys
root = Path(sys.argv[1])
sizes = {"warm":64, "short":8, "medium":32, "long":128, "extended":512}
blocks = {}
backends = set()
for layout in ("AB","BA"):
    for seed in (203040,203041):
        lines = (root/f"{layout}-{seed}.log").read_text().splitlines()
        if [x for x in lines if x.startswith("QP_LAYOUT,")] != ["QP_LAYOUT,"+layout]:
            raise ValueError("layout")
        if sum(x.startswith("test result: ok. 1 passed; 0 failed;") for x in lines) != 1:
            raise ValueError("test result")
        ids = [x for x in lines if x.startswith("QP_BACKEND,")]
        if len(ids) != 1 or len(ids[0]) <= len("QP_BACKEND,"):
            raise ValueError("backend")
        backends.update(ids)
        for row in lines:
            if not row.startswith("QP_ROW,"):
                continue
            _, k, label, n, i, first, left, right = row.split(",")
            key = (label,layout,seed,int(i))
            if (key in blocks or int(k) != seed or int(n) != sizes[label] or int(i) not in range(32)
                    or first not in ("true","false") or min(int(left),int(right)) <= 0):
                raise ValueError(row)
            blocks[key] = (first, int(left)/int(n)/1000, int(right)/int(n)/1000,
                           100*(1-int(right)/int(left)))
if len(blocks)!=640 or len(backends)!=1:
    raise ValueError("incomplete or inconsistent dataset")
print(*backends)
for label in sizes:
    for layout in ("AB","BA","all"):
        for seed in (203040,203041,0):
            group=[v for (x,y,z,_),v in blocks.items() if x==label and (layout=="all" or y==layout) and (not seed or z==seed)]
            if sum(v[0]=="true" for v in group)*2 != len(group):
                raise ValueError("unbalanced order")
            print(label,layout,seed or 'all',*[round(median(v[i] for v in group),4) for i in (1,2,3)],
                  *[round(median(v[3] for v in group if v[0]==f),4) for f in ("false","true")],
                  sum(v[3]>0 for v in group),len(group))
print("Paired SDK calls",sum(sizes.values())*128)
