# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Run from the candidate source root. Supply the original arithmetic.c from 194154ca."""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import random
import subprocess
import tempfile
import time

ROOT = Path.cwd()
SIMD = ROOT / "research/mlkem-forward-ntt/simd"
spec = importlib.util.spec_from_file_location("matched", SIMD / "matched/compare_aux.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
q = m.q

def blob(path):
    raw = path.read_bytes()
    return hashlib.sha1(b"blob %d\0" % len(raw) + raw).hexdigest()

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("original", type=Path)
    args = parser.parse_args()
    orig = args.original.resolve()
    q.require(blob(orig) == "7a2d0e0685509a04769c59ba764b37f7fb1376cb", "parent source")
    q.require(blob(SIMD/"arithmetic.c") == "e5927f10c25ce673643c6f3bef3c76279b83e107", "new source")
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    seed = 203032
    rng = random.Random(seed)
    out = {"cpu": cpu, "python": platform.python_version(), "seed": seed, "pairs": 101,
           "calls": 256, "unit": "ns/call", "source": q.identity(), "matched": m.identity(),
           "parent_blob": blob(orig), "operations": {}}
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        q.admit(tmp, "avx512bw")
        libs, data = q.build(tmp, "avx512bw", False)
        flags = [f for f in data["flags"] if f != "-shared"]
        # Restore the exact parent translation unit, keeping the parent layout.
        subprocess.run([q.CC, *flags, "-mavx512bw", "-I", str(tmp), "-I", str(SIMD),
                        "-c", str(orig), "-o", str(tmp/"operators.o")], check=True)
        group = {"matched-codec": m.build(tmp, data, True),
                 "matched-chained": m.build(tmp, data, True, chained=True),
                 "upstream-avx2-registers": libs["upstream-avx2-registers"]}
        out["library_sha256"] = {k: data["library_sha256"][k] for k in group}
        out["order"] = list(group)
        out["complete"], calls = q.operations(group, "matched-chained", False)
        kernel = q.v.measure_kernels({k: group[k] for k in list(group)[:2]})
        out["forward"] = kernel
        for name, fn in calls.items():
            orders, wall, thread = [], [], []
            for _ in range(out["pairs"]):
                order = list(range(len(fn)))
                rng.shuffle(order)
                elapsed, active = [0.0]*len(fn), [0.0]*len(fn)
                for i in order:
                    func, cases = fn[i]
                    n = out["calls"]
                    start_cpu = time.thread_time_ns()
                    start = time.perf_counter_ns()
                    for j in range(n):
                        if func(*cases[j % len(cases)]) != 0:
                            raise RuntimeError(name)
                    elapsed[i] = (time.perf_counter_ns()-start)/n
                    active[i] = (time.thread_time_ns()-start_cpu)/n
                wall.append(elapsed)
                thread.append(active)
                orders.append(order)
            out["operations"][name] = {"orders": orders, "wall": wall, "thread": thread}
        q.require(out["source"] == q.identity() and out["matched"] == m.identity(), "source drift")
        print(json.dumps(out, separators=(",", ":")))

if __name__ == "__main__":
    main()
