# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Time inverse transforms with identical copies on one admitted CPU. Run from repo root."""
import ctypes as ct
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
from statistics import median
import subprocess
import sys
import tempfile
import time

SIMD = Path.cwd() / "research/mlkem-forward-ntt/simd"
spec = importlib.util.spec_from_file_location("qualify", SIMD / "qualify.py")
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)
COPY = """#include <stdint.h>
#include <string.h>
#include "arithmetic.h"
void inverse_batch(int16_t *out, const int16_t *inputs, unsigned count);
void inverse_batch(int16_t *out, const int16_t *inputs, unsigned count)
{
    for (unsigned i = 0; i < count; ++i) {
        memcpy(out, inputs + (i%16u)*256u, 256u*sizeof(int16_t));
        qpn_inverse(out);
    }
}
"""

def main():
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    parent = Path(sys.argv[1]).resolve()
    source = SIMD / "arithmetic.c"
    for path, expected in [(parent,"7a2d0e0685509a04769c59ba764b37f7fb1376cb"),
                            (source,"e5927f10c25ce673643c6f3bef3c76279b83e107")]:
        b = path.read_bytes()
        q.require(hashlib.sha1(b"blob %d\0"%len(b)+b).hexdigest()==expected, "source mismatch")
    seed = 203034
    rng = random.Random(seed)
    values = [-32768,32767]*128 + [rng.randrange(-32768,32768) for _ in range(15*256)]
    inputs = (ct.c_int16*4096)(*values)
    length = 8192
    report = {"cpu":cpu, "seed":seed, "profiles":["parent","chained"],"calls":length,
              "unit":"ns/call including a 512-byte input copy", "pairs":101,
              "input_sha256":hashlib.sha256(bytes(inputs)).hexdigest(),
              "compiler":subprocess.check_output([q.CC,"--version"],text=True).splitlines()[0],
              "cpu_model": next(s.split(":",1)[1].strip() for s in Path("/proc/cpuinfo").read_text()
                                .splitlines() if s.startswith("model name")),
              "source":q.identity(),"libraries":[], "orders":[],"batches":[]}
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        q.admit(tmp,"avx512bw")
        (tmp/"batch.c").write_text(COPY)
        calls = []
        for i,path in enumerate((parent,source)):
            (tmp/"layout.h").write_text(q.layout.generate(32, chained=bool(i)))
            obj = tmp/f"inv{i}.so"
            subprocess.run([q.CC,*q.v.FLAGS,"-mavx512bw","-I",str(tmp),"-I",str(SIMD),
                            *(["-DQPN_CHAINED"] if i else []),str(path),str(tmp/"batch.c"),
                            "-o",str(obj)], check=True)
            fn = ct.CDLL(str(obj),mode=ct.RTLD_LOCAL).inverse_batch
            fn.argtypes = [q.I16,q.I16,ct.c_uint]
            fn.restype = None
            calls.append((fn, q.v.Polynomial()))
            report["libraries"].append(q.sha(obj))
        for count in [*range(1,17),length]:
            for f,out in calls:
                f(out,inputs,count)
            q.require(bytes(calls[0][1]) == bytes(calls[1][1]), "inverse mismatch")
        for _ in range(report["pairs"]):
            order=[0,1]
            rng.shuffle(order)
            row=[0.,0.]
            for i in order:
                f,out=calls[i]
                t=time.perf_counter_ns()
                f(out,inputs,length)
                row[i]=(time.perf_counter_ns()-t)/length
            report["orders"].append(order)
            report["batches"].append(row)
        q.require(bytes(calls[0][1])==bytes(calls[1][1]),"final output mismatch")
        report["median_speedup"]=median(a/b for a,b in report["batches"])
        print(json.dumps(report,sort_keys=True))

if __name__ == "__main__":
    main()
