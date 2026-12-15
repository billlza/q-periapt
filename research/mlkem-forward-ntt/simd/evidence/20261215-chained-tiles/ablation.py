# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Isolate wide-stage specialization and fused pair shuffles. Run at 821e28bf."""
import ctypes as ct
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import subprocess
import tempfile

S = Path.cwd() / "research/mlkem-forward-ntt/simd"
spec = importlib.util.spec_from_file_location("qualify", S / "qualify.py")
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)

def main():
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    source = (S / "arithmetic.c").read_text()
    q.require(q.sha(S / "arithmetic.c") == q.identity()["inputs"][str((S / "arithmetic.c").relative_to(Path.cwd()))],
              "input mismatch")
    chunks = source.split("#ifdef QPN_CHAINED")
    q.require(len(chunks) == 4 and "forward_layer(p, 128)" in chunks[2]
              and "inverse_layer(p, 32)" in chunks[3], "unexpected stage layout")
    flags = q.v.FLAGS + ["-mavx512bw"]
    names = ["control", "wide-only", "shuffle-only", "both"]
    report = {"cpu": cpu, "flags": flags, "inputs": q.identity(), "objects": {}}
    with tempfile.TemporaryDirectory() as folder:
        tmp = Path(folder)
        q.admit(tmp, "avx512bw")
        libs = {}
        for name in names:
            shuffle = name in ("shuffle-only", "both")
            wide = name in ("wide-only", "both")
            path = tmp / "arithmetic.c"
            path.write_text(chunks[0] + "".join("#if " + str(int(state)) + text for state, text
                                                in zip((shuffle, wide, wide), chunks[1:])))
            (tmp / "layout.h").write_text(q.layout.generate(32, chained=shuffle))
            lib = tmp / (name+".so")
            subprocess.run([q.CC, *flags, "-I", str(S), str(path), "-o", str(lib)], check=True)
            libs[name] = ct.CDLL(str(lib), mode=ct.RTLD_LOCAL)
            report["objects"][name] = {"arithmetic_sha256": q.sha(path), "library_sha256": q.sha(lib)}
            q.require(libs[name].verify_twiddles() == 1, name)
        rng = random.Random(203033)
        for fn, lo, hi in [("forward_ntt", -3328, 3328), ("qpn_inverse", -32768, 32767)]:
            for k in range(512):
                values = [rng.randint(lo, hi) for _ in range(256)]
                rows = []
                for lib in libs.values():
                    buf = q.v.Polynomial(*values)
                    f = getattr(lib, fn)
                    f.argtypes = [q.I16]
                    f.restype = ct.c_int if fn == "forward_ntt" else None
                    q.require(f(buf) in (None, 0), fn)
                    rows.append(bytes(buf))
                q.require(len(set(rows)) == 1, f"{fn} case {k}")
        report["cases_per_direction"] = 512
        report["forward"] = q.v.measure_kernels(libs)
        print(json.dumps(report, sort_keys=True))

if __name__ == "__main__":
    main()
