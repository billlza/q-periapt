#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Compare the same four operators with the existing x86 sampling and codec routines."""
import argparse
import ctypes as ct
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
SIMD = HERE.parent
spec = importlib.util.spec_from_file_location("qualify", SIMD / "qualify.py")
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)


def build(tmp, metadata, codec):
    flags = metadata["flags"]
    name = "matched-codec" if codec else "matched"
    source = tmp / "matched.c"
    base = (q.NTT / "fixture.c").read_text()
    source.write_text(base.replace('"mlkem_config.h"', '"matched_config.h"'))
    include = [HERE, SIMD, q.NTT, q.COMP, q.v.SYS / "src", q.v.SYS / "vendor/mlkem-native",
               q.v.SYS / "vendor/mlkem-native/src"]
    path = tmp / (name + ".so")
    extra = []
    if codec:
        obj = tmp / "codec.o"
        subprocess.run([q.CC, *flags, "-mavx512bw", "-c", str(HERE / "codec.c"),
                        "-o", str(obj)], check=True)
        extra = ["-DQPN_CODEC12", str(obj)]
    subprocess.run([q.CC, *flags, *metadata["shared_defines"], "-DQPN_TEST_UPSTREAM_AVX2",
                    *(f"-I{p}" for p in include), *extra, str(source), str(tmp / "operators.o"),
                    str(tmp / "registers.o"), str(tmp / "upstream-arithmetic.o"),
                    "-o", str(path)], check=True)
    metadata["matched_fixture_sha256"] = q.sha(source)
    metadata["library_sha256"][name] = q.sha(path)
    return ct.CDLL(str(path), mode=ct.RTLD_LOCAL)


def check_codec(lib):
    lib.qpn_encode12.argtypes = [ct.POINTER(ct.c_uint8), q.I16]
    lib.qpn_decode12.argtypes = [q.I16, ct.POINTER(ct.c_uint8)]
    lib.qpn_encode12.restype = lib.qpn_decode12.restype = None
    for i in range(4096):
        # Each position sees all 4096 values. Distinct slopes mix neighbouring nibbles.
        row = [(i*(2*j+1) + j*347) % 4096 for j in range(256)]
        expected = b"".join((a + 4096*b).to_bytes(3, "little") for a, b in zip(row[::2], row[1::2]))
        buf = (ct.c_uint8*386)()
        buf[0] = buf[-1] = 173
        offset = ct.cast(ct.byref(buf, 1), ct.POINTER(ct.c_uint8))
        lib.qpn_encode12(offset, q.v.Polynomial(*row))
        q.require(bytes(buf) == b"\xad" + expected + b"\xad", f"encode {i}")
        out = q.v.Polynomial()
        lib.qpn_decode12(out, offset)
        q.require(list(out) == row, f"decode {i}")
    return 4096


def identity():
    return {p.name: q.sha(p) for p in HERE.iterdir() if p.suffix in (".c", ".h", ".py")}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=203030)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--ubsan", action="store_true")
    group.add_argument("--benchmark", action="store_true")
    args = parser.parse_args()
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    report = {"cpu": cpu, "ubsan": args.ubsan, "identity": q.identity(),
              "target": "matched-codec", "matched_inputs": identity(),
              "compiler": subprocess.check_output([q.CC, "--version"], text=True).splitlines()[0],
              "cpu_model": next(line.split(":", 1)[1].strip()
                                for line in Path("/proc/cpuinfo").read_text().splitlines()
                                if line.startswith("model name"))}
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        q.admit(tmp, "avx512bw")
        libs, data = q.build(tmp, "avx512bw", args.ubsan)
        libs["matched"] = build(tmp, data, False)
        libs["matched-codec"] = build(tmp, data, True)
        report["codec_cases"] = check_codec(libs["matched-codec"])
        report["build"] = data
        report["complete"], calls = q.operations(libs, "matched-codec", args.ubsan)
        if args.benchmark:
            report["timing"] = q.benchmark(libs, "matched-codec", calls, args.seed)
        q.require(q.identity() == report["identity"] and identity() == report["matched_inputs"],
                  "matched comparison input drift")
        print(json.dumps(report, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
