#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Evaluate public matrix sampling on the existing matched chained ML-KEM controls."""
import argparse
import ctypes as ct
import importlib.util
import json
import os
from pathlib import Path
import random
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("compare_aux", HERE / "compare_aux.py")
aux = importlib.util.module_from_spec(spec)
spec.loader.exec_module(aux)
q = aux.q
TARGET = "matched-vbmi"
CONTROL = "matched-chained"


def admit(tmp):
    q.admit(tmp, "avx512bw")
    probe = tmp / "admit-vbmi"
    features = ["avx512vbmi", "avx512vbmi2", "bmi2", "popcnt"]
    expression = " && ".join(f'__builtin_cpu_supports("{f}")' for f in features)
    subprocess.run([q.CC, "-std=c99", "-O2", "-x", "c", "-", "-o", str(probe)],
                   input=f"int main(void) {{return ({expression}) ? 0 : 1;}}", text=True, check=True)
    q.require(subprocess.run([str(probe)], check=False).returncode == 0,
              f"CPU/OS support required for {features}")


def build(tmp, data):
    # Reuse the exact linked objects of matched-chained, including its codec.
    flags = data["flags"]
    source = tmp / "matched.c"
    q.require(q.sha(source) == data["matched_fixture_sha256"], "different matched fixture")
    include = [HERE, q.HERE, q.NTT, q.COMP, q.v.SYS / "src", q.v.SYS / "vendor/mlkem-native",
               q.v.SYS / "vendor/mlkem-native/src"]
    obj = tmp / "sample.o"
    isa = ["-mavx512bw", "-mavx512vbmi", "-mavx512vbmi2", "-mbmi2", "-mpopcnt"]
    subprocess.run([q.CC, *(f for f in flags if f != "-shared"), *isa, *data["shared_defines"],
                    "-c", str(HERE / "public_sampler.c"), "-o", str(obj)], check=True)
    path = tmp / (TARGET + ".so")
    objects = ["codec.o", "chained.o", "registers.o", "upstream-arithmetic.o"]
    subprocess.run([q.CC, *flags, *data["shared_defines"], "-DQPN_TEST_UPSTREAM_AVX2",
                    *(f"-I{p}" for p in include), "-DQPN_CODEC12", "-DQPN_VBMI_SAMPLE",
                    str(tmp / "codec.o"), str(source), *(str(tmp / p) for p in objects[1:]),
                    str(obj), "-o", str(path)], check=True)
    data["sampler_flags"] = isa
    data["common_objects"] = {p: q.sha(tmp / p) for p in objects}
    data["library_sha256"][TARGET] = q.sha(path)
    return ct.CDLL(str(path), mode=ct.RTLD_LOCAL)


def check_sample(lib):
    sample = lib.qpn_sample_public
    sample.argtypes = [q.I16, ct.POINTER(ct.c_uint8), ct.c_uint]
    sample.restype = ct.c_uint
    cases = 0

    def run(raw):
        nonlocal cases
        values = []
        for a, b, c in zip(raw[::3], raw[1::3], raw[2::3]):
            values.extend((a + 256*(b % 16), b // 16 + 16*c))
        expected = [x for x in values if x < 3329][:256]
        buf = (ct.c_uint8 * (len(raw)+2)).from_buffer_copy(b"\xad" + raw + b"\xad")
        output = (ct.c_int16 * 258)(*([-1947]*258))
        count = sample(ct.cast(ct.byref(output, 2), q.I16),
                       ct.cast(ct.byref(buf, 1), ct.POINTER(ct.c_uint8)), len(raw))
        q.require(count == len(expected) and list(output) ==
                  [-1947] + expected + [-1947]*(257-count), f"public sample {cases}")
        q.require(bytes(buf) == b"\xad" + raw + b"\xad", "public input changed")
        cases += 1

    def encoded(values):
        return b"".join((a + 4096*b).to_bytes(3, "little") for a,b in zip(values[::2], values[1::2]))

    rng = random.Random(3329)
    for n in range(0, 4097, 12):
        run(bytes(n))
        run(bytes([255])*n)
        run(rng.randbytes(n))
    # Every 12-bit value in each of 32 positions, including 3328 and 3329.
    for i in range(4096):
        run(encoded([(i + 173*j) % 4096 for j in range(32)]))
    # Capacity near each boundary, including an empty and a completely full tail.
    for accepted in range(257):
        run(encoded([3328]*accepted + [3329]*(256-accepted) + list(range(80))))
    return cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seed", type=int, default=203030)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--ubsan", action="store_true")
    mode.add_argument("--benchmark", action="store_true")
    args = parser.parse_args()
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    report = {"cpu": cpu, "ubsan": args.ubsan, "identity": q.identity(),
              "target": TARGET, "control": CONTROL, "matched_inputs": aux.identity(),
              "compiler": subprocess.check_output([q.CC, "--version"], text=True).splitlines()[0],
              "cpu_model": next(line.split(":", 1)[1].strip()
                                for line in Path("/proc/cpuinfo").read_text().splitlines()
                                if line.startswith("model name"))}
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        admit(tmp)
        libs, data = q.build(tmp, "avx512bw", args.ubsan)
        libs["matched"] = aux.build(tmp, data, False)
        libs["matched-codec"] = aux.build(tmp, data, True)
        libs[CONTROL] = aux.build(tmp, data, True, chained=True)
        lib = libs[TARGET] = build(tmp, data)
        report["build"] = data
        report["sampler_cases"] = check_sample(lib)
        if args.ubsan:
            lib.qpn_sample_calls.argtypes = []
            lib.qpn_sample_calls.restype = ct.c_ulong
            count = lib.qpn_sample_calls()
            q.require(count == report["sampler_cases"], "missing public sample hook")
        report["complete"], calls = q.operations(libs, TARGET, args.ubsan)
        if args.ubsan:
            observed = lib.qpn_sample_calls() - count
            q.require(observed == sum(k*k*60 for k in (2,3,4)), "wrong matrix call count")
            report["acvp_sampler_calls"] = observed
        if args.benchmark:
            report["timing"] = q.benchmark(libs, TARGET, calls, args.seed)
        q.require(q.identity() == report["identity"] and aux.identity() == report["matched_inputs"],
                  "input drift during sampler comparison")
        print(json.dumps(report, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
