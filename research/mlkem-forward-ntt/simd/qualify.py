#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Qualify Q-Periapt's SIMD arithmetic with fixed controls and complete ML-KEM calls."""
import argparse
import ctypes as ct
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import platform
import random
import statistics
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
NTT = HERE.parent
COMP = NTT.parent / "mlkem-backend-comparison"
CC = "/usr/bin/cc"


def module(path):
    spec = importlib.util.spec_from_file_location(path.stem, path)
    obj = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(obj)
    return obj


v = module(NTT / "verify.py")
schedule = module(HERE / "schedule.py")
ring = module(HERE / "ring.py")
ranges = module(HERE / "ranges.py")
layout = module(HERE / "layout.py")
compare = module(COMP / "compare.py")
require = v.require
sha = compare.sha
I16 = ct.POINTER(ct.c_int16)
PROFILES = {"avx2": (16, "-mavx2"), "avx512bw": (32, "-mavx512bw"),
            "neon": (8, "-march=armv8-a")}


def admit(tmp, target):
    machine = platform.machine()
    if target == "neon":
        require((platform.system(), machine) in (("Linux", "aarch64"), ("Darwin", "arm64")),
                "native AArch64 required")
        return
    require(machine == "x86_64" and os.uname().sysname == "Linux", "native Linux x86-64 required")
    features = ["avx2"]
    if target == "avx512bw":
        features.extend(["avx512f", "avx512bw", "avx512vl", "avx512dq", "bmi2",
                         "popcnt", "ssse3", "sse4.1"])
    expression = " && ".join(f'__builtin_cpu_supports("{f}")' for f in features)
    probe = tmp / "probe"
    subprocess.run([CC, "-std=c99", "-O2", "-x", "c", "-", "-o", str(probe)],
                   input=f"int main(void) {{return ({expression}) ? 0 : 1;}}", text=True, check=True)
    require(subprocess.run([str(probe)], check=False).returncode == 0,
            f"CPU/OS support required for {features}")


def build(tmp, target, checked):
    lanes, isa = PROFILES[target]
    flags = list(v.FLAGS)
    if target == "neon":
        flags = [f for f in flags if f not in ("-msse2", "-march=x86-64")]
        if platform.system() == "Darwin":
            flags[flags.index("-shared")] = "-dynamiclib"
    if checked:
        flags.extend(["-fsanitize=undefined", "-fno-sanitize-recover=all"])
    headers = [tmp, HERE, NTT, COMP, v.SYS / "src", v.SYS / "vendor/mlkem-native",
               v.SYS / "vendor/mlkem-native/src"]
    include = [x for path in headers for x in ("-I", str(path))]
    base = (NTT / "fixture.c").read_text()
    source = tmp / "bridge.c"
    marker = '#define MLK_CONFIG_FILE "mlkem_config.h"'
    require(base.count(marker) == 1, "unexpected portable fixture")
    source.write_text(base.replace(marker, '#define MLK_CONFIG_FILE "simd_config.h"').replace(
        '#include "mlkem_bridge.c"', '#ifdef QPN_SSE_CONTROL\n#define QPN_TEST_FORWARD_NTT\n'
        '#endif\n#include "mlkem_bridge.c"'))
    header = tmp / "layout.h"
    header.write_text(layout.generate(lanes))
    arithmetic = tmp / "operators.o"
    instrumentation = ["-DQPN_CHECK_SCHEDULE"] if checked else []
    normalize = ["-DQPN_NORMALIZE"] if target == "neon" else []
    compile_flags = [f for f in flags if f not in ("-shared", "-dynamiclib")]
    subprocess.run([CC, *compile_flags, isa, *include, *instrumentation, *normalize, "-c", str(HERE / "arithmetic.c"),
                    "-o", str(arithmetic)], check=True)
    defs = ["-DQPN_TEST_COUNT_NTT"] if checked else []
    objects = []
    libs = {}
    if target == "avx512bw":
        # Compare against #246 on the same x1/x4 register schedule.
        registers = tmp / "registers.o"
        subprocess.run([CC, "-march=x86-64", "-mavx512f", "-mavx512vl", "-mavx512dq",
                        "-fPIC", "-Wa,--fatal-warnings", "-c", str(COMP / "keccak_registers.S"),
                        "-o", str(registers)], check=True)
        defs += ["-DQPN_COMPARE_RESEARCH_X1", "-DQPN_COMPARE_RESEARCH_X4",
                 "-DQPN_TEST_KECCAK_REGISTERS", "-DQPN_TEST_KECCAK_TRANSPOSE",
                 "-DQPN_TEST_KECCAK_INPLACE"]
        objects.append(str(registers))
        upstream, _, _ = compare.build_upstream(
            tmp, flags + ["-DQPN_TEST_KECCAK_REGISTERS"], full=True, scheduled=True, research_x1=True)
        libs["upstream-avx2-registers"] = upstream
    profiles = {"portable-arithmetic": [], target: ["-DQPN_SIMD", *normalize, str(arithmetic)],
                "wide-forward": ["-DQPN_SIMD", "-DQPN_FORWARD_ONLY", str(arithmetic)]}
    if target != "neon":
        profiles["sse2-forward"] = ["-DQPN_SSE_CONTROL", "-DQPN_TEST_MONTGOMERY_NTT",
                                    "-DQPN_TEST_THREE_LAYER_NTT"]
    else:
        profiles["neon-four"] = ["-DQPN_SIMD", str(arithmetic)]
        # Hold forward, inverse and Keccak fixed while varying the two keygen hooks.
        for label, switches in (("neon-previous", ["-DQPN_OLD_DOT", "-DQPN_OLD_CACHE"]),
                                ("neon-cache", ["-DQPN_OLD_DOT"]),
                                ("neon-dot", ["-DQPN_OLD_CACHE"])):
            obj = tmp / (label + ".o")
            subprocess.run([CC, *compile_flags, isa, *include, *switches,
                            "-c", str(HERE / "arithmetic.c"), "-o", str(obj)], check=True)
            profiles[label] = ["-DQPN_SIMD", str(obj)]
    for name, options in profiles.items():
        path = tmp / (name + ".so")
        subprocess.run([CC, *flags, *include, *defs, str(source), *options, *objects,
                        "-o", str(path)], check=True)
        libs[name] = ct.CDLL(str(path), mode=ct.RTLD_LOCAL)
    return libs, {"flags": flags, "operator_isa": isa, "instrumentation": instrumentation,
                  "normalization": normalize, "shared_defines": defs,
                  "layout_sha256": sha(header), "bridge_sha256": sha(source),
                  "library_sha256": {n: sha(Path(lib._name)) for n, lib in libs.items()}}


def check_arithmetic(lib):
    """Compare inverse and base products to direct field evaluation, without SIMD tables."""
    q = 3329
    roots = [pow(17, 2*v.bitreverse7(i)+1, q) for i in range(128)]
    # Coefficient j of each parity is 1/128 sum_i f_i * root_i^(-j).
    inverse = [[512 * pow(w, -j, q) % q for w in roots] for j in range(128)]
    rng = random.Random(16117)
    lib.qpn_inverse.argtypes = [I16]
    lib.qpn_cache.argtypes = [I16, I16]
    lib.qpn_dot.argtypes = [I16, I16, I16, I16, ct.c_uint]
    lib.qpn_inverse.restype = lib.qpn_cache.restype = lib.qpn_dot.restype = None
    extremes = [-32768, 32767]
    cases = [[0]*256, [-32768]*256, [32767]*256, extremes*128]
    cases.extend([int(i == j) for j in range(256)] for i in range(256))
    cases.extend([rng.randint(-32768, 32767) for _ in range(256)] for _ in range(32))
    for number, row in enumerate(cases):
        actual = v.Polynomial(*row)
        lib.qpn_inverse(actual)
        expected = [sum(x*y for x, y in zip(row[parity::2], weights)) % q
                    for weights in inverse for parity in (0, 1)]
        require(all(abs(x) <= 4992 for x in actual) and [x % q for x in actual] == expected,
                f"direct inverse {number}")
    tests = 0
    for rank in (2, 3, 4):
        size = 256*rank
        for number in range(36):
            if number < 4:
                left = [[4095], [4095], [0, 4095], [4095, 0]][number] * size
                right = [[-32768], [32767], extremes, extremes[::-1]][number] * size
                left, right = left[:size], right[:size]
            else:
                left = [rng.randrange(4096) for _ in range(size)]
                right = [rng.randint(-32768, 32767) for _ in range(size)]
            a, b = (ct.c_int16*size)(*left), (ct.c_int16*size)(*right)
            cache, out = (ct.c_int16*(size//2))(), v.Polynomial()
            for j in range(rank):
                lib.qpn_cache(ct.cast(ct.byref(cache, j*256), I16), ct.cast(ct.byref(b, j*512), I16))
            lib.qpn_dot(out, a, b, cache, rank)
            for i, root in enumerate(roots):
                indices = range(2*i, size, 256)
                require(all(abs(cache[j//2]) <= 2496 and (cache[j//2] - root*b[j+1]) % q == 0
                            for j in indices), f"rank {rank} cache {number}/{i}")
                even = sum(a[j]*b[j] + a[j+1]*b[j+1]*root for j in indices)
                odd = sum(a[j]*b[j+1] + a[j+1]*b[j] for j in indices)
                require((65536*out[2*i] - even) % q == (65536*out[2*i+1] - odd) % q == 0,
                        f"rank {rank} quadratic product {number}/{i}")
            tests += 1
    return {"direct_inverse": len(cases), "cached_rank_products": tests}


def check_normalization(lib):
    for f in (lib.qpn_canonical, lib.qpn_tomont):
        f.argtypes = [I16]
        f.restype = None
    for start in range(-32768, 32768, 256):
        values = range(start, start+256)
        canon, scaled = v.Polynomial(*values), v.Polynomial(*values)
        lib.qpn_canonical(canon)
        lib.qpn_tomont(scaled)
        require(list(canon) == [x % 3329 for x in values], f"canonical {start}")
        require(all(abs(t) <= 2496 and (t-x*65536) % 3329 == 0
                    for t, x in zip(scaled, values)), f"conversion {start}")
    return {"canonical": 65536, "to_montgomery": 65536}


def counters(lib):
    lib.qpn_calls.argtypes = [ct.c_uint]
    lib.qpn_calls.restype = ct.c_ulong
    return [lib.qpn_calls(i) for i in range(4)]


def expected_calls(rank, op):
    # Forward, inverse, cache, dot. Decapsulation includes the re-encryption.
    return {"keyGen": [2*rank, 0, rank, rank], "encap": [rank, rank+1, rank, rank+1],
            "decap": [2*rank, rank+2, 2*rank, rank+2]}[op]


def operations(libs, target, checked):
    report = {}
    calls = {}
    for rank, level in enumerate((512, 768, 1024), start=2):
        vectors = json.loads((v.VECTORS / f"acvp-ml-kem-{level}.json").read_bytes())
        for op in ("keyGen", "encap", "decap"):
            key = f"{level}-{op}"
            cases = vectors[op]
            require(len(cases) == (10 if op == "decap" else 25), key)
            if checked:
                before = counters(libs[target])
                control = counters(libs["wide-forward"])
                if target == "neon":
                    prev = [libs[target].qpn_calls(i) for i in (4, 5)]
            calls[key] = v.functions_and_inputs(list(libs.items()), level, op, cases)
            report[key] = {"acvp_cases": len(cases)}
            if checked:
                actual = [a-b for a, b in zip(counters(libs[target]), before)]
                require(actual == [n*len(cases) for n in expected_calls(rank, op)],
                        f"missing native operations {key} {actual}")
                require([a-b for a, b in zip(counters(libs["wide-forward"]), control)] ==
                        [actual[0], 0, 0, 0], f"forward-only control {key}")
                report[key]["native_totals"] = actual
                if target == "neon":
                    norm = [libs[target].qpn_calls(i)-prev[i-4] for i in (4, 5)]
                    # The public-key check in encapsulation reduces another k polynomials.
                    expected = {"keyGen": (2*rank, rank), "encap": (2*rank+1, 0),
                                "decap": (rank+2, 0)}[op]
                    require(norm == [n*len(cases) for n in expected], f"normalization {key}: {norm}")
                    report[key]["normalization_totals"] = norm
    return report, calls


def identity():
    parent = v.source_identity()
    files = {str(path.relative_to(v.ROOT)): sha(path)
             for folder in (HERE, COMP) for path in sorted(folder.iterdir())
             if path.suffix in (".c", ".h", ".S", ".py")}
    for level in (512, 768, 1024):
        path = v.VECTORS / f"acvp-ml-kem-{level}.json"
        files[str(path.relative_to(v.ROOT))] = sha(path)
    files["forward_and_vendor_manifest"] = parent["input_manifest_sha256"]
    return {"inputs": files, "manifest": hashlib.sha256(
        json.dumps(files, sort_keys=True).encode()).hexdigest()}


def ratios(samples, names, target):
    t = names.index(target)
    summary = {}
    for i, name in enumerate(names):
        if i == t:
            continue
        pairs = [row[i] / row[t] for row in samples]
        summary[name] = {"median_control_over_target": statistics.median(pairs),
                         "target_wins": sum(r > 1 for r in pairs)}
    return summary


def benchmark(libs, target, calls, seed):
    rng = random.Random(seed)
    result = {"unit": "ns/call", "backend_order": list(libs), "pairs": 31,
              "calls_per_batch": 512, "seed": seed, "operations": {}}
    kernels = {n: lib for n, lib in libs.items() if n in ("sse2-forward", target)}
    kernel = v.measure_kernels(kernels)
    kernel["ratios"] = ratios(kernel["batches_in_backend_order"], list(kernels), target)
    result["forward"] = kernel
    for key, group in calls.items():
        samples, orders = [], []
        for _ in range(result["pairs"]):
            order = list(range(len(group)))
            rng.shuffle(order)
            row = [0.0]*len(group)
            for i in order:
                f, cases = group[i]
                start = time.perf_counter_ns()
                for j in range(result["calls_per_batch"]):
                    if f(*cases[j % len(cases)]) != 0:
                        raise RuntimeError(f"timed {key} failed")
                row[i] = (time.perf_counter_ns() - start) / result["calls_per_batch"]
            orders.append(order)
            samples.append(row)
        result["operations"][key] = {"batches": samples, "orders": orders,
                                     "ratios": ratios(samples, list(libs), target)}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", choices=PROFILES, required=True)
    parser.add_argument("--seed", type=int, default=203030)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--ubsan", action="store_true")
    mode.add_argument("--benchmark", action="store_true")
    args = parser.parse_args()
    target = args.target
    if platform.system() == "Darwin":
        cpu = None
        model = subprocess.check_output(["/usr/sbin/sysctl", "-n", "machdep.cpu.brand_string"],
                                        text=True).strip()
    else:
        cpu = min(os.sched_getaffinity(0))
        os.sched_setaffinity(0, {cpu})
        model = next((line.split(":", 1)[1].strip()
                      for line in Path("/proc/cpuinfo").read_text().splitlines()
                      if line.startswith("model name")), platform.machine())
    report = {"identity": identity(), "target": target, "ubsan": args.ubsan,
              "compiler": subprocess.check_output([CC, "--version"], text=True).splitlines()[0],
              "cpu": cpu, "system": platform.system(), "arch": platform.machine(),
              "python": platform.python_version(),
              "cpu_model": model}
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        admit(tmp, target)
        libs, report["build"] = build(tmp, target, args.ubsan)
        lib = libs[target]
        if target == "neon" and args.ubsan:
            lib.qpn_check_narrow.argtypes = []
            lib.qpn_check_narrow.restype = ct.c_uint
            report["neon_narrow_checks"] = lib.qpn_check_narrow()
            require(report["neon_narrow_checks"] == 4*65536, "NEON low-word reduction")
        report["forward_polynomials"] = v.check_ntt(lib, montgomery=True)
        report["signed_lane_checks"] = 129 * 65536
        report["operators"] = check_arithmetic(lib)
        report["ring_cases"] = ring.verify(lib)
        if target == "neon":
            report["normalization"] = check_normalization(lib)
        if args.ubsan:
            report["public_schedule"] = schedule.verify(lib, PROFILES[target][0])
        if target == "neon":
            report["arm_controls"] = {n: check_arithmetic(obj) for n, obj in libs.items()
                                      if n.startswith("neon-")}
        report["bounds"] = {target: ranges.verify(lib, "montgomery")}
        if target == "avx2" and args.ubsan:
            report["bounds"]["sse2-forward"] = ranges.verify(libs["sse2-forward"], "montgomery")
            shoup = v.build(tmp, CC, "three-layer", report["build"]["flags"])
            report["bounds"]["sse2-shoup"] = ranges.verify(shoup, "shoup")
        report["complete"], calls = operations(libs, target, args.ubsan)
        if args.benchmark:
            report["timing"] = benchmark(libs, target, calls, args.seed)
        require(report["identity"] == identity(), "input drift during qualification")
        print(json.dumps(report, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
