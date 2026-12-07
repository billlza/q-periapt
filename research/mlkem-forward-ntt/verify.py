#!/usr/bin/env python3
"""Compare the opt-in NTT with independently evaluated polynomials and FIPS 203 vectors."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import re
import statistics
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SYS = ROOT / "crates/q-periapt-mlkem-native-sys"
VECTORS = ROOT / "crates/q-periapt-backends/vectors"
Q = 3329
FLAGS = ["-std=c99", "-O3", "-march=x86-64", "-msse2", "-fPIC", "-shared",
         "-pedantic-errors", "-Wall", "-Wextra", "-Werror", "-Wconversion",
         "-Wsign-conversion", "-Wshadow", "-Wmissing-prototypes", "-Wstrict-prototypes"]
Byte = ctypes.c_ubyte
Polynomial = ctypes.c_int16 * 256


def require(condition, description):
    if not condition:
        raise RuntimeError(description)


def system_compiler(name):
    if name in ("cc", "/usr/bin/cc"):
        return "/usr/bin/cc"
    if name in ("gcc", "/usr/bin/gcc"):
        return "/usr/bin/gcc"
    if name in ("clang", "/usr/bin/clang"):
        return "/usr/bin/clang"
    return None


def build(directory, compiler, name, flags):
    path = directory / (name + ".so")
    cmd = [compiler, *flags]
    for include in [HERE, SYS / "src", SYS / "vendor/mlkem-native",
                    SYS / "vendor/mlkem-native/src"]:
        cmd.extend(["-I", str(include)])
    if name in ("candidate", "three-layer"):
        cmd.append("-DQPN_TEST_FORWARD_NTT")
        if name == "three-layer":
            cmd.append("-DQPN_TEST_THREE_LAYER_NTT")
        if "-fsanitize=undefined" in flags:
            cmd.append("-DQPN_TEST_COUNT_NTT")
    elif name == "upstream-avx2":
        asm = directory / "upstream-avx2.o"
        subprocess.run([compiler, "-march=x86-64", "-mavx2", "-fPIC",
                        "-I", str(SYS / "src"), "-I", str(SYS / "vendor/mlkem-native"),
                        "-c", str(SYS / "src/mlkem_bridge_x86_64_asm.S"), "-o", str(asm)],
                       check=True)
        cmd.extend(["-DQPN_TEST_UPSTREAM_AVX2", str(asm)])
    subprocess.run([*cmd, str(HERE / "fixture.c"), "-o", str(path)], check=True)
    library = ctypes.CDLL(str(path), mode=ctypes.RTLD_LOCAL)
    if name == "upstream-avx2":
        require(library.fixture_cpu_supports_avx2(), "upstream AVX2 backend requires CPU and OS support")
    return library


def bitreverse7(value):
    return int(f"{value:07b}"[::-1], 2)


def check_ntt(candidate):
    roots = [pow(17, bitreverse7(i), Q) for i in range(128)]
    roots = [z - Q if z > Q // 2 else z for z in roots]
    scales = [(65536 * z + Q // 2) // Q for z in roots]
    header = (HERE / "twiddles.h").read_text()
    for name, expected in [("roots", roots), ("scales", scales)]:
        found = re.search(rf"qpn_ntt_{name}\[128\]\s*=\s*\{{([^}}]+)\}}", header)
        require(found and list(map(int, re.findall(r"-?\d+", found[1]))) == expected,
                f"twiddle table {name}")
    require(candidate.verify_twiddles() == 1, "exhaustive signed twiddle products")
    # FIPS 203 polynomial representation in the 128 quadratic factors.
    powers = [[pow(17, (2 * bitreverse7(i) + 1) * j, Q) for j in range(128)]
              for i in range(128)]
    function = candidate.forward_ntt
    function.argtypes = [ctypes.POINTER(ctypes.c_int16)]
    function.restype = ctypes.c_int
    cases = [[0] * 256, [Q - 1] * 256, [1 - Q] * 256, [Q - 1, 1 - Q] * 128]
    for index in range(256):
        basis = [0] * 256
        basis[index] = 1
        cases.append(basis)
    rng = random.Random(203)
    cases.extend([rng.randrange(1-Q, Q) for _ in range(256)] for _ in range(64))
    for index, case in enumerate(cases):
        actual = Polynomial(*case)
        require(function(actual) == 0, f"NTT error in case {index}")
        expected = [sum(a*b for a, b in zip(case[parity::2], row)) % Q
                    for row in powers for parity in (0, 1)]
        require(all(abs(x) < 8 * Q for x in actual), f"NTT coefficient bound {index}")
        require([x % Q for x in actual] == expected, f"NTT polynomial {index}")
    return len(cases)


def buffer(encoded):
    raw = bytes.fromhex(encoded)
    return (Byte * len(raw)).from_buffer_copy(raw)


def inputs_and_outputs(operation, row):
    if operation == "keyGen":
        inputs, expected = [row["d"] + row["z"]], [row["ek"], row["dk"]]
    elif operation == "encap":
        inputs, expected = [row["ek"], row["m"]], [row["c"], row["k"]]
    else:
        inputs, expected = [row["c"], row["dk"]], [row["k"]]
    outputs = [(Byte * (len(value) // 2))() for value in expected]
    return outputs + [buffer(value) for value in inputs], outputs, list(map(bytes.fromhex, expected))


def functions_and_inputs(implementations, level, operation, vectors):
    symbols = {"keyGen": "generate", "encap": "encapsulate", "decap": "decapsulate"}
    calls = []
    for name, lib in implementations:
        function = getattr(lib, f"{symbols[operation]}_{level}")
        cases = []
        for index, vector in enumerate(vectors):
            args, outputs, expected = inputs_and_outputs(operation, vector)
            function.argtypes = [ctypes.POINTER(Byte)] * len(args)
            function.restype = ctypes.c_int
            require(function(*args) == 0 and list(map(bytes, outputs)) == expected,
                    f"{name} ML-KEM-{level} {operation} vector {index}")
            cases.append(args)
        calls.append((function, cases))
    return calls


def measure(names, calls, pairs, repeat, seed):
    rng = random.Random(seed)
    samples = []
    for _ in range(pairs):
        order = list(range(len(calls)))
        rng.shuffle(order)
        pair = [0.] * len(calls)
        for index in order:
            function, cases = calls[index]
            start = time.perf_counter_ns()
            for n in range(repeat):
                if function(*cases[n % len(cases)]) != 0:
                    raise RuntimeError("benchmark operation failed")
            pair[index] = (time.perf_counter_ns() - start) / repeat
        samples.append(pair)
    summary = {"unit": "ns/call", "batches_in_backend_order": samples,
               "median_portable_over_candidate": statistics.median(x[0]/x[1] for x in samples)}
    if "upstream-avx2" in names:
        avx2 = names.index("upstream-avx2")
        summary["median_avx2_over_candidate"] = statistics.median(x[avx2]/x[1] for x in samples)
    if "three-layer" in names:
        fused = names.index("three-layer")
        summary["median_two_over_three_layer"] = statistics.median(x[1]/x[fused] for x in samples)
        summary["three_layer_wins_over_two"] = sum(x[fused] < x[1] for x in samples)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    run_mode = parser.add_mutually_exclusive_group()
    run_mode.add_argument("--benchmark", action="store_true")
    run_mode.add_argument("--ubsan", action="store_true", help="compile with undefined-behavior checks")
    parser.add_argument("--avx2", action="store_true", help="also exercise the upstream Linux AVX2 profile")
    parser.add_argument("--three-layer", action="store_true", help="also fuse the width-eight butterfly into each tile")
    parser.add_argument("--compiler", default=os.environ.get("CC", "cc"),
                        metavar="{cc,gcc,clang}")
    args = parser.parse_args()
    compiler = system_compiler(args.compiler)
    if compiler is None:
        parser.error("argument --compiler: choose a system compiler: cc, gcc or clang")
    require(platform.system() == "Linux" and platform.machine() == "x86_64", "Linux x86-64 required")
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        names = ["portable", "candidate"] + (["upstream-avx2"] if args.avx2 else [])
        if args.three_layer:
            names.append("three-layer")
        flags = FLAGS + (["-fsanitize=undefined", "-fno-sanitize-recover=all"] if args.ubsan else [])
        implementations = [(name, build(directory, compiler, name, flags)) for name in names]
        cpu = next((line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                    if line.startswith("model name")), "unknown")
        report = {"polynomial_cases": check_ntt(implementations[1][1]), "acvp_cases_per_backend": 0,
                  "backend_order": names, "reported_cpu": cpu,
                  "compiler": subprocess.check_output([compiler, "--version"], text=True).splitlines()[0],
                  "exhaustive_twiddle_products": 127 * 65536, "flags": flags, "machine": platform.machine(), "vector_sha256": {}}
        kernels = {name: lib for name, lib in implementations if name in ("candidate", "three-layer")}
        if args.three_layer:
            report["three_layer_polynomial_cases"] = check_ntt(kernels["three-layer"])
        counters = {}
        if args.ubsan:
            for name, library in kernels.items():
                counter = library.observed_ntt_calls
                counter.restype = ctypes.c_ulong
                counters[name] = counter
        if args.benchmark:
            report["benchmark"] = {"pairs": 31, "calls_per_batch": 64, "operations": {}}
        for level in [512, 768, 1024]:
            path = VECTORS / f"acvp-ml-kem-{level}.json"
            raw = path.read_bytes()
            report["vector_sha256"][str(level)] = hashlib.sha256(raw).hexdigest()
            vectors = json.loads(raw)
            for n, operation in enumerate(["keyGen", "encap", "decap"]):
                cases = vectors[operation]
                require(len(cases) == (10 if operation == "decap" else 25), "unexpected vector count")
                before = {name: counter() for name, counter in counters.items()}
                calls = functions_and_inputs(implementations, level, operation, cases)
                for name, counter in counters.items():
                    count = counter() - before[name]
                    require(count >= len(cases), f"missing integrated NTT calls in {name} {level}-{operation}")
                    key = "integrated_ntt_calls" if name == "candidate" else "three_layer_integrated_ntt_calls"
                    report.setdefault(key, {})[f"{level}-{operation}"] = count
                report["acvp_cases_per_backend"] += len(cases)
                if args.benchmark:
                    report["benchmark"]["operations"][f"{level}-{operation}"] = measure(
                        names, calls, 31, 64, level + n)
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
