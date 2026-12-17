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
BUILD_DEFINES = {}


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
    if name in ("keccak-sse2", "combined-sse2"):
        cmd.append("-DQPN_TEST_KECCAK_SSE2")
    if name in ("keccak-avx512", "combined-avx512", "upstream-arith-keccak-avx512"):
        cmd.append("-DQPN_TEST_KECCAK_AVX512")
    if name in ("candidate", "three-layer", "montgomery", "combined-sse2", "combined-avx512"):
        cmd.append("-DQPN_TEST_FORWARD_NTT")
        if name in ("three-layer", "montgomery", "combined-sse2", "combined-avx512"):
            cmd.append("-DQPN_TEST_THREE_LAYER_NTT")
        if name in ("montgomery", "combined-sse2", "combined-avx512"):
            cmd.append("-DQPN_TEST_MONTGOMERY_NTT")
    elif name in ("upstream-avx2", "upstream-arith-keccak-avx512"):
        asm = directory / "upstream-avx2.o"
        subprocess.run([compiler, "-march=x86-64", "-mavx2", "-fPIC",
                        "-I", str(SYS / "src"), "-I", str(SYS / "vendor/mlkem-native"),
                        "-c", str(SYS / "src/mlkem_bridge_x86_64_asm.S"), "-o", str(asm)],
                       check=True)
        cmd.extend(["-DQPN_TEST_UPSTREAM_AVX2", str(asm)])
    if "-fsanitize=undefined" in flags:
        cmd.append("-DQPN_TEST_COUNT_NTT")
    BUILD_DEFINES[name] = [flag for flag in cmd if flag.startswith("-D")]
    subprocess.run([*cmd, str(HERE / "fixture.c"), "-o", str(path)], check=True)
    library = ctypes.CDLL(str(path), mode=ctypes.RTLD_LOCAL)
    if name in ("upstream-avx2", "upstream-arith-keccak-avx512"):
        require(library.fixture_cpu_supports_avx2(), "upstream AVX2 backend requires CPU and OS support")
    if name in ("keccak-avx512", "combined-avx512", "upstream-arith-keccak-avx512"):
        require(library.fixture_cpu_supports_avx512(), "AVX-512 research backend requires CPU and OS support")
    return library


def source_identity():
    paths = [p for p in HERE.iterdir() if p.suffix in (".c", ".h", ".py")]
    paths += [p for p in (SYS / "src").iterdir() if p.suffix in (".c", ".h", ".S")]
    paths += [p for p in (SYS / "vendor/mlkem-native").rglob("*")
              if p.is_file() and p.suffix in (".c", ".h", ".S", ".inc")]
    hashes = {str(p.relative_to(ROOT)): hashlib.sha256(p.read_bytes()).hexdigest()
              for p in sorted(paths)}
    encoded = "".join(f"{path}\0{digest}\n" for path, digest in hashes.items()).encode()
    return {"base_commit": subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip(),
            "input_sha256": hashes, "input_manifest_sha256": hashlib.sha256(encoded).hexdigest()}


def bitreverse7(value):
    return int(f"{value:07b}"[::-1], 2)


def check_ntt(candidate, *, montgomery=False):
    roots = [pow(17, bitreverse7(i), Q) for i in range(128)]
    roots = [z - Q if z > Q // 2 else z for z in roots]
    scales = [(65536 * z + Q // 2) // Q for z in roots]
    header = (HERE / "twiddles.h").read_text()
    for name, expected in [("roots", roots), ("scales", scales)]:
        found = re.search(rf"qpn_ntt_{name}\[128\]\s*=\s*\{{([^}}]+)\}}", header)
        require(found and list(map(int, re.findall(r"-?\d+", found[1]))) == expected,
                f"twiddle table {name}")
    if montgomery:
        header = (HERE / "montgomery_twiddles.h").read_text()
        mont_roots = [(z * 65536 + Q // 2) % Q - Q // 2 for z in roots]
        factors = [(z * pow(Q, -1, 65536) + 32768) % 65536 - 32768 for z in mont_roots]
        for name, expected in [("roots", mont_roots), ("factors", factors)]:
            found = re.search(rf"qpn_ntt_montgomery_{name}\[128\]\s*=\s*\{{([^}}]+)\}}", header)
            require(found and list(map(int, re.findall(r"-?\d+", found[1]))) == expected,
                    f"Montgomery twiddle table {name}")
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


def check_keccak(candidate, *, avx512=False):
    """Evaluate FIPS 202 rounds with scalar integers, independent of SSE2 layout."""
    mask = (1 << 64) - 1
    rotations = [0] * 25
    x, y = 1, 0
    for t in range(24):
        rotations[x + 5*y] = ((t+1)*(t+2)//2) % 64
        x, y = y, (2*x+3*y) % 5
    lfsr, constants = 1, []
    for _ in range(24):
        constant = 0
        for j in range(7):
            if lfsr & 1:
                constant ^= 1 << ((1 << j) - 1)
            lfsr = ((lfsr << 1) ^ (0x71 if lfsr & 0x80 else 0)) & 255
        constants.append(constant)
    header = (HERE / ("keccak_avx512.h" if avx512 else "keccak_sse2.h")).read_text()
    found = re.search(r"qpn_keccak_round_constants\[24\]\s*=\s*\{([^}]+)\}", header)
    require(found and [int(x, 16) for x in re.findall(r"0x([0-9a-f]+)", found[1])] == constants,
            "Keccak round constants from LFSR")

    def rotate(value, count):
        return ((value << count) | (value >> ((64-count) % 64))) & mask

    def reference(state):
        state = list(state)
        for constant in constants:
            columns = [state[x] ^ state[x+5] ^ state[x+10] ^ state[x+15] ^ state[x+20]
                       for x in range(5)]
            delta = [columns[(x-1) % 5] ^ rotate(columns[(x+1) % 5], 1) for x in range(5)]
            moved = [0] * 25
            for y in range(5):
                for x in range(5):
                    moved[y + 5*((2*x+3*y) % 5)] = rotate(state[x+5*y] ^ delta[x], rotations[x+5*y])
            state = [moved[x+5*y] ^ ((~moved[(x+1) % 5+5*y]) & moved[(x+2) % 5+5*y])
                     for y in range(5) for x in range(5)]
            state[0] ^= constant
        return state

    function = candidate.keccak_x4
    function.argtypes = [ctypes.POINTER(ctypes.c_uint64)]
    function.restype = ctypes.c_int
    states = [[0] * 100, [mask] * 100]
    for bit in range(1600):
        state = [0] * 100
        for lane in range(4):
            position = (bit + 37*lane) % 1600
            state[25*lane + position//64] = 1 << (position % 64)
        states.append(state)
    rng = random.Random(202030)
    states.extend([rng.getrandbits(64) for _ in range(100)] for _ in range(32))
    for index, state in enumerate(states):
        actual = (ctypes.c_uint64 * 100)(*state)
        require(function(actual) == 0, f"Keccak return {index}")
        expected = [word for lane in range(4) for word in reference(state[25*lane:25*(lane+1)])]
        require(list(actual) == expected, f"Keccak four-state permutation {index}")
    return len(states)


def check_shake(library):
    """Exercise unchanged absorption, domain separation, tails, and state release."""
    count = 0
    for strength, lengths in [(128, [0, 168, 336, 504]), (256, [0, 1, 135, 136, 137, 272, 273])]:
        function = getattr(library, f"shake{strength}_four")
        function.argtypes = ([ctypes.POINTER(Byte)] * 4 + [ctypes.c_size_t] +
                             [ctypes.POINTER(Byte)] * 4 + [ctypes.c_size_t])
        function.restype = ctypes.c_int
        reference = getattr(hashlib, f"shake_{strength}")
        for inlen in [0, 1, 135, 136, 137, 167, 168, 169, 271, 272, 273, 335, 336, 337]:
            inputs = [bytes((i*29 + lane*71) % 256 for i in range(inlen)) for lane in range(4)]
            buffers = [(Byte * max(1, inlen))(*value) for value in inputs]
            for outlen in lengths:
                outputs = [(Byte * max(1, outlen))() for _ in range(4)]
                require(function(*outputs, outlen, *buffers, inlen) == 0, "SHAKE return/state release")
                require([bytes(x)[:outlen] for x in outputs] == [reference(x).digest(outlen) for x in inputs],
                        f"SHAKE{strength} input={inlen} output={outlen}")
                count += 1
    return count


def measure_kernels(kernels):
    """One Python call per native batch; each NTT receives the same valid input."""
    names = list(kernels)
    calls = []
    original = Polynomial(*(((i * 71) % (2 * Q - 1)) + 1 - Q for i in range(256)))
    count = 4096
    for library in kernels.values():
        function = library.forward_ntt_batch
        function.argtypes = [ctypes.POINTER(ctypes.c_int16),
                             ctypes.POINTER(ctypes.c_int16), ctypes.c_uint]
        function.restype = ctypes.c_int
        output = Polynomial()
        require(function(output, original, count) == 0, "native NTT warmup")
        calls.append((function, output))
    rng = random.Random(203030)
    batches = []
    for _ in range(31):
        order = list(range(len(names)))
        rng.shuffle(order)
        sample = [0.] * len(names)
        for index in order:
            function, output = calls[index]
            start = time.perf_counter_ns()
            require(function(output, original, count) == 0, "native NTT batch")
            sample[index] = (time.perf_counter_ns() - start) / count
        batches.append(sample)
    report = {"backend_order": names, "unit": "ns/NTT including 512-byte input copy",
              "pairs": 31, "calls_per_batch": count, "batches_in_backend_order": batches}
    if "montgomery" in names:
        source, target = names.index("three-layer"), names.index("montgomery")
        report["median_three_layer_over_montgomery"] = statistics.median(
            x[source] / x[target] for x in batches)
        report["montgomery_wins_over_three_layer"] = sum(x[target] < x[source] for x in batches)
    return report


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
    if "montgomery" in names:
        target, source = names.index("montgomery"), names.index("three-layer")
        summary["median_three_layer_over_montgomery"] = statistics.median(x[source]/x[target] for x in samples)
        summary["median_portable_over_montgomery"] = statistics.median(x[0]/x[target] for x in samples)
        summary["montgomery_wins_over_three_layer"] = sum(x[target] < x[source] for x in samples)
    if "combined-sse2" in names:
        combined, mont, keccak = (names.index(x) for x in ("combined-sse2", "montgomery", "keccak-sse2"))
        for label, base in [("portable", 0), ("shoup", 1), ("montgomery", mont), ("keccak", keccak)]:
            summary[f"median_{label}_over_combined"] = statistics.median(x[base]/x[combined] for x in samples)
        summary["combined_wins_over_portable"] = sum(x[combined] < x[0] for x in samples)
    if "combined-avx512" in names:
        target = names.index("combined-avx512")
        for base in ("portable", "candidate", "upstream-avx2", "montgomery", "combined-sse2", "keccak-avx512"):
            if base in names:
                index = names.index(base)
                summary[f"median_{base.replace('-', '_')}_over_combined_avx512"] = statistics.median(x[index]/x[target] for x in samples)
        summary["combined_avx512_wins_over_portable"] = sum(x[target] < x[0] for x in samples)
    if "upstream-arith-keccak-avx512" in names:
        target = names.index("upstream-arith-keccak-avx512")
        for base in ("portable", "upstream-avx2", "combined-avx512"):
            index = names.index(base)
            summary[f"median_{base.replace('-', '_')}_over_upstream_arith_keccak_avx512"] = statistics.median(x[index]/x[target] for x in samples)
        source = names.index("upstream-avx2")
        summary["upstream_arith_keccak_avx512_wins_over_upstream_avx2"] = sum(x[target] < x[source] for x in samples)
    return summary


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    run_mode = parser.add_mutually_exclusive_group()
    run_mode.add_argument("--benchmark", action="store_true")
    run_mode.add_argument("--ubsan", action="store_true", help="compile with undefined-behavior checks")
    parser.add_argument("--avx2", action="store_true", help="also exercise the upstream Linux AVX2 profile")
    parser.add_argument("--three-layer", action="store_true", help="also fuse the width-eight butterfly into each tile")
    parser.add_argument("--montgomery", action="store_true", help="compare three-layer Shoup and lazy Montgomery kernels")
    parser.add_argument("--keccak", action="store_true", help="also compare two-state SSE2 Keccak alone and with Montgomery NTT")
    parser.add_argument("--avx512", action="store_true", help="also compare four-state AVX-512F/VL Keccak on a supporting CPU")
    parser.add_argument("--calls-per-batch", type=int, default=64, help="complete KEM calls per timed backend batch")
    parser.add_argument("--compiler", default=os.environ.get("CC", "cc"),
                        metavar="{cc,gcc,clang}")
    args = parser.parse_args()
    require(args.calls_per_batch > 0, "positive calls per batch required")
    compiler = system_compiler(args.compiler)
    if compiler is None:
        parser.error("argument --compiler: choose a system compiler: cc, gcc or clang")
    require(platform.system() == "Linux" and platform.machine() == "x86_64", "Linux x86-64 required")
    identity = source_identity()
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        names = ["portable", "candidate"] + (["upstream-avx2"] if args.avx2 else [])
        if args.three_layer or args.montgomery or args.keccak or args.avx512:
            names.append("three-layer")
        if args.montgomery or args.keccak or args.avx512:
            names.append("montgomery")
        if args.keccak or args.avx512:
            names.extend(["keccak-sse2", "combined-sse2"])
        if args.avx512:
            names.extend(["keccak-avx512", "combined-avx512"])
            if args.avx2:
                names.append("upstream-arith-keccak-avx512")
        flags = FLAGS + (["-fsanitize=undefined", "-fno-sanitize-recover=all"] if args.ubsan else [])
        implementations = [(name, build(directory, compiler, name, flags)) for name in names]
        require(source_identity()["input_manifest_sha256"] == identity["input_manifest_sha256"],
                "compiler inputs changed during the build")
        cpu = next((line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                    if line.startswith("model name")), "unknown")
        report = {"polynomial_cases": check_ntt(implementations[1][1]), "acvp_cases_per_backend": 0,
                  "backend_order": names, "reported_cpu": cpu,
                  "compiler": subprocess.check_output([compiler, "--version"], text=True).splitlines()[0],
                  "exhaustive_twiddle_products": 127 * 65536, "flags": flags, "machine": platform.machine(), "vector_sha256": {}}
        report.update(identity)
        report["cpu_affinity"] = sorted(os.sched_getaffinity(0))
        report["build_defines"] = BUILD_DEFINES
        report["isolated_function_isa"] = {name: "avx512f,avx512vl" for name in names if name.endswith("avx512")}
        report["library_sha256"] = {name: hashlib.sha256((directory / (name + ".so")).read_bytes()).hexdigest()
                                    for name in names}
        report["shake_boundary_cases_per_backend"] = {name: check_shake(lib) for name, lib in implementations}
        kernels = {name: lib for name, lib in implementations if name in ("candidate", "three-layer", "montgomery")}
        if args.three_layer or args.montgomery or args.keccak or args.avx512:
            report["three_layer_polynomial_cases"] = check_ntt(kernels["three-layer"])
        if args.montgomery or args.keccak or args.avx512:
            report["montgomery_polynomial_cases"] = check_ntt(kernels["montgomery"], montgomery=True)
        if args.keccak or args.avx512:
            sponge_kernels = {name: lib for name, lib in implementations
                             if name.startswith(("keccak-", "combined-")) or name == "upstream-arith-keccak-avx512"}
            report["keccak_four_state_cases"] = {name: check_keccak(lib, avx512=name.endswith("avx512"))
                                                for name, lib in sponge_kernels.items()}
            for name, combined in sponge_kernels.items():
                if name.startswith("combined-"):
                    report[name.replace("-", "_") + "_polynomial_cases"] = check_ntt(combined, montgomery=True)
                    kernels[name] = combined
        counters = {}
        if args.ubsan:
            for name, library in kernels.items():
                counter = library.observed_ntt_calls
                counter.restype = ctypes.c_ulong
                counters[name] = counter
            if args.keccak or args.avx512:
                for name, library in sponge_kernels.items():
                    counter = library.observed_keccak_calls
                    counter.restype = ctypes.c_ulong
                    counters[name + "-keccak"] = counter
        if args.benchmark:
            report["benchmark"] = {"pairs": 31, "calls_per_batch": args.calls_per_batch, "operations": {}}
            report["kernel_benchmark"] = measure_kernels(kernels)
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
                    require(count >= len(cases), f"missing integrated kernel calls in {name} {level}-{operation}")
                    if name.endswith("-keccak"):
                        key = name.removesuffix("-keccak").replace("-", "_") + "_integrated_keccak_x4_calls"
                    else:
                        key = "integrated_ntt_calls" if name == "candidate" else name.replace("-", "_") + "_integrated_ntt_calls"
                    report.setdefault(key, {})[f"{level}-{operation}"] = count
                report["acvp_cases_per_backend"] += len(cases)
                if args.benchmark:
                    report["benchmark"]["operations"][f"{level}-{operation}"] = measure(
                        names, calls, 31, args.calls_per_batch, level + n)
        require(source_identity()["input_manifest_sha256"] == identity["input_manifest_sha256"],
                "compiler inputs changed during verification")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
