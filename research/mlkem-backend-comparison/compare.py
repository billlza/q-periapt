#!/usr/bin/env python3
"""Compare Keccak implementations with identical AVX2 arithmetic and explicit x1 controls."""
import argparse
import ctypes
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import statistics
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
NTT = ROOT / "research/mlkem-forward-ntt"
spec = importlib.util.spec_from_file_location("ntt_verify", NTT / "verify.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_upstream(directory, flags, *, full=False):
    sys = base.SYS
    includes = [HERE, NTT, sys / "src", sys / "vendor/mlkem-native", sys / "vendor/mlkem-native/src"]
    include_flags = [value for path in includes for value in ("-I", str(path))]
    fixture = (NTT / "fixture.c").read_text().replace('"config.h"', '"upstream_config.h"').replace(
        '"mlkem_config.h"', '"upstream_config.h"')
    fixture += '''
int fixture_cpu_supports_upstream_avx512(void);
int fixture_cpu_supports_upstream_avx512(void)
{
    return __builtin_cpu_supports("avx512f") && __builtin_cpu_supports("avx512vl") &&
           __builtin_cpu_supports("avx512dq");
}
int keccak_x4(uint64_t *state);
int keccak_x4(uint64_t *state)
{
    QPN_MLKEM_INTERNAL(_keccakf1600x4_permute)(state);
    return 0;
}
#ifdef QPN_TEST_COUNT_NTT
unsigned long observed_upstream_keccak_calls(void);
unsigned long observed_upstream_keccak_calls(void) { return qpn_upstream_keccak_calls; }
#ifdef QPN_COMPARE_UPSTREAM_X1
unsigned long observed_upstream_keccak_x1_calls(void);
unsigned long observed_upstream_keccak_x1_calls(void) { return qpn_upstream_keccak_x1_calls; }
#endif
#endif
'''
    name = "upstream-avx512-x1-x4" if full else "upstream-avx512-x4"
    source = directory / (name + "-fixture.c")
    source.write_text(fixture)
    arithmetic = directory / "upstream-arithmetic.o"
    sponge = directory / "upstream-keccak512.o"
    subprocess.run(["/usr/bin/cc", "-march=x86-64", "-mavx2", "-fPIC", *include_flags,
                    "-c", str(sys / "src/mlkem_bridge_x86_64_asm.S"), "-o", str(arithmetic)], check=True)
    permutation = sys / "vendor/mlkem-native/src/fips202/native/x86_64/src/keccak_f1600_x4_avx512_asm.S"
    subprocess.run(["/usr/bin/cc", "-march=x86-64", "-mavx512f", "-mavx512vl", "-mavx512dq", "-fPIC",
                    *include_flags, "-DQPN_MLKEM_BUILD_NATIVE_X86_64", '-DMLK_CONFIG_FILE="upstream_config.h"',
                    "-DMLK_CONFIG_PARAMETER_SET=512", "-DMLK_CONFIG_MULTILEVEL_WITH_SHARED",
                    "-c", str(permutation), "-o", str(sponge)], check=True)
    objects = [arithmetic, sponge]
    if full:
        single = directory / "upstream-keccak512-x1.o"
        single_source = permutation.with_name("keccak_f1600_x1_avx512_asm.S")
        subprocess.run(["/usr/bin/cc", "-march=x86-64", "-mavx512f", "-mavx512vl", "-mavx512dq", "-fPIC",
                        *include_flags, "-DQPN_MLKEM_BUILD_NATIVE_X86_64", '-DMLK_CONFIG_FILE="upstream_config.h"',
                        "-DMLK_CONFIG_PARAMETER_SET=512", "-DMLK_CONFIG_MULTILEVEL_WITH_SHARED",
                        "-DQPN_COMPARE_UPSTREAM_X1", "-c", str(single_source), "-o", str(single)], check=True)
        objects.append(single)
    path = directory / (name + ".so")
    definitions = ["-DQPN_TEST_UPSTREAM_AVX2"]
    if full:
        definitions.append("-DQPN_COMPARE_UPSTREAM_X1")
    if "-fsanitize=undefined" in flags:
        definitions.append("-DQPN_TEST_COUNT_NTT")
    subprocess.run(["/usr/bin/cc", *flags, *include_flags, *definitions, str(source),
                    *map(str, objects), "-o", str(path)], check=True)
    library = ctypes.CDLL(str(path), mode=ctypes.RTLD_LOCAL)
    base.require(library.fixture_cpu_supports_avx2() and library.fixture_cpu_supports_upstream_avx512(),
                 "official AVX-512 comparison requires AVX2 and AVX-512F/VL/DQ CPU/OS support")
    return library, sha(source), sha(permutation)


def measure(calls, seed):
    rng = random.Random(seed)
    samples = []
    for _ in range(31):
        order = list(range(len(calls)))
        rng.shuffle(order)
        sample = [0.] * len(calls)
        for index in order:
            function, cases = calls[index]
            start = time.perf_counter_ns()
            for n in range(512):
                base.require(function(*cases[n % len(cases)]) == 0, "complete KEM timing call")
            sample[index] = (time.perf_counter_ns() - start) / 512
        samples.append(sample)
    return {"unit": "ns/call", "batches_in_backend_order": samples,
            "median_upstream_avx2_over_candidate": statistics.median(x[0]/x[1] for x in samples),
            "median_upstream_avx512_over_candidate": statistics.median(x[2]/x[1] for x in samples),
            "candidate_wins_over_upstream_avx512": sum(x[1] < x[2] for x in samples),
            "median_upstream_avx512_x1_x4_over_candidate": statistics.median(x[3]/x[1] for x in samples),
            "candidate_wins_over_upstream_avx512_x1_x4": sum(x[1] < x[3] for x in samples)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--ubsan", action="store_true")
    mode.add_argument("--benchmark", action="store_true")
    args = parser.parse_args()
    identity = base.source_identity()
    comparison_hashes = {str(path.relative_to(ROOT)): sha(path) for path in sorted(HERE.iterdir())
                         if path.suffix in (".py", ".h")}
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        flags = base.FLAGS + (["-fsanitize=undefined", "-fno-sanitize-recover=all"] if args.ubsan else [])
        names = ["upstream-avx2", "upstream-arith-keccak-avx512", "upstream-avx512-x4", "upstream-avx512-x1-x4"]
        implementations = [(name, base.build(directory, "/usr/bin/cc", name, flags)) for name in names[:2]]
        upstream, fixture_hash, assembly_hash = build_upstream(directory, flags)
        implementations.append((names[2], upstream))
        full_upstream, full_fixture_hash, _ = build_upstream(directory, flags, full=True)
        implementations.append((names[3], full_upstream))
        report = {"source_identity": identity, "comparison_input_sha256": comparison_hashes,
                  "generated_fixture_sha256": {names[2]: fixture_hash, names[3]: full_fixture_hash},
                  "unchanged_upstream_x4_assembly_sha256": assembly_hash,
                  "unchanged_upstream_x1_assembly_sha256": sha(base.SYS / "vendor/mlkem-native/src/fips202/native/x86_64/src/keccak_f1600_x1_avx512_asm.S"),
                  "backend_order": names, "c_flags": flags, "candidate_function_isa": "avx512f,avx512vl",
                  "upstream_permutation_isa": "avx512f,avx512vl,avx512dq",
                  "compiler": subprocess.check_output(["/usr/bin/cc", "--version"], text=True).splitlines()[0],
                  "cpu_affinity": sorted(os.sched_getaffinity(0)),
                  "reported_cpu": next(x.split(":", 1)[1].strip() for x in Path("/proc/cpuinfo").read_text().splitlines()
                                       if x.startswith("model name")),
                  "library_sha256": {name: sha(directory / (name + ".so")) for name in names},
                  "shake_boundary_cases_per_backend": {name: base.check_shake(lib) for name, lib in implementations},
                  "upstream_keccak_four_state_cases": {names[2]: base.check_keccak(upstream, avx512=True),
                                                       names[3]: base.check_keccak(full_upstream, avx512=True)},
                  "acvp_cases_per_backend": 0, "vector_sha256": {}}
        counters = {}
        if args.ubsan:
            counters = {names[1]: implementations[1][1].observed_keccak_calls,
                        names[2]: upstream.observed_upstream_keccak_calls,
                        names[3]: full_upstream.observed_upstream_keccak_calls,
                        "upstream-avx512-x1": full_upstream.observed_upstream_keccak_x1_calls}
            for counter in counters.values():
                counter.restype = ctypes.c_ulong
        if args.benchmark:
            report["benchmark"] = {"pairs": 31, "calls_per_batch": 512, "operations": {}}
        for level in (512, 768, 1024):
            path = base.VECTORS / f"acvp-ml-kem-{level}.json"
            raw = path.read_bytes()
            report["vector_sha256"][str(level)] = hashlib.sha256(raw).hexdigest()
            vectors = json.loads(raw)
            for n, operation in enumerate(("keyGen", "encap", "decap")):
                before = {name: counter() for name, counter in counters.items()}
                calls = base.functions_and_inputs(implementations, level, operation, vectors[operation])
                report["acvp_cases_per_backend"] += len(vectors[operation])
                for name, counter in counters.items():
                    count = counter() - before[name]
                    base.require(count >= len(vectors[operation]), f"missing {name} calls")
                    kind = "integrated_keccak_x1_calls" if name == "upstream-avx512-x1" else "integrated_keccak_x4_calls"
                    report.setdefault(kind, {}).setdefault(name, {})[f"{level}-{operation}"] = count
                if args.benchmark:
                    report["benchmark"]["operations"][f"{level}-{operation}"] = measure(calls, level + n)
        base.require(base.source_identity()["input_manifest_sha256"] == identity["input_manifest_sha256"],
                     "frozen compiler inputs changed during comparison")
        base.require(comparison_hashes == {path: sha(ROOT / path) for path in comparison_hashes},
                     "comparison sources changed during the run")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
