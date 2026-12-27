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
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
NTT = ROOT / "research/mlkem-forward-ntt"
spec = importlib.util.spec_from_file_location("ntt_verify", NTT / "verify.py")
base = importlib.util.module_from_spec(spec)
spec.loader.exec_module(base)

SCHEDULE_VARIANTS = {
    "research-transpose": ["-DQPN_TEST_KECCAK_TRANSPOSE"],
    "research-inplace": ["-DQPN_TEST_KECCAK_INPLACE"],
    "research-transpose-inplace": ["-DQPN_TEST_KECCAK_TRANSPOSE", "-DQPN_TEST_KECCAK_INPLACE"],
}


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_upstream(directory, flags, *, full=False, scheduled=False, research_x1=False):
    base.require(not research_x1 or scheduled, "research x1 requires scheduled x4")
    base.require(not scheduled or full, "scheduled comparison requires upstream x1")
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
#if defined(QPN_COMPARE_UPSTREAM_X1) || defined(QPN_COMPARE_RESEARCH_X1)
int keccak_x1_batch(uint64_t *state, unsigned count);
int keccak_x1_batch(uint64_t *state, unsigned count)
{
    for (unsigned i = 0; i < count; ++i)
        QPN_MLKEM_INTERNAL(_keccakf1600_permute)(state);
    return 0;
}
int keccak_x1_four_serial(uint64_t *state);
int keccak_x1_four_serial(uint64_t *state)
{
    for (unsigned i = 0; i < 4; ++i)
        QPN_MLKEM_INTERNAL(_keccakf1600_permute)(state + 25 * i);
    return 0;
}
#endif
#ifdef QPN_TEST_COUNT_NTT
unsigned long observed_upstream_keccak_calls(void);
unsigned long observed_upstream_keccak_calls(void)
{
#ifdef QPN_COMPARE_RESEARCH_X4
    return qpn_test_keccak_calls;
#else
    return qpn_upstream_keccak_calls;
#endif
}
#if defined(QPN_COMPARE_UPSTREAM_X1) || defined(QPN_COMPARE_RESEARCH_X1)
unsigned long observed_keccak_x1_calls(void);
unsigned long observed_keccak_x1_calls(void) { return qpn_compare_keccak_x1_calls; }
#endif
#endif
'''
    name = "upstream-avx512-x1-x4" if full else "upstream-avx512-x4"
    if scheduled:
        name = "research-scheduled-upstream-x1"
    source = directory / (name + "-fixture.c")
    source.write_text(fixture)
    arithmetic = directory / "upstream-arithmetic.o"
    sponge = directory / "upstream-keccak512.o"
    subprocess.run(["/usr/bin/cc", "-march=x86-64", "-mavx2", "-fPIC", *include_flags,
                    "-c", str(sys / "src/mlkem_bridge_x86_64_asm.S"), "-o", str(arithmetic)], check=True)
    permutation = sys / "vendor/mlkem-native/src/fips202/native/x86_64/src/keccak_f1600_x4_avx512_asm.S"
    objects = [arithmetic]
    if "-DQPN_TEST_KECCAK_REGISTERS" in flags:
        base.require(research_x1, "fixed registers require research x1 and x4")
        registers = directory / "keccak-registers.o"
        subprocess.run(["/usr/bin/cc", "-march=x86-64", "-mavx512f", "-mavx512vl", "-mavx512dq",
                        "-fPIC", "-Wa,--fatal-warnings", "-c", str(HERE / "keccak_registers.S"),
                        "-o", str(registers)], check=True)
        objects.append(registers)
    if not scheduled:
        subprocess.run(["/usr/bin/cc", "-march=x86-64", "-mavx512f", "-mavx512vl", "-mavx512dq", "-fPIC",
                        *include_flags, "-DQPN_MLKEM_BUILD_NATIVE_X86_64", '-DMLK_CONFIG_FILE="upstream_config.h"',
                        "-DMLK_CONFIG_PARAMETER_SET=512", "-DMLK_CONFIG_MULTILEVEL_WITH_SHARED",
                        "-c", str(permutation), "-o", str(sponge)], check=True)
        objects.append(sponge)
    if full and not research_x1:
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
        definitions.append("-DQPN_COMPARE_RESEARCH_X1" if research_x1 else "-DQPN_COMPARE_UPSTREAM_X1")
    if scheduled:
        definitions.extend(["-DQPN_COMPARE_RESEARCH_X4", "-DQPN_TEST_KECCAK_TRANSPOSE", "-DQPN_TEST_KECCAK_INPLACE"])
    if "-fsanitize=undefined" in flags:
        definitions.append("-DQPN_TEST_COUNT_NTT")
    subprocess.run(["/usr/bin/cc", *flags, *include_flags, *definitions, str(source),
                    *map(str, objects), "-o", str(path)], check=True)
    library = ctypes.CDLL(str(path), mode=ctypes.RTLD_LOCAL)
    base.require(library.fixture_cpu_supports_avx2() and library.fixture_cpu_supports_upstream_avx512(),
                 "official AVX-512 comparison requires AVX2 and AVX-512F/VL/DQ CPU/OS support")
    return library, sha(source), sha(permutation)


def measure(calls, seed, names=None):
    rng = random.Random(seed)
    samples, orders = [], []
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
        orders.append(order)
        samples.append(sample)
    result = {"unit": "ns/call", "randomized_orders": orders, "batches_in_backend_order": samples,
            "median_upstream_avx2_over_candidate": statistics.median(x[0]/x[1] for x in samples),
            "median_upstream_avx512_over_candidate": statistics.median(x[2]/x[1] for x in samples),
            "candidate_wins_over_upstream_avx512": sum(x[1] < x[2] for x in samples),
            "median_upstream_avx512_x1_x4_over_candidate": statistics.median(x[3]/x[1] for x in samples),
            "candidate_wins_over_upstream_avx512_x1_x4": sum(x[1] < x[3] for x in samples)}
    if names and "research-transpose-inplace" in names:
        target = names.index("research-transpose-inplace")
        result["scheduled_comparisons"] = {
            name: {"median_baseline_over_scheduled": statistics.median(row[index] / row[target] for row in samples),
                   "scheduled_wins": sum(row[target] < row[index] for row in samples)}
            for index, name in enumerate(names) if index != target
        }
    if names and "research-scheduled-upstream-x1" in names:
        target = names.index("research-scheduled-upstream-x1")
        result["single_state_comparisons"] = {
            name: {"median_baseline_over_mixed": statistics.median(row[index] / row[target] for row in samples),
                   "mixed_wins": sum(row[target] < row[index] for row in samples)}
            for index, name in enumerate(names) if index != target
        }
    return result


def measure_permutations(implementations, *, single=False):
    """Measure native batches and require an identical final state for every profile."""
    names = [name for name, _ in implementations]
    count = 4096
    words = 25 if single else 100
    initial = [(i * 0x9e3779b97f4a7c15) & ((1 << 64) - 1) for i in range(words)]
    calls = []
    for _, library in implementations:
        function = library.keccak_x1_batch if single else library.keccak_x4_batch
        function.argtypes = [ctypes.POINTER(ctypes.c_uint64), ctypes.c_uint]
        function.restype = ctypes.c_int
        state = (ctypes.c_uint64 * words)(*initial)
        base.require(function(state, count) == 0, "permutation warmup")
        calls.append((function, state))
    samples, orders = [], []
    rng = random.Random(20261212)
    for _ in range(31):
        order = list(range(len(calls)))
        rng.shuffle(order)
        sample = [0.] * len(calls)
        for index in order:
            function, state = calls[index]
            start = time.perf_counter_ns()
            base.require(function(state, count) == 0, "permutation native batch")
            sample[index] = (time.perf_counter_ns() - start) / count
        orders.append(order)
        samples.append(sample)
    final_states = [bytes(state) for _, state in calls]
    base.require(all(value == final_states[0] for value in final_states), "permutation batch final states differ")
    unit = "ns/single-state permutation" if single else "ns/four-state permutation"
    result = {"backend_order": names, "unit": unit, "pairs": 31,
              "calls_per_batch": count, "batches_in_backend_order": samples,
              "randomized_orders": orders, "final_state_sha256": hashlib.sha256(final_states[0]).hexdigest()}
    if "research-transpose-inplace" in names:
        target = names.index("research-transpose-inplace")
        result["scheduled_comparisons"] = {
            name: {"median_baseline_over_scheduled": statistics.median(row[index] / row[target] for row in samples),
                   "scheduled_wins": sum(row[target] < row[index] for row in samples)}
            for index, name in enumerate(names) if index != target
        }
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--ubsan", action="store_true")
    mode.add_argument("--benchmark", action="store_true")
    parser.add_argument("--schedule", action="store_true", help="include fixed-index transpose and in-place round ablations")
    parser.add_argument("--x1-schedule", action="store_true", help="compare upstream and research AVX-512 x1 with scheduled x4 controls")
    args = parser.parse_args()
    if args.x1_schedule and not args.schedule:
        parser.error("--x1-schedule requires --schedule to retain all schedule controls")
    identity = base.source_identity()
    comparison_hashes = {str(path.relative_to(ROOT)): sha(path) for path in sorted(HERE.iterdir())
                         if path.suffix in (".py", ".h", ".S")}
    with tempfile.TemporaryDirectory() as temporary:
        directory = Path(temporary)
        flags = base.FLAGS + (["-fsanitize=undefined", "-fno-sanitize-recover=all"] if args.ubsan else [])
        names = ["upstream-avx2", "upstream-arith-keccak-avx512", "upstream-avx512-x4", "upstream-avx512-x1-x4"]
        implementations = [(name, base.build(directory, "/usr/bin/cc", name, flags)) for name in names[:2]]
        upstream, fixture_hash, assembly_hash = build_upstream(directory, flags)
        implementations.append((names[2], upstream))
        full_upstream, full_fixture_hash, _ = build_upstream(directory, flags, full=True)
        implementations.append((names[3], full_upstream))
        library_paths = {name: directory / (name + ".so") for name in names}
        if args.schedule:
            for name, definitions in SCHEDULE_VARIANTS.items():
                variant_dir = directory / name
                variant_dir.mkdir()
                library = base.build(variant_dir, "/usr/bin/cc", "upstream-arith-keccak-avx512", flags + definitions)
                implementations.append((name, library))
                names.append(name)
                library_paths[name] = variant_dir / "upstream-arith-keccak-avx512.so"
        if args.x1_schedule:
            mixed_dir = directory / "research-scheduled-upstream-x1"
            mixed_dir.mkdir()
            mixed, mixed_fixture_hash, _ = build_upstream(mixed_dir, flags, full=True, scheduled=True)
            name = "research-scheduled-upstream-x1"
            implementations.append((name, mixed))
            names.append(name)
            library_paths[name] = mixed_dir / (name + ".so")
            fused_dir = directory / "research-fused-theta-upstream-x1"
            fused_dir.mkdir()
            fused, fused_fixture_hash, _ = build_upstream(
                fused_dir, flags + ["-DQPN_TEST_KECCAK_FUSED_THETA"], full=True, scheduled=True)
            fused_name = "research-fused-theta-upstream-x1"
            implementations.append((fused_name, fused))
            names.append(fused_name)
            library_paths[fused_name] = fused_dir / (name + ".so")
            xmm_name = "research-xmm-x1-fused-x4"
            xmm_dir = directory / xmm_name
            xmm_dir.mkdir()
            xmm, xmm_fixture_hash, _ = build_upstream(
                xmm_dir, flags + ["-DQPN_TEST_KECCAK_FUSED_THETA"],
                full=True, scheduled=True, research_x1=True)
            implementations.append((xmm_name, xmm))
            names.append(xmm_name)
            library_paths[xmm_name] = xmm_dir / (name + ".so")
            register_name = "research-register-x1-x4"
            register_dir = directory / register_name
            register_dir.mkdir()
            registers, register_fixture_hash, _ = build_upstream(
                register_dir, flags + ["-DQPN_TEST_KECCAK_REGISTERS"],
                full=True, scheduled=True, research_x1=True)
            implementations.append((register_name, registers))
            names.append(register_name)
            library_paths[register_name] = register_dir / (name + ".so")
            singles = [(names[3], full_upstream), (fused_name, fused), (xmm_name, xmm),
                       (register_name, registers)]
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
                  "library_sha256": {name: sha(library_paths[name]) for name in names},
                  "schedule_build_defines": SCHEDULE_VARIANTS if args.schedule else {},
                  "shake_boundary_cases_per_backend": {name: base.check_shake(lib) for name, lib in implementations},
                  "upstream_keccak_four_state_cases": {names[2]: base.check_keccak(upstream, avx512=True),
                                                       names[3]: base.check_keccak(full_upstream, avx512=True)},
                  "acvp_cases_per_backend": 0, "vector_sha256": {}}
        if args.x1_schedule:
            report["generated_fixture_sha256"]["research-scheduled-upstream-x1"] = mixed_fixture_hash
            report["mixed_build_defines"] = ["QPN_TEST_UPSTREAM_AVX2", "QPN_COMPARE_UPSTREAM_X1", "QPN_COMPARE_RESEARCH_X4",
                                             "QPN_TEST_KECCAK_TRANSPOSE", "QPN_TEST_KECCAK_INPLACE"]
            report["generated_fixture_sha256"][fused_name] = fused_fixture_hash
            report["fused_build_defines"] = report["mixed_build_defines"] + ["QPN_TEST_KECCAK_FUSED_THETA"]
            report["generated_fixture_sha256"][xmm_name] = xmm_fixture_hash
            report["xmm_build_defines"] = [
                "QPN_COMPARE_RESEARCH_X1" if flag == "QPN_COMPARE_UPSTREAM_X1" else flag
                for flag in report["fused_build_defines"]]
            report["generated_fixture_sha256"][register_name] = register_fixture_hash
            report["register_build_defines"] = [
                "QPN_TEST_KECCAK_REGISTERS" if flag == "QPN_TEST_KECCAK_FUSED_THETA" else flag
                for flag in report["xmm_build_defines"]]
            # Feed the existing scalar oracle four independent x1 calls per group.
            report["keccak_x1_serial_groups_of_four"] = {
                name: base.check_keccak(SimpleNamespace(keccak_x4=library.keccak_x1_four_serial), avx512=True)
                for name, library in singles
            }
        if args.schedule:
            report["research_keccak_four_state_cases"] = {
                name: base.check_keccak(library, avx512=True)
                for name, library in implementations
                if name == names[1] or name in SCHEDULE_VARIANTS or (args.x1_schedule and name in ("research-scheduled-upstream-x1", fused_name, xmm_name, register_name))
            }
        counters = {}
        single_counters = {"upstream-avx512-x1", "mixed-upstream-avx512-x1", "fused-upstream-avx512-x1",
                           "research-xmm-x1", "research-register-x1"}
        if args.ubsan:
            counters = {names[1]: implementations[1][1].observed_keccak_calls,
                        names[2]: upstream.observed_upstream_keccak_calls,
                        names[3]: full_upstream.observed_upstream_keccak_calls,
                        "upstream-avx512-x1": full_upstream.observed_keccak_x1_calls}
            if args.schedule:
                counters.update({name: library.observed_keccak_calls
                                 for name, library in implementations if name in SCHEDULE_VARIANTS})
            if args.x1_schedule:
                counters["research-scheduled-upstream-x1"] = mixed.observed_upstream_keccak_calls
                counters["mixed-upstream-avx512-x1"] = mixed.observed_keccak_x1_calls
                counters[fused_name] = fused.observed_upstream_keccak_calls
                counters["fused-upstream-avx512-x1"] = fused.observed_keccak_x1_calls
                counters[xmm_name] = xmm.observed_upstream_keccak_calls
                counters["research-xmm-x1"] = xmm.observed_keccak_x1_calls
                counters[register_name] = registers.observed_upstream_keccak_calls
                counters["research-register-x1"] = registers.observed_keccak_x1_calls
            for counter in counters.values():
                counter.restype = ctypes.c_ulong
        if args.benchmark:
            report["benchmark"] = {"pairs": 31, "calls_per_batch": 512, "operations": {}}
            if args.schedule:
                report["permutation_benchmark"] = measure_permutations(implementations)
            if args.x1_schedule:
                report["single_permutation_benchmark"] = measure_permutations(singles, single=True)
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
                    kind = "integrated_keccak_x1_calls" if name in single_counters else "integrated_keccak_x4_calls"
                    report.setdefault(kind, {}).setdefault(name, {})[f"{level}-{operation}"] = count
                if args.benchmark:
                    report["benchmark"]["operations"][f"{level}-{operation}"] = measure(calls, level + n, names)
        if args.ubsan and args.x1_schedule:
            x1_calls = report["integrated_keccak_x1_calls"]
            x4_calls = report["integrated_keccak_x4_calls"]
            base.require(x1_calls["research-xmm-x1"] == x1_calls["fused-upstream-avx512-x1"] and
                         x4_calls[xmm_name] == x4_calls[fused_name], "x1/x4 call counts differ from fused x4 control")
            base.require(x1_calls["research-register-x1"] == x1_calls["research-xmm-x1"] and
                         x4_calls[register_name] == x4_calls[xmm_name], "fixed-register x1/x4 call counts differ")
        base.require(base.source_identity()["input_manifest_sha256"] == identity["input_manifest_sha256"],
                     "frozen compiler inputs changed during comparison")
        base.require(comparison_hashes == {path: sha(ROOT / path) for path in comparison_hashes},
                     "comparison sources changed during the run")
        print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
