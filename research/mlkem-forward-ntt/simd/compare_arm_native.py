#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Compare the shipping AArch64 ML-KEM C bridge against selective native arithmetic substitutions."""
import argparse
import ctypes
import importlib.util
import json
import os
from pathlib import Path
import platform
import random
import statistics
import time
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("qualify", HERE / "qualify.py")
q = importlib.util.module_from_spec(spec)
spec.loader.exec_module(q)
SRC = q.v.SYS / "src"
VENDOR = q.v.SYS / "vendor/mlkem-native"
APPLE = platform.system() == "Darwin"
ISA = "-march=armv8.4-a+sha3" if APPLE else "-march=armv8-a+nosha3"
PRODUCTION = "mlkem-native-2.1.0/aarch64-native-arith+fips202-" + ("v84a" if APPLE else "v8a-scalar")


def host():
    if APPLE:
        def sysctl(key):
            return subprocess.check_output(["/usr/sbin/sysctl", "-n", key], text=True).strip()
        q.require(sysctl("hw.optional.arm.FEAT_SHA3") == "1", "Apple FEAT_SHA3 required")
        return {"cpu_model": sysctl("machdep.cpu.brand_string"), "cpu": None,
                "requirements": ["arm64", "NEON", "FEAT_SHA3"]}
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    for section in Path("/proc/cpuinfo").read_text().split("\n\n"):
        info = dict(tuple(s.strip() for s in line.split(":", 1))
                    for line in section.splitlines() if ":" in line)
        if info.get("processor") == str(cpu):
            q.require("asimd" in info.get("Features", "").split(), "ASIMD required")
            model = ", ".join(f"{k}={v}" for k, v in info.items()
                              if k.startswith("CPU ") or k == "model name")
            q.require(model, "missing CPU identification")
            return {"cpu_model": model, "cpu": cpu, "features": info["Features"],
                    "requirements": ["little-endian AArch64", "ASIMD"]}
    raise RuntimeError("missing CPU record")


PROFILES = {"production": [], "cache": ["cache"], "dot": ["dot"],
            "cache-dot": ["cache", "dot"], "reduce": ["reduce"],
            "tomont": ["tomont"], "normalize": ["reduce", "tomont"]}
ORDER = ["forward", "inverse", "cache", "dot", "reduce", "tomont"]


def hooks(selected, checked):
    # Read upstream's declarations and definitions first. The subsequent aliases
    # change only the SCU call sites. Native NTT, INTT, codecs and Keccak stay fixed.
    h = ["#ifndef QPN_ARM_HOOKS_H", "#define QPN_ARM_HOOKS_H",
         '#include "native/meta.h"', '#include "arithmetic.h"',
         "#if !defined(MLK_ARITH_BACKEND_AARCH64) || defined(MLK_USE_NATIVE_NTT_CUSTOM_ORDER)",
         "#error Expected standard-order AArch64 hooks", "#endif"]
    if checked:
        h += ["static unsigned long counts[13];", "unsigned long qpn_calls(unsigned i);",
              "unsigned long qpn_calls(unsigned i) { return i < 13 ? counts[i] : 0; }"]
    one = "int16_t p[256]"
    specs = [("forward", "ntt", one, "p", None), ("inverse", "intt", one, "p", None),
             ("cache", "poly_mulcache_compute", "int16_t c[128], const int16_t p[256]",
              "c, p", "qpn_cache(c, p)"),
             ("reduce", "poly_reduce", one, "p", "qpn_canonical(p)"),
             ("tomont", "poly_tomont", one, "p", "qpn_tomont(p)")]
    for rank in (2, 3, 4):
        sig = (f"int16_t p[256], const int16_t a[{256*rank}], "
               f"const int16_t b[{256*rank}], const int16_t c[{128*rank}]")
        specs.append(("dot", f"polyvec_basemul_acc_montgomery_cached_k{rank}", sig,
                      "p, a, b, c", f"qpn_dot(p, a, b, c, {rank})"))
    for kind, stem, signature, args, call in specs:
        own = kind in selected
        if not checked and not own:
            continue
        original = f"mlk_{stem}_native"
        local = f"qpn_match_{stem}"
        h += [f"static MLK_INLINE int {local}({signature})", "{"]
        if own:
            q.require(call is not None, kind)
            h += [f"    {call};"]
            if checked:
                h += [f"    ++counts[{6+ORDER.index(kind)}];"]
            h += ["    return MLK_NATIVE_FUNC_SUCCESS;"]
        else:
            h += [f"    int rc = {original}({args});",
                  f"    ++counts[rc == MLK_NATIVE_FUNC_SUCCESS ? {ORDER.index(kind)} : 12];",
                  "    return rc;"]
        h += ["}", f"#define {original} {local}"]
        if checked and kind in ("cache", "dot"):
            # Exercise the very same cache/product pair as the bridge in this build.
            h += [f"int probe_{stem}({signature});",
                  f"int probe_{stem}({signature}) {{ return {original}({args}); }}"]
    return "\n".join(h + ["#endif", ""])


def build(tmp, checked):
    flags = [x for x in q.v.FLAGS if x not in ("-march=x86-64", "-msse2", "-shared")]
    flags.append(ISA)
    if checked:
        flags += ["-fsanitize=undefined", "-fno-sanitize-recover=all"]
    include = [f"-I{x}" for x in (tmp, HERE, SRC, VENDOR, VENDOR / "src")]
    shared = "-dynamiclib" if APPLE else "-shared"
    asm, arithmetic = tmp / "native.o", tmp / "arithmetic.o"
    subprocess.run([q.CC, ISA, "-fPIC", *include, "-c", SRC / "mlkem_bridge_asm.S",
                    "-o", asm], check=True)
    (tmp / "layout.h").write_text(q.layout.generate(8))
    subprocess.run([q.CC, *flags, *include, "-DQPN_NORMALIZE", "-c", HERE / "arithmetic.c",
                    "-o", arithmetic], check=True)
    fixture = (HERE.parent / "fixture.c").read_text()
    wrappers = fixture[fixture.index("#define QPN_FIXTURE(K)"):fixture.index("int shake128_four")]
    libs = {}
    options = {}
    for name, selected in PROFILES.items():
        source, path = tmp / (name + ".c"), tmp / (name + ".so")
        defs, objects = [], [asm]
        prefix = '#include "mlkem_bridge_native.c"\n'
        if selected or checked:
            (tmp / f"{name}.h").write_text(hooks(selected, checked))
            (tmp / f"{name}_config.h").write_text(
                '#include "mlkem_config.h"\n#undef MLK_CONFIG_ARITH_BACKEND_FILE\n'
                f'#define MLK_CONFIG_ARITH_BACKEND_FILE "{name}.h"\n')
            prefix = ('#define QPN_MLKEM_BUILD_NATIVE_AARCH64\n'
                      f'#define MLK_CONFIG_FILE "{name}_config.h"\n#include "mlkem_bridge.c"\n')
            defs.append("-DQPN_NORMALIZE")
            if selected:
                objects.append(arithmetic)
        source.write_text(prefix + wrappers)
        subprocess.run([q.CC, *flags, shared, *include, *defs, source, *objects, "-o", path],
                       check=True)
        libs[name] = ctypes.CDLL(str(path), mode=ctypes.RTLD_LOCAL)
        options[name] = defs
    return libs, {"flags": flags + [shared], "defines": options,
                  "operator_flags": flags + ["-DQPN_NORMALIZE"], "assembly_flags": [ISA, "-fPIC"],
                  "sha256": {p.name: q.sha(p) for p in tmp.iterdir() if p.is_file()}}


def compatibility(lib):
    # Cache formats are backend-defined. Validate each selected composition
    # independently in F_q. Representatives need not agree as signed integers.
    rng = random.Random(252)
    roots = [pow(17, 2*q.v.bitreverse7(i)+1, 3329) for i in range(128)]
    cache = lib.probe_poly_mulcache_compute
    cache.argtypes, cache.restype = [q.I16, q.I16], ctypes.c_int
    tests = 0
    for rank in (2, 3, 4):
        dot = getattr(lib, f"probe_polyvec_basemul_acc_montgomery_cached_k{rank}")
        dot.argtypes, dot.restype = [q.I16]*4, ctypes.c_int
        size = 256*rank
        for case in range(12):
            a = (ctypes.c_int16*size)(*(4095 if case < 2 else rng.randrange(4096) for _ in range(size)))
            b = (ctypes.c_int16*size)(*((-26631, 26631)[case] if case < 2 else
                                        rng.randint(-26631, 26631) for _ in range(size)))
            c, out = (ctypes.c_int16*(size//2))(), q.v.Polynomial()
            for j in range(rank):
                cp = ctypes.cast(ctypes.byref(c, 256*j), q.I16)
                bp = ctypes.cast(ctypes.byref(b, 512*j), q.I16)
                q.require(cache(cp, bp) == 0, "cache fallback")
            q.require(dot(out, a, b, c) == 0, "dot fallback")
            for i, root in enumerate(roots):
                indices = range(2*i, size, 256)
                q.require(all(abs(c[j//2]) < 3329 and (c[j//2]-root*b[j+1]) % 3329 == 0
                              for j in indices), f"cache rank={rank} case={case} i={i}")
                even = sum(a[j]*b[j] + a[j+1]*b[j+1]*root for j in indices)
                odd = sum(a[j]*b[j+1] + a[j+1]*b[j] for j in indices)
                q.require((65536*out[2*i]-even) % 3329 == (65536*out[2*i+1]-odd) % 3329 == 0,
                          f"product rank={rank} case={case} i={i}")
            tests += 1
    return tests


def counters(lib):
    lib.qpn_calls.argtypes = [ctypes.c_uint]
    lib.qpn_calls.restype = ctypes.c_ulong
    return [lib.qpn_calls(i) for i in range(13)]


def operations(libs, checked):
    report, calls = {}, {}
    for rank, level in enumerate((512, 768, 1024), 2):
        vectors = json.loads((q.v.VECTORS / f"acvp-ml-kem-{level}.json").read_bytes())
        for op in ("keyGen", "encap", "decap"):
            key = f"{level}-{op}"
            cases = vectors[op]
            q.require(len(cases) == (10 if op == "decap" else 25), key)
            extra = {"keyGen": [2*rank, rank], "encap": [2*rank+1, 0], "decap": [rank+2, 0]}[op]
            expected = [n*len(cases) for n in q.expected_calls(rank, op) + extra]
            report[key] = {"acvp_cases": len(cases), "active_profiles": [
                name for name, selected in PROFILES.items() if any(expected[ORDER.index(x)] for x in selected)]}
            if checked:
                before = {n: counters(lib) for n, lib in libs.items()}
            calls[key] = q.v.functions_and_inputs(list(libs.items()), level, op, cases)
            if checked:
                totals = {}
                for name, lib in libs.items():
                    actual = [a-b for a, b in zip(counters(lib), before[name])]
                    own = [n if kind in PROFILES[name] else 0 for kind, n in zip(ORDER, expected)]
                    vendor = [n-a for n, a in zip(expected, own)]
                    q.require(actual == vendor + own + [0], f"{name} {key} counters {actual}")
                    totals[name] = {"vendor": actual[:6], "research": actual[6:12], "fallback": actual[12]}
                report[key]["calls"] = totals
    return report, calls


def benchmark(libs, calls, seed):
    rng = random.Random(seed)
    timing = {"unit": "ns/call", "backend_order": list(libs), "pairs": 31,
              "calls_per_batch": 512, "seed": seed, "operations": {}}
    for key, group in calls.items():
        rows, orders = [], []
        for _ in range(timing["pairs"]):
            order = list(range(len(group)))
            rng.shuffle(order)
            row = [0.0]*len(group)
            for i in order:
                f, cases = group[i]
                start = time.perf_counter_ns()
                for j in range(timing["calls_per_batch"]):
                    if f(*cases[j % len(cases)]) != 0:
                        raise RuntimeError(f"timed {key} failed")
                row[i] = (time.perf_counter_ns()-start) / timing["calls_per_batch"]
            rows.append(row)
            orders.append(order)
        ratios = {name: {"median_production_over_candidate": statistics.median(r[0]/r[i] for r in rows),
                         "candidate_wins": sum(r[0] > r[i] for r in rows)}
                  for i, name in enumerate(libs) if i}
        timing["operations"][key] = {"batches": rows, "orders": orders, "ratios": ratios}
    return timing


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--ubsan", action="store_true")
    mode.add_argument("--benchmark", action="store_true")
    parser.add_argument("--seed", type=int, default=203030)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        q.admit(tmp, "neon")
        support = (SRC / "build_support.rs").read_text()
        q.require(PRODUCTION in support and ISA in support, "production profile drift")
        report = {**host(), "system": platform.system(), "arch": platform.machine(),
                  "kernel": platform.release(), "python": platform.python_version(),
                  "compiler": subprocess.check_output([q.CC, "--version"], text=True).splitlines()[0],
                  "commit": q.v.source_identity()["base_commit"], "identity": q.identity(),
                  "build_support_sha256": q.sha(SRC / "build_support.rs"),
                  "production": PRODUCTION, "target": "native-ablation", "ubsan": args.ubsan,
                  "counter_order": ORDER, "substitutions": PROFILES}
        libs, report["build"] = build(tmp, args.ubsan)
        if args.ubsan:
            report["mixed_product_checks"] = {n: compatibility(lib) for n, lib in libs.items()}
        report["complete"], calls = operations(libs, args.ubsan)
        q.require(len(calls) == 9 and sum(v["acvp_cases"] for v in report["complete"].values()) == 180,
                  "incomplete ACVP coverage")
        if args.benchmark:
            report["timing"] = benchmark(libs, calls, args.seed)
        q.require(report["identity"] == q.identity(), "input drift")
        print(json.dumps(report, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
