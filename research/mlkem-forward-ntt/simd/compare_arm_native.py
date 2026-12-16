#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Compare the shipping AArch64 ML-KEM C bridge against two arithmetic substitutions."""
import argparse
import ctypes
import importlib.util
import json
import os
from pathlib import Path
import platform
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


def hooks(forward_only):
    # Give the superseded static inline vendor wrappers private names. Preserve
    # its remaining wrappers (including sampling and codecs) and all of FIPS 202.
    names = ["ntt"]
    if not forward_only:
        names += ["intt", "poly_mulcache_compute", "poly_reduce", "poly_tomont"]
        names += [f"polyvec_basemul_acc_montgomery_cached_k{k}" for k in (2, 3, 4)]
    return "\n".join([
        "#ifndef QPN_ARM_HOOKS_H", "#define QPN_ARM_HOOKS_H",
        *(f"#define mlk_{n}_native qpn_vendor_{n}" for n in names),
        '#include "native/meta.h"',
        "#ifndef MLK_ARITH_BACKEND_AARCH64", "#error AArch64 backend required", "#endif",
        *(f"#undef mlk_{n}_native" for n in names),
        '#include "native_simd.h"', "#endif", "",
    ])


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
    for name in ("production", "wide-forward", "neon"):
        source, path = tmp / (name + ".c"), tmp / (name + ".so")
        defs, objects = [], [asm]
        prefix = '#include "mlkem_bridge_native.c"\n'
        if name != "production":
            forward = name == "wide-forward"
            (tmp / f"{name}.h").write_text(hooks(forward))
            (tmp / f"{name}_config.h").write_text(
                '#include "mlkem_config.h"\n#undef MLK_CONFIG_ARITH_BACKEND_FILE\n'
                f'#define MLK_CONFIG_ARITH_BACKEND_FILE "{name}.h"\n')
            prefix = ('#define QPN_MLKEM_BUILD_NATIVE_AARCH64\n'
                      f'#define MLK_CONFIG_FILE "{name}_config.h"\n#include "mlkem_bridge.c"\n')
            defs.append("-DQPN_FORWARD_ONLY" if forward else "-DQPN_NORMALIZE")
            if checked:
                defs.append("-DQPN_TEST_COUNT_NTT")
            objects.append(arithmetic)
        source.write_text(prefix + wrappers)
        subprocess.run([q.CC, *flags, shared, *include, *defs, source, *objects, "-o", path],
                       check=True)
        libs[name] = ctypes.CDLL(str(path), mode=ctypes.RTLD_LOCAL)
        options[name] = defs
    return libs, {"flags": flags + [shared], "defines": options,
                  "operator_flags": flags + ["-DQPN_NORMALIZE"], "assembly_flags": [ISA, "-fPIC"],
                  "sha256": {p.name: q.sha(p) for p in tmp.iterdir() if p.is_file()}}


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
                  "production": PRODUCTION, "target": "neon", "ubsan": args.ubsan,
                  "profiles": {"production": "unchanged vendor native bridge",
                               "wide-forward": "production with research forward NTT",
                               "neon": "production with six research arithmetic hooks"}}
        libs, report["build"] = build(tmp, args.ubsan)
        report["complete"], calls = q.operations(libs, "neon", args.ubsan)
        q.require(len(calls) == 9 and sum(v["acvp_cases"] for v in report["complete"].values()) == 180,
                  "incomplete ACVP coverage")
        if args.benchmark:
            report["timing"] = q.benchmark(libs, "neon", calls, args.seed)
        q.require(report["identity"] == q.identity(), "input drift")
        print(json.dumps(report, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
