#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Exercise all three C bridges in one fixed ML-KEM archive on a native runner."""
import argparse
import ctypes
import importlib.util
import json
import os
from pathlib import Path
import random
import subprocess
import tempfile
import time

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("sampler", HERE / "compare_sampler.py")
sampler = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sampler)
q = sampler.q
TIERS = {"portable": "", "avx2": "avx2_", "chained": "chained_"}
OPS = {"generate": ("keypair_derand", 2, 1), "encapsulate": ("encapsulate_derand", 2, 2),
       "decapsulate": ("decapsulate", 1, 2), "check": ("check_public_key", 0, 1)}


def link(tmp, archive, ubsan):
    # This test adaptor references every bridge directly. Linking it with
    # -z defs also checks coexistence of all 36 hidden symbols in one image.
    lines = ["#include <stdint.h>"]
    for tier, tag in TIERS.items():
        for level in (512, 768, 1024):
            for op, (suffix, outputs, inputs) in OPS.items():
                name = f"qpn_mlkem_bridge_v2_0_0_{tag}{level}_{suffix}"
                types = ["uint8_t *"] * outputs + ["const uint8_t *"] * inputs
                args = ", ".join(f"{t}p{i}" for i, t in enumerate(types))
                params = ", ".join(f"p{i}" for i in range(len(types)))
                lines.extend([f"extern int {name}({args});",
                              f"int {tier}_{op}_{level}({args}) {{ return {name}({params}); }}"])
    path = tmp / "bridges.so"
    flags = ["-fsanitize=undefined", "-fno-sanitize-recover=all"] if ubsan else []
    subprocess.run([q.CC, "-std=c99", "-O3", "-fPIC", "-shared", "-Wl,-z,defs",
                    "-Wall", "-Wextra", "-Werror", *flags, "-x", "c", "-", "-x", "none",
                    str(archive), "-o", str(path)], input="\n".join(lines), text=True, check=True)
    image = ctypes.CDLL(str(path), mode=ctypes.RTLD_LOCAL)
    aliases = {}
    for tier in TIERS:
        api = type("Bridge", (), {})()
        for level in (512, 768, 1024):
            for op in OPS:
                symbol = f"{op}_{level}"
                setattr(api, symbol, getattr(image, f"{tier}_{symbol}"))
        aliases[tier] = api
    return aliases, q.sha(path)


def public_keys(libs):
    for level in (512, 768, 1024):
        data = json.loads((q.v.VECTORS / f"acvp-ml-kem-{level}.json").read_bytes())
        for lib in libs.values():
            check = getattr(lib, f"check_{level}")
            check.argtypes = [ctypes.POINTER(q.v.Byte)]
            check.restype = ctypes.c_int
            for row in data["keyGen"]:
                key = q.v.buffer(row["ek"])
                q.require(check(key) == 0, "valid public key")
                key[0] = 255
                key[1] |= 15
                q.require(check(key) == -4, "non-canonical public key")


def timings(calls, seed, *, names=None):
    names = list(TIERS) if names is None else names
    q.require(names in (list(TIERS), ["portable", "avx2"]), "unexpected timing tiers")
    rng = random.Random(seed)
    result = {"seed": seed, "pairs": 31, "calls_per_batch": 512, "backend_order": names,
              "unit": "ns/call including Python FFI", "operations": {}}
    for key, group in calls.items():
        rows, orders = [], []
        for _ in range(result["pairs"]):
            order = list(range(len(group)))
            rng.shuffle(order)
            row = [0.] * len(group)
            for i in order:
                function, cases = group[i]
                start = time.perf_counter_ns()
                for j in range(result["calls_per_batch"]):
                    if function(*cases[j % len(cases)]) != 0:
                        raise RuntimeError("benchmark failed")
                row[i] = (time.perf_counter_ns() - start) / result["calls_per_batch"]
            rows.append(row)
            orders.append(order)
        result["operations"][key] = {"orders": orders, "batches": rows,
                                     "ratios": q.ratios(rows, names, names[-1])}
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, required=True)
    parser.add_argument("--seed", type=int, default=203032)
    parser.add_argument("--ubsan", action="store_true", help="link a UBSan-instrumented input archive")
    args = parser.parse_args()
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    digest = q.sha(args.archive)
    src = q.v.SYS / "src"
    identity = {str(p.relative_to(src)): q.sha(p) for p in sorted(src.rglob("*"))
                if p.suffix in (".h", ".c", ".S")}
    report = {"cpu": cpu, "archive_sha256": digest, "sources": identity, "ubsan": args.ubsan,
              "compiler": subprocess.check_output([q.CC, "--version"], text=True).splitlines()[0],
              "cpu_model": next(line.split(":", 1)[1].strip()
                                for line in Path("/proc/cpuinfo").read_text().splitlines()
                                if line.startswith("model name"))}
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        sampler.admit(tmp)
        libs, report["image_sha256"] = link(tmp, args.archive, args.ubsan)
        report["complete_per_tier"], calls = q.operations(libs, "chained", False)
        public_keys(libs)
        report["public_key_checks_per_tier"] = {"valid": 75, "noncanonical": 75}
        if not args.ubsan:
            report["timing"] = timings(calls, args.seed)
        q.require(digest == q.sha(args.archive), "input archive changed")
        print(json.dumps(report, sort_keys=True, separators=(",", ":")))


if __name__ == "__main__":
    main()
