"""Isolated Linux x86-64 public KEM experiment. No change to Cargo or production dispatch."""
from pathlib import Path
from statistics import median
import csv
import ctypes as ct
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
root, cc, dest = sys.argv[1:]
sysdir = Path(root).resolve() / "crates/q-periapt-mlkem-native-sys"
vendor = sysdir / "vendor/mlkem-native"
results = Path(dest).resolve()
results.mkdir(exist_ok=True, parents=True)


def require(ok, label):
    if not ok:
        raise ValueError(label)


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


require(platform.system() == "Linux" and platform.machine() == "x86_64", "Linux x86-64 required")
core = min(os.sched_getaffinity(0))
os.sched_setaffinity(0, {core})
require(os.sched_getaffinity(0) == {core}, "CPU binding")
cpus = [dict(line.split(":", 1) for line in block.splitlines() if ":" in line)
        for block in Path("/proc/cpuinfo").read_text().strip().split("\n\n")]
cpu, = [m for record in cpus if (m := {k.strip(): v.strip() for k, v in record.items()})["processor"] == str(core)]
# Linux exposes AVX to userspace after enabling XMM/YMM context switching.
want = {"xsave", "avx", "avx2", "popcnt", "bmi2", "ssse3", "sse4_1"}
require(want <= set(cpu["flags"].split()), "missing CPU or OS support")
compiler = subprocess.check_output([cc, "--version"], text=True)
print(cpu["model name"], "logical CPU", core, compiler.splitlines()[0], flush=True)
metadata = {"core": core, "cpu": cpu["model name"], "compiler": compiler,
            "features": sorted(want), "kernel": platform.release(), "python": sys.version}
vecfile = Path(root) / "crates/q-periapt-backends/vectors/acvp-ml-kem-768.json"
cases = json.loads(vecfile.read_bytes())["encap"]
require(len(cases) == 25, "fixture count")
keys = [bytes.fromhex(c["ek"]) for c in cases]
inputs = b"".join(k + bytes.fromhex(c["m"]) for k, c in zip(keys, cases))
expected = b"".join(bytes.fromhex(c[k]) for c in cases for k in ("c", "k"))
require(len(inputs) == 25*1216 and len(expected) == 25*1120, "fixture width")
metadata["hashes"] = {p.name: sha(p) for p in (vecfile, vendor/"mlkem_native.c",
    sysdir/"src/prepared_peer.h", HERE/"matrix.h", HERE/"record.h", HERE/"driver.c", HERE/"run.py")}


def build(d, flags):
    source = (vendor / "mlkem_native.c").read_text()
    marker = '#include "src/poly_k.c"'
    require(source.count(marker) == 1, "expected the pinned source layout")
    (d / "mlkem_native.c").write_text(source.replace(marker, marker + """
#if MLK_CONFIG_PARAMETER_SET == 768
#include "prepared_peer.h"
#include "matrix.h"
#include "record.h"
#endif"""))
    common = [cc, "-march=x86-64", "-mno-avx", "-mno-avx2", "-fPIC", "-Wall", "-Wextra",
              "-Werror", "-I" + str(d), "-I" + str(HERE), "-I" + str(sysdir / "src"),
              "-I" + str(vendor)]
    asm = d / "asm.o"
    subprocess.run([*common, "-mavx2", "-c", sysdir/"src/mlkem_bridge_x86_64_asm.S", "-o", asm], check=True)
    target = d / "library.so"
    subprocess.run([*common, "-std=c99", "-pedantic-errors", "-Wconversion", "-Wsign-conversion",
                    "-Wshadow", "-Wpointer-arith", "-Wmissing-prototypes", "-Wstrict-prototypes",
                    "-Wundef", "-fvisibility=hidden", *flags, "-shared", HERE/"driver.c", asm,
                    "-o", target], check=True)
    print("flags", flags, "asm", sha(asm), "shared object", sha(target), flush=True)
    lib = ct.CDLL(str(target))
    lib.qp_batch.argtypes = [ct.c_uint, ct.c_uint, ct.c_void_p, ct.c_void_p]
    lib.qp_batch.restype = ct.c_int
    lib.qp_record.argtypes = [ct.c_void_p]*3
    lib.qp_record.restype = ct.c_int
    return lib


def verify(lib):
    a, b = ct.create_string_buffer(4640), ct.create_string_buffer(4640)
    for i in range(1185+1024):
        if i < 1185:
            k = bytearray(1152) + bytes.fromhex("4d93") + bytes(30)
            if i < 1184:
                k[i] ^= 1
        else:
            k = keys[i % 25][:1152] + hashlib.sha3_256(i.to_bytes(4, "little")).digest()
        buf = ct.create_string_buffer(b"!" * (i % 32) + k)
        ptr = ct.byref(buf, i % 32)
        require(lib.qp_record(ptr, a, b) == 0, "valid public key")
        require(a.raw == b.raw and b.raw[4608:] == hashlib.sha3_256(k).digest(), ("record", i))
    for side in (0, 1):
        buf = ct.create_string_buffer(25*1120)
        require(lib.qp_batch(side, 25, inputs, buf) == 0 and buf.raw == expected, "ACVP")
        for i in range(768):
            for x in (3329, 4095):
                k = bytearray(1216)
                pos = (i//2)*3
                k[pos:pos+3] = (x << (12*(i % 2))).to_bytes(3, "little")
                require(lib.qp_batch(side, 1, bytes(k), buf) == -4, ("noncanonical key", i, x))
    aa, bb = ct.create_string_buffer(25*1120), ct.create_string_buffer(25*1120)
    for i in range(512):
        coins = hashlib.shake_256(b"public-encapsulation-batch" + i.to_bytes(4, "little")).digest(25*32)
        data = b"".join(k + coins[j*32:(j+1)*32] for j, k in enumerate(keys))
        require(lib.qp_batch(0, 25, data, aa) == 0 and lib.qp_batch(1, 25, data, bb) == 0
                and aa.raw == bb.raw, ("ciphertext or shared secret", i))
    print("PASS 2209 raw matrices and digests, 25 ACVP, 12800 paired outputs, 1536 invalid keys per arm", flush=True)


def benchmark(lib):
    calls = 300
    data = ct.create_string_buffer(calls * 1120)
    oracle = expected * (calls // 25)

    def call(side):
        ct.memset(ct.addressof(data), 0xa5, len(data))
        run = lib.qp_batch
        t = time.perf_counter_ns()
        rc = run(side, calls, inputs, data)
        elapsed = time.perf_counter_ns() - t
        require(rc == 0 and data.raw == oracle, "timed output mismatch")
        return elapsed

    for c in "ABBA" * 4:
        call(int(c == "B"))
    rows = []
    with (results / "paired.csv").open("x", newline="") as out:
        writer = csv.writer(out)
        writer.writerow("block order calls t1_ns t2_ns t3_ns t4_ns a_us b_us reduction_pct".split())
        for block in range(96):
            order = "ABBA" if block % 2 == 0 else "BAAB"
            ts = [call(int(c == "B")) for c in order]
            a, b = [sum(t for t, k in zip(ts, order) if k == c) / (2000 * calls) for c in "AB"]
            row = (block, order, calls, *ts, a, b, 100*(1-b/a))
            writer.writerow(row)
            rows.append(row)
    report = {"a_us": median(r[-3] for r in rows), "b_us": median(r[-2] for r in rows),
              "paired_reduction_pct": median(r[-1] for r in rows),
              "wins": sum(r[-1] > 0 for r in rows), "blocks": len(rows)}
    for s in ("ABBA", "BAAB"):
        report[s] = median(r[-1] for r in rows if r[1] == s)
    print(json.dumps(report), flush=True)
    (results/"measurement.json").write_text(json.dumps(dict(report=report, environment=metadata), indent=2) + "\n")


for profile in (["-O2", "-fsanitize=undefined", "-fsanitize-undefined-trap-on-error"], ["-O3"]):
    with tempfile.TemporaryDirectory() as tmp:
        obj = build(Path(tmp), profile)
        verify(obj)
        if profile == ["-O3"]:
            benchmark(obj)
