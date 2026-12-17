"""Paired portable C experiment. Run with ROOT COMPILER OUTPUT_DIRECTORY."""
import ctypes as ct
import hashlib
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys
import tempfile
import time

HERE = Path(__file__).resolve().parent
root = Path(sys.argv[1]).resolve()
cc = sys.argv[2]
out = Path(sys.argv[3]).resolve()
out.mkdir(parents=True, exist_ok=False)
sysdir = root / "crates/q-periapt-mlkem-native-sys"
src, vendor = sysdir / "src", sysdir / "vendor/mlkem-native"
n = 64
blocks = 96
order_name = sys.argv[4]
if order_name not in ("AB", "BA"):
    raise ValueError("load order")
flags = ["-std=c99", "-O3", "-pedantic-errors", "-Wall", "-Wextra", "-Werror",
         "-Wconversion", "-Wsign-conversion", "-Wshadow", "-Wundef", "-fPIC", "-shared"]


def digest(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def build(tmp, side):
    stage = tmp / side
    stage.mkdir()
    source = (vendor / "mlkem_native.c").read_text()
    marker = '#include "src/poly_k.c"'
    if source.count(marker) != 1:
        raise ValueError("SCU insertion")
    extra = '\n#if MLK_CONFIG_PARAMETER_SET == 768\n#include "prepared_peer.h"\n#include "portable_one_shot.h"\nstatic void qpn_matrix_measure(uint8_t *out, const uint8_t *rho) { mlk_polymat a; qpn_public_matrix(&a, rho); mlk_memcpy(out, &a, 4608); }\n#endif'
    (stage / "mlkem_native.c").write_text(source.replace(marker, marker + extra))
    for h in ("portable_one_shot.h", "prepared_peer.h"):
        (stage / h).write_bytes(((src if side == "A" else HERE) / h).read_bytes())
    dest = stage / "unit.so"
    subprocess.run([cc, *flags, "-I" + str(stage), "-I" + str(src), "-I" + str(vendor),
                    str(HERE / "unit.c"), "-o", str(dest)], check=True)
    subprocess.run(["objcopy", "--dump-section", ".text=" + str(stage / "code.bin"),
                    str(dest), str(stage / "copy.so")], check=True)
    (stage / "copy.so").unlink()
    return ct.CDLL(str(dest)), {p.name: digest(p) for p in sorted(stage.iterdir())}


with tempfile.TemporaryDirectory() as d:
    libs, sources = {}, {}
    for side in order_name:
        libs[side], sources[side] = build(Path(d), side)
    same = sources["A"]["unit.so"] == sources["B"]["unit.so"]
    if same and cc != "clang":
        raise ValueError("identical binaries")
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    meta = dict(load_order=order_name, cpu=cpu, platform=platform.platform(), arch=platform.machine(), flags=flags,
                cc=subprocess.check_output([cc, "--version"], text=True), sources=sources,
                same_binary=same, revision=os.environ.get("GITHUB_SHA"), n=n, blocks=blocks,
                unit=digest(HERE / "unit.c"), script=digest(Path(__file__)))
    (out / "meta.json").write_text(json.dumps(meta, indent=2) + "\n")
    (out / "cpu.txt").write_bytes(Path("/proc/cpuinfo").read_bytes().split(b"\n\n")[0])
    if cc == "clang":
        if sources["A"]["code.bin"] != sources["B"]["code.bin"]:
            raise ValueError("the compiler emitted different machine code")
        print("Identical Clang .text", sources["A"]["code.bin"])
        sys.exit(0)
    buf = ct.create_string_buffer
    pk, peer, gold, result = (buf(k * n) for k in (1184, 6176, 1120, 1120))
    matrix = buf(4608*n)
    prepared = buf(6176*n)
    rows = []
    for b in range(-4, blocks):
        data = hashlib.shake_256(f"QPN768-independent-confirm-17-{order_name}-{b}".encode()).digest(n * 96)
        coins = data[64 * n:]
        if libs["A"].generate(pk, peer, data, n) or libs["A"].measure(gold, pk, coins, n, 2):
            raise ValueError("upstream")
        reference = b"".join(peer.raw[i*6176:i*6176+4608] for i in range(n))
        modes = [0, 1, 3, 4]
        for mode in modes[b % 4:] + modes[:b % 4]:
            order = "ABBA" if (b // 2 + mode) % 2 == 0 else "BAAB"
            key = peer if mode == 1 else pk
            dest, expect = (matrix, reference) if mode == 3 else (result, gold.raw)
            if mode == 4:
                dest, expect = prepared, peer.raw
            row = dict(block=b, mode=mode, order=order, ns=[], sha256=hashlib.sha256(expect).hexdigest())
            for side in order:
                fn = libs[side].measure
                start = time.perf_counter_ns()
                rc = fn(dest, key, coins, n, mode)
                row["ns"].append(time.perf_counter_ns() - start)
                if rc or dest.raw != expect:
                    raise ValueError((b, mode, side))
            if b >= 0:
                rows.append(row)
    (out / "raw.json").write_text(json.dumps(rows, indent=1) + "\n")
    for mode in (0, 1, 3, 4):
        samples = [[sum(t for s, t in zip(r["order"], r["ns"]) if s == c) / (2*n)
                    for c in "AB"] for r in rows if r["mode"] == mode]
        print(mode, "median ns/op", *map(statistics.median, zip(*samples)),
              "paired latency reduction %", statistics.median(100*(1-b/a) for a, b in samples))
