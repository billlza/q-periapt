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
    extra = '\n#if MLK_CONFIG_PARAMETER_SET == 768\n#include "prepared_peer.h"\n#include "portable_one_shot.h"\n#endif'
    (stage / "mlkem_native.c").write_text(source.replace(marker, marker + extra))
    for h in ("prepared_peer.h", "peer_inverse.h"):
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
    for side in "BA":
        libs[side], sources[side] = build(Path(d), side)
    same = sources["A"]["unit.so"] == sources["B"]["unit.so"]
    if same and not (cc == "clang" and platform.machine() == "aarch64"):
        raise ValueError("identical binaries")
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    meta = dict(cpu=cpu, platform=platform.platform(), arch=platform.machine(), flags=flags,
                cc=subprocess.check_output([cc, "--version"], text=True), sources=sources,
                same_binary=same, revision=os.environ.get("GITHUB_SHA"), n=n, blocks=96,
                unit=digest(HERE / "unit.c"), script=digest(Path(__file__)))
    (out / "meta.json").write_text(json.dumps(meta, indent=2) + "\n")
    (out / "cpu.txt").write_bytes(Path("/proc/cpuinfo").read_bytes().split(b"\n\n")[0])
    buf = ct.create_string_buffer
    pk, peer, gold, result = (buf(k * n) for k in (1184, 6176, 1120, 1120))
    rows = []
    for b in range(-4, 96):
        data = hashlib.shake_256(f"QPN768-bounded-reverse-v3-{b}".encode()).digest(n * 96)
        coins = data[64 * n:]
        if libs["A"].generate(pk, peer, data, n) or libs["A"].measure(gold, pk, coins, n, 2):
            raise ValueError("upstream")
        for mode in (b % 2, 1 - b % 2):
            order = "ABBA" if (b // 2 + mode) % 2 == 0 else "BAAB"
            row = dict(block=b, mode=mode, order=order, ns=[], sha256=hashlib.sha256(gold.raw).hexdigest())
            key = (pk, peer)[mode]
            for side in order:
                fn = libs[side].measure
                start = time.perf_counter_ns()
                rc = fn(result, key, coins, n, mode)
                row["ns"].append(time.perf_counter_ns() - start)
                if rc or result.raw != gold.raw:
                    raise ValueError((b, mode, side))
            if b >= 0:
                rows.append(row)
    (out / "raw.json").write_text(json.dumps(rows, indent=1) + "\n")
    for mode in (0, 1):
        samples = [[sum(t for s, t in zip(r["order"], r["ns"]) if s == c) / (2*n)
                    for c in "AB"] for r in rows if r["mode"] == mode]
        print(mode, "median ns/op", *map(statistics.median, zip(*samples)),
              "paired latency reduction %", statistics.median(100*(1-b/a) for a, b in samples))
