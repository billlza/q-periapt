"""Run this experiment with public inputs only. Usage: run.py CHECKOUT NEW_OUTPUT."""
import csv
import hashlib
import json
import os
from pathlib import Path
import platform
import statistics
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.append(str(HERE))
from fixtures import inputs


def sha(data):
    return hashlib.sha256(data).hexdigest()


def summarize(path):
    with path.open() as f:
        rows = [{k: int(v) for k, v in r.items()} for r in csv.DictReader(f)]
    if len(rows) != 480:
        raise ValueError("incomplete measurement")
    with path.with_suffix(".summary.csv").open("w", newline="") as f:
        writer = csv.writer(f, lineterminator="\n")
        writer.writerow("level uses bytes baseline_us prepared_us reduction_pct wins blocks".split())
        for level in (512, 768, 1024):
            for reuse in (0, 1, 2, 4, 8):
                cell = [r for r in rows if r["level"] == level and r["uses"] == reuse]
                if (sorted(r["block"] for r in cell) != list(range(32))
                        or sorted(r["prepared_first"] for r in cell) != [0]*16 + [1]*16
                        or len({r["context_bytes"] for r in cell}) != 1
                        or any(r["calls"] != 256 or min(r["prepared_ns"], r["baseline_ns"]) <= 0
                               for r in cell)):
                    raise ValueError("unbalanced measurement or invalid sample")
                a = [r["baseline_ns"] for r in cell]
                b = [r["prepared_ns"] for r in cell]
                ratios = [y/x for x, y in zip(a, b)]
                result = [level, reuse, cell[0]["context_bytes"], statistics.median(a)/256000,
                          statistics.median(b)/256000, 100*(1-statistics.median(ratios)),
                          sum(r < 1 for r in ratios), len(cell)]
                writer.writerow(result)
                print(path.name, *result, flush=True)


def prepare(root, out):
    out.mkdir(parents=True)
    sysdir = root / "crates/q-periapt-mlkem-native-sys"
    vendor = sysdir / "vendor/mlkem-native"
    src = sysdir / "src"
    for path, expected in json.loads((HERE / "inputs.json").read_bytes()).items():
        data = (root / path).read_bytes()
        if hashlib.sha1(f"blob {len(data)}\0".encode() + data).hexdigest() != expected:
            raise ValueError("source mismatch: " + path)
    include = '#include "src/kem.c"'
    original = (vendor / "mlkem_native.c").read_text()
    if original.count(include) != 1:
        raise ValueError("unexpected upstream compilation unit")
    (out / "mlkem_native.c").write_text(original.replace(include, include + '\n#include "prepared.h"'))
    cc = "clang"
    flags = [cc, "-Wall", "-Wextra", "-Werror", "-I.", "-I"+str(HERE),
             "-I"+str(src), "-I"+str(vendor)]
    modes = {"portable": ("mlkem_bridge_portable.c", [], [])}
    system = platform.system(), platform.machine()
    if system in (("Darwin", "arm64"), ("Linux", "aarch64")):
        isa = "armv8.4-a+sha3" if system[0] == "Darwin" else "armv8-a+nosha3"
        modes["arm"] = ("mlkem_bridge_native.c", ["-march="+isa], [("mlkem_bridge_asm.S", [])])
    elif system == ("Linux", "x86_64"):
        cpu = Path("/proc/cpuinfo").read_text()
        features = [set(l.split(":", 1)[1].split()) for l in cpu.splitlines() if l.startswith("flags")]
        if not features or not all(set("avx avx2 bmi2 ssse3 sse4_1 popcnt xsave".split()) <= row for row in features):
            raise ValueError("AVX2 prerequisites absent")
        asm = [("mlkem_bridge_x86_64_asm.S", ["-mavx2"])]
        modes["avx2"] = ("mlkem_bridge_x86_64.c", ["-march=x86-64"], asm)
        wide = set("avx512f avx512dq avx512bw avx512vl avx512vbmi avx512_vbmi2".split())
        if all(wide <= row for row in features):
            modes["chained"] = ("chained/bridge.c", ["-march=x86-64", "-I"+str(vendor/"src")],
                asm + [("chained/arithmetic.c", ["-mavx512bw"]), ("chained/codec.c", ["-mavx512bw"]),
                       ("chained/sampler.c", ["-mavx512bw", "-mavx512vbmi", "-mavx512vbmi2", "-mbmi2", "-mpopcnt"]),
                       ("chained/registers.S", ["-Wa,--fatal-warnings"])])
    else:
        raise ValueError(system)
    machine = ["sysctl", "-n", "hw.machine"] if system[0] == "Darwin" else ["lscpu"]
    info = {"source": os.environ.get("GITHUB_SHA"), "platform": platform.platform(),
            "cc": subprocess.check_output([cc, "--version"], text=True),
            "cpu": subprocess.run(machine, capture_output=True, text=True).stdout, "modes": list(modes)}
    (out / "environment.json").write_text(json.dumps(info, indent=2))
    print(info, flush=True)
    return flags, src, modes


def main(root, out):
    flags, src, modes = prepare(root, out)
    for mode, (wrapper, arch, units) in modes.items():
        for check in (True, False):
            prefix = mode + ("-ubsan" if check else "-release")
            common = flags + arch + (["-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all"] if check else ["-O3"])
            objects = []
            for i, (unit, extra) in enumerate(units):
                obj = f"{prefix}-{i}.o"
                subprocess.run([*common, *extra, "-c", str(src/unit), "-o", obj], check=True, cwd=out)
                objects.append(obj)
            cmd = [*common, f'-DWRAPPER="{wrapper}"', str(HERE/"runner.c"), *objects, "-o", prefix]
            subprocess.run(cmd, check=True, cwd=out)
            for seed in ([203040] if check else [203040, 203041]):
                path = out / f"{prefix}-{seed}.csv"
                payload = inputs(root, seed)
                with path.open("xb") as stream, path.with_suffix(".log").open("xb") as log:
                    subprocess.run([str(out/prefix), str(seed)], input=payload, stdout=stream, stderr=log, check=True)
                print("Input", seed, sha(payload), "Output", path.name, sha(path.read_bytes()), flush=True)
                if not check:
                    summarize(path)
    (out / "SHA256SUMS").write_text("".join(sha(p.read_bytes())+"  "+p.name+"\n"
        for p in sorted(out.iterdir()) if p.is_file()))


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
