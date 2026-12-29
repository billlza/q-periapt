"""ABBA/BAAB across fresh processes on the same runner. Invoke via artifact/python-run.sh."""
import csv
import io
import os
from pathlib import Path
from statistics import median
import subprocess
import sys

out = Path(sys.argv[1])
build = Path(sys.argv[2]) if len(sys.argv) == 3 else None
providers = ("default", "aws")
roles = ("base", "candidate")
cases = ("cold_first", "recurring", "alternating")
modes = ("single_runtime", "dual_runtime")
abi_blocks, java_blocks = 32, 6


def order(b):
    return roles + roles[::-1] if b % 2 == 0 else roles[::-1] + roles


def execute():
    with (out / "abi.csv").open("x") as f:
        f.write("provider,block,position,role,case,count,new_ns,close_ns\n")
        for b in range(abi_blocks):
            for p in providers[::1 if b % 2 == 0 else -1]:
                for i, role in enumerate(order(b)):
                    binary = build / role / p / "repeated_root"
                    data = subprocess.check_output([binary], text=True, timeout=30)
                    lines = list(csv.reader(io.StringIO(data), delimiter="\t"))
                    assert lines[0] == ["case", "pairs", "new_total_ns", "close_total_ns"]
                    for line in lines[1:]:
                        f.write(f"{p},{b},{i},{role}," + ",".join(line) + "\n")

    java = Path(os.environ["JAVA_HOME"]) / "bin/java"
    fixture = Path("../base/bindings/signed-policy-vectors.json").resolve(strict=True)
    with (out / "jvm.csv").open("x") as f, (out / "loaded.txt").open("x") as loads:
        f.write("compiler,provider,block,position,role,mode,index,ns\n")
        for b in range(java_blocks):
            for cc in (("gcc", "clang") if b % 2 == 0 else ("clang", "gcc")):
                for p in providers[::1 if b % 2 == 0 else -1]:
                    for i, role in enumerate(order(b)):
                        lib = (build / role / p / cc).resolve(strict=True)
                        run = f"{cc},{p},{b},{i},{role}"
                        args = [java, "-Xms96m", "-Xmx96m", "-XX:+UseSerialGC",
                                f"-Djava.library.path={lib}", "-cp", build / role / "classes",
                                "dev.qperiapt.android.QPeriaptSDKTest", fixture]
                        proc = subprocess.run(args, text=True, capture_output=True, timeout=60,
                                              env={**os.environ, "LD_DEBUG": "libs"})
                        if proc.returncode:
                            raise RuntimeError(run + " JVM failed: " + proc.stderr[-2000:])
                        for name in ("libq_periapt_ffi_abi2.so", "libqperiapt_jni_abi2.so"):
                            paths = [s.split("calling init: ", 1)[1].strip()
                                     for s in proc.stderr.splitlines()
                                     if "calling init: " in s and s.rstrip().endswith("/" + name)]
                            if paths != [str(lib / name)]:
                                raise RuntimeError(f"{run} expected {lib / name}, saw {paths}")
                            loads.write(f"{run},{paths[0]}\n")
                        header, *lines = proc.stdout.splitlines()
                        assert header == "mode,index,ns"
                        for line in lines:
                            f.write(f"{run},{line}\n")
                        f.flush()


def collect():
    groups = {}

    def add(key, b, i, role, elapsed):
        assert role == order(b)[i] and elapsed > 0
        group = groups.setdefault(key, {})
        assert (b, i) not in group
        group[b, i] = elapsed

    with (out / "abi.csv").open() as stream:
        rows = csv.reader(stream)
        next(rows)
        for b in range(abi_blocks):
            for p in providers[::1 if b % 2 == 0 else -1]:
                for i, role in enumerate(order(b)):
                    for case in cases:
                        count = 1 if case == "cold_first" else 128
                        *meta, new, close = next(rows)
                        assert meta == [p, str(b), str(i), role, case, str(count)]
                        assert int(close) > 0
                        add(("abi", p, case), b, i, role, int(new) / count)
        assert next(rows, None) is None

    with (out / "jvm.csv").open() as stream:
        rows = csv.reader(stream)
        next(rows)
        for b in range(java_blocks):
            for cc in (("gcc", "clang") if b % 2 == 0 else ("clang", "gcc")):
                for p in providers[::1 if b % 2 == 0 else -1]:
                    for i, role in enumerate(order(b)):
                        for mode in modes:
                            prefix = [cc, p, str(b), str(i), role, mode]
                            samples = []
                            for idx in range(-1, 768):
                                *meta, ns = next(rows)
                                assert meta == prefix + [str(idx)] and int(ns) > 0
                                if idx >= 0:
                                    samples.append(int(ns))
                            # First call of each mode stays separate in the raw file.
                            add((cc, p, mode), b, i, role, sum(samples) / len(samples))
                            add((cc, p, mode + "_p95"), b, i, role, sorted(samples)[729])
        assert next(rows, None) is None
    return groups


def report():
    # Mean of the two process statistics per arm and block, then paired medians.
    yield "target,provider,case,base_us,candidate_us,paired_pct,wins,blocks"
    for (target, p, case), group in sorted(collect().items()):
        blocks = abi_blocks if target == "abi" else java_blocks
        by_role = {role: [] for role in roles}
        for b in range(blocks):
            for role in roles:
                values = [group[b, i] for i, r in enumerate(order(b)) if r == role]
                by_role[role].append(sum(values) / 2000)
        a, z = (by_role[role] for role in roles)
        savings = [100 * (1 - y/x) for x, y in zip(a, z)]
        yield (f"{target},{p},{case},{median(a):.3f},{median(z):.3f},"
               f"{median(savings):+.3f},{sum(v > 0 for v in savings)},{blocks}")


if build:
    execute()
text = "\n".join(report()) + "\n"
if build:
    (out / "summary.csv").write_text(text)
print(text, end="")
