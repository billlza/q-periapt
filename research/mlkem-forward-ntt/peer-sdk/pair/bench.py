"""Paired SDK portable ML-KEM-768 hot-path experiment with public test inputs."""
import ctypes as ct
from hashlib import sha256, shake_256
import json
from pathlib import Path
import platform
import random
from statistics import median
import subprocess
import sys
import tempfile
from time import perf_counter_ns

here = Path(__file__).resolve().parent
root = Path(sys.argv[1]).resolve()
sysdir = root / "crates/q-periapt-mlkem-native-sys"
src = sysdir / "src"
vendor = sysdir / "vendor/mlkem-native"
cases = json.loads((root / "crates/q-periapt-backends/vectors/acvp-ml-kem-768.json").read_bytes())["encap"]
if len(cases) != 25:
    raise ValueError("missing ML-KEM-768 cases")


def change(s, old, new):
    if s.count(old) != 1:
        raise ValueError(old)
    return s.replace(old, new)


def compile_unit(tmp, mode):
    dst = tmp / mode
    dst.mkdir()
    marker = '#include "src/poly_k.c"'
    include = '\n#if MLK_CONFIG_PARAMETER_SET == 768\n#include "prepared_peer.h"\n#endif'
    source = change((vendor / "mlkem_native.c").read_text(), marker, marker + include)
    (dst / "mlkem_native.c").write_text(source)
    (dst / "prepared_peer.h").write_bytes((src / "prepared_peer.h").read_bytes())
    inverse = (src / "peer_inverse.h" if mode == "candidate" else Path(sys.argv[2])).read_text()
    digest = sha256(inverse.encode()).hexdigest()
    if digest != {"control": "1012f37f1c6753a13943d6016da2f49132ebd5b8a26dc3fb410c6c6b5f41c722",
                  "candidate": "14ab7f89b1597e4a5bb8d88099b0ae708ff33a9cb8e53018f5cf3612ca47c1be"}[mode]:
        raise ValueError("inverse source mismatch")
    print("HEADER", mode, digest)
    pack = (src / "peer_pack.h").read_text()
    (dst / "peer_inverse.h").write_text(inverse)
    (dst / "peer_pack.h").write_text(pack)
    flags = ["clang", "-std=c99", "-pedantic-errors", "-Wall", "-Wextra", "-Werror", "-Wconversion",
             "-Wsign-conversion", "-Wshadow", "-Wstrict-prototypes", "-Wundef", "-I.",
             "-I"+str(src), "-I"+str(vendor)]
    output = dst / "unit.so"
    subprocess.run(flags + ["-O3", "-fPIC", "-shared", str(here/"loop.c"), "-o", str(output)], cwd=dst, check=True)
    print("BINARY", mode, sha256(output.read_bytes()).hexdigest(), flush=True)
    dll = ct.CDLL(str(output))
    dll.prepare.argtypes = [ct.c_void_p, ct.c_void_p]
    dll.batch.argtypes = [ct.c_void_p, ct.c_void_p, ct.c_void_p, ct.c_uint]
    dll.prepare.restype = dll.batch.restype = ct.c_int
    return dll


def run():
    print(platform.platform(), subprocess.check_output(["clang","--version"], text=True).splitlines()[0], flush=True)
    modes = ("control", "candidate")
    with tempfile.TemporaryDirectory() as tmp:
        libs = [compile_unit(Path(tmp), mode) for mode in modes]
        keys = b"".join(bytes.fromhex(case["ek"]) for case in cases)
        ctx = [ct.create_string_buffer(6176*25) for _ in modes]
        for lib, c in zip(libs, ctx):
            if lib.prepare(c, keys):
                raise ValueError("preparation")
        if len(set(c.raw for c in ctx)) != 1:
            raise ValueError("context mismatch")
        calls = 512
        out = [ct.create_string_buffer(calls*1120) for _ in modes]
        for seed in (203046,203047):
            order = [(0, 1), (1, 0)] * 32
            random.Random(seed).shuffle(order)
            times = []
            for i, seq in enumerate(order[:3]+order, start=-3):
                message = shake_256(f"fold-{seed}-{i}".encode()).digest(calls*32)
                t = [0]*2
                for j in seq:
                    start = perf_counter_ns()
                    status = libs[j].batch(out[j], ctx[j], message, calls)
                    t[j] = perf_counter_ns() - start
                    if status or t[j] <= 0:
                        raise ValueError("execution")
                if len(set(r.raw for r in out)) != 1:
                    raise ValueError("ciphertext or shared secret mismatch")
                if i >= 0:
                    print("BLOCK", seed, i, "".join(map(str, seq)), calls, *t)
                    times.append(t)
            for j,mode in enumerate(modes):
                print("RESULT", seed, mode, round(median(t[j] for t in times)/calls/1000,4),
                      round(100*(1-median(t[j]/t[0] for t in times)),3),
                      sum(t[j] < t[0] for t in times), len(times), flush=True)


if __name__ == "__main__":
    run()
