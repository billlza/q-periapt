"""Paired SDK portable ML-KEM-768 hot-path experiment with public test inputs."""
import ctypes as ct
from hashlib import sha256, shake_256
import itertools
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


def folded(s):
    # First butterfly takes 17-bit signed sums and differences. Fold the
    # 512 normalization into the 64 odd-side roots in Montgomery form.
    z = []
    for k in range(64, 128):
        factor = pow(17, int(f"{k:07b}"[::-1], 2), 3329)
        z.append((factor * 1441 + 1664) % 3329 - 1664)
    rows = ["    " + ", ".join(map(str, z[i:i+8])) + "," for i in range(0, 64, 8)]
    a = s.index("/* For any int16_t")
    b = s.index("    const int32_t t =", a)
    s = s[:a] + """/* |x| <= 65536. |a| <= 109051904 and |a - 3329*t| <= 218136576.
 * The quotient fits a signed 16-bit coefficient. */
static const int16_t first_root[64] = {
""" + "\n".join(rows) + """
};
static inline int16_t qpn_peer_mont(int32_t x, int16_t z)
{
    const int32_t a = x * z;
""" + s[b:]
    a = s.index("    /* Initial scale")
    b = s.index("    qpn_peer_inverse_layer(p, 4,", a)
    return s[:a] + """    /* Both legs have magnitude <= 3328 after this layer, so the
     * third-layer sums fit the centering domain (4 * 3328 < 20000).
     * From layer three onward the ordinary bounds apply. */
    for (unsigned i = 0; i < 64; ++i) {
        const int16_t z = first_root[63 - i];
        for (unsigned j = 4*i; j < 4*i+2; ++j) {
            const int32_t a = p[j], b = p[j+2];
            p[j] = qpn_peer_mont(a + b, 1441);
            p[j+2] = qpn_peer_mont(b - a, z);
        }
    }
""" + s[b:]


def split(s):
    # 41285357 = 32*1290167 + 13. Floor-divide by 32 before
    # discarding the next 22 bits. The bias handles negative x.
    return change(s, """    const uint64_t scaled = (uint64_t)(int64_t)x * 41285357u;
    return (uint32_t)(((scaled + 67108864u) >> 27) & 1023u);""",
                  """    const uint32_t y = (uint32_t)((int32_t)x + 32768);
    const uint32_t correction = (13u * y) >> 5;
    return (y * 1290167u + correction + 675564544u) >> 22;""")


def compile_unit(tmp, mode):
    dst = tmp / mode
    dst.mkdir()
    marker = '#include "src/poly_k.c"'
    include = '\n#if MLK_CONFIG_PARAMETER_SET == 768\n#include "prepared_peer.h"\n#endif'
    source = change((vendor / "mlkem_native.c").read_text(), marker, marker + include)
    (dst / "mlkem_native.c").write_text(source)
    (dst / "prepared_peer.h").write_bytes((src / "prepared_peer.h").read_bytes())
    inverse = (src / "peer_inverse.h").read_text()
    pack = (src / "peer_pack.h").read_text()
    (dst / "peer_inverse.h").write_text(folded(inverse) if mode in ("fold", "both") else inverse)
    (dst / "peer_pack.h").write_text(split(pack) if mode in ("split", "both") else pack)
    flags = ["clang", "-std=c99", "-pedantic-errors", "-Wall", "-Wextra", "-Werror", "-Wconversion",
             "-Wsign-conversion", "-Wshadow", "-Wstrict-prototypes", "-Wundef", "-I.",
             "-I"+str(src), "-I"+str(vendor)]
    if mode == "both":
        data = bytearray()
        for i, case in enumerate(cases):
            for key in ("ek", "m", "c", "k"):
                data.extend(bytes.fromhex(case[key]))
            data.extend(shake_256(f"SDK-public-{i}".encode()).digest(32 * 512))
        for profile in (["-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all"], ["-O3"]):
            subprocess.run(flags + profile + [str(here.parent / "check.c"), "-o", "verify"], cwd=dst, check=True)
            subprocess.run([str(dst/"verify")], cwd=dst, check=True, input=data)
    output = dst / "unit.so"
    subprocess.run(flags + ["-O3", "-fPIC", "-shared", str(here/"loop.c"), "-o", str(output)], cwd=dst, check=True)
    print("BINARY", mode, sha256(output.read_bytes()).hexdigest(), flush=True)
    dll = ct.CDLL(str(output))
    dll.prepare.argtypes = [ct.c_void_p, ct.c_void_p]
    dll.batch.argtypes = [ct.c_void_p, ct.c_void_p, ct.c_void_p, ct.c_uint]
    return dll


def run():
    print(platform.platform(), subprocess.check_output(["clang","--version"], text=True).splitlines()[0], flush=True)
    modes = ("current", "fold", "split", "both")
    with tempfile.TemporaryDirectory() as tmp:
        libs = [compile_unit(Path(tmp), mode) for mode in modes]
        keys = b"".join(bytes.fromhex(case["ek"]) for case in cases)
        ctx = [ct.create_string_buffer(6176*25) for _ in modes]
        for lib, c in zip(libs, ctx):
            if lib.prepare(c, keys):
                raise ValueError("preparation")
        if len(set(c.raw for c in ctx)) != 1:
            raise ValueError("context mismatch")
        calls = 256
        out = [ct.create_string_buffer(calls*1120) for _ in modes]
        for seed in (203042,203043):
            order = list(itertools.permutations(range(4))) * 2
            random.Random(seed).shuffle(order)
            times = []
            for i, seq in enumerate(order[:3]+order, start=-3):
                message = shake_256(f"fold-{seed}-{i}".encode()).digest(calls*32)
                t = [0]*4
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
