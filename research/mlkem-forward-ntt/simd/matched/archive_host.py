#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Replay a pinned pair of release archives only on admitted hardware."""
import argparse
import gzip
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("verify_archive", HERE / "verify_archive.py")
v = importlib.util.module_from_spec(spec)
spec.loader.exec_module(v)
q = v.q
ARCHIVES = {
    "standalone": "bea04abda08a27f1373a32749cc35f8150a1d9258fd700e11a7124a3d141dbaf",
    "cargo": "ee73d13c43093596918e3a159ea2efcf2df06491e4bb959f7dcc841bb054acc5",
}
ACTIVE = {
    "avx2": "mlkem-native-2.1.0/x86_64-native-arith+fips202-avx2",
    "chained": "mlkem-native-2.1.0/x86_64-chained-avx512",
}
BASE = ("avx2", "bmi2", "popcnt", "ssse3", "sse4.1")
WIDE = ("avx512f", "avx512vl", "avx512dq", "avx512bw", "avx512vbmi", "avx512vbmi2")


def features(tmp):
    statements = [f'puts(__builtin_cpu_supports("{name}") ? "1" : "0");' for name in BASE + WIDE]
    source = "#include <stdio.h>\nint main(void) {\n" + "\n".join(statements) + "\nreturn 0;}"
    exe = tmp / "capabilities"
    subprocess.run([q.CC, "-std=c99", "-march=x86-64", "-Werror", "-x", "c", "-", "-o", exe],
                   input=source, text=True, check=True)
    values = subprocess.check_output([exe], text=True).splitlines()
    q.require(all(n in ("0", "1") for n in values), "invalid CPU/OS capability result")
    return dict(zip(BASE + WIDE, map(int, values), strict=True))


def choose(flags):
    q.require(all(flags[name] for name in BASE), "AVX2 tier requires all CPU and OS prerequisites")
    return "chained" if all(flags[name] for name in WIDE) else "avx2"


def rust_dispatch(tmp, path, target):
    library = tmp / "libq_periapt_mlkem_native_sys.rlib"
    exe = tmp / "dispatch"
    rustc = ["rustc", "--edition=2021", "-C", "opt-level=3", "-C", "overflow-checks=yes",
             "-C", "target-cpu=x86-64", "-Dwarnings"]
    env = dict(os.environ, QPN_MLKEM_IMPLEMENTATION_ID="mlkem-native-2.1.0/x86_64-chained+avx2+portable-dispatch")
    subprocess.run([*rustc, "--crate-type=rlib", "--crate-name=q_periapt_mlkem_native_sys",
                    "--cfg", "qpn_mlkem_x86_dispatch", "--cfg", 'feature="linux-x86_64-avx2"',
                    "--cfg", 'feature="linux-x86_64-avx512"', q.v.SYS/"src/lib.rs",
                    "-L", f"native={path.parent}", "-l", "static=fixed", "-o", library], env=env, check=True)
    subprocess.run([*rustc, "--extern", f"q_periapt_mlkem_native_sys={library}",
                    HERE/"archive_dispatch.rs", "-o", exe], check=True)
    identity = subprocess.check_output([exe], text=True).strip()
    q.require(identity == ACTIVE[target], "Rust and independent compiler admission disagree")
    return {"active_id": identity, "cases_per_level": 32, "executable_sha256": q.sha(exe)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    args.output.mkdir(exist_ok=True, parents=True)
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    model = next(line.split(":", 1)[1].strip() for line in Path("/proc/cpuinfo").read_text().splitlines()
                 if line.startswith("model name"))
    with tempfile.TemporaryDirectory() as d:
        root = Path(d)
        flags = features(root)
        target = choose(flags)
        print(f"Host {model} selects {target}", flush=True)
        if target == "chained":
            v.sampler.admit(root)
        for label, expected in ARCHIVES.items():
            tmp = root / label
            tmp.mkdir()
            archive = tmp / "libfixed.a"
            path = HERE.parent / "evidence/20261216-chained-dispatch" / (label + ".a.gz")
            archive.write_bytes(gzip.decompress(path.read_bytes()))
            q.require(q.sha(archive) == expected, "fixed archive digest")
            data = {"cpu_model": model, "cpu": cpu, "features": flags, "target": target, "ubsan": False,
                    "archive_sha256": expected, "rust": rust_dispatch(tmp, archive, target)}
            libs, data["image_sha256"] = v.link(tmp, archive, False)
            (args.output/f"{label}-bridges.so").write_bytes((tmp/"bridges.so").read_bytes())
            if target == "avx2":
                del libs["chained"]
            data["complete_per_tier"], calls = q.operations(libs, target, False)
            v.public_keys(libs)
            data["public_key_checks_per_tier"] = {"valid": 75, "noncanonical": 75}
            for seed in (203032, 203033):
                data["timing"] = v.timings(calls, seed, names=list(libs))
                q.require(q.sha(archive) == expected, "archive changed during replay")
                (args.output/f"{label}-{seed}.json").write_text(json.dumps(data, sort_keys=True)+"\n")
            (args.output/f"{label}-dispatch").write_bytes((tmp/"dispatch").read_bytes())
        (args.output/"selected.txt").write_text(target+"\n")


if __name__ == "__main__":
    main()
