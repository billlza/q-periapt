"""Measure host compiler tuning separately from the portable binary control."""
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from portable import bench
import compare


def configure(root, out):
    flags, src, modes = bench.variants(root, out)
    machine = platform.machine()
    if machine == "x86_64":
        # AVX-512 is never forced. The last option is a vectorizer preference
        # and only instructions supported by the actual host are eligible.
        profiles = {"baseline": [], "host": ["-march=native"],
                    "wide": ["-march=native", "-mprefer-vector-width=512"]}
    elif machine in ("arm64", "aarch64"):
        profiles = {"baseline": [], "host": ["-mcpu=native"]}
    else:
        raise ValueError(machine)
    # Feed the same four messages to a loop in standard C and to one
    # explicitly typed four-lane compiler vector. Do not enable a new ISA.
    paired = (HERE.parent / "portable" / "keccak_pair.h").read_text()
    for old, new in (("W = 2", "W = 4"), ("vector_size(16)", "vector_size(32)"),
                     ("rc[round],rc[round]", "rc[round],rc[round],rc[round],rc[round]")):
        if paired.count(old) != 1:
            raise ValueError("unexpected paired Keccak layout")
        paired = paired.replace(old, new)
    (out / "keccak_quad.h").write_text(paired)
    flags.append("-I" + str(HERE))
    cfg = (out / "cfg_paired_direct.h").read_text()
    wrapper = (out / "paired_direct.c").read_text()
    for kind in ("quad", "lanes"):
        header = "keccak_" + kind + ".h"
        path = out / (kind + ".c")
        (out / ("cfg_" + kind + ".h")).write_text(cfg.replace("keccak_pair.h", header))
        path.write_text(wrapper.replace("cfg_paired_direct.h", "cfg_" + kind + ".h"))
        modes[kind] = (path, [], [])
    selected = {}
    config = {}
    for profile, extra in profiles.items():
        for name in ("serial_direct", "paired_direct", "lanes", "quad"):
            wrapper, _, units = modes[name]
            label = profile + "_" + name
            selected[label] = (wrapper, extra, units)
            config[label] = extra
    (out / "c-flags.json").write_text(json.dumps(config, indent=2) + "\n")
    return flags, src, selected


if __name__ == "__main__":
    root = Path(sys.argv[1]).resolve()
    dest = Path(sys.argv[2]).resolve()
    dest.mkdir()
    flags, src, modes = configure(root, dest / "validation")
    for label, (wrapper, extra, _) in modes.items():
        # Sanitize all new target settings on the same public inputs.
        # The portable control already ran the full sanitizer workload.
        if label.endswith(("_serial_direct", "_paired_direct")):
            continue
        w = dest / "validation"
        args = flags + extra + ["-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
                                '-DWRAPPER="' + str(wrapper) + '"',
                                str(HERE.parent / "runner.c"), "-o", label]
        subprocess.run(args, cwd=w, check=True)
        path = w / (label + ".csv")
        with path.open("xb") as stream:
            subprocess.run([str(w / label), "203040"], input=bench.run.inputs(root, 203040),
                           stdout=stream, cwd=w, check=True)
        bench.run.summarize(path)
    os.environ["RUSTFLAGS"] = "-C target-cpu=native"
    os.environ["CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS"] = "false"
    compare.main(root, dest / "comparison", configure)
