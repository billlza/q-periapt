"""Compare default builds and hardware-tuned builds on the same host."""
import json
import os
from pathlib import Path
import platform
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import bench as profiles_driver
import compare
import run


def configure(root, out, tuned):
    flags, src, variants = profiles_driver.configure(root, out)
    flags.append("-I" + str(HERE.parent / "transform"))
    x86 = platform.machine() == "x86_64"
    if not tuned:
        profiles = ["baseline"]
    else:
        profiles = ["host", "wide"] if x86 else ["host"]
    modes = {}
    for name in (["serial_direct", "paired_direct", "quad"] if x86 else ["serial_direct", "paired_direct"]):
        old = "cfg_" + name + ".h"
        new = "cfg_" + name + "_lazy.h"
        path = out / (name + "_lazy.c")
        cfg = (out / old).read_text()
        addition = '#define MLK_CONFIG_USE_NATIVE_BACKEND_ARITH\n#define MLK_CONFIG_ARITH_BACKEND_FILE "ntt.h"\n'
        (out / new).write_text(cfg + addition)
        wrapper = (out / (name + ".c")).read_text()
        if wrapper.count(old) != 1:
            raise ValueError("unexpected wrapper")
        path.write_text(wrapper.replace(old, new))
        for profile in profiles:
            label = profile + "_" + name
            unit, options, _ = variants[label]
            modes[label] = (unit, options, [])
            modes[label + "_lazy"] = (path, options, [])
    config = {k: v[1] for k, v in modes.items()}
    (out / "c-flags.json").write_text(json.dumps(config, indent=2) + "\n")
    (out / "rust-flags.txt").write_text(os.environ["RUSTFLAGS"] + "\n")
    return flags, src, modes


if __name__ == "__main__":
    root = Path(sys.argv[1]).resolve()
    dest = Path(sys.argv[2]).resolve()
    dest.mkdir()
    os.environ["CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS"] = "false"
    for tuned, label in ((False, "default"), (True, "native")):
        os.environ["RUSTFLAGS"] = "-C target-cpu=native" if tuned else ""
        w = dest / (label + "-validation")
        flags, src, modes = configure(root, w, tuned)
        for mode, (wrapper, extra, _) in modes.items():
            if not mode.endswith("_lazy"):
                continue
            args = flags + extra + ["-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
                                    '-DWRAPPER="' + str(wrapper) + '"',
                                    str(HERE.parent / "runner.c"), "-o", mode]
            subprocess.run(args, cwd=w, check=True)
            path = w / (mode + ".csv")
            with path.open("xb") as stream:
                subprocess.run([str(w / mode), "203040"], input=run.inputs(root, 203040),
                               stdout=stream, cwd=w, check=True)
            run.summarize(path)
        print("RUST TARGET", label, flush=True)
        compare.main(root, dest / label, lambda r, o: configure(r, o, tuned))
