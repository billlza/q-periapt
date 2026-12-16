"""Isolate forward specialization and deferred inverse reductions."""
import os
from pathlib import Path
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from portable import bench
import compare


def configure(root, out):
    flags, src, modes = bench.variants(root, out)
    flags.append("-I" + str(HERE))
    selected = {}
    for name in ("serial_direct", "paired_direct"):
        selected[name] = modes[name]
        cfg = (out / ("cfg_" + name + ".h")).read_text()
        wrapper = (out / (name + ".c")).read_text()
        for transform, option in [("lazy", ""), ("both", "#define QP_FORWARD\n")]:
            label = name + "_" + transform
            full = cfg + option + '#define MLK_CONFIG_USE_NATIVE_BACKEND_ARITH\n#define MLK_CONFIG_ARITH_BACKEND_FILE "ntt.h"\n'
            (out / ("cfg_" + label + ".h")).write_text(full)
            path = out / (label + ".c")
            path.write_text(wrapper.replace("cfg_" + name, "cfg_" + label))
            selected[label] = (path, [], [])
    return flags, src, selected


if __name__ == "__main__":
    root = Path(sys.argv[1]).resolve()
    dest = Path(sys.argv[2]).resolve()
    dest.mkdir()
    w = dest / "validation"
    flags, src, modes = configure(root, w)
    header = (HERE.parent / "prepared.h").read_text()
    (w / "prepared.h").write_text(header.replace('#include "measure.h"', '#include "opaque.h"'))
    for profile in (["-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all"], ["-O3"]):
        subprocess.run(flags + profile + [str(HERE / "check.c"), "-o", "check"], cwd=w, check=True)
        subprocess.run([str(w / "check")], cwd=w, check=True)
    (w / "prepared.h").unlink()
    for label, (wrapper, _, _) in modes.items():
        if not label.endswith(("_lazy", "_both")):
            continue
        args = flags + ["-O2", "-fsanitize=undefined", "-fno-sanitize-recover=all",
                        '-DWRAPPER="' + str(wrapper) + '"', str(HERE.parent / "runner.c"), "-o", label]
        subprocess.run(args, cwd=w, check=True)
        path = w / (label + ".csv")
        with path.open("xb") as stream:
            subprocess.run([str(w / label), "203040"], input=bench.run.inputs(root, 203040),
                           stdout=stream, cwd=w, check=True)
        bench.run.summarize(path)
    os.environ["RUSTFLAGS"] = "-C target-cpu=native"
    os.environ["CARGO_PROFILE_RELEASE_OVERFLOW_CHECKS"] = "false"
    compare.main(root, dest / "comparison", configure)
