"""Rebuild and replay a registered service comparison using verified release packages."""

import argparse
import json
import runpy
import shutil
from pathlib import Path

HERE = Path(__file__).resolve().parent
builder = runpy.run_path(str(HERE / "build.py"))
collector = runpy.run_path(str(HERE / "collect.py"))
reader = runpy.run_path(str(HERE / "readback.py"))


def measure(design, assets, work, control):
    mode, blocks, lanes, sink = reader["DESIGNS"][design]
    work.mkdir(mode=0o700, parents=True, exist_ok=False)
    if control is None:
        control = work / "released"
        runpy.run_path(str(HERE.parent / "baseline.py"))["build"](assets, control)
    builds = work / "builds"
    observer = "diagnostic" if mode in ("diagnostic", "attribution") else "qualification"
    if mode == "shared":
        observer = mode
    prefix = "diag-" if observer == "diagnostic" else "qual-"
    arms = sorted({r["variant"] for r in collector["make_schedule"](mode, blocks, lanes)})
    revision = reader["product_revision"](design)
    for arm in arms:
        if arm == "candidate" and revision:
            latest = runpy.run_path(str(HERE / "current.py"))
            latest["build"](
                control,
                assets,
                work / "current",
                work / "cargo",
                revision,
                ordered_storage=design.startswith("ordered-"),
                grouped_storage=design.startswith("grouped-"),
            )
            builds.mkdir(exist_ok=True)
            shutil.copytree(work / "current" / observer / "qual-candidate", builds / "qual-candidate")
        else:
            builder["build"](control, assets, builds / (prefix + arm), arm, observer, work / "cargo", sink)
    collector["run"](builds, work / "runs", mode, blocks, lanes)
    archive = work / (design + ".zip")
    reader["collect"](archive, work / "runs", design, builds)
    with (work / (design + ".json")).open("x") as out:
        json.dump(reader["verify"](archive), out, sort_keys=True, indent=2)
        out.write("\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("design", choices=tuple(reader["DESIGNS"]))
    p.add_argument("assets", type=Path, help="directory with the original platform SHA256SUMS and packages")
    p.add_argument("work", type=Path, help="new private results directory")
    p.add_argument("--control", type=Path, help="reuse an existing verified baseline.py build")
    a = p.parse_args()
    measure(a.design, a.assets.resolve(), a.work.resolve(), a.control.resolve() if a.control else None)
