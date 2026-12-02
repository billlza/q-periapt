"""Run matched, serially interleaved processes. Retain every attempted result or failure."""

import argparse
import hashlib
import itertools
import json
import os
import runpy
import subprocess
import time
from pathlib import Path


def write(path, value):
    with path.open("x") as f:
        json.dump(value, f, sort_keys=True, indent=2)
        f.write("\n")


def make_schedule(mode, blocks, lanes):
    variants = ("control", "candidate") if mode in ("qualification", "shared") else ("control", "delta")
    if mode == "advice":
        variants = ("candidate", "uncached")
    pairs = []
    for b in range(blocks):
        profiles = ("local",) if mode == "components" else ("local", "witness")
        for i, profile in enumerate(profiles):
            for c in lanes:
                order = variants if (b + i) % 2 == 0 else tuple(reversed(variants))
                if mode == "attribution":
                    orders = list(itertools.permutations(("control", "shadow", "delta")))
                    order = orders[(b + 3 * i) % len(orders)]
                if mode == "components":
                    arms = ("control", "signer", "roster", "candidate")
                    square = ((0, 1, 3, 2), (1, 2, 0, 3), (2, 3, 1, 0), (3, 0, 2, 1))
                    order = [arms[k] for k in square[(b + int(c > 0) * 2) % 4]]
                pairs.extend({"block": b, "profile": profile, "lanes": c, "variant": v} for v in order)
    return pairs


def run(binaries, out, mode, blocks, lanes):
    out.mkdir(mode=0o700, parents=True)
    if mode in ("qualification", "shared"):
        candidate = json.loads((binaries / "qual-candidate/identity.json").read_bytes())
        if "ordered_redb_patch_sha256" in candidate:
            runpy.run_path(str(Path(__file__).with_name("ordered.py")))["check_volume"](out)
        if "media_group_sources" in candidate:
            runpy.run_path(str(Path(__file__).with_name("grouped.py")))["single_store"](out)
    pairs = make_schedule(mode, blocks, lanes)
    write(out / "schedule.json", pairs)
    for row in pairs:
        v = row["variant"]
        c = row["lanes"]
        p = row["profile"]
        label = f"{row['block']}-{p}-{c}-{v}"
        here = out / label
        here.mkdir(mode=0o700)
        diagnostic = mode in ("diagnostic", "attribution")
        build = binaries / (("diag-" if diagnostic else "qual-") + v)
        identity = json.loads((build / "identity.json").read_bytes())
        name = "journal_lifecycle" if c == 0 else "concurrent_service"
        exe = build / name
        pin = hashlib.sha256(exe.read_bytes()).hexdigest()
        build_mode = "shared" if mode == "shared" else ("diagnostic" if diagnostic else "qualification")
        if identity["binaries"][name] != pin or identity["variant"] != v or identity["mode"] != build_mode:
            raise ValueError("wrong observer/engine for " + label)
        cfg = {
            k: value
            for k, value in os.environ.items()
            if not k.startswith(("QPC_", "QPERIAPT_", "DYLD_", "LD_"))
        }
        cfg.update(
            QPC_JOURNAL_PROFILE=p,
            QPC_JOURNAL_OUTPUT=str(here / "result.json"),
            QPERIAPT_PUBLIC_SERVICE_EVIDENCE=str(here / "private"),
            QPC_SERVICE_LANES=str(c),
        )
        grouped = "media_group_sources" in identity
        if grouped:
            cfg["QPC_VERIFIED_MEDIA_VOLUME"] = str(out)
        case = "measure_installed_lifecycle" if not c else "measure_concurrent_service"
        args = [str(exe), "--exact", case, "--nocapture", "--test-threads=1"]
        before = time.monotonic_ns()
        with (here / "stdout").open("xb") as outlog, (here / "stderr").open("xb") as err:
            try:
                ended = subprocess.run(args, env=cfg, stdout=outlog, stderr=err, timeout=360, check=False)
                code = ended.returncode
            except subprocess.TimeoutExpired:
                code = "timeout"
        write(
            here / "run.json",
            {
                **row,
                "binary_sha256": pin,
                "test": case,
                "exit": code,
                "elapsed_ns": time.monotonic_ns() - before,
            },
        )
        print(label, code, flush=True)
        if code != 0 or b"1 passed; 0 failed; 0 ignored;" not in (here / "stdout").read_bytes():
            raise RuntimeError(f"cohort {label} failed; original output retained")
        if c and "ordered_redb_patch_sha256" in identity:
            syncs = json.loads((here / "result.json").read_bytes())["backend_io"]
            if len(syncs) != (8 if grouped else 5) or not 0 < syncs[4] <= syncs[2] // 2:
                raise ValueError(f"cohort {label} did not exercise the specified storage implementation")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("binaries", type=Path)
    p.add_argument("out", type=Path)
    p.add_argument(
        "mode", choices=("diagnostic", "attribution", "qualification", "advice", "components", "shared")
    )
    p.add_argument("--blocks", type=int, required=True)
    p.add_argument("--lanes", type=int, nargs="+", default=[0])
    a = p.parse_args()
    if a.blocks < 1 or any(c not in (0, 1, 4, 8) for c in a.lanes) or len(set(a.lanes)) != len(a.lanes):
        p.error("choose positive blocks and unique supported lane counts")
    run(a.binaries.resolve(), a.out.resolve(), a.mode, a.blocks, a.lanes)
