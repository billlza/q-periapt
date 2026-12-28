#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Compare two C compilers and the AWS-LC size setting using the same SDK workload."""
import argparse
import csv
import hashlib
import io
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import fresh
from run import cpu_name, digest, output, require, stage

MODES = ("gcc-full", "gcc-small", "clang-full", "clang-small")
PAIRS = ((0, 1), (2, 3), (0, 2), (1, 3))


def sources():
    return {**fresh.sources(), "footprint.py": digest(Path(__file__)),
            "harness": hashlib.sha256(fresh.harness("both")).hexdigest()}


def order(block):
    i = (block // 2) % len(MODES)
    half = MODES[i:] + MODES[:i]
    if block % 2:
        half = half[::-1]
    return half + half[::-1]


def summarize(out):
    meta = json.loads((out / "metadata.json").read_text())
    n = meta["blocks"]
    require(type(n) is int and n >= 8 and n % 8 == 0, "incomplete rotation")
    require(meta["sources"] == sources() and len(meta["affinity"]) == 1, "wrong inputs")
    builds = meta["builds"]
    require(set(builds) == set(MODES) and len({b["sha256"] for b in builds.values()}) == 4,
            "missing distinct builds")
    for mode, build in builds.items():
        cc, size = mode.split("-")
        require(build["small"] == int(size == "small") and cc in build["cc"].lower()
                and build["bytes"] > 0 and len(build["sha256"]) == 64, "build mismatch")
    samples = {}
    with (out / "raw.jsonl").open() as journal:
        for b in range(n):
            for i, mode in enumerate(order(b)):
                row = json.loads(journal.readline())
                require([row[k] for k in ("block", "position", "mode")] == [b, i, mode],
                        "incorrect pairing")
                for case, ns in fresh.parse(row["stdout"], "both").items():
                    samples.setdefault((b, mode, case), []).append(ns)
        require(journal.read() == "", "trailing records")
    buf = io.StringIO()
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["reference", "candidate", "case", "blocks", "wins", "ref_median_ns",
                     "candidate_median_ns", "median_saved_pct", "ref_outer_pct", "ref_inner_pct",
                     "ref_stripped_bytes", "candidate_stripped_bytes"])
    for x, y in PAIRS:
        a, z = MODES[x], MODES[y]
        for case in fresh.CASES:
            ref = [median(samples[b, a, case]) for b in range(n)]
            new = [median(samples[b, z, case]) for b in range(n)]
            gains = [100 * (1 - j / i) for i, j in zip(ref, new)]
            groups = [[], []]
            for b, g in enumerate(gains):
                groups[int(order(b).index(a) > order(b).index(z))].append(g)
            writer.writerow([a, z, case, n, sum(g > 0 for g in gains),
                             *(f"{median(v):.5f}" for v in (ref, new, gains, *groups)),
                             builds[a]["bytes"], builds[z]["bytes"]])
    return buf.getvalue().encode()


def measure(out, bins, meta):
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    meta.update(cpu=cpu_name(cpu), affinity=sorted(os.sched_getaffinity(0)), sources=sources())
    require(meta["affinity"] == [cpu], "CPU affinity failed")
    for mode, path in bins.items():
        meta["builds"][mode].update(sha256=digest(path), bytes=path.stat().st_size)
    (out / "metadata.json").write_text(json.dumps(meta, indent=2) + "\n")
    with (out / "raw.jsonl").open("x") as journal:
        for block in range(meta["blocks"]):
            for i, mode in enumerate(order(block)):
                log = output(bins[mode])
                fresh.parse(log, "both")
                journal.write(json.dumps(dict(block=block, position=i, mode=mode, stdout=log)) + "\n")
            journal.flush()
    for mode, path in bins.items():
        require(digest(path) == meta["builds"][mode]["sha256"], "binary changed")
    (out / "summary.csv").write_bytes(summarize(out))
    (out / "SHA256SUMS").write_text(fresh.checksums(out))


def run(args):
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="qp-footprint-") as tmp:
        work = Path(tmp)
        src = work / "candidate"
        candidate = stage(Path.cwd(), "HEAD", src)
        rust = output("rustc", "-vV", cwd=src)
        require("host: x86_64-unknown-linux-gnu" in rust, "expected native Linux GNU")
        meta = dict(candidate=candidate, rustc=rust, cargo=output("cargo", "-V", cwd=src),
                    blocks=args.blocks, builds={}, strip=output("strip", "--version"))
        bins = {}
        for mode in (MODES[::-1] if args.reverse else MODES):
            family, size = mode.split("-")
            cc = args.clang if family == "clang" else "gcc"
            small = int(size == "small")
            os.environ.update(CC=cc, AWS_LC_SYS_SMALL=str(small))
            exe, build = fresh.build(src, work, "both")
            (build_log,) = (work / "candidate-target/release/build").glob("aws-lc-sys-*/output")
            enabled = "Size-optimized AWS-LC build enabled" in build_log.read_text()
            require(enabled == bool(small), f"AWS_LC_SYS_SMALL did not take effect for {mode}")
            bins[mode] = work / mode
            subprocess.run(["strip", "-o", bins[mode], exe], check=True)
            meta["builds"][mode] = dict(cc=output(cc, "--version"), small=small, unstripped=build)
        require(digest(src / "Cargo.lock") == candidate["lock_sha256"], "changed lock")
        measure(out, bins, meta)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--out", type=Path)
    group.add_argument("--replay", type=Path)
    parser.add_argument("--blocks", type=int, default=64)
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--reverse", action="store_true")
    args = parser.parse_args()
    if args.out:
        require(args.blocks >= 8 and args.blocks % 8 == 0, "need full rotations")
        run(args)
    out = args.out or args.replay
    require(fresh.checksums(out) == (out / "SHA256SUMS").read_text(), "result digest mismatch")
    summary = summarize(out)
    require(summary == (out / "summary.csv").read_bytes(), "replay differs")
    print(summary.decode(), end="")


if __name__ == "__main__":
    main()
