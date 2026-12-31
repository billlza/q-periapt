#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Isolate policy and X25519 costs in paired release builds on one Linux CPU."""
import argparse
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
from statistics import median
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from run import RELEASE, cpu_name, digest, output, require, stage

SPLIT = "linux-x86_64-split"
POLICY = "aws-lc-policy"
X = "aws-lc-x25519"
PROFILES = {"v021": [], "default": [], "split": [SPLIT], "policy": [SPLIT, POLICY],
            "x25519": [SPLIT, X], "both": [SPLIT, POLICY, X]}
PAIRS = (("v021", "default"), ("v021", "split"), ("default", "split"),
         ("split", "policy"), ("split", "x25519"), ("split", "both"),
         ("x25519", "both"), ("policy", "both"), ("default", "both"), ("v021", "both"))
CASES = {"verify": 24, "runtime": 24, "x25519_public": 128, "keygen": 64,
         "encap": 64, "decap": 64, "reuse": 32, "fresh": 16}
FILES = ("metadata.json", "raw.jsonl", "summary.csv")
ROTATION = 2 * len(PROFILES)


def sources():
    return {f: digest(HERE / f) for f in ("fresh.py", "fresh.rs.in", "run.py")}


def order(block):
    keys = tuple(PROFILES)
    offset = (block // 2) % len(keys)
    half = keys[offset:] + keys[:offset]
    if block % 2:
        half = half[::-1]
    return half + half[::-1]


def harness(name):
    features = PROFILES[name]
    code = (HERE / "fresh.rs.in").read_text()
    return (code.replace("PROFILE_NAME", name)
            .replace("POLICY_VERIFIER", "AwsLcPolicyVerifier" if POLICY in features else "MlDsa65")
            .replace("X_BACKEND", "AwsLcX25519" if X in features else "X25519")
            .replace("X_RESULT", '.expect("public key")' if X in features else "").encode())


def build(src, work, name):
    example = src / "crates/q-periapt-sdk/examples/fresh_cost.rs"
    example.parent.mkdir(exist_ok=True)
    target = work / (src.name + "-target")
    cmd = ["cargo", "build", "--release", "--locked", "-p", "q-periapt-sdk", "--example",
           "fresh_cost", "--target-dir", str(target)]
    if PROFILES[name]:
        cmd.extend(["--features", ",".join(PROFILES[name])])
    with example.open("xb") as out:
        out.write(harness(name))
    try:
        subprocess.run(cmd, cwd=src, check=True, env={**os.environ, "RUSTFLAGS": "-D warnings"})
        exe = work / name
        shutil.copy2(target / "release/examples/fresh_cost", exe)
        return exe, {"sha256": digest(exe), "bytes": exe.stat().st_size,
                     "features": PROFILES[name], "source": digest(example)}
    finally:
        example.unlink()


def parse(log, name):
    rows = list(csv.reader(log.splitlines()))
    backend = "x86_64-avx2+qp-768-one-shot" if SPLIT in PROFILES[name] else "portable-c"
    require(rows[:2] == [["provider", "mlkem-native-2.1.0/" + backend], ["route", name]],
            f"unexpected runtime provider or executable for {name}: {rows[:2]}")
    require(len(rows) == len(CASES) + 2, "incomplete or duplicate case list")
    values = {}
    for (case, n), row in zip(CASES.items(), rows[2:]):
        require(len(row) == 4 and row[:3] == [case, str(n), "1"] and int(row[3]) > 0,
                f"bad record for {case}")
        values[case] = int(row[3]) / n
    return values


def summarize(out):
    meta = json.loads((out / "metadata.json").read_text())
    count = meta["blocks"]
    require(type(count) is int and count >= ROTATION and count % ROTATION == 0, "incomplete rotation")
    require(meta["baseline"]["commit"] == RELEASE and meta["candidate"]["commit"] != RELEASE,
            "wrong baseline or candidate")
    require(meta["sources"] == sources() and len(meta["affinity"]) == 1, "source or affinity mismatch")
    require(set(meta["profiles"]) == set(PROFILES), "wrong profile set")
    for name, features in PROFILES.items():
        p = meta["profiles"][name]
        require(p["features"] == features and p["source"] == hashlib.sha256(harness(name)).hexdigest()
                and p["bytes"] > 0 and len(p["sha256"]) == 64, "build identity mismatch")
    samples = {}
    with (out / "raw.jsonl").open() as journal:
        for block in range(count):
            for i, name in enumerate(order(block)):
                record = json.loads(journal.readline())
                require([record[k] for k in ("block", "position", "profile")] == [block, i, name],
                        "wrong process order")
                for case, ns in parse(record["stdout"], name).items():
                    samples.setdefault((block, name, case), []).append(ns)
        require(journal.read() == "", "trailing records")
    result = io.StringIO()
    writer = csv.writer(result, lineterminator="\n")
    writer.writerow(["reference", "candidate", "case", "blocks", "wins", "ref_median_ns",
                     "candidate_median_ns", "median_saved_pct", "ref_outer_pct", "ref_inner_pct"])
    for ref, candidate in PAIRS:
        for case in CASES:
            a = [median(samples[b, ref, case]) for b in range(count)]
            z = [median(samples[b, candidate, case]) for b in range(count)]
            gains = [100 * (1 - y / x) for x, y in zip(a, z)]
            halves = [[], []]
            for b, gain in enumerate(gains):
                seq = order(b)
                halves[int(seq.index(ref) > seq.index(candidate))].append(gain)
            writer.writerow([ref, candidate, case, count, sum(g > 0 for g in gains),
                             *(f"{median(v):.5f}" for v in (a, z, gains, *halves))])
    return result.getvalue().encode()


def checksums(out):
    return "".join(f"{digest(out / f)}  {f}\n" for f in FILES)


def run(args):
    require(args.blocks >= ROTATION and args.blocks % ROTATION == 0, "need full rotations")
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="qp-fresh-") as tmp:
        work = Path(tmp)
        old, new = work / "baseline", work / "candidate"
        a, z = stage(args.baseline, "HEAD", old), stage(args.candidate, "HEAD", new)
        require(a["commit"] == RELEASE and a["vendor_files"] > 0 and
                a["vendor_inventory_sha256"] == z["vendor_inventory_sha256"], "unexpected inputs")
        rust = output("rustc", "-vV", cwd=new)
        require("host: x86_64-unknown-linux-gnu" in rust and rust == output("rustc", "-vV", cwd=old),
                "expected identical native Linux GNU toolchains")
        meta = {"baseline": a, "candidate": z, "rustc": rust, "cargo": output("cargo", "-V", cwd=new),
                "cc": output(os.environ.get("CC", "cc"), "--version"), "blocks": args.blocks,
                "profiles": {}, "sources": sources()}
        binaries = {}
        for name in PROFILES:
            binaries[name], meta["profiles"][name] = build(old if name == "v021" else new, work, name)
        for src, data in ((old, a), (new, z)):
            require(digest(src / "Cargo.lock") == data["lock_sha256"], "lock changed")
        cpu = min(os.sched_getaffinity(0))
        os.sched_setaffinity(0, {cpu})
        meta["affinity"] = sorted(os.sched_getaffinity(0))
        require(meta["affinity"] == [cpu], "CPU affinity failed")
        meta["cpu"] = cpu_name(cpu)
        (out / "metadata.json").write_text(json.dumps(meta, indent=2) + "\n")
        with (out / "raw.jsonl").open("x") as journal:
            for b in range(args.blocks):
                for i, name in enumerate(order(b)):
                    log = output(binaries[name], cwd=work)
                    parse(log, name)
                    journal.write(json.dumps({"block": b, "position": i, "profile": name,
                                              "stdout": log}) + "\n")
                journal.flush()
        for name, exe in binaries.items():
            require(digest(exe) == meta["profiles"][name]["sha256"], "binary changed")
        (out / "summary.csv").write_bytes(summarize(out))
        (out / "SHA256SUMS").write_text(checksums(out))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, default=Path("."))
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--out", type=Path)
    parser.add_argument("--blocks", type=int, default=48)
    parser.add_argument("--replay", type=Path)
    args = parser.parse_args()
    out = args.replay
    if not out:
        if not (args.out and args.baseline):
            parser.error("provide --baseline and --out, or --replay")
        run(args)
        out = args.out
    require(checksums(out) == (out / "SHA256SUMS").read_text(), "result digest mismatch")
    summary = summarize(out)
    require(summary == (out / "summary.csv").read_bytes(), "replay differs")
    print(summary.decode(), end="")


if __name__ == "__main__":
    main()
