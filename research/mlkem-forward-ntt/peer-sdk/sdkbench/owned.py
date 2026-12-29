#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Matched release comparisons for SDK key generation and signed runtime setup."""
import argparse
import csv
import hashlib
import json
import os
from pathlib import Path
import shutil
from statistics import median, quantiles
import subprocess
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import fresh
from run import digest, require

PROFILES = {
    "base": [], "prior_both": [fresh.POLICY, fresh.X], "head": [],
    "policy": [fresh.POLICY], "x25519": [fresh.X], "both": ["aws-lc-sdk"],
}
OLD = ("base", "prior_both")
PIN = {"root_setup": 64, "new_pin_runtime": 24, "pinned_runtime": 24, "pinned_fresh": 16}
PAIRS = (("base", "head"), ("base", "both"), ("prior_both", "both"),
         ("head", "policy"), ("head", "x25519"), ("head", "both"))
BLOCKS = 36

NATIVE_PROFILES = {
    "prior_native": [fresh.SPLIT, fresh.POLICY, fresh.X],
    "native": [fresh.SPLIT, "aws-lc-sdk"],
}
STANDARD = PROFILES, OLD, PAIRS, BLOCKS
EXTENDED = (
    PROFILES | NATIVE_PROFILES,
    OLD + ("prior_native",),
    PAIRS + (("prior_native", "native"), ("base", "native"), ("both", "native")),
    48,
)


def linux_x86(rustc):
    return "host: x86_64-unknown-linux-gnu" in rustc.splitlines()


def valid_base_provider(provider):
    if "native" in PROFILES:
        return provider == "mlkem-native-2.1.0/portable-c"
    return provider.startswith("mlkem-native-")


def with_profiles(extended, action, *args):
    global PROFILES, OLD, PAIRS, BLOCKS
    saved = PROFILES, OLD, PAIRS, BLOCKS
    PROFILES, OLD, PAIRS, BLOCKS = EXTENDED if extended else STANDARD
    try:
        return action(*args)
    finally:
        PROFILES, OLD, PAIRS, BLOCKS = saved


def harness(profile):
    template = {"base": "default", "head": "default", "prior_both": "both",
                "prior_native": "both", "native": "both"}.get(profile, profile)
    code = fresh.harness(template).decode().replace(f'"route,{template}"', f'"route,{profile}"')
    before, sep, after = code.rpartition("\n}")
    require(sep and not after.strip() and "fn main()" in before, "unexpected SDK template")
    return before + """
    separate_generation(&rt);
    #[cfg(measure_pinned_root)]
    pinned(&signature, &root);
}
""" + (HERE / "owned.inc").read_text()


def build(src, work, profile):
    example = src / "crates/q-periapt-sdk/examples/owned_cost.rs"
    example.parent.mkdir(exist_ok=True)
    target = work / ("old-target" if profile in OLD else "new-target")
    cmd = ["cargo", "build", "--locked", "--release", "-p", "q-periapt-sdk",
           "--example", "owned_cost", "--target-dir", str(target)]
    flags = "-D warnings --check-cfg=cfg(measure_pinned_root)"
    if profile not in OLD:
        flags += " --cfg measure_pinned_root"
    if PROFILES[profile]:
        cmd.extend(["--features", ",".join(PROFILES[profile])])
    with example.open("x") as out:
        out.write(harness(profile))
    try:
        subprocess.run(cmd, cwd=src, check=True, env={**os.environ, "RUSTFLAGS": flags})
        exe = work / profile
        shutil.copy2(target / "release/examples/owned_cost", exe)
        return dict(features=PROFILES[profile], source=digest(example), sha256=digest(exe),
                    size=exe.stat().st_size, flags=flags)
    finally:
        example.unlink()


def order(block):
    names = tuple(PROFILES)
    i = (block // 2) % len(names)
    half = names[i:] + names[:i]
    if block % 2:
        half = half[::-1]
    return half + half[::-1]


def parse(profile, log, provider):
    if profile in NATIVE_PROFILES:
        provider = "mlkem-native-2.1.0/x86_64-avx2+qp-768-one-shot"
    records = list(csv.reader(log.splitlines()))
    require(records[:2] == [["provider", provider], ["route", profile]], "provider/route mismatch")
    cases = {**fresh.CASES, "generate_only": 128}
    if profile not in OLD:
        cases.update(PIN)
    require(len(records) == len(cases) + 2, "case count")
    values = {}
    for (name, count), row in zip(cases.items(), records[2:]):
        require(len(row) == 4 and row[:3] == [name, str(count), "1"] and int(row[3]) > 0, name)
        values[name] = int(row[3]) / count
    return values


def summarize(folder):
    meta = json.loads((folder / "metadata.json").read_text())
    extended = "native" in meta["profiles"]
    require(not extended or linux_x86(meta.get("rustc", "")), "native host mismatch")
    return with_profiles(extended, _summarize, folder, meta)


def _summarize(folder, meta):
    require(meta["profiles"].keys() == PROFILES.keys(), "profile set mismatch")
    require(meta["blocks"] == BLOCKS and valid_base_provider(meta["provider"]), "metadata")
    for name, flags in PROFILES.items():
        record = meta["profiles"][name]
        require(record["features"] == flags and record["size"] > 0, "feature or size mismatch")
        require(record["source"] == hashlib.sha256(harness(name).encode()).hexdigest()
                and len(record["sha256"]) == 64, "workload identity mismatch")
    data = {}
    with (folder / "raw.jsonl").open() as source:
        for block in range(BLOCKS):
            for i, name in enumerate(order(block)):
                row = json.loads(source.readline())
                require([row["block"], row["position"], row["name"]] == [block, i, name], "order")
                for case, ns in parse(name, row["stdout"], meta["provider"]).items():
                    data.setdefault((name, case), [[] for _ in range(BLOCKS)])[block].append(ns)
        require(not source.read(), "unexpected records")
    with (folder / "summary.csv").open("w", newline="") as output:
        table = csv.writer(output, lineterminator="\n")
        table.writerow(["reference", "candidate", "case", "ref_ns", "candidate_ns",
                        "ref_p95_ns", "candidate_p95_ns", "saved_pct", "wins", "blocks"])
        def report(a, b, x, y):
            pairs = list(zip(data[a, x], data[b, y]))
            require(all(len(u) == len(v) == 2 for u, v in pairs), "incomplete block")
            first, second = ([ns for pair in pairs for ns in pair[i]] for i in range(2))
            saved = [100 * (1 - sum(v) / sum(u)) for u, v in pairs]
            def p95(values):
                return quantiles(values, n=100, method="inclusive")[94]
            table.writerow([a, b, y, *(round(n, 2) for n in (median(first), median(second),
                            p95(first), p95(second), median(saved))), sum(x > 0 for x in saved), BLOCKS])
        for a, b in PAIRS:
            for case in (*fresh.CASES, "generate_only"):
                report(a, b, case, case)
        for name in ("head", "both"):
            setup = [v for group in data[name, "root_setup"] for v in group]
            table.writerow(["", name, "root_setup", "", round(median(setup), 2), "",
                            round(quantiles(setup, n=100, method="inclusive")[94], 2), "", "", BLOCKS])
            for case in ("new_pin_runtime", "pinned_runtime"):
                report(name, name, "runtime", case)
            report(name, name, "fresh", "pinned_fresh")
    print((folder / "summary.csv").read_text(), end="")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("--base", type=Path)
    parser.add_argument("--work", type=Path)
    parser.add_argument("--replay", action="store_true")
    args = parser.parse_args()
    if args.replay:
        summarize(args.folder)
        return
    require(args.base and args.work, "specify a base worktree and temporary build directory")
    rustc = subprocess.check_output(["rustc", "-vV"], text=True)
    return with_profiles(linux_x86(rustc), _collect, args, rustc)


def _collect(args, rustc):
    head = HERE.parents[3]
    work = args.work.resolve()
    work.mkdir(exist_ok=True, parents=True)
    args.folder.mkdir(parents=True)
    profiles = {name: build(args.base.resolve() if name in OLD else head, work, name)
                for name in PROFILES}
    if hasattr(os, "sched_getaffinity"):
        os.sched_setaffinity(0, {min(os.sched_getaffinity(0))})
    def run(name):
        return subprocess.check_output([work / name], text=True)
    provider = run("base").splitlines()[0].split(",")[1]
    require(valid_base_provider(provider), "base provider mismatch")
    for name in PROFILES:
        parse(name, run(name), provider)
    def commit(src):
        return subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=src, text=True).strip()
    meta = dict(profiles=profiles, blocks=BLOCKS, provider=provider, base=commit(args.base),
                head=commit(head), tree=subprocess.check_output(
                    ["git", "write-tree"], cwd=head, text=True).strip(),
                rustc=rustc,
                cpu=sorted(os.sched_getaffinity(0)) if hasattr(os, "sched_getaffinity") else None)
    (args.folder / "metadata.json").write_text(json.dumps(meta, indent=2) + "\n")
    with (args.folder / "raw.jsonl").open("w") as log:
        for block in range(BLOCKS):
            for i, name in enumerate(order(block)):
                record = dict(block=block, position=i, name=name, stdout=run(name))
                log.write(json.dumps(record) + "\n")
    summarize(args.folder)


if __name__ == "__main__":
    main()
