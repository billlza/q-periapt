#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Compare locked Q-Periapt Rust SDK checkouts on the same native runner."""
import argparse
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import platform
import shutil
from statistics import median
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
RELEASE = "77b2b6b62b1c6ee9657cc30ad4ab739643b0ea93"
CONTROL = "879d66e438aad4b541c0cd8225085a46e54860d1"
PROFILES = ("v021", "default", "prior_oneshot", "oneshot", "prior_compact", "compact")
TARGETS = {
    "x86_64-unknown-linux-gnu": ("portable-one-shot", "portable-c"),
    "aarch64-unknown-linux-gnu": ("aarch64-one-shot", "aarch64-native-arith+fips202-v8a-scalar"),
    "aarch64-apple-darwin": ("aarch64-one-shot", "aarch64-native-arith+fips202-v84a"),
    "aarch64-unknown-linux-musl": ("portable-one-shot", "portable-c"),
}
CASES = {"keygen": (64, 1), "encap": (64, 1), "decap": (64, 1), "reuse": (32, 1),
         "fresh": (16, 1), **{f"batch_{n}": (max(2, 128 // n), n) for n in (1, 8, 32, 128)}}
FILES = ("consumer.rs.in", "direct.inc", "compact.inc", "run.py")
SOURCES = ("Cargo.toml", "Cargo.lock", "rust-toolchain.toml", "crates", "models",
           "ctstats", "services", "research/continuity-identity-candidate")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def output(*cmd, cwd=None):
    return subprocess.check_output(cmd, cwd=cwd, text=True).strip()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def order(block):
    # Rotate each pair of blocks, then reverse the first half on odd blocks.
    # Any two profiles appear as ABBA or BAAB in every block.
    pos = (block // 2) % len(PROFILES)
    half = PROFILES[pos:] + PROFILES[:pos]
    if block % 2:
        half = half[::-1]
    return half + half[::-1]


def profile(host, name):
    feature, path = TARGETS[host]
    features = []
    if name.endswith(("oneshot", "compact")):
        features.append(feature)
        path += "+qp-768-one-shot"
    if name.endswith("compact"):
        features.append("prepared-peer")
    return features, "mlkem-native-2.1.0/" + path


def stage(repo, revision, dest):
    sha = output("git", "rev-parse", "--verify", revision + "^{commit}", cwd=repo)
    tree = output("git", "rev-parse", sha + "^{tree}", cwd=repo)
    dest.mkdir()
    archive = dest.parent / (dest.name + ".tar")
    subprocess.run(["git", "archive", "--format=tar", "-o", archive, sha, "--", *SOURCES],
                   cwd=repo, check=True)
    subprocess.run(["tar", "-xf", archive], cwd=dest, check=True)
    archive.unlink()
    vendor = dest / "crates/q-periapt-mlkem-native-sys/vendor"
    inventory = vendor / "INVENTORY.sha256"
    root = vendor / "mlkem-native"
    entries = inventory.read_text().splitlines()
    for line in entries:
        expected, path = line.split("  ", 1)
        require((root / path).resolve().is_relative_to(root), "invalid vendor inventory path")
        require(digest(root / path) == expected, f"vendored source mismatch {path}")
    return {"commit": sha, "tree": tree, "lock_sha256": digest(dest / "Cargo.lock"),
            "vendor_inventory_sha256": digest(inventory), "vendor_files": len(entries)}


def build(src, work, host, name):
    features, provider = profile(host, name)
    examples = src / "crates/q-periapt-sdk/examples"
    examples.mkdir(exist_ok=True)
    for original, staged in (("consumer.rs.in", "sdkbench_versions.rs"),
                             ("compact.inc" if name.endswith("compact") else "direct.inc", "sdkbench_batch.inc")):
        with (examples / staged).open("xb") as f:
            f.write((HERE / original).read_bytes())
    target = work / (src.name + "-target")
    cmd = ["cargo", "build", "--release", "--locked", "-p", "q-periapt-sdk",
           "--example", "sdkbench_versions", "--target-dir", str(target)]
    if features:
        cmd += ["--features", ",".join(features)]
    try:
        subprocess.run(cmd, cwd=src, check=True, env={**os.environ, "RUSTFLAGS": "-D warnings"})
        exe = work / name
        shutil.copy2(target / "release/examples/sdkbench_versions", exe)
    finally:
        (examples / "sdkbench_versions.rs").unlink()
        (examples / "sdkbench_batch.inc").unlink()
    return exe, {"features": features, "provider": provider, "sha256": digest(exe)}


def parse_run(log, provider):
    lines = log.splitlines()
    require(lines and lines[0] == "provider," + provider, f"incorrect provider {lines[:1]}")
    values = {}
    for case, count, uses, elapsed in csv.reader(lines[1:]):
        require(case in CASES and case not in values, "unexpected or duplicate case")
        require((int(count), int(uses)) == CASES[case] and int(elapsed) > 0, "invalid timing")
        values[case] = int(elapsed)
    require(values.keys() == CASES.keys(), "missing timing")
    return values


def summarize(out):
    meta = json.loads((out / "metadata.json").read_text())
    blocks = meta["blocks"]
    require(type(blocks) is int and blocks >= 12 and blocks % 12 == 0, "need full rotations")
    require(meta["baseline"]["commit"] == RELEASE, "wrong v0.2.1 baseline")
    require(meta["control"]["commit"] == CONTROL, "wrong integration comparison")
    for name in PROFILES:
        features, provider = profile(meta["host"], name)
        row = meta["profiles"][name]
        require((row["features"], row["provider"]) == (features, provider), "profile mismatch")
    values = {}
    with (out / "raw.jsonl").open() as f:
        for b in range(blocks):
            for i, name in enumerate(order(b)):
                row = json.loads(next(f))
                require([row["block"], row["position"], row["profile"]] == [b, i, name],
                        "wrong order or missing execution")
                result = parse_run(row["stdout"], meta["profiles"][name]["provider"])
                for case, total in result.items():
                    count, uses = CASES[case]
                    values.setdefault((b, name, case), []).append(total / (count * uses))
        require(f.read() == "", "extra executions")
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["reference", "candidate", "case", "blocks", "wins", "ref_median_ns",
                "candidate_median_ns", "median_saved_pct", "ref_outer_pct", "ref_inner_pct"])
    for ref, candidate in (("v021", "default"), ("v021", "oneshot"), ("default", "oneshot"),
                           ("v021", "compact"), ("default", "compact"), ("oneshot", "compact"),
                           ("prior_oneshot", "oneshot"), ("prior_compact", "compact"),
                           ("v021", "prior_oneshot"), ("v021", "prior_compact")):
        for case in CASES:
            pairs = [(median(values[b, ref, case]), median(values[b, candidate, case]))
                     for b in range(blocks)]
            saved = [100 * (1 - y / x) for x, y in pairs]
            groups = [[], []]
            for b, gain in enumerate(saved):
                seq = order(b)
                groups[int(seq.index(ref) > seq.index(candidate))].append(gain)
            w.writerow([ref, candidate, case, blocks, sum(g > 0 for g in saved),
                        *(f"{v:.5f}" for v in (median(x for x, _ in pairs), median(y for _, y in pairs),
                                                median(saved), median(groups[0]), median(groups[1])))])
    return buf.getvalue().encode()


def cpu_name():
    if platform.system() == "Darwin":
        return output("sysctl", "-n", "machdep.cpu.brand_string")
    lines = Path("/proc/cpuinfo").read_text().split("\n\n")[0].splitlines()
    return [line for line in lines if line.split(":")[0].strip() in
            ("model name", "CPU implementer", "CPU part", "CPU revision", "microcode")]


def run(args):
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="qperiapt-sdkbench-") as temp:
        work = Path(temp).resolve()
        baseline, candidate = work / "baseline", work / "candidate"
        old = stage(args.baseline, args.baseline_ref, baseline)
        require(old["commit"] == RELEASE, "expected Q-Periapt v0.2.1 release source")
        parent = work / "control"
        control = stage(args.control, "HEAD", parent)
        require(control["commit"] == CONTROL, "wrong integration revision")
        new = stage(args.candidate, args.candidate_ref, candidate)
        require(control["lock_sha256"] == new["lock_sha256"], "lock differs across optimization")
        require(control["vendor_inventory_sha256"] == new["vendor_inventory_sha256"], "vendor changed")
        require(old["vendor_inventory_sha256"] == new["vendor_inventory_sha256"]
                and old["vendor_files"] > 0, "vendor source inventories differ")
        rustc = output("rustc", "-vV", cwd=candidate)
        require(rustc == output("rustc", "-vV", cwd=baseline), "rustc mismatch")
        host = next(line[6:] for line in rustc.splitlines() if line.startswith("host: "))
        require(host in TARGETS, f"unsupported native SDK comparison host {host}")
        meta = {"baseline": old, "control": control, "candidate": new, "host": host, "cpu": cpu_name(),
                "rustc": rustc, "cargo": output("cargo", "-V", cwd=candidate),
                "cc": output(os.environ.get("CC", "cc"), "--version"), "blocks": args.blocks,
                "sources": {p: digest(HERE / p) for p in FILES}, "profiles": {}, "affinity": None}
        require(output("rustc", "-vV", cwd=parent) == rustc, "control rustc mismatch")
        binaries = {}
        for name in PROFILES:
            src = baseline if name == "v021" else parent if name.startswith("prior_") else candidate
            binaries[name], meta["profiles"][name] = build(src, work, host, name)
        for src, revision in ((baseline, old), (parent, control), (candidate, new)):
            require(digest(src / "Cargo.lock") == revision["lock_sha256"], "lock changed")
        if hasattr(os, "sched_setaffinity"):
            cpu = min(os.sched_getaffinity(0))
            os.sched_setaffinity(0, {cpu})
            meta["affinity"] = sorted(os.sched_getaffinity(0))
            require(meta["affinity"] == [cpu], "CPU affinity not applied")
        (out / "metadata.json").write_text(json.dumps(meta, indent=2) + "\n")
        with (out / "raw.jsonl").open("x") as journal:
            for b in range(args.blocks):
                for i, name in enumerate(order(b)):
                    log = output(binaries[name], cwd=work)
                    parse_run(log, meta["profiles"][name]["provider"])
                    journal.write(json.dumps({"block": b, "position": i, "profile": name,
                                              "stdout": log}) + "\n")
                    journal.flush()
        for name, exe in binaries.items():
            require(digest(exe) == meta["profiles"][name]["sha256"], "binary changed")
        require(meta["sources"] == {p: digest(HERE / p) for p in FILES}, "harness changed")
        (out / "summary.csv").write_bytes(summarize(out))
        (out / "SHA256SUMS").write_text("".join(f"{digest(out / p)}  {p}\n" for p in
                                                ("metadata.json", "raw.jsonl", "summary.csv")))
    replay(out)


def replay(out):
    expected = "".join(f"{digest(out / p)}  {p}\n" for p in ("metadata.json", "raw.jsonl", "summary.csv"))
    require((out / "SHA256SUMS").read_text() == expected, "file digest mismatch")
    summary = summarize(out)
    require(summary == (out / "summary.csv").read_bytes(), "summary replay differs")
    print(summary.decode(), end="")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--control", type=Path)
    parser.add_argument("--baseline-ref", default="HEAD")
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--candidate-ref", default="HEAD")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--blocks", type=int, default=36)
    parser.add_argument("--replay", type=Path)
    args = parser.parse_args()
    if args.replay:
        replay(args.replay)
    else:
        if not (args.baseline and args.candidate and args.control and args.out):
            parser.error("--baseline, --candidate, --control and --out are required")
        if args.blocks < 12 or args.blocks % 12:
            parser.error("--blocks must be a positive multiple of 12")
        run(args)


if __name__ == "__main__":
    main()
