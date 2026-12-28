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
import shutil
from statistics import median
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
RELEASE = "77b2b6b62b1c6ee9657cc30ad4ab739643b0ea93"
SHARED = ("split_compact", "split_direct", "split_prepared", "split_batch")
PROFILES = ("v021", "avx2", "oneshot", "split", "avx2_compact", "compact", *SHARED)
ROTATION = 2 * len(PROFILES)
COMPARISONS = (
    ("v021", "avx2"), ("v021", "oneshot"), ("v021", "split"),
    ("oneshot", "avx2"), ("oneshot", "split"), ("avx2", "split"),
    ("avx2", "avx2_compact"), ("oneshot", "compact"), ("split", "split_compact"),
    ("compact", "avx2_compact"), ("compact", "split_compact"), ("avx2_compact", "split_compact"),
    ("v021", "avx2_compact"), ("v021", "compact"), ("v021", "split_compact"),
    ("split_direct", "split_batch"), ("split_compact", "split_batch"),
    ("split_prepared", "split_batch"), ("split_direct", "split_prepared"),
    ("split_direct", "split_compact"), ("split", "split_batch"), ("v021", "split_batch"),
)
TARGETS = {"x86_64-unknown-linux-gnu": ("portable-one-shot", "portable-c")}
CASES = {"keygen": (64, 1), "encap": (64, 1), "decap": (64, 1), "reuse": (32, 1),
         "fresh": (16, 1), **{f"batch_{n}": (max(2, 128 // n), n) for n in (1, 2, 3, 4, 5, 6, 7, 8, 32, 128)},
         **{f"cycle_{n}": (32 // n, n) for n in (1, 2, 3, 4, 8, 32)}}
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
    require(name in PROFILES, "unknown profile")
    feature, path = TARGETS[host]
    features = []
    if name in ("avx2", "avx2_compact"):
        features.append("linux-x86_64-avx2")
        path = "x86_64-native-arith+fips202-avx2"
    elif name == "split" or name in SHARED:
        features.append("linux-x86_64-split")
        path = "x86_64-avx2+qp-768-one-shot"
    elif name in ("oneshot", "compact"):
        features.append(feature)
        path += "+qp-768-one-shot"
    if name.endswith("compact") or name in SHARED:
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


def parse_run(log, provider, name):
    lines = log.splitlines()
    require(lines and lines[0] == "provider," + provider, f"incorrect provider {lines[:1]}")
    require(len(lines) > 1 and lines[1] == "profile," + name, "wrong executable route")
    values = {}
    for case, count, uses, elapsed in csv.reader(lines[2:]):
        require(case in CASES and case not in values, "unexpected or duplicate case")
        require((int(count), int(uses)) == CASES[case] and int(elapsed) > 0, "invalid timing")
        values[case] = int(elapsed)
    require(list(values) == list(CASES), "missing or reordered timing")
    return values


def summarize(out):
    meta = json.loads((out / "metadata.json").read_text())
    blocks = meta["blocks"]
    require(type(blocks) is int and blocks >= ROTATION and blocks % ROTATION == 0, "need full rotations")
    require(meta["baseline"]["commit"] == RELEASE, "wrong v0.2.1 baseline")
    require(set(meta["profiles"]) == set(PROFILES), "wrong profile set")
    require(meta["sources"] == {p: digest(HERE / p) for p in FILES}, "harness digest mismatch")
    require(len(meta["affinity"]) == 1, "expected one logical CPU")
    for name in PROFILES:
        features, provider = profile(meta["host"], name)
        row = meta["profiles"][name]
        require((row["features"], row["provider"]) == (features, provider), "profile mismatch")
    shared_hash = meta["profiles"]["split_compact"]["sha256"]
    require(len(shared_hash) == 64 and all(meta["profiles"][n]["sha256"] == shared_hash for n in SHARED),
            "split batch comparisons require the same executable")
    values = {}
    with (out / "raw.jsonl").open() as f:
        for b in range(blocks):
            for i, name in enumerate(order(b)):
                recorded = f.readline()
                require(recorded, "truncated execution log")
                row = json.loads(recorded)
                require([row["block"], row["position"], row["profile"]] == [b, i, name],
                        "wrong order or missing execution")
                result = parse_run(row["stdout"], meta["profiles"][name]["provider"], name)
                for case, total in result.items():
                    count, uses = CASES[case]
                    values.setdefault((b, name, case), []).append(total / (count * uses))
        require(f.read() == "", "extra executions")
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n")
    w.writerow(["reference", "candidate", "case", "blocks", "wins", "ref_median_ns",
                "candidate_median_ns", "median_saved_pct", "ref_outer_pct", "ref_inner_pct"])
    for ref, candidate in COMPARISONS:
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


def cpu_name(cpu):
    for entry in Path("/proc/cpuinfo").read_text().split("\n\n"):
        fields = [line for line in entry.splitlines() if ":" in line]
        info = {line.split(":", 1)[0].strip(): line.split(":", 1)[1].strip() for line in fields}
        if info.get("processor") == str(cpu):
            require("avx2" in info["flags"].split(), "AVX2 not exposed on the selected CPU")
            return [line for line in fields if line.split(":", 1)[0].strip() in
                    ("model name", "microcode", "flags")]
    raise ValueError("no CPU metadata for the selected CPU")


def run(args):
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="qperiapt-sdkbench-") as temp:
        work = Path(temp).resolve()
        baseline, candidate = work / "baseline", work / "candidate"
        old = stage(args.baseline, args.baseline_ref, baseline)
        require(old["commit"] == RELEASE, "expected Q-Periapt v0.2.1 release source")
        new = stage(args.candidate, args.candidate_ref, candidate)
        require(old["vendor_inventory_sha256"] == new["vendor_inventory_sha256"]
                and old["vendor_files"] > 0, "vendor source inventories differ")
        rustc = output("rustc", "-vV", cwd=candidate)
        require(rustc == output("rustc", "-vV", cwd=baseline), "rustc mismatch")
        host = next(line[6:] for line in rustc.splitlines() if line.startswith("host: "))
        require(host in TARGETS, f"unsupported native SDK comparison host {host}")
        meta = {"baseline": old, "candidate": new, "host": host,
                "rustc": rustc, "cargo": output("cargo", "-V", cwd=candidate),
                "cc": output(os.environ.get("CC", "cc"), "--version"), "blocks": args.blocks,
                "sources": {p: digest(HERE / p) for p in FILES}, "profiles": {}, "affinity": None}
        binaries = {}
        for name in PROFILES:
            if name in SHARED[1:]:
                binaries[name] = binaries["split_compact"]
                meta["profiles"][name] = dict(meta["profiles"]["split_compact"])
                continue
            src = baseline if name == "v021" else candidate
            binaries[name], meta["profiles"][name] = build(src, work, host, name)
        for src, revision in ((baseline, old), (candidate, new)):
            require(digest(src / "Cargo.lock") == revision["lock_sha256"], "lock changed")
        cpu = min(os.sched_getaffinity(0))
        os.sched_setaffinity(0, {cpu})
        meta["affinity"] = sorted(os.sched_getaffinity(0))
        require(meta["affinity"] == [cpu], "CPU affinity not applied")
        meta["cpu"] = cpu_name(cpu)
        (out / "metadata.json").write_text(json.dumps(meta, indent=2) + "\n")
        with (out / "raw.jsonl").open("x") as journal:
            for b in range(args.blocks):
                for i, name in enumerate(order(b)):
                    log = output(binaries[name], name, cwd=work)
                    parse_run(log, meta["profiles"][name]["provider"], name)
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
    parser.add_argument("--baseline-ref", default="HEAD")
    parser.add_argument("--candidate", type=Path)
    parser.add_argument("--candidate-ref", default="HEAD")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--blocks", type=int, default=40)
    parser.add_argument("--replay", type=Path)
    args = parser.parse_args()
    if args.replay:
        replay(args.replay)
    else:
        if not (args.baseline and args.candidate and args.out):
            parser.error("--baseline, --candidate, and --out are required")
        if args.blocks < ROTATION or args.blocks % ROTATION:
            parser.error(f"--blocks must be a positive multiple of {ROTATION}")
        run(args)


if __name__ == "__main__":
    main()
