"""Measure two concurrent callers retiring independently authenticated outboxes on one local owner."""

import argparse
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import statistics

HERE = Path(__file__).resolve().parent
suite = runpy.run_path(str(HERE.parent / "upgrade/run.py"))


def run(work, out):
    out.mkdir(mode=0o700)
    source = work / "candidate"
    engine = out / "engine"
    shutil.copytree(source / "q-periapt-continuity-0.2.0", engine)
    shutil.copytree(source / ".cargo", out / ".cargo")
    base = engine / "src/durable/messages/tests/fanout"
    shutil.copy2(HERE / "cohort.rs", base / "concurrent_ack.rs")
    with base.with_suffix(".rs").open("a") as f:
        f.write("\nmod concurrent_ack;\n")
    exe = out / "timing"
    suite["compile_one"](engine, work / "build", "q_periapt_continuity_identity_candidate", ["--lib"], exe)
    case = "durable::messages::tests::fanout::concurrent_ack::time_two_concurrent_local_ack_submissions"
    suite["execute"](exe, case, out / "timing-run", dict(os.environ))
    stdout = (out / "timing-run.stdout").read_bytes()
    rows = [
        {"block": int(b), "grouped": group == b"true", "ns": int(ns), "revisions": int(rev)}
        for b, group, ns, rev in re.findall(rb"ACK_PAIR (\d+) (false|true) (\d+) (\d+)", stdout)
    ]
    if len(rows) != 18 or any(r["ns"] <= 0 or r["revisions"] != (1 if r["grouped"] else 2) for r in rows):
        raise ValueError("incomplete owner results")
    if any(
        [(r["block"], r["grouped"]) for r in rows[2 * b : 2 * b + 2]] != [(b, b % 2 == 0), (b, b % 2 != 0)]
        for b in range(9)
    ):
        raise ValueError("paired schedule changed")
    observed = {}
    for grouped, name in ((False, "unary"), (True, "grouped")):
        times = [r["ns"] for r in rows if r["grouped"] == grouped and r["block"]]
        observed[name] = {
            "acknowledgements_per_second": len(times) * 2 * 1e9 / sum(times),
            "median_pair_ms": statistics.median(times) / 1e6,
        }
    result = {
        "source_binary_sha256": suite["sha"](exe),
        "scope": "Two synchronized local ACK callers, including queue and return",
        "warmup_blocks": 1,
        "measured_blocks": 8,
        "rows": rows,
        "statistics": observed,
        "throughput_ratio": observed["grouped"]["acknowledgements_per_second"]
        / observed["unary"]["acknowledgements_per_second"],
    }
    (out / "RESULTS.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("work", type=Path)
    p.add_argument("output", type=Path)
    args = p.parse_args()
    run(args.work.resolve(), args.output.resolve())
