"""Verify the retained paired measurements and reproduce the timing intervals."""
from pathlib import Path
from statistics import median
from random import Random
import json
import subprocess
import sys


def check(test, why):
    if not test:
        raise ValueError(why)


def interval(ab, ba):
    # Keep execution order balanced in each resample. These are intervals
    # over the blocks of one run, with no claim about a population of hosts.
    rng = Random(20261217)
    samples = sorted(median(rng.choices(ab, k=32) + rng.choices(ba, k=32)) for _ in range(10000))
    return [round(samples[249], 4), round(samples[9749], 4)]


def analyze(path):
    text = subprocess.check_output([sys.executable, "-ISB", str(path.parent / "run.py"), str(path / "blocks.log")])
    check(text == (path / "summary.txt").read_bytes(), "replay differs")
    rows = [line.split() for line in (path / "blocks.log").read_text().splitlines()]
    stacks = {}
    for label in ("before", "after"):
        measurements = [r for r in rows if r[0] in ("STACK", "STACK2") and r[1] == label]
        check(len(measurements) == 8, "stack observations")
        values = [int(r[-3]) for r in measurements]
        stacks[label] = [min(values), max(values)]
    report = {"first_compact_bytes": stacks}
    for mode in ("setup", "eight"):
        by_order = [[], []]
        for row in rows:
            if row[:2] == ["PAIR", mode]:
                i = int(row[3])
                a,b,c,d = map(int, row[4:])
                control, candidate = ((a+d, b+c) if not i else (b+c, a+d))
                by_order[i].append(100 * (1 - candidate/control))
        check(list(map(len, by_order)) == [32,32], "unbalanced")
        values = by_order[0] + by_order[1]
        report[mode] = {"median_reduction_pct": round(median(values),4),
                        "order_medians_pct": [round(median(r),4) for r in by_order],
                        "wins": sum(v>0 for v in values), "pairs":len(values),
                        "within_run_bootstrap_pct":interval(*by_order)}
    return report


def main():
    root = Path(__file__).resolve().parent
    results = {}
    for source in json.loads((root / "sources.json").read_text()):
        path = root / source["folder"]
        if source["folder"].endswith("failed"):
            check(not (path / "summary.txt").exists() and len((path / "blocks.log").read_text().splitlines()) == 2,
                  "incomplete control must not have results")
            continue
        results[source["folder"]] = analyze(path)
    print(json.dumps(results, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
