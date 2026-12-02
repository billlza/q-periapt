"""Recompute the diagnostic phase totals and media occupancy from all eight original runs."""
import argparse
import itertools
import json
import runpy
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
PROFILE = runpy.run_path(str(HERE / "profile_service.py"))
READ = PROFILE["COMPARE"]["READ"]
PHASES = ("parse", "authenticated_image", "authorization_and_signatures", "execute", "persistence", "signed_reply")


def media_busy(result):
    opens = {}
    intervals = []
    for timestamp, thread, event in result["diagnostic"]:
        if event == 4:
            if thread in opens:
                raise ValueError("nested full sync on one thread")
            opens[thread] = timestamp
        elif event == 5:
            start = opens.pop(thread)
            intervals.append((start, timestamp))
    if opens or not intervals:
        raise ValueError("unmatched media sync")
    busy = end = 0
    for start, finish in sorted(intervals):
        busy += max(0, finish - max(start, end))
        end = max(end, finish)
    # Times are relative to the trace origin; compare durations, not absolute clocks.
    if not 0 < busy <= result["elapsed_ns"]:
        raise ValueError("media intervals exceed the timed service window")
    return busy


def review(directory):
    summary = PROFILE["BUILD"]["info"](directory / "SUMMARY.json")
    if set(summary) != {"cases", "purpose"} or summary["purpose"] != "diagnostic_only":
        raise ValueError("wrong diagnostic evidence kind")
    expected = set(itertools.product((0, 1), ("local", "witness"), (1, 4)))
    runs = []
    deltas = [0] * len(PHASES)
    witness_confirmations = 0
    for case in summary["cases"]:
        key = case["repeat"], case["profile"], case["lanes"]
        if key not in expected:
            raise ValueError("duplicate or unknown diagnostic run")
        expected.remove(key)
        path = directory / "{}-{}-{}".format(*key)
        result = PROFILE["BUILD"]["info"](path / "result.json")
        effects = path / "effects.zip"
        with zipfile.ZipFile(effects) as z:
            checked = READ["concurrent"](z, z.namelist(), "", result, False, True)
        if result["profile"] != case["profile"] or result["lanes"] != case["lanes"]:
            raise ValueError("profile or concurrency differs from registration")
        rebuilt = dict(repeat=key[0], profile=key[1], lanes=key[2], effects=checked["effects"],
                       effects_sha256=PROFILE["BUILD"]["sha"](effects),
                       source_sha256=PROFILE["BUILD"]["sha"](path / "result.json"),
                       **PROFILE["analyze_trace"](result))
        if rebuilt != case:
            raise ValueError("original signed-request, media, or receiver record differs")
        busy = media_busy(result)
        runs.append({"run": path.name, "effects": case["effects"], "full": case["full"],
                     "eligible": case["eligible"], "next_other_arrival_within_us": case["other_arrival_within_us"],
                     "full_busy_ns": busy, "elapsed_ns": result["elapsed_ns"]})
        if key[1:] == ("witness", 4):
            witness_confirmations += checked["effects"]
            for group in case["witness_phase_ns"].values():
                for i, value in enumerate(group["sum_ns"]):
                    deltas[i] += value
    if expected or witness_confirmations != 192:
        raise ValueError("eight original diagnostic workloads are required")
    return {"runs": sorted(runs, key=lambda r: r["run"]),
            "verified_effects": sum(r["effects"] for r in runs),
            "four_pair_witness_confirmations": witness_confirmations,
            "four_pair_witness_ns": dict(zip(PHASES, deltas, strict=True)),
            "four_pair_witness_ms_per_confirmation": {
                name: count / witness_confirmations / 1_000_000 for name, count in zip(PHASES, deltas, strict=True)}}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("directory", type=Path)
    print(json.dumps(review(p.parse_args().directory), indent=2, sort_keys=True))
