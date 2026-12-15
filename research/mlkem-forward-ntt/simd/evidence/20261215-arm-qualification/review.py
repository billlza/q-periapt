#!/usr/bin/env python3
"""Reopen the retained qualification data, reconstruct the paired changes and check provenance."""
import hashlib
import json
import math
from pathlib import Path
import statistics
import zipfile

HERE = Path(__file__).resolve().parent


def require(ok, why):
    if not ok:
        raise ValueError(why)


def paired(report, label, control):
    timing = report["timing"]
    order = timing["backend_order"]
    k = order.index(control)
    t = order.index(report["target"])
    require(len(set(order)) == len(order) and timing["calls_per_batch"] == 512, label)
    result = {}
    for key, op in timing["operations"].items():
        samples = op["batches"]
        require(len(samples) == len(op["orders"]) == timing["pairs"] == 31, key)
        require(all(sorted(x) == list(range(len(order))) for x in op["orders"]), key)
        require(all(len(row) == len(order) and all(math.isfinite(x) and x > 0 for x in row)
                    for row in samples), key)
        ratios = [row[k]/row[t] for row in samples]
        wins = sum(x > 1 for x in ratios)
        expected = op["ratios"][control]
        require(wins == expected["target_wins"] and
                math.isclose(statistics.median(ratios), expected["median_control_over_target"],
                             rel_tol=1e-12), (label, control, key))
        result[key] = [round(statistics.median(100*(1-1/x) for x in ratios), 3), wins]
    require(len(result) == 9, "incomplete operation table")
    return result


def check_report(r, manifest, checked, schedule, final):
    require(r["identity"]["manifest"] == manifest and r["ubsan"] == checked, "manifest/build")
    identity = json.dumps(r["identity"]["inputs"], sort_keys=True).encode()
    require(hashlib.sha256(identity).hexdigest() == manifest, "source digest")
    require(len(r["complete"]) == 9, "operation coverage")
    for rank, level in enumerate((512, 768, 1024), 2):
        for op, count, calls in (("keyGen", 25, [2*rank, 0, rank, rank]),
                                 ("encap", 25, [rank, rank+1, rank, rank+1]),
                                 ("decap", 10, [2*rank, rank+2, 2*rank, rank+2])):
            row = r["complete"][f"{level}-{op}"]
            require(row["acvp_cases"] == count, "ACVP case count")
            if checked:
                require(row["native_totals"] == [count * x for x in calls], "hook totals")
    if r["target"] == "matched-codec":
        require(r["codec_cases"] == 4096, "codec coverage")
        return
    require(r["forward_polynomials"] == 324 and r["signed_lane_checks"] == 129*65536,
            "forward coverage")
    require(r["operators"] == {"direct_inverse": 292, "cached_rank_products": 108}, "operators")
    require(r["bounds"][r["target"]]["layer_abs_max"][-1] == 16117, "upper bound")
    require(r["bounds"][r["target"]]["compiled_endpoints"] == 512, "witnesses")
    if schedule:
        require(r["ring_cases"] == 36, "ring")
        if checked:
            s = r["public_schedule"]
            require(s["public_patterns"] == 3, "traversal")
            if final:
                require(all(x["distinct_inputs"] == 3 for x in s["schedules"].values()),
                        "distinct public inputs")
            width = {"avx2": 16, "avx512bw": 32, "neon": 8}[r["target"]]
            steps = {"forward": 896//width, "inverse": 1024//width, "cache": 128//width}
            for rank in (2,3,4):
                steps[f"rank_{rank}"] = rank * 256//max(16, width)
            if r["target"] == "neon":
                require(r["neon_narrow_checks"] == 262144, "low words")
                if final:
                    require(r["build"]["normalization"], "missing NEON normalization")
                if r["build"].get("normalization"):
                    require(r["normalization"] == {"canonical":65536, "to_montgomery":65536},
                            "normalization")
                    steps.update(canonical=32, tomont=32)
                    for level, rank in [(512,2), (768,3), (1024,4)]:
                        for op, calls in (("keyGen",[2*rank,rank]), ("encap",[2*rank+1,0]),
                                          ("decap",[rank+2,0])):
                            row = r["complete"][f"{level}-{op}"]
                            require(row["normalization_totals"] == [row["acvp_cases"]*x for x in calls],
                                    "hook totals")
            require({k:v["steps"] for k,v in s["schedules"].items()} == steps, "step counts")


def main():
    inventory = json.loads((HERE / "inventory.json").read_text())
    summary = {}
    manifests = {}
    binaries = {}
    hosted = {}
    schedules = {}
    labels = [row["label"] for row in inventory]
    require(len(labels) == len(set(labels)), "duplicate measurement")
    require({"arm-final", "x86-final", "bw-final", "amd-final"} <= set(labels),
            "missing final platform")
    for item in inventory:
        final = item["label"].endswith("-final")
        root = HERE / item["path"]
        reports = {}
        if root.is_dir():
            for name, sha in item["sha256"].items():
                raw = (root / name).read_bytes()
                require(hashlib.sha256(raw).hexdigest() == sha, name)
                reports[name] = json.loads(raw)
        else:
            require(hashlib.sha256(root.read_bytes()).hexdigest() == item["sha256"], root.name)
            with zipfile.ZipFile(root) as z:
                require(z.testzip() is None, "ZIP CRC")
                refs = z.read("revisions.txt").decode().splitlines()
                require(refs == [item["merge"], item["tree"]], "commit")
                if item.get("status") == "failed-ubsan":
                    require(item["label"] == "arm-initial" and not item["sets"] and
                            not z.read("ubsan.json") and "timings.json" not in z.namelist(),
                            "failed qualification")
                    continue
                for pair in item["sets"]:
                    for name in [pair[0], *pair[1]]:
                        reports[name] = json.loads(z.read(name))
        previous = manifests.setdefault(item["commit"], item["manifest"])
        require(previous == item["manifest"], "cross-host source drift")
        for check, timed in item["sets"]:
            u = reports[check]
            if "neon" in item.get("artifact_name", "") and item["schedule"]:
                require(len(timed) == 2 and {reports[f]["timing"]["seed"] for f in timed} ==
                        {203030,203031}, "arm order seeds")
            check_report(u, item["manifest"], True, item["schedule"], final)
            if final and u["target"] != "matched-codec":
                schedule = u["public_schedule"]
                require(schedules.setdefault(u["target"], schedule) == schedule,
                        "different public schedules across hosts")
            for name in timed:
                r = reports[name]
                check_report(r, item["manifest"], False, item["schedule"], final)
                require(r["target"] == u["target"] and r["identity"] == u["identity"], name)
                if root.is_dir():
                    hashes = r["build"]["library_sha256"]
                    require(binaries.setdefault(r["target"], hashes) == hashes,
                            "local timed libraries changed")
                elif item["label"].split("-")[0] in ("arm", "x86", "bw") and (
                        final or item["label"].endswith("-current")):
                    hashes = r["build"]["library_sha256"]
                    require(hosted.setdefault(r["target"], hashes) == hashes,
                            "changing the schedule check changed a timed build")
                if final and r["target"] == "neon":
                    require(set(r["timing"]["backend_order"]) ==
                            {"portable-arithmetic", "neon", "wide-forward", "neon-four",
                             "neon-previous", "neon-cache", "neon-dot"}, "Arm controls")
                if r["target"] == "matched-codec":
                    require(r["matched_inputs"] == u["matched_inputs"], "codec source identity")
                label = item["label"] + "/" + name
                summary[label] = {base: paired(r, label, base)
                                  for base in r["timing"]["backend_order"] if base != r["target"]}
    print(json.dumps(summary, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
