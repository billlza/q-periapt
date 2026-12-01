"""Collect only published workload fields and synthetic effects, then independently recompute the comparison."""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import runpy
from statistics import median
import tempfile
import zipfile

HERE = Path(__file__).resolve().parent
baseline = runpy.run_path(str(HERE.parent / "baseline_readback.py"))
require = baseline["require"]


def schedule():
    for b in range(4):
        for kind in ("lifecycle", "fanout"):
            for profile in ("local", "witness"):
                for variant in (("control", "delta") if b in (0, 3) else ("delta", "control")):
                    yield b, kind, profile, variant


def label(row):
    return "-".join(map(str, row))


def collect(source, builds, target):
    with zipfile.ZipFile(target, "x", compression=zipfile.ZIP_DEFLATED) as z:
        z.write(builds / "binaries.json", "binaries.json")
        for row in schedule():
            _, kind, profile, variant = row
            name = label(row)
            work = source / name
            for file in ("result.json", "stdout", "stderr", "measurement.json"):
                z.write(work / file, name + "/" + file)
            fanout = kind == "fanout"
            private = work / ("private-account" if fanout else "private")
            peers = ["responder", "responder-2"] if fanout else ["responder"]
            for i, peer in enumerate(peers):
                for file in sorted((private / peer / "measured-effects").iterdir()):
                    require(re.fullmatch("[0-9a-f]{64}", file.name) and file.is_file() and not file.is_symlink(),
                            "unexpected public effect record")
                    prefix = f"{i}/" if fanout else ""
                    z.write(file, f"{name}/effects/{prefix}{file.name}")
            if fanout:
                accounts = [(private / owner / "local-account").read_bytes() for owner in ["initiator", *peers]]
                require(all(len(a) == 32 for a in accounts), "invalid public account identifier")
                z.writestr(f"{name}/context.json", json.dumps({"owner_accounts": list(map(list, accounts))}))


def verify(archive):
    require(hashlib.sha256(baseline["REFERENCE"].read_bytes()).hexdigest() == baseline["REFERENCE_SHA"],
            "incorrect historical readback code")
    groups = defaultdict(list)
    effects_count = controls = 0
    with tempfile.TemporaryDirectory() as temp, zipfile.ZipFile(archive) as z:
        validators = baseline["validators"](Path(temp))
        require(z.testzip() is None and len(z.namelist()) == len(set(z.namelist())), "invalid archive")
        expect = {"binaries.json"}
        binaries = json.loads(z.read("binaries.json"))
        require(set(binaries) == {"control", "delta"} and all(set(b) == {"lifecycle", "fanout"} and
                all(re.fullmatch("[0-9a-f]{64}", v) for v in b.values()) for b in binaries.values()), "invalid binaries")
        for row in schedule():
            block, kind, profile, variant = row
            name = label(row)
            def read(path):
                expect.add(f"{name}/{path}")
                return z.read(f"{name}/{path}")
            stdout = read("stdout")
            require(re.search(rb"^test result: ok\. 1 passed; 0 failed; 0 ignored;", stdout, re.M)
                    and read("stderr") == b"", "workload failed")
            raw = read("result.json")
            value = json.loads(raw)
            measurement = json.loads(read("measurement.json"))
            require(measurement["result_sha256"] == hashlib.sha256(raw).hexdigest()
                    and all(measurement[k] == v for k, v in zip(("block","kind","profile","variant"), row))
                    and value["profile"] == profile and value["completed"], "run identity mismatch")
            def records(tag):
                return [json.loads(s) for s in re.findall(tag + rb" (.+)$", stdout, re.M)]
            trace, phases = records(b"OPERATION_RESOURCE_SPAN"), records(b"OPERATION_RESOURCE_PHASE")
            prefix = name + "/effects/"
            files = {p[len(prefix):]: read(p[len(name)+1:]) for p in z.namelist() if p.startswith(prefix)}
            ctx = json.loads(read("context.json")) if kind == "fanout" else None
            args = kind, value, trace, phases, files, ctx
            validators["validate"](*args)
            controls += len(validators["negative_controls"](*args))
            effects_count += len(files)
            whole, = [p for p in phases if p["phase"] == "ordinary-workload"]
            require(whole == measurement["phase"], "phase differs")
            counted, = re.findall(rb"^STUDY_REDB_IO ordinary-workload (\d+ \d+ \d+ \d+)$", stdout, re.M)
            io = dict(zip(("write_bytes", "write_calls", "sync_calls", "sync_ns"), map(int, counted.split()), strict=True))
            require(io == measurement["redb"], "backend counters differ")
            latency = [s["elapsed_ns"] for s in trace if s["operation"] == "send_confirmed"
                       and s["outcome"]["epoch"] == 1 and s["outcome"]["payload_bytes"] == 1024
                       and s["outcome"]["associated_data_bytes"] == 32]
            require(len(latency) == (8 if kind == "lifecycle" else 0), "latency stratum differs")
            groups[f"{kind}-{profile}-{variant}"].append({
                "block":block, **io, "elapsed_ns":whole["elapsed_ns"], "deliveries":whole["confirmed_deliveries"],
                "witness_requests":whole["witness_after"]["requests"] - whole["witness_before"]["requests"],
                "witness_bytes":whole["witness_after"]["framed_bytes"] - whole["witness_before"]["framed_bytes"],
                "epoch1_1024B_32B_AD_ns":latency})
        require(expect == set(z.namelist()) and effects_count == 1200 and controls == 800,
                "unexpected archive members or incomplete application checks")
    result = {}
    for name, intervals in sorted(groups.items()):
        latencies = [n for r in intervals for n in r["epoch1_1024B_32B_AD_ns"]]
        totals = {k:sum(r[k] for r in intervals) for k in
                  ("elapsed_ns","deliveries","write_bytes","write_calls","sync_calls","sync_ns","witness_requests","witness_bytes")}
        result[name] = {"intervals":intervals, "totals":totals,
                        "deliveries_per_second":totals["deliveries"] * 1e9 / totals["elapsed_ns"]}
        if latencies:
            result[name]["latency"] = {"n":len(latencies), "median_ms":median(latencies)/1e6, "max_ms":max(latencies)/1e6}
    return {"archive_sha256":hashlib.sha256(archive.read_bytes()).hexdigest(), "binaries":binaries, "groups":result,
            "verified_effect_records":effects_count, "altered_observation_controls":controls, "paired_blocks":4}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("archive", type=Path)
    p.add_argument("--collect", nargs=2, type=Path, metavar=("ROWS","BUILDS"))
    opts = p.parse_args()
    if opts.collect:
        collect(*opts.collect, opts.archive)
    print(json.dumps(verify(opts.archive), indent=2, sort_keys=True))
