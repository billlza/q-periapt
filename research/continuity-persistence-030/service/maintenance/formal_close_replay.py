"""Replay the standalone Witness shutdown measurements and the paired original-operator trials."""
import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import subprocess
import tempfile
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
DEFAULT = HERE / "evidence/20261204-formal-witness-close"
INTERVALS = ("witness-cli-rekey", "witness-native-rekey", "witness-native-delivery")
BODIES = {"witness-first.bin": b"required witness original delivery",
          "witness-lost.bin": b"required witness original delivery",
          "witness-reverse.bin": b"native required witness epoch two"}


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def sha(blob):
    return hashlib.sha256(blob).hexdigest()


def native_run(archive, prefix, witness):
    def read(name):
        return json.loads(archive.read(prefix + "/" + name))
    raw = read("RESULT.json")
    official = read("public/RESULT.json")
    stats = raw["witness_stats"]
    require(raw["exit"] == 0 and raw["witness_restarted"] and raw["original_keys"]
            and raw["epoch"] == 2 and raw["effects"] == len(BODIES), "native recovery")
    processes = official["witness_services"]
    require([i["exit"] for i in processes] == [-9, 0] and processes[0]["pid"] != processes[1]["pid"]
            and processes[1]["stats"] == stats, "original process capture")
    require(official["completed"] and official["witness_keys_unchanged"]
            and official["confirmed_epoch"] == 2 and official["effects"] == len(BODIES), "original app state")
    require(stats["accepted"] == stats["completed_responses"] == 449
            and stats["operation_errors"] == stats["read_errors"] == 0, "request census")
    require(witness == raw["binaries"]["required-witness"]
            and set(raw["binaries"].values()) == set(official["native_sha256"].values()), "executables")
    require(set(BODIES) == set(raw["readbacks"]), "receiver inventory")
    for name, expected in BODIES.items():
        data = archive.read(prefix + "/public/" + name)
        require(data == expected and sha(data) == raw["readbacks"][name], "receiver data")
    require(read("public/witness-cli-rekey.stdout") == {"session": official["session"], "epoch": 1, "exchanges": 2}
            and read("public/witness-native-rekey.stdout") == {"epoch": 2, "exchanges": 2}, "signed rekeys")
    rows = [json.loads(s) for s in archive.read(prefix + "/clocks.jsonl").splitlines()]
    samples = [json.loads(s) for s in archive.read(prefix + "/children.jsonl").splitlines()]
    require(set(raw["phases"]) == set(INTERVALS), "operation names")
    elapsed = {}
    for name in INTERVALS:
        clocks = [r for r in rows if r["label"] == name]
        require(len(clocks) == 1, "operation count")
        clock = clocks[0]
        selected = [s for s in samples if clock["start_wall_ns"] <= s[0] <= clock["end_wall_ns"]]
        phase = raw["phases"][name]
        require(clock["exit"] == phase["exit"] == 0 and phase["s"] == clock["elapsed_ns"] / 1e9 < 30,
                "original deadline")
        require(len(selected) == phase["samples"] > 0 and phase["diskutil_children"] == 0
                and all(not s[2] for s in selected), "volume probe census")
        elapsed[name] = phase["s"]
    return elapsed, stats, processes[1]["pid"], raw["binaries"]


def measurement(archive, group, product):
    def read(name):
        return json.loads(archive.read(group + "/" + name))
    clocks, layout, reported, build = (read(n) for n in ["raw-clocks.json", "DESIGN.json", "PHASES.json", "BUILD.json"])
    require(reported["source"] == layout["product"] == build["product"] == product, "clocked product")
    elapsed, stats, pid, _ = native_run(archive, group + "/run", build["clocked_witness_sha256"])
    require(clocks["pid"] == reported["clocked_reopened_pid"] == pid and clocks["stats"] == stats
            and elapsed == reported["durations"], "clocked process identity")
    stages = clocks["stages"]
    count = stats["completed_responses"]
    require(set(stages) == set(layout["ordered_regions"]) and all(v["calls"] == count for v in stages.values()),
            "registered clock inventory")
    for name, row in stages.items():
        reported_row = reported["inclusive"][name]
        require(row["ns"] == reported_row["ns"] and math.isclose(row["ns"] / count / 1e6, reported_row["ms_per_frame"]),
                "inclusive elapsed time")
    nested = layout["nested"]
    categories = {k: row["ns"] for k, row in stages.items() if k not in nested}
    for parent, children in nested.items():
        categories[parent + "_other"] = stages[parent]["ns"] - sum(stages[k]["ns"] for k in children)
    total = stages["request"]["ns"]
    require(sum(categories.values()) == total and min(categories.values()) >= 0, "disjoint stage partition")
    for name, ns in categories.items():
        row = reported["exclusive"][name]
        require(ns == row["ns"] and math.isclose(100 * ns / total, row["pct"]), "exclusive stage percentage")
    return {"ms_per_frame": total / count / 1e6, "stage_ms": {k: v / count / 1e6 for k, v in categories.items()},
            "stage_percent": {k: 100 * v / total for k, v in categories.items()}}


def replacement_runs(directory, candidate, candidate_binary):
    index = json.loads((directory / "REPLACEMENT.json").read_bytes())
    path = directory / "replacement.zip"
    require(sha(path.read_bytes()) == index["archive_sha256"], "replacement capsule")
    with ZipFile(path) as archive:
        names = archive.namelist()
        require(len(names) == len(set(names)) and set(names) == set(index["members"]), "replacement files")
        for n, digest in index["members"].items():
            require(sha(archive.read(n)) == digest, n)
        read = lambda n: json.loads(archive.read(n))
        plan, result, programs = (read(n) for n in ("DESIGN.json", "RESULT.json", "SELECTION.json"))
        stable = read("CONTROL_PRODUCT.json")
        require(stable["commit"] == plan["baseline"] and stable["binaries"]["q-periapt-continuity-witness"] == programs["qualified"]["sha256"]
                and programs["candidate"]["sha256"] == candidate_binary, "selected binary hashes")
        require(plan["candidate"] == candidate and plan["deadline_seconds"] == 30
                and plan["baseline"] == "189463d2eb15cb536f8760231a7c60b075f5da29"
                and plan["native_clients"] == plan["baseline"] and result["completed"], "replacement sources")
        require(sha(archive.read("DESIGN.json")) == result["design_sha256"]
                and result["operators"] == read("OPERATORS.json"), "replacement fixture")
        for name, row in result["operators"].items():
            require(sha(archive.read("driver/" + name)) == row["observed_driver"]
                    and sha(archive.read("stock/" + name)) == row["original"], "fixture source " + name)
        require(plan["directions"] == [row["direction"] for row in result["runs"]]
                == ["qualified-to-candidate", "candidate-to-qualified"], "both program replacements")
        checked = {}
        for row in result["runs"]:
            direction = row["direction"]
            before, after = direction.split("-to-")
            sources = {"qualified": plan["baseline"], "candidate": candidate}
            require([row["source_before"], row["source_after"]] == [sources[before], sources[after]], "version order")
            public = read(direction + "/public/RESULT.json")
            stages, services = public["witness_programs"], public["witness_services"]
            require(sha(archive.read(direction + "/public/RESULT.json")) == row["stock_output_sha256"]
                    and stages == row["witnesses"] and public["native_sha256"] == row["native_party_sha256"],
                    "captured processes")
            require([s["sha256"] for s in stages] == [programs[n]["sha256"] for n in (before, after)]
                    and [s["pid"] for s in stages] == [v["pid"] for v in services]
                    and stages[0]["pid"] != stages[1]["pid"] and [s["exit"] for s in services] == [-9, 0],
                    "actual executable replacement")
            require(all(public["native_sha256"][s["executable"]] == s["sha256"] for s in stages), "native identities")
            witnesses = {s["executable"] for s in stages}
            other = {Path(p).name: h for p, h in public["native_sha256"].items() if p not in witnesses}
            require(other == {n: h for n, h in stable["binaries"].items() if n != "q-periapt-continuity-witness"},
                    "native client versions")
            stats = services[1]["stats"]
            require(stats == row["stats"] and stats["accepted"] == stats["completed_responses"] == 449
                    and stats["operation_errors"] == stats["read_errors"] == 0, "reopened server")
            require(public["completed"] and public["witness_keys_unchanged"] and public["confirmed_epoch"] == 2
                    and public["effects"] == 3, "recovered session")
            keys = read(direction + "/public/witness-key-hashes-before.json")
            require(len(keys) == 2 and keys == read(direction + "/public/witness-key-hashes-after.json"), "original keys")
            for n, payload in BODIES.items():
                b = archive.read(direction + "/public/" + n)
                require(b == payload and sha(b) == row["readbacks"][n], "replacement receiver file")
            b = archive.read(direction + "/clocks.jsonl")
            require(sha(b) == row["clocks_sha256"], "replacement clock identity")
            clocks = [json.loads(line) for line in b.splitlines()]
            for n in INTERVALS:
                selected = [v for v in clocks if v["label"] == n]
                require(len(selected) == 1 and selected[0]["exit"] == 0
                        and selected[0]["elapsed_ns"] / 1e9 == row["phases"][n] < 30, "replacement deadline")
            checked[direction] = {"initial": sources[before], "reopened": sources[after], "requests": 449,
                                  "epoch": 2, "effects": 3}
        return checked


def verify(directory, product_repo=None):
    identity = json.loads((directory / "INVENTORY.json").read_bytes())
    package = directory / "normal-entrypoint.zip"
    require(sha(package.read_bytes()) == identity["archive_sha256"], "archive hash")
    with ZipFile(package) as archive:
        names = archive.namelist()
        require(len(names) == len(set(names)) and set(names) == set(identity["members"]), "file inventory")
        for n, digest in identity["members"].items():
            require(sha(archive.read(n)) == digest, n)
        read = lambda n: json.loads(archive.read(n))
        plan, trials, source = (read(n) for n in ("DESIGN.json", "TRIALS.json", "CANDIDATE.json"))
        require(trials["source"] == source and source["parent"] == plan["source"]
                and source["commit"] == identity["candidate"], "product selection")
        require(source["design"] == trials["definition"] == sha(archive.read("DESIGN.json"))
                and plan["deadline_seconds"] == 30, "registered design")
        require(sha(archive.read("candidate.bundle")) == source["bundle_sha256"], "candidate Git bundle")
        if product_repo is not None:
            with tempfile.TemporaryDirectory() as td:
                bundle = Path(td) / "candidate.bundle"
                bundle.write_bytes(archive.read("candidate.bundle"))
                subprocess.run(["git", "bundle", "verify", str(bundle)], cwd=product_repo, check=True,
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                heads = subprocess.check_output(["git", "bundle", "list-heads", str(bundle)], text=True)
                require(heads.split()[0] == source["commit"], "bundle target")
            for name, digest in source["files"].items():
                blob = subprocess.check_output(["git", "show", source["commit"] + ":" + name], cwd=product_repo)
                require(sha(blob) == digest, "Git source " + name)
        measurements = {n: measurement(archive, n, plan["source"]) for n in ("formal-phases", "direct-drop")}
        expected = ["control-A", "candidate-A", "candidate-B", "control-B"]
        require(expected == plan["order"] == [r["arm"] for r in trials["runs"]], "paired order")
        windows = {}
        shared = None
        for row in trials["runs"]:
            label = row["arm"]
            control = label.startswith("control-")
            require(row["source"] == (source["parent"] if control else source["commit"])
                    and row["exit"] == 0 and all("AC Power" in s for s in row["power"]), "trial source and conditions")
            for field, name in [("raw_sha256","RESULT.json"),("clocks_sha256","clocks.jsonl"),("children_sha256","children.jsonl")]:
                require(sha(archive.read(label + "/" + name)) == row[field], "trial data " + name)
            times, _, _, binaries = native_run(archive, label, source["control_binary"] if control else source["binary"])
            others = {k: v for k, v in binaries.items() if k != "required-witness"}
            require(shared is None or shared == others, "other independent parties changed")
            shared = others
            require(times == row["durations"], "trial result")
            windows[label] = times
        ratios = {suffix: {n: windows["candidate-" + suffix][n] / windows["control-" + suffix][n]
                           for n in INTERVALS} for suffix in ["A", "B"]}
        results = read("SOURCE_CHECKS.json")
        for row in results:
            content = archive.read("checks/" + row["name"] + ".log")
            require(row["exit"] == 0 and sha(content) == row["sha256"], "format, build or test receipt")
            if row["passed"]:
                summary = re.findall(rb"^test result: ok\. (\d+) passed; 0 failed; 0 ignored; 0 measured;", content, re.M)
                require(summary and int(summary[-1]) == row["passed"], "parent Cargo census")
        return {"baseline": source["parent"], "candidate": source["commit"], "measurements": measurements,
                "windows": windows, "candidate_control_ratios": ratios, "signed_frames_per_run": 449,
                "reopened_application_files_per_run": len(BODIES),
                "program_replacements": replacement_runs(directory, source["commit"], source["binary"])}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--data", type=Path, default=DEFAULT)
    cli.add_argument("--product-repo", type=Path)
    args = cli.parse_args()
    print(json.dumps(verify(args.data, args.product_repo), sort_keys=True, indent=2))
