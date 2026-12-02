"""Measure CPU time of the real sender, receiver and Witness threads on the four-pair workload."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import subprocess
import zipfile


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def require(ok, detail):
    if not ok:
        raise ValueError(detail)


def edit(path, old, new):
    data = path.read_text()
    require(data.count(old) == 1, f"unexpected clock insertion site in {path.name}")
    path.write_text(data.replace(old, new))


def instrument(obs, clocks):
    main = obs / "tests/concurrent_service.rs"
    source = obs / "tests/cpu_diagnostic/mod.rs"
    source.parent.mkdir()
    source.write_bytes(clocks.read_bytes())
    edit(main, "mod observer_io;", '#[path = "cpu_diagnostic/mod.rs"]\nmod cpu_clocks;\nmod observer_io;')
    launch = "thread::spawn(move || open_lane(n, &path, w, r, jobs, d))"
    edit(main, launch, "thread::spawn(move || { cpu_clocks::register(cpu_clocks::CLIENT)?; open_lane(n, &path, w, r, jobs, d) })")
    for file, role in (("observer_peer.rs", "SERVER"), ("observer_io.rs", "WITNESS")):
        launch = "let worker=thread::spawn(move||->Result<()>{"
        edit(obs / "tests" / file, launch, launch + f"\n            super::cpu_clocks::register(super::cpu_clocks::{role})?;")
    timer = "        let mark = Instant::now();\n        for tx in &commands {"
    edit(main, timer, '        let cpu_before = cpu_clocks::sample(profile == "witness")?;\n' + timer)
    finish = "        let duration = mark.elapsed().as_nanos();"
    edit(main, finish, finish + '\n        let cpu_after = cpu_clocks::sample(profile == "witness")?;')
    end_tuple = "            before,\n            end,\n"
    edit(main, end_tuple, end_tuple + "            (cpu_before, cpu_after),\n")
    edit(main, "let (elapsed, io, before, after) = timed?;", """let (elapsed, io, before, after, cpu) = timed?;
    let mut clock_output = fs::OpenOptions::new().create_new(true).write(true).open(output.with_file_name("cpu.json"))?;
    serde_json::to_writer(&mut clock_output, &json!({"before_ns":cpu.0,"after_ns":cpu.1,"wall_ns":elapsed}))?;
    clock_output.sync_all()?;""")


def run(source, work, output, clocks, expected):
    registration = json.loads((source / "SOURCES.json").read_bytes())
    require(digest(source / "SOURCES.json") == expected, "different original workload source inventory")
    for name, recorded in registration["files"].items():
        require(digest(source / name) == recorded, "changed original input " + name)
    linux = runpy.run_path(str(source / "research/continuity-persistence-030/service/maintenance/linux_service.py"))
    write = linux["write"]
    changes = {}
    for arm in ("control", "candidate"):
        obs = source / arm / "observer"
        instrument(obs, clocks)
        for leaf in ("concurrent_service.rs", "observer_io.rs", "observer_peer.rs", "cpu_diagnostic/mod.rs"):
            target = obs / "tests" / leaf
            changes[target.relative_to(source).as_posix()] = digest(target)
    cpus = sorted(os.sched_getaffinity(0))
    mount = subprocess.check_output(["findmnt", "-n", "-T", work, "-o", "SOURCE,FSTYPE"], text=True).split()
    require(len(cpus) == int(os.environ["SLURM_CPUS_PER_TASK"]) == 128 and mount[1] == "xfs", "unexpected CPU or filesystem")
    write(output / "INSTRUMENTATION.json", {"original_source_inventory": expected, "changed_observer_inputs": changes,
          "clock_source": digest(clocks), "job": os.environ["SLURM_JOB_ID"], "cpus": cpus, "filesystem": mount[1]})
    linux["build"](source, work, registration, output)
    pin = digest(output / "inputs.json")
    write(output / "PIN.json", {"inputs_sha256": pin, "instrumentation_sha256": digest(output / "INSTRUMENTATION.json")})
    raw = work / "throughput-raw"
    request = argparse.Namespace(inputs=output / "inputs.json", pin=pin, archive=output / "throughput.zip",
                                 raw=raw, workload="throughput")
    linux["COMPARE"]["record"](request)
    receipt = linux["verify"](output, "throughput", pin)
    require(receipt["effects"] == 3072, "incomplete independent application readbacks")
    write(output / "throughput.json", receipt)
    with zipfile.ZipFile(output / "cpu.zip", "x", zipfile.ZIP_DEFLATED) as archive:
        for item in json.loads((raw / "schedule.json").read_bytes()):
            label = "{block}-{profile}-{lanes}-{variant}".format(**item)
            archive.write(raw / label / "cpu.json", label + ".json")


def analyze(output):
    pin = json.loads((output / "PIN.json").read_bytes())
    require(pin["inputs_sha256"] == digest(output / "inputs.json")
            and pin["instrumentation_sha256"] == digest(output / "INSTRUMENTATION.json"), "diagnostic pins differ")
    receipt = json.loads((output / "throughput.json").read_bytes())
    require(receipt["effects"] == 3072 and receipt["archive_sha256"] == digest(output / "throughput.zip"),
            "incorrect full-service diagnostic archive")
    totals = {}
    with zipfile.ZipFile(output / "cpu.zip") as cpu, zipfile.ZipFile(output / "throughput.zip") as raw:
        schedule = json.loads(raw.read("schedule.json"))
        labels = ["{block}-{profile}-{lanes}-{variant}".format(**item) for item in schedule]
        require(len(labels) == len(set(labels)) == len(cpu.namelist()) == 32
                and {name + ".json" for name in labels} == set(cpu.namelist()), "incomplete clock samples")
        for name, cell in zip(labels, schedule, strict=True):
            clock = json.loads(cpu.read(name + ".json"))
            result = json.loads(raw.read(name + "/result.json"))
            wall = result["elapsed_ns"]
            require(wall == clock["wall_ns"] and result["confirmed"] == 96 and result["completed"], "unmatched service window")
            delta = [b - a for a, b in zip(clock["before_ns"], clock["after_ns"], strict=True)]
            require(len(delta) == 4 and all(n >= 0 for n in delta)
                    and (delta[3] > 0) == (cell["profile"] == "witness"), "invalid thread clock readback")
            key = cell["profile"] + "-" + cell["variant"]
            rows = totals.setdefault(key, [])
            rows.append({"block": cell["block"], "wall_ns": wall, "process_ns": delta[0],
                         "clients_ns": delta[1], "servers_ns": delta[2], "witness_ns": delta[3]})
    summaries = {}
    for group, rows in totals.items():
        require(sorted(r["block"] for r in rows) == list(range(8)), "eight paired windows required")
        wall = sum(r["wall_ns"] for r in rows)
        summaries[group] = {field.removesuffix("_ns") + "_cpu_seconds_per_wall_second":
                            sum(row[field] for row in rows) / wall
                            for field in ("process_ns", "clients_ns", "servers_ns", "witness_ns")}
    return {"observed_application_effects": receipt["effects"], "cpu_archive_sha256": digest(output / "cpu.zip"),
            "service_archive_sha256": receipt["archive_sha256"], "roles": summaries, "blocks": totals}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    record = sub.add_parser("run")
    for option in ("source", "work", "output", "clocks"):
        record.add_argument(option, type=Path)
    record.add_argument("source_sha256")
    replay = sub.add_parser("analyze")
    replay.add_argument("output", type=Path)
    args = parser.parse_args()
    if args.action == "run":
        run(args.source, args.work, args.output, args.clocks, args.source_sha256)
    else:
        print(json.dumps(analyze(args.output), indent=2, sort_keys=True))
