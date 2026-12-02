"""Sample the current service's own userspace instructions during four complete Linux delivery windows."""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import runpy
import subprocess
import zipfile


ROLE = "qp-client", "qp-receiver", "qp-witness"


def replace(path, old, new):
    data = path.read_text()
    if data.count(old) != 1:
        raise ValueError(f"unexpected observer instrumentation site in {path.name}")
    path.write_text(data.replace(old, new))


def instrument(observer):
    tests = observer / "tests"
    main = tests / "concurrent_service.rs"
    helpers = tests / "sample_clock/mod.rs"
    helpers.parent.mkdir()
    helpers.write_text("""use std::io;
pub fn thread_name(name: &std::ffi::CStr) -> io::Result<()> {
    // The fixed role label lives for the duration of pthread_setname_np.
    let result = unsafe { libc::pthread_setname_np(libc::pthread_self(), name.as_ptr()) };
    if result == 0 { Ok(()) } else { Err(io::Error::from_raw_os_error(result)) }
}
pub fn monotonic_ns() -> io::Result<u64> {
    let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // The output points to an initialized timespec.
    if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) } != 0 { return Err(io::Error::last_os_error()); }
    let s = u64::try_from(t.tv_sec).map_err(io::Error::other)?;
    let ns = u64::try_from(t.tv_nsec).map_err(io::Error::other)?;
    s.checked_mul(1_000_000_000).and_then(|s| s.checked_add(ns)).filter(|_| ns < 1_000_000_000)
        .ok_or_else(|| io::Error::other("invalid monotonic time"))
}
""")
    replace(main, "mod observer_io;", '#[path = "sample_clock/mod.rs"]\nmod sample_clock;\nmod observer_io;')
    replace(main, "thread::spawn(move || open_lane(n, &path, w, r, jobs, d))",
            'thread::spawn(move || {sample_clock::thread_name(c"qp-client")?; open_lane(n, &path, w, r, jobs, d)})')
    for name, role in (("observer_peer.rs", ROLE[1]), ("observer_io.rs", ROLE[2])):
        start = "let worker=thread::spawn(move||->Result<()>{"
        replace(tests / name, start, start + f'\n            super::sample_clock::thread_name(c"{role}")?;')
    mark = "        let mark = Instant::now();\n        for tx in &commands {"
    replace(main, mark, "        let sample_begin=sample_clock::monotonic_ns()?;\n" + mark)
    end = "        let duration = mark.elapsed().as_nanos();"
    replace(main, end, end + "\n        let sample_end=sample_clock::monotonic_ns()?;")
    tail = "            before,\n            end,\n"
    replace(main, tail, tail + "            (sample_begin,sample_end),\n")
    replace(main, "let (elapsed, io, before, after) = timed?;", """let (elapsed, io, before, after, samples) = timed?;
    let mut clock = fs::OpenOptions::new().create_new(true).write(true).open(output.with_file_name("clock.json"))?;
    serde_json::to_writer(&mut clock,&json!({"begin":samples.0,"end":samples.1,"elapsed":elapsed}))?;
    clock.sync_all()?;""")
    return [main, helpers, tests / "observer_peer.rs", tests / "observer_io.rs"]


def summarize_samples(raw, begin, end):
    buckets = {role: Counter() for role in ROLE}
    pattern = re.compile(r"^\s*(qp-client|qp-receiver|qp-witness)\s+(\d+)\.(\d{9}):\s*(.*)$")
    snapshot = []
    for line in raw.splitlines():
        match = pattern.match(line)
        if match is None:
            continue
        role, seconds, nanos, attributes = match.groups()
        timestamp = int(seconds) * 10**9 + int(nanos)
        if not begin <= timestamp <= end:
            continue
        # Retain symbol names and the basename of the mapped object. Absolute addresses are unnecessary.
        parsed = re.fullmatch(r"\s*[0-9a-fA-F]+\s+(.*?)\s+\((.*)\)\s*", attributes)
        if parsed:
            symbol, module = parsed.groups()
            symbol = re.sub(r"\+0x[0-9a-fA-F]+$", "", symbol)
            if re.fullmatch(r"(?:0x)?[0-9a-fA-F]+", symbol):
                symbol = "[unresolved]"
            key = f"{Path(module).name} {symbol}"
        else:
            key = "[unresolved]"
        snapshot.append([role, timestamp - begin, key])
        buckets[role][key] += 1
    return snapshot, {role: dict(counts.most_common()) for role, counts in buckets.items()}


def run(source, work, out, inventory):
    linux = runpy.run_path(str(source / "research/continuity-persistence-030/service/maintenance/linux_service.py"))
    require, digest, write = (linux[key] for key in ("require", "digest", "write"))
    root = source / "SOURCES.json"
    original = json.loads(root.read_bytes())
    require(digest(root) == inventory, "different release source inventory")
    for name, expected in original["files"].items():
        require(digest(source / name) == expected, "different original input " + name)
    changed = {p.relative_to(source).as_posix(): digest(p) for p in instrument(source / "candidate/observer")}
    build = {"arms": {"candidate": original["arms"]["candidate"]}}
    linux["build"](source, work, build, out)
    exe = out / "qual-candidate/concurrent_service"
    require(digest(exe) == json.loads((out / "inputs.json").read_bytes())["candidate"]["binaries"]["concurrent_service"],
            "different observer executable")
    mount = subprocess.check_output(["findmnt", "-n", "-T", work, "-o", "SOURCE,FSTYPE"], text=True).split()
    require(len(os.sched_getaffinity(0)) == int(os.environ["SLURM_CPUS_PER_TASK"]) == 128 and mount[1] == "xfs",
            "requires the full local XFS node")
    read = linux["COMPARE"]["READ"]["concurrent"]
    summary = {"source": original["arms"]["candidate"]["source_revision"], "inventory": inventory, "observer_changes": changed,
               "executable": digest(exe), "job": os.environ["SLURM_JOB_ID"], "node": os.uname().nodename, "cases": {}}
    for repeat, modes in enumerate((("local", "witness"), ("witness", "local"))):
        for mode in modes:
            label = f"{repeat}-{mode}"
            p = out / label
            p.mkdir()
            scratch = work / label
            scratch.mkdir(mode=0o700)
            env = {key: val for key, val in os.environ.items() if not key.startswith(("QPC_", "QPERIAPT_", "LD_", "DYLD_"))}
            env.update(QPC_JOURNAL_PROFILE=mode, QPC_JOURNAL_OUTPUT=str(p / "result.json"),
                       QPC_SERVICE_LANES="4", QPERIAPT_PUBLIC_SERVICE_EVIDENCE=str(scratch / "effects"))
            perfdata = scratch / "perf.data"
            argv = ["/usr/bin/perf", "record", "--clockid", "mono", "-N", "-B", "-e", "cycles:u", "-F", "199",
                    "-o", str(perfdata), "--", str(exe), "--exact", "measure_concurrent_service", "--nocapture", "--test-threads=1"]
            with (p / "stdout").open("xb") as stdout, (p / "stderr").open("xb") as stderr:
                subprocess.run(argv, cwd=scratch, env=env, stdout=stdout, stderr=stderr, check=True, timeout=120)
            require(b"1 passed; 0 failed; 0 ignored;" in (p / "stdout").read_bytes(), "incomplete native service execution")
            raw = json.loads((p / "result.json").read_bytes())
            clock = json.loads((p / "clock.json").read_bytes())
            require(raw["elapsed_ns"] == clock["elapsed"] and 0 <= clock["end"] - clock["begin"] - clock["elapsed"] <= 1_000_000,
                    "profile window differs from the timed service")
            with zipfile.ZipFile(p / "effects.zip", "x", zipfile.ZIP_DEFLATED) as archive:
                for lane in range(4):
                    files = scratch / f"effects/lane-{lane}/responder/measured-effects"
                    for file in sorted(files.iterdir()):
                        require(file.is_file() and not file.is_symlink(), "invalid original effect")
                        archive.write(file, f"effects/{lane}/{file.name}")
            with zipfile.ZipFile(p / "effects.zip") as archive:
                checked = read(archive, archive.namelist(), "", raw, False, True)
            require(checked["effects"] == 96, "missing durable effects")
            samples = subprocess.check_output(["/usr/bin/perf", "script", "-i", perfdata, "--ns", "-F", "comm,time,ip,sym,dso"], text=True)
            rows, counts = summarize_samples(samples, clock["begin"], clock["end"])
            require(all(sum(counts[role].values()) > 0 for role in ROLE[:2])
                    and (sum(counts[ROLE[2]].values()) > 0) == (mode == "witness"), "missing service role samples")
            write(p / "samples.json", rows)
            write(p / "symbols.json", counts)
            summary["cases"][label] = {"effects": 96, "samples": len(rows), "counts": counts,
                                       "samples_sha256": digest(p / "samples.json"), "effects_sha256": digest(p / "effects.zip"),
                                       "result_sha256": digest(p / "result.json")}
    write(out / "RESULT.json", summary)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "work", "out"):
        parser.add_argument(name, type=Path)
    parser.add_argument("inventory")
    args = parser.parse_args()
    run(args.source.resolve(), args.work.resolve(), args.out.resolve(), args.inventory)
