"""Identify callers of sampled instructions on the original, running four-pair local service."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
from zipfile import ZipFile, ZIP_DEFLATED

ROLES = ("qp-client", "qp-receiver")
HEADER = re.compile(r"^\s*(\S+)\s+(\d+)\.(\d{9}):\s*(.*)$")
FRAME = re.compile(r"^\s*(?:0x)?[0-9a-fA-F]+\s+(.+?)\s+\((.*)\)\s*$")


def require(ok, why):
    if not ok:
        raise ValueError(why)


def read(path):
    return json.loads(path.read_bytes())


def write(path, data):
    with path.open("x") as stream:
        json.dump(data, stream, separators=(",", ":"), sort_keys=True)
        stream.write("\n")


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def collect_paths(raw, begin, end):
    samples = []
    frames = []
    role = None
    relative = 0
    for line in [*raw.splitlines(), ""]:
        header = HEADER.match(line)
        if header or not line.strip():
            if role:
                samples.append((role, relative, frames or ["[unresolved]"]))
            role, frames = None, []
            if not header:
                continue
            name, seconds, nanos, line = header.groups()
            clock = int(seconds) * 10**9 + int(nanos)
            if name in ROLES and begin <= clock <= end:
                role, relative = name, clock - begin
        if role and line.strip():
            frame = FRAME.match(line)
            if frame:
                symbol, module = frame.groups()
                symbol = re.sub(r"\+0x[0-9a-fA-F]+$", "", symbol)
                if re.fullmatch(r"(?:0x)?[0-9a-fA-F]+", symbol):
                    symbol = "[unresolved]"
                frames.append(f"{Path(module).name} {symbol}")
            else:
                frames.append("[unresolved]")
    return samples


def capture(prior, work, out, pin):
    exe = prior / "qual-candidate/concurrent_service"
    require(sha(exe) == pin == read(prior / "qual-candidate/identity.json")["binaries"]["concurrent_service"], "wrong service")
    require(len(os.sched_getaffinity(0)) == int(os.environ["SLURM_CPUS_PER_TASK"]) == 128
            and subprocess.check_output(["findmnt", "-n", "-T", work, "-o", "FSTYPE"], text=True).strip() == "xfs",
            "wrong node allocation")
    result = {"job": os.environ["SLURM_JOB_ID"], "binary_sha256": pin, "cases": {}}
    for number in range(4):
        label = str(number)
        part, scratch = out / label, work / label
        part.mkdir(mode=0o700)
        scratch.mkdir(mode=0o700)
        env = {k: v for k, v in os.environ.items() if not k.startswith(("QPC_", "QPERIAPT_", "LD_", "DYLD_"))}
        env.update(QPC_JOURNAL_PROFILE="local", QPC_JOURNAL_OUTPUT=str(part / "result.json"),
                   QPC_SERVICE_LANES="4", QPERIAPT_PUBLIC_SERVICE_EVIDENCE=str(scratch / "effects"))
        data = scratch / "perf.data"
        args = ["/usr/bin/perf", "record", "--clockid", "mono", "-N", "-B", "-e", "cycles:u", "-F", "499",
                "--call-graph", "fp", "-o", str(data), "--", str(exe), "--exact", "measure_concurrent_service",
                "--test-threads=1", "--nocapture"]
        with (part / "stdout").open("xb") as stdout, (part / "stderr").open("xb") as stderr:
            subprocess.run(args, cwd=scratch, env=env, stdout=stdout, stderr=stderr, check=True, timeout=120)
        require("1 passed; 0 failed; 0 ignored;" in (part / "stdout").read_text(), "incomplete service")
        clock = read(part / "clock.json")
        require(read(part / "result.json")["elapsed_ns"] == clock["elapsed"]
                and 0 <= clock["end"] - clock["begin"] - clock["elapsed"] <= 1_000_000, "different timing window")
        raw = subprocess.check_output(["/usr/bin/perf", "script", "-i", str(data), "--ns", "-F", "comm,time,ip,sym,dso"], text=True)
        with ZipFile(part / "original-call-paths.zip", "x", ZIP_DEFLATED) as z:
            z.writestr("perf-script.txt", raw)
        paths = collect_paths(raw, clock["begin"], clock["end"])
        require({role for role, _, _ in paths} == set(ROLES), "missing service thread samples")
        write(part / "paths.json", paths)
        with ZipFile(part / "effects.zip", "x", ZIP_DEFLATED) as z:
            for lane in range(4):
                for file in sorted((scratch / f"effects/lane-{lane}/responder/measured-effects").iterdir()):
                    require(file.is_file() and not file.is_symlink(), "invalid original effect")
                    z.write(file, f"effects/{lane}/{file.name}")
        result["cases"][label] = {name: sha(part / name) for name in
                                  ("paths.json", "clock.json", "result.json", "effects.zip", "original-call-paths.zip")}
    write(out / "RESULT.json", result)


def review(folder):
    import runpy
    root = Path(__file__).resolve().parent
    replay = runpy.run_path(str(root / "linux_service.py"))["COMPARE"]["READ"]["concurrent"]
    result = read(folder / "RESULT.json")
    grouped = {role: Counter() for role in ROLES}
    depths = {role: Counter() for role in ROLES}
    count = 0
    for case, pins in result["cases"].items():
        part = folder / case
        for name in ("paths.json", "clock.json", "result.json", "effects.zip"):
            require(sha(part / name) == pins[name], "different call-path inputs")
        raw = read(part / "result.json")
        require(raw["profile"] == "local" and raw["lanes"] == 4, "different workload")
        with ZipFile(part / "effects.zip") as z:
            n = replay(z, z.namelist(), "", raw, False, True)["effects"]
            require(n == len(z.namelist()) == 96, "incomplete application effects")
            count += n
        for role, time_ns, stack in read(part / "paths.json"):
            require(role in ROLES and type(time_ns) is int and stack, "invalid role or stack")
            depths[role][len(stack)] += 1
            grouped[role][tuple(stack)] += 1
    require(count == 384, "missing diagnostic windows")
    return {"effects": count, "binary_sha256": result["binary_sha256"],
            "roles": {role: {"samples": grouped[role].total(),
                             "depth_counts": {str(k): v for k, v in sorted(depths[role].items())},
                             "top_stacks": [[list(stack), n] for stack,n in grouped[role].most_common(12)]}
                      for role in ROLES}}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="stage", required=True)
    cap = sub.add_parser("capture")
    for name in ("prior", "work", "out"):
        cap.add_argument(name, type=Path)
    cap.add_argument("pin")
    sub.add_parser("review").add_argument("out", type=Path)
    args = cli.parse_args()
    if args.stage == "capture":
        capture(args.prior.resolve(), args.work.resolve(), args.out.resolve(), args.pin)
    else:
        print(json.dumps(review(args.out.resolve()), sort_keys=True))
