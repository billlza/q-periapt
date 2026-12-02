"""Trace genuine file flushes and signed Witness phases in a separate diagnostic build."""

import argparse
import itertools
import json
import os
import runpy
import shutil
import subprocess
import zipfile
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
BUILD = runpy.run_path(str(HERE / "build.py"))
COMPARE = runpy.run_path(str(HERE / "compare.py"))
EVENT = "q_periapt_host_store::filesystem::diagnostic_trace::event"


def put(path, value):
    BUILD["emit"](path, value)


def instrument(root, observer):
    replace = BUILD["replace"]
    fs = root / "crates/q-periapt-host-store/src/filesystem"
    with fs.with_suffix(".rs").open("a") as stream:
        stream.write(
            "\n#[cfg(qperiapt_performance_evidence)]\n#[doc(hidden)]\npub mod diagnostic_trace;\n"
        )
    shutil.copyfile(HERE / "trace.rs", fs / "diagnostic_trace.rs")
    drains = fs / "media/drains.rs"
    before = "        self.requests.fetch_add(1, Ordering::Relaxed);"
    replace(
        drains,
        before,
        """        use crate::filesystem::diagnostic_trace::event;
        event(1);
        let push = || { event(2); let result = push(); event(3); result };
        let full = || { event(4); let result = full(); event(5); result };
"""
        + before,
    )
    server = root / "research/continuity-identity-candidate/src/anchor/store.rs"
    before = "        let request = incoming(&pin, wire)?;\n        let mut image = self.image()?;"
    replace(
        server,
        before,
        f"        {EVENT}(7);\n        let request = incoming(&pin, wire)?;\n        {EVENT}(8);\n        let mut image = self.image()?;\n        {EVENT}(9);",
    )
    before = "        let (outcome, changed) = entry.execute(&request, now)?;"
    replace(
        server,
        before,
        f"        {EVENT}(10);\n{before}\n        {EVENT}(if changed {{ 14 }} else {{ 11 }});",
    )
    before = "        match reply(&pin, &active.signer, &request, outcome, head, last) {\n            Ok(wire) => Ok(wire),"
    replace(
        server,
        before,
        f"        {EVENT}(12);\n        match reply(&pin, &active.signer, &request, outcome, head, last) {{\n            Ok(wire) => {{ {EVENT}(13); Ok(wire) }},",
    )
    workload = observer / "tests/concurrent_service.rs"
    before = "        let mark = Instant::now();\n        for tx in &commands"
    replace(
        workload,
        before,
        "        q_periapt_host_store::filesystem::diagnostic_trace::start();\n"
        + before,
    )
    before = "        let duration = mark.elapsed().as_nanos();"
    replace(
        workload,
        before,
        before
        + "\n        let diagnostic = q_periapt_host_store::filesystem::diagnostic_trace::finish();",
    )
    replace(
        workload,
        "            duration,\n            after.iter()",
        "            duration, diagnostic,\n            after.iter()",
    )
    replace(
        workload,
        "let (elapsed, io, before, after, media) = timed?;",
        "let (elapsed, diagnostic, io, before, after, media) = timed?;",
    )
    replace(
        workload,
        '"completed":true,"profile":profile',
        '"diagnostic":diagnostic,"completed":true,"profile":profile',
    )
    return {
        str(p.relative_to(root.parent)): BUILD["sha"](p)
        for p in (
            fs.with_suffix(".rs"),
            fs / "diagnostic_trace.rs",
            drains,
            server,
            workload,
        )
    }


def build(args):
    out = args.out.resolve()
    out.mkdir(mode=0o700)
    observer = out / "observer"
    product = out / "product"
    stable = args.installed.resolve()
    identity_path = stable / "qualification/qual-candidate/identity.json"
    if BUILD["sha"](identity_path) != args.identity_sha256:
        raise ValueError("wrong maintenance build identity")
    identity = BUILD["info"](identity_path)
    if identity["treatment"] != "maintenance":
        raise ValueError("expected the default maintenance implementation")
    BUILD["prepare_observer"](args.observer.resolve(), observer)
    pins = BUILD["installed_source"](
        SimpleNamespace(
            sdk_report=args.sdk_report,
            sdk_sha=args.sdk_sha256,
            engine_report=args.engine_report,
            engine_sha=args.engine_sha256,
            revision=identity["product_revision"],
        ),
        product,
    )
    if (
        pins != identity["product_archives"]
        or BUILD["sha"](product / BUILD["STORAGE"]) != identity["scheduler"]
    ):
        raise ValueError("diagnostic product differs from measured maintenance arm")
    lock = stable / "observer/Cargo.lock"
    if BUILD["sha"](lock) != identity["release_lock"]:
        raise ValueError("diagnostic dependencies differ")
    shutil.copyfile(lock, observer / "Cargo.lock")
    patches = instrument(product, observer)
    env = os.environ | {
        "CARGO_TARGET_DIR": str(args.cache.resolve()),
        "RUSTFLAGS": "-Dwarnings --cfg qperiapt_performance_evidence",
    }
    with (
        (out / "build.jsonl").open("xb") as stdout,
        (out / "build.stderr").open("xb") as stderr,
    ):
        subprocess.run(
            [
                "cargo",
                "+1.98.1",
                "test",
                "--offline",
                "--locked",
                "--release",
                "--no-run",
                "--message-format=json",
                "--test",
                "concurrent_service",
            ],
            cwd=observer,
            env=env,
            stdout=stdout,
            stderr=stderr,
            check=True,
        )
    (exe,) = [
        Path(record["executable"])
        for line in (out / "build.jsonl").read_bytes().splitlines()
        if (record := json.loads(line)).get("executable")
        and record["target"]["name"] == "concurrent_service"
    ]
    shutil.copy2(exe, out / "concurrent_service")
    put(
        out / "IDENTITY.json",
        {
            "product": identity,
            "instrumentation": patches,
            "binary_sha256": BUILD["sha"](exe),
        },
    )


def analyze_trace(result):
    rows = result["diagnostic"]
    if (
        not rows
        or rows != sorted(rows, key=lambda v: v[0])
        or any(len(r) != 3 or any(type(i) is not int or i < 0 for i in r) for r in rows)
    ):
        raise ValueError("invalid trace stream")
    arrivals = [(ns, thread) for ns, thread, event in rows if event == 1]
    counts = {e: sum(row[2] == e for row in rows) for e in (1, 2, 3, 4, 5)}
    if (
        counts[1] != result["media_io"][2]
        or counts[4] != result["media_io"][3]
        or counts[2] != counts[3]
        or counts[4] != counts[5]
    ):
        raise ValueError("trace misses a file flush, push or eligible caller")
    # Other-thread arrivals before the given horizon are observations only.
    # Introducing an actual wait can change all subsequent arrival times.
    next_gaps = []
    other_start = None
    for (ns, thread), (later, other) in reversed(list(itertools.pairwise(arrivals))):
        if other != thread:
            other_start = later
        if other_start is not None:
            next_gaps.append(other_start - ns)
    witness = [r for r in rows if r[2] >= 7]
    phases = {"read_only": [], "write": []}
    count = result["witness_after"]["requests"] - result["witness_before"]["requests"]
    if len(witness) != 7 * count:
        raise ValueError("incomplete Witness handler timing")
    for start in range(0, len(witness), 7):
        window = witness[start : start + 7]
        events = [r[2] for r in window]
        if (
            events not in ([7, 8, 9, 10, 11, 12, 13], [7, 8, 9, 10, 14, 12, 13])
            or len({r[1] for r in window}) != 1
        ):
            raise ValueError("unexpected serialized Witness sequence")
        phases["write" if events[4] == 14 else "read_only"].append(
            [b[0] - a[0] for a, b in itertools.pairwise(window)]
        )
    return {
        "eligible": len(arrivals),
        "pushes": counts[2],
        "full": counts[4],
        "other_arrival_within_us": {
            str(t): sum(v <= t * 1000 for v in next_gaps)
            for t in (25, 100, 250, 500, 1000, 2000)
        },
        "witness_phase_ns": {
            k: {
                "requests": len(group),
                "sum_ns": [sum(values) for values in zip(*group)],
            }
            for k, group in phases.items()
        },
    }


def measure(args):
    out = args.out.resolve()
    binary = out / "concurrent_service"
    if BUILD["sha"](binary) != BUILD["info"](out / "IDENTITY.json")["binary_sha256"]:
        raise ValueError("trace executable changed")
    cases = []
    for repeat in range(2):
        order = (("local", 1), ("witness", 4), ("witness", 1), ("local", 4))
        for profile, lanes in order if repeat == 0 else reversed(order):
            d = out / f"{repeat}-{profile}-{lanes}"
            d.mkdir(mode=0o700)
            env = {
                k: v
                for k, v in os.environ.items()
                if not k.startswith(("QPC_", "QPERIAPT_", "DYLD_", "LD_"))
            }
            env.update(
                QPC_JOURNAL_PROFILE=profile,
                QPC_JOURNAL_OUTPUT=str(d / "result.json"),
                QPERIAPT_PUBLIC_SERVICE_EVIDENCE=str(d / "private"),
                QPC_SERVICE_LANES=str(lanes),
            )
            with (
                (d / "stdout").open("xb") as stdout,
                (d / "stderr").open("xb") as stderr,
            ):
                subprocess.run(
                    [
                        binary,
                        "--exact",
                        "measure_concurrent_service",
                        "--nocapture",
                        "--test-threads=1",
                    ],
                    env=env,
                    stdout=stdout,
                    stderr=stderr,
                    timeout=360,
                    check=True,
                )
            if (d / "stderr").read_bytes() or b"1 passed; 0 failed; 0 ignored;" not in (
                d / "stdout"
            ).read_bytes():
                raise ValueError("diagnostic workload did not pass")
            result = BUILD["info"](d / "result.json")
            effects_archive = d / "effects.zip"
            with zipfile.ZipFile(effects_archive, "x", zipfile.ZIP_DEFLATED) as z:
                for lane in range(lanes):
                    effects = (
                        d
                        / "private"
                        / f"lane-{lane}"
                        / "responder"
                        / "measured-effects"
                    )
                    if not effects.is_dir() or effects.is_symlink():
                        raise ValueError("missing original recipient effect directory")
                    for path in effects.iterdir():
                        if not path.is_file() or path.is_symlink():
                            raise ValueError("invalid effect file")
                        z.write(path, f"effects/{lane}/{path.name}")
            with zipfile.ZipFile(effects_archive) as z:
                checked = COMPARE["READ"]["concurrent"](
                    z, z.namelist(), "", result, False, True
                )
            counts = analyze_trace(result)
            cases.append(
                dict(
                    repeat=repeat,
                    profile=profile,
                    lanes=lanes,
                    effects=checked["effects"],
                    effects_sha256=BUILD["sha"](effects_archive),
                    source_sha256=BUILD["sha"](d / "result.json"),
                    **counts,
                )
            )
            print(d.name, "effects", checked["effects"], flush=True)
    put(out / "SUMMARY.json", {"purpose": "diagnostic_only", "cases": cases})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    subs = parser.add_subparsers(dest="action", required=True)
    new = subs.add_parser("build")
    for name in (
        "out",
        "installed",
        "cache",
        "observer",
        "sdk-report",
        "engine-report",
    ):
        new.add_argument("--" + name, type=Path, required=True)
    for name in ("identity-sha256", "sdk-sha256", "engine-sha256"):
        new.add_argument("--" + name, required=True)
    run = subs.add_parser("measure")
    run.add_argument("out", type=Path)
    args = parser.parse_args()
    (build if args.action == "build" else measure)(args)
