"""Create a reviewer bundle from the registered service archives and a small explicit file list."""

import argparse
import hashlib
import json
import runpy
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[3]
STUDY = Path("research/continuity-persistence-030")
SERVICE = STUDY / "service"
READER = SERVICE / "maintenance/results.py"


def digest(data):
    return hashlib.sha256(data).hexdigest()


def create(root, output):
    results = runpy.run_path(str(HERE / "results.py"))
    summary = results["summarize"](root)
    expected_effects = len(results["PAIRS"]) * (32 * 24 + 32 * 96)
    if summary["independently_reopened_effects"] != expected_effects:
        raise ValueError("incomplete original application effects")
    members = {}

    def add(name, data):
        name = Path(name).as_posix()
        if name in members or name.startswith("/") or ".." in Path(name).parts:
            raise ValueError("unexpected archive member")
        members[name] = data

    def add_file(source, name):
        if source.is_symlink() or not source.is_file():
            raise ValueError(f"missing regular evidence file {name}")
        add(name, source.read_bytes())

    for name in (
        "artifact/evidence_io.py",
        STUDY / "baseline_readback.py",
        SERVICE / "readback.py",
        SERVICE / "collect.py",
        SERVICE / "designs.json",
        SERVICE / "PROTOCOL.md",
        SERVICE / "preenrolled-drains.patch",
        SERVICE / "terminal-full.patch",
        SERVICE / "dependencies/coalescing-sources.json",
        SERVICE / "evidence/coalescing-environment.json",
        STUDY / "review/MANUSCRIPT_47D74F7F.md",
        STUDY / "review/evidence/manuscript-47d74f7f.json",
        *(
            SERVICE / "maintenance" / leaf
            for leaf in (
                "compare.py",
                "build.py",
                "results.py",
                "witness_time.py",
                "PROTOCOL.md",
                "observer-inputs.json",
                "terminal-inputs.json",
            )
        ),
    ):
        add_file(ROOT / name, name)
    add_file(root / "registered-inputs.json", "measurements/registered-inputs.json")
    for pair in results["PAIRS"]:
        name = Path(pair) / "inputs.json"
        add_file(root / name, Path("measurements") / name)
        for workload in ("offered", "throughput"):
            for ext in ("json", "zip"):
                name = f"{pair}-{workload}.{ext}"
                add_file(root / name, "measurements/" + name)
    for name in (
        "samsung-upgrade/RESULTS.json",
        "full-volume-0/RESULTS.json",
        "full-volume-8192/RESULTS.json",
        "volume/RESULTS.json",
        *(
            f"recovery-{variant}/proof/RESULTS.json"
            for variant in ("stable", "preenrolled", "terminal-full")
        ),
    ):
        add_file(root / name, "recovery/" + name)
    child = runpy.run_path(str(HERE / "witness_time.py"))
    handlers = child["timings"](root, "020-021")
    add(
        "witness-time.json",
        (json.dumps(handlers, indent=2, sort_keys=True) + "\n").encode(),
    )
    add("results.json", (json.dumps(summary, indent=2, sort_keys=True) + "\n").encode())
    commits = {
        k: subprocess.check_output(
            ["git", "rev-parse", ref], cwd=ROOT, text=True
        ).strip()
        for k, ref in {
            "study": "HEAD",
            "maintenance_measured": "c4af820e^{commit}",
            "manuscript_reviewed": "47d74f7f^{commit}",
        }.items()
    }
    add("sources.json", (json.dumps(commits, indent=2, sort_keys=True) + "\n").encode())
    readme = """# Q-Periapt service comparisons and recovery readbacks

The maintenance comparator uses the installed 0.2.1 packages at the source in `sources.json`.
The 0.2.0 control uses the published release. Both 0.3.0 storage treatments are research candidates.
Each of the five comparisons includes eight paired blocks for each storage profile and workload.
The one-pair latency window starts at application submission. The four-pair throughput window
counts all 96 durable confirmations and includes four rekeys. Both targets require seven paired
blocks and the pooled threshold. The signed TCP Witness runs on the measurement host.

From the unpacked directory, use Python 3.12 or later to check the original receiver effects,
the altered-record controls, and the reported timings.

    python3 -B research/continuity-persistence-030/service/maintenance/results.py measurements > replay.json
    python3 -c 'import json; assert json.load(open("replay.json")) == json.load(open("results.json"))'
    python3 -B research/continuity-persistence-030/service/maintenance/witness_time.py measurements 020-021

`SHA256SUMS` covers all other members. The original public result archives contain test delivery
identities and application bytes. The recovery summaries cover mixed versions, a physical Android
peer, disk space exhaustion and real device selection. They preserve the scope of each check.
The paper audit identifies the specific 156-page draft reviewed and the scope of its proof results.
Independent reviewer opinions and real power-loss tests require their own records.
"""
    add("README.md", readme.encode())
    add(
        "SHA256SUMS",
        "".join(
            f"{digest(data)}  {name}\n" for name, data in sorted(members.items())
        ).encode(),
    )
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        tmp = Path(tmp)
        archive = tmp / "packet.zip"
        with zipfile.ZipFile(
            archive, "x", compression=zipfile.ZIP_DEFLATED, compresslevel=6
        ) as z:
            for name, data in sorted(members.items()):
                entry = zipfile.ZipInfo(name, date_time=(2026, 12, 2, 0, 0, 0))
                entry.external_attr = 0o100644 << 16
                entry.compress_type = (
                    zipfile.ZIP_STORED
                    if name.endswith(".zip")
                    else zipfile.ZIP_DEFLATED
                )
                z.writestr(entry, data)
        unpacked = tmp / "fresh"
        with zipfile.ZipFile(archive) as z:
            if z.testzip() is not None or set(z.namelist()) != set(members):
                raise ValueError("corrupted delivery archive")
            for name, data in members.items():
                if digest(z.read(name)) != digest(data):
                    raise ValueError("delivered member differs: " + name)
            z.extractall(unpacked)
        verification = subprocess.check_output(
            [sys.executable, "-B", READER, "measurements"], cwd=unpacked
        )
        if json.loads(verification) != summary:
            raise ValueError("standalone replay differs")
        # Same-filesystem, exclusive installation of the verified archive.
        output.hardlink_to(archive)
    return {
        "file": str(output),
        "sha256": digest(output.read_bytes()),
        "members": len(members),
        "confirmed_effects": expected_effects,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("measurement_root", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    print(
        json.dumps(
            create(args.measurement_root.resolve(), args.output.absolute()), indent=2
        )
    )
