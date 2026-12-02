"""Install and replay the bounded read-only Witness experiment in the original Linux workload."""

import argparse
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess


HERE = Path(__file__).resolve().parent
LINUX = runpy.run_path(str(HERE / "linux_service.py"))
READY = runpy.run_path(str(HERE / "ready_witness.py"))
require, digest, write = (LINUX[name] for name in ("require", "digest", "write"))
PAIRS = {"ingress-reads": ("read-ingress", "ready-reads"),
         "020-reads": ("released", "ready-reads"), "021-reads": ("maintenance", "ready-reads")}


def read(path):
    return json.loads(path.read_bytes())


def replace(text, old, new):
    require(text.count(old) == 1, "unexpected original bounded ingress")
    return text.replace(old, new)


def observer(directory, mode):
    require(mode in PAIRS["ingress-reads"], "unregistered dispatch")
    old = READY["install_observer"](directory, "serial-ingress")
    require(old == read(HERE / "ready-witness-inputs.json")["serial-ingress"]["framed_witness_sha256"],
            "different original bounded ingress")
    file = directory / "tests/observer_io.rs"
    text = replace(file.read_text(), "if ready[at].request[204] == 2",
                   "if matches!(ready[at].request[204], 1 | 4)")
    text = replace(text, "ready[end].request[204] == 2", "matches!(ready[end].request[204], 1 | 4)")
    if mode == "ready-reads":
        start = text.index("fn try_ready_group(_owner:")
        text = text[:start] + """fn try_ready_group(owner: &mut p::AnchorStore, frames: &[&[u8]], now: u64,
                run: &p::session_exchange::Run<'_>) -> Result<Option<Vec<Vec<u8>>>> {
            Ok(owner.try_handle_ready_observations(frames, now, || run.check().map_err(|e| {
                let kind = match &e {
                    p::session_exchange::Error::Cancelled => io::ErrorKind::Interrupted,
                    p::session_exchange::Error::Deadline => io::ErrorKind::TimedOut,
                    _ => io::ErrorKind::Other,
                };
                p::DurableError::Io(io::Error::new(kind, e))
            }))?)
        }
"""
    file.write_text(text)
    return digest(file)


def replay(directory, kind, pin):
    census = {}

    def account(row, identity):
        LINUX["storage_readback"](row, identity)
        mode = identity.get("treatment")
        if mode in PAIRS["ingress-reads"] and row["profile"] == "witness":
            semantics = "serial-ingress" if mode == "read-ingress" else "grouped-advances"
            counts = READY["check_dispatch"](row, semantics)
            census.setdefault(mode, []).append(counts)

    args = argparse.Namespace(inputs=directory / "inputs.json", pin=pin, archive=directory / (kind + ".zip"))
    result = LINUX["COMPARE"]["verify"](args, storage_readback=account)
    for counts in census.values():
        require(len(counts) == 8, "incomplete observation-group census")
    return dict(result, read_only_dispatch=census)


def allocation(work):
    cpus = sorted(os.sched_getaffinity(0))
    mount = subprocess.check_output(["findmnt", "-n", "-T", work, "-o", "SOURCE,FSTYPE"], text=True).split()
    require(len(cpus) == int(os.environ["SLURM_CPUS_PER_TASK"]) == 128 and mount[0].startswith("/dev/")
            and mount[1] == "xfs", "requires the registered 128-core local XFS allocation")
    return {"cpus": cpus, "node": os.uname().nodename, "mount": mount, "job": os.environ["SLURM_JOB_ID"]}


def prepare(source, work, baseline, out):
    spec = read(HERE / "ready-read-inputs.json")
    original = read(source / "SOURCES.json")
    require(digest(source / "SOURCES.json") == spec["original_source_inventory"]
            and original["arms"]["candidate"]["source_revision"] == spec["source"]
            and digest(baseline / "inputs.json") == spec["original_binary_pin"], "wrong original comparison")
    require(spec["pairs"] == {key: list(pair) for key, pair in PAIRS.items()}, "changed design")
    for name, checksum in original["files"].items():
        require(digest(source / name) == checksum, "changed original input " + name)
    write(out / "BUILD_ENVIRONMENT.json", allocation(work))
    stock = read(baseline / "inputs.json")
    bins = {}
    for role, arm in (("released", "control"), ("maintenance", "candidate")):
        path = baseline / ("qual-" + arm)
        require(read(path / "identity.json") == stock[arm] and stock[arm]["source_inventory"] == spec["original_source_inventory"]
                and digest(path / "concurrent_service") == stock[arm]["binaries"]["concurrent_service"],
                "different original executable")
        bins[role] = path
    variants = {}
    arms = work / "arms"
    arms.mkdir()
    patch = HERE.parent / "ready-observations.patch"
    require(digest(patch) == spec["patch"], "different product treatment")
    for mode in PAIRS["ingress-reads"]:
        frame = arms / mode
        shutil.copytree(source / "candidate", frame)
        wire = observer(frame / "observer", mode)
        require(wire == spec["wires"][mode], "incorrect experimental ingress")
        product = frame / "product"
        if mode == "ready-reads":
            subprocess.run(["patch", "-f", "-p1", "-i", str(patch)], cwd=product, check=True)
        for path, checksum in spec["engine"][mode].items():
            require(digest(product / path) == checksum, "engine differs: " + path)
        variants[mode] = dict(original["arms"]["candidate"], treatment=mode, wire=wire,
                              witness_sources=spec["engine"][mode], original_source=spec["original_source_inventory"])
    selection = {"arms": variants, "design_sha256": digest(HERE / "ready-read-inputs.json")}
    write(arms / "SOURCES.json", selection)
    compiler = out / "compiler"
    compiler.mkdir()
    LINUX["build"](arms, work, selection, compiler)
    for mode in variants:
        bins[mode] = compiler / ("qual-" + mode)
    pins = {}
    for name, pair in PAIRS.items():
        directory = out / name
        directory.mkdir()
        ids = {}
        for arm, mode in zip(("control", "candidate"), pair, strict=True):
            path = bins[mode]
            ident = read(path / "identity.json")
            require(digest(path / "concurrent_service") == ident["binaries"]["concurrent_service"], "wrong service executable")
            ids[arm] = dict(ident, variant=arm)
            selected = directory / ("qual-" + arm)
            selected.mkdir()
            shutil.copy2(path / "concurrent_service", selected / "concurrent_service")
            write(selected / "identity.json", ids[arm])
        write(directory / "inputs.json", ids)
        pins[name] = digest(directory / "inputs.json")
    write(out / "PREMEASUREMENT.json", pins)


def measure(work, out):
    observed = allocation(work)
    built = read(out / "BUILD_ENVIRONMENT.json")
    require(all(observed[key] == built[key] for key in ("cpus", "node", "mount")), "different native node or XFS device")
    write(out / "ENVIRONMENT.json", observed)
    pins = read(out / "PREMEASUREMENT.json")
    require(set(pins) == set(PAIRS), "incomplete set of pinned controls")
    for label, pin in pins.items():
        pair = out / label
        require(digest(pair / "inputs.json") == pin, "registered control inputs changed")
        for arm, identity in read(pair / "inputs.json").items():
            selected = pair / ("qual-" + arm)
            require(read(selected / "identity.json") == identity
                    and digest(selected / "concurrent_service") == identity["binaries"]["concurrent_service"],
                    "registered service executable changed")
    effects = 0
    for name in PAIRS:
        directory = out / name
        for kind in ("offered", "throughput"):
            args = argparse.Namespace(inputs=directory / "inputs.json", pin=pins[name], archive=directory / (kind + ".zip"),
                                      raw=work / (name + "-" + kind), workload=kind)
            LINUX["COMPARE"]["record"](args)
            result = replay(directory, kind, pins[name])
            write(directory / (kind + ".json"), result)
            effects += result["effects"]
    require(effects == 11520, "incomplete delivery readbacks")
    write(out / "COMPLETED.json", {"effects": effects, "pins": pins, "job": os.environ["SLURM_JOB_ID"]})


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("source", "work", "baseline", "out"):
        parser.add_argument(field, type=Path)
    parser.add_argument("--stage", choices=("all", "prepare", "measure"), default="all")
    args = parser.parse_args()
    if args.stage in ("all", "prepare"):
        prepare(args.source.resolve(), args.work.resolve(), args.baseline.resolve(), args.out.resolve())
    if args.stage in ("all", "measure"):
        measure(args.work.resolve(), args.out.resolve())
