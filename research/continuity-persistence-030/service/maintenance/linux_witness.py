"""Matched native Linux comparisons for serial Witness ingress and grouped fresh Advances."""
import argparse
import json
import os
from pathlib import Path
import platform
import runpy
import shutil
import subprocess
import zipfile


HERE = Path(__file__).resolve().parent
LINUX = runpy.run_path(str(HERE / "linux_service.py"))
COMPARE = LINUX["COMPARE"]
require, digest, write = LINUX["require"], LINUX["digest"], LINUX["write"]
DISPATCH = runpy.run_path(str(HERE / "ready_witness.py"))["check_dispatch"]
PAIRS = {"021-serial-ingress": ("maintenance", "serial-ingress"),
         "021-grouped-advances": ("maintenance", "grouped-advances"),
         "ingress-grouped-advances": ("serial-ingress", "grouped-advances"),
         "020-grouped-advances": ("released", "grouped-advances")}


def read(path):
    return json.loads(path.read_bytes())


def replay(directory, kind, pin):
    census = {}
    def observe(row, identity):
        LINUX["storage_readback"](row, identity)
        mode = identity.get("treatment")
        if mode in ("serial-ingress", "grouped-advances") and row["profile"] == "witness":
            result = DISPATCH(row, mode)
            census.setdefault(mode, []).append(result)
    args = argparse.Namespace(inputs=directory / "inputs.json", pin=pin, archive=directory / (kind + ".zip"))
    result = COMPARE["verify"](args, storage_readback=observe)
    for rows in census.values():
        require(len(rows) == 8, "Witness dispatch evidence missing from a block")
    return dict(result, measured_witness_dispatch=census)


def run(src, extra, base, work, out):
    spec = read(extra / "PROTOCOL.json")
    require(spec["pairs"] == {k:list(v) for k,v in PAIRS.items()}, "unregistered comparison")
    require(platform.machine()=="x86_64" and platform.system()=="Linux" and
            len(os.sched_getaffinity(0)) == int(os.environ["SLURM_CPUS_PER_TASK"]) == 128,
            "the comparison requires the registered full-node CPU allocation")
    mount = subprocess.check_output(["findmnt", "-n", "-T", work, "-o", "SOURCE,FSTYPE"], text=True).split()
    require(len(mount)==2 and mount[0].startswith("/dev/") and mount[1] in {"xfs","ext4","btrfs"},
            "native local block storage required")
    write(out/"allocation.json",dict(node=platform.node(), kernel=platform.release(), cpus=sorted(os.sched_getaffinity(0)),
                                    mount=mount, job=os.environ["SLURM_JOB_ID"], rustc=subprocess.check_output(["rustc","-vV"],text=True).strip()))
    original = read(src/"SOURCES.json")
    require(digest(src/"SOURCES.json") == spec["base_inventory"] and digest(base/"inputs.json")==spec["base_binary_pin"],
            "different released or maintenance baseline")
    for path,expected in original["files"].items():
        require(digest(src/path)==expected, "different native service inputs " + path)
    for path,expected in spec["files"].items():
        require(digest(extra/path)==expected, "different experimental source " + path)
    stock=read(base/"inputs.json")
    bins={"released":base/"qual-control","maintenance":base/"qual-candidate"}
    for role,directory in bins.items():
        arm="control" if role=="released" else "candidate"
        require(read(directory/"identity.json")==stock[arm] and stock[arm]["source_inventory"]==spec["base_inventory"]
                and digest(directory/"concurrent_service")==stock[arm]["binaries"]["concurrent_service"],
                "original native executable identity mismatch")
    expanded=work/"arms";expanded.mkdir(mode=0o700);variants={}
    for mode in ("serial-ingress","grouped-advances"):
        target=expanded/mode
        shutil.copytree(src/"candidate",target)
        wire=target/"observer/tests/observer_io.rs"
        require(digest(wire)==spec["original_wire"], "different original framed transport")
        shutil.copyfile(extra/mode/"observer_io.rs",wire)
        selected=spec["implementations"][mode]
        require(digest(wire)==selected["framed_witness_sha256"],"incorrect installed Witness ingress")
        for rel,expected in selected["engine"].items():
            destination=target/"product"/rel
            if mode=="grouped-advances":
                if rel in spec["original_engine"]:
                    require(digest(destination)==spec["original_engine"][rel], "different original group engine")
                else:
                    require(not destination.exists(), "unexpected pre-existing group implementation")
                shutil.copyfile(extra/mode/rel,destination)
            require(digest(destination)==expected,"incorrect installed Witness engine")
        variants[mode]=dict(original["arms"]["candidate"],treatment=mode,witness_sources=selected)
    records={"arms":variants,"original_source_inventory":spec["base_inventory"],"protocol":digest(extra/"PROTOCOL.json")}
    write(expanded/"SOURCES.json",records)
    compiler=out/"compiler";compiler.mkdir(mode=0o700)
    LINUX["build"](expanded,work,records,compiler)
    for mode in variants:
        bins[mode]=compiler/("qual-"+mode)
    pins={}
    for label,(first,second) in PAIRS.items():
        dest=out/label;dest.mkdir(mode=0o700);ids={}
        for arm,mode in (("control",first),("candidate",second)):
            home=bins[mode];ident=read(home/"identity.json");exe=home/"concurrent_service"
            require(digest(exe)==ident["binaries"]["concurrent_service"],"wrong executable before registration")
            identity=dict(ident,variant=arm);loc=dest/("qual-"+arm);loc.mkdir(mode=0o700)
            shutil.copy2(exe,loc/"concurrent_service");write(loc/"identity.json",identity);ids[arm]=identity
        write(dest/"inputs.json",ids);pins[label]=digest(dest/"inputs.json")
    write(out/"PREMEASUREMENT.json",pins)
    effects=0
    for label in PAIRS:
        dest=out/label
        for kind in ("offered","throughput"):
            args=argparse.Namespace(inputs=dest/"inputs.json",pin=pins[label],archive=dest/(kind+".zip"),
                                    raw=work/(label+"-"+kind+"-raw"),workload=kind)
            COMPARE["record"](args);observed=replay(dest,kind,pins[label]);write(dest/(kind+".json"),observed);effects+=observed["effects"]
    require(effects==15360,"missing retained delivery")
    write(out/"COMPLETED.json",{"effects":effects,"pins":pins,"job":os.environ["SLURM_JOB_ID"]})


if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for key in ("source","extra","baseline","work","out"):
        p.add_argument("--"+key,type=Path,required=True)
    a=p.parse_args();run(a.source.resolve(),a.extra.resolve(),a.baseline.resolve(),a.work.resolve(),a.out.resolve())
