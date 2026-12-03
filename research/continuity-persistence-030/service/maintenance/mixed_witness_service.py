"""Qualify and replay mixed Witness command groups against three frozen native controls."""
import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import platform
import shutil
import subprocess

import request_roster_service as roster

HERE = Path(__file__).resolve().parent
read, write, digest, require = roster.read, roster.write, roster.digest, roster.require
SPEC = read(HERE / "mixed-witness-inputs.json")
MODE = "mixed-witness"
LABELS = ("roster", "021", "020")
COMPARE = roster.prior.LINUX["COMPARE"]


def reference(host, label):
    ref = SPEC["controls"][host][label]
    path = HERE / ref["file"]
    require(digest(path) == ref["sha256"], "different original control set")
    return read(path)[ref["arm"]]


def mixed_inputs():
    return {"files": {name: row["after"] for name, row in SPEC["files"].items()},
            "wire": SPEC["wire_after"], "design": digest(HERE / "mixed-witness-inputs.json")}


def install(product, observer):
    for name, row in SPEC["files"].items():
        path = product / name
        require((digest(path) == row["before"]) if row["before"] is not None else not path.exists(),
                "different original engine member " + name)
    wire = observer / "tests/observer_io.rs"
    require(digest(wire) == SPEC["wire_before"], "different original signed ingress")
    for folder, name, pin in ((product, "mixed-witness-commands.patch", SPEC["engine_patch"]),
                              (observer, "mixed-witness-ingress.patch", SPEC["ingress_patch"])):
        patch = HERE.parent / name
        require(digest(patch) == pin, "different experiment patch " + name)
        subprocess.run(["patch", "-f", "-p1", "-i", patch], cwd=folder, check=True)
    inputs = mixed_inputs()
    require(all(digest(product / name) == pin for name, pin in inputs["files"].items())
            and digest(wire) == inputs["wire"], "unexpected installed Witness implementation")
    return inputs


def current_engine():
    fields = roster.engine_inputs("request-rosters")
    witnesses = fields["witness_sources"] | mixed_inputs()["files"]
    return dict(fields, witness_sources=witnesses, wire=SPEC["wire_after"])


def verify_candidate(host, candidate):
    original = reference(host, "roster")
    require(candidate["treatment"] == MODE and candidate["mixed_witness"] == mixed_inputs()
            and candidate["mode"] == "qualification" and candidate["product_archives"] == original["product_archives"]
            and candidate["rustc"] == original["rustc"], "different candidate, compiler or package graph")
    fields = current_engine()
    if host == "mac":
        require(candidate["roster_sources"] == fields and candidate["product_revision"] == SPEC["source"]
                and all(candidate[k] == original[k] for k in ("scheduler", "release_lock", "workload_sources", "sink")),
                "different Mac engine or workload")
    else:
        require(candidate["source_revision"] == SPEC["source"] and candidate["original_source"] == roster.SPEC["source_inventory_sha256"]
                and all(candidate[k] == v for k,v in fields.items())
                and all(candidate[k] == original[k] for k in ("lock", "resolved", "platform", "storage")),
                "different Linux engine or workload")


def stage_linux(source, arms):
    manifest = source / "SOURCES.json"
    require(digest(manifest) == roster.SPEC["source_inventory_sha256"], "different shipped sources")
    original = read(manifest)
    for name, pin in original["files"].items():
        require(digest(source / name) == pin, "changed installed file " + name)
    arm = arms / MODE
    shutil.copytree(source / "candidate", arm)
    product, observer = arm / "product", arm / "observer"
    roster.configure_arm(product, observer, "request-rosters")
    inputs = install(product, observer)
    record = dict(original["arms"]["candidate"], treatment=MODE, mixed_witness=inputs,
                  original_source=roster.SPEC["source_inventory_sha256"], **current_engine())
    selected = {"arms": {MODE: record}, "design_sha256": inputs["design"]}
    write(arms / "SOURCES.json", selected)
    return selected


def prepare_linux(source, work, out):
    write(out / "BUILD_ENVIRONMENT.json", roster.prior.READS["allocation"](work))
    arms = work / "arms"
    selected = stage_linux(source, arms)
    shutil.copyfile(arms / "SOURCES.json", out / "SOURCES.json")
    compiler = out / "compiler"
    compiler.mkdir()
    roster.prior.LINUX["build"](arms, work, selected, compiler)
    return compiler / ("qual-" + MODE)


def register(host, previous, candidate, out):
    verify_candidate(host, read(candidate / "identity.json"))
    pins = {}
    for label in LABELS:
        old_pair = "021-rosters" if label == "021" else "020-rosters"
        old_side = "candidate" if label == "roster" else "control"
        control = previous / old_pair / ("qual-" + old_side)
        require(dict(read(control / "identity.json"), variant=old_side) == reference(host, label),
                "unregistered control " + label)
        pair = out / label
        pair.mkdir()
        identities = {}
        for side, src in (("control", control), ("candidate", candidate)):
            dest = pair / ("qual-" + side)
            dest.mkdir()
            identity = dict(read(src / "identity.json"), variant=side)
            require(set(identity["binaries"]) in ({"concurrent_service"}, {"concurrent_service", "journal_lifecycle"}),
                    "unexpected executable census")
            for name, pin in identity["binaries"].items():
                require(digest(src / name) == pin, "changed executable " + name)
                shutil.copy2(src / name, dest / name)
                require(digest(dest / name) == pin, "different copied executable")
            write(dest / "identity.json", identity)
            identities[side] = identity
        write(pair / "inputs.json", identities)
        pins[label] = digest(pair / "inputs.json")
        roster.prior.check_pair(pair, pins[label])
    write(out / "PREMEASUREMENT.json", {"host": host, "pins": pins, "design": mixed_inputs()["design"]})


def command_counts(row):
    before, after = row["witness_before"], row["witness_after"]
    def difference(left, right):
        require(type(left) is int and type(right) is int and 0 <= left <= right, "non-monotonic Witness counter")
        return right - left
    vectors = {}
    for key in ("group_widths", "command_groups", "mixed_groups"):
        require(len(before[key]) == len(after[key]) == 4, "wrong group width")
        vectors[key] = [difference(a,b) for a,b in zip(before[key],after[key],strict=True)]
    all_groups, commands, mixed = (vectors[n] for n in ("group_widths","command_groups","mixed_groups"))
    advanced, selected, commits = (difference(before[n],after[n]) for n in ("grouped_advances","selected_advances","group_selections"))
    require(all(m <= c <= g for m,c,g in zip(mixed,commands,all_groups,strict=True)) and all_groups[0] == 0,
            "invalid mixed-group census")
    members = sum(i*n for i,n in enumerate(commands,1))
    require(sum(commands) <= advanced <= members - sum(mixed)
            and commits <= sum(commands) and commits <= selected <= advanced
            and (commits > 0) == (selected > 0), "invalid Advance or durable-selection census")
    require(advanced >= sum(i*(c-m)+m for i,(c,m) in enumerate(zip(commands,mixed,strict=True),1)),
            "Advance-only groups are missing members")
    return {"command_groups": sum(commands), "mixed_groups": sum(mixed), "advance_requests": advanced,
            "changed_heads": selected, "durable_selections": commits, "selections_saved": selected - commits}


def window(host, pair, kind, pin, *, candidate_mode=MODE):
    counts = {}
    def validate(row, identity):
        if host == "mac":
            media = COMPARE["validate_media"](row, identity)
        else:
            media = roster.prior.LINUX["storage_readback"](row, identity)
        if row["profile"] == "witness" and identity.get("treatment") in ("request-rosters", MODE, candidate_mode):
            roster.prior.READY["check_dispatch"](row, "grouped-advances")
            if identity["treatment"] in (MODE, candidate_mode):
                record = command_counts(row)
                if identity["variant"] == "candidate" and identity["treatment"] == candidate_mode:
                    for key, value in record.items():
                        counts[key] = counts.get(key, 0) + value
        return media
    args = argparse.Namespace(inputs=pair / "inputs.json", pin=pin, archive=pair / (kind + ".zip"))
    result = COMPARE["verify"](args, storage_readback=validate)
    return dict(result, candidate_commands=counts)


def host_environment(host, work):
    if host == "linux":
        return roster.prior.READS["allocation"](work)
    require(platform.system() == "Darwin" and platform.machine() == "arm64", "expected native Apple silicon")
    power = subprocess.check_output(["pmset","-g","batt"], text=True).splitlines()[0]
    require("AC Power" in power, "timing host requires AC power")
    disk = os.statvfs(work)
    return {"time": datetime.now(timezone.utc).isoformat(), "power": power, "load": list(os.getloadavg()),
            "available_bytes": disk.f_bavail * disk.f_frsize, "system": platform.mac_ver()[0],
            "model": subprocess.check_output(["sysctl","-n","hw.model"],text=True).strip()}


def measure(host, work, out):
    return measure_registered(host, work, out, LABELS, mixed_inputs()["design"], window)


def measure_registered(host, work, out, labels, design, reader):
    registration = read(out / "PREMEASUREMENT.json")
    pins = registration["pins"]
    require(set(pins) == set(labels) and registration["host"] == host and registration["design"] == design,
            "changed premeasurement registration")
    observed = host_environment(host, work)
    if host == "linux":
        built = read(out / "BUILD_ENVIRONMENT.json")
        require(all(observed[k] == built[k] for k in ("cpus","node","mount")), "different build and timing allocation")
    write(out / "ENVIRONMENT.json", observed)
    for name, pin in pins.items():
        roster.prior.check_pair(out / name, pin)
    total = 0
    for label in labels:
        pair = out / label
        for kind in ("offered","throughput"):
            result = record_window(host,work,pair,kind,pins[label],reader)
            total += result["effects"]
            print(label,kind,result["effects"],flush=True)
    require(total == 3840 * len(labels), "incomplete confirmed receiver effects")
    write(out / "COMPLETED.json", {"effects": total, "pins": pins, "host": host, "job": observed.get("job")})


def record_window(host, work, pair, kind, pin, reader):
    before = host_environment(host,work)
    args = argparse.Namespace(inputs=pair/"inputs.json", pin=pin, workload=kind,
                              archive=pair/(kind+".zip"), raw=work/(pair.name+"-"+kind))
    COMPARE["record"](args)
    write(pair/(kind+"-environment.json"), {"before":before,"after":host_environment(host,work)})
    result = reader(host,pair,kind,pin)
    write(pair/(kind+".json"),result)
    return result


def review(out, *, frozen=False):
    registered = read(out / "PREMEASUREMENT.json")
    host, pins = registered["host"], registered["pins"]
    require(host in ("linux","mac") and set(pins) == set(LABELS) and registered["design"] == mixed_inputs()["design"],
            "different study design")
    if frozen:
        cohort = read(HERE / "mixed-witness-cohorts.json")
        require(pins == cohort[host + "_inputs"] and registered["design"] == cohort["design"]
                and SPEC["source"] == cohort["source"], "different frozen cohort")
        if host == "linux":
            require(digest(out / "SOURCES.json") == cohort["linux_selected_sources"], "different frozen build")
    complete = read(out / "COMPLETED.json")
    require(complete["pins"] == pins and complete["host"] == host and complete["job"] == read(out / "ENVIRONMENT.json").get("job"),
            "mismatched completion")
    rows, groups, total, same = [], {}, 0, None
    for label in LABELS:
        pair = out / label
        require(digest(pair / "inputs.json") == pins[label], "different measurement inputs")
        identities = read(pair / "inputs.json")
        if frozen:
            require({k:v["binaries"]["concurrent_service"] for k,v in identities.items()} == cohort[host + "_executables"][label],
                    "different frozen service executable")
        require(identities["control"] == dict(reference(host,label),variant="control"), "different frozen control")
        candidate = identities["candidate"]
        verify_candidate(host, candidate)
        require(candidate["variant"] == "candidate" and (same is None or same == candidate), "different candidate across comparisons")
        same = candidate
        if host == "linux":
            sources = read(out / "SOURCES.json")
            require(candidate["source_inventory"] == digest(out / "SOURCES.json")
                    and sources["design_sha256"] == registered["design"] and set(sources["arms"]) == {MODE}
                    and all(candidate[k] == v for k,v in sources["arms"][MODE].items()), "different staged Linux sources")
        for kind, metric, gate in (("offered","offered_1k_epoch1_median_ms","offered_latency_comparison"),
                                   ("throughput","confirmed_per_second","paired")):
            result = window(host, pair, kind, pins[label])
            require(result == read(pair / (kind + ".json")) and result["workload"] == kind and result["cohorts"] == 32,
                    "different independent service readback")
            total += result["effects"]
            groups[label+"-"+kind] = result["candidate_commands"]
            for key, values in result["groups"].items():
                rows.append({"control_name":label,"profile":key,"metric":metric,"control":values["control"][metric],
                             "candidate":values["candidate"][metric],"decision":values[gate]})
    require(total == complete["effects"] == 11520, "missing receiver records")
    return {"host":host,"source":SPEC["source"],"effects":total,"rows":rows,"candidate_commands":groups}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="action", required=True)
    for name, fields in (("prepare",("source","work","previous","out")),("register-mac",("previous","candidate","out")),
                         ("measure",("work","out")),("review",("out",))):
        cmd = commands.add_parser(name)
        for field in fields:
            cmd.add_argument(field,type=Path)
        if name == "review":
            cmd.add_argument("--frozen",action="store_true",help="verify the preregistered native executable hashes")
    args = parser.parse_args()
    out = args.out.resolve()
    if args.action == "prepare":
        candidate = prepare_linux(args.source.resolve(),args.work.resolve(),out)
        register("linux",args.previous.resolve(),candidate,out)
    elif args.action == "register-mac":
        register("mac",args.previous.resolve(),args.candidate.resolve(),out)
    elif args.action == "measure":
        measure(read(out / "PREMEASUREMENT.json")["host"],args.work.resolve(),out)
    else:
        print(json.dumps(review(out,frozen=args.frozen),indent=2,sort_keys=True))
