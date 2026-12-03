"""Measure P-256 generator tables in the frozen mixed-command application service."""
import argparse
import json
import shutil
from pathlib import Path
from zipfile import ZipFile

import basepoint_feature as feature
import mixed_witness_service as mixed
from witness_time import handler_times

HERE = Path(__file__).resolve().parent
LABELS = ("mixed","021","020")
SPEC = feature.spec()
DESIGN = feature.digest(HERE / "basepoint-inputs.json")
MODE = feature.MODE
read, write, digest, require = mixed.read, mixed.write, mixed.digest, mixed.require


def reference(host, label):
    entry = SPEC["controls"][host][label]
    path = HERE / entry["path"]
    require(digest(path) == entry["sha256"], "different frozen original pair")
    return read(path)[entry["arm"]]


def verify_candidate(host, candidate):
    original = reference(host,"mixed")
    receipt = candidate["basepoint"]
    expected = {k:sorted(v+([feature.ADDED[k]] if k in feature.ADDED else []))
                for k,v in SPEC["compiler_features"].items()}
    require(receipt["manifest"] == SPEC["manifests"]["packaged"]
            and receipt["original_graph"] == SPEC["original_graph"][host] and receipt["compiled_features"] == expected
            and len(bytes.fromhex(receipt["compiler_log_sha256"])) == 32, "different provider implementation")
    exceptions = {"variant","treatment","binaries","basepoint"}
    if host == "linux":
        exceptions.update(("source_inventory","basepoint_manifest","previous_inventory"))
        require(candidate["previous_inventory"] == original["source_inventory"] == SPEC["source_inventory_sha256"]
                and candidate["basepoint_manifest"] == receipt["manifest"], "different base engine")
    remain = lambda row: {key:v for key,v in row.items() if key not in exceptions}
    require(remain(original) == remain(candidate) and candidate["treatment"] == MODE
            and candidate["binaries"]["concurrent_service"] != original["binaries"]["concurrent_service"],
            "different service beyond the registered generator table")


def stage(source, work):
    arms = work / "arms"
    selected = mixed.stage_linux(source,arms)
    require(digest(arms/"SOURCES.json") == SPEC["source_inventory_sha256"], "different original mixed engine")
    (arms/"SOURCES.json").rename(arms/"MIXED.json")
    arm = arms / MODE
    (arms/mixed.MODE).rename(arm)
    manifest = feature.enable(arm/"product")
    record = dict(selected["arms"][mixed.MODE],treatment=MODE,basepoint_manifest=manifest,
                  previous_inventory=SPEC["source_inventory_sha256"])
    selected = {"arms":{MODE:record},"design_sha256":DESIGN}
    write(arms/"SOURCES.json",selected)
    return arms, selected


def compile_record(metadata, compiler):
    return {"basepoint": feature.receipt("linux",metadata,compiler)}


def prepare(source, work, previous, out):
    write(out/"BUILD_ENVIRONMENT.json",mixed.roster.prior.READS["allocation"](work))
    arms, selected = stage(source,work)
    shutil.copyfile(arms/"SOURCES.json",out/"SOURCES.json")
    compiler = out/"compiler"
    compiler.mkdir()
    mixed.roster.prior.LINUX["build"](arms,work,selected,compiler,compiled_identity=compile_record)
    register("linux",previous,compiler/("qual-"+MODE),out)


def register(host, previous, candidate, out):
    identity = read(candidate/"identity.json")
    verify_candidate(host,identity)
    pins = {}
    for label in LABELS:
        source_arm = "candidate" if label == "mixed" else "control"
        before = previous / ("roster" if label == "mixed" else label) / ("qual-"+source_arm)
        require(read(before/"identity.json") == reference(host,label), "previous executable identity differs")
        pair = out/label
        pair.mkdir()
        rows = {}
        for side,folder in (("control",before),("candidate",candidate)):
            selection = pair/("qual-"+side)
            selection.mkdir()
            row = dict(read(folder/"identity.json"),variant=side)
            for filename, pin in row["binaries"].items():
                require(filename in ("journal_lifecycle","concurrent_service") and digest(folder/filename) == pin,
                        "unexpected native executable")
                shutil.copy2(folder/filename,selection/filename)
            write(selection/"identity.json",row)
            rows[side] = row
        write(pair/"inputs.json",rows)
        pins[label] = digest(pair/"inputs.json")
        mixed.roster.prior.check_pair(pair,pins[label])
    write(out/"PREMEASUREMENT.json", {"design":DESIGN,"host":host,"pins":pins})


def window(host, pair, kind, pin):
    return mixed.window(host,pair,kind,pin,candidate_mode=MODE)


def freeze(host, out):
    registration = read(out/"PREMEASUREMENT.json")
    require(registration["design"] == DESIGN and registration["host"] == host
            and set(registration["pins"]) == set(LABELS), "different registration")
    for label, pin in registration["pins"].items():
        pair = out/label
        require(digest(pair/"inputs.json") == pin, "different archived inputs")
        identities = read(pair/"inputs.json")
        require(identities["control"] == dict(reference(host,label),variant="control"), "different original control")
        verify_candidate(host,identities["candidate"])
    exe = {label:{k:r["binaries"]["concurrent_service"] for k,r in read(out/label/"inputs.json").items()} for label in LABELS}
    return {"registration":registration,"executables":exe,"sources":digest(out/"SOURCES.json") if host == "linux" else None}


def by_order(pair, kind, group, decision):
    with ZipFile(pair/(kind+".zip")) as archive:
        schedule = json.loads(archive.read("schedule.json"))
    out = {"candidate_first":[],"control_first":[]}
    for b,ratio in enumerate(decision["block_ratios"]):
        arms = [e["variant"] for e in schedule if e["block"] == b and e["profile"] == group.split("-")[0]]
        require(sorted(arms) == ["candidate","control"], "different order assignment")
        out[arms[0]+"_first"].append(ratio)
    require(all(len(v) == 4 for v in out.values()), "unbalanced block order")
    return out


def review(out, frozen):
    host = read(out/"PREMEASUREMENT.json")["host"]
    require(freeze(host,out) == frozen[host], "different selected native cohort")
    pins = frozen[host]["registration"]["pins"]
    complete = read(out/"COMPLETED.json")
    require(complete == {"effects":11520,"pins":pins,"host":host,"job":read(out/"ENVIRONMENT.json").get("job")},
            "incomplete service measurement")
    same, total = None, 0
    rows, counts, handlers = [], {}, {}
    for label in LABELS:
        pair = out/label
        candidate = read(pair/"inputs.json")["candidate"]
        require(same is None or candidate == same, "different candidate between control comparisons")
        same = candidate
        if host == "linux":
            staged = read(out/"SOURCES.json")
            require(candidate["source_inventory"] == digest(out/"SOURCES.json") and staged["design_sha256"] == DESIGN
                    and all(candidate[k] == v for k,v in staged["arms"][MODE].items()), "different staged Linux source")
        for kind,metric,field in (("offered","offered_1k_epoch1_median_ms","offered_latency_comparison"),
                                  ("throughput","confirmed_per_second","paired")):
            result = window(host,pair,kind,pins[label])
            require(result == read(pair/(kind+".json")) and result["cohorts"] == 32, "different independent service replay")
            total += result["effects"]
            counts[label+"-"+kind] = result["candidate_commands"]
            if kind == "throughput":
                handlers[label] = handler_times(pair/"throughput.zip",label,result)
            else:
                require(not any(result["candidate_commands"].values()), "unexpected singleton group")
            for profile, values in result["groups"].items():
                decision = values[field]
                rows.append({"control_name":label,"profile":profile,"metric":metric,"control":values["control"][metric],
                             "candidate":values["candidate"][metric],"decision":decision,
                             "run_order":by_order(pair,kind,profile,decision)})
    require(total == complete["effects"],"missing receiver effects")
    return {"host":host,"effects":total,"rows":rows,"commands":counts,"handlers":handlers}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    cmds = parser.add_subparsers(dest="action",required=True)
    for name, fields in (("prepare",("source","work","previous","out")),("register-mac",("previous","candidate","out")),
                         ("measure",("work","out","frozen")),("review",("out","frozen")),("freeze",("out",))):
        sub = cmds.add_parser(name)
        for field in fields:sub.add_argument(field,type=Path)
    args = parser.parse_args()
    out = args.out.resolve()
    if args.action == "prepare":
        prepare(args.source.resolve(),args.work.resolve(),args.previous.resolve(),out)
    elif args.action == "register-mac":
        register("mac",args.previous.resolve(),args.candidate.resolve(),out)
    elif args.action == "freeze":
        print(json.dumps(freeze(read(out/"PREMEASUREMENT.json")["host"],out),sort_keys=True,indent=2))
    elif args.action == "measure":
        host = read(out/"PREMEASUREMENT.json")["host"]
        require(freeze(host,out) == read(args.frozen)[host],"native binaries differ before timing")
        mixed.measure_registered(host,args.work.resolve(),out,LABELS,DESIGN,window)
    else:
        print(json.dumps(review(out,read(args.frozen)),sort_keys=True,indent=2))
