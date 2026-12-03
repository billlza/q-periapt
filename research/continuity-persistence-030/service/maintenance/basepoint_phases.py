"""Observe component and scheduling times by actual signed Witness dispatch width."""
import argparse
import json
from pathlib import Path
import shutil
from zipfile import ZipFile

import basepoint_service as study
import mixed_witness_phases as previous

HERE = Path(__file__).resolve().parent
SRC = Path("product/research/continuity-identity-candidate/src")
STAGES = ("dispatch","signature","ecdsa","ml_dsa","spawn","join")
SCHEDULE = ((1,"control"),(1,"candidate"),(4,"candidate"),(4,"control"),
            (4,"control"),(4,"candidate"),(1,"candidate"),(1,"control"))
read, write, digest, require = study.read, study.write, study.digest, study.require


def instrument(arm):
    changes = {}
    def edit(rel,old,new):
        path = arm/rel
        changes.setdefault(str(rel),{"before":digest(path)})
        text = path.read_text()
        require(text.count(old) == 1, "unexpected diagnostic site in " + str(rel) + " " + old)
        path.write_text(text.replace(old,new))
        changes[str(rel)]["after"] = digest(path)
    clocks = SRC/"basepoint_clocks.rs"
    require(not (arm/clocks).exists(),"clock module already exists")
    shutil.copyfile(HERE/"basepoint_clocks.rs",arm/clocks)
    changes[str(clocks)] = {"before":None,"after":digest(arm/clocks)}
    edit(SRC/"lib.rs","mod crypto;","mod crypto;\nmod basepoint_clocks;\npub use basepoint_clocks::signing_clocks;")
    crypto = SRC/"crypto.rs"
    cc = "crate::basepoint_clocks"
    edit(crypto,"let post_quantum = || {",
         f"use {cc} as clocks;\n        let w = clocks::width();\n        let _whole = clocks::enter(w,clocks::SIGNATURE);\n        let post_quantum = || clocks::time(w,clocks::ML_DSA, || {{")
    edit(crypto,"        };\n        let classical = || -> Result<Signature, Error> {",
         "        });\n        let classical = || clocks::time(w,clocks::ECDSA, || -> Result<Signature, Error> {")
    edit(crypto,"        };\n        // Both original algorithms", "        });\n        // Both original algorithms")
    edit(crypto,"match std::thread::Builder::new().spawn_scoped(scope, classical) {",
         "match clocks::time(w,clocks::SPAWN, || std::thread::Builder::new().spawn_scoped(scope, classical)) {")
    edit(crypto,"worker.join().map_err(|_| Error::Provider)?","clocks::time(w,clocks::JOIN, || worker.join()).map_err(|_| Error::Provider)?")
    call = "reply(&pin, &active.signer, &request, outcome, head, last)"
    edit(SRC/"anchor/store.rs","match "+call+" {",f"match {cc}::time(1,{cc}::DISPATCH,|| {cc}::at_width(1,|| {call})) {{")
    reads = SRC/"anchor/store/ready_reads.rs"
    call = "sign_observations(items, pin, signer)"
    edit(reads,"|items| "+call,f"|items| {cc}::at_width(observations.len(), || {call})")
    call = "try_sign_group(&observations, &pin, signer)"
    edit(reads,"let result = "+call+";",f"let result = {cc}::time(observations.len(),{cc}::DISPATCH,|| {call});")
    commands = SRC/"anchor/store/ready_commands.rs"
    marker = "let result = match try_sign_group"
    edit(commands,marker,f"let signing = {cc}::enter(decisions.len(),{cc}::DISPATCH);\n        "+marker)
    call = "sign_observations(&decisions, &pin, signer)"
    edit(commands,"Ok(None) => "+call,f"Ok(None) => {cc}::at_width(decisions.len(), || {call})")
    edit(commands,"if result.is_err() {","drop(signing);\n        if result.is_err() {")
    obs = Path("observer/tests/concurrent_service.rs")
    marker = "let mark = Instant::now();\n        for tx in &commands {"
    edit(obs,marker,"let clocks_before = p::signing_clocks();\n        "+marker)
    marker = "let duration = mark.elapsed().as_nanos();"
    edit(obs,marker,marker+"\n        let clocks_after = p::signing_clocks();")
    marker = "            before,\n            end,\n"
    edit(obs,marker,marker+"            [clocks_before, clocks_after],\n")
    edit(obs,"let (elapsed, io, before, after) = timed?;","let (elapsed, io, before, after, clocks) = timed?;")
    edit(obs,'"backend_io":io,','"backend_io":io,"signing_clocks":clocks,')
    return changes


def inputs():
    pin = read(HERE/"basepoint-clock-inputs.json")
    require(pin["schedule"] == [list(x) for x in SCHEDULE] and pin["clocks"] == digest(HERE/"basepoint_clocks.rs")
            and pin["design"] == study.DESIGN,"different diagnostic plan")
    return pin


def run(source, work, out):
    pin = inputs()
    allocation = study.mixed.roster.prior.READS["allocation"](work)
    write(out/"ENVIRONMENT.json",allocation)
    arms = work/"arms"
    original = study.mixed.stage_linux(source,arms)
    require(digest(arms/"SOURCES.json") == study.SPEC["source_inventory_sha256"],"different original mixed engine")
    (arms/"SOURCES.json").rename(arms/"MIXED.json")
    (arms/study.mixed.MODE).rename(arms/"control")
    shutil.copytree(arms/"control",arms/"candidate")
    study.feature.enable(arms/"candidate/product")
    records = {}
    for side in ("control","candidate"):
        files = instrument(arms/side)
        require(files == pin["files"], "different diagnostic source bytes")
        records[side] = dict(original["arms"][study.mixed.MODE],clocks=files,clock_variant=side,
                             manifest=digest(arms/side/"product"/study.feature.MANIFEST))
    selected = {"arms":records,"original":study.SPEC["source_inventory_sha256"],"design":study.DESIGN}
    write(arms/"SOURCES.json",selected)
    shutil.copyfile(arms/"SOURCES.json",out/"SOURCES.json")
    compiler = out/"compiler"
    compiler.mkdir()
    def check_compiled(metadata,log):
        candidate = log.name == "candidate-compiler.jsonl"
        original_graph = study.feature.graph(read(metadata),candidate)
        require(original_graph == study.SPEC["original_graph"]["linux"],"different diagnostic packages")
        return {"providers":study.feature.compiled(log,candidate),"original_graph":original_graph}
    study.mixed.roster.prior.LINUX["build"](arms,work,selected,compiler,compiled_identity=check_compiled)
    shutil.copyfile(compiler/"inputs.json",out/"inputs.json")
    for index,(lanes,side) in enumerate(SCHEDULE):
        exe = compiler/("qual-"+side)/"concurrent_service"
        require(digest(exe) == read(out/"inputs.json")[side]["binaries"]["concurrent_service"],"different diagnostic binary")
        previous.record_window(exe,work/f"effects-{index}",out/str(index),lanes)
    write(out/"CLOCKS.json",review(out))


def review(out):
    pin = inputs()
    selected, native = read(out/"SOURCES.json"), read(out/"inputs.json")
    require(selected["original"] == study.SPEC["source_inventory_sha256"] and selected["design"] == study.DESIGN
            and set(native) == set(selected["arms"]) == {"control","candidate"}, "different diagnostic source")
    for arm, identity in native.items():
        packages = study.SPEC["compiler_features"]
        features = {k:sorted(v+([study.feature.ADDED[k]] if arm=="candidate" and k in study.feature.ADDED else []))
                    for k,v in packages.items()}
        require(identity["source_inventory"] == digest(out/"SOURCES.json") and identity["clocks"] == pin["files"]
                and identity["manifest"] == study.SPEC["manifests"]["packaged"]["after" if arm=="candidate" else "before"]
                and identity["providers"] == features and identity["original_graph"] == study.SPEC["original_graph"]["linux"]
                and all(identity[k] == value for k,value in selected["arms"][arm].items())
                and identity["clock_variant"] == arm, "different clock or provider identity")
    logs = {}
    if (out/"transcripts.zip").exists():
        with ZipFile(out/"transcripts.zip") as z:
            names = [f"{i}/{s}" for i in range(len(SCHEDULE)) for s in ("stdout","stderr")]
            require(sorted(z.namelist()) == sorted(names),"unexpected diagnostic transcript")
            logs = {name:z.read(name) for name in names}
    windows = []
    for index,(lanes,side) in enumerate(SCHEDULE):
        folder = out/str(index)
        row = read(folder/"result.json")
        so,se = (logs[f"{index}/{s}"] if logs else (folder/s).read_bytes() for s in ("stdout","stderr"))
        require(b"1 passed; 0 failed; 0 ignored;" in so and not se and row["profile"] == "witness" and row["lanes"] == lanes,
                "different diagnostic workload")
        with ZipFile(folder/"effects.zip") as z:
            names = z.namelist()
            count = study.mixed.COMPARE["READ"]["concurrent"](z,names,"",row,False,True)["effects"]
            require(count == len(names) == len(set(names)) == 24 * lanes,"different actual receiver census")
        dispatch = study.mixed.roster.prior.READY["check_dispatch"](row,"grouped-advances")["group_widths"]
        before, after = row["witness_before"], row["witness_after"]
        requests = after["requests"]-before["requests"]
        dispatch[0] = requests - sum(w*n for w,n in enumerate(dispatch,1))
        first,last = row["signing_clocks"]
        require(len(first) == len(last) == 4,"wrong clock width")
        widths = []
        for w,(start,end) in enumerate(zip(first,last,strict=True),1):
            cuts = {}
            for name,a,b in zip(STAGES,start,end,strict=True):
                require(len(a) == len(b) == 2 and all(type(x) is int and type(y) is int and 0<=x<=y for x,y in zip(a,b,strict=True)),
                        "invalid component clocks")
                calls, ns = b[0]-a[0], b[1]-a[1]
                expected = dispatch[w-1] * (1 if name=="dispatch" else w)
                require(calls == expected and (ns>0) == (calls>0), "component call census differs at "+str(w)+"/"+name)
                cuts[name] = {"calls":calls,"ns":ns}
            ns = {k:v["ns"] for k,v in cuts.items()}
            require(ns["signature"] <= w*ns["dispatch"] and ns["ecdsa"] <= ns["signature"]
                    and ns["spawn"]+ns["ml_dsa"]+ns["join"] <= ns["signature"], "overlapping caller intervals")
            widths.append(cuts)
        handler = after["handle_ns"]-before["handle_ns"]
        require(sum(b["dispatch"]["ns"] for b in widths) <= handler <= row["elapsed_ns"],"overlapping dispatcher intervals")
        windows.append({"arm":side,"lanes":lanes,"effects":count,"requests":requests,"handler_ns":handler,
                        "elapsed_ns":row["elapsed_ns"],"widths":widths,"effects_sha256":digest(folder/"effects.zip")})
    return {"effects":sum(w["effects"] for w in windows),"windows":windows,
            "executables":{k:v["binaries"]["concurrent_service"] for k,v in native.items()}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    cmds = parser.add_subparsers(dest="action",required=True)
    for name, fields in (("run",("source","work","out")),("review",("out",))):
        sub = cmds.add_parser(name)
        for f in fields:sub.add_argument(f,type=Path)
    args = parser.parse_args()
    if args.action == "run":
        run(args.source.resolve(),args.work.resolve(),args.out.resolve())
    else:
        print(json.dumps(review(args.out.resolve()),sort_keys=True,indent=2))
