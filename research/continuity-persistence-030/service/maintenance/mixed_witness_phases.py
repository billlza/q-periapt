"""Measure dispatcher phases in fresh Witness windows using separately compiled observer counters."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
from zipfile import ZipFile, ZIP_DEFLATED

import mixed_witness_service as study

HERE = Path(__file__).resolve().parent
ENGINE = Path("product/research/continuity-identity-candidate/src/anchor")
OBS = Path("observer/tests/concurrent_service.rs")
CLOCK = ENGINE / "store/mixed_phase_clock.rs"
FILES = (ENGINE / "store.rs", ENGINE / "store/ready_reads.rs", ENGINE / "store/ready_commands.rs", OBS)
SCHEDULE = (1, 4, 4, 1)
PHASES = ("image", "authentication", "persistence", "reply_signing")
read, write, digest, require = study.read, study.write, study.digest, study.require


def instrument(arm):
    changes = {}
    def edit(path, old, new):
        file = arm / path
        changes.setdefault(str(path), {"before": digest(file)})
        text = file.read_text()
        require(text.count(old) == 1, f"unexpected probe location in {path}: {old}")
        file.write_text(text.replace(old,new))
        changes[str(path)]["after"] = digest(file)
    store, reads, commands, obs = FILES
    edit(store, "mod ready_reads;", "mod ready_reads;\nmod mixed_phase_clock;")
    clock = arm / CLOCK
    require(not clock.exists(), "diagnostic module already present")
    shutil.copyfile(HERE / "mixed_witness_phase_clock.rs",clock)
    changes[str(CLOCK)] = {"before":None,"after":digest(clock)}
    marker = "let request = incoming(&pin, wire)?;\n        let mut image = self.image()?;"
    edit(store,marker,marker.replace("self.image()?","mixed_phase_clock::IMAGE.time(|| self.image())?"))
    edit(store,"if changed {\n            self.persist(&mut image)?;\n        }",
         "if changed {\n            mixed_phase_clock::COMMIT.time(|| self.persist(&mut image))?;\n        }")
    sign = "reply(&pin, &active.signer, &request, outcome, head, last)"
    edit(store,"match "+sign+" {","match mixed_phase_clock::SIGN.time(|| "+sign+") {")
    for file in (reads,commands):
        edit(file,"let mut image = self.image()?;","let mut image = mixed_phase_clock::IMAGE.time(|| self.image())?;")
    old = "let (id, key) = self.scoped_entry(request)?;"
    edit(reads,old,"let _verification = mixed_phase_clock::VERIFY.enter();\n        " + old)
    sign = "try_sign_group(&observations, &pin, signer)"
    edit(reads,"let result = "+sign+";","let result = mixed_phase_clock::SIGN.time(|| "+sign+");")
    old = "let mut checks = Vec::with_capacity(requests.len());"
    edit(commands,old,"let _verification = mixed_phase_clock::VERIFY.enter();\n            "+old)
    old = "self.persist_image_checked(&mut image, true, admit)?;"
    edit(commands,old,"mixed_phase_clock::COMMIT.time(|| self.persist_image_checked(&mut image, true, admit))?;")
    old = "let result = match try_sign_group(&decisions, &pin, signer)"
    edit(commands,old,"let signing = mixed_phase_clock::SIGN.enter();\n        "+old)
    edit(commands,"if result.is_err() {","drop(signing);\n        if result.is_err() {")
    start = "let mark = Instant::now();\n        for tx in &commands {"
    edit(obs,start,"let phase_start = p::AnchorStore::research_mixed_phase_counts();\n        "+start)
    end = "let duration = mark.elapsed().as_nanos();"
    edit(obs,end,end+"\n        let phase_end = p::AnchorStore::research_mixed_phase_counts();")
    fields = "            before,\n            end,\n"
    edit(obs,fields,fields+"            [phase_start, phase_end],\n")
    edit(obs,"let (elapsed, io, before, after) = timed?;", "let (elapsed, io, before, after, phases) = timed?;")
    edit(obs,'"backend_io":io,','"backend_io":io,"witness_phases":phases,')
    return changes


def run(source, work, out):
    allocation = study.roster.prior.READS["allocation"](work)
    write(out / "ENVIRONMENT.json",allocation)
    arms = work / "arms"
    selected = study.stage_linux(source,arms)
    manifest = arms / "SOURCES.json"
    frozen = read(HERE / "mixed-witness-cohorts.json")
    require(digest(manifest) == frozen["linux_selected_sources"],"different frozen product")
    manifest.rename(arms / "ORIGINAL.json")
    fields = instrument(arms / study.MODE)
    require(fields == read(HERE / "mixed-phase-inputs.json")["files"],"different diagnostic sources")
    selected["original"] = frozen["linux_selected_sources"]
    selected["arms"][study.MODE]["phase_sources"] = fields
    write(manifest,selected)
    shutil.copyfile(manifest,out/"SOURCES.json")
    compiler = out / "compiler"
    compiler.mkdir()
    study.roster.prior.LINUX["build"](arms,work,selected,compiler)
    built = compiler / ("qual-" + study.MODE)
    exe = built / "concurrent_service"
    shutil.copyfile(built/"identity.json",out/"identity.json")
    require(read(out/"identity.json")["binaries"]["concurrent_service"] == digest(exe),"measurement executable differs")
    for index,lanes in enumerate(SCHEDULE):
        folder = out / str(index)
        record_window(exe,work/f"effects-{index}",folder,lanes)
    write(out/"PHASES.json",review(out))


def record_window(exe,effects,folder,lanes):
    folder.mkdir()
    env = {k:v for k,v in os.environ.items() if not k.startswith(("QPC_","QPERIAPT_","LD_","DYLD_"))}
    env.update(QPC_JOURNAL_PROFILE="witness",QPC_SERVICE_LANES=str(lanes),QPC_JOURNAL_OUTPUT=str(folder/"result.json"),
               QPERIAPT_PUBLIC_SERVICE_EVIDENCE=str(effects))
    with (folder/"stdout").open("xb") as so,(folder/"stderr").open("xb") as se:
        subprocess.run([exe,"--exact","measure_concurrent_service","--test-threads=1","--nocapture"],env=env,
                       stdout=so,stderr=se,check=True,timeout=240)
    with ZipFile(folder/"effects.zip","x",ZIP_DEFLATED) as z:
        for lane in range(lanes):
            for f in sorted((effects/f"lane-{lane}/responder/measured-effects").iterdir()):
                require(f.is_file() and not f.is_symlink(),"unexpected receiver record")
                z.write(f,f"effects/{lane}/"+f.name)


def review(out):
    identity = read(out/"identity.json")
    inputs = read(HERE/"mixed-phase-inputs.json")
    selected = read(out/"SOURCES.json")
    require(tuple(inputs["schedule"]) == SCHEDULE and inputs["clock_source"] == digest(HERE/"mixed_witness_phase_clock.rs")
            and inputs["source"] == study.SPEC["source"] and inputs["frozen_selection"] == selected["original"],
            "different diagnostic clocks or workload schedule")
    require(identity["source_inventory"] == digest(out/"SOURCES.json")
            and selected["original"] == read(HERE/"mixed-witness-cohorts.json")["linux_selected_sources"]
            and identity["phase_sources"] == inputs["files"]
            and all(identity[k] == v for k,v in selected["arms"][study.MODE].items()),"different phase executable sources")
    study.verify_candidate("linux",identity)
    transcripts = {}
    capture = out / "transcripts.zip"
    if capture.exists():
        with ZipFile(capture) as logs:
            names = [f"{index}/{stream}" for index in range(len(SCHEDULE)) for stream in ("stdout", "stderr")]
            require(sorted(logs.namelist()) == sorted(names), "different phase transcript census")
            transcripts = {name: logs.read(name) for name in names}
    rows = []
    for index,lanes in enumerate(SCHEDULE):
        folder=out/str(index)
        result=read(folder/"result.json")
        stdout, stderr = (transcripts[f"{index}/{name}"] if transcripts else (folder/name).read_bytes()
                          for name in ("stdout","stderr"))
        require(result["lanes"]==lanes and result["profile"]=="witness" and not stderr
                and b"1 passed; 0 failed; 0 ignored;" in stdout,"different window")
        with ZipFile(folder/"effects.zip") as z:
            names=z.namelist()
            effects=study.COMPARE["READ"]["concurrent"](z,names,"",result,False,True)["effects"]
            require(effects==len(set(names))==len(names)==24*lanes,"missing receiver state")
        study.roster.prior.READY["check_dispatch"](result,"grouped-advances")
        groups=study.command_counts(result)
        before,after=result["witness_phases"]
        require(len(before)==len(after)==4,"invalid phase census")
        phases={}
        for name,first,last in zip(PHASES,before,after,strict=True):
            require(len(first)==len(last)==2 and all(type(a) is int and type(b) is int and 0<=a<b
                    for a,b in zip(first,last,strict=True)),"incomplete phase "+name)
            phases[name]={"calls":last[0]-first[0],"ns":last[1]-first[1]}
        handler=result["witness_after"]["handle_ns"]-result["witness_before"]["handle_ns"]
        require(sum(v["ns"] for v in phases.values())<=handler<=result["elapsed_ns"],"phase intervals overlap")
        rows.append({"lanes":lanes,"effects":effects,"handler_ns":handler,"service_ns":result["elapsed_ns"],
                     "phases":phases,"groups":groups,"effect_archive":digest(folder/"effects.zip")})
    return {"source":study.SPEC["source"],"diagnostic_executable":identity["binaries"]["concurrent_service"],
            "effects":sum(r["effects"] for r in rows),"windows":rows}


if __name__ == "__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    cmds=cli.add_subparsers(dest="action",required=True)
    for name,fields in (("run",("source","work","out")),("review",("out",))):
        sub=cmds.add_parser(name)
        for field in fields:sub.add_argument(field,type=Path)
    args=cli.parse_args()
    if args.action=="run":
        run(args.source.resolve(),args.work.resolve(),args.out.resolve())
    else:
        print(json.dumps(review(args.out.resolve()),indent=2,sort_keys=True))
