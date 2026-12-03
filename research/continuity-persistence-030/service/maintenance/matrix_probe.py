"""Time the original ExpandA call on exact signed inputs before considering a provider change."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tomllib
from zipfile import ZipFile

import basepoint_service as study

HERE=Path(__file__).resolve().parent
read,write,digest,require=study.read,study.write,study.digest,study.require
DECLARATION='''extern crate std;
static MATRIX_NS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static MATRIX_CALLS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
/// Return the calls and elapsed nanoseconds for the isolated matrix expansion probe.
#[must_use]
pub fn research_matrix_time() -> (u64, u64) {
    use core::sync::atomic::Ordering::Relaxed;
    (MATRIX_CALLS.load(Relaxed), MATRIX_NS.load(Relaxed))
}
'''


def instrument(provider):
    lib=provider/"src/lib.rs"
    algorithm=provider/"src/ml_dsa.rs"
    changes={}
    for file,old,new in (
        (lib,"mod ml_dsa;",DECLARATION+"\nmod ml_dsa;"),
        (algorithm,"\n    let cap_a_hat: [[T; L]; K] = expand_a::<CTEST, K, L>(rho);\n",
         "\n    let mark = std::time::Instant::now();\n    let cap_a_hat: [[T; L]; K] = expand_a::<CTEST, K, L>(rho);\n"
         "    let ns = u64::try_from(mark.elapsed().as_nanos()).expect(\"isolated matrix interval\");\n"
         "    let _previous_ns = crate::MATRIX_NS.fetch_add(ns, core::sync::atomic::Ordering::Relaxed);\n"
         "    let _previous_calls = crate::MATRIX_CALLS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);\n")):
        before=digest(file)
        text=file.read_text()
        require(text.count(old)==1,"different original ML-DSA instrumentation site")
        file.write_text(text.replace(old,new))
        changes[str(file.relative_to(provider))]={"before":before,"after":digest(file)}
    return changes


def run(crate, lock, corpus, work, out):
    plan=read(HERE/"matrix-probe-inputs.json")
    require(digest(crate)==study.SPEC["provider_archives"]["fips204-0.5.0.crate"]==plan["provider"]
            and digest(lock)==plan["lock"] and digest(corpus)==plan["public_corpus"]
            and digest(HERE/"matrix_probe.rs")==plan["driver"],"different registered matrix experiment")
    write(out/"ENVIRONMENT.json",study.mixed.roster.prior.READS["allocation"](work))
    with tarfile.open(crate) as archive:
        members=archive.getmembers()
        require(all(p.name.startswith("fips204-0.5.0/") and p.isfile() for p in members)
                and len({p.name for p in members})==len(members),"unexpected provider archive member")
        archive.extractall(work,filter="data")
    changes=instrument(work/"fips204-0.5.0")
    require(changes==plan["sites"],"changed provider outside registered instrumentation")
    app=work/"probe";(app/"src").mkdir(parents=True)
    shutil.copyfile(HERE/"matrix_probe.rs",app/"src/main.rs")
    (app/"Cargo.toml").write_text('[workspace]\n[package]\nname="matrix-cost-study"\nversion="0.0.0"\nedition="2021"\n'
        '[dependencies.fips204]\nversion="=0.5.0"\npath="../fips204-0.5.0"\ndefault-features=false\nfeatures=["ml-dsa-44","ml-dsa-65","ml-dsa-87"]\n')
    shutil.copyfile(lock,app/"Cargo.lock")
    env=dict(os.environ,CARGO_TARGET_DIR=str(work/"compiled"),CARGO_INCREMENTAL="0",RUSTFLAGS="-Dwarnings")
    def cargo(cmd, stdout):
        with (out/stdout).open("xb")as so,(out/(stdout+".stderr")).open("xb")as se:
            subprocess.run(["cargo",*cmd],cwd=app,env=env,stdout=so,stderr=se,check=True,timeout=600)
    cargo(["metadata","--offline","--format-version=1"],"resolved.json")
    old=tomllib.loads(lock.read_text())["package"]
    current=tomllib.loads((app/"Cargo.lock").read_text())["package"]
    before={(p["name"],p["version"],p.get("source"),p.get("checksum")) for p in old}
    for p in current:
        if p["name"] not in ("fips204","matrix-cost-study"):
            require((p["name"],p["version"],p.get("source"),p.get("checksum")) in before,"different transitive package")
    cargo(["build","--release","--locked","--offline","--message-format=json"],"compiler.jsonl")
    records=[json.loads(l) for l in (out/"compiler.jsonl").read_bytes().splitlines()]
    exe,=[Path(r["executable"]) for r in records if r.get("executable") and r["target"]["name"]=="matrix-cost-study"]
    providers=[r for r in records if r.get("target",{}).get("name")=="fips204" and r.get("reason")=="compiler-artifact"]
    require(len(providers)==1 and sorted(providers[0]["features"])==study.SPEC["compiler_features"]["fips204"],
            "different ML-DSA build")
    with (out/"times.csv").open("xb")as so,(out/"run.stderr").open("xb")as se:
        subprocess.run([exe,corpus],stdout=so,stderr=se,check=True,timeout=120)
    write(out/"SOURCE.json",{"archive":digest(crate),"sites":changes,"driver":digest(HERE/"matrix_probe.rs"),
                             "exe":digest(exe),"corpus":digest(corpus),"compiler_log":digest(out/"compiler.jsonl")})
    write(out/"MATRIX.json",review(out))


def review(out):
    plan=read(HERE/"matrix-probe-inputs.json")
    src=read(out/"SOURCE.json")
    require(src["sites"]==plan["sites"] and src["archive"]==plan["provider"] and src["corpus"]==plan["public_corpus"]
            and src["driver"]==digest(HERE/"matrix_probe.rs")==plan["driver"] and not (out/"run.stderr").read_bytes(),
            "different original provider probe or input")
    if (out/"compiler.zip").is_file():
        with ZipFile(out/"compiler.zip") as z:
            require(z.namelist()==["compiler.jsonl"],"unexpected compiler archive")
            compiler=z.read("compiler.jsonl")
    else:
        compiler=(out/"compiler.jsonl").read_bytes()
    require(hashlib.sha256(compiler).hexdigest()==src["compiler_log"],"different provider compiler record")
    providers=[r for r in map(json.loads,compiler.splitlines()) if r.get("reason")=="compiler-artifact"
               and r["target"]["name"]=="fips204"]
    require(len(providers)==1 and sorted(providers[0]["features"])==study.SPEC["compiler_features"]["fips204"],
            "different compiled ML-DSA provider features")
    rows=[list(map(int,line.split(","))) for line in (out/"times.csv").read_text().splitlines()]
    require(len(rows)==512,"partial signature measurements")
    totals=[]
    for b in range(8):
        block=rows[b*64:(b+1)*64]
        require(all(len(r)==4 and r[:2]==[b,((i if b%2==0 else 63-i)+7*b)%64] and 0<r[3]<=r[2]
                    for i,r in enumerate(block)),"different matrix clock or input order")
        totals.append({"sign_ns":sum(r[2] for r in block),"matrix_ns":sum(r[3] for r in block)})
    sign=sum(r["sign_ns"] for r in totals);matrix=sum(r["matrix_ns"] for r in totals)
    return {"signatures":len(rows),"blocks":totals,"mean_sign_us":sign/(len(rows)*1000),
            "mean_matrix_us":matrix/(len(rows)*1000),"share_of_signing":matrix/sign}


if __name__=="__main__":
    cli=argparse.ArgumentParser(description=__doc__)
    for n in ("crate","lock","corpus","work","out"):cli.add_argument(n,type=Path)
    args=cli.parse_args();run(*(getattr(args,n).resolve() for n in ("crate","lock","corpus","work","out")))
