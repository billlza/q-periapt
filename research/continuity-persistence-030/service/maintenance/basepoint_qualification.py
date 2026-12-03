"""Build both feature selections and compare the complete public hybrid signature corpus."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess

import basepoint_feature as feature

HERE = Path(__file__).resolve().parent
FAMILY = "anchor::store::tests::"
CASES = {
    "crypto::basepoint_wire_tests::simultaneous_cold_signers_match_rfc6979": 1,
    "crypto::basepoint_wire_tests::identical_original_hybrid_wires": 1,
    FAMILY + "mixed_commands::mixed_receipts_bind_each_attempt_and_reopen_both_original_advances": 1,
    FAMILY + "mixed_commands::ineligible_duplicate_unauthorized_and_expired_members_leave_prior_state": 1,
    FAMILY + "mixed_commands::cancellation_and_lost_signer_reconcile_at_opposite_sides_of_selection": 1,
    FAMILY + "mixed_commands::process_kill_before_and_after_commit_recovers_the_complete_selection": 1,
    FAMILY + "mixed_commands::each_sync_fault_reopens_either_all_selected_heads_or_all_predecessors": 1,
    FAMILY + "ready_observations_": 2,
}


def write(path, value):
    with path.open("x") as f:
        json.dump(value,f,sort_keys=True,indent=2)
        f.write("\n")


def capture(command, cwd, env, output):
    with output.with_suffix(".stdout").open("xb") as out, output.with_suffix(".stderr").open("xb") as err:
        subprocess.run(command,cwd=cwd,env=env,stdout=out,stderr=err,check=True,timeout=1500)


def run(source, work, out, build_cache=None):
    spec = feature.spec()
    out.mkdir(parents=True,exist_ok=False)
    work.mkdir(parents=True,exist_ok=False)
    repo = work / "source"
    subprocess.run(["git","clone","-q","--shared","--no-checkout",str(source),str(repo)],check=True)
    subprocess.run(["git","sparse-checkout","set","crates","research/continuity-identity-candidate"],cwd=repo,check=True)
    subprocess.run(["git","-c","advice.detachedHead=false","checkout","-q","--detach",spec["source"]],cwd=repo,check=True)
    for patch, pin in spec["qualification_patches"].items():
        file = HERE.parent / patch
        feature.check(feature.digest(file) == pin, "different registered patch " + patch)
    for patch in ("ready-observations.patch","prepared-public-point.patch","concurrent-signature-components.patch",
                  "transport-roster-reuse.patch","mixed-witness-commands.patch","mixed-witness-tests.patch"):
        subprocess.run(["git","apply","--check",str(HERE.parent / patch)],cwd=repo,check=True)
        subprocess.run(["git","apply",str(HERE.parent / patch)],cwd=repo,check=True)
    crate = repo / feature.MANIFEST.parent
    test_source = HERE / "basepoint_wire_tests.rs"
    oracle = json.loads((HERE/"basepoint-qualification-inputs.json").read_bytes())
    feature.check(oracle["original"] == spec["wire_test_source"] and feature.digest(test_source) == oracle["qualified"],
                  "different oracle source")
    shutil.copyfile(test_source,crate / "src/crypto/basepoint_wire_tests.rs")
    with (crate / "src/crypto.rs").open("a") as f:
        f.write("\n#[cfg(test)]\nmod basepoint_wire_tests;\n")
    for key in ("RUSTC_WRAPPER","RUSTC_WORKSPACE_WRAPPER","CARGO_ENCODED_RUSTFLAGS"):
        feature.check(not os.environ.get(key), "inherited compiler override " + key)
    cache = build_cache or work
    env = dict(os.environ,CARGO_TARGET_DIR=str(cache/"target"),CARGO_BUILD_BUILD_DIR=str(cache/"intermediate"),
               CARGO_INCREMENTAL="0",RUSTFLAGS="-Dwarnings",RUSTUP_TOOLCHAIN="1.98.1")
    compiler = subprocess.check_output(["rustc","-vV"],env=env,text=True).strip()
    feature.check("release: 1.98.1" in compiler,"unexpected compiler")
    base_flags = ["--release","--locked","--offline","--features","connection-tls,control-tls"]
    log = {}
    for arm in ("control","candidate"):
        if arm == "candidate":
            feature.enable(repo,"source")
        path = out / arm
        path.mkdir()
        capture(["cargo","test",*base_flags,"--lib","--no-run","--message-format=json"],crate,env,path/"build")
        rows = [json.loads(line) for line in (path/"build.stdout").read_bytes().splitlines()]
        artifacts = [r for r in rows if r.get("reason") == "compiler-artifact"]
        exe, = [Path(r["executable"]) for r in artifacts if r.get("executable") and r["profile"]["test"]
                and r["target"]["name"] == "q_periapt_continuity_identity_candidate"
                and set(r["target"]["kind"]) == {"rlib","cdylib"}]
        providers = {r["target"]["name"]:sorted(r["features"]) for r in artifacts
                     if r["target"]["name"] in spec["compiler_features"]}
        feature.check(set(providers) == spec["compiler_features"].keys(), "partial native provider census")
        for name,option in feature.ADDED.items():
            feature.check((option in providers[name]) == (arm == "candidate"), "different test configuration")
        cases = {k:v for k,v in CASES.items() if arm == "candidate" or k.startswith("crypto::")}
        for name,expected in cases.items():
            # A fresh process is essential for a concurrent first use of the generator table.
            leaf = name.rsplit("::",1)[-1]
            case_env = dict(env,QP_BASEPOINT_CORPUS=str(path/"public-wires.bin"))
            capture([str(exe),*(["--exact"] if expected == 1 else []),name,"--test-threads=1"],crate,case_env,path/leaf)
            output = (path/(leaf+".stdout")).read_text()
            feature.check(f"test result: ok. {expected} passed; 0 failed; 0 ignored;" in output, "missing case " + name)
        corpus = path / "public-wires.bin"
        log[arm] = {"features":providers,"tests":cases,"executable":feature.digest(exe),"public_corpus":feature.digest(corpus),
                    "public_bytes":corpus.stat().st_size}
    checks = {n: sorted(v + ([feature.ADDED[n]] if n in feature.ADDED else [])) for n,v in log["control"]["features"].items()}
    feature.check(log["candidate"]["features"] == checks and log["control"]["executable"] != log["candidate"]["executable"],
                  "different qualification feature delta or identical executables")
    feature.check((out/"control/public-wires.bin").read_bytes() == (out/"candidate/public-wires.bin").read_bytes()
                  and log["candidate"]["public_bytes"] > 64 * 3373,"different or incomplete hybrid wires")
    capture(["cargo","fmt","--check"],crate,env,out/"fmt")
    capture(["cargo","clippy",*base_flags,"--tests","--","-Dwarnings"],crate,env,out/"clippy")
    write(out/"QUALIFIED.json",{"source":spec["source"],"compiler":compiler,"arms":log,"original_hybrid_wires":64,
                                "wire_test_source":feature.digest(test_source),"fmt":"passed","clippy":"passed"})


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for field in ("source","work","out"):
        cli.add_argument(field,type=Path)
    cli.add_argument("--build-cache",type=Path)
    args = cli.parse_args()
    run(args.source.resolve(),args.work.resolve(),args.out.resolve(),args.build_cache.resolve() if args.build_cache else None)
