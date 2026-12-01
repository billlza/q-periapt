"""Build release and experimental owners from the distributed packages and reopen both exact journals."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess

HERE = Path(__file__).resolve().parent
STUDY = HERE.parent
first_use = runpy.run_path(str(STUDY.parents[1] / "examples/first-use/run.py"))
FIRST = "reopen::public_session_reopen_after_expiry_reconciles_unknown_commit_over_real_tls"
SECOND = "reopen::reopen_upgraded_owners"
GROUP = "complete_original_acknowledgements_share_one_revision_and_replay_after_reopening"


def sha(p):
    return hashlib.sha256(p.read_bytes()).hexdigest()


def overlay(engine, patch, *, layout=False):
    # The delta build uses package paths relative to the observer root.
    cmd = ["patch", "--batch", "-F", "0", "-p3" if layout else "-p1", "-i", str(patch)]
    subprocess.run(cmd, cwd=engine, check=True)


def compile_one(engine, target, selector, argv, dest):
    output = subprocess.run(
        [
            "cargo",
            "+1.98.1",
            "test",
            "--locked",
            "--features",
            "connection-tls,anchor-tls,control-tls",
            *argv,
            "--no-run",
            "--message-format=json",
        ],
        cwd=engine,
        env=dict(os.environ, CARGO_TARGET_DIR=str(target)),
        stdout=subprocess.PIPE,
        check=True,
        timeout=1800,
    )
    binaries = [
        Path(r["executable"])
        for l in output.stdout.splitlines()
        if (r := json.loads(l)).get("executable") and r["target"]["name"] == selector
    ]
    if len(binaries) != 1:
        raise ValueError("missing selected executable")
    shutil.copy2(binaries[0], dest)


def build(assets, work):
    work.mkdir(mode=0o700)
    for stage in ("release", "candidate"):
        owner = work / stage
        owner.mkdir()
        engine = first_use["continuity_source"](owner, assets)
        overlay(engine, HERE / "consumer.patch")
        overlay(engine, HERE / "remote-genesis.patch")
        shutil.copy2(HERE / "remote_genesis.rs", engine / "tests/owned_connection/remote_genesis.rs")
        if stage == "candidate":
            overlay(engine, HERE / "application.patch")
            overlay(engine, STUDY / "delta/engine.patch", layout=True)
            shutil.copy2(
                STUDY / "delta/pending_delta.rs", engine / "src/durable/write_intent/pending_delta.rs"
            )
            overlay(engine, STUDY / "group/engine.patch")
            for file, dest in (
                ("group_ack.rs", "src/durable/messages/acknowledgement/group_ack.rs"),
                ("test.rs", "src/durable/messages/tests/fanout/group_ack.rs"),
            ):
                path = engine / dest
                path.parent.mkdir(exist_ok=True)
                shutil.copy2(STUDY / "group" / file, path)
        compile_one(
            engine, work / "build", "owned_connection", ["--test", "owned_connection"], owner / "consumer"
        )
        if stage == "candidate":
            compile_one(
                engine, work / "build", "q_periapt_continuity_identity_candidate", ["--lib"], owner / "unit"
            )
    identities = {s: sha(work / s / "consumer") for s in ("release", "candidate")}
    if len(set(identities.values())) != 2:
        raise ValueError("identical release and candidate executables")
    (work / "binaries.json").write_text(json.dumps(identities, indent=2) + "\n")


def execute(exe, case, log, env):
    result = subprocess.run(
        [exe, "--exact", case, "--test-threads=1", "--nocapture"], env=env, capture_output=True, timeout=360
    )
    log.with_suffix(".stdout").write_bytes(result.stdout)
    log.with_suffix(".stderr").write_bytes(result.stderr)
    result.check_returncode()
    if b"1 passed; 0 failed; 0 ignored;" not in result.stdout or case.encode() not in result.stdout:
        raise ValueError("requested regression did not run")


def qualify(work, proof):
    proof.mkdir(mode=0o700)
    pins = json.loads((work / "binaries.json").read_bytes())
    for stage, expected in pins.items():
        if sha(work / stage / "consumer") != expected:
            raise ValueError("workload identity drift")
    environment = {k: v for k, v in os.environ.items() if not k.startswith(("QPC_", "QPERIAPT_"))}
    public = {}
    for peer in ("release", "candidate"):
        run = proof / ("reopen-" + peer)
        run.mkdir(mode=0o700)
        data = run / "owned-session-reopen"
        env = dict(
            environment, QPERIAPT_PUBLIC_SERVICE_EVIDENCE=str(run / "owned"), QPC_UPGRADE_ROOT=str(data)
        )
        execute(work / "release/consumer", FIRST, run / "before", env)
        execute(
            work / "candidate/consumer",
            SECOND,
            run / "after",
            dict(env, QPC_UPGRADE_PEER=str(work / peer / "consumer")),
        )
        value = json.loads((data / "public-reopen-result.json").read_bytes())
        required = (
            "original_context",
            "exact_outbox",
            "unknown_commit_reconciled",
            "fresh_bootstrap_refused",
        )
        if not all(value[k] is True for k in required) or value["application_readbacks"] != 2:
            raise ValueError("incomplete original recovery checks")
        if (data / "original-outbox").read_bytes() != (data / "restored-outbox").read_bytes():
            raise ValueError("restored wire differs")
        public[peer] = {**value, "original_wire_sha256": sha(data / "original-outbox")}
    unit = work / "candidate/unit"
    tests = subprocess.check_output([unit, "--list"], text=True).splitlines()
    # Run the original local/Witness tests on the candidate storage layer too.
    targets = [
        GROUP,
        "actual_sealed_journal_target_is_the_exact_joint_witness_commit_after_a_lost_reply",
        "account_fanout_sync_faults_reconcile_all_members_together_at_every_measured_barrier",
    ]
    for name in targets:
        (case,) = [line.removesuffix(": test") for line in tests if line.endswith("::" + name + ": test")]
        execute(unit, case, proof / name, environment)
    record = {
        "peer_processes": "same macOS host over real TLS",
        "builds": pins,
        "reopen": public,
        "passed_controls": targets,
    }
    (proof / "RESULTS.json").write_text(json.dumps(record, indent=2, sort_keys=True) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build")
    b.add_argument("assets", type=Path)
    b.add_argument("work", type=Path)
    q = sub.add_parser("run")
    q.add_argument("work", type=Path)
    q.add_argument("proof", type=Path)
    a = p.parse_args()
    if a.cmd == "build":
        build(a.assets.resolve(), a.work.resolve())
    else:
        qualify(a.work.resolve(), a.proof.resolve())
