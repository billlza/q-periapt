"""Run mixed-version original-owner recovery and unchanged durability/authority regressions on the measured source changes."""

import argparse
import hashlib
import json
import os
import runpy
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
old = runpy.run_path(str(HERE.parent / "upgrade/run.py"))
product = runpy.run_path(str(HERE / "build.py"))
FIXTURES = HERE.parent / "upgrade"
TESTS = (
    "request_roster_memo_ends_on_unwind_and_preserves_live_expiry_checks",
    "actual_sealed_journal_target_is_the_exact_joint_witness_commit_after_a_lost_reply",
    "restored_client_database_is_rejected_while_witness_remains_ahead",
    "publication_lost_witness_replies_reconcile_every_original_advance_before_release",
    "account_fanout_sync_faults_reconcile_all_members_together_at_every_measured_barrier",
    "send_budget_last_slot_sync_faults_never_refund_or_double_charge",
    "archived_session_closure_recovers_only_sealed_activation_after_sync_faults",
    "committed_account_members_cannot_bypass_revoked_recipient_via_individual_replay",
    "connection_tls_application_failure_and_post_commit_cancellation_never_invent_consumption",
    "connection_tls_process_cuts_preserve_prekeys_inbox_external_effect_and_exact_ack",
    "connection_tls_out_of_order_consumption_remains_pending_until_the_real_prefix_closes",
    "connection_tls_valid_old_epoch_ack_cannot_confirm_a_new_message",
)


def build(assets, work, cache):
    work.mkdir(mode=0o700)
    for variant in ("release", "candidate"):
        root = work / variant
        root.mkdir()
        engine = old["first_use"]["continuity_source"](root, assets)
        if variant == "candidate":
            packages = {p.name.removesuffix("-0.2.0"): p for p in (root / "packages").iterdir()}
            packages["q-periapt-continuity"] = engine
            product["apply_product"](root, packages.__getitem__)
        for name in ("consumer.patch", "remote-genesis.patch"):
            old["overlay"](engine, FIXTURES / name)
        if variant == "candidate":
            old["overlay"](engine, FIXTURES / "application.patch")
        shutil.copyfile(FIXTURES / "remote_genesis.rs", engine / "tests/owned_connection/remote_genesis.rs")
        old["compile_one"](
            engine, cache, "owned_connection", ["--test", "owned_connection"], root / "consumer"
        )
        if variant == "candidate":
            old["compile_one"](
                engine, cache, "q_periapt_continuity_identity_candidate", ["--lib"], root / "unit"
            )
    pins = {v: old["sha"](work / v / "consumer") for v in ("release", "candidate")}
    if len(set(pins.values())) != 2:
        raise ValueError("identical workload executables")
    (work / "binaries.json").write_text(json.dumps(pins, indent=2) + "\n")


def run(work, out, *, request_memo=True, media_volume=None, additional_cases=()):
    out.mkdir(mode=0o700)
    pins = json.loads((work / "binaries.json").read_bytes())
    if any(old["sha"](work / v / "consumer") != h for v, h in pins.items()):
        raise ValueError("unbound mixed-version owner")
    env = {k: v for k, v in os.environ.items() if not k.startswith(("QPC_", "QPERIAPT_"))}
    if media_volume is not None:
        env["QPC_VERIFIED_MEDIA_VOLUME"] = str(media_volume)
    results = {}
    for writer, reader, peer in (
        ("release", "candidate", "release"),
        ("release", "candidate", "candidate"),
        ("candidate", "release", "release"),
    ):
        scenario = f"{writer}-to-{reader}-peer-{peer}"
        d = out / scenario
        d.mkdir(mode=0o700)
        visible = d / "owned-session-reopen"
        cfg = dict(env, QPERIAPT_PUBLIC_SERVICE_EVIDENCE=str(d / "owned"), QPC_UPGRADE_ROOT=str(visible))
        old["execute"](work / writer / "consumer", old["FIRST"], d / "writer", cfg)
        old["execute"](
            work / reader / "consumer",
            old["SECOND"],
            d / "reader",
            dict(cfg, QPC_UPGRADE_PEER=str(work / peer / "consumer")),
        )
        result = json.loads((visible / "public-reopen-result.json").read_bytes())
        original = (visible / "original-outbox").read_bytes()
        if not (
            result["exact_outbox"]
            and result["original_context"]
            and result["unknown_commit_reconciled"]
            and result["fresh_bootstrap_refused"]
            and result["application_readbacks"] == 2
            and original == (visible / "restored-outbox").read_bytes()
        ):
            raise ValueError("incomplete migration proof")
        result["original_wire_sha256"] = hashlib.sha256(original).hexdigest()
        results[scenario] = result
    unit = work / "candidate/unit"
    cases = [
        line.removesuffix(": test")
        for line in subprocess.check_output([unit, "--list"], text=True).splitlines()
        if line.endswith(": test")
    ]
    selected = list(TESTS)
    selected.extend(additional_cases)
    if not request_memo:
        selected[0] = "installed_roster_expiry_blocks_cached_context_but_retained_renewal_recovers_messages"
    controls = [next(t for t in cases if t.endswith("::" + short)) for short in selected]
    controls.extend(t for t in cases if "::rosters::decode_cache::" in t)
    for i, t in enumerate(controls):
        old["execute"](unit, t, out / f"control-{i}", env)
    (out / "RESULTS.json").write_text(
        json.dumps(
            {
                "binaries": pins,
                "mixed_version": results,
                "controls": controls,
                "unit_sha256": old["sha"](unit),
            },
            indent=2,
        )
        + "\n"
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    sub = p.add_subparsers(dest="mode", required=True)
    b = sub.add_parser("build")
    b.add_argument("assets", type=Path)
    b.add_argument("work", type=Path)
    b.add_argument("cache", type=Path)
    m = sub.add_parser("run")
    m.add_argument("work", type=Path)
    m.add_argument("output", type=Path)
    a = p.parse_args()
    if a.mode == "build":
        build(a.assets.resolve(), a.work.resolve(), a.cache.resolve())
    else:
        run(a.work.resolve(), a.output.resolve())
