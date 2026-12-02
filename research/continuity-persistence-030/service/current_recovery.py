"""Recover state written by the released package using the dependency-updated product."""

import argparse
import json
import os
import re
import runpy
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
current = runpy.run_path(str(HERE / "current.py"))
assurance = runpy.run_path(str(HERE / "assurance.py"))
baseline = assurance["old"]


def qualify(work, old_work, cache, revision=None, *, ordered_storage=False, grouped_storage=False,
            maintenance_treatment=None, permutation_archive=None, maintenance_default=False):
    work.mkdir(mode=0o700)
    pin = revision or json.loads((HERE / "dependencies/source.json").read_bytes())["revision"]
    pin = subprocess.check_output(
        ["git", "rev-parse", "--verify", pin + "^{commit}"], cwd=HERE, text=True
    ).strip()
    builds = runpy.run_path(str(HERE / "maintenance/build.py"))
    cache = builds["fresh_target"](cache, pin[:12] + "-recovery")
    build_env = os.environ | dict(CARGO_TARGET_DIR=str(cache), CARGO_BUILD_BUILD_DIR=str(cache))
    if maintenance_default and (ordered_storage or grouped_storage or maintenance_treatment or permutation_archive):
        raise ValueError("select the default maintenance implementation alone")
    product = current["snapshot"](work, pin)
    engine = product / "research/continuity-identity-candidate"
    group_sources = None
    treatment_sources = None
    permutation_sources = None
    if permutation_archive:
        if ordered_storage or grouped_storage or maintenance_treatment:
            raise ValueError("select a single recovery treatment")
        provider = runpy.run_path(str(HERE / "maintenance/permutation.py"))
        original_lock = work / "original-engine.lock"
        shutil.copyfile(engine / "Cargo.lock", original_lock)
        permutation_sources = provider["install"](permutation_archive, work, engine / "Cargo.toml")
        if permutation_sources != json.loads((HERE / "maintenance/permutation-inputs.json").read_bytes()):
            raise ValueError("unregistered recovery provider")
        with (work / "provider-metadata.json").open("xb") as out:
            subprocess.run(["cargo", "+1.98.1", "metadata", "--offline", "--format-version", "1"],
                           cwd=engine, stdout=out, check=True)
        provider["check_lock_and_features"](original_lock, engine / "Cargo.lock",
                                           json.loads((work / "provider-metadata.json").read_bytes()), work)
    if maintenance_treatment:
        if ordered_storage or grouped_storage:
            raise ValueError("select one source-qualified storage treatment")
        installers = {
            "preenrolled": builds["install_preenrolled"],
            "terminal-full": builds["install_terminal_full"],
            "direct-full": builds["install_direct_full"],
            "terminal-direct": builds["install_terminal_direct"],
            "mixed-order": builds["install_mixed_order"],
        }
        treatment_sources = installers[maintenance_treatment](product)
    if ordered_storage or grouped_storage:
        ordered = runpy.run_path(str(HERE / "ordered.py"))
        builder = current["original"]
        ordered["prepare"](work, engine / "Cargo.toml", engine / "Cargo.lock", builder["patch"])
        ordered["recovery_backend"](engine, product / "crates/q-periapt-host-store/src", builder["edit"])
        if grouped_storage:
            group = runpy.run_path(str(HERE / "grouped.py"))
            group_sources = group["install"](
                work, product / "crates/q-periapt-host-store/src", builder["edit"], measured=False
            )
    old_engine = old_work / "candidate/q-periapt-continuity-0.2.0"
    for f in ("owned_connection.rs", "owned_connection"):
        src = old_engine / "tests" / f
        target = engine / "tests" / f
        if src.is_dir():
            shutil.copytree(src, target, dirs_exist_ok=True)
        else:
            shutil.copyfile(src, target)
    release = work / "release"
    candidate = work / "candidate"
    release.mkdir()
    candidate.mkdir()
    reference = old_work / "release/consumer"
    expected = json.loads((old_work / "binaries.json").read_bytes())["release"]
    if baseline["sha"](reference) != expected:
        raise ValueError("released writer changed")
    shutil.copy2(reference, release / "consumer")
    physical_cuts = maintenance_default or maintenance_treatment in ("direct-full", "terminal-direct", "mixed-order")
    if physical_cuts:
        with (candidate / "direct-media-tests.log").open("xb") as out:
            subprocess.run(
                ["cargo", "+1.98.1", "test", "--locked", "--offline", "-p", "q-periapt-host-store",
                 "--lib", "filesystem::media::", "--", "--test-threads=1", "--nocapture"],
                cwd=product, env=build_env | dict(QPERIAPT_REQUIRE_PHYSICAL_MEDIA_PROOF="1"),
                stdout=out, stderr=subprocess.STDOUT, check=True, timeout=1800,
            )
    if ordered_storage or grouped_storage:
        shutil.copyfile(HERE / "ordered_cuts.rs", engine / "tests/ordered_cuts.rs")
        check_env = dict(build_env, QPC_ORDER_TEST_VOLUME=str(work))
        if grouped_storage:
            check_env["QPC_VERIFIED_MEDIA_VOLUME"] = str(work)
            root_lock = product / "Cargo.lock"
            root_lock.write_bytes(ordered["lock_bytes"](root_lock.read_bytes()))
            override = f'patch.crates-io.redb.path="{work / "redb-5.0.0"}"'
            with (candidate / "media-group-tests.log").open("xb") as stream:
                subprocess.run(
                    [
                        "cargo",
                        "+1.98.1",
                        "test",
                        "--manifest-path",
                        product / "Cargo.toml",
                        "--config",
                        override,
                        "--locked",
                        "--offline",
                        "-p",
                        "q-periapt-host-store",
                        "--lib",
                        "filesystem::media_group::",
                        "--",
                        "--test-threads=1",
                        "--nocapture",
                    ],
                    env=check_env,
                    stdout=stream,
                    stderr=subprocess.STDOUT,
                    check=True,
                )
        with (candidate / "process-cuts.log").open("xb") as out:
            subprocess.run(
                [
                    "cargo",
                    "+1.98.1",
                    "test",
                    "--offline",
                    "--locked",
                    "--test",
                    "ordered_cuts",
                    "--",
                    "--exact",
                    "original_file_recovers_both_rows_at_each_physical_boundary",
                    "--nocapture",
                ],
                cwd=engine,
                env=check_env,
                stdout=out,
                stderr=subprocess.STDOUT,
                check=True,
            )
    for selector, args, dest in (
        ("owned_connection", ["--test", "owned_connection"], "consumer"),
        ("q_periapt_continuity_identity_candidate", ["--lib"], "unit"),
    ):
        argv = [
            "cargo",
            "+1.98.1",
            "test",
            "--locked",
            "--offline",
            "--features",
            "connection-tls,anchor-tls,control-tls",
            *args,
            "--no-run",
            "--message-format=json",
        ]
        with (
            (candidate / (dest + ".jsonl")).open("xb") as out,
            (candidate / (dest + ".stderr")).open("xb") as err,
        ):
            subprocess.run(
                argv,
                cwd=engine,
                env=build_env,
                check=True,
                stdout=out,
                stderr=err,
                timeout=1800,
            )
        (exe,) = [
            Path(r["executable"]).resolve(strict=True)
            for s in (candidate / (dest + ".jsonl")).read_bytes().splitlines()
            if (r := json.loads(s)).get("executable") and r["target"]["name"] == selector
            and not r["fresh"]
        ]
        if not exe.is_relative_to(cache):
            raise ValueError("recovery executable was built outside its private target")
        shutil.copy2(exe, candidate / dest)
    ids = {v: baseline["sha"](work / v / "consumer") for v in ("release", "candidate")}
    (work / "binaries.json").write_text(json.dumps(ids, indent=2) + "\n")
    assurance["run"](
        work,
        work / "proof",
        request_memo=False,
        media_volume=work if grouped_storage else None,
        additional_cases=("both_real_journals_complete_handshake_under_required_witness_policy",)
        if maintenance_default or maintenance_treatment or permutation_sources or pin == json.loads((HERE / "dependencies/source.json").read_bytes()).get("merged_revision")
        else (),
    )
    path = work / "proof/RESULTS.json"
    result = json.loads(path.read_bytes())
    result["product_revision"] = pin
    result["isolated_cargo_target"] = True
    if treatment_sources:
        result["maintenance_treatment"] = maintenance_treatment
        result["storage_sources"] = treatment_sources
    if physical_cuts:
        log = (candidate / "direct-media-tests.log").read_text()
        steps = re.findall(r"\bOWNED_MEDIA_CUT ([a-z-]+) (old|new)\b", log)
        cuts = dict(steps)
        if (len(steps) != 5 or set(cuts) != {"before-order", "after-order", "before-full",
                                               "after-full", "failed-full"}
                or cuts["before-order"] != "old" or cuts["after-order"] != "old"
                or cuts["after-full"] != "new"):
            raise ValueError("incomplete direct full-flush process cuts")
        name = "filesystem::media::commit::tests::a_selector_flush_covers_only_the_file_contents_it_completed"
        if (name + " ... ok" in log) != (maintenance_treatment == "terminal-direct"):
            raise ValueError("physical-file test inventory does not match the selected source")
        if maintenance_treatment == "terminal-direct":
            result["concurrent_file_completion_test"] = name
        if maintenance_treatment == "mixed-order":
            expectations = (
                "a_durable_waiter_promotes_an_ordering_leaders_command",
                "a_full_after_an_ordering_snapshot_needs_a_later_full_success",
                "a_file_order_and_a_durable_peer_survive_one_promoted_media_flush",
            )
            if not all(
                re.search(r"(?m)^test [\w:]+::" + re.escape(test) + r" \.\.\. (?:ok|\n+running 1 test\n+ok)$", log)
                for test in expectations
            ) or "13 passed; 0 failed;" not in log:
                raise ValueError("mixed ordering and durable completion cases did not execute")
            result["mixed_media_tests"] = list(expectations)
        if maintenance_default:
            media_path = "crates/q-periapt-host-store/src/filesystem/media/commit_tests.rs"
            selected_tests = subprocess.check_output(["git", "show", pin + ":" + media_path], cwd=HERE)
            if (product / media_path).read_bytes() != selected_tests:
                raise ValueError("default media test source differs from its selected commit")
            result["maintenance_default"] = True
        result["direct_media_cuts"] = cuts
        result["direct_media_tests_sha256"] = baseline["sha"](candidate / "direct-media-tests.log")
    if permutation_sources:
        result["maintenance_treatment"] = "current-keccak"
        result["permutation_sources"] = permutation_sources
    if ordered_storage or grouped_storage:
        result["ordered_redb_patch_sha256"] = current["original"]["sha"](work / "ordered-redb.patch")
        log = (candidate / "process-cuts.log").read_text()
        observations = re.findall(r"\bORDERED_CUT ([a-z-]+) (old|new)\b", log)
        cuts = dict(observations)
        if not (
            len(observations) == len(cuts) == 4
            and cuts.get("before-order") == cuts.get("after-order") == "old"
            and cuts.get("before-full") in ("old", "new")
            and cuts.get("after-full") == "new"
        ):
            raise ValueError("incomplete ordered commit cut inventory")
        result["original_redb_process_cuts"] = cuts
    if group_sources:
        result["media_group_sources"] = group_sources
        tests = (candidate / "media-group-tests.log").read_text()
        if (
            "6 passed; 0 failed;" not in tests
            or "two_files_survive_a_process_exit_after_one_shared_media_drain" not in tests
        ):
            raise ValueError("missing group synchronization and two-file process-exit tests")
        result["media_group_tests"] = {
            "passed": 6,
            "log_sha256": current["original"]["sha"](candidate / "media-group-tests.log"),
        }
    path.write_text(json.dumps(result, indent=2) + "\n")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("work", "released_workload", "cache"):
        p.add_argument(name, type=Path)
    p.add_argument("--revision", help="test a later product commit against the same released workload")
    p.add_argument("--maintenance-treatment", choices=("preenrolled", "terminal-full", "direct-full", "terminal-direct", "mixed-order"))
    p.add_argument("--permutation-archive", type=Path)
    p.add_argument("--maintenance-default", action="store_true", help="require the selected default storage's physical-file and Witness controls")
    p.add_argument("--ordered-storage", action="store_true", help="test the Apple ordering experiment")
    p.add_argument(
        "--grouped-storage", action="store_true", help="test explicitly selected same-device drains"
    )
    a = p.parse_args()
    qualify(
        a.work.resolve(),
        a.released_workload.resolve(),
        a.cache.resolve(),
        a.revision,
        ordered_storage=a.ordered_storage,
        grouped_storage=a.grouped_storage,
        maintenance_treatment=a.maintenance_treatment,
        permutation_archive=a.permutation_archive,
        maintenance_default=a.maintenance_default,
    )
