"""Replay the public research observations and check the precisely scoped result of each experiment."""

import argparse
import hashlib
import json
import re
import runpy
import statistics
import subprocess
import sys
import zipfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).resolve().parent
STUDY = HERE.parent
ROOT = STUDY.parents[1]


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def read(path):
    return json.loads(path.read_bytes())


def frozen(script, archive, result):
    output = subprocess.check_output(["sh", ROOT / "artifact/python-run.sh", script, archive], cwd=ROOT)
    require(json.loads(output) == read(result), "historical public replay differs: " + str(script))


def replay(paper=None):
    evidence = HERE / "evidence"
    proof = read(evidence / "symbolic-replay.json")
    with zipfile.ZipFile(evidence / "symbolic-certificate.zip") as archive:
        certificate = archive.read("full-certificate.spthy")
    require(
        hashlib.sha256(certificate).hexdigest()
        == proof["certificate_sha256"]
        == "dde5d06a071b1560da0d4c28c3f1fd81a3c39708f9fd8564ee391ddc362bcf7f",
        "symbolic certificate differs",
    )
    reused = [v.decode() for v in re.findall(rb"^lemma ([a-zA-Z0-9_]+) \[reuse\b", certificate, re.MULTILINE)]
    queries = proof["queries"]
    require(
        len(reused) == 24
        and reused == proof["reuse_lemmas"]
        and all(queries[n]["status"] == "verified" for n in [*reused, proof["main"]]),
        "symbolic dependencies differ",
    )
    require(
        queries[proof["main"]]["steps"] == 508
        and proof["accepted_execution"]
        and proof["streams_complete"]
        and proof["returncode"] == 0,
        "incomplete symbolic replay",
    )
    require(
        Counter(v["status"] for v in queries.values()) == {"verified": 27, "analysis incomplete": 13},
        "symbolic query inventory differs",
    )
    require(
        Counter(v["mode"] for v in queries.values() if v["status"] == "analysis incomplete")
        == {"exists-trace": 11, "all-traces": 2},
        "incomplete query modes differ",
    )
    observed = json.loads(subprocess.check_output([sys.executable, STUDY / "phase5/selection.py"]))
    original_model = read(evidence / "phase5.json")
    current_model = read(evidence / "phase5-z3-5.4.1.json")
    require(
        original_model["solver"] == "4.16.0"
        and current_model["solver"] == "5.4.1"
        and original_model["checks"] == current_model["checks"],
        "solver versions disagree on the phase 5 obligations",
    )
    require(observed in (original_model, current_model), "phase 5 model differs from its pinned replay")
    frozen(
        STUDY / "stage4/verify.py",
        STUDY / "stage4/evidence/observations.zip",
        STUDY / "stage4/evidence/RESULTS.json",
    )
    frozen(
        STUDY / "baseline_readback.py",
        STUDY / "evidence/baseline-public.zip",
        STUDY / "evidence/baseline.json",
    )
    frozen(
        STUDY / "delta/readback.py",
        STUDY / "delta/evidence/observations.zip",
        STUDY / "delta/evidence/RESULTS.json",
    )
    service = STUDY / "service"
    ordering = runpy.run_path(str(service / "ordering_model.py"))["verify"]()
    require(ordering == read(service / "evidence/ordering-model.json"), "storage ordering model differs")
    designs = read(service / "designs.json")
    coalescing_sources = read(service / "dependencies/coalescing-sources.json")
    service_cohorts = service_effects = 0
    for name in designs:
        result = service / "evidence" / (name + ".json")
        frozen(service / "readback.py", result.with_suffix(".zip"), result)
        report = read(result)
        require(report["design"] == name, "wrong service experiment")
        family = name.partition("-")[0]
        if family in coalescing_sources:
            pins = coalescing_sources[family]["binaries"][designs[name]["mode"]]
            for variant, cases in report["binaries"].items():
                for case, executable_hash in cases.items():
                    binary = {
                        "measure_installed_lifecycle": "journal_lifecycle",
                        "measure_concurrent_service": "concurrent_service",
                    }[case]
                    require(pins[variant][binary] == executable_hash, "frozen service executable differs")
            for profile, group in report["groups"].items():
                if profile.endswith("-serial"):
                    continue
                lanes = 4 if profile.endswith("-C4") else 1
                for arm, per_lane in (("control", 643), ("candidate", 523)):
                    signed = lanes * per_lane if profile.startswith("witness-") else 0
                    require(
                        group[arm]["signed_witness_requests_per_window"] == [signed] * 8,
                        "reported Witness exchanges differ from the registered service trace",
                    )
        service_cohorts += report["cohorts"]
        service_effects += report["physical_effect_records"]
    joint = runpy.run_path(str(service / "coalescing_summary.py"))["summarize"](service / "evidence")
    require(joint == read(service / "evidence/coalescing-gates.json"), "joint application gates differ")
    original_controls = read(service / "evidence/merged-recovery.json")["controls"]
    for family in joint:
        recovery = read(service / "evidence" / (family + "-recovery.json"))
        exchanges = recovery["mixed_version"]
        require(
            recovery["product_revision"] == coalescing_sources[family]["product_revision"]
            and set(exchanges)
            == {
                "release-to-candidate-peer-release",
                "release-to-candidate-peer-candidate",
                "candidate-to-release-peer-release",
            }
            and recovery["controls"] == original_controls
            and len(set(original_controls)) == 19,
            "incomplete coalescing recovery controls",
        )
        for run in exchanges.values():
            require(
                all(
                    run[k]
                    for k in (
                        "original_context",
                        "exact_outbox",
                        "unknown_commit_reconciled",
                        "fresh_bootstrap_refused",
                        "enrollment_roster_refresh",
                        "independent_processes",
                    )
                )
                and run["application_readbacks"] == 2
                and re.fullmatch("[0-9a-f]{64}", run["original_wire_sha256"]),
                "upgraded owner did not establish the original delivery",
            )
        if family in ("ordered", "grouped"):
            cuts = recovery["original_redb_process_cuts"]
            require(
                cuts["before-order"] == cuts["after-order"] == "old"
                and cuts["after-full"] == "new"
                and cuts["before-full"] in ("old", "new")
                and recovery["ordered_redb_patch_sha256"]
                == hashlib.sha256(runpy.run_path(str(service / "ordered.py"))["patch_bytes"]()).hexdigest(),
                "incomplete original-file process cuts",
            )
        if family == "grouped":
            timing_code = (service / "media_group.rs").read_bytes()
            test_import = b'\n#[cfg(test)]\n#[path = "media_group_file_tests.rs"]\nmod file_tests;\n'
            require(
                recovery["media_group_tests"]["passed"] == 6
                and coalescing_sources[family]["media_group_sources"]["media_group.rs"]
                == hashlib.sha256(timing_code).hexdigest()
                and recovery["media_group_sources"]["media_group.rs"]
                == hashlib.sha256(timing_code + test_import).hexdigest(),
                "grouped media controls or tested source differ",
            )
    for headroom in (0, 8192):
        disk = read(service / "evidence" / f"merged-disk-{headroom}.json")
        require(
            all(
                outcome["ballast_errno"] == 28 and outcome["released_before_attempt"] == headroom
                for outcome in disk.values()
            )
            and disk["candidate"]["effect_absent_after_failure"]
            and disk["candidate"]["confirmed_after_retry"]
            and disk["release"]["confirmed_after_retry"] == (headroom == 0)
            and (headroom == 0 or disk["release"]["partial_effect_bytes"] == 0),
            "short-write results differ for the tested remaining capacity",
        )
    checks = read(service / "evidence/validation.json")["checks"]
    native = checks["native_continuity"]
    inventory = (service / "evidence/native-passed.txt").read_bytes()
    names = inventory.decode("utf-8").splitlines()
    require(
        hashlib.sha256(inventory).hexdigest() == native["test_names_sha256"]
        and names == sorted(set(names))
        and len(names) == native["passed"] == 1461
        and "" not in names,
        "optimized native test inventory differs from its qualification record",
    )
    for suite, passed in (("native_continuity", 1461), ("workspace", 712), ("reference_app", 179)):
        counts = checks[suite]
        require(
            (counts["passed"], counts["failed"], counts["ignored"], counts["filtered"]) == (passed, 0, 0, 0),
            f"qualification counts differ for {suite}",
        )
    latest = read(service / "evidence/coalescing-validation.json")
    require(
        {pin["product_revision"] for pin in coalescing_sources.values()}
        == {latest["measured_product_revision"]}
        and latest["native_test_revision"] == "3febdf1009b00014a4b44e9db3836eeff0f41e54"
        and latest["native_test_names"] == "native-passed.txt"
        and latest["native_test_names_sha256"] == hashlib.sha256(inventory).hexdigest()
        and re.fullmatch("[0-9a-f]{64}", latest["native_binary_sha256"]),
        "current optimized test or product identity differs",
    )
    for suite, passed in (("native-tests", len(names)), ("workspace", 712), ("reference", 179)):
        row = latest["counts"][suite]
        require(
            (row["passed"], row["failed"], row["ignored"], row["filtered"]) == (passed, 0, 0, 0)
            and re.fullmatch("[0-9a-f]{64}", row["log_sha256"]),
            f"current test qualification differs for {suite}",
        )
    extra = latest["additional_checks"]
    require(
        set(extra) == {"host-clippy", "engine-clippy", "minimum-rust", "windows-host", "wasm"}
        and all(
            r["exit"] == 0 and re.fullmatch("[0-9a-f]{64}", r["log_sha256"])
            for r in (*extra.values(), latest["grouped_host_clippy"], latest["grouped_host_rust_1_90"])
        ),
        "current platform or compiler observations differ",
    )
    matched = runpy.run_path(str(HERE / "matched.py"))
    if paper:
        book = paper / "paper/continuity/artifacts/matched-comparison"
        audit = runpy.run_path(str(HERE / "manuscript_audit.py"))["verify"](paper / "paper/continuity")
        require(audit == read(evidence / "manuscript-service-audit.json"), "manuscript evidence differs")
        packet = book / "sources/matched-report.json.gz"
        raw = packet.read_bytes()
    else:
        raw = subprocess.check_output(
            ["git", "show", f"{matched['PAPER']}:{matched['SOURCES']}/sources/matched-report.json.gz"],
            cwd=ROOT,
        )
    import gzip

    require(
        matched["compare"](gzip.decompress(raw)) == read(HERE / "COMMON_REQUESTS.json"),
        "common request intersection differs",
    )
    grouped = read(STUDY / "group/evidence/RESULTS.json")
    for flag, name in ((True, "grouped"), (False, "unary")):
        actual = [r for r in grouped["rows"] if r["block"] and r["grouped"] == flag]
        require(
            [r["block"] for r in actual] == list(range(1, 9))
            and all(r["revisions"] == (1 if flag else 2) for r in actual),
            "incomplete ACK schedule",
        )
        ns = [r["ns"] for r in actual]
        require(
            grouped["statistics"][name]
            == {"acknowledgements_per_second": 16e9 / sum(ns), "median_pair_ms": statistics.median(ns) / 1e6},
            "ACK timing differs",
        )
    browser = read(evidence / "browser.json")
    for entry in ("web", "web/sdk"):
        samples = [r for r in browser["observations"] if r["profile"] == entry]
        require([r["block"] for r in samples] == list(range(10)), "missing browser pages")
        require(
            statistics.median(r["firstEncapsulationMs"] for r in samples) == browser["medians"][entry],
            "browser median differs",
        )
        for row in samples:
            (resource,) = row["resources"]
            require(
                resource["encoded"] == browser["modules"][entry]["gzip"]
                and resource["decoded"] == browser["modules"][entry]["raw"],
                "browser resource differs",
            )
    require(
        [(r["profile"], r["other"]) for r in browser["interoperability"]]
        == [("web", "web/sdk"), ("web/sdk", "web")],
        "cross-entry interoperability absent",
    )
    device = read(STUDY / "upgrade/evidence/device.json")
    require(
        device["unknown_commit_reconciled"]
        and device["exact_outbox"]
        and device["responder_roster_refreshed_on_device"]
        and device["remote_effect_records"] == 1
        and device["application_readbacks"] == 2,
        "missing two-device result",
    )
    disk = read(STUDY / "disk/evidence/short-write.json")
    require(
        disk["release"]["partial_effect_bytes"] == 0
        and not disk["release"]["confirmed_after_retry"]
        and disk["candidate"]["effect_absent_after_failure"]
        and disk["candidate"]["confirmed_after_retry"],
        "effect recovery differs",
    )
    print(
        "Verified 27 symbolic queries, 24 reused dependencies, the phase-5 model, 24 Stage-4 executions, "
        "32 storage cohorts, 49 matched configurations, 16 concurrent ACK windows, 20 browser pages, "
        f"{service_cohorts} service cohorts, {service_effects} service effect records, "
        f"{len(names)} recorded optimized native test outcomes on the current candidate, "
        "712 workspace and 179 reference tests, three coalescing recovery designs and the storage ordering model."
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--paper", type=Path, help="root containing the frozen manuscript comparison snapshot")
    args = p.parse_args()
    replay(args.paper)
