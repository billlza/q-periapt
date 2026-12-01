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
    designs = read(service / "designs.json")
    service_cohorts = service_effects = 0
    for name in designs:
        result = service / "evidence" / (name + ".json")
        frozen(service / "readback.py", result.with_suffix(".zip"), result)
        report = read(result)
        require(report["design"] == name, "wrong service experiment")
        service_cohorts += report["cohorts"]
        service_effects += report["physical_effect_records"]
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
    matched = runpy.run_path(str(HERE / "matched.py"))
    if paper:
        book = paper / "paper/continuity/artifacts/matched-comparison"
        subprocess.run([sys.executable, book / "analyze_matched.py", "--check"], check=True)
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
        f"{len(names)} recorded optimized native test outcomes and recorded recovery outcomes."
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--paper", type=Path, help="root containing the frozen manuscript comparison snapshot")
    args = p.parse_args()
    replay(args.paper)
