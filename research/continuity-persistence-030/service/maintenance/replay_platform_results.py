"""Reopen the native Linux and Mac service records and the original TLS-owner wire captures."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import tarfile
import zipfile

HERE = Path(__file__).resolve().parent
EVIDENCE = HERE / "evidence"


def read(path):
    return json.loads(path.read_bytes())


def digest(path):
    with path.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def maintenance(revision):
    root = EVIDENCE / ("20261202-hamilton-" + revision[:8])
    report = read(root / "INDEPENDENT_READBACK.json")
    inventory = read(root / "SOURCES.json")
    require(report["source"] == revision == inventory["arms"]["candidate"]["source_revision"]
            and report["control"] == inventory["arms"]["control"]["source_revision"]
            and report["source_inventory_sha256"] == digest(root / "SOURCES.json"),
            "source selection differs from the retained campus inventory")
    pin = digest(root / "inputs.json")
    require(pin == report["inputs_sha256"] and report["cpus"] == 128, "wrong allocation or pin")
    service = runpy.run_path(str(HERE / "linux_service.py"))
    scores = {}
    effects = 0
    for kind in ("offered", "throughput"):
        raw = service["verify"](root, kind, pin)
        require(raw == read(root / (kind + ".json")), "campus raw application replay differs")
        effects += raw["effects"]
        for name, group in raw["groups"].items():
            metric = "offered_1k_epoch1_median_ms" if kind == "offered" else "confirmed_per_second"
            scores[name] = {"control": group["control"][metric], "candidate": group["candidate"][metric], "metric": metric,
                            "gate": group["offered_latency_comparison" if kind == "offered" else "paired"]}
    require(scores == report["scores"] and effects == report["effects"] == 3840, "campus metrics or effects differ")
    return {"effects": effects, "scores": {name: row["gate"]["pooled_ratio"] for name, row in scores.items()}}


def witness_groups(platform):
    host = "hamilton" if platform == "linux" else "macos"
    root = EVIDENCE / ("20261202-" + host + "-witness-groups")
    original = read(root / "INDEPENDENT_READBACK.json")
    replay = runpy.run_path(str(HERE / "witness_results.py"))["replay"](root, platform)
    require(all(original[k] == v for k, v in replay.items()), "Witness group replay differs")
    return {"effects": replay["effects"], "pairs": sorted(replay["comparisons"])}


def installed_tls():
    root = EVIDENCE / "20261202-owner-witness-tls"
    raw = root / "signed-frames.zip"
    report = read(root / "READBACK.json")
    require(digest(raw) == report["archive_sha256"], "recorded TLS archive differs")
    actual = runpy.run_path(str(HERE / "owner_tls_trace.py"))["replay"](raw)
    public = {k: {n: v for n, v in row.items() if n != "signed_operation_outcome_tags"} for k, row in actual.items()}
    require(public == report["cases"], "recorded TLS owner commands differ")
    return {name: row["exchanges"] for name, row in public.items()}


def tablet(revision, *, require_original=False):
    require(re.fullmatch(r"[0-9a-f]{40}", revision) is not None, "invalid tablet source revision")
    device = EVIDENCE / "20261202-ipad-existing"
    suffix = revision[:8]
    source = device / ("producer-" + suffix)
    selected = device / ("SELECTED_WEB_" + suffix + ".json")
    record = read(selected)
    if record.get("fresh_device_execution") is False:
        require(not require_original and record["source"] == revision and record["same_whole_archive"] is True,
                "missing original physical observation")
        earlier = record["previous_source"]
        require(earlier != revision and re.fullmatch(r"[0-9a-f]{40}", earlier), "unexpected physical source")
        observed = tablet(earlier, require_original=True)
        prior_report = device / ("SELECTED_WEB_" + earlier[:8] + ".json")
        restored = device / ("INSPECTOR_CLOSED_" + earlier[:8] + ".json")
        previous = read(prior_report)
        require(digest(prior_report) == record["physical_readback_sha256"]
                and digest(restored) == record["final_usb_setting_receipt_sha256"]
                and record["resources"] == previous["resources"] and record["browser"] == previous["browser"],
                "referenced device data differs")
        provider = read(source / "HOSTED_ARTIFACT.json")
        packed = source / "wasm-sdk-package.zip"
        require(provider["id"] == record["producer_artifact"] and provider["name"] == "wasm-sdk-package"
                and provider["workflow_run"]["id"] == record["producer_run"]
                and provider["workflow_run"]["head_sha"] == record["pr_head"]
                and provider["size_in_bytes"] == packed.stat().st_size and provider["digest"] == "sha256:" + digest(packed),
                "hosted artifact identity or bytes differ")
        package = device / ("producer-" + earlier[:8]) / "q-periapt-sdk-wasm-0.2.1.tgz"
        with zipfile.ZipFile(packed) as archive:
            member = "sdk-wasm-package/" + package.name
            require(archive.namelist().count(member) == 1 and archive.getinfo(member).file_size == package.stat().st_size
                    and archive.read(member) == package.read_bytes(), "hosted distribution differs from the device package")
        require(observed["archive_sha256"] == record["candidate_archive_sha256"]
                and record["manifest_sha256"] == previous["manifest_sha256"], "package manifest differs")
        return dict(observed, source=revision, producer_run=record["producer_run"],
                    producer_artifact=record["producer_artifact"], physically_executed_source=earlier,
                    fresh_device_execution=False)
    raw = read(source / "OBSERVED.json")
    capture = read(source / "CANDIDATE_WEB.json")
    restored = read(device / ("INSPECTOR_CLOSED_" + suffix + ".json"))
    require(record["source"] == raw["source"] == capture["source"] == restored["source"] == revision,
            "different sources in the tablet records")
    require(digest(source / "OBSERVED.json") == capture["raw_evidence_sha256"] == record["raw_evidence_sha256"]
            and digest(selected) == restored["selected_web_receipt_sha256"], "tablet receipt digest differs")
    package = source / "q-periapt-sdk-wasm-0.2.1.tgz"
    require(digest(package) == raw["archive_sha256"] == capture["archive_sha256"] == record["candidate_archive_sha256"],
            "different tablet distribution")
    resources = {item["file"]: item for item in raw["package_files_delivered"]}
    expected_names = {item["file"] for item in read(device / "WEB_SDK.json")["verified_resources"]}
    require(set(resources) == expected_names and len(resources) == len(raw["package_files_delivered"]) == 12
            and resources == {item["file"]: item for item in record["resources"]}, "tablet resource population differs")
    with tarfile.open(package) as archive:
        descriptor = archive.getmember("package/PACKAGE_CONTENTS.json")
        require(descriptor.isfile() and 0 < descriptor.size <= 4 * 1024**2, "invalid SDK manifest")
        manifest = archive.extractfile(descriptor).read()
        require(hashlib.sha256(manifest).hexdigest() == record["manifest_sha256"], "wrong SDK manifest")
        files = json.loads(manifest)["files"]
        for name, row in resources.items():
            if name == "policy.json":
                data = (source / name).read_bytes()
            else:
                member = archive.getmember("package/" + name)
                require(member.isfile() and 0 < member.size == row["bytes"] <= 16 * 1024**2, "wrong browser module size")
                data = archive.extractfile(member).read()
                require(files[name] == {"bytes": len(data), "sha256": row["sha256"]}, "wrong manifest entry")
            require(row == {"file": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()},
                    "different bytes delivered to Safari")
    wasm = resources["web/q_periapt_sdk_wasm_bg.wasm"]
    response = raw["browser_result"]
    require(capture["wasm_bytes"] == wasm["bytes"] and capture["wasm_sha256"] == wasm["sha256"]
            and capture["verified_resources"] == 12 and not raw["transport_errors"], "incomplete wired execution")
    require(response == record["browser"] == capture["result"] and response["run"] == raw["case"]
            and all(response[key] is True for key in ("success", "wasm", "agreement", "otherContextDistinct"))
            and response["ciphertextBytes"] == 1120 and response["exporterBytes"] == 32, "browser result differs")
    require(restored["setting_after_requested_restoration"] is False and restored["switch"]["verified"] is True
            and restored["switch"]["after"] is False
            and restored["independent_wired_observation"]["wireless"] is False
            and restored["independent_wired_observation"]["enabled"] is False, "missing USB setting readback")
    return {"source": revision, "producer_run": record["producer_run"], "producer_artifact": record["producer_artifact"],
            "archive_sha256": digest(package), "wasm_bytes": wasm["bytes"], "packaged_resources": 11,
            "external_policy_vectors": 1, "ciphertext_bytes": response["ciphertextBytes"],
            "exporter_bytes": response["exporterBytes"], "final_web_inspector_enabled": False}


def contended():
    root = EVIDENCE / "20261202-macos-contended"
    definition = read(HERE / "contended-inputs.json")
    proof = read(root / "QUALIFICATION.json")
    require(proof["source"] == definition["maintenance_source"] and proof["product_patch"] == definition["patch"]
            and proof["tool_patch"] == definition["tool_patch"], "wrong registered storage implementation")
    require(proof["recovery_receipt"] == digest(root / "recovery/proof/RESULTS.json"), "different recovery proof")
    pairs = ("mixed-contended", "020-contended")
    require(set(definition["timing_pairs"]) == set(pairs), "unknown collection-window comparison")
    for pair in pairs:
        ids = read(root / pair / "inputs.json")
        require([ids[n].get("treatment", "released") for n in ("control", "candidate")] == definition["timing_pairs"][pair]
                and ids["candidate"]["file_completion_sources"] == definition["contended"]
                and ids["candidate"]["product_revision"] == definition["maintenance_source"], "storage arm changed")
        if pair == "mixed-contended":
            require(ids["control"]["product_archives"] == ids["candidate"]["product_archives"]
                    and ids["control"]["release_lock"] == ids["candidate"]["release_lock"]
                    and ids["control"]["file_completion_sources"] == read(HERE / "mixed-order-inputs.json")["mixed-order"],
                    "unmatched storage control")
    summarize = runpy.run_path(str(HERE / "results.py"))["summarize"]
    summarize.__globals__["SUITES"]["contended"] = pairs
    actual = summarize(root, "contended")
    require(actual == read(root / "results.json") and actual["independently_reopened_effects"] == 7680,
            "collection-window data differs")
    return {"effects": actual["independently_reopened_effects"], "rows": actual["rows"]}


def maintenance_control():
    root = EVIDENCE / "20261202-contended-vs-maintenance"
    definition = read(HERE / "contended-default-control.json")
    pair = definition["pair"]
    source = definition["source"]
    pins = read(root / "registered-inputs.json")
    inputs = root / pair / "inputs.json"
    require(pins == {pair: digest(inputs)}, "unexpected direct-comparison input")
    arms = read(inputs)
    originals = {
        "control": read(EVIDENCE / ("20261202-release-" + source[:8]) / "020-maintenance/inputs.json")["candidate"],
        "candidate": read(EVIDENCE / "20261202-macos-contended/mixed-contended/inputs.json")["candidate"],
    }
    for role, original in originals.items():
        require(arms[role] == dict(original, variant=role) and arms[role]["product_revision"] == source
                and arms[role]["binaries"] == definition["arms"][role]["binaries"]
                and arms[role]["treatment"] == definition["arms"][role]["treatment"], "wrong executable pair")
    require(arms["control"]["release_lock"] == arms["candidate"]["release_lock"]
            and arms["control"]["product_archives"] == arms["candidate"]["product_archives"]
            and len(arms["control"]["product_archives"]) == 13, "the two packaging inputs differ")
    end = read(root / "completed.json")
    require(end["source"] == source and end["effects"] == 3840 and end["sleep_events"] == []
            and end["results_sha256"] == digest(root / "results.json"), "incomplete direct comparison")
    summarize = runpy.run_path(str(HERE / "results.py"))["summarize"]
    summarize.__globals__["SUITES"]["maintenance-contended"] = (pair,)
    observed = summarize(root, "maintenance-contended")
    require(observed == read(root / "results.json") and observed["independently_reopened_effects"] == 3840,
            "direct maintenance-to-research replay differs")
    return {"effects": observed["independently_reopened_effects"], "rows": observed["rows"]}


def lane_budgets(revision):
    require(re.fullmatch(r"[0-9a-f]{40}", revision), "invalid source for the four-pair budget")
    calculate = runpy.run_path(str(HERE / "lane_budget.py"))["calculate"]
    budgets = {}
    cases = (("macos", "release", "020-maintenance/inputs.json", "product_revision", "020-maintenance-throughput.zip"),
             ("linux", "hamilton", "inputs.json", "source_revision", "throughput.zip"))
    for platform, folder, manifest, source_field, archive in cases:
        root = EVIDENCE / ("20261202-" + folder + "-" + revision[:8])
        require(read(root / manifest)["candidate"][source_field] == revision, "wrong source for the service budget")
        rebuilt = calculate(root / archive)
        require(rebuilt == read(root / "LANE_BUDGET.json"), "recorded lane budget differs")
        budgets[platform] = {mode: row["budgets"] for mode, row in rebuilt["profiles"].items()}
    return budgets


def overlapping_orders():
    root = EVIDENCE / "20261202-macos-overlap"
    spec = read(HERE / "overlap-inputs.json")
    qualification = read(root / "QUALIFICATION.json")
    require(qualification["source"] == spec["maintenance_source"]
            and qualification["product_patch"] == spec["patch"] == digest(HERE.parent / "overlap-flush.patch")
            and qualification["tool_patch"] == spec["tool_patch"] == digest(HERE / "overlap-tools.patch")
            and qualification["recovery_receipt"] == digest(root / "recovery/proof/RESULTS.json"),
            "independent ordering source or recovery record differs")
    pairs = ("mixed-overlap", "020-overlap", "021-overlap")
    require(set(spec["timing_pairs"]) == set(pairs), "incomplete registered ordering comparisons")
    for name in pairs:
        path = root / name / "inputs.json"
        arms = read(path)
        left, right = arms["control"], arms["candidate"]
        require(qualification["inputs"][name] == digest(path)
                and [left.get("treatment", "released"), right["treatment"]] == spec["timing_pairs"][name]
                and right["product_revision"] == spec["maintenance_source"]
                and right["file_completion_sources"] == spec["overlap"], "incorrect paired executables")
        if name != "020-overlap":
            require(left["product_revision"] == right["product_revision"] and left["release_lock"] == right["release_lock"]
                    and left["workload_sources"] == right["workload_sources"]
                    and left["product_archives"] == right["product_archives"] and len(right["product_archives"]) == 13,
                    "source-matched control differs")
    summarize = runpy.run_path(str(HERE / "results.py"))["summarize"]
    summarize.__globals__["SUITES"]["overlap"] = pairs
    rebuilt = summarize(root, "overlap")
    require(rebuilt == read(root / "results.json") and rebuilt["independently_reopened_effects"] == 11520,
            "independent ordering effects or recorded results differ")
    return {"effects": rebuilt["independently_reopened_effects"], "rows": rebuilt["rows"]}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--linux-source", action="append", default=[])
    p.add_argument("--include-contended", action="store_true")
    p.add_argument("--tablet-source")
    p.add_argument("--include-maintenance-control", action="store_true")
    p.add_argument("--budget-source")
    p.add_argument("--include-overlap", action="store_true")
    args = p.parse_args()
    require(len(args.linux_source) == len(set(args.linux_source)), "duplicate source")
    result = {"maintenance_linux": {source: maintenance(source) for source in args.linux_source},
              "grouped_advances": {platform: witness_groups(platform) for platform in ("linux", "macos")},
              "installed_tls_exchanges": installed_tls()}
    if args.include_contended:
        result["contended"] = contended()
    if args.tablet_source:
        result["tablet"] = tablet(args.tablet_source)
    if args.include_maintenance_control:
        result["maintenance_control"] = maintenance_control()
    if args.budget_source:
        result["counterfactual_lane_budgets"] = lane_budgets(args.budget_source)
    if args.include_overlap:
        result["overlapping_orders"] = overlapping_orders()
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
