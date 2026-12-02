"""Reopen the native Linux and Mac service records and the original TLS-owner wire captures."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy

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


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--linux-source", action="append", default=[])
    p.add_argument("--include-contended", action="store_true")
    args = p.parse_args()
    require(len(args.linux_source) == len(set(args.linux_source)), "duplicate source")
    result = {"maintenance_linux": {source: maintenance(source) for source in args.linux_source},
              "grouped_advances": {platform: witness_groups(platform) for platform in ("linux", "macos")},
              "installed_tls_exchanges": installed_tls()}
    if args.include_contended:
        result["contended"] = contended()
    print(json.dumps(result, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
