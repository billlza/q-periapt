"""Reopen the original signed Witness observation comparisons and verify every receiver effect."""

import argparse
import json
from pathlib import Path
import runpy

HERE = Path(__file__).resolve().parent
study = runpy.run_path(str(HERE / "ready_reads.py"))
read, digest, require, replay, PAIRS = (study[name] for name in ("read", "digest", "require", "replay", "PAIRS"))


def review(out):
    spec = read(HERE / "ready-read-inputs.json")
    require(digest(HERE / "ready_reads.py") == spec["observer"], "different registered Witness experiment")
    originals = HERE / "evidence" / ("20261202-hamilton-" + spec["source"][:8]) / "inputs.json"
    require(digest(originals) == spec["original_binary_pin"], "different original Linux controls")
    stock = read(originals)
    pins = read(out / "PREMEASUREMENT.json")
    require(set(pins) == set(PAIRS), "missing registered read comparison")
    rows = []
    effects = 0
    for label, pair in PAIRS.items():
        directory = out / label
        identities = read(directory / "inputs.json")
        require(pins[label] == digest(directory / "inputs.json"), "different registered pair")
        for arm, mode in zip(("control", "candidate"), pair, strict=True):
            entry = identities[arm]
            if mode in PAIRS["ingress-reads"]:
                require(entry["treatment"] == mode and entry["source_revision"] == spec["source"]
                        and entry["wire"] == spec["wires"][mode] and entry["witness_sources"] == spec["engine"][mode]
                        and entry["original_source"] == spec["original_source_inventory"], "wrong Witness implementation")
            else:
                expected = stock["candidate" if mode == "maintenance" else "control"]
                require(entry == dict(expected, variant=arm), "wrong released or maintenance control")
        for kind in ("offered", "throughput"):
            result = replay(directory, kind, pins[label])
            require(result == read(directory / (kind + ".json")), "different full-service readback")
            effects += result["effects"]
            for profile, data in result["groups"].items():
                metric = "offered_1k_epoch1_median_ms" if kind == "offered" else "confirmed_per_second"
                gate = data["offered_latency_comparison" if kind == "offered" else "paired"]
                rows.append({"comparison": label, "profile": profile, "metric": metric,
                             "control": data["control"][metric], "candidate": data["candidate"][metric],
                             "gate": gate})
                if profile.startswith("witness-"):
                    dispatch = result["read_only_dispatch"]["ready-reads"]
                    signed = sum(sum(width * n for width, n in enumerate(case["group_widths"], 1)) for case in dispatch)
                    require(kind != "offered" or signed == 0, "single-lane requests arrived concurrently")
                    rows[-1]["signed_in_shared_observations"] = signed
    require(effects == 11520 == read(out / "COMPLETED.json")["effects"], "missing observed effects")
    return {"effects": effects, "source": spec["source"], "pairs": list(PAIRS), "rows": rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    print(json.dumps(review(parser.parse_args().directory), indent=2, sort_keys=True))
