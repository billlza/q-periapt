"""Reopen each application effect and count actual signed Witness groups on either platform."""

import argparse
import json
from pathlib import Path
import runpy


HERE = Path(__file__).resolve().parent
WITNESS = runpy.run_path(str(HERE / "linux_witness.py"))
COMPARE = WITNESS["COMPARE"]
require = WITNESS["require"]
REGISTER = json.loads((HERE / "ready-witness-inputs.json").read_bytes())


def count_groups(rows):
    require(len(rows) == 8, "missing a Witness dispatch block")
    totals = {
        field: [sum(column) for column in zip(*(row[field] for row in rows), strict=True)]
        for field in ("ready_widths", "eligible_widths", "group_widths")
    }
    committed = totals["group_widths"]
    return {
        **totals,
        "signed_frames": sum(width * n for width, n in enumerate(totals["ready_widths"], 1)),
        "advances_in_shared_selections": sum(width * n for width, n in enumerate(committed, 1)),
        "selections_saved": sum((width - 1) * n for width, n in enumerate(committed, 1)),
        "blocks": len(rows),
    }


def replay(folder, platform):
    linux = platform == "linux"
    require(linux or platform == "macos", "unregistered platform")
    pins = COMPARE["load"](folder / ("PREMEASUREMENT.json" if linux else "registered-inputs.json"))
    require(set(pins) == set(WITNESS["PAIRS"]), "unregistered set of comparisons")
    effects = 0
    comparisons = {}
    for pair, modes in WITNESS["PAIRS"].items():
        inputs = folder / pair / "inputs.json"
        identities = COMPARE["load"](inputs)
        expected = set(modes) & {"grouped-advances", "serial-ingress"}
        for arm, mode in zip(("control", "candidate"), modes, strict=True):
            identity = identities[arm]
            require(identity.get("treatment", "released") == mode, "incorrect treatment for " + pair)
            if mode in expected:
                require(identity.get("product_revision", identity.get("source_revision")) == REGISTER["maintenance_source"]
                        and identity["witness_sources"] == REGISTER[mode], "unregistered treatment inputs")
        observations = {}
        for kind in ("offered", "throughput"):
            stem = folder / pair / kind if linux else folder / (pair + "-" + kind)
            dispatch = {}

            def observe(row, identity):
                validate = WITNESS["LINUX"]["storage_readback"] if linux else COMPARE["validate_media"]
                storage = validate(row, identity)
                mode = identity.get("treatment")
                if row["profile"] == "witness" and mode in expected:
                    dispatch.setdefault(mode, []).append(WITNESS["DISPATCH"](row, mode))
                return storage

            args = argparse.Namespace(inputs=inputs, pin=pins[pair], archive=stem.with_suffix(".zip"))
            observed = COMPARE["verify"](args, storage_readback=observe)
            retained = COMPARE["load"](stem.with_suffix(".json"))
            if linux:
                observed["measured_witness_dispatch"] = dispatch
            require(observed == retained and observed["cohorts"] == 32 and observed["workload"] == kind,
                    "fresh application and storage replay differs from " + str(stem))
            require(set(dispatch) == expected, "missing Witness treatment telemetry")
            effects += observed["effects"]
            gate = "offered_latency_comparison" if kind == "offered" else "paired"
            metric = "offered_1k_epoch1_median_ms" if kind == "offered" else "confirmed_per_second"
            observations[kind] = {
                "effects": observed["effects"], "archive_sha256": observed["archive_sha256"],
                "dispatch": {mode: count_groups(blocks) for mode, blocks in dispatch.items()},
                "profiles": {name: {
                    "control": row["control"][metric], "candidate": row["candidate"][metric],
                    "metric": metric, "decision": row[gate],
                } for name, row in observed["groups"].items()},
            }
        comparisons[pair] = observations
    require(effects == 15360, "incomplete original delivery population")
    return {"platform": platform, "effects": effects, "inputs": pins, "comparisons": comparisons}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    parser.add_argument("platform", choices=["linux", "macos"])
    args = parser.parse_args()
    print(json.dumps(replay(args.folder, args.platform), sort_keys=True, indent=2))
