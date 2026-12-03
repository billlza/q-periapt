"""Measure the serial Witness handler's share of the registered full-service window."""

import argparse
import json
import runpy
import zipfile
from pathlib import Path
from types import SimpleNamespace

COMPARE = runpy.run_path(str(Path(__file__).with_name("compare.py")))


def timings(root, pair, *, roster_linux=False):
    if roster_linux:
        import request_roster_service as rosters

        pin = rosters.read(rosters.HERE / "request-roster-replication.json")["premeasurement"][pair]
        path = root / pair / "throughput.zip"
        verified = rosters.verify_window(path.parent, pair, "throughput", pin)
    else:
        inputs = root / pair / "inputs.json"
        pin = COMPARE["load"](root / "registered-inputs.json")[pair]
        path = root / (pair + "-throughput.zip")
        verified = COMPARE["verify"](SimpleNamespace(inputs=inputs, pin=pin, archive=path))
    if verified != COMPARE["load"](path.with_suffix(".json")):
        raise ValueError("the archive differs from its original independent readback")
    return handler_times(path, pair, verified)


def handler_times(path, pair, verified):
    if verified["archive_sha256"] != COMPARE["digest"](path) or verified["workload"] != "throughput":
        raise ValueError("the handler needs its verified four-pair capture")
    results = {}
    with zipfile.ZipFile(path) as archive:
        schedule = COMPARE["READ"]["read_json"](
            archive.read("schedule.json"), "schedule"
        )
        for arm in ("control", "candidate"):
            blocks = []
            for row in schedule:
                if row["variant"] != arm or row["profile"] != "witness":
                    continue
                name = COMPARE["READ"]["tag"](row) + "/result.json"
                result = COMPARE["READ"]["read_json"](archive.read(name), name)
                first, last = result["witness_before"], result["witness_after"]
                delta = {
                    k: last[k] - first[k]
                    for k in ("read_ns", "handle_ns", "write_ns", "requests")
                }
                wall = result["elapsed_ns"]
                if (
                    any(type(n) is not int or n <= 0 for n in delta.values())
                    or sum(delta[k] for k in ("read_ns", "handle_ns", "write_ns"))
                    > wall
                ):
                    raise ValueError(
                        "non-positive or overlapping serial Witness intervals"
                    )
                blocks.append(
                    dict(
                        block=row["block"],
                        confirmed=result["confirmed"],
                        wall_ns=wall,
                        **delta,
                    )
                )
            if sorted(b["block"] for b in blocks) != list(range(8)):
                raise ValueError("incomplete set of four-pair observation windows")
            counts = {
                k: sum(b[k] for b in blocks)
                for k in (
                    "confirmed",
                    "wall_ns",
                    "handle_ns",
                    "read_ns",
                    "write_ns",
                    "requests",
                )
            }
            # The dispatcher charges elapsed handler time once per request or group.
            handler = counts["handle_ns"]
            wall = counts["wall_ns"]
            results[arm] = {
                "per_block": blocks,
                "pooled": counts,
                "handler_ms_per_confirmed": handler / (1e6 * counts["confirmed"]),
                "handler_share_of_wall": handler / wall,
                "actual_confirmed_per_second": counts["confirmed"] * 1e9 / wall,
                "ceiling_at_observed_handler_cost_per_second": counts["confirmed"]
                * 1e9
                / handler,
                "minimum_handler_reduction_for_twice_own_rate": max(
                    0.0, 1 - wall / (2 * handler)
                ),
            }
    return {
        "comparison": pair,
        "archive_sha256": verified["archive_sha256"],
        "arms": results,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("bundle_root", type=Path)
    parser.add_argument("pair")
    parser.add_argument("--roster-linux", action="store_true", help="read the frozen Hamilton roster comparison")
    args = parser.parse_args()
    print(json.dumps(timings(args.bundle_root, args.pair, roster_linux=args.roster_linux), sort_keys=True, indent=2))
