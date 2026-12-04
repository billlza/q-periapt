"""Replay the measured Witness persistence intervals and their nested Darwin calls."""
import argparse
import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path, PurePosixPath
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
DATA = HERE / "evidence/20261204-witness-storage"
STAGES = ("begin", "prepare", "redb_commit", "order_within_redb", "final_media",
          "file_push_within_final", "native_flush_within_final")


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def read(path):
    return json.loads(path.read_bytes())


def replay_source(data, repo):
    pins = read(data / "SOURCES.json")
    overlay = data / "source-changes.zip"
    require(digest(overlay.read_bytes()) == pins["source_changes_sha256"], "clock patch identity")
    with tempfile.TemporaryDirectory() as td, ZipFile(data / "preimages.zip") as original:
        work = Path(td)
        require(sorted(original.namelist()) == sorted(
            name for name, row in pins["files"].items() if row["before"] is not None),
            "preimage inventory")
        for name, row in pins["files"].items():
            relative = PurePosixPath(name)
            require(not relative.is_absolute() and ".." not in relative.parts
                    and relative.parts[0] in ("product", "observer"), "clock source path")
            if row["before"] is not None:
                blob = original.read(name)
                require(digest(blob) == row["before"], "clock preimage " + name)
                if repo is not None and relative.parts[0] == "product":
                    path = "/".join(relative.parts[1:])
                    git = subprocess.check_output(["git", "show", pins["product"] + ":" + path], cwd=repo)
                    require(blob == git, "product source differs from commit")
                path = work / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(blob)
        with ZipFile(overlay) as changed:
            introduced = [name for name, row in pins["files"].items() if row["before"] is None]
            require(sorted(changed.namelist()) == sorted(["changes.patch", *introduced]), "new sources")
            patch = work / "changes.patch"
            patch.write_bytes(changed.read("changes.patch"))
            for name in introduced:
                path = work / name
                path.parent.mkdir(parents=True, exist_ok=True)
                with path.open("xb") as stream:
                    stream.write(changed.read(name))
        subprocess.run(["git", "apply", "--check", str(patch)], cwd=work, check=True)
        subprocess.run(["git", "apply", str(patch)], cwd=work, check=True)
        for name, row in pins["files"].items():
            require(digest((work / name).read_bytes()) == row["after"], "clock output " + name)


def verify(data, readers, repo):
    inventory = read(data / "INVENTORY.json")
    require(set(inventory) == {p.relative_to(data).as_posix() for p in data.rglob("*")
                              if p.is_file() and p.name != "INVENTORY.json"}, "archive inventory")
    for name, meta in inventory.items():
        blob = (data / name).read_bytes()
        require(len(blob) == meta["bytes"] and digest(blob) == meta["sha256"], name)
    replay_source(data, repo)
    sys.path.insert(0, str(readers))
    import mixed_witness_service as study

    report, plan = read(data / "STORAGE.json"), read(data / "PLAN.json")
    require(report["source"] == plan["product_source"] == "e30340ed6edcd78f43b9e57e278ce1227af5ce44"
            and report["plan"] == digest((data / "PLAN.json").read_bytes()), "measurement identity")
    require(tuple(plan["regions"]) == STAGES and plan["schedule"] == [1, 4, 4, 1], "registered counters")
    require([r["lanes"] for r in report["windows"]] == plan["schedule"], "window sequence")
    totals = {name: {"calls": 0, "ns": 0} for name in STAGES}
    persistence = effects = confirmations = commits = 0
    with ZipFile(data / "transcripts.zip") as logs:
        require(sorted(logs.namelist()) == sorted(f"{i}/{stream}" for i in range(4)
                                                  for stream in ("stdout", "stderr")), "transcripts")
        for entry in report["windows"]:
            idx, lanes = entry["index"], entry["lanes"]
            root = data / str(idx)
            row = read(root / "result.json")
            require(digest((root / "result.json").read_bytes()) == entry["result_sha256"]
                    and digest((root / "effects.zip").read_bytes()) == entry["effects_zip_sha256"],
                    "original capture")
            require(row["lanes"] == lanes and row["profile"] == "witness"
                    and b"1 passed; 0 failed; 0 ignored;" in logs.read(f"{idx}/stdout")
                    and not logs.read(f"{idx}/stderr"), "native execution")
            require(all("AC Power" in entry[k]["power"] for k in ("before", "after"))
                    and entry["before"]["model"] == entry["after"]["model"], "host and power")
            with ZipFile(root / "effects.zip") as archive:
                members = archive.namelist()
                n = study.COMPARE["READ"]["concurrent"](archive, members, "", row, False, True)["effects"]
                require(n == len(set(members)) == len(members) == 24 * lanes == entry["effects"],
                        "original receiver effects")
            study.roster.prior.READY["check_dispatch"](row, "grouped-advances")
            effects += n
            outer_start, outer_end = row["witness_phases"]
            elapsed = outer_end[2][1] - outer_start[2][1]
            selections = outer_end[2][0] - outer_start[2][0]
            require(elapsed == entry["storage_ns"] and selections == entry["commits"], "outer selection")
            for name, start, end in zip(STAGES, *row["witness_storage"], strict=True):
                delta = {"calls": end[0] - start[0], "ns": end[1] - start[1]}
                require(delta == entry["regions"][name] and min(delta.values()) >= 0
                        and (delta["ns"] == 0) == (delta["calls"] == 0), "stage " + name)
                if lanes == 4:
                    for k in ("calls", "ns"):
                        totals[name][k] += delta[k]
            regions = entry["regions"]
            disjoint = sum(regions[name]["ns"] for name in ("begin", "prepare", "redb_commit", "final_media"))
            require(all(regions[name]["calls"] == selections > 0
                        for name in ("begin", "prepare", "redb_commit", "final_media")), "commit census")
            require(regions["order_within_redb"]["ns"] <= regions["redb_commit"]["ns"]
                    and regions["file_push_within_final"]["ns"] + regions["native_flush_within_final"]["ns"]
                    <= regions["final_media"]["ns"] and elapsed - disjoint == entry["other_ns"] >= 0,
                    "nested accounting")
            if lanes == 4:
                confirmations += n
                persistence += elapsed
                commits += selections
    require(effects == report["effects"] == 240 and confirmations == 192, "total effects")
    return {"effects": effects, "four_pair_confirmations": confirmations, "four_pair_selections": commits,
            "persistence_ms_per_confirmation": persistence / 1e6 / confirmations,
            "four_pair_regions": {name: dict(row, ms_per_confirmation=row["ns"] / 1e6 / confirmations,
                                             fraction_of_persistence=row["ns"] / persistence)
                                  for name, row in totals.items()}}


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument("--data", type=Path, default=DATA)
    cli.add_argument("--readers", type=Path, default=HERE)
    cli.add_argument("--product-repo", type=Path, help="add a byte comparison with the integrated Git commit")
    args = cli.parse_args()
    print(json.dumps(verify(args.data.resolve(), args.readers.resolve(), args.product_repo), indent=2))
