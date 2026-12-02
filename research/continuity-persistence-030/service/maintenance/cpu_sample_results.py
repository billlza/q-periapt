"""Reopen the four sampled native service windows and aggregate the observed user symbols by role."""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path
import runpy
import zipfile

HERE = Path(__file__).resolve().parent
LINUX = runpy.run_path(str(HERE / "linux_service.py"))
require = LINUX["require"]


def read(path):
    return json.loads(path.read_bytes())


def summarize(folder):
    receipt = read(folder / "RESULT.json")
    require(set(receipt["cases"]) == {"0-local", "0-witness", "1-local", "1-witness"}, "missing sampled service window")
    totals = defaultdict(Counter)
    effects = 0
    for label, saved in receipt["cases"].items():
        p = folder / label
        profile = label.split("-")[1]
        for name, field in (("result.json", "result_sha256"), ("effects.zip", "effects_sha256"), ("samples.json", "samples_sha256")):
            require(hashlib.sha256((p / name).read_bytes()).hexdigest() == saved[field], "changed sampled input " + name)
        raw = read(p / "result.json")
        bounds = read(p / "clock.json")
        require(raw["profile"] == profile and raw["lanes"] == 4 and raw["elapsed_ns"] == bounds["elapsed"]
                and 0 <= bounds["end"] - bounds["begin"] - bounds["elapsed"] <= 1_000_000, "wrong sampler window")
        with zipfile.ZipFile(p / "effects.zip") as z:
            reopened = LINUX["COMPARE"]["READ"]["concurrent"](z, z.namelist(), "", raw, False, True)
            require(len(z.namelist()) == reopened["effects"] == saved["effects"] == 96, "missing original application effects")
            effects += reopened["effects"]
        rows = read(p / "samples.json")
        require(len(rows) == saved["samples"], "incorrect number of original samples")
        roles = ("qp-client", "qp-receiver", "qp-witness")
        counts = {role: Counter() for role in roles}
        for role, relative, symbol in rows:
            require(role in roles and type(relative) is int and 0 <= relative <= bounds["end"] - bounds["begin"]
                    and isinstance(symbol, str) and symbol, "invalid userspace cycle sample")
            counts[role][symbol] += 1
        require(all(dict(by_symbol) == saved["counts"][role] for role, by_symbol in counts.items())
                and read(p / "symbols.json") == saved["counts"], "symbol population differs")
        require(counts["qp-client"] and counts["qp-receiver"] and bool(counts["qp-witness"]) == (profile == "witness"),
                "incorrect role population")
        for role, by_symbol in counts.items():
            if by_symbol:
                totals[(profile, role)].update(by_symbol)
    grouped = {}
    for (profile, role), counts in sorted(totals.items()):
        amount = counts.total()
        unresolved = sum(n for s, n in counts.items() if "[unknown]" in s.lower() or "[unresolved]" in s)
        grouped[f"{profile}/{role}"] = {"samples": amount, "unresolved": unresolved,
                                       "top": [{"symbol": s, "samples": n, "share": n/amount}
                                               for s, n in counts.most_common(10)]}
    require(effects == 384, "incorrect diagnostic population")
    return {"source": receipt["source"], "effects": effects, "sample_count": sum(c.total() for c in totals.values()),
            "groups": grouped}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("folder", type=Path)
    print(json.dumps(summarize(parser.parse_args().folder), indent=2, sort_keys=True))
