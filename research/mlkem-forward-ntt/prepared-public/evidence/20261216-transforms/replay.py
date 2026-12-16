"""Validate the full measurement grid and recompute local summary rows."""
import csv
import math
from pathlib import Path
from statistics import median

here = Path(__file__).resolve().parent


def check_local(folder, row):
    path = folder / (row["mode"] + "-" + row["seed"] + ".csv")
    with path.open() as stream:
        data = [x for x in csv.DictReader(stream) if x["level"] == row["level"]]
    if sorted(int(x["block"]) for x in data) != list(range(32)):
        raise ValueError(path)
    if sorted(x["qp_first"] for x in data) != ["false"]*16 + ["true"]*16:
        raise ValueError(path)
    if any(int(x["calls"]) != 256 for x in data):
        raise ValueError(path)
    qp, rc = ([int(x[k]) for x in data] for k in ("qp_ns", "rustcrypto_ns"))
    ratios = [b/a for a, b in zip(qp, rc)]
    split = [median(z for z, x in zip(ratios, data) if x["qp_first"] == order)
             for order in ("true", "false")]
    result = [median(qp)/256000, median(rc)/256000, median(ratios), *split,
              sum(z > 1 for z in ratios)]
    if result != [float(row[k]) for k in ("qp_us", "rustcrypto_us", "rc_over_qp",
                                          "qp_first_ratio", "rc_first_ratio", "wins")]:
        raise ValueError(row)


def check_grid(kind, platform):
    folder = here / kind
    if kind == "ntt":
        modes = [a + "_direct" + b for a in ("serial", "paired") for b in ("", "_lazy", "_both")]
    else:
        profiles = ["baseline", "host"]
        if platform == "x86_64":
            profiles.append("wide")
        modes = [a + "_" + b for a in profiles for b in ("serial_direct", "paired_direct", "lanes", "quad")]
    expected = {(m, s, n) for m in modes for s in ("203040", "203041") for n in ("512", "768", "1024")}
    with (folder / (platform + ".csv")).open() as stream:
        for row in csv.DictReader(stream):
            expected.remove((row["mode"], row["seed"], row["level"]))
            if int(row["pairs"]) != 32 or not 0 <= int(row["wins"]) <= 32:
                raise ValueError(row)
            for k in ("qp_us", "rustcrypto_us", "rc_over_qp", "qp_first_ratio", "rc_first_ratio"):
                if not math.isfinite(float(row[k])) or float(row[k]) <= 0:
                    raise ValueError(row)
            if platform == "m1-max":
                check_local(folder, row)
            if row["level"] == "768":
                print(kind, platform, row["mode"], row["seed"], round(float(row["qp_us"]), 3),
                      round(100 / float(row["rc_over_qp"]) - 100, 2), row["wins"])
    if expected:
        raise ValueError(expected)


for case in ("ntt", "quad"):
    for host in ("m1-max", "arm64", "x86_64"):
        check_grid(case, host)
