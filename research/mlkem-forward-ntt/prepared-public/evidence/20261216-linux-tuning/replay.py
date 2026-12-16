"""Recompute the ML-KEM-768 gap for each portable-source variant."""
from pathlib import Path
import csv
import math

def check(file, profiles):
    with Path(__file__).with_name(file).open() as stream:
        rows = list(csv.DictReader(stream))
    keys = {(p + "_" + m, str(s), str(n))
            for p in profiles
            for m in ("portable", "direct", "serial_direct", "paired_direct")
            for s in (203040, 203041) for n in (512, 768, 1024)}
    for r in rows:
        keys.remove((r["mode"], r["seed"], r["level"]))
        ratio = float(r["rc_over_qp"])
        if not math.isfinite(ratio) or ratio <= 0 or not 0 <= int(r["wins"]) <= 32 or int(r["pairs"]) != 32:
            raise ValueError(r)
        if r["level"] == "768":
            print(r["mode"], r["seed"], round(100/ratio-100, 2), r["wins"])
    if keys:
        raise ValueError(keys)


for arch, flags in [("arm64", ("baseline", "host")), ("x86_64", ("baseline", "host", "wide"))]:
    print(arch)
    check(arch + ".csv", flags)
