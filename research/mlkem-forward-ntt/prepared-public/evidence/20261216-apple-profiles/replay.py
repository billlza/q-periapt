"""Reproduce every cell under the four Rust profiles using the pinned sibling evidence."""
from pathlib import Path
from hashlib import sha256
import csv
import runpy

here = Path(__file__).resolve().parent
base = here.parent / "20261216-apple"
profiles = {"checked": base / "rustcrypto", **{v: here / v for v in ("native", "native-release", "release")}}


def check(directory):
    found = set()
    for line in (directory / "SHA256SUMS").read_text().splitlines():
        checksum, name = line.split("  ", 1)
        path = (directory / name).resolve()
        if not path.is_relative_to(directory) or path in found or sha256(path.read_bytes()).hexdigest() != checksum:
            raise ValueError(name)
        found.add(path)
    if found != {p.resolve() for p in directory.rglob("*") if p.is_file() and p != directory/"SHA256SUMS"}:
        raise ValueError("file set mismatch")


for directory in [base, here]:
    check(directory)
verify = runpy.run_path(str(base / "replay.py"))["verify"]
for profile, directory in profiles.items():
    for mode in ("arm", "portable"):
        cells = {}
        for seed in (203040, 203041):
            path = directory / f"{mode}-{seed}.csv"
            verify(path, rc=True)
            with path.with_suffix(".summary.csv").open() as stream:
                for row in csv.DictReader(stream):
                    cells.setdefault(row["level"], []).append((float(row["rc_over_qp"]), int(row["wins"])))
        for level, entries in cells.items():
            ratios, wins = zip(*entries)
            print(profile, mode, level, f"{min(ratios):.3f}–{max(ratios):.3f}", sum(wins), "/ 64")
print("PASS 48 cells and 1536 paired blocks")
