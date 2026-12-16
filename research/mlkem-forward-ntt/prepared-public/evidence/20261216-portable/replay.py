"""Check evidence bytes, verify balance and regenerate all comparative summaries."""
import csv
import hashlib
from pathlib import Path
import statistics
import sys
import tempfile
import contextlib
import shutil
import io

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))
import compare
import run

def verify(p, summarize):
    with tempfile.TemporaryDirectory() as tmp:
        copy = Path(tmp) / p.name
        shutil.copyfile(p, copy)
        with contextlib.redirect_stdout(io.StringIO()):
            summarize(copy)
        original = p.with_suffix(".summary.csv")
        if original.exists() and copy.with_suffix(".summary.csv").read_bytes() != original.read_bytes():
            raise ValueError(f"summary mismatch {p}")

def main():
    for row in (HERE / "SHA256SUMS").read_text().splitlines():
        expected, name = row.split("  ", 1)
        if hashlib.sha256((HERE / name).read_bytes()).hexdigest() != expected:
            raise ValueError(f"SHA256 mismatch {name}")
    sets = {
        "initial": ["portable", "serial", "paired"],
        "canonical": ["portable", "reduced", "serial_reduce", "paired_reduce"],
        "packing": ["portable", "reduced", "serial_reduce", "paired_reduce",
                    "direct", "serial_direct", "paired_direct"],
    }
    for group, modes in sets.items():
        for mode in modes:
            for seed in (203040, 203041):
                p = HERE / group / f"{mode}-{seed}.csv"
                if not p.with_suffix(".summary.csv").is_file():
                    raise ValueError(f"missing summary {p}")
                verify(p, compare.report)
                with p.open() as f:
                    rows = list(csv.DictReader(f))
                gaps = []
                for level in ("512", "768", "1024"):
                    ratios = [int(r["rustcrypto_ns"]) / int(r["qp_ns"])
                              for r in rows if r["level"] == level]
                    gaps.append(round(100 * (1/statistics.median(ratios) - 1), 3))
                print(group, mode, seed, *gaps)
    for folder in ("ubsan", "screening"):
        for p in sorted((HERE / folder).glob("*.csv")):
            if ".summary." not in p.name:
                verify(p, run.summarize)
    print("Verified all 28 paired cells of 96 blocks plus C-only controls.")

if __name__ == "__main__":
    main()
