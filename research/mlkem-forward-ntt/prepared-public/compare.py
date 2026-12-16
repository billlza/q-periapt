"""Compare two long-lived encapsulation key types in one Rust process."""
import csv
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile

HERE = Path(__file__).resolve().parent
sys.path.append(str(HERE))
from run import inputs, prepare, sha


def report(path):
    with path.open() as stream:
        data = list(csv.DictReader(stream))
    if len(data) != 96:
        raise ValueError("incomplete paired experiment")
    with path.with_suffix(".summary.csv").open("w", newline="") as stream:
        writer = csv.writer(stream, lineterminator="\n")
        writer.writerow("level qp_us rustcrypto_us rc_over_qp qp_first_ratio rc_first_ratio wins pairs".split())
        for level in (512, 768, 1024):
            rows = [r for r in data if int(r["level"]) == level]
            if (sorted(int(r["block"]) for r in rows) != list(range(32))
                    or sorted(r["qp_first"] for r in rows) != ["false"] * 16 + ["true"] * 16
                    or any(int(r["calls"]) != 256 for r in rows)):
                raise ValueError("invalid block identity or order")
            a, b = ([int(r[k]) for r in rows] for k in ["qp_ns", "rustcrypto_ns"])
            if min(a + b) <= 0:
                raise ValueError("nonpositive duration")
            ratios = [y / x for x, y in zip(a, b)]
            split = [statistics.median(v for r, v in zip(rows, ratios) if r["qp_first"] == order)
                     for order in ["true", "false"]]
            line = [level, statistics.median(a)/256000, statistics.median(b)/256000,
                    statistics.median(ratios), *split, sum(v > 1 for v in ratios), len(rows)]
            writer.writerow(line)
            print(path.name, *line, flush=True)


def main(root, out, configure=prepare):
    flags, src, modes = configure(root, out)
    header = (HERE / "prepared.h").read_text()
    if header.count('#include "measure.h"') != 1:
        raise ValueError("unknown measurement interface")
    (out / "prepared.h").write_text(header.replace('#include "measure.h"', '#include "opaque.h"'))
    (out / "rustc.txt").write_bytes(subprocess.check_output(["rustc", "+1.98.1", "-vV"]))
    with tempfile.TemporaryDirectory() as tmp:
        work = Path(tmp)
        for name in ["Cargo.toml", "Cargo.lock", "main.rs"]:
            (work / name).write_bytes((HERE / (name + ".txt")).read_bytes())
        cargo = ["cargo", "+1.98.1"]
        subprocess.run(cargo + ["fetch", "--locked"], cwd=work, check=True)
        opts = ["--offline", "--release", "--locked"]
        subprocess.run(cargo + ["clippy", *opts, "--", "-D", "warnings"], cwd=work, check=True)
        for mode, (wrapper, arch, units) in modes.items():
            objects = []
            for i, (unit, extra) in enumerate([*units, (wrapper, [])]):
                obj = out / f"{mode}-{i}.o"
                subprocess.run([*flags, *arch, "-O3", *extra, "-c", str(src/unit), "-o", str(obj)],
                               cwd=out, check=True)
                objects.extend(["-C", "link-arg=" + str(obj)])
            subprocess.run(cargo + ["rustc", *opts, "--bin", "pair", "--", *objects], check=True, cwd=work)
            binary = work / "target/release/pair"
            (out / (mode + ".sha256")).write_text(sha(binary.read_bytes()) + "\n")
            for seed in (203040, 203041):
                path = out / f"{mode}-{seed}.csv"
                with path.open("xb") as stream:
                    subprocess.run([str(binary), str(seed)], input=inputs(root, seed), stdout=stream, check=True)
                report(path)
    (out / "SHA256SUMS").write_text("".join(sha(p.read_bytes()) + "  " + p.name + "\n"
        for p in sorted(out.iterdir()) if p.is_file()))


if __name__ == "__main__":
    main(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
