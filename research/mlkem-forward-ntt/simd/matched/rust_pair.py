# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Time the safe Rust interface on one CPU with one previously qualified Cargo archive."""
import csv
import gzip
import json
import os
from pathlib import Path
import subprocess
import tempfile

import archive_host as host

HERE = Path(__file__).resolve().parent
q = host.q


def main():
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    out = Path("results")
    model = next(s.split(":", 1)[1].strip() for s in (out/"cpuinfo.txt").read_text().splitlines()
                 if s.startswith("model name"))
    flags = ["rustc", "--edition=2021", "-Dwarnings", "-C", "opt-level=3", "-C", "target-cpu=x86-64",
             "-C", "overflow-checks=yes", "-C", "codegen-units=1"]
    with tempfile.TemporaryDirectory() as d:
        tmp = Path(d)
        features = host.features(tmp)
        target = host.choose(features)
        path = HERE.parent/"evidence/20261216-chained-dispatch/cargo.a.gz"
        archive = tmp/"libfixed.a"
        archive.write_bytes(gzip.decompress(path.read_bytes()))
        q.require(q.sha(archive) == host.ARCHIVES["cargo"], "Cargo archive identity")
        link = []
        for name in ("control", "candidate"):
            lib = tmp/f"lib{name}.rlib"
            cfg = ["--cfg", "qpn_mlkem_x86_dispatch", "--cfg", 'feature="linux-x86_64-avx2"']
            label = "avx2+portable-dispatch"
            if name == "candidate":
                cfg += ["--cfg", 'feature="linux-x86_64-avx512"']
                label = "chained+" + label
            env = dict(os.environ, QPN_MLKEM_IMPLEMENTATION_ID="mlkem-native-2.1.0/x86_64-"+label)
            subprocess.run([*flags, "--crate-type=rlib", "--crate-name", name, *cfg,
                            q.v.SYS/"src/lib.rs", "-o", lib], env=env, check=True)
            link += ["--extern", f"{name}={lib}"]
        exe = out/"rust-pair"
        subprocess.run([*flags, "-C", "lto=thin", *link, HERE/"rust_pair.rs",
                        "-L", f"native={tmp}", "-l", "static=fixed", "-o", exe], check=True)
        report = {"cpu_model": model, "cpu": cpu, "features": features, "target": target,
                  "control": host.ACTIVE["avx2"], "candidate": host.ACTIVE[target],
                  "archive_sha256": q.sha(archive), "executable_sha256": q.sha(exe),
                  "cases_per_level": 32, "calls_per_batch": 512, "warmup_per_tier": 64,
                  "flags": flags, "sources": {p.name: q.sha(p) for p in
                  [HERE/"rust_pair.rs", HERE/"rust_pair.py", q.v.SYS/"src/lib.rs",
                   q.v.SYS/"src/raw.rs", q.v.SYS/"src/x86_cpu.rs"]}}
        print(model, target, flush=True)
        for seed in (203034, 203035):
            lines = subprocess.check_output([exe, str(seed)], text=True).splitlines()
            q.require(lines[:2] == [report["control"], report["candidate"]], "Rust tier mismatch")
            records = list(csv.DictReader(lines[2:]))
            q.require(len(records) == 279 and all(int(r["control_ns"]) > 0 and
                      int(r["candidate_ns"]) > 0 for r in records), "incomplete timing")
            (out/f"rust-{seed}.csv").write_text("\n".join(lines[2:])+"\n")
        (out/"receipt.json").write_text(json.dumps(report, indent=2, sort_keys=True)+"\n")


if __name__ == "__main__":
    main()
