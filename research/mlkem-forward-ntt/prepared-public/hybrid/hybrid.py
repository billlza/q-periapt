"""Measure the public-fixture ContextBound encapsulation path on Apple Silicon."""
import csv
from hashlib import sha256, shake_256
import json
import os
from pathlib import Path
from statistics import median
import subprocess
import sys

HERE = Path(__file__).resolve().parent


def payload(root, seed):
    cases = json.loads((root/"crates/q-periapt-backends/vectors/acvp-ml-kem-768.json").read_bytes())["encap"]
    if len(cases) != 25:
        raise ValueError("vector count")
    body = bytearray()
    for i, case in enumerate(cases):
        body.extend(bytes.fromhex(case["ek"]))
        body.extend(sha256(f"qp-hybrid-peer/{seed}/{i}".encode()).digest())
    for n in (1, 2, 4, 8, 0):
        domain = f"qp-hybrid/{seed}/{n}/".encode()
        order = sorted(range(32), key=lambda x: sha256(domain + bytes([x])).digest())
        body.extend(bytes([0, 1] + [int(i >= 16) for i in order]))
        body.extend(shake_256(domain + b"inputs").digest(34*64*64))
    return bytes(body)


def summarize(path):
    with path.open() as f:
        data = list(csv.DictReader(f))
    if len(data) != 160:
        raise ValueError("block count")
    for uses in (1,2,4,8,0):
        rows = [r for r in data if int(r["uses"]) == uses]
        order = [int(r["prepared_first"]) for r in rows]
        if (sorted(int(r["block"]) for r in rows) != list(range(32))
                or sorted(order) != [0]*16+[1]*16 or any(int(r["calls"]) != 64 for r in rows)):
            raise ValueError("invalid order or block identity")
        a, b = ([int(r[k]) for r in rows] for k in ["baseline_ns","prepared_ns"])
        if min(a+b) <= 0:
            raise ValueError("nonpositive duration")
        pct = [100*(1-y/x) for x,y in zip(a,b)]
        strata = [median(v for k,v in zip(order,pct) if k == s) for s in [0,1]]
        print(path.name, uses, median(a)/64000, median(b)/64000, median(pct), *strata,
              sum(v > 0 for v in pct), flush=True)


def run(root, out):
    for seed in (203040,203041):
        path = out/f"pairs-{seed}.csv"
        body = payload(root, seed)
        print(seed, "input", sha256(body).hexdigest(), flush=True)
        with path.open("xb") as stream:
            p = subprocess.run([str(out/"bench")], input=body, stdout=stream,
                               stderr=subprocess.PIPE, check=True)
        if p.stderr.strip() != b"baseline=mlkem-native-2.1.0/aarch64-native-arith+fips202-v84a":
            raise ValueError(p.stderr)
        print(p.stderr.decode().strip())
        summarize(path)


if __name__ == "__main__":
    if sys.argv[1] == "replay":
        for seed in (203040,203041):
            summarize(Path(sys.argv[2])/f"pairs-{seed}.csv")
    else:
        run(Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve())
