"""Validate and summarize the prepared-peer setup benchmark."""
import argparse
import os
from pathlib import Path
import re
from statistics import median
import sys

sys.path.append(str(Path(__file__).resolve().parents[3] / "artifact"))
from evidence_io import read_regular_snapshot

CASES = dict(pq=64, digest=64, x25519=64, warm=64, two=2, short=8, medium=32, long=128, extended=512)
TABLE_BYTES = {"Compact": 15360, "Full": 30720}
BACKENDS = {
    "ubuntu-24.04": "mlkem-native-2.1.0/portable-c",
    "ubuntu-24.04-arm": "mlkem-native-2.1.0/aarch64-native-arith+fips202-v8a-scalar",
    "macos-26": "mlkem-native-2.1.0/aarch64-native-arith+fips202-v84a",
}
PREFIX = "test tests::prepared_peer_measurements ... "
MASK64 = (1 << 64) - 1


def schedule(seed):
    # Mirror the u64 xorshift and in-place shuffle in prepared_peer_measurements.
    # Keep the state across cases. A true bit puts the right side first.
    order = seed
    for case, n in CASES.items():
        sides = [True]*16 + [False]*16
        for i in range(31, 0, -1):
            order ^= (order << 13) & MASK64
            order ^= order >> 7
            order ^= (order << 17) & MASK64
            j = order % (i+1)
            sides[i], sides[j] = sides[j], sides[i]
        for block, first in enumerate(sides):
            yield case, n, block, str(first).lower()


def parse(text, seed, table=None, backend=None):
    lines = [line for line in text.splitlines() if line]
    if (len(lines) != 32*len(CASES)+6 or lines[0] != "running 1 test"
            or not re.fullmatch(r"test result: ok[.] 1 passed; 0 failed; 0 ignored; 0 measured; "
                                r"[0-9]+ filtered out; finished in [0-9]+(?:[.][0-9]+)?s", lines[-1])):
        raise ValueError("missing benchmark rows or successful test result")
    # libtest with one test thread can place the prefix before the first line.
    if lines[1].startswith(PREFIX):
        lines[1] = lines[1][len(PREFIX):]
        success = "ok"
    else:
        success = PREFIX + "ok"
    if lines[-2] != success:
        raise ValueError("wrong benchmark test")
    actual = lines[1].removeprefix("QP_TABLE,")
    if (actual not in TABLE_BYTES or lines[1] != f"QP_TABLE,{actual}"
            or (table is not None and actual != table)):
        raise ValueError("unexpected X25519 table")
    # 6,176 bytes of expanded data plus one provider pointer on these runners.
    if lines[2] != f"QP_SIZES,6184,{TABLE_BYTES[actual]}":
        raise ValueError("wrong peer or table storage")
    provider = lines[3].removeprefix("QP_BACKEND,")
    if (lines[3] != f"QP_BACKEND,{provider}" or not provider.startswith("mlkem-native-2.1.0/")
            or provider.endswith("/") or (backend is not None and provider != backend)):
        raise ValueError("unexpected prepared provider")
    data = {case: [] for case in CASES}
    for line, (case, n, block, first) in zip(lines[4:-2], schedule(seed), strict=True):
        fields = line.split(",")
        if (len(fields) != 8 or fields[:6] != ["QP_ROW", str(seed), case, str(n), str(block), first]
                or not all(re.fullmatch("[1-9][0-9]*", x) for x in fields[6:])):
            raise ValueError(f"wrong row, execution order or elapsed time at {case}/{block}")
        data[case].append((int(fields[6])/1000/n, int(fields[7])/1000/n, first))
    return actual, provider, data


def summarize(seed, data):
    for case, n in CASES.items():
        rows = data[case]
        x, y, order = zip(*rows)
        savings = [100*(1-b/a) for a,b in zip(x,y)]
        cuts = [median(p for p,k in zip(savings,order) if k == c) for c in ("false","true")]
        metrics = (median(x), median(y), median(savings), *cuts)
        print(seed, case, n, *(round(t,3) for t in metrics), sum(p>0 for p in savings))
    return sum(CASES.values())*32


def check(path, seed):
    _, _, data = parse(Path(path).read_text(), seed)
    return summarize(seed, data)


def replay(prefix, runner=None):
    table = {name.lower(): name for name in TABLE_BYTES}.get(Path(prefix).name)
    backend = BACKENDS[runner] if runner is not None else None
    verified = []
    for seed in (203040, 203041):
        text = read_regular_snapshot(Path(f"{prefix}-{seed}.log"), maximum=16 * 1024**2,
                                     label="prepared peer results").data.decode()
        table, backend, data = parse(text, seed, table, backend)
        verified.append((seed, data))
    # Emit no partial summary if the second seed is inconsistent.
    print("Matched pairs", sum(summarize(*item) for item in verified))


def input_prefix(requested):
    # CI stores both seeds in the job's results directory. For manual replay
    # use the directory containing the extracted logs as the working directory.
    for table in TABLE_BYTES:
        local = Path(table.lower())
        if requested == local:
            return local
        if "RUNNER_TEMP" in os.environ:
            prefix = Path(os.environ["RUNNER_TEMP"]) / "results" / local
            if prefix.is_absolute() and requested == prefix:
                return prefix
    raise ValueError("expected a compact or full prefix in the results directory")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prefix", type=Path)
    parser.add_argument("--runner", choices=BACKENDS)
    args = parser.parse_args()
    replay(input_prefix(args.prefix), args.runner)
