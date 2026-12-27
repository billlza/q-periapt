"""Slow integer reference for the logged public fixtures only, never real keys."""
import hashlib, json
from pathlib import Path
import sys

sys.path.append(str(Path(__file__).resolve().parents[4] / "artifact"))
from evidence_io import read_regular_snapshot

P = (1 << 255) - 19


def ladder(point, seed):
    x = int.from_bytes(point, "little") & ((1 << 255) - 1)
    scalar = (int.from_bytes(seed, "little") & ((1 << 254) - 8)) | (1 << 254)
    a, b, c, d = 1, 0, x, 1
    for k in reversed(range(255)):
        bit = (scalar >> k) & 1
        if bit:
            a, b, c, d = c, d, a, b
        e, f = (a + b) ** 2 % P, (a - b) ** 2 % P
        g, h = (a + b) * (c - d) % P, (a - b) * (c + d) % P
        a, b = e*f % P, (e-f)*(e + 121665*(e-f)) % P
        c, d = (g+h)**2 % P, x*(g-h)**2 % P
        if bit:
            a, b, c, d = c, d, a, b
    return (a * pow(b, P-2, P) % P).to_bytes(32,"little")


def fixture_log():
    return read_regular_snapshot(Path("compact/verify.log"), maximum=1024**2,
                                 label="Compact public fixtures").data.decode()


def verify(log):
    rows = []
    for line in log.splitlines():
        if not line.startswith("PUBLIC "):
            continue
        _, u, k, v = line.split()
        u,k,v = (bytes.fromhex(t) for t in (u,k,v))
        if not (len(u)==len(k)==len(v)==32 and v==ladder(u,k) and v!=bytes(32)):
            raise ValueError("public fixture differs")
        rows.append(u+k+v)
    if len(rows)!=1024 or len(set(rows))!=1024 or len(set(t[:32] for t in rows))!=64:
        raise ValueError("insufficient fixture coverage")
    return dict(count=len(rows),points=64,digest=hashlib.sha256(b''.join(rows)).hexdigest())


if __name__=="__main__":
    if sys.argv[1:]:
        raise SystemExit("run reference.py in the Compact results directory")
    print(json.dumps(verify(fixture_log()), sort_keys=True))
