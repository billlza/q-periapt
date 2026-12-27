"""Check output identity across the kernel, the SDK and integer ladders."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from reference import fixture_log, ladder
from evidence_io import read_regular_snapshot

if sys.argv[1:]:
    raise SystemExit("run functional.py in the Compact results directory")

lines = read_regular_snapshot(Path("bounded/locked.log"), maximum=1024**2,
                              label="Compact SDK output").data
outputs = [line for line in lines.decode().splitlines() if line.startswith('PUBLIC ')]
probe = [line for line in fixture_log().splitlines() if line.startswith("PUBLIC ")]
if len(outputs)!=1024 or len(probe)!=1024 or b'128 unchanged' not in lines:
    raise ValueError("coverage")
for line,original in zip(outputs,probe):
    fields = line.split()
    if len(fields)!=5 or line.rsplit(" ",1)[0]!=original:
        raise ValueError("different shared result")
    if bytes.fromhex(fields[4]) != ladder(bytes([9])+bytes(31), bytes.fromhex(fields[2])):
        raise ValueError("different public result")
print("PASS 1024 Compact shared results and public keys, 128 untouched rejections")
