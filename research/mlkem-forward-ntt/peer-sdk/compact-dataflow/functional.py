"""Check output identity across the kernel, both SDKs and integer ladders."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from reference import ladder

base = Path(sys.argv[1])
lines = (base/"bounded/stock.log").read_bytes()
if lines != (base/"bounded/width.log").read_bytes():
    raise ValueError("stock mismatch")
outputs = [line for line in lines.decode().splitlines() if line.startswith('PUBLIC ')]
probe = [line for line in (base/"compact/verify.log").read_text().splitlines() if line.startswith("PUBLIC ")]
if len(outputs)!=1024 or len(probe)!=1024 or b'128 unchanged' not in lines:
    raise ValueError("coverage")
for line,original in zip(outputs,probe):
    fields = line.split()
    if len(fields)!=5 or line.rsplit(" ",1)[0]!=original:
        raise ValueError("different shared result")
    if bytes.fromhex(fields[4]) != ladder(bytes([9])+bytes(31), bytes.fromhex(fields[2])):
        raise ValueError("different public result")
print("PASS 1024 Compact shared results and public keys, stock and width, 128 untouched rejections per build")
