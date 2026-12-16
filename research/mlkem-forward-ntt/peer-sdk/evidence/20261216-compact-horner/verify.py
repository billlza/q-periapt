"""Recompute medians from the retained raw rows and check the hosted output."""
from pathlib import Path
import subprocess
import sys
import tempfile

here = Path(__file__).resolve().parent


def replay(file):
    return subprocess.check_output([sys.executable, "-I", "-S", "-B", str(here/"replay.py"), str(file)],
                                   text=True).splitlines()


def show(host, variant, lines):
    for row in lines:
        if "seed=all order=all" in row:
            print(host, variant, row)


for mode in ("update", "reuse"):
    show("macos-arm64", mode, replay(here/(mode+".log")))
for os_name in ("linux-x86_64", "linux-arm64"):
    rows = (here/(os_name+".txt")).read_text().splitlines()
    starts = [i for i, line in enumerate(rows) if line.startswith("PASS points=")]
    if len(starts) != 2 or sum(row.startswith("test result: ok.") for row in rows) != 4:
        raise ValueError(os_name)
    for mode, i in zip(("update", "reuse"), starts, strict=True):
        with tempfile.TemporaryDirectory() as tmp:
            log = Path(tmp)/"raw.log"
            log.write_text("\n".join(rows[i:i+385])+"\n")
            computed = replay(log)
        if computed != rows[i+385:i+412]:
            raise ValueError("hosted medians differ")
        show(os_name, mode, computed)
