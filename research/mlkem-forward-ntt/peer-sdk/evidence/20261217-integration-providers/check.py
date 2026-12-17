"""Replay the SDK tests and all three comparison profiles of the Linux checkouts."""
from pathlib import Path
import subprocess
import hashlib
import sys

base = Path(__file__).resolve().parent
for machine, profiles in (("arm64", ["linux-arm"]), ("x86-64", ["dispatch", "portable"])):
    current = base / machine
    if (current / 'revisions.txt').read_text().split() != ["4e9d5cfc7cbd14aa1e14bb91945c2f621f01b9ba", "a12d4c54a4c981c25cc49738e48316653db42bd4"]:
        raise ValueError("integration revision")
    for table in ("compact", "full"):
        result = subprocess.check_output([sys.executable, "-ISB", base/"replay.py", current/table])
        if result != (current/(table+"-summary.txt")).read_bytes():
            raise ValueError("batch summary")
    for profile in profiles:
        directory = current/profile
        for line in (directory/"SHA256SUMS").read_text().splitlines():
            expected, name = line.split()
            if Path(name).name != name or hashlib.sha256((directory/name).read_bytes()).hexdigest() != expected:
                raise ValueError(name)
        result = subprocess.check_output([sys.executable, "-ISB", base/"verify.py", directory, profile])
        if result != (directory/"summary.txt").read_bytes():
            raise ValueError("provider summary")
        print(profile, result.decode().splitlines()[-1])
