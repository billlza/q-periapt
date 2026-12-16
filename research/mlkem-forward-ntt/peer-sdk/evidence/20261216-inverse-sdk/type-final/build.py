from pathlib import Path
import json
import subprocess
import sys

def lib(opts):
    cmd = ["cargo", "+1.98.1", "build", "--release", "--locked",
           "-p", "q-periapt-sdk", "--message-format=json", *opts]
    out = subprocess.check_output(cmd, text=True)
    entries = [json.loads(line) for line in out.splitlines()]
    (path,) = [p for e in entries if e.get("reason") == "compiler-artifact"
               and e["target"]["name"] == "q_periapt_sdk"
               for p in e["filenames"] if p.endswith(".rlib")]
    path = Path(path)
    (hashed,) = [f for f in (path.parent / "deps").glob("libq_periapt_sdk-*.rlib")
                 if f.read_bytes() == path.read_bytes()]
    return str(hashed)

default = lib([])
prepared = lib(["--features", "prepared-peer,sealed-operations"])
subprocess.run([sys.executable, "-I", "-S", "-B", str(Path(__file__).with_name("check.py")),
                default, prepared], check=True)
