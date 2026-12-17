"""Recover the decoded tables from the three downloaded GitHub artifacts."""
from pathlib import Path
import hashlib
import json
import sys
from zipfile import ZipFile

root = Path(__file__).resolve().parent
for name in ("native", "windows", "wasm"):
    folder = root / name
    manifest = json.loads((folder / "archive.json").read_text())
    path = Path(sys.argv[1]) / (manifest["name"] + ".zip")
    if "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest() != manifest["digest"]:
        raise ValueError(name + " archive digest")
    with ZipFile(path) as z:
        for side in "AB":
            for file in ("PROFILE.json", "MacroCalls.json", "ExtractedPaths.json", "Metrics.json", "extract.json"):
                key, = [key for key in z.namelist() if key.endswith("/"+side+"/"+file)]
                content = z.read(key)
                dest = folder / side / file
                if dest.exists():
                    if dest.read_bytes() != content:
                        raise ValueError("different " + file)
                else:
                    with dest.open("xb") as stream:
                        stream.write(content)
