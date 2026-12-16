"""Compile as a consumer of each of the two release-mode library artifacts."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

cases = [
    ("one_shot", 'let _ = rt.encapsulate(&pk, b"ctx");', None, None),
    ("prepare", 'let mut peer = rt.prepare_peer(&pk)?; let _ = peer.precompute_x25519()?; let _ = peer.encapsulate(b"ctx")?;', "E0599", None),
    ("borrow_public", 'let peer = rt.prepare_peer(&pk)?; drop(pk); let _ = peer.encapsulate(b"ctx")?;', "E0599", "E0505"),
    ("borrow_runtime", 'let peer = rt.prepare_peer(&pk)?; drop(rt); let _ = peer.encapsulate(b"ctx")?;', "E0599", "E0505"),
    ("substitute", 'let peer = rt.prepare_peer(&pk)?; let _ = peer.encapsulate(&pk, b"ctx")?;', "E0599", "E0061"),
    ("share", 'let peer = rt.prepare_peer(&pk)?; fn share<T: Send + Sync>(_: &T) {} share(&peer);', "E0599", None),
]
if len(sys.argv) != 3:
    raise SystemExit("usage: check.py DEFAULT_RLIB PREPARED_RLIB")
for enabled, lib in enumerate(sys.argv[1:]):
    for name, body, off, on in cases:
        source = 'use q_periapt_sdk::{Runtime, PublicKey, Error};\npub fn f(rt: Runtime, pk: PublicKey) -> Result<(), Error> {' + body + ' Ok(()) }\n'
        cmd = ["rustc", "+1.98.1", "--edition=2024", "--crate-type=lib", "--emit=metadata",
               "--error-format=json", "--extern", "q_periapt_sdk=" + lib,
               "-L", "dependency=" + str(Path(lib).parent), "-o", "example.rmeta", "-"]
        with tempfile.TemporaryDirectory() as tmp:
            cmd[-2] = str(Path(tmp) / "example.rmeta")
            p = subprocess.run(cmd, input=source, capture_output=True, text=True)
        diagnostics = [json.loads(line) for line in p.stderr.splitlines()]
        errors = [d["code"]["code"] for d in diagnostics if d["level"]=="error" and d.get("code")]
        expect = on if enabled else off
        if (p.returncode == 0) != (expect is None) or errors != ([] if expect is None else [expect]):
            raise RuntimeError((name, expect, errors, p.stderr[:450]))
        print("prepared" if enabled else "default", name, "OK", expect or "compiled")
