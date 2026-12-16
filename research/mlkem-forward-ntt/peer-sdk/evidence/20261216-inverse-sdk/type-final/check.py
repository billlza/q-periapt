"""Compile as a consumer of each of the two release-mode library artifacts."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile

cases = [
    ("compact", 'let mut peer = rt.prepare_peer(&pk)?; let _ = peer.precompute_x25519_with(q_periapt_sdk::X25519Precomputation::Compact)?; let _ = peer.encapsulate(b"ctx")?;', ["E0433", "E0599"], None),
    ("wrong_mode", 'let mut peer = rt.prepare_peer(&pk)?; let _ = peer.precompute_x25519_with(true)?;', "E0599", "E0308"),
    ("shared_mutation", 'let mut peer = rt.prepare_peer(&pk)?; let view = &peer; let _ = peer.precompute_x25519()?; let _ = view.encapsulate(b"ctx")?;', "E0599", "E0502"),
    ("immutable", 'let peer = rt.prepare_peer(&pk)?; let _ = peer.precompute_x25519()?;', "E0599", "E0596"),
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
        expected = expect if isinstance(expect, list) else ([] if expect is None else [expect])
        if (p.returncode == 0) != (expect is None) or sorted(errors) != sorted(expected):
            raise RuntimeError((name, expect, errors, p.stderr[:450]))
        print("prepared" if enabled else "default", name, "OK", expect or "compiled")

doc = (Path(__file__).resolve().parent / "README-sdk.md").read_text()
samples = doc.split("## Optional prepared peers")[1].split("```rust")[1:]
if len(samples) != 2:
    raise ValueError("expected two consumer examples")
for i, sample in enumerate(samples):
    code = sample.split("```")[0].replace("fn send_", "pub fn send_")
    with tempfile.TemporaryDirectory() as tmp:
        cmd[-2] = str(Path(tmp) / "client.rmeta")
        subprocess.run(cmd + ["-D", "warnings"], input=code, capture_output=True, text=True, check=True)
    print("prepared", "README example", i + 1, "OK compiled")
