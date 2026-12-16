"""Encode the pinned public encapsulation cases and distinct deterministic timing inputs."""
import hashlib
import json
from pathlib import Path


def inputs(root, seed):
    records = bytearray()
    for level in (512, 768, 1024):
        path = root / f"crates/q-periapt-backends/vectors/acvp-ml-kem-{level}.json"
        cases = json.loads(path.read_bytes())["encap"]
        if len(cases) != 25:
            raise ValueError("unexpected encapsulation vector count")
        for example in cases:
            for field in ("ek", "m", "c", "k"):
                records.extend(bytes.fromhex(example[field]))
        records.extend(hashlib.shake_256(f"qp-public-{level}-{seed}".encode()).digest(32 * 256 * 32))
    return bytes(records)
