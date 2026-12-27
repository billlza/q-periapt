#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Bind the opt-in Linux operators to their non-instrumented research builds.

Compare the linked bytes with relocations resolved at the same addresses.
This checks code identity for these functions only, not timing independence.
No generated image is executed.
"""
import argparse
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import tempfile

HERE = Path(__file__).resolve().parent
SIMD = HERE.parent
ROOT = SIMD.parents[2]
PROD = ROOT / "crates/q-periapt-mlkem-native-sys/src/chained"
FLAGS = ["-O3", "-fPIC", "-ffunction-sections", "-fdata-sections", "-fvisibility=hidden"]
BW = ["-std=c99", "-march=x86-64", "-mno-avx", "-mno-avx2", "-mavx512bw"]
UNITS = {
    "arithmetic.c": (SIMD / "arithmetic.c", BW, ["forward_ntt", "inverse", "cache", "dot"]),
    "codec.c": (HERE / "codec.c", BW, ["encode12", "decode12"]),
    "registers.S": (ROOT / "research/mlkem-backend-comparison/keccak_registers.S",
                    [], ["register_x1", "register_x4"]),
    "sampler.c": (HERE / "public_sampler.c",
                  BW + ["-mavx512vbmi", "-mavx512vbmi2", "-mbmi2", "-mpopcnt"], ["sample_public"]),
}


def run(tool, *args):
    return subprocess.check_output(["/usr/bin/" + tool, *args], text=True,
                                   env={**os.environ, "LC_ALL": "C"})


def digest(data):
    return hashlib.sha256(data).hexdigest()


def require(condition, message):
    if not condition:
        raise ValueError(message)


def reference_inputs(tmp):
    spec = importlib.util.spec_from_file_location("layout", SIMD / "layout.py")
    layout = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(layout)
    header = tmp / "layout.h"
    header.write_text(layout.generate(32, chained=True))
    # Internal linkage removes the test oracle, batch wrapper and their extra
    # constants without modifying the arithmetic or sharing production headers.
    (tmp / "operators.h").write_text(
        "#include <stdint.h>\n"
        "static inline int verify_twiddles(void);\n"
        "static inline int forward_ntt_batch(int16_t out[256], const int16_t in[256], unsigned count);\n"
    )
    return digest(header.read_bytes())


def linked(tmp, obj, symbols):
    # Root each entry explicitly, including both hand-written permutations.
    # The same non-PIE link resolves RIP-relative constants and internal calls.
    image = tmp / "linked"
    run("ld", "-nostdlib", "--gc-sections", "--build-id=none", "--fatal-warnings",
        "-e", symbols[0], *("-u" + s for s in symbols), obj, "-o", image)
    data = image.read_bytes()
    sections = {}
    for line in run("objdump", "-hw", image).splitlines():
        fields = line.split()
        if not fields or not fields[0].isdigit() or "ALLOC," not in fields:
            continue
        name = fields[1]
        if name in (".eh_frame", ".note.gnu.property"):
            continue
        require(name in (".text", ".rodata") and name not in sections, f"unexpected section {name}")
        size, addr, offset = (int(fields[i], 16) for i in (2, 3, 5))
        require(0 < size <= len(data) - offset and "READONLY," in fields, name)
        sections[name] = (addr, data[offset:offset+size])
    base, text = sections[".text"]
    entries = {}
    for line in run("nm", "-S", "-P", "--defined-only", image).splitlines():
        fields = line.split()
        if fields[0] in symbols:
            name, kind, address, length = fields
            start, count = int(address, 16) - base, int(length, 16)
            require(name not in entries and kind == "T" and start >= 0 and
                    0 < count <= len(text) - start, name)
            entries[name] = (start, count)
    require(set(entries) == set(symbols), f"missing operators {set(symbols) - set(entries)}")
    return sections, entries


def check(tmp, filename, archive):
    source, flags, suffixes = UNITS[filename]
    symbols = ["qpn_030_" + s for s in suffixes]
    reference = tmp / "reference.o"
    candidate = tmp / "candidate.o"
    defines = [f"-D{s if s == 'forward_ntt' else 'qpn_' + s}={name}"
               for s, name in zip(suffixes, symbols)]
    if filename == "arithmetic.c":
        defines += ["-DQPN_CHAINED", "-I", tmp, "-include", tmp / "operators.h"]
    run("cc", *FLAGS, *flags, *defines, "-c", source, "-o", reference)
    run("cc", *FLAGS, *flags, "-c", PROD / filename, "-o", candidate)
    sections, entries = linked(tmp, reference, symbols)
    for obj in (candidate, archive):
        if obj is not None:
            other, offsets = linked(tmp, obj, symbols)
            require(entries == offsets, f"{filename} entry points differ in {obj.name}")
            require(sections == other, f"{filename} linked code or constants differ in {obj.name}")
    text = sections[".text"][1]
    return {
        "flags": flags,
        "research_object_sha256": digest(reference.read_bytes()),
        "production_object_sha256": digest(candidate.read_bytes()),
        "sections": {s: {"address": addr, "bytes": len(blob), "sha256": digest(blob)}
                     for s, (addr, blob) in sections.items()},
        "functions": {s: {"offset": i, "bytes": n, "sha256": digest(text[i:i+n])}
                      for s, (i, n) in entries.items()},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archive", type=Path, help="also require a matching Cargo release archive")
    archive = parser.parse_args().archive
    with tempfile.TemporaryDirectory() as directory:
        tmp = Path(directory)
        archive_hash = digest(archive.read_bytes()) if archive is not None else None
        report = {
            "scope": "isolated relocations resolved by GNU ld, no timing claim",
            "compiler": run("cc", "--version").splitlines()[0],
            "linker": run("ld", "--version").splitlines()[0],
            "common_flags": FLAGS,
            "archive_sha256": archive_hash,
            "generated_layout_sha256": reference_inputs(tmp),
            "units": {name: check(tmp, name, archive) for name in UNITS},
        }
        if archive is not None:
            require(digest(archive.read_bytes()) == archive_hash, "archive changed during comparison")
        print(json.dumps(report, sort_keys=True))


if __name__ == "__main__":
    main()
