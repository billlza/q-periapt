"""Compile the pinned Linux measurement source with frame pointers for a separate caller diagnostic."""
import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import sys

import linux_cpu_samples
import local_call_paths


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def produce(source, work, out, expected_inventory):
    manifest = source / "SOURCES.json"
    local_call_paths.require(digest(manifest) == expected_inventory, "different complete package corpus")
    inputs = json.loads(manifest.read_bytes())
    for filename, expected in inputs["files"].items():
        local_call_paths.require(digest(source / filename) == expected, "different registered source " + filename)
    observer = source / "candidate/observer"
    traces = {path.relative_to(source).as_posix(): digest(path) for path in linux_cpu_samples.instrument(observer)}
    programs = source / "research/continuity-persistence-030/service/maintenance"
    original = programs / "linux_service.py"
    before = 'RUSTFLAGS="-Dwarnings --cfg qperiapt_performance_evidence"'
    after = 'RUSTFLAGS="-Dwarnings --cfg qperiapt_performance_evidence -Cforce-frame-pointers=yes"'
    text = original.read_text()
    local_call_paths.require(text.count(before) == 1, "different original compiler flags")
    adapter = programs / "frame_pointer_diagnostic_build.py"
    with adapter.open("x") as stream:
        stream.write(text.replace(before, after))
    build = runpy.run_path(str(adapter))["build"]
    compiler = out / "compiler"
    compiler.mkdir()
    build(source, work, {"arms": {"candidate": inputs["arms"]["candidate"]}}, compiler)
    exe = compiler / "qual-candidate/concurrent_service"
    captured = out / "windows"
    captured.mkdir()
    local_call_paths.write(out / "BUILD.json", {"source": inputs["arms"]["candidate"]["source_revision"],
        "inventory": expected_inventory, "original_builder": digest(original), "diagnostic_builder": digest(adapter),
        "registered_observer_files": traces, "flags": after, "binary": digest(exe),
        "compiler": subprocess.check_output(["rustc", "-vV"], text=True).strip()})
    local_call_paths.capture(compiler, work, captured, digest(exe))


if __name__ == "__main__":
    command = argparse.ArgumentParser(description=__doc__)
    for argument in ("source", "work", "out"):
        command.add_argument(argument, type=Path)
    command.add_argument("inventory")
    options = command.parse_args()
    produce(options.source.resolve(), options.work.resolve(), options.out.resolve(), options.inventory)
