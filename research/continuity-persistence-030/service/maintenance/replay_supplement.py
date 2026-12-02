"""Replay the matched service windows, diagnostic traces and primitive outputs."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy


HERE = Path(__file__).resolve().parent
EVIDENCE = HERE / "evidence"


def read(path):
    return json.loads(path.read_bytes())


def verify_vectors():
    directory = EVIDENCE / "20261202-permutation/primitives"
    receipt = read(directory / "RESULTS.json")
    source = (directory / "vectors.stdout").read_bytes()
    if hashlib.sha256(source).hexdigest() != receipt["vector_output_sha256"]:
        raise ValueError("recorded SHAKE output differs")
    if hashlib.sha256((directory / "native-tests.stdout").read_bytes()).hexdigest() != receipt["native_log_sha256"]:
        raise ValueError("recorded backend test output differs")
    sizes = (0, 1, 135, 136, 137, 167, 168, 169, 272, 336, 4096)
    lengths = (0, 1, 32, 64, 135, 136, 137, 168, 169, 500)
    observed = []
    for size in sizes:
        message = bytes((i * 17 + 3) % 251 for i in range(size))
        for width, constructor in ((128, hashlib.shake_128), (256, hashlib.shake_256)):
            for length in lengths:
                observed.append(f"{width},{size},{length},{constructor(message).hexdigest(length)}")
    if source.decode("ascii").splitlines() != observed or len(observed) != receipt["shake_vectors"]:
        raise ValueError("independent SHAKE calculation differs")
    return len(observed)


def replay(with_interaction=False):
    summarize = runpy.run_path(str(HERE / "results.py"))["summarize"]
    metrics = {}
    suites = [("permutation", "permutation"), ("database", "direct"), ("release", "release")]
    if with_interaction:
        suites.append(("interaction", "interaction"))
    for suite, suffix in suites:
        directory = EVIDENCE / ("20261202-" + suffix)
        value = summarize(directory, suite=suite)
        if value != read(directory / "results.json"):
            raise ValueError(f"original receiver evidence or measurements differ in {suite}")
        metrics[suite] = value
    directory = EVIDENCE / "20261202-diagnostic"
    diagnostics = runpy.run_path(str(HERE / "trace_readback.py"))["review"](directory)
    if diagnostics != read(directory / "READBACK.json"):
        raise ValueError("diagnostic phase accounting differs")
    return {
        "matched_effects": sum(v["independently_reopened_effects"] for v in metrics.values()),
        "diagnostic_effects": diagnostics["verified_effects"],
        "shake_vectors": verify_vectors(),
        "service_comparisons": metrics,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--with-interaction", action="store_true")
    print(json.dumps(replay(parser.parse_args().with_interaction), indent=2, sort_keys=True))
