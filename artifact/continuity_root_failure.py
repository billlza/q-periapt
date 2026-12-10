"""Retain bounded public observations from an incomplete root fixture.

This is failure evidence, not a replayable qualification result. Private root
state, journals, approval inputs and arbitrary files are never selected.
"""
from contextlib import contextmanager
from pathlib import Path
import re

import continuity_c_root_traffic as traffic
from evidence_io import read_regular_snapshot
import rust_sdk_profile as sdk

MAX_LOG_BYTES = 1024 * 1024
MAX_TOTAL_BYTES = 16 * 1024 * 1024


def selected_files(stages):
    sdk.require(0 < len(stages) <= 32 and len(set(stages)) == len(stages)
                and all(re.fullmatch(r"[a-z][a-z0-9-]{0,63}", stage) for stage in stages),
                "invalid root diagnostic stages")
    files = {}
    modes = (*stages, *("traffic-" + stage for stage in traffic.SENDERS),
             "traffic-receive-cut", "traffic-receive-recover")
    for mode in modes:
        for prefix in ("process-", "stack-", "stack-default-", "cut-"):
            files["public/" + prefix + mode] = 8
    files["public/client-language"] = 6
    for stage in (*traffic.STAGES, "reply-next", "reply-cut", "reply-recover"):
        files["public/traffic/peer-process-" + stage] = 8
    for name in ("cut-sender", "cut-receiver"):
        files["public/traffic/" + name] = 8
    # Small process/stack observations take priority over potentially large logs.
    for stage in stages:
        for stream in ("stdout", "stderr"):
            files[f"{stage}.{stream}"] = MAX_LOG_BYTES
    for prefix, modes in (("sender-", traffic.SENDERS), ("peer-", traffic.STAGES),
                          ("root-receive-", ("cut", "recover")),
                          ("peer-reply-", ("next", "cut", "recover"))):
        for mode in modes:
            for stream in ("stdout", "stderr"):
                files[f"traffic/{prefix}{mode}.{stream}"] = MAX_LOG_BYTES
    return files


def retain(directory: Path, destination: Path, *, stages, scope: str) -> dict:
    def single_link(metadata):
        sdk.require(metadata.st_nlink == 1, "root diagnostic has another hard link")

    selected = selected_files(stages)
    destination.mkdir(mode=0o700, parents=True, exist_ok=False)
    result = {"schema_version": 1, "kind": "qperiapt.root_failure_diagnostics",
              "completed": False, "release_claim_eligible": False,
              "root_cause_confirmed": False, "scope": scope,
              "files": {}, "missing": [], "unavailable": {}}
    total = 0
    for name, maximum in selected.items():
        # Validate at the filesystem boundary, independently of the generator.
        if not re.fullmatch(r"(?:public/(?:traffic/)?|traffic/)?[a-z][a-z0-9-]*(?:\.(?:stdout|stderr))?", name):
            raise ValueError("invalid root diagnostic path")
        source = directory / name
        target = destination / name
        if not source.resolve().is_relative_to(directory.resolve()):
            result["unavailable"][name] = "outside_runtime"
            continue
        if not target.resolve().is_relative_to(destination.resolve()):
            raise ValueError("root diagnostic output escapes destination")
        try:
            source.lstat()
            original = read_regular_snapshot(source, maximum=maximum,
                label="root failure diagnostic", validate_metadata=single_link)
        except FileNotFoundError:
            result["missing"].append(name)
            continue
        except (OSError, ValueError) as error:
            result["unavailable"][name] = type(error).__name__
            continue
        if total + original.size > MAX_TOTAL_BYTES:
            result["unavailable"][name] = "total_byte_bound"
            continue
        target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        with target.open("xb") as stream:
            stream.write(original.data)
        sdk.require(sdk.snapshot(target, maximum=maximum).sha256 == original.sha256,
                    "root failure diagnostic copy differs")
        result["files"][name] = {"sha256": original.sha256, "bytes": original.size}
        total += original.size
    result["retained_bytes"] = total
    sdk.write_json(destination / "FAILURE_DIAGNOSTICS.json", result)
    return result


@contextmanager
def preserve(directory: Path, destination: Path, *, stages, scope: str):
    """Export before temporary cleanup and re-raise the original failure once."""
    try:
        yield
    except Exception as primary:
        try:
            retain(directory, destination, stages=stages, scope=scope)
        except Exception as secondary:
            primary.add_note("Root failure diagnostic export failed; secondary error is chained.")
            raise primary from secondary
        primary.add_note(f"Incomplete root observations retained at {destination}")
        raise
