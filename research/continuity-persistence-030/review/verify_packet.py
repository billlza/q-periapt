"""Check an extracted Q-Periapt review packet using only the Python standard library."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZipFile


def require(condition, message):
    if not condition:
        raise ValueError(message)


def checksum(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def verified_files(root):
    root = root.resolve(strict=True)
    files = set()
    for line in (root / "SHA256SUMS").read_text(encoding="utf-8").splitlines():
        match = re.fullmatch(r"([0-9a-f]{64})  (.+)", line)
        require(match, "invalid checksum entry")
        expected, name = match.groups()
        relative = Path(name)
        require(not relative.is_absolute() and "\\" not in name and relative.as_posix() == name
                and ".." not in relative.parts and name not in files,
                "nonlocal or repeated checksum entry")
        path = root / relative
        require(path.is_file() and not path.is_symlink() and path.resolve().is_relative_to(root),
                f"missing or redirected packet member {name}")
        require(checksum(path) == expected, f"checksum differs for {name}")
        files.add(name)
    return files


def finite_bounds(root, files, recorded):
    directory = Path("paper/continuity/artifacts/concrete-bounds")
    contract = Path("research/continuity-identity-candidate/src/contract.rs")
    inputs = [directory / "concrete_bounds.py", directory / "check_bounds.py", contract]
    reports = ("profile_A.json", "profile_B.json", "profile_C.json", "results.json", "results.csv",
               "numerical-table.tex", "prefix-free-check.json", "checks.json")
    require(all(path.as_posix() in files for path in [*inputs, *(directory / name for name in reports)]),
            "incomplete numerical bound replay inputs")
    require(all(checksum(root / directory / name) == value for name, value in recorded.items()),
            "different published finite bound outputs")
    with tempfile.TemporaryDirectory() as scratch:
        scratch = Path(scratch)
        for path in inputs:
            target = scratch / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(root / path, target)
        exact = subprocess.check_output([sys.executable, "-B", str(scratch / inputs[0])], cwd=scratch)
        reference = json.loads(subprocess.check_output([sys.executable, "-B", str(scratch / inputs[1])], cwd=scratch))
        for name in reports:
            path = directory / name
            require((scratch / path).read_bytes().replace(b"\r\n", b"\n") == (root / path).read_bytes(),
                    f"regenerated finite bound output differs for {name}")
    rows = [json.loads(line) for line in exact.splitlines()]
    bits = {row["profile"]: [row["confidentiality_certified_bits"], row["integrity_certified_bits"]] for row in rows}
    require(len(rows) == 3 and bits == {"A": [58, 58], "B": [38, 38], "C": [18, 18]}
            and reference["status"] == "passed" and reference["symbolic_cross_length_pairs"] == 15,
            "finite bounds or native input-language checks differ")
    return bits


def verify(root):
    files = verified_files(root)
    require({"REVIEW_INPUTS.json", "RESULTS.json", "PLATFORM_RESULTS.json", "SOURCES.json"} <= files,
            "incomplete packet inventory")

    def read(name):
        require(Path(name).as_posix() in files, f"unlisted input {name}")
        return json.loads((root / name).read_bytes())

    def run(program, *arguments):
        require(Path(program).as_posix() in files, f"unlisted reader {program}")
        result = subprocess.run([sys.executable, "-B", str(program), *map(str, arguments)], cwd=root,
                                check=True, stdout=subprocess.PIPE)
        return json.loads(result.stdout)

    inputs = read("REVIEW_INPUTS.json")
    pins = read("SOURCES.json")
    for rev in (*inputs["release_sources"], *inputs["linux_sources"], inputs["tablet_source"], inputs["budget_source"]):
        require(re.fullmatch("[0-9a-f]{40}", rev) and rev in pins.values(), "unregistered source")
    study = Path("research/continuity-persistence-030")
    service = study / "service/maintenance"
    comparison = []
    if inputs["with_interaction"]:
        comparison.append("--with-interaction")
    if inputs["with_mixed_order"]:
        comparison.append("--with-mixed-order")
    for rev in inputs["release_sources"]:
        comparison.extend(("--release-source", rev))
    measured = run(service / "replay_supplement.py", *comparison)
    require(measured == read("RESULTS.json"), "service or recovery results differ")
    platform_args = ["--include-contended", "--include-maintenance-control", "--tablet-source",
                     inputs["tablet_source"], "--budget-source", inputs["budget_source"]]
    if inputs.get("include_overlap", False):
        platform_args.append("--include-overlap")
    for rev in inputs["linux_sources"]:
        platform_args.extend(("--linux-source", rev))
    platforms = run(service / "replay_platform_results.py", *platform_args)
    require(platforms == read("PLATFORM_RESULTS.json"), "platform replay differs")
    require(run(service / "witness_batch_model.py") == read("WITNESS_BATCH_MODEL.json"),
            "Witness completion model differs")
    require(run(service / "mixed_completion_model.py") ==
            read(service / "evidence/20261202-contended-recovery/MIXED_COMMANDS.json"),
            "file completion model differs")
    require(run(service / "overlap_model.py") == read(service / "evidence/20261202-overlap/COMMAND_OWNERSHIP.json"),
            "independent ordering model differs")

    paper = study / "review"
    record = paper / "evidence/manuscript-dbb958f9"
    reviewed = read(record / "READBACK.json")
    require(run(paper / "expanded_measurements.py", "paper/continuity/artifacts/experiment-completion")
            == reviewed["independent_counts"], "manuscript tables differ")
    replay_path = record / "MAIN_SECRECY_REPLAY.json"
    replay = read(replay_path)
    require(replay["completed"] and checksum(root / replay_path) == reviewed["main_secrecy_receipt_sha256"],
            "saved prover receipt differs")
    capture = "research/sdk-alpha1/evidence/20261104-multi-epoch-replay/CAPTURE.zip"
    require(capture in files, "missing original prover capture")
    with ZipFile(root / capture) as archive:
        original = archive.read("replay-01/01-baseline-replay.input.spthy")
        require(original == archive.read("replay-01/01-baseline-replay.proof.spthy")
                and hashlib.sha256(original).hexdigest() == replay["output_sha256"] == replay["certificate_input_sha256"]
                and json.loads(archive.read("replay-01/01-baseline-replay.terminal.json"))["results"] == replay["queries"],
                "saved proof and terminal record differ")
    count = (measured["matched_effects"] + sum(row["effects"] for row in platforms["maintenance_linux"].values())
             + sum(row["effects"] for row in platforms["grouped_advances"].values())
             + platforms["contended"]["effects"] + platforms["maintenance_control"]["effects"])
    if "overlapping_orders" in platforms:
        count += platforms["overlapping_orders"]["effects"]
    results = {"files_checked": len(files), "application_effect_readbacks": count,
               "diagnostic_effect_readbacks": measured["diagnostic_effects"], "shake_vectors": measured["shake_vectors"],
               "signed_tls_exchanges": sum(platforms["installed_tls_exchanges"].values()),
               "paper_tables_recomputed": True, "saved_tamarin_proof_steps": replay["main_result"]["steps"]}
    if inputs.get("finite_bound_arithmetic"):
        results["conditional_finite_bound_exponents"] = finite_bounds(root, files, reviewed["finite_bounds"])
    if source := inputs.get("cpu_role_source"):
        require(source in inputs["linux_sources"], "unregistered CPU diagnostic release source")
        diagnostic = service / "evidence" / ("20261202-hamilton-cpu-" + source[:8])
        receipt = read(diagnostic / "INDEPENDENT_READBACK.json")
        population = read(diagnostic / "inputs.json")
        original = service / "evidence" / ("20261202-hamilton-" + source[:8]) / "SOURCES.json"
        require(receipt["release_source"] == source == population["candidate"]["source_revision"]
                and receipt["registration"] == pins["cpu_clock_registration"]
                and receipt["original_source_inventory"] == checksum(root / original)
                and receipt["inputs_sha256"] == checksum(root / diagnostic / "inputs.json"),
                "incorrect CPU diagnostic source or executable identity")
        service_receipt = run(service / "linux_service.py", diagnostic, "--replay", "throughput",
                              "--pin", receipt["inputs_sha256"])
        clocks = run(service / "linux_cpu_diagnostic.py", "analyze", diagnostic)
        require(service_receipt == read(diagnostic / "throughput.json") and clocks == read(diagnostic / "CPU_READBACK.json")
                and service_receipt["effects"] == clocks["observed_application_effects"] == receipt["diagnostic_effects"] == 3072
                and sum(len(cells) for cells in clocks["blocks"].values()) == receipt["timed_cells"] == 32,
                "CPU samples differ from the 32 four-pair service windows")
        results["cpu_diagnostic_effect_readbacks"] = service_receipt["effects"]
    if source := inputs.get("read_only_witness_source"):
        require(source in inputs["linux_sources"], "unregistered Witness query release source")
        directory = service / "evidence" / ("20261202-hamilton-reads-" + source[:8])
        history = read(directory / "PROVENANCE.json")
        design = read(service / "ready-read-inputs.json")
        require(source == history["release_source"] == design["source"]
                and history["registration"] == pins["read_only_witness_registration"]
                and history["inputs"] == checksum(root / service / "ready-read-inputs.json")
                and history["engine_patch"] == design["patch"] == checksum(root / study / "service/ready-observations.patch"),
                "different registered read-only Witness inputs")
        observations = run(service / "read_observation_results.py", directory)
        require(observations == read(directory / "READBACK.json") and observations["effects"] == 11520,
                "read-only Witness results differ")
        results["read_only_witness_effect_readbacks"] = observations["effects"]
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", type=Path, default=Path(__file__).resolve().parent)
    result = verify(parser.parse_args().directory.resolve(strict=True))
    print(json.dumps(result, indent=2, sort_keys=True))
