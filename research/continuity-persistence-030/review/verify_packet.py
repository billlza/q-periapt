"""Check an extracted Q-Periapt review packet using only the Python standard library."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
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


def linux_native_packages(root, directory, source, read):
    comparison = read(directory / "NATIVE_LINUX_PAIR.json")
    loader = read(directory / "NATIVE_GLIBC_READBACK.json")
    installed = read(directory / "SELECTED_NATIVE_INSTALLED.json")
    require(comparison["source"] == loader["source"] == installed["source"] == source
            and comparison["hamilton_job"] == installed["job"], "different Linux native source or installation")
    members = {}
    for producer, metadata in comparison["archives"].items():
        label = directory / "packages" / (producer + ".zip")
        require(checksum(root / label) == metadata["archive_sha256"] == loader["original_archives"][producer],
                f"different original native distribution from {producer}")
        with ZipFile(root / label) as archive:
            names = archive.namelist()
            require(len(set(names)) == len(names) == metadata["members"], "repeated or missing native members")
            members[producer] = {name: hashlib.sha256(archive.read(name)).hexdigest() for name in names}
        libraries = [digest for name, digest in members[producer].items() if name.endswith(".so")]
        require(libraries == [metadata["elf_sha256"]] == [loader["elf"][producer]], "different shared library")
    github, campus = members["github"], members["hamilton"]
    require(github.keys() == campus.keys(), "different native archive layout")
    differences = sorted(name for name in github if github[name] != campus[name])
    identical = len(github) - len(differences)
    require(differences == comparison["different_members"] and identical == comparison["identical_members"] == 353,
            "different native distribution comparison")
    require(loader["host"] == "glibc 2.28" and loader["outcomes"]["github"]["exit"] != 0
            and loader["outcomes"]["github"]["highest_version_in_entire_elf"] == "GLIBC_2.38"
            and loader["outcomes"]["hamilton"]["exit"] == 0
            and checksum(root / directory / "packages/probe.c") == loader["source_probe_sha256"]
            and installed["native_distribution"]["sha256"] == loader["original_archives"]["hamilton"],
            "different campus loader or C probe evidence")
    return identical


def original_sync_traces(root, files, directory, program, read):
    parser = runpy.run_path(str(root / program))["parsed"]
    original = read(directory / "RESULT.json")
    validated = 0
    for label, case in original["cases"].items():
        folder = directory / label
        archive = folder / "original-traces.zip"
        require(archive.as_posix() in files and checksum(root / archive) == case["original_archive_sha256"],
                "different original system call capture")
        with ZipFile(root / archive) as z, tempfile.TemporaryDirectory() as tmp:
            entries = z.infolist()
            require(len(entries) == len(case["original_traces"]) and
                    {entry.filename for entry in entries} == set(case["original_traces"]), "different traced threads")
            paths = []
            for entry in entries:
                require(re.fullmatch(r"syscalls\.[0-9]+", entry.filename), "unexpected trace filename")
                raw = z.read(entry)
                require(hashlib.sha256(raw).hexdigest() == case["original_traces"][entry.filename],
                        "different original thread trace")
                path = Path(tmp) / entry.filename
                path.write_bytes(raw)
                paths.append(path)
            rows, digests = parser(paths, read(folder / "clock.json"), read(folder / "clock-offsets.json"))
        require(rows == read(folder / "intervals.json") and digests == case["original_traces"],
                "different normalized file-sync calls")
        validated += len(rows)
    return validated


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
    if source := inputs.get("sampled_cpu_source"):
        require(source in inputs["linux_sources"], "unregistered sampled release")
        directory = service / "evidence" / ("20261202-hamilton-samples-" + source[:8])
        provenance = read(directory / "PROVENANCE.json")
        require(provenance["source"] == source and provenance["registration"] == pins["cpu_sampling_registration"]
                and provenance["source_sha256"] == checksum(root / service / "linux_cpu_samples.py")
                and provenance["original_result_sha256"] == checksum(root / directory / "RESULT.json"),
                "different sampled binary or observer")
        samples = run(service / "cpu_sample_results.py", directory)
        require(samples == read(directory / "READBACK.json") and samples["effects"] == 384,
                "sampled functions or original application effects differ")
        results["sampled_service_effect_readbacks"] = samples["effects"]
        results["userspace_cycle_samples"] = samples["sample_count"]
    if source := inputs.get("prepared_point_source"):
        require(source == inputs.get("read_only_witness_source"), "wrong control for public point reuse")
        directory = service / "evidence" / ("20261202-hamilton-point-" + source[:8])
        provenance = read(directory / "PROVENANCE.json")
        design = read(service / "prepared-point-inputs.json")
        require(provenance["release_source"] == source == design["source"]
                and provenance["registration"] == pins["prepared_point_registration"]
                and provenance["inputs"] == checksum(root / service / "prepared-point-inputs.json")
                and provenance["engine_patch"] == design["patch"] == checksum(root / study / "service/prepared-public-point.patch"),
                "different public point treatment")
        point = run(service / "prepared_point_service.py", "review", directory)
        require(point == read(directory / "READBACK.json") and point["effects"] == 11520,
                "public point comparison differs")
        results["prepared_point_effect_readbacks"] = point["effects"]
    if source := inputs.get("linux_native_source"):
        require(source in inputs["linux_sources"], "unregistered native release")
        directory = service / "evidence/20261202-managed-dependencies" / source[:8]
        results["identical_linux_native_members"] = linux_native_packages(root, directory, source, read)
    if source := inputs.get("syscall_trace_source"):
        require(source == inputs.get("sampled_cpu_source"), "different labelled service source")
        directory = service / "evidence" / ("20261202-hamilton-file-sync-" + source[:8])
        original = service / "evidence" / ("20261202-hamilton-samples-" + source[:8])
        provenance = read(directory / "PROVENANCE.json")
        require(provenance["source"] == source and provenance["registration"] == pins["syscall_trace_registration"]
                and provenance["binary_sha256"] == read(original / "inputs.json")["candidate"]["binaries"]["concurrent_service"]
                and provenance["program_sha256"] == checksum(root / service / "linux_sync_windows.py")
                and provenance["original_result_sha256"] == checksum(root / directory / "RESULT.json"),
                "different sync trace executable or input")
        syncs = run(service / "linux_sync_windows.py", "review", directory)
        require(syncs == read(directory / "READBACK.json") and syncs["effects"] == 384,
                "different syscall windows or application receipts")
        results["sync_trace_effect_readbacks"] = syncs["effects"]
        if inputs.get("include_original_syscall_traces"):
            results["original_file_sync_calls"] = original_sync_traces(
                root, files, directory, service / "linux_sync_windows.py", read)
    if source := inputs.get("concurrent_signing_source"):
        require(source == inputs.get("prepared_point_source"), "different signing control")
        directory = service / "evidence" / ("20261202-hamilton-components-" + source[:8])
        history = read(directory / "PROVENANCE.json")
        spec = read(service / "signature-components-inputs.json")
        require(source == history["release_source"] == spec["source"] and history["registration"] == pins["signing_registration"]
                and history["inputs"] == checksum(root / service / "signature-components-inputs.json")
                and history["engine_patch"] == spec["patch"] == checksum(root / study / "service/concurrent-signature-components.patch"),
                "different signing treatment")
        rounds = {"first": directory}
        if inputs.get("repeat_concurrent_signing"):
            manifest = read(service / "signature-replication-inputs.json")
            repeat = service / "evidence" / ("20261202-hamilton-components-repeat-" + source[:8])
            repeated = read(repeat / "PROVENANCE.json")
            require(repeated["source"] == manifest["source"] == source and
                    repeated["registration"] == pins["signing_replication_registration"]
                    and repeated["replication_inputs_sha256"] == checksum(root / service / "signature-replication-inputs.json")
                    and repeated["original_job"] == history["job"] == manifest["previous_job"]
                    and manifest["previous_readback_sha256"] == checksum(root / directory / "READBACK.json")
                    and read(repeat / "PREMEASUREMENT.json") == manifest["premeasurement"] == read(directory / "PREMEASUREMENT.json"),
                    "different replication or previous measurement")
            for pair, expected in manifest["executables"].items():
                actual = read(repeat / pair / "inputs.json")
                require({arm: item["binaries"]["concurrent_service"] for arm, item in actual.items()} == expected,
                        "different replication binary")
            rounds["replication"] = repeat
        results["signing_effect_readbacks"] = 0
        results["signing_vs_020"] = {}
        for label, location in rounds.items():
            checked = run(service / "signature_components_service.py", "review", location)
            require(checked == read(location / "READBACK.json") and checked["effects"] == 11520,
                    "different signing observations")
            results["signing_effect_readbacks"] += checked["effects"]
            results["signing_vs_020"][label] = {
                row["profile"]: {k: row["gate"][k] for k in ("pooled_ratio", "blocks_meeting_target", "gate")}
                for row in checked["rows"] if row["comparison"] == "020-components"
            }
    if source := inputs.get("updated_maintenance_source"):
        require(source == pins["updated_maintenance_source"] and source not in inputs["release_sources"]
                and source not in inputs["linux_sources"], "repeated or unregistered maintenance comparison")
        mac = service / "evidence" / ("20261202-release-" + source[:8])
        linux = service / "evidence" / ("20261202-hamilton-" + source[:8])
        mac_report = run(service / "results.py", mac, "--suite", "release")
        require(mac_report == read(mac / "results.json") and mac_report["independently_reopened_effects"] == 3840,
                "different Mac release comparison")
        runpy.run_path(str(root / service / "replay_supplement.py"))["verify_release_recovery"](root / mac, source)
        campus = read(linux / "INDEPENDENT_READBACK.json")
        paired = read(linux / "inputs.json")
        require(campus["source"] == paired["candidate"]["source_revision"] == source
                and campus["inputs_sha256"] == checksum(root / linux / "inputs.json")
                and campus["source_inventory_sha256"] == checksum(root / linux / "SOURCES.json"),
                "different campus source or binaries")
        effect_count = 0
        for kind in ("offered", "throughput"):
            checked = run(service / "linux_service.py", linux, "--replay", kind, "--pin", campus["inputs_sha256"])
            require(checked == read(linux / (kind + ".json")), "different campus release comparison")
            effect_count += checked["effects"]
        require(effect_count == campus["effects"] == 3840, "incomplete campus application readbacks")
        results["updated_maintenance_effect_readbacks"] = mac_report["independently_reopened_effects"] + effect_count
    if source := inputs.get("local_caller_source"):
        require(source == inputs.get("sampled_cpu_source"), "different source under local sampling")
        results["local_caller_effect_readbacks"] = 0
        for name, registration in (("local-call-paths", "ordinary_caller_registration"),
                                   ("local-frame-paths", "frame_pointer_registration")):
            directory = service / "evidence" / ("20261203-hamilton-" + name + "-" + source[:8])
            history = read(directory / "PROVENANCE.json")
            require(history["source"] == source and history["registration"] == pins[registration]
                    and history["program_sha256"] == checksum(root / service / "local_call_paths.py")
                    and history["original_result_sha256"] == checksum(root / directory / "RESULT.json"),
                    "different caller observation or executable")
            checked = run(service / "local_call_paths.py", "review", directory)
            require(checked == read(directory / "READBACK.json") and checked["effects"] == 384
                    and checked["binary_sha256"] == history["binary_sha256"], "different diagnostic caller population")
            results["local_caller_effect_readbacks"] += checked["effects"]
    results["total_full_service_effect_readbacks"] = sum((count, results.get("read_only_witness_effect_readbacks", 0),
                                                         results.get("prepared_point_effect_readbacks", 0),
                                                         results.get("signing_effect_readbacks", 0),
                                                         results.get("updated_maintenance_effect_readbacks", 0),
                                                         results.get("request_roster_effect_readbacks", 0)))
    results["total_diagnostic_effect_readbacks"] = sum((results["diagnostic_effect_readbacks"],
                                                       results.get("cpu_diagnostic_effect_readbacks", 0),
                                                       results.get("sampled_service_effect_readbacks", 0),
                                                       results.get("sync_trace_effect_readbacks", 0),
                                                       results.get("local_caller_effect_readbacks", 0)))
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", nargs="?", type=Path, default=Path(__file__).resolve().parent)
    result = verify(parser.parse_args().directory.resolve(strict=True))
    print(json.dumps(result, indent=2, sort_keys=True))
