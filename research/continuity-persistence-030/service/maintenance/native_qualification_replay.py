"""Verify native Mac and Linux execution against the test lists from the selected binaries."""
import argparse
import hashlib
import json
from pathlib import Path
import re
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
DATA = HERE / "evidence/20261204-native-qualification"
SOURCE = "e30340ed6edcd78f43b9e57e278ce1227af5ce44"
TREE = "aad5a07c31e2d9c67b672ffbc010bc9dc542d95b"
RUNNING = re.compile(r"^\s*Running (.+?) \(([^)]+)\)$\n", re.MULTILINE)
PASSED = re.compile(r"^test (\S+)(?: - should panic)? \.\.\. ok$", re.MULTILINE)
SUMMARY = re.compile(r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; "
                     r"(\d+) measured; (\d+) filtered out;", re.MULTILINE)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def tests(listing):
    names = [s.removesuffix(": test") for s in listing.decode().splitlines() if s.endswith(": test")]
    require(len(set(names)) == len(names), "duplicate test in executable registration")
    return set(names)


def census(output, registered):
    passed = PASSED.findall(output)
    require(len(passed) == len(set(passed)) and set(passed) == registered, "Cargo test registration vs run")
    require(SUMMARY.findall(output) == [("ok", str(len(registered)), "0", "0", "0", "0")],
            "unexpected Cargo result")
    return len(registered)


def verify(root):
    index = json.loads((root / "NATIVE.json").read_bytes())
    require(index["source"] == SOURCE and index["tree"] == TREE, "wrong product")
    raw = root / "observations.zip"
    require(sha(raw.read_bytes()) == index["archive_sha256"], "native archive identity")
    with ZipFile(raw) as archive:
        paths = archive.namelist()
        require(len(paths) == len(set(paths)) and set(paths) == set(index["members"]), "native archive files")
        for n, h in index["members"].items():
            require(sha(archive.read(n)) == h, n)
        read = lambda n: json.loads(archive.read(n))
        registrations = read("mac/lists.json")
        selected = read("mac/engine-selection.json")
        application = read("mac/application.json")
        require(len(selected) == 2 and all(x["source"] == SOURCE for x in selected), "Mac selection")
        require(application["source"] == SOURCE and application["tree"] == TREE and application["exit"] == 0,
                "reference application revision")
        mac = {}
        for role, label, pin in [("engine", "engine.log", selected[0]["log_sha256"]),
                                 ("application", "application.log", application["sha256"])]:
            log = archive.read("mac/" + label)
            require(sha(log) == pin, "Mac Cargo transcript")
            split = RUNNING.split(log.decode())[1:]
            rows = registrations[role]
            require(len(split) == 3 * len(rows), "Mac Cargo executable inventory")
            total = 0
            for row, (name, exe, outcome) in zip(rows, zip(split[::3], split[1::3], split[2::3]), strict=True):
                require(row["label"] == name and Path(exe).name == row["binary"], "Mac test executable")
                listing = archive.read("mac/" + row["list"])
                require(sha(listing) == row["list_sha256"], "Mac executable listing")
                observed = census(outcome, tests(listing))
                require(observed == row["tests"], "Mac registered tests")
                total += observed
            mac[role] = {"test_binaries": len(rows), "passed": total}
        require(mac == {"engine": {"test_binaries": 1, "passed": 1471},
                        "application": {"test_binaries": 13, "passed": 183}}, "Mac test totals")

        scoped = read("linux/targeted.json")
        complete = read("linux/full.json")
        inputs = read("linux/build-inputs.json")
        require(scoped["source"] == complete["source"] == inputs["source"]["source"] == SOURCE
                and scoped["tree"] == complete["tree"] == inputs["source"]["tree"] == TREE, "Linux source")
        require(scoped["linux"]["system"] == "Linux" and scoped["linux"]["machine"] == "aarch64"
                and scoped["executable_kind"] == "ELF64 AArch64", "Linux platform")
        require(complete["rustc"] == scoped["rustc"] and "host: aarch64-unknown-linux-gnu" in scoped["rustc"]
                and inputs["toolchain"]["compiler_commit"] in scoped["rustc"], "Linux compiler")
        require(scoped["test_binary_sha256"] == complete["test_binary_sha256"]
                and scoped["source_archive_sha256"] == inputs["source"]["archive_sha256"], "Linux binary or inputs")
        metadata = archive.read("linux/compile.jsonl")
        require(sha(metadata) == scoped["build_metadata_sha256"]
                and sha(archive.read("linux/compile.stderr")) == scoped["build_diagnostic_sha256"], "Linux build")
        built = [j["executable"] for j in map(json.loads, metadata.splitlines()) if j.get("executable")
                 and j["target"]["name"] == "q_periapt_continuity_identity_candidate" and j["profile"]["test"]]
        require(len(built) == 1, "Linux test binary selection")
        require(sha(archive.read("linux/full.log")) == complete["cargo_log_sha256"] and complete["exit"] == 0,
                "Linux full process status")
        registered = tests(archive.read("linux/engine.list"))
        full = RUNNING.split(archive.read("linux/full.log").decode())[1:]
        require(len(full) == 3 and full[1] == built[0], "Linux full executable")
        n = census(full[2], registered)
        require(n == scoped["eligible_engine_tests"] == complete["registered"] == 1471, "Linux registered totals")
        named = []
        for row in scoped["registered_linux_tests"]:
            log = archive.read("linux/" + row["log"])
            require(row["exit"] == 0 and row["test"] in registered and sha(log) == row["log_sha256"], "selected case")
            parts = RUNNING.split(log.decode())[1:]
            require(len(parts) == 3 and parts[1] == built[0] and PASSED.findall(parts[2]) == [row["test"]]
                    and SUMMARY.findall(parts[2]) == [("ok", "1", "0", "0", "0", str(n - 1))], "exact Linux test")
            named.append(row["test"])
        require(len(set(named)) == 2, "Linux case count")
        return {"source": SOURCE, "tree": TREE, "mac": mac, "linux": {"passed": n, "platform": "aarch64",
                "kernel": scoped["linux"]["release"], "targeted": named, "test_binary_sha256": complete["test_binary_sha256"]}}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=DATA)
    print(json.dumps(verify(parser.parse_args().data), sort_keys=True, indent=2))
