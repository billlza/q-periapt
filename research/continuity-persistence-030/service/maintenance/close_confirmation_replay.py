"""Verify the host unlock regression and native Witness executions from the recorded bytes."""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import tempfile
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
DATA = HERE / "evidence/20261204-witness-close-confirmation"
PARENT = "36ee5051d385468b5f527f2008de6027de0d839e"
CONTROL = "e30340ed6edcd78f43b9e57e278ce1227af5ce44"
BASE = "189463d2eb15cb536f8760231a7c60b075f5da29"


def sibling(name):
    spec = importlib.util.spec_from_file_location(name, HERE / (name + ".py"))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


formal = sibling("formal_close_replay")
native = sibling("formal_close_coverage")
check, sha = formal.require, formal.sha


def verify(at, repo):
    index = json.loads((at / "INVENTORY.json").read_bytes())
    capsule = at / "confirmation.zip"
    check(sha(capsule.read_bytes()) == index["archive_sha256"], "package hash")
    with ZipFile(capsule) as z:
        names = z.namelist()
        check(len(names) == len(set(names)) and set(names) == set(index["members"]), "package members")
        for name, digest in index["members"].items():
            check(sha(z.read(name)) == digest, name)
        def read(name):
            return json.loads(z.read(name))
        source = read("CANDIDATE.json")
        trial, design = read("TRIALS.json"), read("DESIGN.json")
        checks = {r["name"]: r for r in read("SOURCE_CHECKS.json")}
        commit = source["commit"]
        check(commit == index["source"] and source["parent"] == design["implementation_parent"] == PARENT
              and source["control"] == design["source"] == CONTROL, "source lineage")
        check(trial["source"] == source and trial["definition"] == sha(z.read("DESIGN.json"))
              and source["design"] == trial["definition"] and len(source["files"]) == 4, "registered comparison")
        check(set(checks) == {"host-format", "app-format", "host-clippy", "app-clippy", "host-library",
                              "ordered-lock", "reference-witness", "host-doctests", "formal-build"}, "source checks")
        for key, result in checks.items():
            check(result["exit"] == 0 and sha(z.read("checks/" + key + ".log")) == result["sha256"], "check " + key)
        for key, count in (("ordered-lock", 7), ("host-library", 91), ("reference-witness", 15)):
            records = native.TOTAL.findall(z.read("checks/" + key + ".log").decode())
            check(records[-1][0:5] == ("ok", str(count), "0", "0", "0") and checks[key]["passed"] == count, key)
        name = "filesystem::ordered_close::tests::a_deferred_database_shutdown_withholds_the_reply"
        old = read("CONTROL_REGRESSIONS.json")
        check({r["name"] for r in old["tests"]} == {"lock", "capability"}, "old regressions")
        for row in old["tests"]:
            text = z.read("before-" + row["name"] + ".log")
            required = b"returned a reply before the original host database finished closing" if row["name"] == "lock" else b"compiled successfully"
            check(row["source"] == PARENT and row["exit"] == 101 and sha(text) == row["sha256"]
                  and b"test result: FAILED. 0 passed; 1 failed;" in text and required in text, "old condition " + row["name"])
        check(name + " ... ok" in z.read("checks/ordered-lock.log").decode()
              and re.search(rb"with_ordered_private_database.* - compile fail \.\.\. ok", z.read("checks/host-doctests.log")),
              "corrected observed and type-checked conditions")
        original_api, fixed_api = read("BEFORE.json"), read("AFTER.json")
        check(original_api["source"] == PARENT and original_api["exit"] == 101 and fixed_api["exit"] == 0
              and original_api["command"] == fixed_api["command"] and sha(z.read("before.log")) == original_api["original_log_sha256"]
              and sha(z.read("after.log")) == fixed_api["original_log_sha256"], "initial public API reproduction")
        check(sha(z.read("candidate.bundle")) == source["bundle_sha256"], "product bundle")
        for path, digest in source["files"].items():
            check(sha(z.read("product/" + path)) == digest, "selected product input " + path)
        patch = z.read("original-regressions.patch").decode()
        added = "\n".join(line[1:] for line in patch.splitlines() if line.startswith("+") and not line.startswith("+++ ")) + "\n"
        test_path = "crates/q-periapt-host-store/src/filesystem/ordered_close/tests.rs"
        def fixture(text):
            return text.split("fn a_deferred_database_shutdown_withholds_the_reply()", 1)[1].split("\n}\n", 1)[0].encode()
        check(sha(fixture(added)) == old["fixture_sha256"] == sha(fixture(z.read("product/" + test_path).decode())),
              "same ordinary outstanding transaction and file-lock assertions")
        if repo:
            def git(*args):
                return subprocess.check_output(["git", *map(str, args)], cwd=repo)
            check(git("rev-parse", commit + "^", commit + "^{tree}").decode().splitlines() == [PARENT, source["tree"]], "Git parent and tree")
            for path, digest in source["files"].items():
                check(sha(git("show", commit + ":" + path)) == digest, "Git input " + path)
            with tempfile.TemporaryDirectory() as temp:
                bundle = Path(temp) / "product.bundle"
                bundle.write_bytes(z.read("candidate.bundle"))
                subprocess.run(["git", "bundle", "verify", str(bundle)], cwd=repo, capture_output=True, check=True)
                refs = git("bundle", "list-heads", bundle).decode().splitlines()
                check(len(refs) == 1 and refs[0].split() == [commit, "refs/heads/" + design["branch"]], "portable Git history")
        arms = design["order"]
        check(arms == [r["arm"] for r in trial["runs"]] == ["control-A", "candidate-A", "candidate-B", "control-B"], "order")
        elapsed = {}
        parties = None
        for row in trial["runs"]:
            arm = row["arm"]
            candidate = arm.startswith("candidate")
            witness = source["binary" if candidate else "control_binary"]
            values, _, _, binaries = formal.native_run(z, arm, witness)
            check(row["source"] == (commit if candidate else CONTROL) and row["exit"] == 0
                  and row["durations"] == values and all("AC Power" in t for t in row["power"]), arm)
            for field, file in (("raw_sha256", "RESULT.json"), ("clocks_sha256", "clocks.jsonl"), ("children_sha256", "children.jsonl")):
                check(sha(z.read(arm + "/" + file)) == row[field], "raw data " + arm)
            clients = {k: v for k, v in binaries.items() if k != "required-witness"}
            if parties is None:
                parties = clients
            check(clients == parties and len(clients) == 4, "common native parties")
            elapsed[arm] = values
        mac, = read("mac/RESULTS.json")
        check(mac["name"] == "reference" and mac["source"] == commit and mac["tree"] == source["tree"]
              and mac["exit"] == 0 and mac["sha256"] == sha(z.read("mac/reference.log")), "native Mac package")
        groups = native.RUNNING.split(z.read("mac/reference.log").decode())[1:]
        check(len(groups) == 3 * len(mac["executables"]) == 39, "Mac executable inventory")
        ref_count = 0
        for exe, (target, file, body) in zip(mac["executables"], zip(groups[::3], groups[1::3], groups[2::3], strict=True), strict=True):
            listing = z.read("mac/" + exe["listing"])
            check(sha(listing) == exe["list_sha256"] and target == exe["name"] and Path(file).name == exe["file"], "Mac registration")
            count = native.census(body, listing)
            check(count == exe["passed"], "Mac case count")
            ref_count += count
        check(ref_count == mac["passed"] == 183, "Mac reference application")
        linux = read("linux/RESULT.json")
        report = read("linux/EXTRA_LINUX.json")
        check(linux["source"] == report["source"] == commit and linux["tree"] == report["tree"] == source["tree"]
              and linux["guest_after"] == "Stopped" and sha(z.read("linux/EXTRA_LINUX.json")) == linux["record_sha256"],
              "native Linux source and transcript")
        linux_counts = {}
        for row in report["packages"]:
            text = z.read("linux/" + row["role"] + ".log")
            check(row["exit"] == 0 and sha(text) == row["log_sha256"], "native Linux package")
            entries = native.RUNNING.split(text.decode())[1:]
            check(len(entries) == len(row["executables"]) * 3, "Linux targets")
            total = 0
            for exe, (target, path, body) in zip(row["executables"], zip(entries[::3], entries[1::3], entries[2::3], strict=True), strict=True):
                listing = z.read("linux/" + exe["listing"])
                check(exe["target"] == target and Path(path).name == exe["name"] and sha(listing) == exe["list_sha256"], "Linux registration")
                count = native.census(body, listing)
                check(count == exe["passed"], "Linux case count")
                total += count
            linux_counts[row["role"]] = total
        check(linux_counts == linux["packages"] == {"host": 73, "reference": 183}, "native Linux census")
    replacement = formal.replacement_runs(at, commit, source["binary"])
    ratios = {p: {name: elapsed["candidate-" + p][name] / elapsed["control-" + p][name] for name in formal.INTERVALS} for p in ["A", "B"]}
    return {"source": commit, "tree": source["tree"], "control": CONTROL, "parent": PARENT,
            "original_conditions": ["deferred host close", "write-capable request callback"], "native_linux": linux_counts,
            "native_macos": {"host": 91, "reference": ref_count, "witness_subset": 15}, "native_intervals_seconds": elapsed,
            "paired_candidate_control_ratios": ratios, "replacements": replacement}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=DATA)
    parser.add_argument("--product-repo", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.data, args.product_repo), sort_keys=True, indent=2))
