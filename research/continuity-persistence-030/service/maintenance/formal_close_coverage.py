"""Verify the native regression transcripts for the standalone Witness close candidate."""
import argparse
import hashlib
import json
from pathlib import Path
import re
from zipfile import ZipFile

HERE = Path(__file__).resolve().parent
DEFAULT = HERE / "evidence/20261204-formal-witness-close"
SOURCE = "36ee5051d385468b5f527f2008de6027de0d839e"
RUNNING = re.compile(r"^\s*Running (.+?) \(([^)]+)\)$\n", re.MULTILINE)
# A killed child may leave an unterminated libtest prefix immediately before the parent's result.
PASS = re.compile(r"(?:^| \.\.\. )test (\S+)(?: - should panic)? \.\.\. ok$", re.MULTILINE)
TOTAL = re.compile(r"^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; "
                   r"(\d+) measured; (\d+) filtered out;", re.MULTILINE)


def check(condition, message):
    if not condition:
        raise ValueError(message)


def sha(content):
    return hashlib.sha256(content).hexdigest()


def census(text, listing):
    registered = [s.removesuffix(": test") for s in listing.decode().splitlines() if s.endswith(": test")]
    seen = PASS.findall(text)
    reports = TOTAL.findall(text)
    check(len(set(registered)) == len(registered) and set(seen) == set(registered), "test names")
    check(reports and reports[-1] == ("ok", str(len(registered)), "0", "0", "0", "0"), "parent Cargo result")
    check(all(r[0] == "ok" and r[2] == "0" for r in reports), "nested Cargo result")
    return len(registered)


def verify(at):
    index = json.loads((at / "NATIVE_COVERAGE.json").read_bytes())
    archive = at / "native-coverage.zip"
    check(index["source"] == SOURCE and sha(archive.read_bytes()) == index["sha256"], "coverage archive")
    with ZipFile(archive) as z:
        names = z.namelist()
        check(len(names) == len(set(names)) and set(names) == set(index["members"]), "native evidence files")
        for name, digest in index["members"].items():
            check(sha(z.read(name)) == digest, name)
        read = lambda n: json.loads(z.read(n))
        mac = read("mac/RESULTS.json")
        linux = read("linux/EXTRA_LINUX.json")
        core = read("linux/FULL_ENGINE.json")
        signer = read("linux/GUEST_RESULT.json")
        check(all(r["source"] == SOURCE and r["tree"] == index["tree"] for r in [*mac, linux, core, signer]),
              "source or tree changed")
        result = {"macOS": {}, "Linux": {}}
        for os_name, label, rows in [("macOS", "mac", mac), ("Linux", "linux", linux["packages"])]:
            for row in rows:
                role = row["name"] if label == "mac" else row["role"]
                text = z.read(label + "/" + role + ".log")
                digest = row["sha256"] if label == "mac" else row["log_sha256"]
                check(row["exit"] == 0 and sha(text) == digest, "Cargo process " + role)
                groups = RUNNING.split(text.decode())[1:]
                binaries = row["executables"]
                check(len(groups) == 3 * len(binaries), "Cargo executable count")
                total = 0
                for exe, (target, path, body) in zip(binaries, zip(groups[::3], groups[1::3], groups[2::3]), strict=True):
                    name = exe["file"] if label == "mac" else exe["name"]
                    expected_target = exe["name"] if label == "mac" else exe["target"]
                    check(Path(path).name == name and target == expected_target, "test binary")
                    listing = z.read(label + "/" + exe["listing"])
                    check(sha(listing) == exe["list_sha256"], "test listing")
                    calculated = census(body, listing)
                    check(calculated == exe["passed"], "test binary census")
                    total += calculated
                check(total == row["passed"], "whole package test census")
                result[os_name][role] = total
        body = z.read("linux/full-engine.log")
        check(sha(body) == core["cargo_log_sha256"] and core["exit"] == 0, "Linux engine run")
        fields = RUNNING.split(body.decode())[1:]
        metadata = z.read("linux/compile.jsonl")
        check(sha(metadata) == signer["build_metadata_sha256"] and core["test_binary_sha256"] == signer["test_binary_sha256"]
              and signer["linux"]["system"] == "Linux" and signer["linux"]["machine"] == "aarch64", "Linux compiler and ELF")
        selected = [d["executable"] for d in map(json.loads, metadata.splitlines()) if d.get("executable")
                    and d["target"]["name"] == "q_periapt_continuity_identity_candidate" and d["profile"]["test"]]
        check(len(fields) == 3 and selected == [fields[1]], "Linux engine selection")
        count = census(fields[2], z.read("linux/engine.list"))
        check(count == core["registered"] == core["observed_pass_names"] == 1471 and not core["missing"]
              and not core["extra"], "Linux engine census")
        result["Linux"]["engine"] = count
        for item in signer["registered_linux_tests"]:
            raw = z.read("linux/" + item["log"])
            check(item["exit"] == 0 and sha(raw) == item["log_sha256"] and PASS.findall(raw.decode()) == [item["test"]]
                  and TOTAL.findall(raw.decode())[-1] == ("ok", "1", "0", "0", "0", str(count - 1)),
                  "Linux signing selection")
        check(len(signer["registered_linux_tests"]) == 2, "targeted Linux signing cases")
        host = read("mac/host-library.json")
        hostlog = z.read("mac/host-library.log")
        check(sha(hostlog) == host["sha256"] and host["exit"] == 0, "Mac host-store process")
        run = RUNNING.split(hostlog.decode())[1:]
        check(len(run) == 3, "Mac host-store executable")
        host_count = census(run[2], z.read("mac/host.list"))
        check(host_count == host["passed"] == 89, "Mac host-store registrations")
        host_binary = read("mac/HOST_BINARY.json")
        check(host_binary["candidate"] == SOURCE and Path(run[1]).name == host_binary["binary"]
              and host_binary["list_sha256"] == sha(z.read("mac/host.list")), "Mac host-store executable")
        result["macOS"]["host"] = host_count
        check(result["macOS"]["engine"] == 1471 and result["macOS"]["reference"] == 183, "Mac engine and reference suite")
        check(linux["openssl_version"].startswith("OpenSSL 3.5.9 ") and linux["openssl_source_sha256"] ==
              "603f5602e2eef00d77fbd429d34dcd5822bb301757a1bc9cdb24c670f1eb859a", "guest OpenSSL input")
        revision = read("linux/EXTRA_OPERATOR_REVISION.json")
        check(revision["product"] == SOURCE and sha(z.read("linux/extra-01.py")) == revision["original_sha256"]
              and sha(z.read("linux/extra-02.py")) == linux["actual_operator_sha256"] == revision["actual_sha256"],
              "native transcript operator")
        return {"source": SOURCE, "tree": index["tree"], "packages": result,
                "Linux_kernel": signer["linux"]["release"], "Linux_abi": signer["linux"]["machine"]}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--data", type=Path, default=DEFAULT)
    print(json.dumps(verify(parser.parse_args().data), sort_keys=True, indent=2))
