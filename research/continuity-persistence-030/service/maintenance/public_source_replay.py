"""Reconstruct the Witness study from the public 0.2.1 Git tag and its recorded archive."""
import argparse
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from zipfile import ZipFile


ARCHIVE = "Q-Periapt_0.3.0_Witness_Close_83fea9ef_Verification.zip"
ARCHIVE_SHA = "85e8bd93ea2bbdf23c45c3295fd96f43488aaa0b91693e1263dd9b5d366486ce"
ORIGIN = "https://github.com/billlza/q-periapt.git"
TAG = "refs/tags/v0.2.1"
PUBLIC_OBJECTS = (
    "7d4802ba1931fd4c2515d4cb40e9a5bcc839d889",  # annotated tag
    "77b2b6b62b1c6ee9657cc30ad4ab739643b0ea93",  # release evidence
    "189463d2eb15cb536f8760231a7c60b075f5da29",  # qualified product
    "1475adfcefae826b91b6f2584fb93a6e615b6e2f",  # qualified product tree
)
STUDY = Path("research/continuity-persistence-030/service/maintenance")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def digest(blob):
    return hashlib.sha256(blob).hexdigest()


def replay(archive):
    blob = archive.read_bytes()
    require(digest(blob) == ARCHIVE_SHA, "the supplied archive does not match this study")
    keys = ("PATH", "LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP", "SystemRoot", "WINDIR",
            "PATHEXT", "SSL_CERT_FILE", "SSL_CERT_DIR")
    environment = {key: os.environ[key] for key in keys if key in os.environ}
    environment.update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1",
                       GIT_CONFIG_COUNT="1", GIT_CONFIG_KEY_0="credential.helper",
                       GIT_CONFIG_VALUE_0="", GIT_TERMINAL_PROMPT="0", GIT_ALLOW_PROTOCOL="https:file")
    with tempfile.TemporaryDirectory(prefix="qperiapt-public-replay-") as temporary:
        root = Path(temporary)
        repo = root / "product.git"
        study = root / STUDY
        with ZipFile(BytesIO(blob)) as package:
            package.extractall(root)
        with ZipFile(study / "evidence/20261204-witness-close-confirmation/confirmation.zip") as capsule:
            source = json.loads(capsule.read("CANDIDATE.json"))
            bundle = capsule.read("candidate.bundle")
        require(digest(bundle) == source["bundle_sha256"], "research bundle hash differs")
        bundle_file = root / "candidate.bundle"
        bundle_file.write_bytes(bundle)

        def git(*args, local=False):
            env = environment | ({"GIT_ALLOW_PROTOCOL": "file", "GIT_NO_LAZY_FETCH": "1"} if local else {})
            return subprocess.check_output(["git", *map(str, args)], cwd=repo, env=env, timeout=420)

        repo.mkdir()
        git("init", "--bare", "--initial-branch=main", "--quiet")
        git("remote", "add", "origin", ORIGIN)
        git("config", "remote.origin.promisor", "true")
        git("config", "remote.origin.partialclonefilter", "blob:none")
        git("fetch", "--no-tags", "--depth=2", "--filter=blob:none", "origin", TAG + ":" + TAG)
        observed = git("rev-parse", TAG, TAG + "^{}", TAG + "^{}^", TAG + "^{}^^{tree}").decode().splitlines()
        require(tuple(observed) == PUBLIC_OBJECTS, "public tag, evidence commit or qualified source differs")
        git("bundle", "verify", bundle_file)
        ref = "refs/heads/research/continuity-030-close-confirmation"
        git("fetch", "--no-tags", bundle_file, ref + ":" + ref)
        product = source["commit"]
        require(git("rev-parse", ref, product + "^{tree}").decode().splitlines() == [product, source["tree"]],
                "reconstructed source differs")
        for path, expected in source["files"].items():
            require(digest(git("show", product + ":" + path)) == expected, "source file differs: " + path)
        require(not (repo / "objects/info/alternates").exists(), "the Git object store is not independent")
        commits = git("rev-list", PUBLIC_OBJECTS[2] + ".." + product, local=True).decode().splitlines()
        require(len(commits) == 4 and commits[0] == product, "research commit range differs")
        offline = environment | {"GIT_ALLOW_PROTOCOL": "file", "GIT_NO_LAZY_FETCH": "1"}
        result = subprocess.check_output([sys.executable, "-I", "-S", "-B", str(study / "close_confirmation_replay.py"),
                                          "--product-repo", str(repo)], cwd=study, env=offline, timeout=180)
        measurement = json.loads(result)
        require(measurement["source"] == product and measurement["tree"] == source["tree"],
                "the recorded observations do not select the reconstructed source")
        return {"public_tag": "v0.2.1", "tag_object": observed[0], "evidence_commit": observed[1],
                "qualified_source": observed[2], "qualified_tree": observed[3], "local_commits": commits,
                "research_archive_sha256": ARCHIVE_SHA, "research_bundle_sha256": source["bundle_sha256"],
                "offline_replay_sha256": digest(result), "measurement": measurement}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, nargs="?", default=Path(__file__).resolve().with_name(ARCHIVE))
    args = parser.parse_args()
    print(json.dumps(replay(args.archive), indent=2, sort_keys=True))
