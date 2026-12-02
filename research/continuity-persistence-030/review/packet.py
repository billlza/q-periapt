"""Package the exact maintenance and study revisions with independently replayable public observations."""

import argparse
import hashlib
import io
import json
import subprocess
import tarfile
import tempfile
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
PAPER = "2d360085c7265ef549992c9b856c53bdfc37ea23"
BASE = "14c94c0d812fbdfd83a250b86a449d5aa5d6c2fe"
STAGE = "66cf145dc4086c8b80e6e3a030c23873a6d48ba2"
DOCS = "c8b25ca32ab5e8912d2d649eff41e6fcdc5e8592"
STUDY = "research/continuity-persistence-030"
PATCH = "refs/heads/release/sdk-0.2.1"
STUDY_BRANCH = "refs/heads/research/continuity-maintenance-030"


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def packet(output, rust, android, android_record, npm, qualification, study_ref=STUDY_BRANCH):
    if output.exists():
        raise ValueError("choose a new packet path")
    if not study_ref.startswith("refs/heads/"):
        raise ValueError("study ref must name a local branch")
    git("check-ref-format", study_ref)
    heads = {
        name: git("show-ref", "--verify", "--hash", ref).decode().strip()
        for name, ref in (("maintenance", PATCH), ("study", study_ref))
    }
    if git("status", "--porcelain") or heads["study"] != git("rev-parse", "HEAD").decode().strip():
        raise ValueError("select a clean study checkout")
    record = json.loads(rust.read_bytes())
    mobile = json.loads(android_record.read_bytes())
    preview = json.loads((HERE / "evidence/browser.json").read_bytes())["package"]
    if (
        sha(android.read_bytes()) != mobile["sha256"]
        or sha(npm.read_bytes()) != preview["sha256"]
        or record["version"] != "0.2.1"
        or len(record["archives"]) != 12
    ):
        raise ValueError("candidate package or record differs")
    manifest = {}
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        bundle = root / "sources.bundle"
        git("bundle", "create", bundle, PATCH, study_ref, "^" + BASE, "^" + STAGE, "^" + DOCS)
        git("bundle", "verify", bundle)
        packed = {
            ref: oid
            for oid, ref in (
                line.split() for line in git("bundle", "list-heads", bundle).decode().splitlines()
            )
        }
        if packed != {PATCH: heads["maintenance"], study_ref: heads["study"]}:
            raise ValueError("branch changed during review bundle creation")
        staging = root / "packet.zip"
        with zipfile.ZipFile(staging, "x", compression=zipfile.ZIP_DEFLATED) as z:

            def add(name, data):
                if name in manifest:
                    raise ValueError("duplicate packet member")
                manifest[name] = sha(data)
                z.writestr(name, data)

            add("sources.bundle", bundle.read_bytes())
            add("qualification.json", qualification.read_bytes())
            add("packages/rust/REPORT.json", rust.read_bytes())
            for name, pin in record["archives"].items():
                path = rust.parent / "crates" / f"{name}-0.2.1.crate"
                data = path.read_bytes()
                if sha(data) != pin["sha256"]:
                    raise ValueError("Rust archive changed")
                add("packages/rust/" + path.name, data)
            add("packages/" + android.name, android.read_bytes())
            add("packages/" + npm.name, npm.read_bytes())
            study_files = [
                p
                for p in git("ls-tree", "-r", "--name-only", heads["study"], STUDY).decode().splitlines()
                if not p.endswith(("development-diagnostics.zip", "/packet.py"))
            ]
            study_files += (
                git("ls-tree", "-r", "--name-only", heads["study"], "examples/first-use")
                .decode()
                .splitlines()
            )
            study_files += [
                "artifact/" + s
                for s in ("python-run.sh", "python-env.sh", "python_bootstrap.py", "evidence_io.py")
            ]
            study_files += [
                "research/sdk-alpha1/evidence/20261106-installed-throughput/CAPTURE.zip",
                "LICENSE",
                "LICENSES/MIT.txt",
                "LICENSES/Apache-2.0.txt",
            ]
            paper_dir = "paper/continuity/artifacts/matched-comparison"
            papers = git("ls-tree", "-r", "--name-only", PAPER, paper_dir + "/sources").decode().splitlines()
            papers += [
                paper_dir + "/" + n
                for n in ("analysis.json", "analyze_matched.py", "README.md", "source_identity.json")
            ]
            papers += [
                "paper/continuity/" + n + ".tex"
                for n in (
                    "matched-opportunity-tables",
                    "matched-opportunities",
                    "security-model",
                    "native-chain-composition",
                    "native-correspondence",
                    "established-results",
                )
            ]
            for family in ("latency", "retry-readiness", "reference-comparison"):
                papers += (
                    git("ls-tree", "-r", "--name-only", PAPER, f"paper/continuity/artifacts/{family}")
                    .decode()
                    .splitlines()
                )
            papers += [
                "paper/continuity/" + name
                for name in (
                    "continuity.pdf",
                    "latency.tex",
                    "latency-table.tex",
                    "delivery-latency-table.tex",
                    "retry-readiness-table.tex",
                    "reference-schedule-table.tex",
                )
            ]
            for commit, paths in ((heads["study"], study_files), (PAPER, papers)):
                archive = git("archive", "--format=tar", commit, "--", *paths)
                with tarfile.open(fileobj=io.BytesIO(archive)) as items:
                    for f in items:
                        if f.isfile():
                            add("snapshot/" + f.name, items.extractfile(f).read())
            instructions = f"""# Q-Periapt independent verification packet

The patch and experimental code are local review candidates. The source heads
are `{heads["maintenance"]}` (0.2.1) and `{heads["study"]}` (0.3.0 study).
The included browser package uses its own 0.3.0-alpha.1 npm coordinate. The
standalone scope and human response form are in
`snapshot/research/continuity-persistence-030/review/README.md`.

For the current performance and recovery experiment, start with
`snapshot/research/continuity-persistence-030/service/COALESCING.md`.
Its nine paired comparisons use the released 0.2.0 service. The two Apple
storage treatments are experimental. The historical qualification at the
packet root describes the earlier release checks. The current test and
recovery record is `service/evidence/coalescing-validation.json` under the
same study directory. The reconciliation of the paper's timing boundaries,
trace counts and exposure denominators is in `review/MANUSCRIPT_AUDIT.md`.

For a public evidence replay, extract the packet into an empty directory.
Check every member before running the enclosed code. Use Python 3.12 or later from
the extracted directory.

```sh
python3 - <<'VERIFY'
import hashlib, json
from pathlib import Path
manifest = json.loads(Path("MANIFEST.json").read_bytes())
for name, digest in manifest.items():
    if hashlib.sha256(Path(name).read_bytes()).hexdigest() != digest:
        raise SystemExit("Digest mismatch for " + name)
print("Verified", len(manifest), "members")
VERIFY
```

Install the pinned solver into a local environment and run the research
checks. The three separately runnable first-use tasks are in
`snapshot/examples/first-use/README.md`.

```sh
python3 -m venv .venv
.venv/bin/python -m pip install z3-solver==5.4.1.0
QPERIAPT_PYTHON="$PWD/.venv/bin/python" .venv/bin/python snapshot/research/continuity-persistence-030/review/replay.py --paper snapshot
```

The readback uses committed experiments, a pinned symbolic certificate, and a
fresh phase-5 solver run. A new full Tamarin replay or fresh native experiments
can be run from the source checkout. The source bundle contains the exact
incremental Git history relative to these available public inputs.

```sh
git clone --no-checkout https://github.com/billlza/q-periapt.git q-periapt
cd q-periapt
git fetch origin {BASE} {STAGE} {DOCS} {PAPER}
git bundle verify ../sources.bundle
git fetch ../sources.bundle {PATCH}:refs/heads/review-maintenance {study_ref}:refs/heads/review-study
git switch --detach {heads["study"]}
```

The packet contains public claim inputs, package bytes and synthetic outcomes.
Keep new raw owner journals and newly generated secrets on the verifier's own
machine. Return the observations and scope of any written review separately
from engineering acceptance. Participant timings and referee opinions are open.
"""
            add("README.md", instructions.encode())
            z.writestr("MANIFEST.json", json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        with zipfile.ZipFile(staging) as z:
            if z.testzip() is not None or any(sha(z.read(k)) != h for k, h in manifest.items()):
                raise ValueError("packet readback failed")
        with output.open("xb") as target, staging.open("rb") as source:
            import shutil

            shutil.copyfileobj(source, target)
    print(
        json.dumps(
            {
                "sha256": sha(output.read_bytes()),
                "bytes": output.stat().st_size,
                "data_members": len(manifest),
                "heads": heads,
            }
        )
    )


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for flag in ("output", "rust", "android", "android-record", "npm", "qualification"):
        p.add_argument("--" + flag, type=Path, required=True)
    p.add_argument(
        "--study-ref", default=STUDY_BRANCH, help="full local branch ref for the checked-out study"
    )
    a = p.parse_args()
    packet(a.output, a.rust, a.android, a.android_record, a.npm, a.qualification, a.study_ref)
