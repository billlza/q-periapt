"""Only CI source builds may omit the archived SDK ZIPs."""
from pathlib import Path
import re
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
GUARD = ROOT / "artifact/ci_source_checkout.sh"
PATTERNS = "/*\n!/research/sdk-alpha1/evidence/**/*.zip\n/research/sdk-alpha1/evidence/**/\n"
SOURCE_JOBS = {
    "no_std", "cross", "riscv64-run", "cross-compiler", "msrv", "transport",
    "standard-tls-interop", "pq-optional-backends", "hqc-draft-candidate", "feature-fence",
    "continuity-spqr-reference", "continuity-identity-candidate",
    "sidechannel", "constant-time", "x86-avx2-candidate", "fuzz",
    "formal-proof", "formal-easycrypt", "proverif-proof",
}
FULL_JOBS = {
    "check", "rust-publish-contract", "bindings-swift", "bindings-android-aar",
    "continuity-installed-rust", "continuity-installed-swift", "continuity-android-aar",
    "tamarin-proof",  # Recovery profiles require three historical captures.
}


class SourceCheckoutTests(unittest.TestCase):
    def test_only_source_jobs_have_the_archive_filter_and_guard(self):
        workflow = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        jobs = dict(re.findall(r"(?ms)^  ([\w-]+):\n(.*?)(?=^  [\w-]+:|\Z)",
                               workflow.split("\njobs:\n", 1)[1]))
        self.assertLessEqual(SOURCE_JOBS | FULL_JOBS, jobs.keys())
        for name, body in jobs.items():
            with self.subTest(job=name):
                if name not in SOURCE_JOBS:
                    self.assertNotIn("!/research/sdk-alpha1/evidence/", body)
                    if name not in FULL_JOBS:
                        continue
                checkout, = re.findall(r"(?ms)^      - uses: actions/checkout@.*?(?=^      - |\Z)", body)
                if name in FULL_JOBS:
                    self.assertNotIn("sparse-checkout:", checkout)
                    self.assertNotIn("filter:", checkout)
                    continue
                if name == "hqc-draft-candidate":
                    # The independent workspace only needs its own sources and
                    # two local crates. The general guard expects a non-cone tree.
                    options, = checkout.split("        with:\n")[1:]
                    self.assertEqual(
                        [line for line in options.splitlines() if not line.lstrip().startswith("#")],
                        [
                            "          persist-credentials: false",
                            "          sparse-checkout: |",
                            "            .cargo",
                            "            crates/q-periapt-core",
                            "            crates/q-periapt-kem",
                            "            research/hqc-fips207-candidate",
                        ],
                    )
                    self.assertNotIn("ci_source_checkout.sh", body)
                    self.assertIn(checkout + "      - uses: dtolnay/rust-toolchain@", body)
                    continue
                following = {
                    "formal-proof": "name: No admits/sorry in the mechanized proofs (hard gate)",
                    "formal-easycrypt": "name: Verify binding proof assumptions and statements",
                    "proverif-proof": "name: Handshake events + six queries present (hard gate)",
                }.get(name, "uses:")
                self.assert_source_checkout(body, checkout, following)

    def assert_source_checkout(self, body, checkout, following):
        self.assertEqual(checkout.split("        with:\n")[1:], [
            "          persist-credentials: false\n"
            "          filter: blob:none\n"
            "          sparse-checkout-cone-mode: false\n"
            "          sparse-checkout: |\n" +
            "".join("            " + s + "\n" for s in PATTERNS.splitlines())
        ])
        self.assertIn(checkout + "      - name: Verify source checkout exclusions\n"
                      "        run: bash artifact/ci_source_checkout.sh\n      - " + following, body)

    def test_operator_and_account_workflows_keep_archive_consumers_separate(self):
        # The reusable root job reads the historical credential capture during
        # wheel installation. The account job has a separate input inventory.
        for filename, selected in (
            ("reference-root", set()),
            ("reference-account", {"account"}),
            ("forward-ntt", {"compare", "avx512-primary", "neon"}),
        ):
            workflow = (ROOT / f".github/workflows/{filename}.yml").read_text(encoding="utf-8")
            jobs = dict(re.findall(r"(?ms)^  ([\w-]+):\n(.*?)(?=^  [\w-]+:|\Z)",
                                   workflow.split("\njobs:\n", 1)[1]))
            self.assertLessEqual(selected, jobs.keys())
            if filename == "forward-ntt":
                self.assertIn("    steps: &x86_steps\n", jobs["avx512-primary"])
                for name in ("avx512-latest", "avx512-reserve"):
                    self.assertIn("    steps: *x86_steps\n", jobs[name])
            if filename == "reference-root":
                self.assertIn("actions/checkout@", jobs["root"])
                self.assertNotIn("sparse-checkout:", jobs["root"])
                self.assertNotIn("filter:", jobs["root"])
            for name, body in jobs.items():
                with self.subTest(workflow=filename, job=name):
                    if name not in selected:
                        self.assertNotIn("!/research/sdk-alpha1/evidence/", body)
                        self.assertNotIn("ci_source_checkout.sh", body)
                        continue
                    checkout, = re.findall(r"(?ms)^      - uses: actions/checkout@.*?(?=^      - |\Z)", body)
                    self.assert_source_checkout(body, checkout, "uses:")

    def test_selection_and_both_kinds_of_filter_drift(self):
        base = "research/sdk-alpha1/evidence/"
        keep = {"Cargo.toml", "artifact/fixture.zip", base + "old/REPORT.ZIP",
                base + "pack.zip/file.rs", base + "log.zip.sha256", base + "a\nb.txt"}
        omit = {base + "old/archive.zip", base + "top.zip", base + "a b/c\nd.zip"}
        for ignore in ("false", "true"):
            with self.subTest(ignore_case=ignore), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)

                def git(*args):
                    return subprocess.check_output(["git", *args], cwd=root, timeout=15)

                git("init", "-q")
                for path in keep | omit:
                    (root / path).parent.mkdir(parents=True, exist_ok=True)
                    (root / path).write_bytes(b"fixture")
                git("add", "-f", ".")
                tree = git("write-tree")
                git("config", "core.ignoreCase", ignore)
                git("config", "core.sparseCheckout", "true")
                git("config", "core.sparseCheckoutCone", "false")
                rules = root / ".git/info/sparse-checkout"
                for patterns, valid in ((PATTERNS, True), ("/*\n!*.zip\n", False),
                                        ("/*\n", False)):
                    rules.write_text(patterns, encoding="utf-8")
                    git("read-tree", "-mu", tree.decode().strip())
                    result = subprocess.run(["bash", str(GUARD)], cwd=root, capture_output=True,
                                            timeout=15)
                    if valid:
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertEqual(git("write-tree"), tree)
                        self.assertEqual({p for p in keep | omit if (root / p).is_file()}, keep)
                        self.assertEqual(git("config", "core.ignoreCase").decode().strip(), ignore)
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn(b"unexpected checkout selection", result.stderr)
