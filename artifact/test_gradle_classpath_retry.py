"""Exercise dependency retry behavior without a network or a JVM."""
from pathlib import Path
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
COMMAND = ("bash artifact/gradle-classpath-retry.sh gradle test --project-dir "
           "bindings/kotlin --no-daemon --warning-mode fail")
LIMIT = """A problem occurred configuring root project 'q-periapt-hybrid'.
> Could not resolve all artifacts for configuration 'classpath'.
   > Could not GET 'https://repo.maven.apache.org/maven2/org/jetbrains/kotlin/a.pom'.
      > Received status code 429 from server: Too Many Requests
"""

# Gradle emitted this single-line form in the retained Maven failure 16638320335.
INLINE = LIMIT.split("   > Could not GET", 1)[0] + (
    "               > Could not GET 'https://repo.maven.apache.org/maven2/commons-io/"
    "commons-io/2.16.1/commons-io-2.16.1.pom'. Received status code 429 from server: Too Many Requests\n"
)


class KotlinRetryTests(unittest.TestCase):
    def test_both_jobs_use_the_same_test_command(self):
        for workflow in ("ci", "codeql"):
            text = (ROOT / ".github/workflows" / (workflow + ".yml")).read_text()
            self.assertEqual(text.count(COMMAND), 1)

    def exercise(self, attempts, expected, delays):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for i, (code, output) in enumerate(attempts, 1):
                (root / f"result{i}").write_text(output)
                (root / f"code{i}").write_text(str(code))
            for name, source in (
                ("sleep", 'echo "$1" >> "$RUNNER_TEMP/delays"'),
                ("gradle", '''cd "$RUNNER_TEMP"
echo "$*" >> commands
n=$(awk 'END {print NR}' commands)
cat "result$n"
exit "$(cat "code$n")"'''),
            ):
                path = root / name
                path.write_text("#!/bin/sh\nset -eu\n" + source + "\n")
                path.chmod(0o700)
            run = subprocess.run(COMMAND.split(), cwd=ROOT, capture_output=True, text=True,
                                 env={"PATH": f"{root}:/usr/bin:/bin", "RUNNER_TEMP": str(root)},
                                 timeout=10)
            self.assertEqual(run.returncode, expected, run.stderr)
            self.assertEqual((root / "commands").read_text().splitlines(),
                             [COMMAND.split(" gradle ", 1)[1]] * len(attempts))
            self.assertEqual(run.stdout, "".join(out for _, out in attempts))
            self.assertEqual((root / "delays").read_text().splitlines() if delays else
                             list(root.glob("delays")), delays)
            self.assertFalse(list(root.glob("qperiapt-kotlin.*")))

    def test_first_success_does_not_retry(self):
        self.exercise([(0, "OK\n")], 0, [])

    def test_retry_keeps_output_and_stops_at_success(self):
        self.exercise([(1, LIMIT), (0, "OK\n")], 0, ["30"])
        self.exercise([(1, LIMIT)] * 2 + [(0, "OK\n")], 0, ["30", "90"])

    def test_single_line_and_split_diagnostics_share_the_retry_budget(self):
        self.exercise([(1, INLINE), (0, "OK\n")], 0, ["30"])
        self.exercise([(1, LIMIT), (1, INLINE), (0, "OK\n")], 0, ["30", "90"])
        self.exercise([(1, INLINE)] * 3, 1, ["30", "90"])

    def test_inline_status_must_belong_to_its_own_request(self):
        for message in (
            INLINE.replace("repo.maven.apache.org", "example.org"),
            INLINE.replace("GET", "HEAD"), INLINE.replace("429", "503"),
            INLINE.replace("classpath", "compileClasspath"),
            INLINE.replace("q-periapt-hybrid", "another-project"),
            INLINE + "> Task :test\n",
            LIMIT.split("      > Received", 1)[0] + INLINE.splitlines()[-1].replace(
                "repo.maven.apache.org", "example.org") + "\n",
            INLINE + INLINE.replace("repo.maven.apache.org", "example.org"),
            INLINE + INLINE.replace("429", "500"),
        ):
            with self.subTest(message=message):
                self.exercise([(1, message)], 1, [])

    def test_exhaustion_and_new_errors_are_terminal(self):
        self.exercise([(1, LIMIT)] * 3, 1, ["30", "90"])
        self.exercise([(1, LIMIT), (1, "test failed\n")], 1, ["30"])
        self.exercise([(130, LIMIT)], 130, [])

    def test_other_failures_are_never_retried(self):
        for message in (
            LIMIT.replace("429", "403"), LIMIT.replace("classpath", "testRuntimeClasspath"),
            LIMIT.replace("repo.maven.apache.org", "example.org"),
            LIMIT.replace("q-periapt-hybrid", "another-project"),
            "> Task :compileKotlin\n" + LIMIT,
            LIMIT + "Execution failed for task ':test'.\n",
            LIMIT + "Received status code 500 from server: error\n",
            "Compilation error\n", "Kotlin version too new\n",
        ):
            with self.subTest(message=message):
                self.exercise([(1, message)], 1, [])
