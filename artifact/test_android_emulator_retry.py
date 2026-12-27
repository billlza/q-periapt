"""Exercise the Linux runtime install step with a deterministic sdkmanager."""
import os
from pathlib import Path
import subprocess
import tempfile
import textwrap
import unittest


ROOT = Path(__file__).resolve().parents[1]
STEP = "      - name: Install the selected Android emulator runtime\n        run: |\n"
ISSUE = ("Warning: An error occurred while preparing SDK package Android Emulator: "
         "Error reading Zip content from a SeekableByteChannel.")
IMAGES = ("system-images;android-23;google_apis;x86_64",
          "system-images;android-35;google_apis_ps16k;x86_64")
STUBS = r'''
setfacl() { :; }
getfacl() { :; }
lsof() { :; }
sleep() { echo "wait $1" >> calls; }
test() {
  [[ "$*" == "-c /dev/kvm" ]] || exit 98
  echo kvm >> calls
  return "$KVM_STATUS"
}
tee() {
  command tee "$@" || return $?
  return "$TEE_STATUS"
}
sdkmanager() {
  if [[ "$*" == --licenses ]]; then
    echo license >> calls
    [[ "$(cat)" == "$(printf 'y\n%.0s' {1..64})" ]] || return 97
    return "$LICENSE_STATUS"
  fi
  printf 'install' >> calls
  printf '|%s' "$@" >> calls
  printf '\n' >> calls
  n=$(grep -c '^install' calls)
  case "$(cut -d, -f"$n" <<< "$SEQUENCE")" in
    ok) return 0 ;;
    zip) printf '%s\r' "$FAILURE" >&2; return 1 ;;
    mixed) printf '%s\nError: checksum mismatch\n' "$FAILURE" >&2; return 1 ;;
    duplicate) printf '%s\n%s\n' "$FAILURE" "$FAILURE" >&2; return 1 ;;
    denied) echo 'Error: Permission denied' >&2; return 1 ;;
    killed) printf '%s\n' "$FAILURE" >&2; return 137 ;;
    *) return 96 ;;
  esac
}
'''


def exercise(sequence, *, image=IMAGES[0], failure=ISSUE, license_status=0, kvm=0, tee=0):
    source = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    _, block = source.split(STEP)
    script = textwrap.dedent(block.split("\n      - ", 1)[0])
    with tempfile.TemporaryDirectory() as name:
        result = subprocess.run(
            ["/bin/bash", "-e", "-c", STUBS + script], cwd=name, capture_output=True,
            text=True, timeout=8, env={**os.environ, "RUNNER_TEMP": name,
                "ANDROID_RUNTIME_IMAGE": image, "SEQUENCE": sequence,
                "FAILURE": failure, "LICENSE_STATUS": str(license_status),
                "KVM_STATUS": str(kvm), "TEE_STATUS": str(tee)})
        calls = (Path(name) / "calls").read_text().splitlines()
        if list(Path(name).glob("android-sdk-install.*")):
            raise AssertionError("installation log not cleaned up")
    return result, calls


class AndroidEmulatorRetryTests(unittest.TestCase):
    def test_same_packages_and_exact_retry_bound(self):
        for image in IMAGES:
            install = ("install|platform-tools|emulator|platforms;android-35|"
                       "build-tools;36.0.0|ndk;29.0.14206865|" + image)
            for sequence, rc, calls in (
                ("ok", 0, [install, "kvm"]),
                ("zip,ok", 0, [install, "wait 10", install, "kvm"]),
                ("zip,zip,ok", 0, [install, "wait 10", install, "wait 20", install, "kvm"]),
                ("zip,zip,zip,ok", 1, [install, "wait 10", install, "wait 20", install]),
                ("zip,denied,ok", 1, [install, "wait 10", install]),
            ):
                with self.subTest(sequence=sequence, image=image):
                    run, actual = exercise(sequence, image=image)
                    self.assertEqual(run.returncode, rc, run.stderr)
                    self.assertEqual(actual, ["license", *calls])
                    self.assertEqual(run.stdout.count(ISSUE), sequence.count("zip"))

    def test_unrelated_mixed_duplicate_or_signal_failures_stop(self):
        for sequence, failure, rc in (
            ("mixed", ISSUE, 1), ("duplicate", ISSUE, 1), ("denied", ISSUE, 1),
            ("killed", ISSUE, 137), ("zip", ISSUE.replace("Android Emulator", "NDK"), 1),
            ("zip", ISSUE + " checksum mismatch", 1), ("zip", "", 1),
            ("zip", ISSUE + "\rNo space left on device", 1),
        ):
            with self.subTest(sequence=sequence, failure=failure):
                run, calls = exercise(sequence + ",ok", failure=failure)
                self.assertEqual(run.returncode, rc, run.stderr)
                self.assertEqual(len(calls), 2)
                self.assertTrue(calls[-1].startswith("install|"))

    def test_license_kvm_and_log_errors_are_fatal(self):
        for options, status, count in ((dict(license_status=7), 7, 1), (dict(kvm=8), 8, 3),
                                       (dict(tee=9), 9, 2)):
            with self.subTest(options=options):
                run, calls = exercise("ok", **options)
                self.assertEqual(run.returncode, status, run.stderr)
                self.assertEqual(len(calls), count)
