"""Maven metadata and bundle mutations; synthetic AAR bytes are never runtime evidence."""
import gzip
import hashlib
import json
from argparse import Namespace
from pathlib import Path
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
import zipfile

import android_elf
import android_sdk_package as sdk


class AndroidClasspathDownloadRetryTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.log = self.root / 'full'
        fixtures = Path(__file__).parent / 'android-maven-fixtures'
        self.stderr = (fixtures / 'classpath-429.stderr').read_bytes()
        self.stdout_gzip = (fixtures / 'classpath-429.stdout.gz').read_bytes()
        self.stdout = gzip.decompress(self.stdout_gzip)
        self.command = ['gradle', '--no-daemon', '--warning-mode', 'fail', '--project-dir', str(self.root),
                        ':app:captureSdkResolution', ':app:assembleFullRelease']

    def failure(self, *, returncode=1, stdout=None, stderr=None):
        return SimpleNamespace(returncode=returncode,
                               stdout=self.stdout if stdout is None else stdout,
                               stderr=self.stderr if stderr is None else stderr)

    def test_retained_real_classpath_failure_is_admitted(self):
        self.assertEqual(hashlib.sha256(self.stderr).hexdigest(),
                         '67b4fc6652009af83b250c9c59e553b291c4bfdaec6d7f0730b92e1a1cf77501')
        self.assertEqual(hashlib.sha256(self.stdout).hexdigest(),
                         '16480c1d82a4a25eb5f9d909c8a151e5edf39f31ab70c1f9c39301d0f58b2aa9')
        self.assertEqual(hashlib.sha256(self.stdout_gzip).hexdigest(),
                         'f5346a419682d6a3de981e0df645d087665fcbaab4583cadff3770755444c96f')
        self.assertEqual(self.stdout_gzip[4:8], b'\0' * 4)
        self.assertTrue(sdk.retryable_maven_classpath_failure(self.stdout, self.stderr))

    def test_other_failures_tasks_warnings_origins_and_statuses_are_not_admitted(self):
        changes = [self.stderr.replace(b'429', b'403', 1), self.stderr.replace(b'429', b'500', 1),
                   self.stderr.replace(b'repo.maven.apache.org', b'mirror.invalid', 1),
                   self.stderr.replace(b"configuration 'classpath'", b"configuration 'runtimeClasspath'", 1),
                   self.stderr.replace(b"* Try:", b"> Dependency verification failed.\n\n* Try:", 1),
                   self.stderr.replace(b"* Try:", b"> Compilation error.\n\n* Try:", 1),
                   self.stderr.replace(b"BUILD FAILED in 11s", b"BUILD FAILED in 11s\nchecksum mismatch", 1),
                   b'warning: checksum differs\n' + self.stderr, self.stderr[:100]]
        for changed in changes:
            with self.subTest(stderr=changed[:90]):
                self.assertFalse(sdk.retryable_maven_classpath_failure(self.stdout, changed))
        for extra in (b'> Task :app:compileFullReleaseKotlin\n', b'WARNING: dependency verification\n',
                      b'Deprecated API\n', b'error: compile\n'):
            with self.subTest(stdout=extra):
                self.assertFalse(sdk.retryable_maven_classpath_failure(self.stdout + extra, self.stderr))

    def test_retry_retains_each_attempt_and_preserves_one_time_and_output_budget(self):
        success = SimpleNamespace(returncode=0, stdout=b'> Task :app:assembleFullRelease\n', stderr=b'')
        with patch.object(sdk, 'capture_output', side_effect=[self.failure(), success]) as run, \
                patch.object(sdk.time, 'monotonic', side_effect=[1000, 1000, 1005, 1015]), \
                patch.object(sdk.time, 'sleep') as wait:
            result = sdk.run(self.command, self.log, self.root, {}, retry_classpath_download=True)
        self.assertEqual(result, success.stdout)
        self.assertEqual(run.call_count, 2)
        self.assertEqual([c.args for c in run.call_args_list], [(self.command,), (self.command,)])
        self.assertEqual([c.kwargs['timeout_seconds'] for c in run.call_args_list], [900, 885])
        self.assertEqual(run.call_args_list[1].kwargs['maximum_stdout_bytes'], 16 * 1024 * 1024 - len(self.stdout))
        self.assertEqual(run.call_args_list[1].kwargs['maximum_stderr_bytes'], 8 * 1024 * 1024 - len(self.stderr))
        wait.assert_called_once_with(10)
        self.assertEqual((self.root / 'full-attempt-1.stderr').read_bytes(), self.stderr)
        self.assertEqual((self.root / 'full-attempt-2.stdout').read_bytes(), success.stdout)
        self.assertEqual((self.root / 'full.stdout').read_bytes(), success.stdout)
        self.assertEqual(json.loads((self.root / 'full.json').read_text())['returncode'], 0)
        self.assertEqual(json.loads((self.root / 'full-attempt-1.json').read_text())['returncode'], 1)

    def test_three_download_failures_still_fail_with_all_original_logs(self):
        with patch.object(sdk, 'capture_output', side_effect=[self.failure()] * 3) as run, \
                patch.object(sdk.time, 'monotonic', side_effect=[0, 0, 11, 21, 22, 42]), \
                patch.object(sdk.time, 'sleep') as wait:
            with self.assertRaisesRegex(ValueError, 'command failed'):
                sdk.run(self.command, self.log, self.root, {}, retry_classpath_download=True)
        self.assertEqual(run.call_count, 3)
        self.assertEqual([c.args for c in wait.call_args_list], [(10,), (20,)])
        self.assertEqual(sorted(p.name for p in self.root.glob('full-attempt-*.json')),
                         ['full-attempt-1.json', 'full-attempt-2.json', 'full-attempt-3.json'])
        self.assertEqual((self.root / 'full.stderr').read_bytes(), self.stderr)

    def test_permanent_build_failure_or_termination_is_not_retried(self):
        for code, data in [(1, self.stderr.replace(b'429', b'403', 1)), (-15, self.stderr), (2, self.stderr)]:
            log = self.root / f'rejected-{code}'
            with self.subTest(code=code), patch.object(sdk, 'capture_output', return_value=self.failure(returncode=code, stderr=data)) as run, \
                    patch.object(sdk.time, 'sleep') as wait:
                with self.assertRaisesRegex(ValueError, 'command failed'):
                    sdk.run(self.command, log, self.root, {}, retry_classpath_download=True)
                self.assertEqual(run.call_count, 1)
                wait.assert_not_called()

    def test_original_deadline_and_explicit_opt_in_prevent_another_attempt(self):
        with patch.object(sdk, 'capture_output', return_value=self.failure()) as run, \
                patch.object(sdk.time, 'monotonic', side_effect=[0, 0, 895]), \
                patch.object(sdk.time, 'sleep') as wait:
            with self.assertRaisesRegex(ValueError, 'command failed'):
                sdk.run(self.command, self.log, self.root, {}, retry_classpath_download=True)
            self.assertEqual(run.call_count, 1)
            wait.assert_not_called()
        with patch.object(sdk, 'capture_output', return_value=self.failure()) as run, \
                patch.object(sdk.time, 'sleep') as wait:
            with self.assertRaisesRegex(ValueError, 'command failed'):
                sdk.run(self.command, self.root / 'ordinary', self.root, {})
            self.assertEqual(run.call_count, 1)
            wait.assert_not_called()

    def test_retry_cannot_be_enabled_for_test_offline_or_relaxed_warning_commands(self):
        for changed in [self.command + [':app:test'], self.command + ['--offline'],
                        [arg if arg != 'fail' else 'all' for arg in self.command]]:
            with self.subTest(command=changed), patch.object(sdk, 'capture_output') as run:
                with self.assertRaisesRegex(ValueError, 'unchanged online SDK build command'):
                    sdk.run(changed, self.log, self.root, {}, retry_classpath_download=True)
                run.assert_not_called()


class AndroidSDKOutputAdmissionTests(unittest.TestCase):
    def test_build_rejects_output_escapes_before_reading_packages_or_starting_tools(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            target, outside = root / "target", root / "outside"
            target.mkdir()
            outside.mkdir()
            (target / "redirect").symlink_to(outside, target_is_directory=True)
            (target / "dangling").symlink_to(target / "missing", target_is_directory=True)
            retained = target / "retained"
            retained.mkdir()
            (retained / "marker").write_bytes(b"retained evidence")
            for output in (target / "../escaped", target / "redirect/escaped",
                           target / "dangling", retained, outside / "new"):
                with self.subTest(output=output), patch.object(sdk, "ROOT", root):
                    # Deliberately invalid pins distinguish output admission from
                    # a later rejection. No package, toolchain or subprocess mock.
                    args = Namespace(output=output, aar_sha256="invalid", manifest_sha256="invalid")
                    with self.assertRaisesRegex(ValueError, "output.*(?:under|fresh|symlink)"):
                        sdk.build(args)
            self.assertFalse((root / "escaped").exists())
            self.assertEqual(list(outside.iterdir()), [])
            self.assertFalse((target / "missing").exists())
            self.assertEqual((retained / "marker").read_bytes(), b"retained evidence")

    def test_valid_nested_output_reaches_the_existing_pin_check_without_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            output = root / "target/nested/new"
            with patch.object(sdk, "ROOT", root):
                args = Namespace(output=output, aar_sha256="invalid", manifest_sha256="invalid")
                with self.assertRaisesRegex(ValueError, "pinned AAR and manifest"):
                    sdk.build(args)
            self.assertFalse((root / "target").exists())


class AndroidSDKPackageTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.repo = self.root / "maven"
        self.directory = self.repo / sdk.MAVEN_PATH
        self.directory.mkdir(parents=True)
        self.aar = b"structural fixture only; not an executable AAR"
        self.sha = hashlib.sha256(self.aar).hexdigest()
        (self.directory / f"{sdk.PREFIX}.aar").write_bytes(self.aar)
        self.pom = (f'<project xmlns="http://maven.apache.org/POM/4.0.0"><groupId>dev.qperiapt</groupId>'
                    f'<artifactId>{sdk.NAME}</artifactId><version>{sdk.VERSION}</version><packaging>aar</packaging></project>')
        source = sdk.ROOT / "bindings/android/src/main/java"
        self.sources = {p.relative_to(source).as_posix(): p.read_bytes() for p in source.rglob("*.java")}
        self.sources.update({f"META-INF/licenses/{name}": (sdk.ROOT / "LICENSES" / name).read_bytes()
                            for name in ("Apache-2.0.txt", "MIT.txt")})
        self.sources["META-INF/MANIFEST.MF"] = b"Manifest-Version: 1.0\r\n\r\n"
        self.update()

    def update(self):
        (self.directory / f"{sdk.PREFIX}.pom").write_text(self.pom)
        with zipfile.ZipFile(self.directory / f"{sdk.PREFIX}-sources.jar", "w") as archive:
            archive.writestr("META-INF/", b"")
            for name, data in self.sources.items():
                archive.writestr(name, data)
        for suffix in (".aar", ".pom", "-sources.jar"):
            path = self.directory / f"{sdk.PREFIX}{suffix}"
            for algorithm in ("md5", "sha1", "sha256", "sha512"):
                path.with_name(path.name + "." + algorithm).write_text(hashlib.new(algorithm, path.read_bytes()).hexdigest())

    def test_gradle_directory_records_and_checksum_pins(self):
        sdk.verify_maven(self.repo, self.sha)
        with self.assertRaisesRegex(ValueError, "AAR differs"):
            sdk.verify_maven(self.repo, "0" * 64)
        (self.directory / f"{sdk.PREFIX}.pom.sha256").write_text("0" * 64)
        with self.assertRaisesRegex(ValueError, "checksum differs"):
            sdk.verify_maven(self.repo, self.sha)

    def test_rehashed_pom_changes_are_rejected(self):
        original = self.pom
        for text, reason in ((original.replace(sdk.VERSION, "0.1.5"), "coordinate or packaging"),
                             (original.replace("<packaging>aar</packaging>", "<packaging>jar</packaging>"), "coordinate or packaging"),
                             (original.replace("</project>", "<dependencies/></project>"), "dependency or resolution override")):
            with self.subTest(pom=text):
                self.pom = text
                self.update()
                with self.assertRaisesRegex(ValueError, reason):
                    sdk.verify_maven(self.repo, self.sha)

    def test_rehashed_source_and_unsafe_jar_entry_rejected(self):
        name = "dev/qperiapt/android/QPeriaptSDK.java"
        original = self.sources[name]
        self.sources[name] += b"\n// changed source\n"
        self.update()
        with self.assertRaisesRegex(ValueError, "sources JAR or project notices"):
            sdk.verify_maven(self.repo, self.sha)
        self.sources[name] = original
        self.sources["../outside.java"] = b"unsafe path"
        self.update()
        with self.assertRaisesRegex(android_elf.AndroidVerificationError, "traverses a parent"):
            sdk.verify_maven(self.repo, self.sha)
        self.assertFalse((self.root.parent / "outside.java").exists())

    def test_bundle_pin_inventory_and_publication_flag(self):
        (self.root / "README.md").write_bytes((sdk.ROOT / "bindings/android/PackageREADME.md").read_bytes())
        (self.root / "MANIFEST.json").write_text("{}\n")
        contents = {"schema": 1, "coordinate": sdk.COORDINATE, "source_tree_sha256": "a" * 64,
                    "aar_sha256": self.sha, "aar_manifest_sha256": sdk.snapshot(self.root / "MANIFEST.json").sha256,
                    "files": sdk.entries(self.root), "release_claim_eligible": False}
        sdk.write_json(self.root / sdk.CONTENTS, contents)
        pin = sdk.snapshot(self.root / sdk.CONTENTS).sha256
        sdk.verify_bundle(self.root, pin)
        with self.assertRaisesRegex(ValueError, "pinned manifest"):
            sdk.verify_bundle(self.root, "0" * 64)
        (self.root / "extra").write_bytes(b"unlisted")
        with self.assertRaisesRegex(ValueError, "inventory or digest"):
            sdk.verify_bundle(self.root, pin)
        (self.root / "extra").unlink()
        contents["release_claim_eligible"] = True
        (self.root / sdk.CONTENTS).write_text(json.dumps(contents))
        with self.assertRaisesRegex(ValueError, "candidate identity"):
            sdk.verify_bundle(self.root, sdk.snapshot(self.root / sdk.CONTENTS).sha256)


if __name__ == "__main__":
    unittest.main()
