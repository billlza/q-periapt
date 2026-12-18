"""Maven metadata and bundle mutations; synthetic AAR bytes are never runtime evidence."""
import gzip
import hashlib
import json
import os
from argparse import Namespace
from contextlib import ExitStack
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
                patch.object(sdk.time, 'monotonic', side_effect=[1000, 1000, 1005, 1485]), \
                patch.object(sdk.time, 'sleep') as wait:
            result = sdk.run(self.command, self.log, self.root, {}, retry_classpath_download=True)
        self.assertEqual(result, success.stdout)
        self.assertEqual(run.call_count, 2)
        self.assertEqual([c.args for c in run.call_args_list], [(self.command,), (self.command,)])
        self.assertEqual([c.kwargs['timeout_seconds'] for c in run.call_args_list], [900, 415])
        self.assertEqual(run.call_args_list[1].kwargs['maximum_stdout_bytes'], 16 * 1024 * 1024 - len(self.stdout))
        self.assertEqual(run.call_args_list[1].kwargs['maximum_stderr_bytes'], 8 * 1024 * 1024 - len(self.stderr))
        wait.assert_called_once_with(480)
        self.assertEqual((self.root / 'full-attempt-1.stderr').read_bytes(), self.stderr)
        self.assertEqual((self.root / 'full-attempt-2.stdout').read_bytes(), success.stdout)
        self.assertEqual((self.root / 'full.stdout').read_bytes(), success.stdout)
        self.assertEqual(json.loads((self.root / 'full.json').read_text())['returncode'], 0)
        self.assertEqual(json.loads((self.root / 'full-attempt-1.json').read_text())['returncode'], 1)
        self.assertTrue(all(path.stat().st_mode & 0o777 == 0o600 for path in self.root.iterdir()))
        self.assertFalse(any('.pending-' in path.name for path in self.root.iterdir()))

    def test_repeated_429_stops_after_one_cooldown_and_keeps_both_attempts(self):
        changed = self.stderr.replace(b'BUILD FAILED in 11s', b'BUILD FAILED in 6s')
        self.assertNotEqual(changed, self.stderr)
        with patch.object(sdk, 'capture_output', side_effect=[self.failure(), self.failure(stderr=changed)]) as run, \
                patch.object(sdk.time, 'monotonic', side_effect=[0, 0, 11, 549]), \
                patch.object(sdk.time, 'sleep') as wait:
            with self.assertRaisesRegex(ValueError, 'command failed'):
                sdk.run(self.command, self.log, self.root, {'GITHUB_RUN_ID': '50386770058'},
                        retry_classpath_download=True)
        self.assertEqual(run.call_count, 2)
        wait.assert_called_once_with(538)
        self.assertEqual([c.kwargs['timeout_seconds'] for c in run.call_args_list], [900, 351])
        self.assertEqual(sorted(p.name for p in self.root.glob('full-attempt-*.json')),
                         ['full-attempt-1.json', 'full-attempt-2.json'])
        self.assertEqual((self.root / 'full-attempt-1.stderr').read_bytes(), self.stderr)
        self.assertEqual((self.root / 'full-attempt-2.stderr').read_bytes(), changed)
        self.assertEqual((self.root / 'full.stderr').read_bytes(), changed)
        self.assertEqual(json.loads((self.root / 'full.json').read_text())['returncode'], 1)

    def test_429_staggers_the_only_retry_inside_the_original_budget(self):
        success = SimpleNamespace(returncode=0, stdout=b'assembled', stderr=b'')
        for index, (run_id, delay) in enumerate((('120', 480), ('179', 539), ('9' * 5000, 480), ('-1', 480))):
            log = self.root / f'cooldown-{index}'
            with self.subTest(index=index), \
                    patch.object(sdk, 'capture_output', side_effect=[self.failure(), success]) as run, \
                    patch.object(sdk.time, 'monotonic', side_effect=[0, 0, 11, 11 + delay]), \
                    patch.object(sdk.time, 'sleep') as wait:
                result = sdk.run(self.command, log, self.root, {'GITHUB_RUN_ID': run_id},
                                 retry_classpath_download=True)
            self.assertEqual(result, success.stdout)
            wait.assert_called_once_with(delay)
            self.assertEqual([c.kwargs['timeout_seconds'] for c in run.call_args_list], [900, 889 - delay])
            self.assertEqual([c.args for c in run.call_args_list], [(self.command,)] * 2)
            self.assertEqual(run.call_args.kwargs['maximum_stderr_bytes'], 8 * 1024 * 1024 - len(self.stderr))
            self.assertEqual(log.with_suffix('.stdout').read_bytes(), success.stdout)

    def test_cooldown_requires_time_for_the_last_command(self):
        # Waiting 539 seconds would leave only 299 seconds of the original budget.
        with patch.object(sdk, 'capture_output', return_value=self.failure()) as run, \
                patch.object(sdk.time, 'monotonic', side_effect=[0, 0, 62]), \
                patch.object(sdk.time, 'sleep') as wait:
            with self.assertRaisesRegex(ValueError, 'command failed'):
                sdk.run(self.command, self.log, self.root, {'GITHUB_RUN_ID': '179'}, retry_classpath_download=True)
        self.assertEqual(run.call_count, 1)
        wait.assert_not_called()
        self.assertFalse((self.root / 'full-attempt-2.json').exists())
        self.assertEqual((self.root / 'full.stderr').read_bytes(), self.stderr)

    def test_exact_five_minute_reserve_is_available_to_the_final_attempt(self):
        success = SimpleNamespace(returncode=0, stdout=b'assembled', stderr=b'')
        with patch.object(sdk, 'capture_output', side_effect=[self.failure(), success]) as run, \
                patch.object(sdk.time, 'monotonic', side_effect=[0, 0, 61, 600]), \
                patch.object(sdk.time, 'sleep') as wait:
            sdk.run(self.command, self.log, self.root, {'GITHUB_RUN_ID': '179'}, retry_classpath_download=True)
        wait.assert_called_once_with(539)
        self.assertEqual(run.call_args.kwargs['timeout_seconds'], 300)

    def test_late_wakeup_retains_the_original_failure_without_an_underfunded_retry(self):
        for index, wakeup in enumerate((600.1, 901)):
            log = self.root / f'late-{index}'
            with self.subTest(wakeup=wakeup), patch.object(sdk, 'capture_output', return_value=self.failure()) as run, \
                    patch.object(sdk.time, 'monotonic', side_effect=[0, 0, 61, wakeup]), \
                    patch.object(sdk.time, 'sleep') as wait:
                with self.assertRaisesRegex(ValueError, 'command failed'):
                    sdk.run(self.command, log, self.root, {'GITHUB_RUN_ID': '179'}, retry_classpath_download=True)
                self.assertEqual(run.call_count, 1)
                wait.assert_called_once_with(539)
                self.assertFalse((self.root / f'late-{index}-attempt-2.json').exists())
                self.assertEqual(log.with_suffix('.stderr').read_bytes(), self.stderr)
                self.assertEqual(json.loads(log.with_suffix('.json').read_text())['returncode'], 1)

    def test_second_failure_is_preserved_without_another_retry(self):
        for i, changed in enumerate((self.failure(stderr=self.stderr.replace(b'429', b'503', 1)),
                                     self.failure(stdout=self.stdout + b'> Task :app:compileFullReleaseKotlin\n'))):
            log = self.root / f'stop-{i}'
            with self.subTest(i=i), patch.object(sdk, 'capture_output', side_effect=[self.failure(), changed]) as run, \
                    patch.object(sdk.time, 'sleep') as wait:
                with self.assertRaisesRegex(ValueError, 'command failed'):
                    sdk.run(self.command, log, self.root, {}, retry_classpath_download=True)
                self.assertEqual(run.call_count, 2)
                wait.assert_called_once_with(480)
                self.assertEqual(log.with_suffix('.stderr').read_bytes(), changed.stderr)
                self.assertEqual(log.with_suffix('.stdout').read_bytes(), changed.stdout)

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

    def test_existing_log_leaves_are_rejected_before_starting_the_command(self):
        for index, suffix in enumerate(('.stdout', '-attempt-1.stderr', '-attempt-3.json')):
            folder = self.root / f'case-{index}'
            folder.mkdir(mode=0o700)
            retained = folder / ('full' + suffix)
            retained.write_bytes(b'existing evidence')
            with self.subTest(suffix=suffix), patch.object(sdk, 'capture_output') as run:
                with self.assertRaises(ValueError):
                    sdk.run(self.command, folder / 'full', self.root, {}, retry_classpath_download=True)
                run.assert_not_called()
                self.assertEqual(retained.read_bytes(), b'existing evidence')
                self.assertEqual(list(folder.iterdir()), [retained])

    def test_log_target_must_be_a_private_directory_and_canonical_stem(self):
        shared = self.root / 'shared'
        shared.mkdir(mode=0o755)
        alias = self.root / 'alias'
        alias.symlink_to(self.root, target_is_directory=True)
        for log in (shared / 'full', alias / 'full', self.root / 'full.log', Path('relative')):
            with self.subTest(log=log), patch.object(sdk, 'capture_output') as run:
                with self.assertRaises(ValueError):
                    sdk.run(self.command, log, self.root, {}, retry_classpath_download=True)
                run.assert_not_called()
        self.assertEqual(list(shared.iterdir()), [])

    def test_named_output_collisions_never_replace_files_or_links(self):
        saved = self.root / 'saved'
        saved.write_bytes(b'existing evidence')
        (self.root / 'full-attempt-2.stdout').symlink_to(saved)
        with patch.object(sdk, 'capture_output') as run:
            with self.assertRaises(ValueError):
                sdk.run(self.command, self.log, self.root, {}, retry_classpath_download=True)
            run.assert_not_called()
        self.assertEqual(saved.read_bytes(), b'existing evidence')
        self.assertTrue((self.root / 'full-attempt-2.stdout').is_symlink())
        self.assertFalse((self.root / 'full.stdout').exists())

    def test_held_log_directory_preserves_output_when_its_name_changes(self):
        output, retained = self.root / 'output', self.root / 'retained'
        output.mkdir(mode=0o700)
        success = SimpleNamespace(returncode=0, stdout=b'complete output\n', stderr=b'')

        def complete(_args, **_kwargs):
            output.rename(retained)
            output.mkdir(mode=0o700)
            return success

        opened = []
        original_open = sdk.open_private_directory

        def open_directory(*args, **kwargs):
            descriptor = original_open(*args, **kwargs)
            opened.append(descriptor)
            return descriptor

        with patch.object(sdk, 'capture_output', side_effect=complete), \
                patch.object(sdk, 'open_private_directory', side_effect=open_directory):
            self.assertEqual(sdk.run(self.command, output / 'full', self.root, {},
                                     retry_classpath_download=True), success.stdout)
        self.assertEqual(list(output.iterdir()), [])
        self.assertEqual((retained / 'full.stdout').read_bytes(), success.stdout)
        self.assertEqual((retained / 'full-attempt-1.stdout').read_bytes(), success.stdout)
        self.assertEqual(json.loads((retained / 'full.json').read_text())['returncode'], 0)
        self.assertEqual(len(opened), 1)
        with self.assertRaises(OSError):
            os.fstat(opened[0])


class AndroidSDKBuildCommandTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name).resolve()
        self.checkout, self.consumer = self.root / "checkout", self.root / "consumer"
        self.android, self.java_home = self.root / "android", self.root / "jdk"
        for path in (self.checkout, self.consumer, self.android, self.java_home):
            path.mkdir()
        self.output = self.checkout / "target/sdk"
        fixtures = Path(__file__).parent / "android-maven-fixtures"
        self.failure = SimpleNamespace(returncode=1,
            stdout=gzip.decompress((fixtures / "classpath-429.stdout.gz").read_bytes()),
            stderr=(fixtures / "classpath-429.stderr").read_bytes())
        self.success = SimpleNamespace(returncode=0, stdout=b"> Task :app:assembleFullRelease\n", stderr=b"")

    def run_consumer(self, *, offline, results, succeeds=True):
        """Exercise build's actual argv and run admission; package inputs are fixtures."""
        class ConsumerBuildComplete(Exception):
            pass

        args = Namespace(output=self.output, sdk=self.android, aar=self.root / "input.aar",
                         manifest=self.root / "MANIFEST.json", aar_sha256="a" * 64,
                         manifest_sha256="b" * 64, gradle="gradle", offline=offline)
        original_run = sdk.run

        def run_build_command(command, log, cwd, env, **kwargs):
            if log.name == "java-version":
                return b"openjdk 21.0.9\n"
            if log.name == "gradle-version":
                return b"\nGradle 9.7.1\n"
            if log.name == "maven-publication":
                (self.output / "staged-maven" / sdk.MAVEN_PATH).mkdir(parents=True)
                return b""
            self.assertEqual(log, self.output / "full")
            original_run(command, log, cwd, env, **kwargs)
            # Downstream APK inspection is outside this command-admission test.
            raise ConsumerBuildComplete

        with ExitStack() as stack:
            stack.enter_context(patch.object(sdk, "ROOT", self.checkout))
            stack.enter_context(patch.dict(os.environ, {"JAVA_HOME": str(self.java_home), "GITHUB_RUN_ID": "50386770058"}))
            replacements = [
                (sdk.android, "verify_ndk_r29", "29.0.14206865"),
                (sdk.android, "find_ndk_toolchain", self.android / "toolchain"),
                (sdk.android, "verify_aar", {"source_tree_sha256": "c" * 64}),
                (sdk.android, "audit_aar", ({}, None)),
                (sdk.shutil, "disk_usage", SimpleNamespace(free=1024 ** 3)),
                (sdk, "repository_paths", []),
                (sdk, "canonical_tree_digest", "c" * 64),
                (sdk, "collector_gradle_home", self.root / "gradle-home"),
                (sdk, "entries", {}), (sdk, "copy", None),
                (sdk, "verify_maven", None), (sdk, "verify_bundle", None),
                (sdk, "snapshot", SimpleNamespace(sha256="d" * 64)),
                (sdk, "create_tar_gz", None), (sdk, "extract_tar_gz", None),
                (sdk.tempfile, "mkdtemp", str(self.consumer)),
            ]
            for module, name, value in replacements:
                stack.enter_context(patch.object(module, name, return_value=value))
            stack.enter_context(patch.object(sdk, "run", side_effect=run_build_command))
            execute = stack.enter_context(patch.object(sdk, "capture_output", side_effect=results))
            wait = stack.enter_context(patch.object(sdk.time, "sleep"))
            expectation = (self.assertRaises(ConsumerBuildComplete) if succeeds else
                           self.assertRaisesRegex(ValueError, "command failed"))
            with expectation:
                sdk.build(args)
        return execute, wait

    def test_offline_build_reaches_runner_without_download_retry(self):
        execute, wait = self.run_consumer(offline=True, results=[self.success])
        execute.assert_called_once()
        command = execute.call_args.args[0]
        self.assertIn("--offline", command)
        self.assertFalse(any(arg.startswith("--max-workers") for arg in command))
        self.assertEqual([arg for arg in command if arg.startswith(":")],
                         [":app:captureSdkResolution", ":app:assembleFullRelease"])
        wait.assert_not_called()
        self.assertFalse(list(self.output.glob("full-attempt-*.json")))
        self.assertEqual(json.loads((self.output / "full.json").read_text())["returncode"], 0)

    def test_online_build_retains_classpath_download_retry(self):
        execute, wait = self.run_consumer(offline=False, results=[self.failure, self.success])
        self.assertEqual(execute.call_count, 2)
        self.assertNotIn("--offline", execute.call_args.args[0])
        self.assertEqual(execute.call_args.args[0].count("--max-workers=2"), 1)
        self.assertEqual(execute.call_args_list[0].args, execute.call_args_list[1].args)
        wait.assert_called_once_with(538)
        self.assertEqual(json.loads((self.output / "full-attempt-1.json").read_text())["returncode"], 1)
        self.assertEqual(json.loads((self.output / "full-attempt-2.json").read_text())["returncode"], 0)

    def test_offline_build_failure_is_preserved_without_retry(self):
        execute, wait = self.run_consumer(offline=True, results=[self.failure], succeeds=False)
        execute.assert_called_once()
        self.assertIn("--offline", execute.call_args.args[0])
        wait.assert_not_called()
        self.assertFalse(list(self.output.glob("full-attempt-*.json")))
        self.assertEqual(json.loads((self.output / "full.json").read_text())["returncode"], 1)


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
                           target / "dangling", retained, outside / "new", root / "target-sibling/new"):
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

    def test_fresh_boundary_and_nested_outputs_reach_the_existing_pin_check_without_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory).resolve()
            for output in (root / "target", root / "target/nested/new"):
                with self.subTest(output=output), patch.object(sdk, "ROOT", root):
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
