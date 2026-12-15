"""Tests for the isolated same-run Android Gradle seed. No Gradle download here."""

import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import android_gradle_cache as seed
from deterministic_archive import create_zip


class GradleCacheTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        java = self.root / "jdk"
        java.mkdir()
        (java / "release").write_bytes(b'JAVA_VERSION="21"\n')
        for name in seed.INPUTS:
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes((seed.ROOT / name).read_bytes())
        self.enterContext(patch.object(seed, "ROOT", self.root))
        self.enterContext(patch.dict(os.environ, {
            "GITHUB_SHA": "a" * 40, "GITHUB_RUN_ID": "123456789",
            "JAVA_HOME": str(java), "SETUP_JAVA_HOME": str(java),
            "EXPECTED_AAR_SHA256": "b" * 64, "EXPECTED_MANIFEST_SHA256": "c" * 64,
        }))
        self.source = self.root / "producer/caches/modules-2"
        self.out = self.root / "target/seed"
        self.incoming = self.root / "target/android-gradle-incoming"
        self.consumer = self.root / "consumer/caches/modules-2"
        self.files = {"files-2.1/com.android.tools.build/gradle/9.4.1/abc/gradle-9.4.1.jar": b"jar",
                      "files-2.1/com.android.tools.build/gradle/9.4.1/def/gradle-9.4.1.pom": b"pom",
                      "metadata-2.107/module-artifact.bin": b"metadata",
                      "metadata-2.107/descriptors/com.android.tools.build/gradle/9.4.1/abc/descriptor.bin": b"desc"}
        for name, content in self.files.items():
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(content)
        (self.source / "modules-2.lock").write_bytes(b"lock")
        (self.source / "metadata-2.107/gc.properties").write_bytes(b"cleanup")
        (self.source.parent / "gradle.properties").write_bytes(b"unrelated")

    def transfer(self):
        digest = seed.produce(self.source, self.out)
        self.incoming.mkdir()
        (self.out / seed.ARCHIVE).rename(self.incoming / seed.ARCHIVE)
        return digest

    def test_round_trip_only_modules_and_metadata(self):
        digest = self.transfer()
        seed.restore(self.consumer, self.incoming, digest)
        self.assertEqual({p.relative_to(self.consumer).as_posix(): p.read_bytes()
                          for p in self.consumer.rglob("*") if p.is_file()}, self.files)
        record = json.loads((self.out / seed.ROOT_NAME / "SEED.json").read_bytes())
        self.assertEqual(record["source_commit"], "a" * 40)
        self.assertEqual(set(record["inputs"]), set(seed.INPUTS))
        self.assertEqual(set(record["files"]), set(self.files))
        self.assertTrue((self.source / "modules-2.lock").is_file())
        self.assertNotIn("gradle.properties", {p.name for p in self.consumer.parent.iterdir()})

    def test_wrong_digest_malformed_digest_and_extra_transport_are_rejected_before_restore(self):
        digest = self.transfer()
        for wrong in ("", "0" * 64, "sha256:" + digest):
            with self.subTest(wrong=wrong), self.assertRaises(ValueError):
                seed.restore(self.consumer, self.incoming, wrong)
        (self.incoming / "extra").write_bytes(b"extra")
        with self.assertRaisesRegex(ValueError, "fixed Gradle"):
            seed.restore(self.consumer, self.incoming, digest)
        self.assertFalse(self.consumer.exists())
        self.assertFalse((self.root / "target/android-gradle-restored").exists())

    def test_another_run_commit_or_aar_changes_the_required_receipt(self):
        digest = self.transfer()
        baseline = seed.receipt(seed.inventory(self.consumer_fixture()))
        for key, value in [("GITHUB_SHA", "e" * 40), ("EXPECTED_AAR_SHA256", "d" * 64),
                           ("EXPECTED_MANIFEST_SHA256", "e" * 64), ("GITHUB_RUN_ID", "123456790")]:
            with self.subTest(key=key), patch.dict(os.environ, {key: value}):
                self.assertNotEqual(baseline, seed.receipt(seed.inventory(self.consumer_fixture())))
        with patch.dict(os.environ, {"GITHUB_RUN_ID": "123456790"}):
            with self.assertRaisesRegex(ValueError, "seed source"):
                seed.restore(self.consumer, self.incoming, digest)
        self.assertFalse(self.consumer.exists())

    def consumer_fixture(self):
        return self.out / seed.ROOT_NAME / "modules-2"

    def test_project_or_jdk_changes_are_rejected(self):
        digest = self.transfer()
        files = seed.inventory(self.consumer_fixture())
        baseline = seed.receipt(files)
        (self.root / "jdk/release").write_bytes(b'JAVA_VERSION="21.0.1"\n')
        self.assertNotEqual(baseline, seed.receipt(files))
        (self.root / "jdk/release").write_bytes(b'JAVA_VERSION="21"\n')
        settings = self.root / "artifact/android-agp-consumer/settings.gradle.kts"
        settings.write_bytes(settings.read_bytes() + b"\n")
        with self.assertRaisesRegex(ValueError, "seed source"):
            seed.restore(self.consumer, self.incoming, digest)
        self.assertFalse(self.consumer.exists())

    def test_setup_java_selection_and_canonical_spelling_precede_metadata_access(self):
        selected = str(self.root / "jdk")
        other = str(self.root / "other")
        cases = [(selected, other), (other, selected)]
        for spelling in ("jdk", str(self.root / "other/../jdk"), selected + "/.", selected + "/"):
            cases.append((spelling, spelling))
        for home, setup in cases:
            with self.subTest(home=home, setup=setup), patch.dict(os.environ, {
                    "JAVA_HOME": home, "SETUP_JAVA_HOME": setup}), patch.object(seed, "read_regular_snapshot") as read:
                with self.assertRaisesRegex(ValueError, "setup-java"):
                    seed.jdk_release_sha256()
                read.assert_not_called()

    def test_jdk_release_requires_an_unlinked_path_and_one_nonempty_file(self):
        directory = self.root / "jdk"
        alias = self.root / "alias"
        alias.symlink_to(directory, target_is_directory=True)
        with patch.dict(os.environ, {"JAVA_HOME": str(alias), "SETUP_JAVA_HOME": str(alias)}):
            with self.assertRaises(ValueError):
                seed.jdk_release_sha256()
        release = directory / "release"
        original = directory / "original"
        release.rename(original)
        release.symlink_to(original)
        with self.assertRaises(ValueError):
            seed.jdk_release_sha256()
        release.unlink()
        os.link(original, release)
        with self.assertRaisesRegex(ValueError, "invalid JDK release"):
            seed.jdk_release_sha256()
        release.unlink()
        release.touch()
        with self.assertRaisesRegex(ValueError, "invalid JDK release"):
            seed.jdk_release_sha256()

    def test_repacked_cache_with_changed_module_fails_file_digest_check(self):
        self.transfer()
        (self.consumer_fixture() / next(iter(self.files))).write_bytes(b"different")
        archive = self.incoming / seed.ARCHIVE
        archive.unlink()
        digest = create_zip(self.out / seed.ROOT_NAME, archive, root_name=seed.ROOT_NAME,
                            mtime=seed.MTIME, limits=seed.LIMITS).archive_sha256
        with self.assertRaisesRegex(ValueError, "file digest"):
            seed.restore(self.consumer, self.incoming, digest)
        self.assertFalse(self.consumer.exists())

    def test_missing_metadata_local_aar_locks_and_unexpected_roots_are_rejected(self):
        self.transfer()
        cache = self.consumer_fixture()
        metadata = cache / "metadata-2.107"
        metadata.rename(self.root / "metadata")
        with self.assertRaisesRegex(ValueError, "missing module"):
            seed.inventory(cache)
        (self.root / "metadata").rename(metadata)
        for path in ("files-2.1/dev.qperiapt/name/0.2.1/abc/old.aar",
                     "metadata-2.107/gc.properties", "modules-2.lock", "init.d/other.gradle"):
            with self.subTest(path=path):
                leaf = cache / path
                leaf.parent.mkdir(parents=True, exist_ok=True)
                leaf.write_bytes(b"unrelated")
                with self.assertRaises(ValueError):
                    seed.inventory(cache)
                leaf.unlink()

    def test_existing_consumer_cache_is_never_merged(self):
        digest = self.transfer()
        self.consumer.mkdir(parents=True)
        marker = self.consumer / "marker"
        marker.write_bytes(b"original")
        with self.assertRaisesRegex(ValueError, "start empty"):
            seed.restore(self.consumer, self.incoming, digest)
        self.assertEqual(marker.read_bytes(), b"original")
        self.assertEqual(list(self.consumer.iterdir()), [marker])

    def test_linked_entries_and_ambient_read_only_cache_are_rejected(self):
        with patch.dict(os.environ, {"GRADLE_RO_DEP_CACHE": str(self.root)}):
            with self.assertRaisesRegex(ValueError, "shared Gradle"):
                seed.cache_path()
        (self.source / "link").symlink_to(self.root)
        with self.assertRaisesRegex(ValueError, "single-link"):
            seed.produce(self.source, self.out)
        self.assertFalse((self.out / seed.ARCHIVE).exists())

    def test_archive_hardlink_and_rebound_destination_are_rejected(self):
        digest = self.transfer()
        alias = self.root / "second-name"
        os.link(self.incoming / seed.ARCHIVE, alias)
        with self.assertRaisesRegex(ValueError, "single-link"):
            seed.restore(self.consumer, self.incoming, digest)
        alias.unlink()
        (self.root / "consumer").symlink_to(self.source.parent)
        with self.assertRaisesRegex(ValueError, "start empty"):
            seed.restore(self.consumer, self.incoming, digest)
        self.assertFalse(self.consumer.exists())
