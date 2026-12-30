from __future__ import annotations

import ast
import dataclasses
import json
import os
import pathlib
import shutil
import stat
import tempfile
import unittest
from unittest import mock

import codeql_rust_quality
from bounded_process import BoundedProcessError, BoundedResult, TimeoutPolicy
from git_provenance import WorktreeInspection


def clean_metrics(source_count: int = 2) -> dict[str, int]:
    metrics = {name: 0 for name in codeql_rust_quality.EXPECTED_METRICS}
    metrics.update(
        {
            "extracted_files": source_count,
            "successfully_extracted_files": source_count,
            "source_macro_calls": 7,
            "source_format_args": 3,
        }
    )
    return metrics


class CodeQLRustQualityTests(unittest.TestCase):
    def test_host_configuration_is_fixed_and_unknown_hosts_are_rejected(self) -> None:
        mac = codeql_rust_quality.hosted_configuration("darwin")
        self.assertEqual(mac.compiler_host, "aarch64-apple-darwin")
        self.assertEqual(str(mac.codeql), "/Users/runner/hostedtoolcache/CodeQL/2.27.7/arm64/codeql/codeql")
        self.assertEqual(str(mac.database), "/Users/runner/work/_temp/qperiapt-codeql-database/rust")
        self.assertEqual((mac.threads, mac.ram_mb), (2, 5500))
        with mock.patch.dict(os.environ, {"CODEQL_BINARY": "/untrusted/codeql", "RUNNER_TEMP": "/untrusted"}):
            self.assertEqual(codeql_rust_quality.hosted_configuration("darwin"), mac)
        with self.assertRaises(codeql_rust_quality.CodeQLRustQualityError):
            codeql_rust_quality.hosted_configuration("win32")
        with self.assertRaises(dataclasses.FrozenInstanceError):
            mac.threads = 4

    def test_macos_bindings_enforce_the_same_metadata_and_open_identity_checks(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary).resolve()
            binary, runner_temp, database, metadata = self._fixed_layout(root)
            mac = dataclasses.replace(codeql_rust_quality.hosted_configuration("darwin"),
                                      codeql=binary, database=database, runner_temp=runner_temp)
            with mock.patch.object(codeql_rust_quality, "hosted_configuration", return_value=mac), \
                    mock.patch.object(codeql_rust_quality.sys, "platform", "darwin"):
                bindings = codeql_rust_quality._open_fixed_codeql_bindings(host="darwin")
                try:
                    self.assertEqual((bindings.threads, bindings.ram_mb), (2, 5500))
                    codeql_rust_quality._revalidate_fixed_codeql_bindings(bindings)
                    metadata.rename(database / "old-metadata.yml")
                    metadata.write_text("name: replacement\n")
                    with self.assertRaisesRegex(codeql_rust_quality.CodeQLRustQualityError, "changed"):
                        codeql_rust_quality._revalidate_fixed_codeql_bindings(bindings)
                finally:
                    codeql_rust_quality._close_fixed_codeql_bindings(bindings)
                metadata.chmod(0o666)
                with self.assertRaisesRegex(codeql_rust_quality.CodeQLRustQualityError, "database metadata"):
                    codeql_rust_quality._open_fixed_codeql_bindings(host="darwin")

    def _fixed_layout(
        self, root: pathlib.Path
    ) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path, pathlib.Path]:
        binary = root / "codeql"
        binary.write_bytes(b"fixed executable\n")
        binary.chmod(0o500)
        runner_temp = root / "runner-temp"
        runner_temp.mkdir(mode=0o700)
        database = runner_temp / "database" / "rust"
        database.mkdir(parents=True, mode=0o700)
        metadata = database / "codeql-database.yml"
        metadata.write_text("name: rust\n", encoding="utf-8")
        metadata.chmod(0o600)
        return binary, runner_temp, database, metadata

    def test_clean_quality_evidence_passes(self) -> None:
        tracked = frozenset({"crates/a/src/lib.rs", "crates/b/build.rs"})
        codeql_rust_quality.validate_quality(tracked, tracked, clean_metrics())

    def test_path_set_must_match_exactly(self) -> None:
        tracked = frozenset({"crates/a/src/lib.rs", "crates/b/build.rs"})
        with self.assertRaisesRegex(
            codeql_rust_quality.CodeQLRustQualityError,
            "successfully extracted path set differs",
        ):
            codeql_rust_quality.validate_quality(
                tracked,
                frozenset({"crates/a/src/lib.rs", "target/generated.rs"}),
                clean_metrics(),
            )

    def test_every_zero_metric_fails_closed(self) -> None:
        tracked = frozenset({"crates/a/src/lib.rs", "crates/b/build.rs"})
        for name in sorted(codeql_rust_quality.ZERO_METRICS):
            with self.subTest(metric=name):
                metrics = clean_metrics()
                metrics[name] = 1
                with self.assertRaisesRegex(
                    codeql_rust_quality.CodeQLRustQualityError,
                    rf"{name} must be zero",
                ):
                    codeql_rust_quality.validate_quality(tracked, tracked, metrics)

    def test_positive_sentinels_cannot_be_vacuous(self) -> None:
        tracked = frozenset({"crates/a/src/lib.rs", "crates/b/build.rs"})
        for name in ("source_macro_calls", "source_format_args"):
            with self.subTest(metric=name):
                metrics = clean_metrics()
                metrics[name] = 0
                with self.assertRaisesRegex(
                    codeql_rust_quality.CodeQLRustQualityError,
                    rf"{name} sentinel must be nonzero",
                ):
                    codeql_rust_quality.validate_quality(tracked, tracked, metrics)

    def test_internal_consistency_telemetry_is_observed_without_false_failure(self) -> None:
        tracked = frozenset({"crates/a/src/lib.rs", "crates/b/build.rs"})
        metrics = clean_metrics()
        metrics.update(
            {
                "path_resolution_inconsistencies": 3,
                "path_multiple_canonical_paths": 2,
                "path_multiple_resolved_targets": 1,
                "type_inference_inconsistencies": 2,
                "type_ill_formed_mention": 2,
            }
        )
        codeql_rust_quality.validate_quality(tracked, tracked, metrics)

    def test_internal_consistency_category_totals_must_reconcile(self) -> None:
        tracked = frozenset({"crates/a/src/lib.rs", "crates/b/build.rs"})
        for total, category in (
            ("path_resolution_inconsistencies", "path_multiple_canonical_paths"),
            ("type_inference_inconsistencies", "type_ill_formed_mention"),
        ):
            with self.subTest(total=total):
                metrics = clean_metrics()
                metrics[total] = 2
                metrics[category] = 1
                with self.assertRaisesRegex(
                    codeql_rust_quality.CodeQLRustQualityError,
                    "categories do not sum to total",
                ):
                    codeql_rust_quality.validate_quality(tracked, tracked, metrics)

    def test_2276_hosted_type_census_requires_the_complete_partition(self) -> None:
        fixtures = pathlib.Path(__file__).with_name("codeql-fixtures")
        # Original hosted Metrics rows are retained byte-for-byte. These
        # differences follow from the pinned upstream six-category partition;
        # they are derived expectations, not rewritten hosted query output.
        for target, escaping in (("native", 3150), ("wasm", 2751), ("windows", 2807)):
            with self.subTest(target=target):
                rows = json.loads(
                    (fixtures / f"rust-metrics-2.27.6-{target}.json").read_bytes()
                )
                with self.assertRaisesRegex(
                    codeql_rust_quality.CodeQLRustQualityError,
                    "key mismatch.*type_escaping_parameter",
                ):
                    codeql_rust_quality._parse_metrics(rows)
                completed = [*rows, ["type_escaping_parameter", escaping]]
                metrics = codeql_rust_quality._parse_metrics(completed)
                tracked = frozenset(
                    f"crates/census/{index}.rs"
                    for index in range(metrics["extracted_files"])
                )
                codeql_rust_quality.validate_extraction_quality(tracked, tracked, metrics)
                for changed in ("type_escaping_parameter", "type_inference_inconsistencies"):
                    altered = dict(metrics)
                    altered[changed] += 1
                    with self.assertRaisesRegex(
                        codeql_rust_quality.CodeQLRustQualityError,
                        "type inconsistency categories do not sum to total",
                    ):
                        codeql_rust_quality.validate_extraction_quality(tracked, tracked, altered)
                with self.assertRaisesRegex(
                    codeql_rust_quality.CodeQLRustQualityError, "key mismatch.*type_unknown"
                ):
                    codeql_rust_quality._parse_metrics([*completed, ["type_unknown", 1]])

    def test_metric_keys_types_and_duplicates_are_exact(self) -> None:
        rows = [[name, value] for name, value in clean_metrics().items()]
        self.assertEqual(codeql_rust_quality._parse_metrics(rows), clean_metrics())
        with self.assertRaisesRegex(
            codeql_rust_quality.CodeQLRustQualityError, "duplicated extraction_errors"
        ):
            codeql_rust_quality._parse_metrics([*rows, ["extraction_errors", 0]])
        with self.assertRaisesRegex(
            codeql_rust_quality.CodeQLRustQualityError, "malformed row"
        ):
            codeql_rust_quality._parse_metrics(
                [
                    [name, (True if name == "extraction_errors" else value)]
                    for name, value in clean_metrics().items()
                ]
            )

    def test_extracted_paths_reject_non_rust_noncanonical_and_duplicates(self) -> None:
        self.assertEqual(
            codeql_rust_quality._parse_extracted_paths(
                [["crates/a/src/lib.rs"], ["crates/b/build.rs"]]
            ),
            frozenset({"crates/a/src/lib.rs", "crates/b/build.rs"}),
        )
        for rows in (
            [["README.md"]],
            [["../escape.rs"]],
            [["/absolute.rs"]],
            [["a.rs"], ["a.rs"]],
        ):
            with self.subTest(rows=rows), self.assertRaises(
                codeql_rust_quality.CodeQLRustQualityError
            ):
                codeql_rust_quality._parse_extracted_paths(rows)

    def test_artifact_guide_states_the_enforced_tracked_source_count(self) -> None:
        # ARTIFACT.md describes this gate in the present tense, so its count is
        # a claim about the constant below it, not a historical note. The
        # sentence wraps across two lines, so the guide is compared with its
        # whitespace normalized, and the expected count comes from the module
        # rather than a second literal: a bump now fails here until the guide
        # is updated with it.
        root = pathlib.Path(__file__).resolve().parent.parent
        guide = " ".join((root / "ARTIFACT.md").read_text(encoding="utf-8").split())
        expected = codeql_rust_quality.EXPECTED_TRACKED_RUST_SOURCE_COUNT
        self.assertIn(
            f"requires the exact path set of all {expected} tracked `.rs` files "
            "to be successfully extracted",
            guide,
        )

    def test_fixed_bindings_bind_exact_paths_and_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary).resolve()
            binary, runner_temp, database, metadata = self._fixed_layout(root)
            with (
                mock.patch.object(codeql_rust_quality.sys, "platform", "linux"),
                mock.patch.object(codeql_rust_quality, "FIXED_CODEQL_BINARY", binary),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_CODEQL_DATABASE", database
                ),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_RUNNER_TEMP", runner_temp
                ),
            ):
                bindings = (
                    codeql_rust_quality._open_fixed_codeql_bindings()
                )
                try:
                    codeql_rust_quality._revalidate_fixed_codeql_bindings(
                        bindings
                    )
                    held_metadata = os.fstat(
                        bindings.database_metadata_descriptor
                    )
                    self.assertEqual(
                        codeql_rust_quality._identity(held_metadata),
                        bindings.database_metadata_identity,
                    )
                    metadata.unlink()
                    metadata.write_text("replaced: true\n", encoding="utf-8")
                    metadata.chmod(0o600)
                    self.assertEqual(
                        os.fstat(bindings.database_metadata_descriptor).st_nlink,
                        0,
                    )
                    with self.assertRaisesRegex(
                        codeql_rust_quality.CodeQLRustQualityError,
                        "metadata identity changed",
                    ):
                        codeql_rust_quality._revalidate_fixed_codeql_bindings(
                            bindings
                        )
                finally:
                    codeql_rust_quality._close_fixed_codeql_bindings(
                        bindings
                    )

    def test_binding_open_flags_are_fail_closed(self) -> None:
        self.assertEqual(
            codeql_rust_quality._file_open_flags(),
            os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC,
        )
        self.assertEqual(
            codeql_rust_quality._directory_open_flags(),
            os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
        )

    def test_binding_open_calls_use_fixed_flags_and_relative_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary).resolve()
            binary, runner_temp, database, _metadata = self._fixed_layout(root)
            real_open = os.open
            calls: list[tuple[os.PathLike[str] | str, int, int | None]] = []

            def record_open(
                path: os.PathLike[str] | str,
                flags: int,
                *args: object,
                **kwargs: object,
            ) -> int:
                dir_fd = kwargs.get("dir_fd")
                self.assertTrue(dir_fd is None or isinstance(dir_fd, int))
                calls.append((path, flags, dir_fd))
                return real_open(path, flags, *args, **kwargs)

            with (
                mock.patch.object(codeql_rust_quality.sys, "platform", "linux"),
                mock.patch.object(codeql_rust_quality, "FIXED_CODEQL_BINARY", binary),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_CODEQL_DATABASE", database
                ),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_RUNNER_TEMP", runner_temp
                ),
                mock.patch.object(
                    codeql_rust_quality.os, "open", side_effect=record_open
                ),
            ):
                bindings = codeql_rust_quality._open_fixed_codeql_bindings()
                try:
                    self.assertEqual(
                        calls,
                        [
                            (binary, codeql_rust_quality._file_open_flags(), None),
                            (
                                database,
                                codeql_rust_quality._directory_open_flags(),
                                None,
                            ),
                            (
                                "codeql-database.yml",
                                codeql_rust_quality._file_open_flags(),
                                bindings.database_descriptor,
                            ),
                            (
                                runner_temp,
                                codeql_rust_quality._directory_open_flags(),
                                None,
                            ),
                        ],
                    )
                finally:
                    codeql_rust_quality._close_fixed_codeql_bindings(bindings)

    def test_metadata_revalidation_uses_fd_policy_and_initial_identity(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary).resolve()
            binary, runner_temp, database, metadata = self._fixed_layout(root)
            other_metadata = root / "other-metadata"
            other_metadata.write_text("name: other\n", encoding="utf-8")
            other_metadata.chmod(0o600)
            with (
                mock.patch.object(codeql_rust_quality.sys, "platform", "linux"),
                mock.patch.object(codeql_rust_quality, "FIXED_CODEQL_BINARY", binary),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_CODEQL_DATABASE", database
                ),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_RUNNER_TEMP", runner_temp
                ),
            ):
                bindings = codeql_rust_quality._open_fixed_codeql_bindings()
                try:
                    changed_initial = dataclasses.replace(
                        bindings,
                        database_metadata_identity=codeql_rust_quality._identity(
                            other_metadata.stat()
                        ),
                    )
                    with self.assertRaisesRegex(
                        codeql_rust_quality.CodeQLRustQualityError,
                        "metadata identity changed",
                    ):
                        codeql_rust_quality._revalidate_fixed_codeql_bindings(
                            changed_initial
                        )

                    real_fstat = os.fstat

                    def replace_metadata_fstat(descriptor: int) -> os.stat_result:
                        if descriptor == bindings.database_metadata_descriptor:
                            return other_metadata.stat()
                        return real_fstat(descriptor)

                    with mock.patch.object(
                        codeql_rust_quality.os,
                        "fstat",
                        side_effect=replace_metadata_fstat,
                    ), self.assertRaisesRegex(
                        codeql_rust_quality.CodeQLRustQualityError,
                        "metadata identity changed",
                    ):
                        codeql_rust_quality._revalidate_fixed_codeql_bindings(
                            bindings
                        )

                    metadata.chmod(0o620)
                    with self.assertRaisesRegex(
                        codeql_rust_quality.CodeQLRustQualityError,
                        "database metadata must be",
                    ):
                        codeql_rust_quality._revalidate_fixed_codeql_bindings(
                            bindings
                        )
                finally:
                    codeql_rust_quality._close_fixed_codeql_bindings(bindings)

    def test_metadata_open_rejects_path_fd_identity_drift(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary).resolve()
            binary, runner_temp, database, _metadata = self._fixed_layout(root)
            other_metadata = root / "other-metadata"
            other_metadata.write_text("name: other\n", encoding="utf-8")
            other_metadata.chmod(0o600)
            real_stat = os.stat

            def replace_metadata_path_stat(
                path: os.PathLike[str] | str,
                *args: object,
                **kwargs: object,
            ) -> os.stat_result:
                if (
                    os.fspath(path) == "codeql-database.yml"
                    and kwargs.get("dir_fd") is not None
                ):
                    return other_metadata.stat()
                return real_stat(path, *args, **kwargs)

            with (
                mock.patch.object(codeql_rust_quality.sys, "platform", "linux"),
                mock.patch.object(codeql_rust_quality, "FIXED_CODEQL_BINARY", binary),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_CODEQL_DATABASE", database
                ),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_RUNNER_TEMP", runner_temp
                ),
                mock.patch.object(
                    codeql_rust_quality.os,
                    "stat",
                    side_effect=replace_metadata_path_stat,
                ),
                self.assertRaisesRegex(
                    codeql_rust_quality.CodeQLRustQualityError,
                    "metadata changed while it was being opened",
                ),
            ):
                codeql_rust_quality._open_fixed_codeql_bindings()

    def test_fixed_bindings_reject_cross_account_write_and_unsafe_types(
        self,
    ) -> None:
        for case in (
            "binary-not-executable",
            "binary-not-regular",
            "binary-symlink",
            "database-group-writable",
            "database-other-writable",
            "database-not-directory",
            "metadata-group-writable",
            "metadata-other-writable",
            "metadata-hardlink",
            "metadata-symlink",
            "metadata-not-regular",
            "temporary-parent-group-writable",
            "temporary-parent-other-writable",
        ):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temporary:
                root = pathlib.Path(temporary).resolve()
                binary, runner_temp, database, metadata = self._fixed_layout(root)
                if case == "binary-not-executable":
                    binary.chmod(0o400)
                elif case == "binary-not-regular":
                    binary.unlink()
                    binary.mkdir(mode=0o500)
                elif case == "binary-symlink":
                    target = root / "real-codeql"
                    binary.rename(target)
                    binary.symlink_to(target)
                elif case == "database-group-writable":
                    database.chmod(0o720)
                elif case == "database-other-writable":
                    database.chmod(0o702)
                elif case == "database-not-directory":
                    metadata.unlink()
                    database.rmdir()
                    database.write_bytes(b"not a directory\n")
                elif case == "metadata-group-writable":
                    metadata.chmod(0o620)
                elif case == "metadata-other-writable":
                    metadata.chmod(0o602)
                elif case == "metadata-hardlink":
                    os.link(metadata, root / "second-database-metadata-link")
                elif case == "metadata-symlink":
                    target = database / "real-codeql-database.yml"
                    metadata.rename(target)
                    metadata.symlink_to(target.name)
                elif case == "metadata-not-regular":
                    metadata.unlink()
                    metadata.mkdir(mode=0o700)
                elif case == "temporary-parent-group-writable":
                    runner_temp.chmod(0o720)
                else:
                    runner_temp.chmod(0o702)
                with (
                    mock.patch.object(codeql_rust_quality.sys, "platform", "linux"),
                    mock.patch.object(
                        codeql_rust_quality, "FIXED_CODEQL_BINARY", binary
                    ),
                    mock.patch.object(
                        codeql_rust_quality, "FIXED_CODEQL_DATABASE", database
                    ),
                    mock.patch.object(
                        codeql_rust_quality, "FIXED_RUNNER_TEMP", runner_temp
                    ),
                    self.assertRaises(codeql_rust_quality.CodeQLRustQualityError),
                ):
                    codeql_rust_quality._open_fixed_codeql_bindings()

    def test_fixed_binary_symlink_ancestor_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary).resolve()
            real_root = root / "real"
            real_root.mkdir(mode=0o700)
            binary, runner_temp, database, _metadata = self._fixed_layout(real_root)
            linked_root = root / "linked"
            linked_root.symlink_to(real_root, target_is_directory=True)
            linked_binary = linked_root / binary.name
            with (
                mock.patch.object(codeql_rust_quality.sys, "platform", "linux"),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_CODEQL_BINARY", linked_binary
                ),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_CODEQL_DATABASE", database
                ),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_RUNNER_TEMP", runner_temp
                ),
                self.assertRaisesRegex(
                    codeql_rust_quality.CodeQLRustQualityError,
                    "contain no symlink components",
                ),
            ):
                codeql_rust_quality._open_fixed_codeql_bindings()

    def test_fixed_bindings_accept_hosted_toolcache_binary_shape(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary).resolve()
            binary, runner_temp, database, _metadata = self._fixed_layout(root)
            os.link(binary, root / "second-codeql-link")
            binary.chmod(0o777)
            with (
                mock.patch.object(codeql_rust_quality.sys, "platform", "linux"),
                mock.patch.object(codeql_rust_quality, "FIXED_CODEQL_BINARY", binary),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_CODEQL_DATABASE", database
                ),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_RUNNER_TEMP", runner_temp
                ),
            ):
                bindings = codeql_rust_quality._open_fixed_codeql_bindings()
                try:
                    self.assertEqual(os.fstat(bindings.codeql_descriptor).st_nlink, 2)
                    self.assertEqual(
                        stat.S_IMODE(os.fstat(bindings.codeql_descriptor).st_mode),
                        0o777,
                    )
                    codeql_rust_quality._revalidate_fixed_codeql_bindings(bindings)
                finally:
                    codeql_rust_quality._close_fixed_codeql_bindings(bindings)

        with tempfile.TemporaryDirectory() as temporary:
            not_directory = pathlib.Path(temporary) / "regular"
            not_directory.write_bytes(b"not a directory\n")
            with self.assertRaisesRegex(
                codeql_rust_quality.CodeQLRustQualityError,
                "must be a current-user-owned directory",
            ):
                codeql_rust_quality._require_owned_directory_metadata(
                    not_directory.stat(), "fixed CodeQL temporary parent"
                )

    def test_fixed_bindings_reject_non_linux_and_database_outside_parent(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary).resolve()
            binary, runner_temp, database, _metadata = self._fixed_layout(root)
            with (
                mock.patch.object(codeql_rust_quality.sys, "platform", "darwin"),
                mock.patch.object(codeql_rust_quality, "FIXED_CODEQL_BINARY", binary),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_CODEQL_DATABASE", database
                ),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_RUNNER_TEMP", runner_temp
                ),
                self.assertRaisesRegex(
                    codeql_rust_quality.CodeQLRustQualityError,
                    "require the selected analysis platform",
                ),
            ):
                codeql_rust_quality._open_fixed_codeql_bindings()

            with (
                mock.patch.object(codeql_rust_quality.sys, "platform", "linux"),
                mock.patch.object(codeql_rust_quality, "FIXED_CODEQL_BINARY", binary),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_CODEQL_DATABASE", root
                ),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_RUNNER_TEMP", runner_temp
                ),
                self.assertRaisesRegex(
                    codeql_rust_quality.CodeQLRustQualityError,
                    "must be under the fixed temporary parent",
                ),
            ):
                codeql_rust_quality._open_fixed_codeql_bindings()

    def test_fixed_binding_owner_policy_is_exact(self) -> None:
        regular = os.stat(__file__)
        executable = os.stat_result(
            (
                stat.S_IFREG | 0o500,
                regular.st_ino,
                regular.st_dev,
                1,
                os.geteuid(),
                regular.st_gid,
                regular.st_size,
                regular.st_atime,
                regular.st_mtime,
                regular.st_ctime,
            )
        )
        foreign = os.stat_result(
            (*regular[:4], os.geteuid() + 1000, *regular[5:])
        )
        foreign_executable = os.stat_result(
            (
                stat.S_IFREG | 0o777,
                executable.st_ino,
                executable.st_dev,
                2,
                foreign.st_uid,
                executable.st_gid,
                executable.st_size,
                executable.st_atime,
                executable.st_mtime,
                executable.st_ctime,
            )
        )
        codeql_rust_quality._require_codeql_metadata(executable)
        codeql_rust_quality._require_codeql_metadata(foreign_executable)
        with self.assertRaises(codeql_rust_quality.CodeQLRustQualityError):
            codeql_rust_quality._require_database_metadata(foreign)
        foreign_directory = os.stat_result(
            (
                stat.S_IFDIR | 0o700,
                foreign.st_ino,
                foreign.st_dev,
                1,
                foreign.st_uid,
                foreign.st_gid,
                0,
                foreign.st_atime,
                foreign.st_mtime,
                foreign.st_ctime,
            )
        )
        with self.assertRaises(codeql_rust_quality.CodeQLRustQualityError):
            codeql_rust_quality._require_owned_directory_metadata(
                foreign_directory, "foreign directory"
            )

    def test_query_revalidation_detects_binary_replacement(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary).resolve()
            binary, runner_temp, database, _metadata = self._fixed_layout(root)
            with (
                mock.patch.object(codeql_rust_quality.sys, "platform", "linux"),
                mock.patch.object(codeql_rust_quality, "FIXED_CODEQL_BINARY", binary),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_CODEQL_DATABASE", database
                ),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_RUNNER_TEMP", runner_temp
                ),
            ):
                bindings = (
                    codeql_rust_quality._open_fixed_codeql_bindings()
                )
                try:
                    def replace_binary(
                        _argv: list[str], **_kwargs: object
                    ) -> BoundedResult:
                        binary.unlink()
                        binary.write_bytes(b"replacement\n")
                        binary.chmod(0o500)
                        return BoundedResult(0, b"")

                    with mock.patch.object(
                        codeql_rust_quality,
                        "capture_stdout",
                        side_effect=replace_binary,
                    ), self.assertRaisesRegex(
                        codeql_rust_quality.CodeQLRustQualityError,
                        "fixed CodeQL binary",
                    ):
                        codeql_rust_quality._run_query(
                            bindings,
                            pathlib.Path("/query.ql"),
                            pathlib.Path("/result.bqrs"),
                        )
                finally:
                    codeql_rust_quality._close_fixed_codeql_bindings(
                        bindings
                    )

    def test_query_revalidation_detects_binary_executable_mode_drift(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary).resolve()
            binary, runner_temp, database, _metadata = self._fixed_layout(root)
            with (
                mock.patch.object(codeql_rust_quality.sys, "platform", "linux"),
                mock.patch.object(codeql_rust_quality, "FIXED_CODEQL_BINARY", binary),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_CODEQL_DATABASE", database
                ),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_RUNNER_TEMP", runner_temp
                ),
            ):
                bindings = codeql_rust_quality._open_fixed_codeql_bindings()
                try:
                    def remove_executable_mode(
                        _argv: list[str], **_kwargs: object
                    ) -> BoundedResult:
                        binary.chmod(0o400)
                        return BoundedResult(0, b"")

                    with mock.patch.object(
                        codeql_rust_quality,
                        "capture_stdout",
                        side_effect=remove_executable_mode,
                    ), self.assertRaisesRegex(
                        codeql_rust_quality.CodeQLRustQualityError,
                        "must be executable",
                    ):
                        codeql_rust_quality._run_query(
                            bindings,
                            pathlib.Path("/query.ql"),
                            pathlib.Path("/result.bqrs"),
                        )
                finally:
                    codeql_rust_quality._close_fixed_codeql_bindings(bindings)

    def test_query_revalidation_detects_database_metadata_and_parent_drift(
        self,
    ) -> None:
        for case in (
            "database-mode",
            "metadata-hardlink",
            "metadata-mode",
            "metadata-replacement",
            "parent-mode",
        ):
            with self.subTest(case=case), tempfile.TemporaryDirectory() as temporary:
                root = pathlib.Path(temporary).resolve()
                binary, runner_temp, database, metadata = self._fixed_layout(root)
                with (
                    mock.patch.object(codeql_rust_quality.sys, "platform", "linux"),
                    mock.patch.object(
                        codeql_rust_quality, "FIXED_CODEQL_BINARY", binary
                    ),
                    mock.patch.object(
                        codeql_rust_quality, "FIXED_CODEQL_DATABASE", database
                    ),
                    mock.patch.object(
                        codeql_rust_quality, "FIXED_RUNNER_TEMP", runner_temp
                    ),
                ):
                    bindings = codeql_rust_quality._open_fixed_codeql_bindings()
                    try:
                        def mutate_binding(
                            _argv: list[str], **_kwargs: object
                        ) -> BoundedResult:
                            if case == "database-mode":
                                database.chmod(0o720)
                            elif case == "metadata-hardlink":
                                os.link(metadata, root / "metadata-link")
                            elif case == "metadata-mode":
                                metadata.chmod(0o620)
                            elif case == "metadata-replacement":
                                metadata.unlink()
                                metadata.write_text(
                                    "replacement: true\n", encoding="utf-8"
                                )
                                metadata.chmod(0o600)
                            else:
                                runner_temp.chmod(0o720)
                            return BoundedResult(0, b"")

                        with mock.patch.object(
                            codeql_rust_quality,
                            "capture_stdout",
                            side_effect=mutate_binding,
                        ), self.assertRaises(codeql_rust_quality.CodeQLRustQualityError):
                            codeql_rust_quality._run_query(
                                bindings,
                                pathlib.Path("/query.ql"),
                                pathlib.Path("/result.bqrs"),
                            )
                    finally:
                        codeql_rust_quality._close_fixed_codeql_bindings(bindings)

    def test_open_failure_closes_earlier_fixed_binding_descriptor(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary).resolve()
            binary, runner_temp, database, _metadata = self._fixed_layout(root)
            real_open = os.open
            opened_binary: list[int] = []

            def fail_database_open(
                path: os.PathLike[str] | str,
                flags: int,
                *args: object,
                **kwargs: object,
            ) -> int:
                if pathlib.Path(path) == database:
                    raise OSError("synthetic database open failure")
                descriptor = real_open(path, flags, *args, **kwargs)
                if pathlib.Path(path) == binary:
                    opened_binary.append(descriptor)
                return descriptor

            with (
                mock.patch.object(codeql_rust_quality.sys, "platform", "linux"),
                mock.patch.object(codeql_rust_quality, "FIXED_CODEQL_BINARY", binary),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_CODEQL_DATABASE", database
                ),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_RUNNER_TEMP", runner_temp
                ),
                mock.patch.object(
                    codeql_rust_quality.os,
                    "open",
                    side_effect=fail_database_open,
                ),
                self.assertRaisesRegex(
                    codeql_rust_quality.CodeQLRustQualityError,
                    "cannot open fixed Rust CodeQL path binding",
                ),
            ):
                codeql_rust_quality._open_fixed_codeql_bindings()
            self.assertEqual(len(opened_binary), 1)
            with self.assertRaises(OSError):
                os.fstat(opened_binary[0])

    def test_open_failure_after_metadata_closes_every_open_descriptor(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary).resolve()
            binary, runner_temp, database, _metadata = self._fixed_layout(root)
            real_open = os.open
            opened: list[int] = []

            def fail_runner_temp_open(
                path: os.PathLike[str] | str,
                flags: int,
                *args: object,
                **kwargs: object,
            ) -> int:
                if pathlib.Path(path) == runner_temp:
                    raise OSError("synthetic temporary-parent open failure")
                descriptor = real_open(path, flags, *args, **kwargs)
                opened.append(descriptor)
                return descriptor

            with (
                mock.patch.object(codeql_rust_quality.sys, "platform", "linux"),
                mock.patch.object(codeql_rust_quality, "FIXED_CODEQL_BINARY", binary),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_CODEQL_DATABASE", database
                ),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_RUNNER_TEMP", runner_temp
                ),
                mock.patch.object(
                    codeql_rust_quality.os,
                    "open",
                    side_effect=fail_runner_temp_open,
                ),
                self.assertRaisesRegex(
                    codeql_rust_quality.CodeQLRustQualityError,
                    "cannot open fixed Rust CodeQL path binding",
                ),
            ):
                codeql_rust_quality._open_fixed_codeql_bindings()
            self.assertEqual(len(opened), 3)
            for descriptor in opened:
                with self.assertRaises(OSError):
                    os.fstat(descriptor)

    def test_open_failure_reports_secondary_close_failure(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary).resolve()
            binary, runner_temp, database, _metadata = self._fixed_layout(root)
            real_open = os.open
            real_close = os.close
            binary_descriptor = -1

            def fail_database_open(
                path: os.PathLike[str] | str,
                flags: int,
                *args: object,
                **kwargs: object,
            ) -> int:
                nonlocal binary_descriptor
                if pathlib.Path(path) == database:
                    raise OSError("PRIMARY_OPEN_FAILURE")
                descriptor = real_open(path, flags, *args, **kwargs)
                if pathlib.Path(path) == binary:
                    binary_descriptor = descriptor
                return descriptor

            def fail_binary_close(descriptor: int) -> None:
                if descriptor == binary_descriptor:
                    real_close(descriptor)
                    raise OSError("SECONDARY_CLOSE_FAILURE")
                real_close(descriptor)

            with (
                mock.patch.object(codeql_rust_quality.sys, "platform", "linux"),
                mock.patch.object(codeql_rust_quality, "FIXED_CODEQL_BINARY", binary),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_CODEQL_DATABASE", database
                ),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_RUNNER_TEMP", runner_temp
                ),
                mock.patch.object(
                    codeql_rust_quality.os,
                    "open",
                    side_effect=fail_database_open,
                ),
                mock.patch.object(
                    codeql_rust_quality.os,
                    "close",
                    side_effect=fail_binary_close,
                ),
                self.assertRaisesRegex(
                    codeql_rust_quality.CodeQLRustQualityError,
                    "PRIMARY_OPEN_FAILURE.*SECONDARY_CLOSE_FAILURE",
                ),
            ):
                codeql_rust_quality._open_fixed_codeql_bindings()

    def test_open_domain_failure_reports_secondary_close_failure(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary).resolve()
            binary, runner_temp, database, _metadata = self._fixed_layout(root)
            binary.unlink()
            binary.mkdir(mode=0o500)
            real_close = os.close
            binary_descriptor = -1
            real_open = os.open

            def record_binary_open(
                path: os.PathLike[str] | str,
                flags: int,
                *args: object,
                **kwargs: object,
            ) -> int:
                nonlocal binary_descriptor
                descriptor = real_open(path, flags, *args, **kwargs)
                if pathlib.Path(path) == binary:
                    binary_descriptor = descriptor
                return descriptor

            def fail_binary_close(descriptor: int) -> None:
                real_close(descriptor)
                if descriptor == binary_descriptor:
                    raise OSError("SECONDARY_CLOSE_FAILURE")

            with (
                mock.patch.object(codeql_rust_quality.sys, "platform", "linux"),
                mock.patch.object(codeql_rust_quality, "FIXED_CODEQL_BINARY", binary),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_CODEQL_DATABASE", database
                ),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_RUNNER_TEMP", runner_temp
                ),
                mock.patch.object(
                    codeql_rust_quality.os, "open", side_effect=record_binary_open
                ),
                mock.patch.object(
                    codeql_rust_quality.os,
                    "close",
                    side_effect=fail_binary_close,
                ),
                self.assertRaisesRegex(
                    codeql_rust_quality.CodeQLRustQualityError,
                    "regular file.*SECONDARY_CLOSE_FAILURE",
                ),
            ):
                codeql_rust_quality._open_fixed_codeql_bindings()

    def test_open_cleanup_preserves_control_exception(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary).resolve()
            binary, runner_temp, database, _metadata = self._fixed_layout(root)
            real_open = os.open
            real_close = os.close
            binary_descriptor = -1
            interrupt = KeyboardInterrupt("CLEANUP_INTERRUPT")

            def fail_database_open(
                path: os.PathLike[str] | str,
                flags: int,
                *args: object,
                **kwargs: object,
            ) -> int:
                nonlocal binary_descriptor
                if pathlib.Path(path) == database:
                    raise OSError("PRIMARY_OPEN_FAILURE")
                descriptor = real_open(path, flags, *args, **kwargs)
                if pathlib.Path(path) == binary:
                    binary_descriptor = descriptor
                return descriptor

            def interrupt_binary_close(descriptor: int) -> None:
                real_close(descriptor)
                if descriptor == binary_descriptor:
                    raise interrupt

            with (
                mock.patch.object(codeql_rust_quality.sys, "platform", "linux"),
                mock.patch.object(codeql_rust_quality, "FIXED_CODEQL_BINARY", binary),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_CODEQL_DATABASE", database
                ),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_RUNNER_TEMP", runner_temp
                ),
                mock.patch.object(
                    codeql_rust_quality.os, "open", side_effect=fail_database_open
                ),
                mock.patch.object(
                    codeql_rust_quality.os,
                    "close",
                    side_effect=interrupt_binary_close,
                ),
                self.assertRaises(KeyboardInterrupt) as raised,
            ):
                codeql_rust_quality._open_fixed_codeql_bindings()
            self.assertIs(raised.exception, interrupt)
            self.assertIn(
                "PRIMARY_OPEN_FAILURE",
                " ".join(getattr(interrupt, "__notes__", ())),
            )
            with self.assertRaises(OSError):
                os.fstat(binary_descriptor)

    def test_open_primary_control_exception_survives_cleanup_failure(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary).resolve()
            binary, runner_temp, database, _metadata = self._fixed_layout(root)
            real_open = os.open
            real_close = os.close
            binary_descriptor = -1
            interrupt = KeyboardInterrupt("PRIMARY_INTERRUPT")

            def interrupt_database_open(
                path: os.PathLike[str] | str,
                flags: int,
                *args: object,
                **kwargs: object,
            ) -> int:
                nonlocal binary_descriptor
                if pathlib.Path(path) == database:
                    raise interrupt
                descriptor = real_open(path, flags, *args, **kwargs)
                if pathlib.Path(path) == binary:
                    binary_descriptor = descriptor
                return descriptor

            def fail_binary_close(descriptor: int) -> None:
                real_close(descriptor)
                if descriptor == binary_descriptor:
                    raise OSError("SECONDARY_CLOSE_FAILURE")

            with (
                mock.patch.object(codeql_rust_quality.sys, "platform", "linux"),
                mock.patch.object(codeql_rust_quality, "FIXED_CODEQL_BINARY", binary),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_CODEQL_DATABASE", database
                ),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_RUNNER_TEMP", runner_temp
                ),
                mock.patch.object(
                    codeql_rust_quality.os,
                    "open",
                    side_effect=interrupt_database_open,
                ),
                mock.patch.object(
                    codeql_rust_quality.os,
                    "close",
                    side_effect=fail_binary_close,
                ),
                self.assertRaises(KeyboardInterrupt) as raised,
            ):
                codeql_rust_quality._open_fixed_codeql_bindings()
            self.assertIs(raised.exception, interrupt)
            self.assertIn(
                "SECONDARY_CLOSE_FAILURE",
                " ".join(getattr(interrupt, "__notes__", ())),
            )
            with self.assertRaises(OSError):
                os.fstat(binary_descriptor)

    def test_close_bindings_attempts_every_descriptor_and_aggregates(self) -> None:
        bindings = mock.Mock(
            database_metadata_descriptor=11,
            database_descriptor=12,
            runner_temp_descriptor=13,
            codeql_descriptor=14,
        )
        closed: list[int] = []

        def fail_close(descriptor: int) -> None:
            closed.append(descriptor)
            raise OSError(f"synthetic close {descriptor}")

        with mock.patch.object(
            codeql_rust_quality.os, "close", side_effect=fail_close
        ), self.assertRaisesRegex(
            codeql_rust_quality.CodeQLRustQualityError,
            "database-metadata.*database.*temporary-parent.*binary",
        ):
            codeql_rust_quality._close_fixed_codeql_bindings(bindings)
        self.assertEqual(closed, [11, 12, 13, 14])

    def test_close_bindings_preserves_control_exception_and_continues(self) -> None:
        bindings = mock.Mock(
            database_metadata_descriptor=21,
            database_descriptor=22,
            runner_temp_descriptor=23,
            codeql_descriptor=24,
        )
        closed: list[int] = []
        interrupt = KeyboardInterrupt("PRIMARY_INTERRUPT")

        def fail_close(descriptor: int) -> None:
            closed.append(descriptor)
            if descriptor == 21:
                raise interrupt
            if descriptor == 22:
                raise OSError("SECONDARY_CLOSE_FAILURE")

        with mock.patch.object(
            codeql_rust_quality.os, "close", side_effect=fail_close
        ), self.assertRaises(KeyboardInterrupt) as raised:
            codeql_rust_quality._close_fixed_codeql_bindings(bindings)
        self.assertIs(raised.exception, interrupt)
        self.assertEqual(closed, [21, 22, 23, 24])
        self.assertIn(
            "SECONDARY_CLOSE_FAILURE",
            " ".join(getattr(interrupt, "__notes__", ())),
        )

    def test_cleanup_merge_preserves_control_exception(self) -> None:
        interrupt = KeyboardInterrupt("PRIMARY_INTERRUPT")
        codeql_rust_quality._merge_cleanup_failure(
            interrupt, "SECONDARY_CLEANUP_FAILURE"
        )
        self.assertIn(
            "SECONDARY_CLEANUP_FAILURE",
            " ".join(getattr(interrupt, "__notes__", ())),
        )

    def test_database_identity_replacement_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary).resolve()
            binary, runner_temp, database, metadata = self._fixed_layout(root)
            with (
                mock.patch.object(codeql_rust_quality.sys, "platform", "linux"),
                mock.patch.object(codeql_rust_quality, "FIXED_CODEQL_BINARY", binary),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_CODEQL_DATABASE", database
                ),
                mock.patch.object(
                    codeql_rust_quality, "FIXED_RUNNER_TEMP", runner_temp
                ),
            ):
                bindings = codeql_rust_quality._open_fixed_codeql_bindings()
                try:
                    metadata.unlink()
                    database.rmdir()
                    database.mkdir(mode=0o700)
                    replacement_metadata = database / "codeql-database.yml"
                    replacement_metadata.write_text(
                        "replacement: true\n", encoding="utf-8"
                    )
                    replacement_metadata.chmod(0o600)
                    with self.assertRaisesRegex(
                        codeql_rust_quality.CodeQLRustQualityError,
                        "database identity changed",
                    ):
                        codeql_rust_quality._revalidate_fixed_codeql_bindings(
                            bindings
                        )
                finally:
                    codeql_rust_quality._close_fixed_codeql_bindings(bindings)

    def test_bqrs_decode_requires_strict_json_and_empty_stderr(self) -> None:
        bindings = mock.Mock(codeql=pathlib.Path("/codeql"))
        bqrs = pathlib.Path("/result.bqrs")
        valid = b'{"#select":{"tuples":[]}}'
        for stdout in (
            b'{"#select":{"tuples":[],"tuples":[]}}',
            b'{"#select":{"tuples":[[NaN]]}}',
            b'{"#select":{"tuples":[["\xff"]]}}',
        ):
            with self.subTest(stdout=stdout), mock.patch.object(
                codeql_rust_quality,
                "capture_stdout",
                return_value=BoundedResult(0, stdout),
            ), self.assertRaisesRegex(
                codeql_rust_quality.CodeQLRustQualityError,
                "not strict UTF-8 JSON",
            ), mock.patch.object(
                codeql_rust_quality,
                "_revalidate_fixed_codeql_bindings",
            ):
                codeql_rust_quality._decode_query(bindings, bqrs)

        with mock.patch.object(
            codeql_rust_quality,
            "capture_stdout",
            return_value=BoundedResult(
                0, b"warning: synthetic decoder diagnostic\n" + valid
            ),
        ), self.assertRaisesRegex(
            codeql_rust_quality.CodeQLRustQualityError,
            "not strict UTF-8 JSON",
        ), mock.patch.object(
            codeql_rust_quality,
            "_revalidate_fixed_codeql_bindings",
        ):
            codeql_rust_quality._decode_query(bindings, bqrs)

    def test_decode_revalidates_fixed_bindings_before_and_after(self) -> None:
        bindings = mock.Mock(codeql=pathlib.Path("/codeql"))
        valid = b'{"#select":{"tuples":[]}}'
        with mock.patch.object(
            codeql_rust_quality,
            "capture_stdout",
            return_value=BoundedResult(0, valid),
        ), mock.patch.object(
            codeql_rust_quality,
            "_revalidate_fixed_codeql_bindings",
        ) as revalidate:
            self.assertEqual(
                codeql_rust_quality._decode_query(
                    bindings, pathlib.Path("/result.bqrs")
                ),
                [],
            )
        self.assertEqual(revalidate.call_count, 2)

    def test_query_revalidates_fixed_bindings_before_and_after(self) -> None:
        bindings = mock.Mock(
            codeql=pathlib.Path("/codeql"),
            database=pathlib.Path("/database"),
            threads=4, ram_mb=14000,
        )
        with mock.patch.object(
            codeql_rust_quality,
            "capture_stdout",
            return_value=BoundedResult(0, b"query progress\n"),
        ), mock.patch.object(
            codeql_rust_quality.sys.stdout, "write"
        ), mock.patch.object(
            codeql_rust_quality,
            "_revalidate_fixed_codeql_bindings",
        ) as revalidate:
            codeql_rust_quality._run_query(
                bindings,
                pathlib.Path("/query.ql"),
                pathlib.Path("/result.bqrs"),
            )
        self.assertEqual(revalidate.call_count, 2)

    def test_codeql_process_boundaries_fail_closed(self) -> None:
        bindings = mock.Mock(
            codeql=pathlib.Path("/codeql"),
            database=pathlib.Path("/database"),
            threads=4, ram_mb=14000,
        )
        query = pathlib.Path("/query.ql")
        output = pathlib.Path("/result.bqrs")
        for kind in ("timeout", "output_limit"):
            with self.subTest(kind=kind), mock.patch.object(
                codeql_rust_quality,
                "capture_stdout",
                side_effect=BoundedProcessError(kind, f"synthetic {kind}"),
            ), self.assertRaisesRegex(
                codeql_rust_quality.CodeQLRustQualityError,
                rf"failed at {kind} boundary",
            ), mock.patch.object(
                codeql_rust_quality,
                "_revalidate_fixed_codeql_bindings",
            ):
                codeql_rust_quality._run_query(bindings, query, output)

        with mock.patch.object(
            codeql_rust_quality,
            "capture_stdout",
            return_value=BoundedResult(7, b"fatal query diagnostic\n"),
        ), mock.patch.object(
            codeql_rust_quality.sys.stdout, "write"
        ) as write, self.assertRaisesRegex(
            codeql_rust_quality.CodeQLRustQualityError,
            "exited with status 7",
        ), mock.patch.object(
            codeql_rust_quality,
            "_revalidate_fixed_codeql_bindings",
        ):
            codeql_rust_quality._run_query(bindings, query, output)
        write.assert_called_once_with("fatal query diagnostic\n")

        for result, message in (
            (BoundedResult(9, b"fatal decoder diagnostic\n"), "status 9"),
            (
                BoundedProcessError("timeout", "synthetic timeout"),
                "timeout boundary",
            ),
            (
                BoundedProcessError("output_limit", "synthetic output limit"),
                "output_limit boundary",
            ),
        ):
            with self.subTest(result=result), mock.patch.object(
                codeql_rust_quality,
                "capture_stdout",
                side_effect=(result if isinstance(result, Exception) else None),
                return_value=(None if isinstance(result, Exception) else result),
            ), self.assertRaisesRegex(
                codeql_rust_quality.CodeQLRustQualityError,
                message,
            ), mock.patch.object(
                codeql_rust_quality,
                "_revalidate_fixed_codeql_bindings",
            ):
                codeql_rust_quality._decode_query(bindings, output)

    def test_codeql_process_limits_are_fixed(self) -> None:
        bindings = mock.Mock(
            codeql=pathlib.Path("/codeql"),
            database=pathlib.Path("/database"),
            threads=4, ram_mb=14000,
        )
        query = pathlib.Path("/query.ql")
        output = pathlib.Path("/result.bqrs")
        with mock.patch.object(
            codeql_rust_quality,
            "capture_stdout",
            return_value=BoundedResult(0, b"query progress\n"),
        ) as capture, mock.patch.object(
            codeql_rust_quality.sys.stdout, "write"
        ), mock.patch.object(
            codeql_rust_quality,
            "_revalidate_fixed_codeql_bindings",
        ):
            codeql_rust_quality._run_query(bindings, query, output)
        self.assertEqual(
            capture.call_args.kwargs,
            {
                "timeout_seconds": 300,
                "timeout_policy": TimeoutPolicy.STANDARD,
                "maximum_bytes": 4 * 1024 * 1024,
                "stderr": codeql_rust_quality.subprocess.STDOUT,
            },
        )
        self.assertEqual(
            capture.call_args.args[0],
            [
                "/codeql",
                "query",
                "run",
                "--warnings=error",
                "--threads=4",
                "--ram=14000",
                "--database=/database",
                "--output=/result.bqrs",
                "--",
                "/query.ql",
            ],
        )

        for selected, seconds in (
            (codeql_rust_quality.METRICS_QUERY, 1800),
            (codeql_rust_quality.EXTRACTED_PATHS_QUERY, 300),
            (codeql_rust_quality.UNRESOLVED_MACROS_QUERY, 300),
        ):
            with self.subTest(query=selected.name), mock.patch.object(
                codeql_rust_quality, "capture_stdout", return_value=BoundedResult(0, b"")
            ) as capture, mock.patch.object(
                codeql_rust_quality, "_revalidate_fixed_codeql_bindings"
            ):
                codeql_rust_quality._run_query(bindings, selected, output)
            self.assertEqual(capture.call_args.kwargs["timeout_seconds"], seconds)
            self.assertIs(capture.call_args.kwargs["timeout_policy"],
                          TimeoutPolicy.LONG_ANALYSIS if seconds == 1800 else TimeoutPolicy.STANDARD)
            self.assertEqual(capture.call_args.kwargs["maximum_bytes"], 4 * 1024 * 1024)
            self.assertIn("--warnings=error", capture.call_args.args[0])
            self.assertIn("--threads=4", capture.call_args.args[0])
            self.assertIn("--ram=14000", capture.call_args.args[0])

        valid = b'{"#select":{"tuples":[]}}'
        with mock.patch.object(
            codeql_rust_quality,
            "capture_stdout",
            return_value=BoundedResult(0, valid),
        ) as capture, mock.patch.object(
            codeql_rust_quality,
            "_revalidate_fixed_codeql_bindings",
        ):
            self.assertEqual(
                codeql_rust_quality._decode_query(bindings, output), []
            )
        self.assertEqual(
            capture.call_args.kwargs,
            {
                "timeout_seconds": 300,
                "maximum_bytes": 16 * 1024 * 1024,
                "stderr": codeql_rust_quality.subprocess.STDOUT,
            },
        )
        self.assertEqual(
            capture.call_args.args[0],
            [
                "/codeql",
                "bqrs",
                "decode",
                "--format=json",
                "/result.bqrs",
            ],
        )

    def test_query_resources_are_literal_and_not_environment_selected(self) -> None:
        module = ast.parse(
            pathlib.Path(codeql_rust_quality.__file__).read_bytes()
        )
        assignments = {
            target.id: statement.value
            for statement in module.body
            if isinstance(statement, ast.Assign)
            and len(statement.targets) == 1
            and isinstance((target := statement.targets[0]), ast.Name)
        }
        self.assertEqual(
            ast.literal_eval(assignments["CODEQL_QUERY_THREADS"]), 4
        )
        self.assertEqual(
            ast.literal_eval(assignments["CODEQL_QUERY_RAM_MB"]), 14_000
        )
        self.assertIsInstance(assignments["CODEQL_QUERY_THREADS"], ast.Constant)
        self.assertIsInstance(assignments["CODEQL_QUERY_RAM_MB"], ast.Constant)
        for name, value in (("CODEQL_COMMAND_TIMEOUT_SECONDS", 300),
                            ("CODEQL_METRICS_TIMEOUT_SECONDS", 1800)):
            self.assertIsInstance(assignments[name], ast.Constant)
            self.assertEqual(ast.literal_eval(assignments[name]), value)

    def test_tracked_inventory_is_nonempty_and_nul_terminated(self) -> None:
        tracked = codeql_rust_quality.tracked_rust_paths()
        self.assertIn(
            "crates/q-periapt-backends/examples/binding_dk_format_witness.rs",
            tracked,
        )
        self.assertIn(
            "crates/q-periapt-backends/src/concrete_hybrid_kems_04_vector.rs",
            tracked,
        )
        for sdk_source in (
            "research/continuity-openssl-peer/native/src/fixture.rs",
            "research/continuity-openssl-peer/native/src/enrolled_peer.rs",
            "research/continuity-openssl-peer/native/src/journal.rs",
            "research/continuity-openssl-peer/native/src/restart.rs",
            "research/continuity-openssl-peer/native/src/approval.rs",
            "research/continuity-openssl-peer/native/src/resolution.rs",
            "research/continuity-openssl-peer/native/src/witness.rs",
            "research/continuity-openssl-peer/native/src/peer_lifecycle.rs",
            "research/continuity-openssl-peer/native/src/main.rs",
            "bindings/c/ContinuityPackageConsumer/src/first_install/windows_c_tests/effect.rs",
            "crates/q-periapt-sdk-wasm/src/continuity.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/status.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/publication.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/inventory.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/trust.rs",
            "research/continuity-identity-candidate/examples/browser_owned_enrollment.rs",
            "research/continuity-identity-candidate/src/anchor/transport/fetch.rs",
            "research/continuity-identity-candidate/src/browser.rs",
            "research/continuity-identity-candidate/src/browser/roster.rs",
            "research/continuity-identity-candidate/src/browser/credential_requests.rs",
            "research/continuity-identity-candidate/src/enrollment/witness_credential_request_tests.rs",
            "research/continuity-identity-candidate/src/enrollment/witness_recovery_renewal_tests.rs",
            "research/continuity-identity-candidate/src/anchor/pending_recovery.rs",
            "research/continuity-identity-candidate/src/anchor/store/pending_recovery.rs",
            "research/continuity-identity-candidate/src/anchor/store/pending_recovery_tests.rs",
            "research/continuity-identity-candidate/src/durable/pending_recovery.rs",
            "research/continuity-identity-candidate/src/durable/pending_recovery/inspection_tests.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_pending_write.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_pending_continuation.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_policy_renewal/continuation.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_pending_process.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_pending_write/process_loss.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_pending_write/cancellation.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_pending_query.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_pending_write/accounting.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_pending_write/flow.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_pending_write/transport.rs",
            "research/continuity-identity-candidate/src/durable/retired_report/inspect.rs",
            "research/continuity-identity-candidate/src/durable/retired_report/inspect/bootstrap.rs",
            "research/continuity-identity-candidate/src/durable/retired_report/inspect/session.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/pending_recovery.rs",
            "research/continuity-identity-candidate/src/enrollment/pending_recovery.rs",
            "research/continuity-identity-candidate/src/enrollment/witness_pending_write_policy_tests.rs",
            "research/continuity-identity-candidate/src/enrollment/witness_pending_write_recovery_tests.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/pending_recovery.rs",
            "research/continuity-identity-candidate/src/browser/pending_recovery.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/retirement.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/retirement/reports.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/retirement/reports/bootstrap_metadata.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/retirement/reports/session_metadata.rs",
            "research/continuity-identity-candidate/src/browser/retirement.rs",
            "research/continuity-identity-candidate/src/crypto/persistence/browser_retirement.rs",
            "research/continuity-identity-candidate/src/storage/browser/secrets.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/credential_requests.rs",
            "research/continuity-identity-candidate/src/enrollment/renewal/storage.rs",
            "research/continuity-identity-candidate/src/browser/credentials.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/credentials.rs",
            "research/continuity-identity-candidate/src/browser/credentials/continuation.rs",
            "research/continuity-identity-candidate/src/session_exchange/account.rs",
            "research/continuity-identity-candidate/src/session_exchange/tests/account.rs",
            "research/continuity-identity-candidate/src/browser/connections/account.rs",
            "research/continuity-identity-candidate/src/enrollment/recovery.rs",
            "research/continuity-identity-candidate/src/browser/recovery.rs",
            "research/continuity-identity-candidate/src/session_exchange/tests/account/recovery.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/recovery.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/recovery/reports.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/account.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/account/types.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/credentials/continuation.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/credentials/types.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/history.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/roster.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/roster/types.rs",
            "research/continuity-identity-candidate/src/browser/errors.rs",
            "research/continuity-identity-candidate/src/browser/opening.rs",
            "research/continuity-identity-candidate/src/browser/publication.rs",
            "research/continuity-identity-candidate/src/browser/inventory.rs",
            "research/continuity-identity-candidate/src/browser/connections.rs",
            "research/continuity-identity-candidate/src/browser/connections/receiver.rs",
            "research/continuity-identity-candidate/src/browser/http.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/peers.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/connections.rs",
            "research/continuity-identity-candidate/src/session_exchange.rs",
            "research/continuity-identity-candidate/src/session_exchange/control.rs",
            "research/continuity-identity-candidate/src/session_exchange/tests/control.rs",
            "research/continuity-identity-candidate/src/session_exchange/tests/delivery.rs",
            "research/continuity-reference-app/tests/native_device/admission.rs",
            "research/continuity-identity-candidate/src/browser/connections/rekey.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/rekey.rs",
            "research/continuity-identity-candidate/src/session_exchange/client.rs",
            "research/continuity-identity-candidate/src/session_exchange/server.rs",
            "research/continuity-identity-candidate/src/session_exchange/codec.rs",
            "research/continuity-identity-candidate/src/session_exchange/tests.rs",
            "research/continuity-identity-candidate/src/browser_enrollment_probe.rs",
            "research/continuity-identity-candidate/src/installation/opening.rs",
            "research/continuity-identity-candidate/src/storage.rs",
            "research/continuity-identity-candidate/src/storage/browser.rs",
            "research/continuity-identity-candidate/src/storage/native.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_account.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_account_recovery.rs",
            "bindings/c/ContinuityPackageConsumer/src/configuration/tests/roster_policy.rs",
            "bindings/c/ContinuityPackageConsumer/src/peer_configuration.rs",
            "bindings/c/ContinuityPackageConsumer/src/peer_configuration/tests.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/peer_bundle.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/first_account.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/first_connection.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/first_policy.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/first_credential.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/first_expiry.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/policy_request.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/receiver_process.rs",
            "bindings/c/ContinuityPackageConsumer/src/configuration.rs",
            "bindings/c/ContinuityPackageConsumer/src/configuration/tests.rs",
            "bindings/c/ContinuityPackageConsumer/src/first_install.rs",
            "bindings/c/ContinuityPackageConsumer/src/first_install/tests.rs",
            "bindings/c/ContinuityPackageConsumer/tests/first_configuration.rs",
            "research/continuity-identity-candidate/src/anchor/transport/tcp.rs",
            "crates/q-periapt-host-store/src/database_format.rs",
            "crates/q-periapt-host-store/src/filesystem/directory_publication.rs",
            "crates/q-periapt-host-store/src/filesystem/directory_publication/tests.rs",
            "crates/q-periapt-sdk/src/lib.rs",
            "crates/q-periapt-sdk-wasm/src/lib.rs",
            "crates/q-periapt-host-store/src/lib.rs",
            "crates/q-periapt-ffi/src/sdk.rs",
            "bindings/rust/SDKPackageConsumer/src/lib.rs",
            "bindings/c/ContinuityPackageConsumer/tests/enrollment/witness_credential_renewal.rs",
            "bindings/c/ContinuityPackageConsumer/tests/enrollment/witness_policy_expiry.rs",
            "bindings/c/ContinuityPackageConsumer/tests/enrollment/witness_cancellation.rs",
            "bindings/c/ContinuityPackageConsumer/tests/enrollment/witness_commit_error.rs",
            "bindings/c/ContinuityPackageConsumer/src/enrollment/policy.rs",
            "bindings/c/ContinuityPackageConsumer/src/retirement.rs",
            "bindings/c/ContinuityPackageConsumer/src/publication.rs",
            "bindings/c/ContinuityPackageConsumer/tests/retirement.rs",
            "bindings/c/ContinuityPackageConsumer/tests/enrollment/policy_continuation.rs",
            "bindings/c/ContinuityPackageConsumer/tests/enrollment/policy_session.rs",
            "bindings/c/ContinuityPackageConsumer/tests/enrollment/policy_traffic.rs",
            "bindings/c/ContinuityPackageConsumer/tests/enrollment/witness_policy_continuation.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/witness_tls_relay.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/openssl_host.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/credential_cancellation.rs",
            "research/continuity-identity-candidate/src/enrollment/witness_cancellation_tests.rs",
            "research/continuity-identity-candidate/src/bootstrap_bundle/tests/historical.rs",
            "research/continuity-identity-candidate/src/durable/messages/tests/fanout/policy_continuation.rs",
            "research/continuity-identity-candidate/src/durable/rosters/policy_continuation_tests.rs",
            "research/continuity-identity-candidate/src/enrollment/policy_continuation_owner_tests.rs",
            "research/continuity-identity-candidate/src/enrollment/policy_continuation_tests.rs",
            "research/continuity-identity-candidate/src/enrollment/historical_policy_recovery_tests.rs",
            "research/continuity-identity-candidate/src/enrollment/witness_policy_cancellation_tests.rs",
            "research/continuity-identity-candidate/src/enrollment/witness_policy_fanout_tests.rs",
            "research/continuity-identity-candidate/src/enrollment/witness_policy_session_tests.rs",
            "research/continuity-identity-candidate/src/enrollment/witness_policy_transaction_tests.rs",
            "research/continuity-identity-candidate/src/installation/tests/reopen/policy_continuation.rs",
            "research/continuity-identity-candidate/src/session_policy/continuation.rs",
            "research/continuity-identity-candidate/src/session_policy/continuation/tests.rs",
            "research/continuity-identity-candidate/src/anchor/store/policy_renewal.rs",
            "research/continuity-identity-candidate/src/anchor/store/roster_refresh.rs",
            "research/continuity-identity-candidate/src/durable/rosters/peer_roster.rs",
            "research/continuity-identity-candidate/src/durable/rosters/decode_cache.rs",
            "research/continuity-identity-candidate/src/durable/rosters/decode_cache/tests.rs",
            "research/continuity-identity-candidate/src/durable/messages/tests/fanout/archive/committed.rs",
            "research/continuity-identity-candidate/src/enrollment/witness_peer_roster_tests.rs",
            "bindings/c/ContinuityPackageConsumer/src/enrollment/policy/renewal/witness.rs",
            "bindings/c/ContinuityPackageConsumer/src/enrollment/roster_refresh.rs",
            "bindings/c/ContinuityPackageConsumer/tests/enrollment/witness_roster_fanout.rs",
            "research/continuity-identity-candidate/tests/owned_connection/replacement.rs",
            "research/continuity-identity-candidate/tests/owned_connection/publication.rs",
            "research/continuity-identity-candidate/src/anchor/store/lineage.rs",
            "research/continuity-identity-candidate/src/anchor/store/replacement.rs",
            "research/continuity-identity-candidate/src/anchor/store/replacement_tests.rs",
            "research/continuity-identity-candidate/src/anchor/store/replacement_receipt.rs",
            "research/continuity-identity-candidate/src/anchor/store/retired_cleanup.rs",
            "research/continuity-identity-candidate/src/anchor/store/retired_cleanup_tests.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/retired_cleanup.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/retired_cleanup/erasure.rs",
            "research/continuity-identity-candidate/src/crypto/persistence/retirement.rs",
            "research/continuity-identity-candidate/src/enrollment/retirement.rs",
            "research/continuity-identity-candidate/src/enrollment/retired_enrollment_tests.rs",
            "research/continuity-identity-candidate/src/installation/retired/tests/erasure.rs",
            "research/continuity-identity-candidate/src/installation/retired.rs",
            "research/continuity-identity-candidate/src/installation/retired/tests.rs",
            "research/continuity-identity-candidate/src/durable/retired_report.rs",
            "research/continuity-identity-candidate/src/durable/publication.rs",
            "research/continuity-identity-candidate/src/durable/publication/codec.rs",
            "research/continuity-identity-candidate/src/bootstrap/classical_alias_tests.rs",
            "research/continuity-identity-candidate/src/connection_transport/confirmation_tests.rs",
            "research/continuity-identity-candidate/src/crypto/classical_compromise_tests.rs",
            "research/continuity-identity-candidate/src/native_transport/socket/tests.rs",
            "research/continuity-identity-candidate/src/durable/publication/import.rs",
            "research/continuity-identity-candidate/src/directory_lease.rs",
            "research/continuity-reference-app/src/directory_ledger.rs",
            "research/continuity-reference-app/src/bin/q-periapt-prekey-directory.rs",
            "research/continuity-reference-app/tests/native_device/directory_leases.rs",
            "research/continuity-identity-candidate/src/durable/publication/tests.rs",
            "research/continuity-identity-candidate/src/durable/messages/retired.rs",
            "research/continuity-identity-candidate/src/anchor/store/retired_report.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_replacement.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_replacement/codec.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_replacement/receipt.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_replacement_tests.rs",
            "research/continuity-identity-candidate/src/anchor/store/image_version.rs",
            "research/continuity-identity-candidate/src/anchor/store/image_codec.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/support.rs",
            "research/continuity-identity-candidate/src/enrollment/account_root.rs",
            "research/continuity-identity-candidate/src/enrollment/account_root/tests.rs",
            "research/continuity-identity-candidate/src/enrollment/account_root/process.rs",
            "research/continuity-identity-candidate/src/durable/rosters/peer_retirement.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/peer_retirement.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/peer_retirement_process.rs",
            "research/continuity-identity-candidate/src/account_authority.rs",
            "research/continuity-identity-candidate/src/account_authority/codec.rs",
            "research/continuity-identity-candidate/src/account_authority/runtime.rs",
            "research/continuity-identity-candidate/src/account_authority/tests.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/account_authority.rs",
            "research/continuity-identity-candidate/src/durable/account_authority.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/journal_authority.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/journal_authority/recovery.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_freeze_tests.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_freeze_tests/process.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_freeze_tests/receipt.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_freeze_tests/recovery.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_freeze_tests/refresh.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_replacement/freeze.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_replacement/freeze/codec.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_replacement/freeze/receipt.rs",
            "research/continuity-identity-candidate/src/account_authority/preparation.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_replacement/freeze/plan.rs",
            "research/continuity-identity-candidate/src/account_authority/closure.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_closure_tests.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_closure_tests/recovery.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_replacement/closure.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_replacement/closure/receipt.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_replacement/preparation_closure.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_replacement/preparation_closure/receipt.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/account_preparation/closure.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/account_preparation/closure/recovery.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/account_preparation/transition.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/account_preparation/transition/support.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/transfer.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/transfer/codec.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/transfer/parent.rs",
            "research/continuity-identity-candidate/src/enrollment/account_root/transition.rs",
            "research/continuity-identity-candidate/src/enrollment/account_root/transition_tests.rs",
            "research/continuity-identity-candidate/src/enrollment/account_root/transition_tests/process.rs",
            "research/continuity-identity-candidate/src/enrollment/account_root/transition_tests/support.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_authority.rs",
            "research/continuity-identity-candidate/src/enrollment/account_authority.rs",
            "research/continuity-identity-candidate/src/enrollment/account_root/registry_activation_tests.rs",
            "research/continuity-identity-candidate/src/enrollment/managed_policy_tests.rs",
            "research/continuity-identity-candidate/src/enrollment/managed_renewal_tests.rs",
            "research/continuity-identity-candidate/src/enrollment/managed_roster_tests.rs",
            "research/continuity-identity-candidate/src/installation/admission.rs",
            "research/continuity-identity-candidate/src/installation/tests/reopen/account_authority.rs",
            "research/continuity-identity-candidate/src/enrollment/witness_policy_session_managed_tests.rs",
            "bindings/c/ContinuityPackageConsumer/src/account_authority.rs",
            "bindings/c/ContinuityPackageConsumer/src/account_authority/tests.rs",
            "bindings/c/ContinuityPackageConsumer/tests/managed.rs",
            "bindings/c/ContinuityPackageConsumer/src/configuration/tests/account_authority.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/account_preparation.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/account_preparation/recovery.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/account_preparation/process.rs",
            "bindings/c/ContinuityPackageConsumer/src/enrollment/credential_request.rs",
            "bindings/c/ContinuityPackageConsumer/src/enrollment/pending_recovery.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_policy_renewal/credential.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_policy_renewal/joint.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_policy_renewal/joint_issuer.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_policy_renewal/joint_witness.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_policy_renewal/joint_witness_authority.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_policy_renewal/joint_cycle.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/credential_request.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/first_policy_credential.rs",
            "research/continuity-identity-candidate/src/anchor/store/policy_renewal/credential_cycle_crash_tests.rs",
            "research/continuity-identity-candidate/src/anchor/store/policy_renewal/credential_cycle_tests.rs",
            "research/continuity-identity-candidate/src/anchor/store/renewal/independent_policy.rs",
            "research/continuity-identity-candidate/src/enrollment/witness_policy_credential_cycle_process_tests.rs",
            "research/continuity-identity-candidate/src/enrollment/witness_policy_credential_cycle_retirement_tests.rs",
            "research/continuity-identity-candidate/src/enrollment/witness_policy_credential_cycle_tests.rs",
            "research/continuity-identity-candidate/src/durable/messages/tests/classical_alias.rs",
            "research/continuity-identity-candidate/src/durable/messages/tests/reservation_disclosure/aggregate_copy.rs",
        ):
            with self.subTest(source=sdk_source):
                self.assertIn(sdk_source, tracked)
        self.assertEqual(
            len(tracked), codeql_rust_quality.EXPECTED_TRACKED_RUST_SOURCE_COUNT
        )
        with self.assertRaisesRegex(
            codeql_rust_quality.CodeQLRustQualityError, "not NUL terminated"
        ):
            codeql_rust_quality._decode_nul_paths(b"a.rs")

    def test_paper_snapshots_preserve_the_full_extraction_and_current_source_inventory(self) -> None:
        tracked = codeql_rust_quality.tracked_rust_paths()
        pinned = codeql_rust_quality.pinned_archive_sources()
        self.assertEqual(len(pinned), 74)
        self.assertEqual(len(tracked - pinned.keys()), 1192)
        self.assertEqual(len(tracked), 1266)
        self.assertEqual(set(codeql_rust_quality.LATENCY_ARCHIVE_SOURCES), {
            "paper/continuity/artifacts/latency/harness/delivery/src/fixture.rs",
            "paper/continuity/artifacts/latency/harness/delivery/src/main.rs",
            "paper/continuity/artifacts/latency/harness/primitives/src/main.rs",
        })
        self.assertEqual(set(codeql_rust_quality.EXPERIMENT_ARCHIVE_SOURCES), {
            "paper/continuity/artifacts/experiment-completion/harness/delivery_fixture.rs",
            "paper/continuity/artifacts/experiment-completion/harness/delivery_main.rs",
            "paper/continuity/artifacts/experiment-completion/harness/parameter_sweep.rs",
        })
        self.assertEqual({source.source_commit for source in codeql_rust_quality.EXPERIMENT_ARCHIVE_SOURCES.values()},
                         {"2fa8bedfed3a5548c9b330d518994356f84215e9"})
        umask_test = "services/q-periapt-policy-agent/tests/private_file_umask.rs"
        self.assertIn(umask_test, tracked)
        self.assertEqual(codeql_rust_quality.validate_archive_inventory(codeql_rust_quality.REPOSITORY_ROOT, tracked), frozenset(pinned))
        metrics = clean_metrics(len(tracked))
        codeql_rust_quality.validate_extraction_quality(tracked, tracked, metrics)
        report_sources = ("crates/q-periapt-cli/src/report_file/private_stage.rs",
                          "crates/q-periapt-cli/src/report_file/access_tests.rs")
        self.assertTrue(set(report_sources) <= tracked)
        provider_source = "crates/q-periapt-rustls/src/ring_base.rs"
        self.assertIn(provider_source, tracked)
        owner_wait_sources = (
            "research/continuity-identity-candidate/tests/owned_connection/process_wait.rs",
            "research/continuity-identity-candidate/tests/process_wait.rs",
        )
        self.assertTrue(set(owner_wait_sources) <= tracked - pinned.keys())
        for relative in (*pinned, umask_test, *report_sources, provider_source, *owner_wait_sources):
            with self.subTest(snapshot=relative), self.assertRaisesRegex(
                codeql_rust_quality.CodeQLRustQualityError, "successfully extracted path set differs"
            ):
                codeql_rust_quality.validate_extraction_quality(tracked, tracked - {relative}, metrics)

    def test_same_count_archive_substitution_is_rejected(self) -> None:
        tracked = codeql_rust_quality.tracked_rust_paths()
        pinned = codeql_rust_quality.pinned_archive_sources()
        for relative in pinned:
            paths = (tracked - {relative}) | {relative.removesuffix(".rs") + "_replacement.rs"}
            raw = b"".join(path.encode() + b"\0" for path in sorted(paths))
            with self.subTest(snapshot=relative), mock.patch.object(
                codeql_rust_quality, "run_git_bytes", return_value=raw
            ), self.assertRaisesRegex(codeql_rust_quality.CodeQLRustQualityError, "path inventory differs"):
                codeql_rust_quality.tracked_rust_paths()
        current = "crates/q-periapt-backends/src/contextbound_key.rs"
        paths = (tracked - {current}) | {codeql_rust_quality.ARCHIVE_ROOT + "/unreviewed/source/new.rs"}
        raw = b"".join(path.encode() + b"\0" for path in sorted(paths))
        with mock.patch.object(codeql_rust_quality, "run_git_bytes", return_value=raw), \
                self.assertRaisesRegex(codeql_rust_quality.CodeQLRustQualityError, "path inventory differs"):
            codeql_rust_quality.tracked_rust_paths()

    def _copy_paper_archive_fixture(self, root: pathlib.Path) -> frozenset[str]:
        pinned = codeql_rust_quality.pinned_archive_sources()
        paths = [*pinned, *codeql_rust_quality.LATENCY_ARCHIVE_MANIFESTS,
                 *(f"{codeql_rust_quality.ARCHIVE_ROOT}/{name}/SOURCE_PINS.json"
                            for name in codeql_rust_quality.PAPER_ARCHIVE_PACKETS)]
        for relative in paths:
            destination = root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(codeql_rust_quality.REPOSITORY_ROOT / relative, destination)
        return frozenset(pinned)

    def test_each_paper_snapshot_rejects_changed_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary).resolve()
            tracked = self._copy_paper_archive_fixture(root)
            for relative in sorted(tracked):
                path = root / relative
                original = path.read_bytes()
                path.write_bytes(original + b"\n// changed archive source\n")
                with self.subTest(snapshot=relative), self.assertRaisesRegex(ValueError, "source bytes differ"):
                    codeql_rust_quality.validate_archive_inventory(root, tracked)
                path.write_bytes(original)

    def test_archive_pins_cannot_be_rewritten_to_admit_other_snapshots(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary).resolve()
            tracked = self._copy_paper_archive_fixture(root)
            for name in codeql_rust_quality.PAPER_ARCHIVE_PACKETS:
                path = root / codeql_rust_quality.ARCHIVE_ROOT / name / "SOURCE_PINS.json"
                original = path.read_bytes()
                path.write_bytes(original + b"\n")
                with self.subTest(packet=name), self.assertRaisesRegex(ValueError, "pin manifest differs"):
                    codeql_rust_quality.validate_archive_inventory(root, tracked)
                path.write_bytes(original)

    def test_measurement_archives_require_exact_recipes_and_refuse_new_roots(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary).resolve()
            tracked = self._copy_paper_archive_fixture(root)
            for relative in codeql_rust_quality.LATENCY_ARCHIVE_MANIFESTS:
                path = root / relative
                original = path.read_bytes()
                for changed in (original + b"\n", b"[workspace]\n"):
                    path.write_bytes(changed)
                    with self.subTest(manifest=relative), self.assertRaisesRegex(ValueError, "manifest bytes differ"):
                        codeql_rust_quality.validate_archive_inventory(root, tracked)
                path.write_bytes(original)
            for directory in (codeql_rust_quality.LATENCY_ARCHIVE_ROOT,
                              codeql_rust_quality.LATENCY_ARCHIVE_ROOT + "/harness",
                              codeql_rust_quality.LATENCY_ARCHIVE_ROOT + "/harness/delivery/src",
                              codeql_rust_quality.EXPERIMENT_ARCHIVE_ROOT,
                              codeql_rust_quality.EXPERIMENT_ARCHIVE_ROOT + "/harness"):
                path = root / directory / "Cargo.toml"
                path.write_text("[workspace]\n")
                with self.subTest(directory=directory), self.assertRaisesRegex(ValueError, "has a Cargo manifest"):
                    codeql_rust_quality.validate_archive_inventory(root, tracked)
                path.unlink()
            for archive_root in (codeql_rust_quality.LATENCY_ARCHIVE_ROOT,
                                 codeql_rust_quality.EXPERIMENT_ARCHIVE_ROOT):
                unexpected = archive_root + "/harness/unreviewed.rs"
                with self.subTest(archive=archive_root), self.assertRaisesRegex(ValueError, "path inventory differs"):
                    codeql_rust_quality.validate_archive_inventory(root, tracked | {unexpected})

    def test_archive_roots_reject_cargo_manifests_and_source_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary).resolve()
            tracked = self._copy_paper_archive_fixture(root)
            relative = sorted(tracked)[0]
            source = root / relative
            for directory in (root / codeql_rust_quality.ARCHIVE_ROOT,
                              root / codeql_rust_quality.ARCHIVE_ROOT / "ack",
                              root / codeql_rust_quality.ARCHIVE_ROOT / "ack/source",
                              source.parent):
                manifest = directory / "Cargo.toml"
                manifest.write_text('[package]\nname = "unexpected"\nversion = "0.1.0"\n')
                with self.subTest(directory=directory), self.assertRaisesRegex(ValueError, "Cargo manifest"):
                    codeql_rust_quality.validate_archive_inventory(root, tracked)
                manifest.unlink()
            original = source.read_bytes()
            replacement = root / "replacement.rs"
            replacement.write_bytes(original)
            source.unlink()
            source.symlink_to(replacement)
            with self.assertRaisesRegex(ValueError, "safely open|symlink"):
                codeql_rust_quality.validate_archive_inventory(root, tracked)

    def test_tracked_inventory_still_rejects_missing_or_added_lifecycle_sources(self) -> None:
        tracked = sorted(codeql_rust_quality.tracked_rust_paths())
        required = (
            "services/q-periapt-policy-agent/tests/private_file_umask.rs",
            "research/continuity-identity-candidate/src/crypto/sdk_policy.rs",
            "research/continuity-identity-candidate/src/crypto/sdk_policy/tests.rs",
            "research/continuity-reference-app/src/auth.rs",
            "research/continuity-reference-app/src/http/enrollment.rs",
            "research/continuity-reference-app/src/sdk_authority/operations.rs",
            "research/continuity-reference-app/src/store/enrollment/reapproval.rs",
            "research/continuity-openssl-peer/native/src/fixture.rs",
            "research/continuity-openssl-peer/native/src/enrolled_peer.rs",
            "research/continuity-openssl-peer/native/src/journal.rs",
            "research/continuity-openssl-peer/native/src/resolution.rs",
            "research/continuity-openssl-peer/native/src/witness.rs",
            "research/continuity-openssl-peer/native/src/peer_lifecycle.rs",
            "research/continuity-openssl-peer/native/src/main.rs",
            "bindings/c/ContinuityPackageConsumer/src/first_install/windows_c_tests/effect.rs",
            'crates/q-periapt-cli/src/scanner.rs',
            'crates/q-periapt-cli/src/scanner/tests.rs',
            'bindings/c/ContinuityPackageConsumer/tests/common/android_account.rs',
            'bindings/c/ContinuityPackageConsumer/tests/common/android_account_recovery.rs',
            'bindings/c/ContinuityPackageConsumer/tests/common/android_replacement_traffic.rs',
            'bindings/c/ContinuityPackageConsumer/tests/common/android_retirement.rs',
            'bindings/c/ContinuityPackageConsumer/tests/common/android_retirement_android.rs',
            'bindings/c/ContinuityPackageConsumer/tests/common/android_root_owned.rs',
            'bindings/c/ContinuityPackageConsumer/tests/common/android_root_target.rs',
            'bindings/c/ContinuityPackageConsumer/tests/common/android_root_alternatives.rs',
            'bindings/c/ContinuityPackageConsumer/tests/common/android_root_traffic.rs',
            'bindings/c/ContinuityPackageConsumer/tests/common/android_policy_renewal/local_roster.rs',
            'bindings/c/ContinuityPackageConsumer/tests/common/android_policy_renewal/roster.rs',
            'bindings/c/ContinuityPackageConsumer/tests/common/android_roster_local.rs',
            'bindings/c/ContinuityPackageConsumer/tests/common/android_roster_peer.rs',
            'bindings/c/ContinuityPackageConsumer/tests/common/android_roster_traffic.rs',
            "research/continuity-identity-candidate/src/enrollment/witness_recovery_renewal_tests.rs",
            "research/continuity-identity-candidate/src/anchor/pending_recovery.rs",
            "research/continuity-identity-candidate/src/anchor/store/pending_recovery.rs",
            "research/continuity-identity-candidate/src/anchor/store/pending_recovery_tests.rs",
            "research/continuity-identity-candidate/src/durable/pending_recovery.rs",
            "research/continuity-identity-candidate/src/durable/pending_recovery/inspection_tests.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_pending_write.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_pending_continuation.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_policy_renewal/continuation.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_pending_process.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_pending_write/process_loss.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_pending_write/cancellation.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_pending_query.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_pending_write/accounting.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_pending_write/flow.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_pending_write/transport.rs",
            "research/continuity-identity-candidate/src/durable/retired_report/inspect.rs",
            "research/continuity-identity-candidate/src/durable/retired_report/inspect/bootstrap.rs",
            "research/continuity-identity-candidate/src/durable/retired_report/inspect/session.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/pending_recovery.rs",
            "research/continuity-identity-candidate/src/enrollment/pending_recovery.rs",
            "research/continuity-identity-candidate/src/enrollment/witness_pending_write_policy_tests.rs",
            "research/continuity-identity-candidate/src/enrollment/witness_pending_write_recovery_tests.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/pending_recovery.rs",
            "research/continuity-identity-candidate/src/browser/pending_recovery.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/retirement.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/retirement/reports.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/retirement/reports/bootstrap_metadata.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/retirement/reports/session_metadata.rs",
            "research/continuity-identity-candidate/src/browser/retirement.rs",
            "research/continuity-identity-candidate/src/crypto/persistence/browser_retirement.rs",
            "research/continuity-identity-candidate/src/storage/browser/secrets.rs",
            "research/continuity-identity-candidate/src/browser/credentials/continuation.rs",
            "research/continuity-identity-candidate/src/session_exchange/account.rs",
            "research/continuity-identity-candidate/src/session_exchange/tests/account.rs",
            "research/continuity-identity-candidate/src/browser/connections/account.rs",
            "research/continuity-identity-candidate/src/enrollment/recovery.rs",
            "research/continuity-identity-candidate/src/browser/recovery.rs",
            "research/continuity-identity-candidate/src/session_exchange/tests/account/recovery.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/recovery.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/recovery/reports.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/account.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/account/types.rs",
            "crates/q-periapt-sdk-wasm/src/continuity/credentials/continuation.rs",
            "bindings/c/ContinuityPackageConsumer/tests/enrollment/policy_session.rs",
            'bindings/c/ContinuityPackageConsumer/tests/common/android_roster_witness.rs',
            "bindings/c/ContinuityPackageConsumer/src/peer_configuration.rs",
            "bindings/c/ContinuityPackageConsumer/src/peer_configuration/tests.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/peer_bundle.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/first_account.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/first_connection.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/first_policy.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/first_credential.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/first_expiry.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/policy_request.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/receiver_process.rs",
            "bindings/c/ContinuityPackageConsumer/src/configuration.rs",
            "bindings/c/ContinuityPackageConsumer/src/configuration/tests.rs",
            "bindings/c/ContinuityPackageConsumer/src/first_install.rs",
            "bindings/c/ContinuityPackageConsumer/src/first_install/tests.rs",
            "bindings/c/ContinuityPackageConsumer/tests/first_configuration.rs",
            "research/continuity-identity-candidate/src/anchor/transport/tcp.rs",
            "crates/q-periapt-host-store/src/database_format.rs",
            "crates/q-periapt-host-store/src/filesystem/directory_publication.rs",
            "crates/q-periapt-host-store/src/filesystem/directory_publication/tests.rs",
            "bindings/c/ContinuityPackageConsumer/src/retirement.rs",
            "bindings/c/ContinuityPackageConsumer/src/publication.rs",
            "bindings/c/ContinuityPackageConsumer/tests/retirement.rs",
            "research/continuity-identity-candidate/src/durable/rosters/peer_roster.rs",
            "research/continuity-identity-candidate/src/durable/rosters/decode_cache.rs",
            "research/continuity-identity-candidate/src/durable/rosters/decode_cache/tests.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/openssl_host.rs",
            "research/continuity-identity-candidate/tests/owned_connection/replacement.rs",
            "research/continuity-identity-candidate/tests/owned_connection/publication.rs",
            "research/continuity-identity-candidate/src/anchor/store/lineage.rs",
            "research/continuity-identity-candidate/src/anchor/store/replacement.rs",
            "research/continuity-identity-candidate/src/anchor/store/replacement_tests.rs",
            "research/continuity-identity-candidate/src/anchor/store/replacement_receipt.rs",
            "research/continuity-identity-candidate/src/anchor/store/retired_cleanup.rs",
            "research/continuity-identity-candidate/src/anchor/store/retired_cleanup_tests.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/retired_cleanup.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/retired_cleanup/erasure.rs",
            "research/continuity-identity-candidate/src/crypto/persistence/retirement.rs",
            "research/continuity-identity-candidate/src/enrollment/retirement.rs",
            "research/continuity-identity-candidate/src/enrollment/retired_enrollment_tests.rs",
            "research/continuity-identity-candidate/src/installation/retired/tests/erasure.rs",
            "research/continuity-identity-candidate/src/installation/retired.rs",
            "research/continuity-identity-candidate/src/installation/retired/tests.rs",
            "research/continuity-identity-candidate/src/durable/retired_report.rs",
            "research/continuity-identity-candidate/src/durable/publication.rs",
            "research/continuity-identity-candidate/src/durable/publication/codec.rs",
            "research/continuity-identity-candidate/src/bootstrap/classical_alias_tests.rs",
            "research/continuity-identity-candidate/src/connection_transport/confirmation_tests.rs",
            "research/continuity-identity-candidate/src/crypto/classical_compromise_tests.rs",
            "research/continuity-identity-candidate/src/native_transport/socket/tests.rs",
            "research/continuity-identity-candidate/src/durable/publication/import.rs",
            "research/continuity-identity-candidate/src/directory_lease.rs",
            "research/continuity-reference-app/src/directory_ledger.rs",
            "research/continuity-reference-app/src/bin/q-periapt-prekey-directory.rs",
            "research/continuity-reference-app/tests/native_device/directory_leases.rs",
            "research/continuity-identity-candidate/src/durable/publication/tests.rs",
            "research/continuity-identity-candidate/src/durable/messages/retired.rs",
            "research/continuity-identity-candidate/src/anchor/store/retired_report.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_replacement.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_replacement/codec.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_replacement/receipt.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_replacement_tests.rs",
            "research/continuity-identity-candidate/src/anchor/store/image_version.rs",
            "research/continuity-identity-candidate/src/anchor/store/image_codec.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/support.rs",
            "research/continuity-identity-candidate/src/enrollment/account_root.rs",
            "research/continuity-identity-candidate/src/enrollment/account_root/tests.rs",
            "research/continuity-identity-candidate/src/enrollment/account_root/process.rs",
            "research/continuity-identity-candidate/src/durable/rosters/peer_retirement.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/peer_retirement.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/peer_retirement_process.rs",
            "research/continuity-identity-candidate/src/account_authority.rs",
            "research/continuity-identity-candidate/src/account_authority/codec.rs",
            "research/continuity-identity-candidate/src/account_authority/runtime.rs",
            "research/continuity-identity-candidate/src/account_authority/tests.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/account_authority.rs",
            "research/continuity-identity-candidate/src/durable/account_authority.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/journal_authority.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/journal_authority/recovery.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_freeze_tests.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_freeze_tests/process.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_freeze_tests/receipt.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_freeze_tests/recovery.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_freeze_tests/refresh.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_replacement/freeze.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_replacement/freeze/codec.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_replacement/freeze/receipt.rs",
            "research/continuity-identity-candidate/src/account_authority/preparation.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_replacement/freeze/plan.rs",
            "research/continuity-identity-candidate/src/account_authority/closure.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_closure_tests.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_closure_tests/recovery.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_replacement/closure.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_replacement/closure/receipt.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_replacement/preparation_closure.rs",
            "research/continuity-identity-candidate/src/anchor/store/account_replacement/preparation_closure/receipt.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/account_preparation/closure.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/account_preparation/closure/recovery.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/account_preparation/transition.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/account_preparation/transition/support.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/transfer.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/transfer/codec.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/transfer/parent.rs",
            "research/continuity-identity-candidate/src/enrollment/account_root/transition.rs",
            "research/continuity-identity-candidate/src/enrollment/account_root/transition_tests.rs",
            "research/continuity-identity-candidate/src/enrollment/account_root/transition_tests/process.rs",
            "research/continuity-identity-candidate/src/enrollment/account_root/transition_tests/support.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_authority.rs",
            "research/continuity-identity-candidate/src/enrollment/account_authority.rs",
            "research/continuity-identity-candidate/src/enrollment/account_root/registry_activation_tests.rs",
            "research/continuity-identity-candidate/src/enrollment/managed_policy_tests.rs",
            "research/continuity-identity-candidate/src/enrollment/managed_renewal_tests.rs",
            "research/continuity-identity-candidate/src/enrollment/managed_roster_tests.rs",
            "research/continuity-identity-candidate/src/installation/admission.rs",
            "research/continuity-identity-candidate/src/installation/tests/reopen/account_authority.rs",
            "research/continuity-identity-candidate/src/enrollment/witness_policy_session_managed_tests.rs",
            "bindings/c/ContinuityPackageConsumer/src/account_authority.rs",
            "bindings/c/ContinuityPackageConsumer/src/account_authority/tests.rs",
            "bindings/c/ContinuityPackageConsumer/tests/managed.rs",
            "bindings/c/ContinuityPackageConsumer/src/configuration/tests/account_authority.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/account_preparation.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/account_preparation/recovery.rs",
            "research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/account_preparation/process.rs",
            "bindings/c/ContinuityPackageConsumer/src/enrollment/credential_request.rs",
            "bindings/c/ContinuityPackageConsumer/src/enrollment/pending_recovery.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_policy_renewal/credential.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_policy_renewal/joint.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_policy_renewal/joint_issuer.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_policy_renewal/joint_witness.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_policy_renewal/joint_witness_authority.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/android_policy_renewal/joint_cycle.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/credential_request.rs",
            "bindings/c/ContinuityPackageConsumer/tests/common/first_policy_credential.rs",
            "research/continuity-identity-candidate/src/anchor/store/policy_renewal/credential_cycle_crash_tests.rs",
            "research/continuity-identity-candidate/src/anchor/store/policy_renewal/credential_cycle_tests.rs",
            "research/continuity-identity-candidate/src/anchor/store/renewal/independent_policy.rs",
            "research/continuity-identity-candidate/src/enrollment/witness_policy_credential_cycle_process_tests.rs",
            "research/continuity-identity-candidate/src/enrollment/witness_policy_credential_cycle_retirement_tests.rs",
            "research/continuity-identity-candidate/src/enrollment/witness_policy_credential_cycle_tests.rs",
            "research/continuity-identity-candidate/src/durable/messages/tests/classical_alias.rs",
            "research/continuity-identity-candidate/src/durable/messages/tests/reservation_disclosure/aggregate_copy.rs",
        )
        for missing in required:
            self.assertIn(missing, tracked)
        changed = [[p for p in tracked if p != missing] for missing in required]
        for paths in (*changed, tracked + ["unexpected.rs"]):
            raw = b"".join(p.encode() + b"\0" for p in paths)
            with self.subTest(paths=len(paths)), mock.patch.object(
                codeql_rust_quality, "run_git_bytes", return_value=raw
            ), self.assertRaisesRegex(codeql_rust_quality.CodeQLRustQualityError,
                                     f"tracked Rust source count must be {codeql_rust_quality.EXPECTED_TRACKED_RUST_SOURCE_COUNT}"):
                codeql_rust_quality.tracked_rust_paths()

    def test_witness_handoff_inventory_requires_each_new_source(self) -> None:
        tracked = sorted(codeql_rust_quality.tracked_rust_paths())
        required = (
            'research/continuity-identity-candidate/src/durable/write_intent/account_root/witness/preparation/next_attempt.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/next_attempt/managed.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/next_attempt/managed/process.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/next_attempt/managed/successive.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/next_attempt/managed/successive/process.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/next_attempt/managed/sync.rs',
            'research/continuity-identity-candidate/src/enrollment/managed_root/transferred/next_attempt.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/account_root/witness/lineage.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/account_root/witness/next_attempt.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred/next_attempt.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/next_attempt/client.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/next_attempt/client/faults.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/next_attempt/client/process.rs',
            'research/continuity-identity-candidate/src/anchor/store/account_replacement/transferred/plan/target.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/next_attempt.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/next_attempt/support.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/next_attempt/faults.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/next_attempt/process.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/next_attempt/process_inputs.rs',
            'research/continuity-identity-candidate/src/account_authority/transferred.rs',
            'research/continuity-identity-candidate/src/account_authority/transferred/codec.rs',
            'research/continuity-identity-candidate/src/account_authority/transferred/operations.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/account_root/witness/preparation.rs',
            'research/continuity-identity-candidate/src/enrollment/managed_root/transferred.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/managed.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/managed/activation.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/managed/admission.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/managed/process.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/managed/recovery.rs',
            'research/continuity-identity-candidate/src/durable/retired_report/transferred.rs',
            'research/continuity-identity-candidate/src/durable/retired_report/transferred/authority.rs',
            'research/continuity-identity-candidate/src/durable/retired_report/transferred/control.rs',
            'research/continuity-identity-candidate/src/durable/retired_report/transferred/control/codec.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/parent_cleanup.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/pending.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/mixed_cleanup.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/parent_cleanup/faults.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/parent_cleanup/process.rs',
            'research/continuity-identity-candidate/src/enrollment/retirement/codec.rs',
            'research/continuity-identity-candidate/src/enrollment/retirement/signer.rs',
            'research/continuity-identity-candidate/src/enrollment/retirement/transferred.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/client_cleanup.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/client_cleanup/faults.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/client_cleanup/process.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/client_cleanup/sync.rs',
            'research/continuity-identity-candidate/src/installation/retired/report.rs',
            'research/continuity-identity-candidate/src/installation/retired/terminal.rs',
            'research/continuity-identity-candidate/src/installation/retired/transferred.rs',
            'research/continuity-identity-candidate/src/anchor/store/retired_transfer.rs',
            'research/continuity-identity-candidate/src/anchor/store/retired_transfer/codec.rs',
            'research/continuity-identity-candidate/src/anchor/store/retired_transfer/record.rs',
            'research/continuity-identity-candidate/src/anchor/store/retired_transfer/operations.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_account_decision_tests/cleanup.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_account_decision_tests/cleanup_process.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/cleanup.rs',
            'research/continuity-identity-candidate/src/account_authority/tests/transferred.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/registry.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/registry/recovery.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/registry/process.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/registry/association.rs',
            'research/continuity-identity-candidate/src/anchor/store/account_replacement/transferred/plan.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/preparation.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/target_activation.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/process.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/process_inputs.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/codec.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred/transaction.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/fixture.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/policy.rs',
            'research/continuity-identity-candidate/src/enrollment/account_root/transferred_tests/recovery.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/account_root/codec.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/account_root/witness.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/account_root/witness/owner.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/account_root/witness/transaction.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/witness.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/witness/validation.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/witness/recovery.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/account_root/tests/witness/process.rs',
            'research/continuity-identity-candidate/src/anchor/store/account_replacement/transferred.rs',
            'research/continuity-identity-candidate/src/anchor/store/account_replacement/transferred/codec.rs',
            'research/continuity-identity-candidate/src/anchor/store/account_replacement/transferred/record.rs',
            'research/continuity-identity-candidate/src/anchor/store/account_replacement/transferred/store.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_account_decision_tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_account_decision_tests/coverage.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_account_decision_tests/process.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_account_decision_tests/recovery.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_account_decision_tests/validation.rs',
            'research/continuity-identity-candidate/src/anchor/store/account_replacement/freeze/transferred.rs',
            'research/continuity-identity-candidate/src/anchor/store/account_replacement/freeze/transferred/codec.rs',
            'research/continuity-identity-candidate/src/anchor/store/account_replacement/freeze/transferred/store.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_account_freeze_tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_account_freeze_tests/coverage.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_account_freeze_tests/recovery.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_account_freeze_tests/process.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff/codec.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff/history.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff/history/tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff/import.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff/import/activation.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff/import/activation/adoption.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff/import/activation/authorization.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff/import/activation/authorization/record.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff/import/activation/authorization/transaction.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff/import/activation/inherited.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff/import/activation/source.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff/import/approval.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff/import/storage.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff/import/testing.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff/retirement.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_activation_recovery_tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_activation_tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_adoption_tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_client_authorization_tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_client_authorization_recovery_tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_client_authorization_validation_tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_successive_source_tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff/import/archive.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff/import/archive/source.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_successive_activation_tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_successive_activation_tests/recovery.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_successive_activation_tests/process.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_successive_activation_tests/sync.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_successive_activation_tests/validation.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_successive_import_tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_successive_import_tests/recovery.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_successive_import_tests/validation.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff/import/source_control.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff/import/source_control/codec.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_successive_freeze_tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_successive_freeze_tests/faults.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_successive_freeze_tests/process.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_history_integration_tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_import_recovery_tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_import_tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_import_validation_tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_lifecycle_tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_retirement_recovery_tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_retirement_tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_source.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_source_tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/image_authority.rs',
            'research/continuity-identity-candidate/src/anchor/store/image_authority_tests.rs',
            'research/continuity-identity-candidate/src/session_policy/handoff_adoption.rs',
            'research/continuity-identity-candidate/src/session_policy/handoff_adoption/retained.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/witness_handoff.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/witness_handoff/codec.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/witness_handoff/transaction.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/witness_handoff/lineage.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/witness_handoff/successor.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/witness_handoff/tests.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/witness_handoff/tests/support.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/witness_handoff/tests/recovery.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/witness_handoff/tests/validation.rs',
            'research/continuity-identity-candidate/src/anchor/reply_checks.rs',
            'research/continuity-identity-candidate/src/anchor/transferred.rs',
            'research/continuity-identity-candidate/src/anchor/store/commands.rs',
            'research/continuity-identity-candidate/src/anchor/store/transferred.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/witness_handoff/guard.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/witness_handoff/tests/operating.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/witness_handoff/tests/operating/storage.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/witness_handoff/tests/operating/process.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/witness_handoff/tests/operating/scope.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/witness_handoff/reconciliation.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/witness_handoff/reconciliation/operation.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/witness_handoff/tests/transferred.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/witness_handoff/tests/transferred/network.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/witness_handoff/tests/transferred/recovery.rs',
            'research/continuity-identity-candidate/src/session_policy/handoff_adoption/wire.rs',
            'research/continuity-identity-candidate/src/anchor/store/handoff_transferred_control_tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/transferred_control.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_handoff.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_handoff/codec.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_handoff_tests.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_handoff_tests/faults.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_handoff_tests/fixture.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_handoff_tests/process.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_handoff_tests/transfer.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_handoff_tests/validation.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_transfer_credential_tests.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_transfer_credential_tests/successive.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_transfer_credential_tests/root.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_transfer_policy_tests.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_transfer_policy_tests/successive.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_transfer_policy_tests/successive/validation.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_transfer_policy_tests/successive/process.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_transfer_policy_tests/successive/sync.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_transfer_roster_tests.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_transfer_roster_tests/successive.rs',
            'research/continuity-identity-candidate/src/anchor/store/renewal/cancellation.rs',
            'research/continuity-identity-candidate/src/anchor/store/transferred_control/cancellation.rs',
            'research/continuity-identity-candidate/src/durable/write_intent/witness_handoff/cancellation.rs',
            'research/continuity-identity-candidate/src/enrollment/renewal/witness/cancellation.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_handoff/cancellation.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_transfer_cancellation_tests.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_transfer_cancellation_tests/successive.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_transfer_cancellation_tests/faults.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_transfer_cancellation_tests/process.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_transfer_cancellation_tests/validation.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_transfer_joint_cancellation_tests.rs',
        )
        for missing in required:
            self.assertIn(missing, tracked)
            raw = b"".join(p.encode() + b"\0" for p in tracked if p != missing)
            with self.subTest(source=missing), mock.patch.object(
                codeql_rust_quality, "run_git_bytes", return_value=raw
            ), self.assertRaisesRegex(
                codeql_rust_quality.CodeQLRustQualityError,
                f"tracked Rust source count must be {codeql_rust_quality.EXPECTED_TRACKED_RUST_SOURCE_COUNT}",
            ):
                codeql_rust_quality.tracked_rust_paths()

    def test_reference_recovery_inventory_requires_each_new_source(self) -> None:
        tracked = sorted(codeql_rust_quality.tracked_rust_paths())
        required = (
            'research/continuity-reference-app/tests/support/credential_recovery_probe.rs',
            'research/continuity-reference-app/src/credential_grant/witness.rs',
            'research/continuity-reference-app/src/witness/credential_renewal.rs',
            'research/continuity-reference-app/src/witness_credential_cli.rs',
            'research/continuity-reference-app/tests/native_device/policy_witness_credential.rs',
            'research/continuity-reference-app/src/policy_renewal/witness.rs',
            'research/continuity-reference-app/src/native_device/policy_witness.rs',
            'research/continuity-reference-app/src/native_policy_witness_cli.rs',
            'research/continuity-reference-app/src/witness/policy_renewal.rs',
            'research/continuity-reference-app/src/witness_policy_cli.rs',
            'research/continuity-reference-app/tests/native_device/policy_witness.rs',
            'research/continuity-identity-candidate/src/enrollment/policy_renewal/witness/unprepared.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_independent_policy_unprepared_tests.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_independent_policy_unprepared_process_tests.rs',
            'research/continuity-reference-app/src/roster_refresh.rs',
            'research/continuity-reference-app/src/native_device/roster_refresh.rs',
            'research/continuity-reference-app/src/native_roster_cli.rs',
            'research/continuity-reference-app/src/witness/roster_refresh.rs',
            'research/continuity-reference-app/src/witness_roster_cli.rs',
            'research/continuity-reference-app/tests/native_device/roster.rs',
            'research/continuity-identity-candidate/src/enrollment/preinstallation.rs',
            'research/continuity-identity-candidate/src/enrollment/preinstallation/adoption.rs',
            'research/continuity-identity-candidate/src/enrollment/preinstallation/codec.rs',
            'research/continuity-identity-candidate/src/enrollment/preinstallation/history.rs',
            'research/continuity-identity-candidate/src/enrollment/preinstallation/roster.rs',
            'research/continuity-identity-candidate/src/enrollment/preinstallation_codec_tests.rs',
            'research/continuity-identity-candidate/src/enrollment/preinstallation_process_tests.rs',
            'research/continuity-identity-candidate/src/enrollment/preinstallation_roster_tests.rs',
            'research/continuity-identity-candidate/src/enrollment/preinstallation_tests.rs',
            'research/continuity-identity-candidate/src/enrollment/preinstallation_witness_tests.rs',
            'research/continuity-identity-candidate/src/enrollment/public_admission.rs',
            'research/continuity-identity-candidate/src/session_exchange/tcp.rs',
            'research/continuity-identity-candidate/src/tcp_io.rs',
            'research/continuity-openssl-peer/native/src/fixture_extension.rs',
            'research/continuity-openssl-peer/native/src/enrolled_peer.rs',
            'research/continuity-openssl-peer/native/examples/account_authority_fixture.rs',
            'research/continuity-openssl-peer/native/examples/policy_renewal_fixture.rs',
            'research/continuity-openssl-peer/native/src/policy_lifecycle.rs',
            'research/continuity-openssl-peer/native/src/enrolled_peer_policy.rs',
            'research/continuity-reference-app/src/witness/replacement.rs',
            'research/continuity-reference-app/src/witness/replacement_tests.rs',
            'research/continuity-reference-app/src/witness_replacement_cli.rs',
            'research/continuity-reference-app/tests/native_device/replacement.rs',
            'research/continuity-openssl-peer/native/src/account_fixture.rs',
            'research/continuity-reference-app/src/auth/enrollment_tests/extension.rs',
            'research/continuity-reference-app/src/auth/enrollment_tests/extension/historical.rs',
            'research/continuity-reference-app/src/auth/enrollment_tests/grant.rs',
            'research/continuity-reference-app/src/auth/enrollment_tests/grant/crash.rs',
            'research/continuity-reference-app/src/auth/enrollment_tests/grant/inputs.rs',
            'research/continuity-reference-app/src/auth/enrollment_tests/grant/sequence.rs',
            'research/continuity-reference-app/src/auth/enrollment_tests/grant/witness.rs',
            'research/continuity-reference-app/src/bin/q-periapt-native-device.rs',
            'research/continuity-reference-app/src/bin/q-periapt-native-outgoing.rs',
            'research/continuity-reference-app/src/bin/q-periapt-native-session.rs',
            'research/continuity-reference-app/src/credential_grant.rs',
            'research/continuity-reference-app/src/http/enrollment/tests/extension.rs',
            'research/continuity-reference-app/src/http/enrollment/tests/grant.rs',
            'research/continuity-reference-app/src/native_device/admission.rs',
            'research/continuity-reference-app/src/native_device/credential_recovery.rs',
            'research/continuity-reference-app/src/native_device/mailbox.rs',
            'research/continuity-reference-app/src/native_device/mod.rs',
            'research/continuity-reference-app/src/native_device/peer.rs',
            'research/continuity-reference-app/src/native_device/policy.rs',
            'research/continuity-reference-app/src/native_device/publication.rs',
            'research/continuity-reference-app/src/native_device/renewal.rs',
            'research/continuity-reference-app/src/native_renewal_cli.rs',
            'research/continuity-reference-app/src/native_policy_cli.rs',
            'research/continuity-reference-app/src/policy_renewal.rs',
            'research/continuity-reference-app/src/policy_publisher/renewal.rs',
            'research/continuity-reference-app/src/policy_publisher/renewal_store.rs',
            'research/continuity-reference-app/src/policy_publisher/renewal_tests.rs',
            'research/continuity-reference-app/src/publisher_renewal_cli.rs',
            'research/continuity-reference-app/src/policy_approval.rs',
            'research/continuity-reference-app/src/http/policy_approval.rs',
            'research/continuity-reference-app/src/http/enrollment/tests/policy.rs',
            'research/continuity-reference-app/src/auth/enrollment_tests/grant/policy.rs',
            'research/continuity-reference-app/src/auth/enrollment_tests/grant/policy/crash.rs',
            'research/continuity-reference-app/src/store/enrollment/history.rs',
            'research/continuity-reference-app/src/store/enrollment/policy_approval.rs',
            'research/continuity-reference-app/src/store/enrollment/policy_approval/inputs.rs',
            'research/continuity-reference-app/src/store/enrollment/policy_approval/schema.rs',
            'research/continuity-reference-app/src/store/enrollment/policy_approval/state.rs',
            'research/continuity-reference-app/src/network/framing.rs',
            'research/continuity-reference-app/src/network/mod.rs',
            'research/continuity-reference-app/src/network/server.rs',
            'research/continuity-reference-app/src/network/tests.rs',
            'research/continuity-reference-app/src/network_service.rs',
            'research/continuity-reference-app/src/outgoing_files.rs',
            'research/continuity-reference-app/src/store/enrollment/extension.rs',
            'research/continuity-reference-app/src/store/enrollment/extension/schema.rs',
            'research/continuity-reference-app/src/store/enrollment/grant.rs',
            'research/continuity-reference-app/src/store/enrollment/grant/inputs.rs',
            'research/continuity-reference-app/src/store/enrollment/grant/schema.rs',
            'research/continuity-reference-app/src/store/enrollment/grant/state.rs',
            'research/continuity-reference-app/src/test_support.rs',
            'research/continuity-reference-app/src/test_support/witness.rs',
            'research/continuity-reference-app/src/bin/q-periapt-continuity-witness.rs',
            'research/continuity-reference-app/src/witness/mod.rs',
            'research/continuity-reference-app/src/witness/store.rs',
            'research/continuity-reference-app/src/witness/enrollment.rs',
            'research/continuity-reference-app/src/witness/tests.rs',
            'research/continuity-identity-candidate/src/durable/rosters/tests/shared_account.rs',
            'research/continuity-identity-candidate/src/durable/rosters/credential_changes.rs',
            'research/continuity-identity-candidate/src/enrollment/renewal/account.rs',
            'research/continuity-identity-candidate/src/enrollment/account_renewal_tests.rs',
            'research/continuity-identity-candidate/src/enrollment/account_renewal_session_tests.rs',
            'research/continuity-identity-candidate/src/enrollment/account_renewal_recovery_tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/roster_refresh/composition.rs',
            'research/continuity-identity-candidate/src/anchor/store/roster_refresh/credential_composition_tests.rs',
            'research/continuity-identity-candidate/src/anchor/store/roster_refresh/credential_composition_tests/retirement.rs',
            'research/continuity-identity-candidate/src/anchor/store/roster_refresh/credential_composition_tests/policy_composition.rs',
            'research/continuity-identity-candidate/src/anchor/store/roster_refresh/credential_composition_tests/crash.rs',
            'research/continuity-identity-candidate/src/enrollment/roster_refresh/credential.rs',
            'research/continuity-identity-candidate/src/durable/rosters/roster_refresh/credential.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_credential_roster_tests.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_credential_roster_recovery_tests.rs',
            'research/continuity-identity-candidate/src/enrollment/roster_refresh/continuation.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_joint_roster_tests.rs',
            'research/continuity-identity-candidate/src/enrollment/witness_joint_roster_recovery_tests.rs',
            'research/continuity-identity-candidate/src/durable/rosters/peer_renewal.rs',
            'research/continuity-identity-candidate/src/enrollment/account_peer_renewal_boundary_tests.rs',
            'research/continuity-identity-candidate/src/enrollment/account_roster_fanout_tests.rs',
            'research/continuity-identity-candidate/src/enrollment/account_roster_tests.rs',
            'research/continuity-reference-app/tests/native_device.rs',
            'research/continuity-reference-app/tests/native_device/account_recovery.rs',
            'research/continuity-reference-app/tests/native_device/publication.rs',
            'research/continuity-reference-app/tests/native_device/policy.rs',
            'research/continuity-reference-app/tests/native_device/recovery.rs',
            'research/continuity-reference-app/tests/native_device/renewal.rs',
            'research/continuity-reference-app/tests/native_device/witness.rs',
            'research/continuity-reference-app/tests/support/inbox_crash_probe.rs',
            'research/continuity-reference-app/tests/support/account_http.rs',
            'research/continuity-reference-app/tests/support/account_client_probe.rs',
            'research/continuity-reference-app/src/native_device/peer_roster.rs',
            'research/continuity-openssl-peer/native/src/prekey_refresh.rs',
            'research/continuity-openssl-peer/native/src/witness_root.rs',
            'research/continuity-openssl-peer/native/src/restart.rs',
            'research/continuity-openssl-peer/native/src/approval.rs',
            'research/continuity-reference-app/src/account_authority.rs',
            'research/continuity-reference-app/src/account_authority/cutover.rs',
            'research/continuity-reference-app/src/auth/account_authority.rs',
            'research/continuity-reference-app/src/auth/enrollment_tests/authority.rs',
            'research/continuity-reference-app/src/auth/enrollment_tests/authority/crash.rs',
            'research/continuity-reference-app/src/auth/enrollment_tests/authority/cutover.rs',
            'research/continuity-reference-app/src/auth/enrollment_tests/authority/cutover/crash.rs',
            'research/continuity-reference-app/src/auth/enrollment_tests/authority/cutover/fixtures.rs',
            'research/continuity-reference-app/src/auth/enrollment_tests/authority/cutover/preparation.rs',
            'research/continuity-reference-app/src/auth/enrollment_tests/root_preparation.rs',
            'research/continuity-reference-app/src/auth/enrollment_tests/root_preparation/crash.rs',
            'research/continuity-reference-app/src/auth/enrollment_tests/root_preparation/successor.rs',
            'research/continuity-reference-app/src/auth/enrollment_tests/root_preparation/successor/crash.rs',
            'research/continuity-reference-app/src/http/enrollment/authority.rs',
            'research/continuity-reference-app/src/http/enrollment/candidate_root.rs',
            'research/continuity-reference-app/src/http/enrollment/tests/root_cutover.rs',
            'research/continuity-reference-app/src/http/enrollment/tests/root_successor.rs',
            'research/continuity-reference-app/src/root_preparation.rs',
            'research/continuity-reference-app/src/store/enrollment/authority.rs',
            'research/continuity-reference-app/src/store/enrollment/authority/bootstrap.rs',
            'research/continuity-reference-app/src/store/enrollment/authority/cutover.rs',
            'research/continuity-reference-app/src/store/enrollment/authority/cutover/reconciliation.rs',
            'research/continuity-reference-app/src/store/enrollment/authority/gate.rs',
            'research/continuity-reference-app/src/store/enrollment/authority/schema.rs',
            'research/continuity-reference-app/src/store/enrollment/root_preparation.rs',
            'research/continuity-reference-app/src/store/enrollment/root_preparation/cutover.rs',
            'research/continuity-reference-app/src/store/enrollment/root_preparation/schema.rs',
            'research/continuity-reference-app/src/store/enrollment/root_preparation/successor.rs',
            'research/continuity-reference-app/src/witness/account_root.rs',
            'research/continuity-reference-app/src/witness/account_root/types.rs',
            'research/continuity-reference-app/src/witness/account_root_tests.rs',
            'research/continuity-reference-app/src/witness/account_root_tests/process.rs',
            'research/continuity-reference-app/src/witness/store/root_operations.rs',
            'research/continuity-reference-app/src/witness_root_cli.rs',
        )
        for missing in required:
            self.assertIn(missing, tracked)
            raw = b"".join(p.encode() + b"\0" for p in tracked if p != missing)
            with self.subTest(missing=missing), mock.patch.object(
                codeql_rust_quality, "run_git_bytes", return_value=raw
            ), self.assertRaisesRegex(
                codeql_rust_quality.CodeQLRustQualityError,
                f"tracked Rust source count must be {len(tracked)}, got {len(tracked) - 1}",
            ):
                codeql_rust_quality.tracked_rust_paths()

    def test_unresolved_macro_details_are_strictly_typed_and_canonical(self) -> None:
        rows = [["crates/a/src/lib.rs", 7, 3, "concat!..."]]
        self.assertEqual(
            codeql_rust_quality._parse_unresolved_macros(rows),
            [["crates/a/src/lib.rs", 7, 3, "concat!..."]],
        )
        for invalid in (
            [["../escape.rs", 7, 3, "concat!..."]],
            [["README.md", 7, 3, "concat!..."]],
            [["crates/a/src/lib.rs", 0, 3, "concat!..."]],
            [["crates/a/src/lib.rs", 7, True, "concat!..."]],
            [["crates/a/src/lib.rs", 7, 3, ""]],
            [["crates/a/src/lib.rs", 7, 3, "concat!...", "unexpected"]],
            [rows[0], rows[0]],
        ):
            with self.subTest(invalid=invalid), self.assertRaises(
                codeql_rust_quality.CodeQLRustQualityError
            ):
                codeql_rust_quality._parse_unresolved_macros(invalid)

    def test_unresolved_macro_detail_count_must_match_metric_exactly(self) -> None:
        codeql_rust_quality.validate_unresolved_detail_count(0, [])
        codeql_rust_quality.validate_unresolved_detail_count(2, ["a", "b"])
        with self.assertRaisesRegex(
            codeql_rust_quality.CodeQLRustQualityError,
            "detail count differs",
        ):
            codeql_rust_quality.validate_unresolved_detail_count(2, ["a"])

    def test_checkout_provenance_binds_commit_and_worktree_bytes(self) -> None:
        commit = "a" * 40
        clean = WorktreeInspection(commit=commit, dirty=False, reasons=())
        with mock.patch.object(codeql_rust_quality, "inspect_worktree", return_value=clean) as inspect:
            codeql_rust_quality.require_clean_checkout(commit)
            inspect.assert_called_once_with(codeql_rust_quality.REPOSITORY_ROOT, parallel_archives=True)

        changed = WorktreeInspection(
            commit=commit,
            dirty=True,
            reasons=("tracked bytes differ from HEAD: crates/a/src/lib.rs",),
        )
        with mock.patch.object(
            codeql_rust_quality, "inspect_worktree", return_value=changed
        ), self.assertRaisesRegex(
            codeql_rust_quality.CodeQLRustQualityError, "checkout changed"
        ):
            codeql_rust_quality.require_clean_checkout(commit)

        with mock.patch.object(
            codeql_rust_quality, "inspect_worktree", return_value=clean
        ), self.assertRaisesRegex(
            codeql_rust_quality.CodeQLRustQualityError, "does not match"
        ):
            codeql_rust_quality.require_clean_checkout("b" * 40)

    def test_repository_target_entry_is_always_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            codeql_rust_quality.require_repository_target_absent(root)

            target = root / "target"
            target.mkdir()
            with self.assertRaisesRegex(
                codeql_rust_quality.CodeQLRustQualityError,
                "repository-local target must be absent",
            ):
                codeql_rust_quality.require_repository_target_absent(root)
            target.rmdir()

            target.symlink_to(root / "missing-target")
            with self.assertRaisesRegex(
                codeql_rust_quality.CodeQLRustQualityError,
                "repository-local target must be absent",
            ):
                codeql_rust_quality.require_repository_target_absent(root)


if __name__ == "__main__":
    unittest.main()
