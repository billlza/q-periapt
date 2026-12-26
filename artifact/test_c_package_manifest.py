from __future__ import annotations

import datetime as dt
import hashlib
import json
import os
import pathlib
import shutil
import tempfile
import tomllib
import unittest

import c_package_manifest
import package_bom
import third_party_licenses


class CPackageManifestTests(unittest.TestCase):
    SHARED_FILENAME = "libq_periapt_ffi.so.2"

    @classmethod
    def setUpClass(cls) -> None:
        cls.repository = pathlib.Path(__file__).resolve().parent.parent

    def _write_boms(self, package: pathlib.Path) -> None:
        common = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "version": 1,
            "metadata": {"component": {"type": "application", "name": "q-periapt-hybrid-suite"}},
        }
        crypto = []
        for name in sorted(package_bom.EXPECTED_CRYPTO_ASSETS):
            crypto.append(
                {
                    "type": "cryptographic-asset",
                    "bom-ref": f"crypto:{name}",
                    "name": name,
                    "cryptoProperties": {
                        "assetType": "algorithm",
                        "algorithmProperties": {
                            "primitive": "fixture",
                            "parameterSetIdentifier": name,
                            "cryptoFunctions": ["other"],
                            "nistQuantumSecurityLevel": 0,
                        },
                    },
                }
            )
        lock = tomllib.loads((self.repository / "Cargo.lock").read_text(encoding="utf-8"))
        sbom = []
        for entry in lock["package"]:
            name, version, source = entry["name"], entry["version"], entry.get("source")
            ref, purl = package_bom._cargo_identifiers(name, version, source)
            component = {"type": "library", "name": name, "version": version, "bom-ref": ref}
            if purl is not None:
                component["purl"] = purl
            if source is not None:
                component["properties"] = [{"name": "cargo:source", "value": source}]
            sbom.append(component)
        for relative, components in (
            ("share/q-periapt/bom/cbom.cdx.json", crypto),
            ("share/q-periapt/bom/sbom.cdx.json", sbom),
        ):
            path = package / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(
                c_package_manifest.canonical_json(
                    {**common, "components": components}
                )
            )

    def _package(self, root: pathlib.Path, target: str = "x86_64-unknown-linux-gnu") -> pathlib.Path:
        package = root / f"q-periapt-c-abi2-0.1.5-{target}"
        contract_source = self.repository / "crates/q-periapt-ffi/abi/q-periapt-c-abi-v2.json"
        contract = json.loads(contract_source.read_text(encoding="utf-8"))
        runtime = contract["package"]["platforms"]["linux"]
        fixed_files = {
            "LICENSE": self.repository / "LICENSE",
            "LICENSES/Apache-2.0.txt": self.repository / "LICENSES/Apache-2.0.txt",
            "LICENSES/MIT.txt": self.repository / "LICENSES/MIT.txt",
            "LICENSES/mlkem-native/INVENTORY.sha256": self.repository / "crates/q-periapt-mlkem-native-sys/vendor/INVENTORY.sha256",
            "LICENSES/mlkem-native/LICENSE-INVENTORY.md": self.repository / "crates/q-periapt-mlkem-native-sys/vendor/LICENSE-INVENTORY.md",
            "LICENSES/mlkem-native/LICENSE.mlkem-native": self.repository / "crates/q-periapt-mlkem-native-sys/vendor/LICENSE.mlkem-native",
            "LICENSES/mlkem-native/PROVENANCE.md": self.repository / "crates/q-periapt-mlkem-native-sys/vendor/PROVENANCE.md",
            "share/q-periapt/abi/q-periapt-c-abi-v2.json": contract_source,
        }
        for relative, source in fixed_files.items():
            destination = package / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(source, destination)
        payload_files = {
            "README.md",
            "include/qperiapt/abi2/q_periapt.h",
            "include/qperiapt/abi2/signed_policy_fixture.h",
            f"lib/{runtime['shared_filename']}",
            f"lib/{runtime['static_filename']}",
            "lib/pkgconfig/qperiapt-abi2.pc",
            "lib/pkgconfig/qperiapt-abi2-static.pc",
            "lib/cmake/QPeriaptABI2/QPeriaptABI2Config.cmake",
            "lib/cmake/QPeriaptABI2/QPeriaptABI2ConfigVersion.cmake",
            "share/q-periapt/smoke.c",
        }
        for relative in payload_files:
            path = package / relative
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(f"fixture:{relative}\n", encoding="utf-8")
        self._write_boms(package)

        license_relative = "THIRD_PARTY/rust/fixture-dependency-1.0.0/LICENSE"
        license_path = package / license_relative
        license_path.parent.mkdir(parents=True, exist_ok=True)
        license_path.write_text("fixture dependency license\n", encoding="utf-8")
        license_bytes = license_path.read_bytes()
        third_party = {
            "schema_version": third_party_licenses.SCHEMA_VERSION,
            "kind": third_party_licenses.KIND,
            "root_package": third_party_licenses.ROOT_PACKAGE,
            "target": target,
            "packages": [
                {
                    "checksum": "b" * 64,
                    "license_expression": "MIT",
                    "name": "fixture-dependency",
                    "source": "registry+https://github.com/rust-lang/crates.io-index",
                    "version": "1.0.0",
                    "license_files": [
                        {
                            "bytes": len(license_bytes),
                            "path": license_relative,
                            "sha256": hashlib.sha256(license_bytes).hexdigest(),
                        }
                    ],
                }
            ],
        }
        inventory_path = package / third_party_licenses.INVENTORY_RELATIVE
        inventory_path.write_bytes(third_party_licenses.canonical_json(third_party))

        entries = []
        for path in sorted(item for item in package.rglob("*") if item.is_file()):
            # A valid package must realize the manifest's mode under any caller umask.
            path.chmod(0o644)
            relative = path.relative_to(package).as_posix()
            data = path.read_bytes()
            entries.append(
                {
                    "path": relative,
                    "type": "file",
                    "mode": "0o644",
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "bytes": len(data),
                }
            )
        exports = sorted(item["name"] for item in contract["abi"]["exports"])
        source_inputs = {
            key: c_package_manifest._snapshot(
                self.repository / relative, f"fixture source {relative}"
            ).sha256
            for key, relative in c_package_manifest.SOURCE_INPUT_PATHS.items()
        }
        source_inputs["rust_workspace_build_inputs"] = c_package_manifest.rust_workspace_source_digest(
            self.repository
        )
        source_inputs["third_party_rust_license_inventory"] = hashlib.sha256(
            inventory_path.read_bytes()
        ).hexdigest()
        epoch = 1_700_000_000
        manifest = {
            "schema_version": c_package_manifest.SCHEMA_VERSION,
            "package": package.name,
            "version": "0.1.5",
            "host": target,
            "generated_at": dt.datetime.fromtimestamp(epoch, dt.timezone.utc).isoformat().replace("+00:00", "Z"),
            "source_date_epoch": epoch,
            "git_commit": "a" * 40,
            "git_dirty": False,
            "diagnostic_only": False,
            "rustc": c_package_manifest.EXPECTED_RUSTC_VERSION,
            "cargo": c_package_manifest.EXPECTED_CARGO_VERSION,
            "platform_compatibility": {
                "target": target,
                "elf_class": "ELF64",
                "elf_machine": c_package_manifest.SUPPORTED_TARGETS[target]["elf_machine"],
                "needed_libraries": ["libc.so.6"],
                "max_glibc_version": "2.35",
                "glibc_policy_max": "2.35",
                "hardening": {
                    "bind_now": True,
                    "debug_sections_absent": True,
                    "gnu_relro": True,
                    "nx_stack": True,
                    "rpath_runpath_absent": True,
                    "textrel_absent": True,
                },
            },
            "abi": {
                "major": 2,
                "contract_path": "crates/q-periapt-ffi/abi/q-periapt-c-abi-v2.json",
                "embedded_contract_path": "share/q-periapt/abi/q-periapt-c-abi-v2.json",
                "contract_sha256": hashlib.sha256(contract_source.read_bytes()).hexdigest(),
                "exports_sha256": hashlib.sha256(("\n".join(exports) + "\n").encode()).hexdigest(),
                "export_count": 9,
                "platform": "linux",
                "runtime_identity": runtime,
                "shared_filename": runtime["shared_filename"],
                "static_filename": runtime["static_filename"],
            },
            "source_inputs_sha256": source_inputs,
            "files": entries,
        }
        manifest_path = package / "MANIFEST.json"
        manifest_path.write_bytes(c_package_manifest.canonical_json(manifest))
        manifest_path.chmod(0o644)
        sums = [*entries, {"path": "MANIFEST.json", "sha256": hashlib.sha256(manifest_path.read_bytes()).hexdigest()}]
        (package / "SHA256SUMS").write_text(
            "".join(f"{entry['sha256']}  {entry['path']}\n" for entry in sorted(sums, key=lambda item: item["path"])),
            encoding="ascii",
        )
        (package / "SHA256SUMS").chmod(0o644)
        return package

    def test_complete_package_verifies(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            package = self._package(pathlib.Path(temporary))
            manifest = c_package_manifest.verify_package(
                package,
                self.repository,
                expected_target="x86_64-unknown-linux-gnu",
                expected_commit="a" * 40,
                expected_source_date_epoch=1_700_000_000,
            )
            self.assertEqual("linux", manifest["abi"]["platform"])

    def test_bom_artifacts_require_exactly_one_terminal_lf(self) -> None:
        cases = (
            ("cbom-missing-lf", "share/q-periapt/bom/cbom.cdx.json", b""),
            ("cbom-double-lf", "share/q-periapt/bom/cbom.cdx.json", b"\n\n"),
            ("cbom-crlf", "share/q-periapt/bom/cbom.cdx.json", b"\r\n"),
            ("sbom-missing-lf", "share/q-periapt/bom/sbom.cdx.json", b""),
            ("sbom-double-lf", "share/q-periapt/bom/sbom.cdx.json", b"\n\n"),
            ("sbom-crlf", "share/q-periapt/bom/sbom.cdx.json", b"\r\n"),
        )
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            for label, relative, terminal in cases:
                with self.subTest(label=label):
                    package = self._package(root / label)
                    bom = package / relative
                    original = bom.read_bytes()
                    self.assertTrue(original.endswith(b"\n"))
                    bom.write_bytes(original[:-1] + terminal)
                    with self.assertRaisesRegex(
                        package_bom.PackageBomError,
                        "must end with exactly one terminal LF",
                    ):
                        package_bom.verify(
                            package,
                            cargo_lock=self.repository / "Cargo.lock",
                        )

    def test_bom_fixtures_are_canonical_lf_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            package = self._package(pathlib.Path(temporary))
            for relative in (
                "share/q-periapt/bom/cbom.cdx.json",
                "share/q-periapt/bom/sbom.cdx.json",
            ):
                with self.subTest(relative=relative):
                    data = (package / relative).read_bytes()
                    self.assertEqual(
                        data,
                        c_package_manifest.canonical_json(json.loads(data)),
                    )
                    self.assertTrue(data.endswith(b"\n"))
                    self.assertFalse(data.endswith(b"\r\n"))

    def test_rust_workspace_source_digest_uses_global_path_order(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            repository = pathlib.Path(temporary)
            files = {
                "Cargo.toml": b"workspace\n",
                "Cargo.lock": b"lock\n",
                "rust-toolchain.toml": b"toolchain\n",
                "crates/z.txt": b"z\n",
                "crates/a.txt": b"a\n",
            }
            for relative, data in files.items():
                path = repository / relative
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(data)

            self.assertEqual(
                "aee8ccfff9727ca5fef63a9853f5cc121450519ae08d9d83c8919e66b4c5b1f2",
                c_package_manifest.rust_workspace_source_digest(repository),
            )

    def _ldd_fixture(
        self, root: pathlib.Path
    ) -> tuple[pathlib.Path, pathlib.Path, pathlib.Path]:
        package = root / "package with spaces"
        library = package / "lib" / self.SHARED_FILENAME
        library.parent.mkdir(parents=True)
        library.write_bytes(b"ELF fixture\n")
        linkage = root / "ldd output.txt"
        return package, library, linkage

    def _write_ldd(self, linkage: pathlib.Path, mapping_lines: list[str]) -> None:
        linkage.write_text(
            "\n".join(
                [
                    "\tlinux-vdso.so.1 (0x00007fff00000000)",
                    *mapping_lines,
                    "\t/lib64/ld-linux-x86-64.so.2 (0x00007fff00001000)",
                ]
            )
            + "\n",
            encoding="utf-8",
        )

    def test_ldd_linkage_accepts_direct_parent_normalization_and_spaces(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            package, library, linkage = self._ldd_fixture(pathlib.Path(temporary))
            candidates = {
                "direct": library,
                "parent-normalized": package
                / "lib"
                / ".."
                / "lib"
                / self.SHARED_FILENAME,
                "spaces": library,
            }
            for label, candidate in candidates.items():
                with self.subTest(label=label):
                    self._write_ldd(
                        linkage,
                        [
                            f"\t{self.SHARED_FILENAME} => {candidate} "
                            "(0x00007fff00002000)"
                        ],
                    )
                    resolved = c_package_manifest.verify_ldd_linkage(
                        linkage,
                        package,
                        shared_filename=self.SHARED_FILENAME,
                    )
                    self.assertEqual(library.resolve(strict=True), resolved)

    def test_ldd_linkage_fails_closed_for_every_ambiguous_mapping(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            package, library, linkage = self._ldd_fixture(root)
            outside = root / "outside.so"
            outside.write_bytes(b"outside\n")
            missing = package / "lib" / "missing-library.so"
            hardlink = root / "outside-hardlink.so"
            os.link(library, hardlink)
            direct = f"\t{self.SHARED_FILENAME} => {library} (0x00007fff00002000)"
            parent_normalized = (
                f"\t{self.SHARED_FILENAME} => "
                f"{package / 'lib' / '..' / 'lib' / self.SHARED_FILENAME} "
                "(0x00007fff00003000)"
            )
            cases = {
                "missing": (
                    ["\tlibc.so.6 => /lib/libc.so.6 (0x00007fff00004000)"],
                    "exactly one",
                ),
                "duplicate": ([direct, parent_normalized], "exactly one"),
                "not-found": (
                    [f"\t{self.SHARED_FILENAME} => not found"],
                    "did not find",
                ),
                "other-dependency-not-found": (
                    [direct, "\tlibc.so.6 => not found"],
                    "did not find dependency libc.so.6",
                ),
                "relative": (
                    [
                        f"\t{self.SHARED_FILENAME} => lib/{self.SHARED_FILENAME} "
                        "(0x00007fff00002000)"
                    ],
                    "must be absolute",
                ),
                "absolute-missing": (
                    [
                        f"\t{self.SHARED_FILENAME} => {missing} "
                        "(0x00007fff00002000)"
                    ],
                    "cannot resolve Linux ldd shared-library path",
                ),
                "outside": (
                    [
                        f"\t{self.SHARED_FILENAME} => {outside} "
                        "(0x00007fff00002000)"
                    ],
                    "outside the package root",
                ),
                "outside-hardlink": (
                    [
                        f"\t{self.SHARED_FILENAME} => {hardlink} "
                        "(0x00007fff00002000)"
                    ],
                    "outside the package root",
                ),
                "malformed-missing-address": (
                    [f"\t{self.SHARED_FILENAME} => {library}"],
                    "malformed",
                ),
                "malformed-address": (
                    [f"\t{self.SHARED_FILENAME} => {library} (address)"],
                    "malformed",
                ),
            }
            for label, (lines, expected_error) in cases.items():
                with self.subTest(label=label):
                    self._write_ldd(linkage, lines)
                    with self.assertRaisesRegex(
                        c_package_manifest.CPackageManifestError,
                        expected_error,
                    ):
                        c_package_manifest.verify_ldd_linkage(
                            linkage,
                            package,
                            shared_filename=self.SHARED_FILENAME,
                        )

    def test_c_package_script_binds_and_invokes_ldd_verifier(self) -> None:
        script = (self.repository / "artifact/c-package.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn(
            '"c_package_manifest_verifier": sha256(root / "artifact" / "c_package_manifest.py")',
            script,
        )
        self.assertIn(
            '"c_package_manifest_verifier": "artifact/c_package_manifest.py"',
            script,
        )
        self.assertIn('LANG=C LC_ALL=C ldd "$binary"', script)
        self.assertIn("artifact/c_package_manifest.py verify-ldd", script)
        self.assertIn(
            "from c_package_manifest import CPackageManifestError, rust_workspace_source_digest",
            script,
        )
        self.assertIn(
            '"rust_workspace_build_inputs": workspace_source_digest', script
        )
        self.assertNotIn("def tree_hash(", script)
        self.assertIn(
            'if [ "$VERIFY_ONLY" = "0" ] && [ "$SOURCE_DIRTY" = "0" ] && [ "$PLATFORM" = "linux" ]; then',
            script,
        )
        for argument in (
            '--package-root "$EXTRACTED"',
            '--repository-root "$ROOT"',
            '--expected-target "$HOST"',
            '--expected-commit "$SOURCE_COMMIT"',
            '--expected-source-date-epoch "$SOURCE_DATE_EPOCH"',
        ):
            self.assertIn(argument, script)
        self.assertIn(c_package_manifest.EXPECTED_RUSTC_VERSION, script)
        self.assertIn(c_package_manifest.EXPECTED_CARGO_VERSION, script)

    def test_bom_output_modes_and_ci_byte_identity_are_bound(self) -> None:
        cli = (self.repository / "crates/q-periapt-cli/src/main.rs").read_text(
            encoding="utf-8"
        )
        self.assertIn("bytes.push(b'\\n');", cli)
        self.assertIn("emit(&bom, out.as_deref(), Some(&lock))", cli)
        self.assertIn("report_file::write(p, &bytes, input)", cli)
        writer = (self.repository / "crates/q-periapt-cli/src/report_file.rs").read_text()
        self.assertIn("out.write_all(bytes)", writer)
        previous = -1
        for operation in (
            "pending.into_parts()",
            "fill(&mut file)?",
            "permissions::copy(original, &file)?",
            "file.sync_all()",
            "drop(file);",
            "pending.close()",
            "pending.persist(&target)",
            "pending.persist_noclobber(&target)",
        ):
            position = writer.find(operation, previous + 1)
            self.assertGreater(position, previous, f"missing or out-of-order report operation: {operation}")
            previous = position
        self.assertIn("stdout.write_all(&bytes)", cli)

        c_package = (self.repository / "artifact/c-package.sh").read_text(
            encoding="utf-8"
        )
        self.assertIn('qperiapt -- cbom >"$tmp_cbom"', c_package)
        self.assertIn(
            'qperiapt -- sbom --subject q-periapt-hybrid-suite --lock Cargo.lock >"$tmp_sbom"', c_package
        )

        windows_package = (
            self.repository / "artifact/windows-package.ps1"
        ).read_text(encoding="utf-8")
        self.assertIn(
            '"cbom", "--out", (Join-Path $PackageRoot "share/q-periapt/bom/cbom.cdx.json")',
            windows_package,
        )
        self.assertIn(
            '"sbom", "--subject", "q-periapt-hybrid-suite", "--lock", "Cargo.lock", "--out", (Join-Path $PackageRoot "share/q-periapt/bom/sbom.cdx.json")',
            windows_package,
        )

        workflow = (self.repository / ".github/workflows/ci.yml").read_text(
            encoding="utf-8"
        )
        self.assertIn('cbom > "$cbom_stdout"', workflow)
        self.assertIn("cbom --out cbom.cdx.json", workflow)
        self.assertIn('cmp "$cbom_stdout" cbom.cdx.json', workflow)
        self.assertIn('sbom --subject q-periapt-hybrid-suite --lock Cargo.lock > "$sbom_stdout"', workflow)
        self.assertIn("sbom --subject q-periapt-hybrid-suite --lock Cargo.lock --out sbom.cdx.json", workflow)
        self.assertIn('cmp "$sbom_stdout" sbom.cdx.json', workflow)

    def test_forged_minimal_package_and_unsafe_needed_library_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            minimal = root / "minimal"
            minimal.mkdir()
            (minimal / "MANIFEST.json").write_text("{}\n", encoding="utf-8")
            with self.assertRaises(c_package_manifest.CPackageManifestError):
                c_package_manifest.verify_package(
                    minimal,
                    self.repository,
                    expected_target="x86_64-unknown-linux-gnu",
                )

            package = self._package(root / "unsafe")
            manifest_path = package / "MANIFEST.json"
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            manifest["platform_compatibility"]["needed_libraries"] = [
                "evil.so",
                "libc.so.6",
            ]
            manifest_path.write_bytes(c_package_manifest.canonical_json(manifest))
            sums_path = package / "SHA256SUMS"
            lines = []
            for line in sums_path.read_text(encoding="ascii").splitlines():
                digest, relative = line.split("  ", 1)
                if relative == "MANIFEST.json":
                    digest = hashlib.sha256(manifest_path.read_bytes()).hexdigest()
                lines.append(f"{digest}  {relative}\n")
            sums_path.write_text("".join(lines), encoding="ascii")
            with self.assertRaisesRegex(
                c_package_manifest.CPackageManifestError, "DT_NEEDED allowlist",
            ):
                c_package_manifest.verify_package(
                    package,
                    self.repository,
                    expected_target="x86_64-unknown-linux-gnu",
                )

            for field, value in (
                ("rustc", "rustc 1.96.0 (ac68faa20 2026-05-25)"),
                ("cargo", "cargo 1.96.0 (30a34c682 2026-05-25)"),
            ):
                with self.subTest(toolchain_field=field):
                    package = self._package(root / f"wrong-{field}")
                    manifest_path = package / "MANIFEST.json"
                    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
                    manifest[field] = value
                    manifest_path.write_bytes(
                        c_package_manifest.canonical_json(manifest)
                    )
                    sums_path = package / "SHA256SUMS"
                    lines = []
                    for line in sums_path.read_text(encoding="ascii").splitlines():
                        digest, relative = line.split("  ", 1)
                        if relative == "MANIFEST.json":
                            digest = hashlib.sha256(
                                manifest_path.read_bytes()
                            ).hexdigest()
                        lines.append(f"{digest}  {relative}\n")
                    sums_path.write_text("".join(lines), encoding="ascii")
                    with self.assertRaisesRegex(
                        c_package_manifest.CPackageManifestError,
                        f"{field} version differs from the canonical release toolchain",
                    ):
                        c_package_manifest.verify_package(
                            package,
                            self.repository,
                            expected_target="x86_64-unknown-linux-gnu",
                        )


if __name__ == "__main__":
    unittest.main()
