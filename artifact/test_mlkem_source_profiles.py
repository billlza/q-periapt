#!/usr/bin/env python3
"""Separate released ML-KEM source identities from the AVX-512 development candidate."""

from __future__ import annotations

import json
import pathlib
import tomllib
import unittest

from rust_publish_contract import (
    RustPublishContractError,
    validate_mlkem_avx512_candidate,
    validate_mlkem_native_manifest_features,
    validate_packaged_mlkem_native_source_contract,
)

ROOT = pathlib.Path(__file__).resolve().parent.parent
SYS_CRATE = ROOT / "crates/q-periapt-mlkem-native-sys"
SDK_VERSION = "0.2.1"


class MlKemSourceProfilesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.features = tomllib.loads((SYS_CRATE / "Cargo.toml").read_text())["features"]
        cls.current = {"build.rs": (SYS_CRATE / "build.rs").read_bytes()}
        cls.current.update({
            path.relative_to(SYS_CRATE).as_posix(): path.read_bytes()
            for path in (SYS_CRATE / "src").rglob("*") if path.is_file()
        })
        fixture = json.loads(
            (ROOT / "artifact/fixtures/mlkem-native-sys-v0.1.5-sources.json")
            .read_text(encoding="utf-8")
        )
        cls.legacy = {
            name: source.encode("utf-8") for name, source in fixture["files"].items()
        }

    def test_development_inputs_and_released_profiles_are_disjoint(self) -> None:
        validate_packaged_mlkem_native_source_contract(self.legacy, package_version="0.1.5")
        validate_mlkem_avx512_candidate(self.features, self.current, package_version=SDK_VERSION)
        with self.assertRaisesRegex(RustPublishContractError, "source.*set differs"):
            validate_mlkem_avx512_candidate(self.features, self.legacy, package_version=SDK_VERSION)
        for version in ("0.1.5", "0.2.0", "0.2.1"):
            with self.subTest(version=version):
                with self.assertRaisesRegex(RustPublishContractError, "source.*set differs"):
                    validate_packaged_mlkem_native_source_contract(self.current, package_version=version)
                with self.assertRaisesRegex(RustPublishContractError, "feature table"):
                    validate_mlkem_native_manifest_features(self.features, package_version=version)

    def test_unknown_profiles_do_not_inherit_sdk_or_historical_trust(self) -> None:
        for version in ("0.2.2", "0.2.0-alpha.1", "0.2.0-alpha.2", "0.1.6", "", None, 2):
            with self.subTest(version=version):
                with self.assertRaisesRegex(RustPublishContractError, "unsupported"):
                    validate_packaged_mlkem_native_source_contract(
                        self.current, package_version=version,
                    )
                with self.assertRaisesRegex(RustPublishContractError, "unsupported"):
                    validate_mlkem_avx512_candidate(self.features, self.current, package_version=version)

    def test_every_sdk_source_byte_is_closed_including_tests_and_cpu_guard(self) -> None:
        self.assertEqual(len(self.current), 34)
        self.assertIn("src/peer_bmi.c", self.current)
        self.assertIn("src/aarch64_one_shot.h", self.current)
        self.assertIn("src/portable_one_shot.h", self.current)
        self.assertTrue(any(name.startswith("src/chained/") for name in self.current))
        for name in self.current:
            with self.subTest(file=name):
                mutation = dict(self.current)
                mutation[name] += b"\n"
                with self.assertRaisesRegex(RustPublishContractError, "source bytes differ"):
                    validate_mlkem_avx512_candidate(
                        self.features, mutation, package_version=SDK_VERSION,
                    )
                del mutation[name]
                with self.assertRaisesRegex(RustPublishContractError, "source.*set differs"):
                    validate_mlkem_avx512_candidate(
                        self.features, mutation, package_version=SDK_VERSION,
                    )

    def test_extra_sources_shadow_headers_and_non_bytes_are_rejected(self) -> None:
        for name, data in (
            ("src/extra.c", b""),
            ("src/chained/extra.h", b""),
            ("src/mlkem_native.h", b""),
            ("src/injected.S", b""),
            ("build_extra.rs", b""),
            ("src/x86_cpu.rs", "not bytes"),
        ):
            with self.subTest(file=name):
                mutation = {**self.current, name: data}
                with self.assertRaises(RustPublishContractError):
                    validate_mlkem_avx512_candidate(
                        self.features, mutation, package_version=SDK_VERSION,
                    )

    def test_removing_an_isa_requirement_is_not_an_accepted_candidate(self) -> None:
        mutation = dict(self.current)
        original = mutation["src/x86_cpu.rs"]
        changed = original.replace(b"AVX2 | (1 << 8)", b"AVX2", 1)
        self.assertNotEqual(original, changed)
        mutation["src/x86_cpu.rs"] = changed
        with self.assertRaisesRegex(RustPublishContractError, "source bytes differ"):
            validate_mlkem_avx512_candidate(
                self.features, mutation, package_version=SDK_VERSION,
            )

    def test_candidate_feature_cannot_become_default_or_gain_an_alias(self) -> None:
        features = self.features
        validate_mlkem_native_manifest_features({}, package_version="0.1.5")
        for version in ("0.2.0", "0.2.1"):
            validate_mlkem_native_manifest_features({"linux-x86_64-avx2": []}, package_version=version)
        for mutation in (
            {},
            {"linux-x86_64-avx2": []},
            {**features, "linux-x86_64-avx512": []},
            {**features, "prepared-peer": []},
            {**features, "prepared-peer": ["dep:tempfile", "linux-x86_64-avx512"]},
            {**features, "prepared-peer": ["linux-x86_64-avx512"]},
            {**features, "default": ["prepared-peer"]},
            {**features, "default": ["aarch64-one-shot"]},
            {**features, "aarch64-one-shot": []},
            {**features, "aarch64-one-shot": ["portable-one-shot"]},
            {k: v for k, v in features.items() if k != "aarch64-one-shot"},
            {**features, "default": ["portable-one-shot"]},
            {**features, "portable-one-shot": []},
            {**features, "portable-one-shot": ["linux-x86_64-avx2"]},
            {k: v for k, v in features.items() if k != "portable-one-shot"},
            {k: v for k, v in features.items() if k != "prepared-peer"},
            {**features, "default": ["linux-x86_64-split"]},
            {**features, "linux-x86_64-split": ["linux-x86_64-avx2"]},
            {**features, "linux-x86_64-split": ["portable-one-shot"]},
            {**features, "linux-x86_64-split": ["linux-x86_64-avx512", "portable-one-shot"]},
            {k: v for k, v in features.items() if k != "linux-x86_64-split"},
            {**features, "default": ["linux-x86_64-avx512"]},
            {**features, "default": ["linux-x86_64-avx2"]},
            {**features, "native": ["linux-x86_64-avx2"]},
            {"linux-x86_64-avx2": ["other/feature"]},
            {"linux-x86_64-avx2": False},
        ):
            with self.subTest(features=mutation):
                with self.assertRaisesRegex(RustPublishContractError, "feature table"):
                    validate_mlkem_avx512_candidate(mutation, self.current, package_version=SDK_VERSION)

    def test_prepared_peer_stays_opt_in_without_isa_requirements(self) -> None:
        sdk = tomllib.loads((ROOT / "crates/q-periapt-sdk/Cargo.toml").read_text())
        native = tomllib.loads((SYS_CRATE / "Cargo.toml").read_text())
        self.assertEqual(self.features["prepared-peer"], ["dep:tempfile"])
        self.assertEqual(native["build-dependencies"]["tempfile"],
                         {"version": "=3.27.0", "optional": True})
        self.assertNotIn("tempfile", native.get("dependencies", {}))
        self.assertEqual(sdk["features"].get("default", []), [])
        self.assertCountEqual(sdk["features"]["prepared-peer"], [
            "q-periapt-backends/prepared-peer",
            "dep:curve25519-dalek", "dep:subtle",
        ])
        self.assertNotIn("q-periapt-mlkem-native-sys", sdk["dependencies"])
        backends = tomllib.loads((ROOT / "crates/q-periapt-backends/Cargo.toml").read_text())
        self.assertEqual(backends["features"]["prepared-peer"], ["q-periapt-mlkem-native-sys/prepared-peer"])
        self.assertEqual(backends["features"]["default"], [])
        for name in ("curve25519-dalek", "subtle"):
            self.assertIs(sdk["dependencies"][name]["optional"], True)
        # The only additional paths to preparation are explicit repeated sends.
        # Check exact edges so a default, another provider or an ISA profile
        # cannot acquire the cache or enable extra features through an alias.
        ffi = tomllib.loads((ROOT / "crates/q-periapt-ffi/Cargo.toml").read_text())
        self.assertEqual(ffi["features"].get("default", []), [])
        self.assertEqual(sdk["features"]["repeated-peer"], ["prepared-peer"])
        self.assertEqual(sdk["features"]["repeated-peer-compact"], ["repeated-peer"])
        self.assertEqual(ffi["features"]["repeated-peer"], ["q-periapt-sdk/repeated-peer"])
        self.assertCountEqual(ffi["features"]["repeated-peer-compact"], [
            "repeated-peer", "q-periapt-sdk/repeated-peer-compact",
        ])
        for manifest, explicit in (
            (sdk, {"prepared-peer", "repeated-peer", "repeated-peer-compact"}),
            (backends, {"prepared-peer"}),
            (ffi, {"repeated-peer", "repeated-peer-compact"}),
        ):
            for name, edges in manifest["features"].items():
                if name not in explicit:
                    self.check_no_recipient_preparation(edges)
            for dep in manifest["dependencies"].values():
                if isinstance(dep, dict):
                    self.check_no_recipient_preparation(dep.get("features", []))

    def check_no_recipient_preparation(self, edges: list[str]) -> None:
        for edge in edges:
            self.assertNotIn("prepared-peer", edge)
            self.assertNotIn("repeated-peer", edge)

    def test_one_shot_only_forwards_the_explicit_feature(self) -> None:
        for feature in ("portable-one-shot", "aarch64-one-shot"):
            with self.subTest(feature=feature):
                self.check_one_shot_edges(feature)

    def check_one_shot_edges(self, feature: str) -> None:
        self.assertEqual(self.features[feature], ["prepared-peer"])
        for crate, dependency in (
            ("q-periapt-sdk", "q-periapt-backends"),
            ("q-periapt-backends", "q-periapt-mlkem-native-sys"),
        ):
            manifest = tomllib.loads((ROOT / "crates" / crate / "Cargo.toml").read_text())
            table = manifest["features"]
            self.assertEqual(table[feature], [f"{dependency}/{feature}"])
            self.assertEqual(table.get("default", []), [])
            self.assertNotIn(feature, manifest["dependencies"][dependency].get("features", []))
            for name, edges in table.items():
                if name == "linux-x86_64-split" and feature == "portable-one-shot":
                    # The split profile explicitly enables the local one-shot feature.
                    self.assertEqual([edge for edge in edges if feature in edge], [feature])
                elif name != feature:
                    self.assertFalse(any(feature in edge for edge in edges))

    def test_split_requires_explicit_sdk_and_backend_opt_in(self) -> None:
        split = "linux-x86_64-split"
        for crate, dependency in (
            ("q-periapt-sdk", "q-periapt-backends"),
            ("q-periapt-backends", "q-periapt-mlkem-native-sys"),
        ):
            with self.subTest(crate=crate):
                manifest = tomllib.loads((ROOT / "crates" / crate / "Cargo.toml").read_text())
                table = manifest["features"]
                self.assertEqual(table[split], [
                    "linux-x86_64-avx2", "portable-one-shot", f"{dependency}/{split}",
                ])
                for name, edges in table.items():
                    if name != split:
                        self.assertFalse(any(split in edge for edge in edges))

    def test_linux_candidate_remains_opt_in_at_each_public_edge(self) -> None:
        avx2, avx512 = "linux-x86_64-avx2", "linux-x86_64-avx512"
        for crate, dependency in (
            ("q-periapt-backends", "q-periapt-mlkem-native-sys"),
            ("q-periapt-sdk", "q-periapt-backends"),
            ("q-periapt-ffi", "q-periapt-backends"),
        ):
            with self.subTest(crate=crate):
                manifest = tomllib.loads((ROOT / "crates" / crate / "Cargo.toml").read_text())
                table = manifest["features"]
                self.assertEqual(table.get("default", []), [])
                self.assertEqual(table[avx2], [f"{dependency}/{avx2}"])
                self.assertEqual(table[avx512], [f"{dependency}/{avx512}"])
                self.assertEqual(manifest["dependencies"][dependency].get("features", []), [])

    def test_workspace_members_and_internal_pins_move_as_one_sdk_release(self) -> None:
        workspace = tomllib.loads((ROOT / "Cargo.toml").read_text())
        self.assertEqual(workspace["workspace"]["package"]["version"], SDK_VERSION)
        member_names = set()
        for member in workspace["workspace"]["members"]:
            manifest = tomllib.loads((ROOT / member / "Cargo.toml").read_text())
            member_names.add(manifest["package"]["name"])
            with self.subTest(member=member):
                self.assertEqual(manifest["package"]["version"], {"workspace": True})
                sections = [manifest, *manifest.get("target", {}).values()]
                for section in sections:
                    for key in ("dependencies", "dev-dependencies", "build-dependencies"):
                        for name, dependency in section.get(key, {}).items():
                            if name.startswith("q-periapt-"):
                                if name == "q-periapt-continuity-identity-candidate":
                                    self.assertEqual(manifest["package"]["name"], "q-periapt-sdk-wasm")
                                    self.assertIs(manifest["package"]["publish"], False)
                                    self.assertIs(section, manifest["target"]['cfg(all(target_arch = "wasm32", target_os = "unknown"))'])
                                    self.assertEqual(key, "dependencies")
                                    self.assertEqual(dependency, {
                                        "package": "q-periapt-continuity", "version": "=0.2.1", "optional": True,
                                        "path": "../../research/continuity-identity-candidate",
                                    })
                                else:
                                    self.assertEqual(dependency["version"], "=" + SDK_VERSION)
        # Independent workspaces have their own package versions and lockfiles,
        # but their path dependencies still resolve these workspace packages.
        for relative in ("Cargo.lock", "fuzz/Cargo.lock", "research/hqc-fips207-candidate/Cargo.lock"):
            with self.subTest(lockfile=relative):
                lock = tomllib.loads((ROOT / relative).read_text())
                versions = {
                    package["version"] for package in lock["package"]
                    if package["name"] in member_names
                }
                self.assertEqual(versions, {SDK_VERSION})


if __name__ == "__main__":
    unittest.main()
