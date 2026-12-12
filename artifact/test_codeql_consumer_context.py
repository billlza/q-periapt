from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest
from unittest import mock

import codeql_consumer_context as context
import rust_sdk_profile as sdk


class ConsumerContextTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()

    def owned_tree(self):
        parent = self.root / "owned"
        parent.mkdir()
        file = parent / "input"
        file.write_bytes(b"original")
        alias = parent / "alias"
        alias.symlink_to(self.root / "source")
        objects = {"owned": context.identity(parent), "owned/input": context.identity(file),
                   "owned/alias": context.identity(alias)}
        patch = mock.patch.object(context, "allowed_paths", return_value=set(objects))
        patch.start()
        self.addCleanup(patch.stop)
        return objects, parent, file, alias

    def test_owned_context_removes_only_its_objects(self):
        owned, parent, _, _ = self.owned_tree()
        context.remove_owned(self.root, owned)
        self.assertFalse(parent.exists())

    def test_modified_file_prevents_all_cleanup(self):
        owned, parent, file, alias = self.owned_tree()
        file.write_bytes(b"changed")
        with self.assertRaisesRegex(ValueError, "analysis input changed"):
            context.remove_owned(self.root, owned)
        self.assertTrue(parent.exists())
        self.assertTrue(alias.is_symlink())
        self.assertEqual(b"changed", file.read_bytes())

    def test_replaced_alias_and_unknown_child_are_preserved(self):
        owned, _, file, alias = self.owned_tree()
        alias.unlink()
        alias.symlink_to(self.root / "other")
        with self.assertRaises(ValueError):
            context.remove_owned(self.root, owned)
        self.assertTrue(file.exists())
        owned["owned/alias"] = context.identity(alias)
        unknown = file.with_name("unowned")
        unknown.write_bytes(b"keep")
        with self.assertRaisesRegex(ValueError, "unowned file"):
            context.remove_owned(self.root, owned)
        self.assertEqual(b"keep", unknown.read_bytes())

    def test_unexpected_receipt_path_cannot_be_deleted(self):
        path = self.root / "unrelated"
        path.write_bytes(b"keep")
        with mock.patch.object(context, "allowed_paths", return_value=set()):
            with self.assertRaisesRegex(ValueError, "unexpected temporary input"):
                context.remove_owned(self.root, {"unrelated": context.identity(path)})
        self.assertEqual(b"keep", path.read_bytes())

    def test_registry_wrong_checkout_and_missing_targets_fail(self):
        original = {"name": "consumer", "targets": [{"name": "test", "src_path": "/source/test.rs"}]}
        provider = {"name": "q-periapt-core", "source": None,
                    "manifest_path": "/source/Cargo.toml", "version": "0.2.1"}
        selected = {"q-periapt-core": (Path("/source/Cargo.toml"), "0.2.1")}
        context.check_metadata({"packages": [original, provider]}, original, selected)
        for replacement in ({"source": "registry"}, {"manifest_path": "/stale/Cargo.toml"},
                            {"version": "0.1.5"}, {"name": "q-periapt-other"}):
            with self.subTest(replacement=replacement), self.assertRaises(ValueError):
                context.check_metadata({"packages": [original, dict(provider, **replacement)]}, original, selected)
        with self.assertRaisesRegex(ValueError, "target paths or attributes"):
            context.check_metadata({"packages": [dict(original, targets=[]), provider]}, original, selected)
        with self.assertRaisesRegex(ValueError, "missing analysis provider"):
            context.check_metadata({"packages": [original]}, original, selected)

    def test_lock_identity_includes_source_version_and_checksum(self):
        template = '[[package]]\nname="dependency"\nversion="1"\nsource="registry"\nchecksum="aaa"\n'
        expected = context.external_packages(template.encode())
        for old, new in (("aaa", "bbb"), ('version="1"', 'version="2"'), ("registry", "other")):
            self.assertNotEqual(expected, context.external_packages(template.replace(old, new).encode()))

    def test_public_fixture_bytes_equal_the_packaging_vectors(self):
        actual = sdk.policy_fixture_inputs()
        self.assertEqual(7, len(actual))
        for vector, stem in zip(sdk.POLICIES, ("policy", "revoke", "enable")):
            source = json.loads((sdk.ROOT / "bindings" / vector).read_text())
            self.assertEqual(source["policy_toml"].encode(), actual[stem + ".toml"])
            name = "signature.bin" if stem == "policy" else stem + "-signature.bin"
            self.assertEqual(bytes.fromhex(source["signature"]), actual[name])
            if stem == "policy":
                self.assertEqual(bytes.fromhex(source["verification_key"]), actual["root.bin"])

    def test_provider_inventory_stays_on_current_source(self):
        for label, count in (("continuity-c", 10), ("sdk-rust", 9)):
            selected = context.providers(context.ROOT, label)
            self.assertEqual(count, len(selected))
            self.assertTrue(all(path.is_relative_to(context.ROOT) for path, _ in selected.values()))

    def test_preexisting_input_is_preserved_before_running_cargo(self):
        file = self.root / "already-present"
        file.write_bytes(b"keep")
        for toolchain in ("1.98.1", "1.99.0"):
            with self.subTest(toolchain=toolchain):
                output = self.root / ("receipts-" + toolchain)
                with mock.patch.object(context, "git_commit", return_value="a" * 40), \
                     mock.patch.object(context, "run_git_bytes", return_value=b""), \
                     mock.patch.object(context, "allowed_paths", return_value={"already-present"}), \
                     mock.patch.object(sdk, "command") as cargo:
                    with self.assertRaisesRegex(ValueError, "input already exists"):
                        context.prepare(self.root, output, [toolchain])
                cargo.assert_not_called()
                self.assertEqual(b"keep", file.read_bytes())
                state = json.loads((output / "STATE.json").read_text())
                self.assertFalse(state["prepared"])
                self.assertTrue(state["cleanup_completed"])

    def test_unknown_or_duplicate_toolchain_fails_before_creating_context(self):
        for toolchains in ([], ["stable"], ["1.99.0", "1.99.0"]):
            with self.subTest(toolchains=toolchains), mock.patch.object(sdk, "command") as cargo:
                output = self.root / "uncreated"
                with self.assertRaisesRegex(ValueError, "unexpected analysis toolchain"):
                    context.prepare(self.root, output, toolchains)
                self.assertFalse(output.exists())
                cargo.assert_not_called()

    def shared_build_fixture(self):
        source = self.root / "checkout"
        source.mkdir()
        (source / "Cargo.lock").write_text('package = []\n')
        candidate = source / context.CANDIDATE
        candidate.mkdir(parents=True)
        (candidate / "Cargo.lock").write_text('package = []\n')
        consumer = source / "consumer"
        (consumer / "fixtures").mkdir(parents=True)
        run = self.root / "profile-run"
        run.mkdir()
        output = run / "consumers"
        directory = run / "compile"
        environment = {"RUSTUP_TOOLCHAIN": "1.99.0", "CARGO_TARGET_DIR": str(directory)}
        return source, output, directory, environment

    def run_consumer_fixture(self, source, output, environment, *, shared=None,
                             compiler=b"rustc 1.99.0 (test)\nhost: x86_64-unknown-linux-gnu\n"):
        original = {"name": "consumer", "targets": [{"name": "main", "src_path": str(source / "consumer/main.rs")}]}
        manifest = source / "provider/Cargo.toml"
        provider = {"name": "q-periapt-core", "source": None, "manifest_path": str(manifest), "version": "0.2.1"}
        observed = []

        def command(argv, prefix, cwd, *, environment):
            observed.append((argv, prefix, cwd, dict(environment)))
            if argv[0] == "rustc":
                return compiler
            if "metadata" in argv:
                return json.dumps({"packages": [original] if "--no-deps" in argv else [original, provider]}).encode()
            self.assertIn("check", argv)
            self.assertIn("--locked", argv)
            self.assertIn("--offline", argv)
            if shared:
                self.assertTrue(Path(environment["CARGO_TARGET_DIR"]).is_dir())
            return b""

        with mock.patch.object(context, "CONSUMERS", {"sdk-rust": "consumer"}), \
             mock.patch.object(context, "allowed_paths", return_value={
                 "consumer/.cargo", "consumer/.cargo/config.toml", "consumer/Cargo.lock",
                 "consumer/fixtures/policy.toml"}), \
             mock.patch.object(context, "git_commit", return_value="a" * 40), \
             mock.patch.object(context, "run_git_bytes", return_value=b""), \
             mock.patch.object(context, "providers", return_value={"q-periapt-core": (manifest, "0.2.1")}), \
             mock.patch.object(sdk, "policy_fixture_inputs", return_value={"policy.toml": b"policy"}), \
             mock.patch.object(sdk, "command", side_effect=command):
            context.prepare(source, output, ["1.99.0"], environment=environment,
                            **({"build_target": shared, "build_directory": output.parent / "compile"} if shared else {}))
        return observed, json.loads((output / "STATE.json").read_text())

    def test_native_context_reuses_only_its_fresh_profile_directory_and_records_compiler(self):
        source, output, directory, environment = self.shared_build_fixture()
        observed, state = self.run_consumer_fixture(source, output, environment, shared="x86_64-unknown-linux-gnu")
        self.assertTrue(state["prepared"])
        self.assertEqual(state["build_context"], {
            "target": "x86_64-unknown-linux-gnu", "toolchain": "1.99.0",
            "directory": str(directory), "source_commit": "a" * 40,
            "compiler": "rustc 1.99.0 (test)\nhost: x86_64-unknown-linux-gnu\n",
        })
        builds = [call for call in observed if "check" in call[0]]
        self.assertEqual(len(builds), 1)
        self.assertEqual(builds[0][0][-2:], ["--target", "x86_64-unknown-linux-gnu"])
        self.assertTrue(all(call[3]["CARGO_TARGET_DIR"] == str(directory) for call in observed))
        self.assertFalse((output / "build").exists())
        self.assertEqual(state["consumers"]["sdk-rust"]["toolchains"], ["1.99.0"])

    def test_independent_context_keeps_its_host_check_and_separate_directory(self):
        source, output, directory, environment = self.shared_build_fixture()
        observed, state = self.run_consumer_fixture(source, output, environment)
        self.assertTrue(state["prepared"])
        self.assertNotIn("build_context", state)
        self.assertFalse(directory.exists())
        self.assertTrue(all(call[0][0] == "cargo" and "--target" not in call[0] for call in observed))
        self.assertTrue(all(call[3]["CARGO_TARGET_DIR"] == str(output / "build") for call in observed))

    def test_shared_context_rejects_compiler_or_host_mismatch_before_consumer_inputs(self):
        source, output, directory, environment = self.shared_build_fixture()
        with self.assertRaisesRegex(ValueError, "target or compiler differs"):
            self.run_consumer_fixture(source, output, environment, shared="x86_64-unknown-linux-gnu",
                                      compiler=b"rustc 1.99.0 (test)\nhost: aarch64-apple-darwin\n")
        state = json.loads((output / "STATE.json").read_text())
        self.assertFalse(state["prepared"])
        self.assertEqual(state["owned"], {})
        self.assertTrue(state["cleanup_completed"])
        self.assertFalse(directory.exists())

    def test_shared_context_refuses_reuse_or_environment_rebinding_before_commands(self):
        source, output, directory, environment = self.shared_build_fixture()
        variants = [
            ({}, {"build_target": "x86_64-unknown-linux-gnu"}),
            ({"RUSTUP_TOOLCHAIN": "1.98.1"}, {}),
            ({"CARGO_TARGET_DIR": str(directory.parent / "previous-run")}, {}),
            ({"CARGO_BUILD_TARGET": "wasm32-unknown-unknown"}, {}),
            ({"CARGO_BUILD_BUILD_DIR": str(directory.parent / "previous-intermediates")}, {}),
            ({}, {"build_target": "wasm32-unknown-unknown", "build_directory": directory}),
            ({}, {"build_target": "x86_64-unknown-linux-gnu", "build_directory": source / "target"}),
        ]
        for changes, options in variants:
            with self.subTest(changes=changes, options=options), mock.patch.object(sdk, "command") as command:
                supplied = options or {"build_target": "x86_64-unknown-linux-gnu", "build_directory": directory}
                with self.assertRaises(ValueError):
                    context.prepare(source, output, ["1.99.0"], environment=dict(environment, **changes), **supplied)
                command.assert_not_called()
                self.assertFalse(output.exists())
        directory.mkdir()
        retained = directory / "old-object"
        retained.write_bytes(b"preserve")
        with mock.patch.object(sdk, "command") as command, self.assertRaisesRegex(ValueError, "must be fresh"):
            context.prepare(source, output, ["1.99.0"], environment=environment,
                            build_target="x86_64-unknown-linux-gnu", build_directory=directory)
        command.assert_not_called()
        self.assertEqual(retained.read_bytes(), b"preserve")

    def test_workflow_runs_profile_preparation_before_queries_and_publication(self):
        source = (context.ROOT / ".github/workflows/codeql.yml").read_text()
        prepare = source.index("codeql_rust_profile.py prepare")
        analyze = source.index("codeql_rust_profile.py analyze")
        publication = source.index("codeql_rust_publication.py")
        self.assertLess(prepare, analyze)
        self.assertLess(analyze, publication)
        self.assertIn("needs: rust", source)
        self.assertNotIn("continue-on-error", source)

    def test_ambiguous_state_is_rejected_before_verify_or_cleanup(self):
        output = self.root / "receipts"
        output.mkdir()
        marker = self.root / "retained-input"
        marker.write_bytes(b"keep")
        for action in ("verify", "remove"):
            with self.subTest(action=action):
                (output / "STATE.json").write_bytes(
                    b'{"prepared":false,"prepared":true,"commit":"test","owned":{}}')
                with mock.patch.object(context, "ROOT", self.root / "checkout"), \
                     mock.patch.object(context.sys, "argv", ["context", action, "--output", str(output)]), \
                     mock.patch.object(context, "check_tree") as check, \
                     mock.patch.object(context, "remove_owned") as remove:
                    with self.assertRaisesRegex(ValueError, "duplicate"):
                        context.main()
                check.assert_not_called()
                remove.assert_not_called()
                self.assertEqual(marker.read_bytes(), b"keep")
                self.assertFalse((output / "REMOVED.json").exists())

    def test_ambiguous_cargo_metadata_fails_before_creating_consumer_inputs(self):
        (self.root / "Cargo.lock").write_text('package = []\n')
        candidate = self.root / context.CANDIDATE
        candidate.mkdir(parents=True)
        (candidate / "Cargo.lock").write_text('package = []\n')
        output = self.root / "receipts"
        with mock.patch.object(context, "git_commit", return_value="a" * 40), \
             mock.patch.object(context, "run_git_bytes", return_value=b""), \
             mock.patch.object(context, "allowed_paths", return_value=set()), \
             mock.patch.object(sdk, "command", return_value=b'{"packages":[],"packages":[]}') as cargo, \
             mock.patch.object(context, "providers") as providers:
            with self.assertRaisesRegex(ValueError, "duplicate"):
                context.prepare(self.root, output, ["1.98.1"])
        cargo.assert_called_once()
        providers.assert_not_called()
        state = json.loads((output / "STATE.json").read_text())
        self.assertFalse(state["prepared"])
        self.assertTrue(state["cleanup_completed"])
        self.assertEqual(state["owned"], {})


if __name__ == "__main__":
    unittest.main()
