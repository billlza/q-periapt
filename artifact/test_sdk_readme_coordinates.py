"""Check the actual installation coordinates in SDK and Continuity package documentation."""
import json
from pathlib import Path
import unittest

import android_sdk_package as android
import apple_sdk_profile as apple
import continuity_apple_package as continuity_apple
import continuity_service_package as services
import jvm_sdk_package as jvm
import rust_sdk_profile as rust
import sdk_github_publication_contract as publication
import wasm_sdk_package as wasm
import windows_package as windows
from package_bom import BomProfile

ROOT = Path(__file__).resolve().parent.parent


class PackageInstallationDocumentationTests(unittest.TestCase):
    def test_registry_readmes_match_their_package_and_current_documentation(self):
        for name in rust.COHORT:
            with self.subTest(package=name):
                readme = ROOT / "crates" / name / "README.md"
                rust.validate_installation_readme(readme.read_bytes(), name)

    def test_platform_instructions_select_the_matching_release_archives(self):
        apple_tag, platform_tag = publication.TAGS
        swift_url = f"releases/download/{apple_tag}/{apple.ARCHIVE_NAME}"
        continuity_url = f"releases/download/{platform_tag}/{continuity_apple.ARCHIVE}"
        wasm_archive = f"{wasm.NAME}-{wasm.VERSION}.tgz"
        docs = {
            "bindings/swift/SDKPackageREADME.md": (swift_url, continuity_url),
            "bindings/swift/ContinuityPackageConsumer/ApplePackageREADME.md": (continuity_url, swift_url),
            "bindings/android/PackageREADME.md": (android.COORDINATE, f"q-periapt-android-sdk-{android.VERSION}.tar.gz"),
            "bindings/kotlin/PackageREADME.md": (f"dev.qperiapt:{jvm.NAME}:{jvm.VERSION}", f"releases/download/{platform_tag}/q-periapt-jvm-{jvm.VERSION}-x86_64-unknown-linux-gnu.tar.gz"),
            "docs/SDK_WASM_PACKAGE.md": (f"releases/download/{platform_tag}/{wasm_archive}",),
            "crates/q-periapt-sdk-wasm/README.md": (f"releases/download/{platform_tag}/{wasm_archive}",),
            "crates/q-periapt-sdk-wasm/PackageREADME.md": (f"releases/download/{platform_tag}/{wasm_archive}",),
            "docs/SDK_GETTING_STARTED.md": (swift_url, continuity_url, android.COORDINATE, "QPeriaptSDK", wasm_archive),
        }
        for name, markers in docs.items():
            text = (ROOT / name).read_text(encoding="utf-8")
            if name == "docs/SDK_GETTING_STARTED.md":
                text = text.split("## Maintenance package selection\n", 1)[1].split("\n## ", 1)[0]
            for marker in markers:
                with self.subTest(document=name, marker=marker):
                    self.assertIn(marker, text)

    def test_wasm_offline_compiler_matches_preparation_and_guides(self):
        prepare = f"npm exec --yes --ignore-scripts --package typescript@{wasm.TYPESCRIPT_VERSION} -- tsc --version"
        for name in ("crates/q-periapt-sdk-wasm/README.md", "docs/SDK_WASM_PACKAGE.md", ".github/workflows/ci.yml"):
            with self.subTest(name=name):
                self.assertIn(prepare, (ROOT / name).read_text(encoding="utf-8"))

    def test_windows_guide_and_inventory_match_the_current_contract(self):
        contract = json.loads((ROOT / windows.SDK_CONTRACT_PATH).read_bytes())
        version = contract["package"]["semver"]
        count = len(contract["abi"]["exports"])
        profile = windows.PACKAGE_PROFILES[1]
        guide = (ROOT / "docs/SDK_WINDOWS_PACKAGE.md").read_text(encoding="utf-8")
        self.assertIn(f"releases/download/{publication.TAGS[1]}/q-periapt-c-abi2-{version}-{windows.TARGET}.zip", guide)
        self.assertIn(windows.SDK_CONTRACT_PATH, guide)
        self.assertIn(f"-Profile {profile} -Mode VerifyArchive", guide)
        self.assertIn(f"{count} SDK functions", guide)
        self.assertIn(f"{count} callable SDK symbols", guide)
        self.assertIn(f"{count} import-address symbols", guide)
        self.assertIn("PRIVATE /W4 /WX /utf-8", guide)
        native = BomProfile(f"native-{profile}")
        self.assertIn(f"profile=BomProfile.{native.name}", (ROOT / "docs/SDK_CBOM.md").read_text(encoding="utf-8"))

    def test_packaged_service_guide_matches_its_archive(self):
        path, = (name for name, destination in services.DOCS.items() if destination == "README.md")
        self.assertIn(f"{services.NAME}-{services.VERSION}-<target>.tar.gz", (ROOT / path).read_text())


if __name__ == "__main__":
    unittest.main()
