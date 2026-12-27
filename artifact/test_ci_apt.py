"""Exercise the installer configuration and real APT's signed mirror boundary."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from email.utils import format_datetime
import hashlib
import http.server
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest


SCRIPT = Path(__file__).with_name("ci_apt.sh")
ARCHIVE_KEY = "/usr/share/keyrings/ubuntu-archive-keyring.gpg"


def configure(root: Path, suite: str = "noble", architecture: str = "amd64", mode: str = "mirrors"):
    return subprocess.run(
        ["bash", "-c", 'source "$1"; write_sources "$2" ubuntu "$3" "$4" "$5"',
         "configure", str(SCRIPT), str(root), suite, architecture, mode],
        capture_output=True, text=True, timeout=10, check=False,
    )


class AptSourceConfigurationTests(unittest.TestCase):
    def test_invalid_acquisition_options_fail_before_using_apt(self):
        for arguments in (["-t", "0"], ["-t", "901"], ["-t", "15m"], ["-x"]):
            with self.subTest(arguments=arguments):
                result = subprocess.run(
                    ["bash", str(SCRIPT), *arguments, "binutils-mingw-w64-x86-64"],
                    capture_output=True, text=True, check=False, timeout=5,
                )
                self.assertEqual(result.returncode, 2)
                self.assertNotIn("sudo", result.stderr)

    def test_all_supported_targets_keep_archive_trust_and_architecture_selection(self):
        for suite, arch in (("jammy", "amd64"), ("noble", "amd64"),
                            ("resolute", "amd64"), ("resolute", "amd64v3"),
                            ("noble", "arm64")):
            with self.subTest(suite=suite, arch=arch), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                result = configure(root, suite, arch)
                self.assertEqual(result.returncode, 0, result.stderr)
                mirrors = (root / "mirrors.list").read_text().splitlines()
                self.assertEqual(len(mirrors), 2)
                self.assertTrue(mirrors[0].endswith("\tpriority:1"))
                self.assertTrue(mirrors[1].endswith("\tpriority:2"))
                self.assertTrue(all(line.startswith("https://") for line in mirrors))
                primary = ("https://ports.ubuntu.com/ubuntu-ports" if arch == "arm64"
                           else "https://archive.ubuntu.com/ubuntu")
                self.assertEqual(mirrors[0], primary + "\tpriority:1")
                sources = (root / "sources.list").read_text().splitlines()
                self.assertEqual(sources, [
                    f"deb [signed-by={ARCHIVE_KEY}] mirror+file:{root}/mirrors.list "
                    f"{pocket} main restricted universe multiverse"
                    for pocket in (suite, suite + "-updates", suite + "-security", suite + "-backports")
                ])

    def test_unsupported_target_fails_before_emitting_sources(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            result = configure(root, "noble", "unsupported")
            self.assertEqual(result.returncode, 2)
            self.assertIn("unsupported Ubuntu suite/architecture", result.stderr)
            self.assertEqual(list(root.iterdir()), [])

    def test_primary_mode_writes_only_direct_official_ubuntu_sources(self):
        for suite, arch in (("jammy", "amd64"), ("noble", "amd64"),
                            ("resolute", "amd64"), ("resolute", "amd64v3"),
                            ("noble", "arm64")):
            with self.subTest(suite=suite, arch=arch), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                result = configure(root, suite, arch, "primary")
                self.assertEqual(result.returncode, 0, result.stderr)
                primary = ("https://ports.ubuntu.com/ubuntu-ports" if arch == "arm64"
                           else "https://archive.ubuntu.com/ubuntu")
                self.assertEqual((root / "sources.list").read_text().splitlines(), [
                    f"deb [signed-by={ARCHIVE_KEY}] {primary} {pocket} main restricted universe multiverse"
                    for pocket in (suite, suite + "-updates", suite + "-security", suite + "-backports")
                ])
                self.assertEqual([p.name for p in root.iterdir()], ["sources.list"])

    def test_option_dispatch_keeps_default_and_primary_acquisition_bounds(self):
        # This captures dispatch only, with a controlled Ubuntu host identity.
        # Real APT, timeout and authentication are exercised separately below.
        command = '''source "$1"; trace=$2; shift 2
function . { [[ $1 == /etc/os-release ]]; ID=ubuntu; VERSION_CODENAME=noble; }
function test {
  if [[ $* == '-r /usr/share/keyrings/ubuntu-archive-keyring.gpg' ]]; then return 0; fi
  builtin test "$@"
}
dpkg() { [[ $* == --print-architecture ]]; printf 'amd64\\n'; }
sudo() { [[ $1 == -n ]]; shift; "$@"; }
install_packages() { printf '%s\\n' "$@" > "$trace"; cp "$1/sources.list" "$trace.sources"; return 100; }
main "$@"
'''
        for flags, deadline, retries, options in (([], "360", "1", []),
                                                  (["-p"], "360", "0", []),
                                                  (["-n", "-t", "900"], "900", "1", ["--no-install-recommends"]),
                                                  (["-n", "-n"], "360", "1", ["--no-install-recommends"]),
                                                  (["-p", "-n", "-t", "20"], "20", "0", ["--no-install-recommends"])):
            with self.subTest(flags=flags), tempfile.TemporaryDirectory() as name:
                trace = Path(name) / "dispatch"
                result = subprocess.run(["bash", "-c", command, "dispatch", str(SCRIPT), str(trace),
                                         *flags, "libssl-dev", "pkg-config"],
                                        capture_output=True, text=True, timeout=5, check=False)
                self.assertEqual(result.returncode, 100, result.stderr)
                workspace, *arguments = trace.read_text().splitlines()
                self.assertEqual(arguments, [deadline, retries, *options, "libssl-dev", "pkg-config"])
                self.assertFalse(Path(workspace).exists(), "temporary APT state must be cleaned on failure")
                sources = trace.with_suffix(".sources").read_text()
                self.assertEqual("mirror+file:" in sources, "-p" not in flags)

    def test_bounded_mirror_refresh_uses_fresh_lists_and_installs_only_once(self):
        # Exercise the production child shell with a deterministic APT transcript.
        # The real timeout and signed archives are covered by Linux tests below.
        original = SCRIPT.read_text()
        start = original.index("  sudo -n /usr/bin/timeout")
        child = original.index("/bin/bash -c", start)
        script = (original[:start] + "  " + original[child:]).replace(
            "/usr/bin/apt-get", '"$apt_workspace/apt-stub"'
        ).replace("sleep 5", ":")
        stub = """#!/bin/bash
set -eu
echo "$*" >> "$TRACE"
if [[ "$*" == *" install --yes "* ]]; then
    if [[ "$CASE" == failed-install ]]; then exit 100; fi
    exit 0
fi
if [[ "$*" == *"/refreshed-lists"* ]]; then
    if [[ "$CASE" == still-syncing || "$CASE" == dns-persistent ]]; then exit 100; fi
    exit 0
fi
if [[ "$CASE" == normal ]]; then exit 0; fi
if [[ "$CASE" == auth ]]; then echo 'E: Invalid signature' >&2; exit 100; fi
if [[ "$CASE" == hash ]]; then echo 'E: Hash Sum mismatch' >&2; exit 100; fi
if [[ "$CASE" == dns* ]]; then
    url=https://archive.ubuntu.com/ubuntu/dists/noble/InRelease
    host=archive.ubuntu.com
    case "$CASE" in
        dns-url) url=${url/archive.ubuntu.com/example.org} ;;
        dns-host) host=example.org ;;
        dns-pocket) url=${url/noble/jammy} ;;
        dns-warning) echo 'W: GPG error' >&2 ;;
        dns-other) echo 'E: Invalid signature' >&2 ;;
    esac
    echo "E: Failed to fetch $url  Temporary failure resolving '$host'" >&2
    if [[ "$CASE" == dns-mixed ]]; then echo 'E: Hash Sum mismatch' >&2; fi
elif [[ "$CASE" == noble* ]]; then
    main='https://archive.ubuntu.com/ubuntu/dists/noble-security/main/binary-amd64/Packages.xz'
    other=${main/main/universe}
    if [[ "$CASE" != noble-blank ]]; then
        echo "E: Failed to fetch $main  File has unexpected size (1312668 != 1312512). Mirror sync in progress? [IP: 91.189.91.83 443]" >&2
    fi
    case "$CASE" in
        noble-origin) other=${other/archive.ubuntu.com/example.org} ;;
        noble-pocket) other=${other/noble-security/noble-updates} ;;
        noble-arch) other=${other/amd64/arm64} ;;
        noble-hash) other="$other  Hash Sum mismatch" ;;
        noble-warning) echo 'W: GPG error' >&2 ;;
    esac
    echo "E: Failed to fetch $other  " >&2
else
    echo 'E: Failed to fetch https://mirrors.edge.kernel.org/ubuntu/dists/resolute-security/main/binary-amd64v3/Packages.xz  File has unexpected size (856684 != 861960). Mirror sync in progress? [IP: 142.0.200.124 443]' >&2
fi
echo 'E: Some index files failed to download. They have been ignored, or old ones used instead.' >&2
if [[ "$CASE" == mixed ]]; then echo 'E: Invalid signature' >&2; fi
if [[ "$CASE" == other-status ]]; then exit 77; fi
exit 100
"""
        for case, retries, rc, commands in (
            ("normal", 1, 0, ["update", "install"]),
            ("dns", 0, 0, ["update", "update", "install"]),
            ("dns", 1, 100, ["update"]),
            ("dns-persistent", 0, 100, ["update", "update"]),
            ("sync", 1, 0, ["update", "update", "install"]),
            ("sync", 0, 0, ["update", "update", "install"]),
            ("noble", 0, 0, ["update", "update", "install"]),
            *((case, 0, 100, ["update"]) for case in (
                "dns-url", "dns-host", "dns-pocket", "dns-warning", "dns-mixed", "dns-other",
                "noble-blank", "noble-origin", "noble-pocket", "noble-arch", "noble-hash", "noble-warning",
                "auth", "hash", "mixed",
            )),
            ("still-syncing", 1, 100, ["update", "update"]),
            ("failed-install", 1, 100, ["update", "update", "install"]),
            ("auth", 1, 100, ["update"]),
            ("hash", 1, 100, ["update"]),
            ("mixed", 1, 100, ["update"]),
            ("other-status", 1, 77, ["update"]),
        ):
            with self.subTest(case=case, retries=retries), tempfile.TemporaryDirectory() as name:
                root = Path(name)
                if case.startswith("dns"):
                    setup = configure(root, mode="primary" if retries == 0 else "mirrors")
                    self.assertEqual(setup.returncode, 0, setup.stderr)
                program = root / "apt-stub"
                program.write_text(stub)
                program.chmod(0o700)
                trace = root / "trace"
                helper = root / "helper.sh"
                helper.write_text(script)
                result = subprocess.run(
                    ["bash", "-c", 'source "$1"; install_packages "$2" 15 "$3" valgrind',
                     "test", str(helper), str(root), str(retries)],
                    env={**os.environ, "TRACE": str(trace), "CASE": case},
                    capture_output=True, text=True, timeout=10, check=False,
                )
                self.assertEqual(result.returncode, rc, result.stderr)
                calls = trace.read_text().splitlines()
                self.assertEqual(["install" if " install --yes " in line else "update"
                                  for line in calls], commands)
                for i, line in enumerate(calls):
                    self.assertIn(f"Acquire::Retries={retries} ", line)
                    self.assertIn(f"Dir::Etc::sourcelist={root}/sources.list ", line)
                    self.assertIn("APT::Get::AllowUnauthenticated=false", line)
                    self.assertIn("APT::Update::Error-Mode=any", line)
                    self.assertEqual("/refreshed-lists" in line, i > 0 and case != "normal")
                    self.assertEqual("Acquire::https::No-Cache=true" in line, i > 0 and case != "normal")

    def test_openssl_workflows_select_primary_mode_and_checkout_its_input(self):
        workflows = SCRIPT.parent.parent / ".github/workflows"
        for name, triggers in (("reference-account", 2), ("reference-root", 0),
                               ("independent-continuity", 1), ("directory-lease-contract", 1)):
            with self.subTest(workflow=name):
                text = (workflows / f"{name}.yml").read_text()
                self.assertEqual(text.count("run: bash artifact/ci_apt.sh -p libssl-dev pkg-config\n"), 1)
                self.assertNotIn("sudo apt-get update", text)
                for path in ("artifact/ci_apt.sh", "artifact/test_ci_apt.py"):
                    self.assertEqual(text.count("      - " + path + "\n"), triggers)
                if name == "directory-lease-contract":
                    sparse = text.split("          sparse-checkout: |\n", 1)[1].split("      - uses:", 1)[0]
                    self.assertIn("            artifact\n", sparse)


@unittest.skipUnless(sys.platform == "linux", "real APT acquisition requires Linux")
class AptAcquisitionFixture(unittest.TestCase):
    source_mode = "mirrors"

    def setUp(self):
        for tool in ("apt-get", "gpg", "dpkg-deb"):
            self.assertIsNotNone(shutil.which(tool), f"required Linux test tool: {tool}")
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.repository = self.root / "repository"
        self.repository.mkdir()
        self.gnupg = self.root / "gnupg"
        self.gnupg.mkdir(mode=0o700)
        self.gpg("--quick-generate-key", "APT fixture <fixture@example.invalid>", "ed25519", "sign", "0")
        self.keyring = self.root / "fixture.gpg"
        self.keyring.write_bytes(self.gpg("--export").stdout)
        package = self.root / "package"
        (package / "DEBIAN").mkdir(parents=True)
        (package / "DEBIAN/control").write_text(
            "Package: qperiapt-apt-fixture\nVersion: 1.0\nArchitecture: all\n"
            "Maintainer: Test <fixture@example.invalid>\nDescription: isolated acquisition fixture\n")
        (package / "usr/share/qperiapt-apt-fixture").mkdir(parents=True)
        (package / "usr/share/qperiapt-apt-fixture/probe").write_text("authenticated fixture\n")
        self.deb = self.repository / "pool/probe.deb"
        self.deb.parent.mkdir()
        subprocess.run(["dpkg-deb", "--build", "--root-owner-group", str(package), str(self.deb)],
                       check=True, capture_output=True, timeout=15)
        self.deb_digest = hashlib.sha256(self.deb.read_bytes()).hexdigest()
        self.write_release()
        self.primary_fails = self.source_mode == "mirrors"
        self.failed_pocket = None
        self.failure_status = 503
        self.secondary_fails = False
        self.requests = []
        owner = self

        class Handler(http.server.SimpleHTTPRequestHandler):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, directory=str(owner.repository), **kwargs)

            def do_GET(self):
                owner.requests.append(self.path)
                prefix = self.path.split("/", 2)[1]
                if prefix == "ambient":
                    self.send_error(403, "unrelated external source")
                    return
                if ((prefix == "primary" and (owner.primary_fails
                     or (owner.failed_pocket and f"/dists/{owner.failed_pocket}/" in self.path)))
                        or (prefix == "secondary" and owner.secondary_fails)):
                    self.send_error(owner.failure_status, "controlled archive outage")
                    return
                if prefix not in ("primary", "secondary"):
                    self.send_error(404)
                    return
                self.path = "/" + self.path.split("/", 2)[2]
                super().do_GET()

            def log_message(self, _format, *args):
                return

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        self.addCleanup(server.server_close)
        self.addCleanup(worker.join, 5)
        self.addCleanup(server.shutdown)
        self.config = self.root / "apt"
        self.config.mkdir()
        result = configure(self.config, mode=self.source_mode)
        self.assertEqual(result.returncode, 0, result.stderr)
        # Replace only the external endpoints and signing key in the generated
        # production configuration. No APT process or verification is mocked.
        sources = self.config / "sources.list"
        self.server_url = f"http://127.0.0.1:{server.server_port}"
        if self.source_mode == "mirrors":
            mirror_file = self.config / "mirrors.list"
            lines = mirror_file.read_text().splitlines()
            mirror_file.write_text("".join(
                f"{self.server_url}/{prefix}\t{line.split(chr(9), 1)[1]}\n"
                for prefix, line in zip(("primary", "secondary"), lines, strict=True)))
        sources.write_text(sources.read_text().replace(ARCHIVE_KEY, str(self.keyring)).replace(
            "https://archive.ubuntu.com/ubuntu", self.server_url + "/primary"))
        (self.config / "status").touch()
        for name in ("sourceparts", "lists/partial", "cache/archives/partial", "trustedparts"):
            (self.config / name).mkdir(parents=True)

    def gpg(self, *arguments):
        return subprocess.run(
            ["gpg", "--batch", "--yes", "--no-options", "--homedir", str(self.gnupg),
             "--pinentry-mode", "loopback", "--passphrase", "", *arguments],
            capture_output=True, timeout=15, check=True,
        )

    def write_release(self, *, expired=False, future=False):
        data = ("Package: qperiapt-apt-fixture\nVersion: 1.0\nArchitecture: all\n"
                "Maintainer: Test <fixture@example.invalid>\nDescription: acquisition fixture\n"
                f"Filename: pool/probe.deb\nSize: {self.deb.stat().st_size}\n"
                f"SHA256: {self.deb_digest}\n\n").encode()
        now = datetime.now(timezone.utc)
        for suite in ("noble", "noble-updates", "noble-security", "noble-backports"):
            directory = self.repository / "dists" / suite
            checksums = []
            for component in ("main", "restricted", "universe", "multiverse"):
                relative = f"{component}/binary-amd64/Packages"
                index = directory / relative
                index.parent.mkdir(parents=True, exist_ok=True)
                content = data if component == "main" else b""
                index.write_bytes(content)
                checksums.append(f" {hashlib.sha256(content).hexdigest()} {len(content)} {relative}\n")
            release = directory / "Release"
            release.write_text(
                f"Origin: QPeriapt fixture\nSuite: {suite}\nCodename: {suite}\n"
                f"Date: {format_datetime(now + timedelta(days=1 if future else -2), usegmt=True)}\n"
                f"Valid-Until: {format_datetime(now + timedelta(days=-1 if expired else 2), usegmt=True)}\n"
                "Architectures: amd64\nComponents: main restricted universe multiverse\nSHA256:\n"
                + "".join(checksums))
            self.gpg("--output", str(directory / "InRelease"), "--clearsign", str(release))

    def apt(self, *arguments):
        options = {
            "Dir::Etc::sourcelist": self.config / "sources.list",
            "Dir::Etc::sourceparts": self.config / "sourceparts",
            "Dir::Etc::trusted": self.keyring,
            "Dir::Etc::trustedparts": self.config / "trustedparts",
            "Dir::State::status": self.config / "status",
            "Dir::State::lists": self.config / "lists",
            "Dir::Cache": self.config / "cache",
            "APT::Architecture": "amd64", "Acquire::Retries": "0",
            "Acquire::http::Timeout": "2", "Acquire::Languages": "none",
            "Acquire::Check-Date": "true", "Acquire::Check-Valid-Until": "true",
            "Acquire::AllowInsecureRepositories": "false",
            "Acquire::AllowDowngradeToInsecureRepositories": "false",
            "APT::Get::AllowUnauthenticated": "false", "APT::Update::Error-Mode": "any",
        }
        return subprocess.run(
            ["/usr/bin/apt-get", *(word for k, v in options.items() for word in ("-o", f"{k}={v}")),
             *arguments], env={**os.environ, "LC_ALL": "C"},
            capture_output=True, text=True, timeout=30, check=False,
        )


class AptMirrorAcquisitionTests(AptAcquisitionFixture):
    def test_unavailable_primary_fetches_verified_package_from_secondary(self):
        updated = self.apt("update")
        self.assertEqual(updated.returncode, 0, updated.stdout + updated.stderr)
        downloaded = self.apt("install", "--download-only", "--yes", "qperiapt-apt-fixture")
        self.assertEqual(downloaded.returncode, 0, downloaded.stdout + downloaded.stderr)
        archives = list((self.config / "cache/archives").glob("*.deb"))
        self.assertEqual(len(archives), 1)
        self.assertEqual(hashlib.sha256(archives[0].read_bytes()).hexdigest(), self.deb_digest)
        self.assertTrue(any(p.startswith("/primary/") for p in self.requests))
        self.assertIn("/secondary/pool/probe.deb", self.requests)
        self.assertEqual((self.config / "status").read_bytes(), b"")

    def test_all_mirrors_unavailable_is_failure(self):
        self.secondary_fails = True
        updated = self.apt("update")
        self.assertNotEqual(updated.returncode, 0)
        self.assertIn("503", updated.stdout + updated.stderr)

    def test_invalid_signature_is_failure(self):
        for signed in self.repository.glob("dists/*/InRelease"):
            signed.write_bytes(signed.read_bytes().replace(b"Origin: QPeriapt", b"Origin: Tampered"))
        updated = self.apt("update")
        self.assertNotEqual(updated.returncode, 0)
        self.assertIn("signature", (updated.stdout + updated.stderr).lower())

    def test_expired_signed_release_is_failure(self):
        self.write_release(expired=True)
        updated = self.apt("update")
        self.assertNotEqual(updated.returncode, 0)
        self.assertIn("expired", (updated.stdout + updated.stderr).lower())

    def test_package_hash_mismatch_is_failure(self):
        updated = self.apt("update")
        self.assertEqual(updated.returncode, 0, updated.stdout + updated.stderr)
        self.deb.write_bytes(b"x" * self.deb.stat().st_size)
        downloaded = self.apt("install", "--download-only", "--yes", "qperiapt-apt-fixture")
        self.assertNotEqual(downloaded.returncode, 0)
        self.assertIn("Hash Sum mismatch", downloaded.stdout + downloaded.stderr)
        self.assertEqual(list((self.config / "cache/archives").glob("*.deb")), [])


class AptPrimaryAcquisitionTests(AptAcquisitionFixture):
    source_mode = "primary"

    def install(self):
        ambient = self.root / "ambient.list"
        ambient.write_text(f"deb [signed-by={self.keyring}] {self.server_url}/ambient noble main\n")
        ambient_parts = self.root / "ambient.d"
        ambient_parts.mkdir(exist_ok=True)
        shutil.copyfile(ambient, ambient_parts / "microsoft.list")
        config = self.root / "runtime.conf"
        config.write_text("".join(f'{key} "{value}";\n' for key, value in {
            "Dir::Etc::sourcelist": ambient,
            "Dir::Etc::sourceparts": ambient_parts,
            "Dir::State::status": self.config / "status",
            "Dir::Etc::trusted": self.keyring,
            "Dir::Etc::trustedparts": self.config / "trustedparts",
            "APT::Architecture": "amd64",
            "Acquire::Retries": "7",
        }.items()))
        bash_env = self.root / "trace.sh"
        bash_env.write_text("set -x\n")
        # Only privilege escalation is replaced. Execute the production child
        # shell, real timeout and real APT; --download-only leaves dpkg untouched.
        result = subprocess.run(
            ["bash", "-c", 'source "$1"; sudo() { [[ $1 == -n ]]; shift; "$@"; }; '
             'install_packages "$2" 20 0 --download-only qperiapt-apt-fixture',
             "install", str(SCRIPT), str(self.config)],
            env={**os.environ, "LC_ALL": "C", "APT_CONFIG": str(config), "BASH_ENV": str(bash_env)},
            capture_output=True, text=True, timeout=25, check=False,
        )
        self.assertFalse(any(path.startswith(("/secondary/", "/ambient/")) for path in self.requests))
        self.assertEqual((self.config / "status").read_bytes(), b"")
        return result

    def apt_commands(self, result):
        return re.findall(r"^\+ /usr/bin/apt-get .* (update|install)(?: |$)", result.stderr, re.M)

    def test_verified_primary_package_ignores_unrelated_external_sources(self):
        result = self.install()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.apt_commands(result), ["update", "install"])
        archives = list((self.config / "cache/archives").glob("*.deb"))
        self.assertEqual(len(archives), 1)
        self.assertEqual(hashlib.sha256(archives[0].read_bytes()).hexdigest(), self.deb_digest)
        self.assertIn("/primary/pool/probe.deb", self.requests)

    def test_partial_update_failure_is_not_retried_and_never_installs(self):
        self.failed_pocket = "noble-security"
        self.failure_status = 403
        result = self.install()
        self.assertEqual(result.returncode, 100, result.stdout + result.stderr)
        self.assertIn("403", result.stdout + result.stderr)
        self.assertEqual(self.apt_commands(result), ["update"])
        self.assertEqual(self.requests.count("/primary/dists/noble-security/InRelease"), 1)
        self.assertNotIn("/primary/pool/probe.deb", self.requests)
        self.assertEqual(list((self.config / "cache/archives").glob("*.deb")), [])

    def test_invalid_signature_stops_before_install(self):
        for signed in self.repository.glob("dists/*/InRelease"):
            signed.write_bytes(signed.read_bytes().replace(b"Origin: QPeriapt", b"Origin: Tampered"))
        result = self.install()
        self.assertEqual(result.returncode, 100)
        self.assertIn("signature", (result.stdout + result.stderr).lower())
        self.assertEqual(self.apt_commands(result), ["update"])

    def test_expired_release_stops_before_install(self):
        self.write_release(expired=True)
        result = self.install()
        self.assertEqual(result.returncode, 100)
        self.assertIn("expired", (result.stdout + result.stderr).lower())
        self.assertEqual(self.apt_commands(result), ["update"])

    def test_future_release_stops_before_install(self):
        self.write_release(future=True)
        result = self.install()
        self.assertEqual(result.returncode, 100)
        self.assertIn("not valid yet", (result.stdout + result.stderr).lower())
        self.assertEqual(self.apt_commands(result), ["update"])

    def test_unsigned_release_stops_before_install(self):
        for signed in self.repository.glob("dists/*/InRelease"):
            signed.unlink()
        result = self.install()
        self.assertEqual(result.returncode, 100)
        self.assertIn("not signed", (result.stdout + result.stderr).lower())
        self.assertEqual(self.apt_commands(result), ["update"])

    def test_package_hash_mismatch_remains_failure(self):
        self.deb.write_bytes(b"x" * self.deb.stat().st_size)
        result = self.install()
        self.assertEqual(result.returncode, 100)
        self.assertIn("Hash Sum mismatch", result.stdout + result.stderr)
        self.assertEqual(self.apt_commands(result), ["update", "install"])
        self.assertEqual(list((self.config / "cache/archives").glob("*.deb")), [])


if __name__ == "__main__":
    unittest.main()
