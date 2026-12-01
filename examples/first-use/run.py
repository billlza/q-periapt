"""Run one first-use scenario against the public 0.2.0 packages."""
import argparse
import hashlib
import io
import json
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
from urllib.request import urlopen

HERE = Path(__file__).resolve().parent
RELEASE = "https://github.com/billlza/q-periapt/releases/download/abi2-platforms-v0.2.0/"
WASM = "q-periapt-sdk-wasm-0.2.0.tgz"
ENGINE = "q-periapt-continuity-0.2.0.crate"
POLICY = "signed-policy-vectors.json"
FILES = {
    WASM: (RELEASE + WASM, "09786cd0d5191222e7208b5235121b8530f0481046f35f97bfd81ca2b9a64b24"),
    ENGINE: (RELEASE + ENGINE, "fd51d1ef614b6143867e381cc7b7099081fd259d7ee5145083db0a4d9d9bc6c9"),
    POLICY: ("https://raw.githubusercontent.com/billlza/q-periapt/v0.2.0/bindings/" + POLICY,
             "83110fa4c73679e7b4b8d117cffe4f8388408500de2a354fb3d7982a129382f5"),
}
SDK_PINS = {
    "q-periapt-mlkem-native-sys": "f97dd8fda79f8135d4ada959f7955189ed664aecf7dd67f4f3e3f487f4448c7c",
    "q-periapt-core": "3032dd7d6bf7c4851cde1858794a19a3f4ef03a5e07680b70b3d918eb2faa59d",
    "q-periapt-kem": "75f43ce3b1dde4ae97200c57070a245be8a7da3113c515d3b0ab6385d5c46ef3",
    "q-periapt-sig": "e74facff7f24b37e93cb5ec3e9756328b1053ae9e9b622946021c4fc96a67653",
    "q-periapt-backends": "f090b62366c6cbb555a2e06885944c72a5a20a76b8b16af7fffa70d29fd04666",
    "q-periapt-policy": "c3553382a37bc0ac09da88d5b33c3f515da8c6215988ecbd211b59a704153b84",
    "q-periapt-sdk": "c05b3125d6c8e86ce1a7f88479f8fffd709551aed42b6921cf81ab3c863160cc",
    "q-periapt-host-store": "8f6f54e3f9380cca8f538ee96c5829b17bf63c1a5ea49fbad6b1413d066a25b4",
    "q-periapt-rustls": "165c5b9e6d6f8c91c7d7cf6383ca18d0739d18e298baf01bc9efd49724edb644",
}
for crate, pin in SDK_PINS.items():
    filename = f"{crate}-0.2.0.crate"
    FILES[filename] = (f"https://static.crates.io/crates/{crate}/{filename}", pin)


def asset(name, directory):
    url, expected = FILES[name]
    limit = 8 * 1024 * 1024
    with ((directory / name).open("rb") if directory is not None else urlopen(url, timeout=60)) as source:
        data = source.read(limit + 1)
    if len(data) > limit:
        raise ValueError(f"release asset exceeds the supported size: {name}")
    if hashlib.sha256(data).hexdigest() != expected:
        raise ValueError(f"release checksum mismatch for {name}")
    return data


def unpack(data, destination):
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
        archive.extractall(destination, filter="data")


def continuity_source(work, assets):
    unpack(asset(ENGINE, assets), work)
    engine = work / "q-periapt-continuity-0.2.0"
    patches = []
    for crate in SDK_PINS:
        name = f"{crate}-0.2.0"
        unpack(asset(name + ".crate", assets), work / "packages")
        patches.append(f'{crate} = {{ path = {json.dumps(str((work / "packages" / name).resolve()))} }}')
    # Preserve the release crate as the root so Cargo applies its build profiles.
    with (engine / "Cargo.toml").open("a") as manifest:
        manifest.write("\n[workspace]\n")
    config = work / ".cargo"
    config.mkdir()
    (config / "config.toml").write_text("[patch.crates-io]\n" + "\n".join(patches) + "\n")
    return engine


def continuity(work, assets):
    engine = continuity_source(work, assets)
    args = ["cargo", "test", "--locked", "--features", "connection-tls,anchor-tls,control-tls",
            "--test", "owned_connection", "--no-run", "--message-format=json"]
    compiled = subprocess.run(args, cwd=engine, stdout=subprocess.PIPE, text=True, check=True, timeout=900)
    binaries = [row["executable"] for line in compiled.stdout.splitlines()
                if (row := json.loads(line)).get("executable") and row["target"]["name"] == "owned_connection"]
    if len(binaries) != 1:
        raise RuntimeError("could not identify the release's external Continuity consumer")
    case = "reopen::public_session_reopen_after_expiry_reconciles_unknown_commit_over_real_tls"
    cases = subprocess.check_output([binaries[0], "--list"], cwd=engine, text=True)
    if f"{case}: test" not in cases.splitlines():
        raise RuntimeError("the selected release lacks its session-reopen scenario")
    completed = subprocess.run([binaries[0], "--exact", case, "--test-threads=1"],
                               cwd=engine, check=True, capture_output=True, text=True, timeout=180)
    if f"test {case} ... ok" not in completed.stdout or "1 passed;" not in completed.stdout:
        raise RuntimeError("missing Continuity delivery and recovery confirmation")
    print("Continuity: after the receiver restarted, both peers confirmed the original delivery")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("scenario", choices=("kem", "tls", "continuity"))
    parser.add_argument("--assets", type=Path, help="read pinned release files and public fixture from this directory")
    args = parser.parse_args()
    if args.scenario == "tls":
        subprocess.run(["cargo", "run", "--locked", "--quiet", "--manifest-path", HERE / "Cargo.toml"],
                       check=True, timeout=900)
        return
    with tempfile.TemporaryDirectory(prefix="q-periapt-first-use-") as temporary:
        work = Path(temporary)
        if args.scenario == "continuity":
            continuity(work, args.assets)
            return
        modules = work / "node_modules"
        unpack(asset(WASM, args.assets), modules)
        (modules / "package").rename(modules / "q-periapt-sdk-wasm")
        (work / POLICY).write_bytes(asset(POLICY, args.assets))
        shutil.copyfile(HERE / "kem.mjs", work / "kem.mjs")
        subprocess.run(["node", "kem.mjs", POLICY], cwd=work, check=True, timeout=30)


if __name__ == "__main__":
    main()
