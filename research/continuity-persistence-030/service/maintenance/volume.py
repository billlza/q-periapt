"""Exercise the installed host store on the internal SSD and a separately mounted APFS image."""

import argparse
import hashlib
import json
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def run(args):
    report = json.loads(args.report.read_bytes())
    require(
        hashlib.sha256(args.report.read_bytes()).hexdigest() == args.sha256,
        "SDK package report changed",
    )
    require(
        report["profile"] == "sdk-021"
        and report["git_dirty"] is False
        and report["diagnostic_only"] is False,
        "require a clean 0.2.1 package report",
    )
    # Release readers also verify ignored source-directory entries. Import the
    # selected extractor without adding Python cache files to that checkout.
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(args.source.resolve() / "artifact"))
    import rust_sdk_profile as sdk

    work = args.out.resolve()
    work.mkdir(mode=0o700)
    sdk.extract_recorded_crates(work, args.report.resolve().parent, report["crates"])
    deps = (
        '[package]\nname="q-periapt-media-consumer"\nversion="0.0.0"\nedition="2021"\npublish=false\n'
        '[workspace]\n[dependencies]\nq-periapt-host-store="=0.2.1"\nredb="=4.3.0"\n'
        "[patch.crates-io]\n"
    )
    # Bind every local library reachable from the installed host store.
    for name in sdk.CONSUMER_CRATES:
        if name == "q-periapt-rustls":
            continue
        deps += f'{name} = {{ path="packages/{name}-0.2.1" }}\n'
    (work / "Cargo.toml").write_text(deps)
    (work / "src").mkdir()
    shutil.copyfile(HERE / "volume.rs", work / "src/main.rs")
    environment = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("QPC_", "QPERIAPT_", "DYLD_", "LD_"))
    }
    environment.update(RUSTFLAGS="-Dwarnings", CARGO_TARGET_DIR=str(work / "target"))
    with (work / "build.log").open("x") as log:
        subprocess.run(
            ["cargo", "+1.98.1", "generate-lockfile", "--offline"],
            cwd=work,
            env=environment,
            stdout=log,
            stderr=log,
            check=True,
        )
        subprocess.run(
            ["cargo", "+1.98.1", "build", "--locked", "--offline"],
            cwd=work,
            env=environment,
            stdout=log,
            stderr=log,
            check=True,
        )
    exe = work / "target/debug/q-periapt-media-consumer"

    def probe(path, mode):
        path.mkdir(mode=0o700)
        return subprocess.check_output(
            [exe, path / "test.redb", mode], env=environment, text=True
        ).strip()

    internal = probe(work / "internal", "supported")
    with tempfile.TemporaryDirectory(prefix="qperiapt-mounted-media-", dir=work) as tmp:
        scratch = Path(tmp)
        image = scratch / "virtual.sparseimage"
        mount = scratch / "mnt"
        mount.mkdir()
        subprocess.run(
            [
                "hdiutil",
                "create",
                "-size",
                "128m",
                "-type",
                "SPARSE",
                "-fs",
                "APFS",
                "-volname",
                "QPeriaptMediaTest",
                image,
            ],
            check=True,
            capture_output=True,
        )
        attached = subprocess.check_output(
            [
                "hdiutil",
                "attach",
                "-nobrowse",
                "-owners",
                "on",
                "-mountpoint",
                mount,
                "-plist",
                image,
            ]
        )
        try:
            rows = plistlib.loads(attached)["system-entities"]
            require(
                sum(
                    Path(entry.get("mount-point", "/")).resolve() == mount.resolve()
                    for entry in rows
                )
                == 1,
                "unexpected volume mounted by hdiutil",
            )
            virtual = probe(mount / "private", "fallback")
        finally:
            subprocess.run(
                ["hdiutil", "detach", mount], check=True, capture_output=True
            )
    result = {
        "source_commit": report["base_commit"],
        "report_sha256": args.sha256,
        "host_store_sha256": report["crates"]["q-periapt-host-store"]["sha256"],
        "binary_sha256": hashlib.sha256(exe.read_bytes()).hexdigest(),
        "internal_apfs": internal,
        "virtual_apfs": virtual,
    }
    (work / "RESULTS.json").write_text(
        json.dumps(result, sort_keys=True, indent=2) + "\n"
    )
    print(json.dumps(result))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("report", "source", "out"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--sha256", required=True)
    run(parser.parse_args())
