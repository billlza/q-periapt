"""Replay public SPQR traces under both builds and compare the complete trace files."""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def require_digest(path: Path, expected: str) -> None:
    if digest(path) != expected:
        raise ValueError(f"unexpected SHA-256 for {path}")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository", type=Path)
    parser.add_argument("secrets_crate", type=Path)
    parser.add_argument("work", type=Path)
    parser.add_argument("--target", help="Cargo target; set its linker and runner when crossing.")
    options = parser.parse_args()
    source = options.repository.resolve() / "research/continuity-spqr-reference"
    work = options.work.resolve()
    work.mkdir()
    require_digest(source / "Cargo.lock", "482636f4a58a3ba22cbd0d12917700e1df9ffa93f5b5d57d85c8e7eec3975a87")
    require_digest(source / "TRACE_CORPUS.json", "2df62d39ffcd2cd0cd3365eb3648532791b009da8c8713eb170196985fed639b")
    require_digest(source / "src/main.rs", "2255c4deedbac9dd28314988b7e0af7f7e09d83b884e553b1c2f7231322f9894")
    require_digest(options.secrets_crate, "1ce650f3041b44ba40d4263852347d007cd2cd9d1cc856a6f6c8b2e10c3fd40b")
    with tarfile.open(options.secrets_crate) as archive:
        archive.extractall(work, filter="data")
    dependency = work / "libcrux-secrets-0.0.5/src/int.rs"
    text = dependency.read_text()
    old = '"cmp {cond:w}, 0",'
    if text.count(old) != 4:
        raise ValueError("unexpected selector instruction count")
    dependency.write_text(text.replace(old, '"tst {cond:w}, 0xff",'))
    require_digest(dependency, "26317ed554204ee33306db8b099e0d3e3a6c5f1758a27edebbe4d4080f27ee82")

    original = work / "original"
    original.mkdir()
    (original / "src").mkdir()
    for filename in ("Cargo.toml", "Cargo.lock", "LICENSE"):
        shutil.copyfile(source / filename, original / filename)
    # Preserve the driver and event writer, keeping only public delivery schedules.
    driver = (source / "src/main.rs").read_text()
    omit = ["mod compromise;", "compromise: compromise::Experiment", "self.compromise.sent(", "run.compromise.capture("]
    driver = "\n".join(line for line in driver.split("\n") if not any(term in line for term in omit))
    begin = driver.index("    let compromise = run.compromise.report")
    driver = driver[:begin] + driver[driver.index("    Ok(", begin):]
    driver = driver[:driver.index("fn controls() ->")] + driver[driver.index("fn main() ->"):]
    driver = driver.replace('"controls":controls()?,', "")
    (original / "src/main.rs").write_text(driver)
    require_digest(original / "src/main.rs", "e447b77d4937a01120d3476581c3a764368b270949763a3274f700f9769ebeb3")
    fixed = work / "fixed"
    shutil.copytree(original, fixed)
    with (fixed / "Cargo.toml").open("a") as manifest:
        manifest.write('\n[patch.crates-io]\nlibcrux-secrets = { path = "../libcrux-secrets-0.0.5" }\n')

    corpus = json.loads((source / "TRACE_CORPUS.json").read_text())["traces"]
    target = ["--target", options.target] if options.target else []
    env = dict(os.environ)
    env.setdefault("CARGO_TARGET_DIR", str(work / "target"))
    for variant in (original, fixed):
        out = work / ("traces-" + variant.name)
        if variant == fixed:
            # The path override keeps all versions fixed. Cargo validates this lock with --locked.
            expected_lock = (original / "Cargo.lock").read_text().replace(
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                'checksum = "1ce650f3041b44ba40d4263852347d007cd2cd9d1cc856a6f6c8b2e10c3fd40b"\n', "")
            (fixed / "Cargo.lock").write_text(expected_lock)
        subprocess.run(["cargo", "+1.98.1", "run", "--release", "--locked", *target, "--", str(out)],
                       cwd=variant, env=env, check=True)
        for row in corpus:
            require_digest(out / (row["scenario"] + ".jsonl"), row["trace_sha256"])
    print(f"Verified {len(corpus)} complete public traces for each build against the pinned corpus.")


if __name__ == "__main__":
    main()
