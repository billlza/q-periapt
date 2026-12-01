"""Build separately identified full-service experiments from verified release archives."""

import argparse
import difflib
import hashlib
import json
import os
import runpy
import shutil
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent
DELTA = HERE.parent / "delta"
original = runpy.run_path(str(DELTA / "run.py"))
ENGINE = "packages/q-periapt-continuity-0.2.0"


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def edit(path, before, after):
    data = path.read_text()
    if data.count(before) != 1:
        raise ValueError(f"unexpected source for {path.name}: {before[:70]}")
    path.write_text(data.replace(before, after))


def instrument(root, variant):
    engine = root / ENGINE / "src"
    shutil.copyfile(HERE / "probe.rs", engine / "service_probe.rs")
    with (engine / "lib.rs").open("a") as f:
        f.write("\n#[doc(hidden)]\npub mod service_probe;\n")

    def time(path, func, stage):
        p = engine / path
        text = p.read_text()
        key = "fn " + func + "("
        if text.count(key) != 1:
            raise ValueError(f"{path}: {key}")
        start = text.index("{", text.index(key)) + 1
        p.write_text(
            text[:start]
            + f"\n    let _probe = crate::service_probe::Timer::start(crate::service_probe::Stage::{stage});"
            + text[start:]
        )

    for name, stage in (("new_bound", "Intent"), ("reserve", "Reserve"), ("apply", "Apply")):
        time("durable/write_intent.rs", name, stage)
    for name, stage in (("seal", "Seal"), ("unseal_image", "Open")):
        time("durable.rs", name, stage)
    for name, stage in (
        ("check_current", "Head"),
        ("advance_anchor", "Advance"),
        ("check_operational_release_attempt", "Release"),
    ):
        time("durable/anchoring.rs", name, stage)
    if variant in ("delta", "shadow"):
        for name in ("compact", "restore"):
            time("durable/write_intent/pending_delta.rs", name, name.title())
    observer = root / "tests/journal_lifecycle.rs"
    edit(
        observer,
        "    let outcome = action()?;",
        """    let stages_before = p::service_probe::snapshot();
    let io_before = q_periapt_host_store::filesystem::research_io_counts();
    let outcome = action()?;""",
    )
    edit(
        observer,
        "    let cpu_after = cpu()?;",
        """    let stages = p::service_probe::snapshot();
    let io = q_periapt_host_store::filesystem::research_io_counts();
    if name == "send_confirmed" {
        let stages: Vec<[u64; 2]> = stages.iter().zip(stages_before)
            .map(|(a,b)| [a[0]-b[0],a[1]-b[1]]).collect();
        let io:Vec<u64> = io.iter().zip(io_before).map(|(a,b)|a-b).collect();
        println!("SERVICE_PROBE {}",json!({"index":outcome["index"],"epoch":outcome["epoch"],"bytes":outcome["payload_bytes"],
                     "elapsed_ns":elapsed_ns,"redb":io,"stages":stages}));
    }
    let cpu_after = cpu()?;""",
    )


def patch(root, path, strip=1):
    subprocess.run(["patch", "--batch", "-F", "0", f"-p{strip}", "-i", path], cwd=root, check=True)


def explicit_fixture_root(project):
    fixture = project / ENGINE / "tests/owned_connection.rs"
    text = fixture.read_text()
    start = text.index("fn setup_devices_for(")
    end = text.index("    let roster_renewal", start)
    signature = text[start:end]
    wrapper = (
        signature
        + """    setup_at(witness, advertisement_seconds, at, multi, same_account, operational, kind,
        std::env::var_os("QPERIAPT_PUBLIC_SERVICE_EVIDENCE"))
}
pub(crate) fn service_setup_at(path: &Path, witness: Option<&WitnessFixture>) -> Result<Setup> {
    Ok(setup_at(witness,None,None,false,false,true,enrollment::SetupKind::Enrolled,Some(path.into()))?.0)
}
"""
    )
    replacement = signature.replace("fn setup_devices_for(", "fn setup_at(").replace(
        ") -> Result", "    evidence_root: Option<std::ffi::OsString>,\n) -> Result"
    )
    value = text[:start] + wrapper + replacement + text[end:]
    old = 'let (dir, root) = if let Some(path) = std::env::var_os("QPERIAPT_PUBLIC_SERVICE_EVIDENCE")'
    if value.count(old) != 1:
        raise ValueError("fixture root selection differs")
    fixture.write_text(value.replace(old, "let (dir, root) = if let Some(path) = evidence_root"))


def reference_mailbox(project):
    app = HERE.parents[1] / "continuity-reference-app/src/native_device/mailbox.rs"
    shipped = subprocess.check_output(
        [
            "git",
            "show",
            "e6dad901dab607b8c86a255e8e1de7ef0e638fbf:research/continuity-reference-app/src/native_device/mailbox.rs",
        ],
        cwd=HERE.parents[2],
    )
    if app.read_bytes() != shipped:
        raise ValueError("reference application mailbox source changed")
    (project / "tests/product_mailbox.rs").write_bytes(shipped)
    shutil.copyfile(HERE / "mailbox_adapter.rs", project / "tests/mailbox_adapter.rs")
    for name in ("journal_lifecycle", "concurrent_service"):
        with (project / f"tests/{name}.rs").open("a") as f:
            f.write("\nmod mailbox_adapter;\n")
    peer = project / "tests/observer_peer.rs"
    text = peer.read_text()
    start = text.index("struct Application {")
    end = text.index("pub struct Server {", start)
    text = text[:start] + "use super::mailbox_adapter::Application;\n" + text[end:]
    text = (
        text.replace("use q_periapt_host_store::filesystem::publish_private_bytes;", "")
        .replace("ConnectionEndpoint,Consumer,Served", "ConnectionEndpoint,Served")
        .replace("std::{fs,io,net", "std::{net")
    )
    start = text.index("            let mut application=Application{")
    end = text.index("            ready.send", start)
    text = (
        text[:start]
        + "            let mut application=Application::provision(&path,*peer.service.stores()?.0.identity()?.as_bytes())?;\n"
        + text[end:]
    )
    text = text.replace(
        "if matches!(task,Task::Stop){peer.close();",
        "if matches!(task,Task::Stop){application.export()?;peer.close();",
    )
    text = text.replace(
        "if matches!(task,Task::Reopen){", "if matches!(task,Task::Reopen){application.reopen()?;"
    )
    peer.write_text(text)
    manifest = project / "Cargo.toml"
    edit(manifest, "[dependencies]\n", '[dependencies]\nredb="=4.3.0"\n')
    # redb is already an exact dependency of both arms. Add only the new observer edge to the original lock.
    lock = project / "Cargo.lock"
    before = lock.read_text()
    start = before.index('name = "q-periapt-continuity-throughput-observer"')
    end = before.index("\n[[package]]", start)
    part = before[start:end]
    if part.count(' "rcgen",') != 1 or '"redb"' in part:
        raise ValueError("unexpected observer lock entry")
    lock.write_text(before[:start] + part.replace(' "rcgen",', ' "rcgen",\n "redb",') + before[end:])


def apply_product(project, resolver, component=None):
    pins = json.loads((HERE / "environment.json").read_bytes())
    for relative, original_sha in json.loads((HERE / "candidate-inputs.json").read_bytes()).items():
        package, member = relative.split("/", 1)
        signer = package == "q-periapt-backends" or member in ("src/crypto.rs", "src/crypto/sdk_policy.rs")
        if component == "signer" and not signer or component == "roster" and signer:
            continue
        archived = resolver(package) / member
        source_root = (
            HERE.parents[1] / "continuity-identity-candidate"
            if package == "q-periapt-continuity"
            else HERE.parents[2] / "crates" / package
        )
        if sha(archived) != original_sha:
            raise ValueError("candidate overlay source differs from the release: " + relative)
        repository_path = str((source_root / member).relative_to(HERE.parents[2]))
        before = subprocess.check_output(
            ["git", "show", pins["source_base"] + ":" + repository_path],
            cwd=HERE.parents[2],
        )
        measured = subprocess.check_output(
            ["git", "show", pins["measured_product_revision"] + ":" + repository_path], cwd=HERE.parents[2]
        )
        relative_path = archived.relative_to(project).as_posix()
        diff = "".join(
            difflib.unified_diff(
                before.decode().splitlines(True),
                measured.decode().splitlines(True),
                "a/" + relative_path,
                "b/" + relative_path,
            )
        )
        if not diff:
            raise ValueError("empty product overlay: " + repository_path)
        subprocess.run(["patch", "--batch", "-F", "0", "-p1"], input=diff.encode(), cwd=project, check=True)


def build(control, assets, work, variant, mode, cache, sink="files"):

    source = original["verify_control"](control, assets)
    pins = json.loads((HERE / "environment.json").read_bytes())["release_snapshot"]
    if any(sha(source / name) != expected for name, expected in pins.items()):
        raise ValueError("release observer manifest, lock or build script differs")
    work.mkdir(parents=True, exist_ok=False)
    project = work / "observer"
    shutil.copytree(source, project)
    patch(project, DELTA / "counters.patch")
    target = project / "packages/q-periapt-host-store-0.2.0/src/filesystem/io_counts.rs"
    shutil.copyfile(DELTA / "io_counts.rs", target)
    if variant in ("delta", "shadow"):
        patch(project, DELTA / "engine.patch")
        shutil.copyfile(
            DELTA / "pending_delta.rs", project / ENGINE / "src/durable/write_intent/pending_delta.rs"
        )
        if variant == "shadow":
            edit(
                project / ENGINE / "src/durable/write_intent/pending_delta.rs",
                "    pending.wire = encrypt(delta_key(&active.key)?.as_bytes(), &header, delta)?;",
                "    std::hint::black_box(encrypt(delta_key(&active.key)?.as_bytes(), &header, delta)?);",
            )
    if variant in ("candidate", "uncached", "signer", "roster"):
        apply_product(project, lambda pkg: project / "packages" / (pkg + "-0.2.0"), variant)
    if variant == "uncached":
        import sys

        if sys.platform != "darwin":
            raise ValueError("the advisory I/O comparison requires macOS")
        edit(
            project / "packages/q-periapt-host-store-0.2.0/src/filesystem.rs",
            "        let inner = redb::backends::FileBackend::new(file)?;",
            """        rustix::fs::fcntl_nocache(&file, true).map_err(std::io::Error::from)?;
        let inner = redb::backends::FileBackend::new(file)?;""",
        )
    if mode == "diagnostic":
        instrument(project, variant)
    else:
        explicit_fixture_root(project)
        edit(
            project / "tests/journal_lifecycle.rs",
            "fixture::setup_enrolled_with_witness(pin)?",
            "fixture::service_setup_at(&private,pin)?",
        )
        shutil.copyfile(HERE / "concurrent.rs", project / "tests/concurrent_service.rs")
        if mode == "shared":
            patch(project, HERE / "shared.patch")
            shutil.copyfile(HERE / "shared_queue.rs", project / "tests/shared_queue.rs")
        with (project / "Cargo.toml").open("a") as f:
            f.write('\n[[test]]\nname="concurrent_service"\npath="tests/concurrent_service.rs"\n')
    if sink == "mailbox":
        if mode != "qualification":
            raise ValueError("mailbox measurement requires the completed public service")
        reference_mailbox(project)
    selected = ["journal_lifecycle"] if mode == "diagnostic" else ["journal_lifecycle", "concurrent_service"]
    argv = [
        "cargo",
        "+1.98.1",
        "test",
        "--release",
        "--locked",
        "--offline",
        "--no-run",
        "--message-format=json",
    ]
    for name in selected:
        argv.extend(["--test", name])
    with (work / "build.jsonl").open("xb") as out, (work / "build.stderr").open("xb") as err:
        subprocess.run(
            argv,
            cwd=project,
            env=dict(os.environ, CARGO_TARGET_DIR=str(cache), RUSTFLAGS="-Dwarnings"),
            stdout=out,
            stderr=err,
            timeout=1800,
            check=True,
        )
    identity = {}
    for line in (work / "build.jsonl").read_bytes().splitlines():
        event = json.loads(line)
        if event.get("executable") and (name := event["target"]["name"]) in selected:
            output = work / name
            shutil.copy2(event["executable"], output)
            identity[name] = sha(output)
    if set(identity) != set(selected):
        raise ValueError("incomplete executable set")
    (work / "identity.json").write_text(
        json.dumps(
            {
                "variant": variant,
                "mode": mode,
                "sink": sink,
                "binaries": identity,
                "release_lock": sha(project / "Cargo.lock"),
                "source_files": {
                    str(f.relative_to(project)): sha(f) for f in sorted(project.glob("tests/*.rs"))
                },
                "compiled_product_inputs": product_inputs(project),
                "rustc": subprocess.check_output(["rustc", "+1.98.1", "-V"], text=True).strip(),
            },
            indent=2,
        )
        + "\n"
    )


def product_inputs(project):
    sources = json.loads((HERE / "candidate-inputs.json").read_bytes())
    members = (key.split("/", 1) for key in sources)
    return {
        f"{pkg}/{member}": sha(project / "packages" / (pkg + "-0.2.0") / member) for pkg, member in members
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("control", "assets", "work", "cache"):
        p.add_argument(name, type=Path)
    p.add_argument(
        "variant", choices=("control", "delta", "shadow", "candidate", "uncached", "signer", "roster")
    )
    p.add_argument("mode", choices=("diagnostic", "qualification", "shared"))
    p.add_argument("--sink", choices=("files", "mailbox"), default="files")
    a = p.parse_args()
    build(
        a.control.resolve(),
        a.assets.resolve(),
        a.work.resolve(),
        a.variant,
        a.mode,
        a.cache.resolve(),
        a.sink,
    )
