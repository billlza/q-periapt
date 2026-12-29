//! Exercise report parsing and completion through the installed command interface.
use std::{fs, path::Path, process::Command};

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_qperiapt"))
}

fn sbom(lock: &Path) -> std::io::Result<std::process::Output> {
    cli().arg("sbom").arg("--lock").arg(lock).output()
}

const VALID_LOCK: &str = "version = 4\n[[package]]\nname = 'sample'\nversion = '0.1.0'\n";

fn assert_input_preserved(root: &Path, input: Option<&Path>, output: &Path) -> std::io::Result<()> {
    let mut command = cli();
    command.current_dir(root).arg("sbom");
    if let Some(lock) = input {
        command.arg("--lock").arg(lock);
    }
    let result = command.arg("--out").arg(output).output()?;
    assert_eq!(
        result.status.code(),
        Some(1),
        "output {output:?}: {result:?}"
    );
    assert!(result.stdout.is_empty());
    assert!(String::from_utf8_lossy(&result.stderr).contains("input lockfile"));
    assert_eq!(fs::read(root.join("Cargo.lock"))?, VALID_LOCK.as_bytes());
    Ok(())
}

#[test]
fn sbom_rejects_output_paths_that_replace_the_input() -> std::io::Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let lock = root.join("Cargo.lock");
    fs::write(&lock, VALID_LOCK)?;
    fs::create_dir(root.join("other"))?;
    assert_input_preserved(root, None, Path::new("Cargo.lock"))?;
    for name in [
        Path::new("./Cargo.lock"),
        Path::new("other/../Cargo.lock"),
        &lock,
    ] {
        assert_input_preserved(root, Some(&lock), name)?;
    }
    let case_variant = root.join("cargo.LOCK");
    if case_variant.try_exists()? {
        assert_input_preserved(root, None, &case_variant)?;
    } else {
        let result = cli()
            .current_dir(root)
            .arg("sbom")
            .arg("--out")
            .arg(&case_variant)
            .output()?;
        assert!(result.status.success(), "{result:?}");
        assert_eq!(fs::read(case_variant)?, sbom(&lock)?.stdout);
        assert_eq!(fs::read(lock)?, VALID_LOCK.as_bytes());
    }
    Ok(())
}

#[test]
fn sbom_replaces_a_distinct_hard_link_without_changing_the_lock() -> std::io::Result<()> {
    let dir = tempfile::tempdir()?;
    let lock = dir.path().join("Cargo.lock");
    let report = dir.path().join("report.json");
    fs::write(&lock, VALID_LOCK)?;
    fs::hard_link(&lock, &report)?;
    let expected = sbom(&lock)?;
    assert!(expected.status.success());
    let result = cli()
        .arg("sbom")
        .arg("--lock")
        .arg(&lock)
        .arg("--out")
        .arg(&report)
        .output()?;
    assert!(result.status.success(), "{result:?}");
    assert!(result.stdout.is_empty());
    assert_eq!(fs::read(report)?, expected.stdout);
    assert_eq!(fs::read(lock)?, VALID_LOCK.as_bytes());
    Ok(())
}

#[cfg(any(unix, windows))]
#[test]
fn sbom_follows_input_and_output_symlinks_before_comparing() -> std::io::Result<()> {
    #[cfg(unix)]
    use std::os::unix::fs::symlink as symlink_file;
    #[cfg(windows)]
    use std::os::windows::fs::symlink_file;

    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let lock = root.join("Cargo.lock");
    let alias = root.join("alias.lock");
    fs::write(&lock, VALID_LOCK)?;
    symlink_file("Cargo.lock", &alias)?;
    assert_input_preserved(root, Some(&alias), &lock)?;
    assert_input_preserved(root, None, &alias)?;
    assert!(alias.is_symlink());
    Ok(())
}

#[cfg(any(unix, windows))]
#[test]
fn sbom_rejects_the_lock_under_a_linked_parent_directory() -> std::io::Result<()> {
    #[cfg(unix)]
    use std::os::unix::fs::symlink as symlink_dir;
    #[cfg(windows)]
    use std::os::windows::fs::symlink_dir;

    let dir = tempfile::tempdir()?;
    let root = dir.path().join("input");
    let alias = dir.path().join("alias");
    fs::create_dir(&root)?;
    fs::write(root.join("Cargo.lock"), VALID_LOCK)?;
    symlink_dir(&root, &alias)?;
    assert_input_preserved(&root, None, &alias.join("Cargo.lock"))?;
    assert!(alias.is_symlink());
    Ok(())
}

#[cfg(windows)]
#[test]
fn sbom_keeps_both_files_when_windows_denies_report_replacement() -> std::io::Result<()> {
    check_blocked_replacement(0)
}

#[cfg(windows)]
#[test]
fn sbom_recovers_when_only_delete_sharing_is_denied() -> std::io::Result<()> {
    use windows_sys::Win32::Storage::FileSystem::{FILE_SHARE_READ, FILE_SHARE_WRITE};

    check_blocked_replacement(FILE_SHARE_READ | FILE_SHARE_WRITE)
}

#[cfg(windows)]
fn check_blocked_replacement(share_mode: u32) -> std::io::Result<()> {
    use std::os::windows::fs::OpenOptionsExt;

    let dir = tempfile::tempdir()?;
    let lock = dir.path().join("Cargo.lock");
    let report = dir.path().join("report.json");
    fs::write(&lock, VALID_LOCK)?;
    fs::write(&report, b"previous report")?;
    let held = fs::OpenOptions::new()
        .read(true)
        .share_mode(share_mode)
        .open(&report)?;
    let publish = || {
        cli()
            .arg("sbom")
            .arg("--lock")
            .arg(&lock)
            .arg("--out")
            .arg(&report)
            .output()
    };
    let blocked = publish()?;
    assert_eq!(blocked.status.code(), Some(1));
    assert!(blocked.stdout.is_empty());
    assert!(!blocked.stderr.is_empty());
    drop(held);
    assert_eq!(fs::read(&report)?, b"previous report");
    assert_eq!(fs::read(&lock)?, VALID_LOCK.as_bytes());
    assert_eq!(
        fs::read_dir(dir.path())?.count(),
        2,
        "temporary file left after failure"
    );
    let retry = publish()?;
    assert!(retry.status.success(), "{retry:?}");
    assert_eq!(fs::read(&report)?, sbom(&lock)?.stdout);
    assert_eq!(fs::read(&lock)?, VALID_LOCK.as_bytes());
    assert_eq!(
        fs::read_dir(dir.path())?.count(),
        2,
        "temporary file left after retry"
    );
    Ok(())
}

#[test]
fn lockfile_syntax_and_output_preservation() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let lock = dir.path().join("Cargo.lock");
    let output = dir.path().join("report.json");
    let canonical = "version = 4\n[[package]]\nname = \"sample\"\nversion = \"0.1.0\"\n";
    fs::write(&lock, canonical)?;
    let expected = sbom(&lock)?;
    assert!(expected.status.success());
    let parsed: serde_json::Value = serde_json::from_slice(&expected.stdout)?;
    assert_eq!(
        parsed
            .pointer("/components/0/bom-ref")
            .and_then(serde_json::Value::as_str),
        Some("cargo-local:sample@0.1.0")
    );
    assert!(parsed.pointer("/components/0/purl").is_none());
    fs::write(&lock, canonical.replace(" = ", "="))?;
    let compact = sbom(&lock)?;
    assert!(compact.status.success());
    assert_eq!(compact.stdout, expected.stdout);

    fs::write(&output, &expected.stdout)?;
    for invalid in [
        "version = 4\n[[package]]\nname = 'sample'\n",
        "version = 4\n[[package]]\nname = \"unterminated\nversion = \"0.1.0\"\n",
        "version = 4\n[[package]]\nname = 'sample'\nversion = 'invalid'\n",
        "version = 4\n[[package]]\nname = 'sample'\nversion = '0.1.0'\nsource=''\n",
    ] {
        fs::write(&lock, invalid)?;
        let failed = cli()
            .arg("sbom")
            .arg("--lock")
            .arg(&lock)
            .arg("--out")
            .arg(&output)
            .output()?;
        assert_eq!(failed.status.code(), Some(1));
        assert!(!failed.stderr.is_empty());
        assert!(failed.stdout.is_empty());
        assert_eq!(fs::read(&output)?, expected.stdout);
    }
    Ok(())
}

#[test]
fn sbom_preserves_locked_sources_and_names_only_an_explicit_subject(
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let lock = dir.path().join("Cargo.lock");
    let local = "[[package]]\nname='peer'\nversion='1.0.0+build.1'\n";
    let registry = "registry+https://github.com/rust-lang/crates.io-index";
    let alternate = "registry+https://example.org/index";
    let git = "git+https://example.org/peer?branch=stable#020304";
    let records = [
        local.to_owned(),
        format!("{local}source='{registry}'\n"),
        format!("{local}source='{alternate}'\n"),
        format!("{local}source='{git}'\n"),
    ];
    fs::write(&lock, records.concat())?;
    let output = sbom(&lock)?;
    assert!(output.status.success());
    let inventory: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    assert!(inventory.pointer("/metadata/component").is_none());
    let entries = inventory
        .get("components")
        .and_then(|v| v.as_array())
        .expect("package inventory");
    let public_purl = "pkg:cargo/peer@1.0.0%2Bbuild.1";
    let alternate_ref = format!("cargo-source:peer@1.0.0+build.1#{alternate}");
    let git_ref = format!("cargo-source:peer@1.0.0+build.1#{git}");
    let expected = [
        (None, "cargo-local:peer@1.0.0+build.1", None),
        (Some(registry), public_purl, Some(public_purl)),
        (Some(alternate), alternate_ref.as_str(), None),
        (Some(git), git_ref.as_str(), None),
    ];
    assert_eq!(entries.len(), expected.len());
    for (entry, (source, reference, purl)) in entries.iter().zip(expected) {
        assert_eq!(
            entry.get("bom-ref").and_then(|v| v.as_str()),
            Some(reference)
        );
        assert_eq!(entry.get("purl").and_then(|v| v.as_str()), purl);
        assert_eq!(
            entry
                .pointer("/properties/0/value")
                .and_then(|v| v.as_str()),
            source
        );
        assert_eq!(
            entry.pointer("/properties/0/name").and_then(|v| v.as_str()),
            source.map(|_| "cargo:source")
        );
    }

    fs::write(&lock, records.into_iter().rev().collect::<String>())?;
    let named = cli()
        .args(["sbom", "--subject", "remote-client", "--lock"])
        .arg(&lock)
        .output()?;
    assert!(named.status.success());
    let named: serde_json::Value = serde_json::from_slice(&named.stdout)?;
    assert_eq!(
        named
            .pointer("/metadata/component/name")
            .and_then(|v| v.as_str()),
        Some("remote-client")
    );
    let reversed = named
        .get("components")
        .and_then(|v| v.as_array())
        .expect("package inventory");
    assert!(entries.iter().eq(reversed.iter().rev()));
    fs::write(&lock, local)?;
    let local_only = sbom(&lock)?;
    assert!(local_only.status.success());
    let local_only: serde_json::Value = serde_json::from_slice(&local_only.stdout)?;
    assert_eq!(local_only.pointer("/components/0"), entries.first());
    Ok(())
}

#[test]
fn scan_text_and_json_report_the_same_completion() -> Result<(), Box<dyn std::error::Error>> {
    let dir = tempfile::tempdir()?;
    let path = dir.path().join("input.rs");
    for (input, code) in [
        (None, 1),
        (Some("fn main() {}"), 0),
        (Some("use rsa::RsaPrivateKey;"), 2),
    ] {
        if let Some(input) = input {
            fs::write(&path, input)?;
        }
        let text = cli().arg("scan").arg(&path).output()?;
        let json = cli().arg("scan").arg(&path).arg("--json").output()?;
        assert_eq!(text.status.code(), Some(code));
        assert_eq!(json.status.code(), Some(code));
        let report: serde_json::Value = serde_json::from_slice(&json.stdout)?;
        assert_eq!(
            report.get("complete").and_then(serde_json::Value::as_bool),
            Some(code != 1)
        );
        assert_eq!(
            String::from_utf8(text.stdout)?.contains("no legacy"),
            code == 0
        );
    }
    Ok(())
}

#[test]
fn legacy_roots_empty_workspaces_and_distinct_locked_sources(
) -> Result<(), Box<dyn std::error::Error>> {
    use q_periapt_cli::try_sbom;
    let empty = try_sbom("version=4")?;
    assert_eq!(empty.get("components"), Some(&serde_json::json!([])));
    assert!(try_sbom("typo=1").is_err());
    assert!(try_sbom("version=99").is_err());
    let legacy = try_sbom("[root]\nname='app'\nversion='1.0.0'")?;
    assert_eq!(
        legacy.pointer("/components/0/name"),
        Some(&serde_json::json!("app"))
    );
    let first = "[[package]]\nname='same'\nversion='1.0.0'\n";
    let another = format!("{first}{first}source='registry+https://example.com/index'\n");
    let distinct = try_sbom(&another)?;
    assert_ne!(
        distinct.pointer("/components/0/bom-ref"),
        distinct.pointer("/components/1/bom-ref")
    );
    assert!(try_sbom(&format!("{first}{first}")).is_err());
    Ok(())
}
