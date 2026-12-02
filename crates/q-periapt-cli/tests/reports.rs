//! Exercise report parsing and completion through the installed command interface.
use std::{fs, path::Path, process::Command};

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_qperiapt"))
}

fn sbom(lock: &Path) -> std::io::Result<std::process::Output> {
    cli().arg("sbom").arg("--lock").arg(lock).output()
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
            .pointer("/components/0/purl")
            .and_then(serde_json::Value::as_str),
        Some("pkg:cargo/sample@0.1.0")
    );
    fs::write(&lock, canonical.replace(" = ", "="))?;
    let compact = sbom(&lock)?;
    assert!(compact.status.success());
    assert_eq!(compact.stdout, expected.stdout);

    fs::write(&output, &expected.stdout)?;
    for invalid in [
        "version = 4\n[[package]]\nname = 'sample'\n",
        "version = 4\n[[package]]\nname = \"unterminated\nversion = \"0.1.0\"\n",
        "version = 4\n[[package]]\nname = 'sample'\nversion = 'invalid'\n",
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
