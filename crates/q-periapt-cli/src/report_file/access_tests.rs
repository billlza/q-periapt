// SPDX-License-Identifier: Apache-2.0 OR MIT
use super::*;
use std::process::Command;

#[cfg(target_os = "macos")]
fn acl(path: &Path) -> io::Result<Vec<String>> {
    let result = Command::new("/bin/ls")
        .args(["-lde"])
        .arg(path)
        .env("LC_ALL", "C")
        .output()?;
    assert!(result.status.success());
    Ok(String::from_utf8_lossy(&result.stdout)
        .lines()
        .skip(1)
        .map(str::to_owned)
        .collect())
}

#[cfg(windows)]
fn inspect(path: &Path, command: &str) -> io::Result<Vec<u8>> {
    let reply = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", command])
        .env("QPERIAPT_REPORT_FIXTURE", path)
        .output()?;
    if !reply.status.success() {
        return Err(io::Error::other(
            String::from_utf8_lossy(&reply.stderr).into_owned(),
        ));
    }
    Ok(reply.stdout)
}

#[test]
fn staged_replacement_has_private_access_before_receiving_report_bytes() -> io::Result<()> {
    let dir = tempfile::tempdir()?;
    let target = dir.path().join("report.json");
    fs::write(&target, b"previous report")?;
    #[cfg(target_os = "macos")]
    let original = {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600))?;
        assert!(Command::new("/bin/chmod")
            .args(["+a", "everyone allow read,file_inherit,only_inherit"])
            .arg(dir.path())
            .status()?
            .success());
        assert!(acl(dir.path())?
            .iter()
            .any(|ace| ace.contains("file_inherit")));
        acl(&target)?
    };
    #[cfg(windows)]
    const ORIGINAL: &str = "$ErrorActionPreference='Stop'; ([System.IO.File]::GetAccessControl($env:QPERIAPT_REPORT_FIXTURE)).GetSecurityDescriptorSddlForm([System.Security.AccessControl.AccessControlSections]::Access)";
    #[cfg(windows)]
    let original = {
        inspect(
            &target,
            r#"$ErrorActionPreference='Stop'
$path=$env:QPERIAPT_REPORT_FIXTURE
$rules=[System.IO.File]::GetAccessControl($path)
$rules.SetAccessRuleProtection($true,$false)
$sid=[System.Security.Principal.WindowsIdentity]::GetCurrent().User
$rules.SetAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new($sid,'FullControl','Allow'))
[System.IO.File]::SetAccessControl($path,$rules)"#,
        )?;
        inspect(&target, ORIGINAL)?
    };
    write_with(&target, None, |staged| {
        let mut pending = Vec::new();
        for entry in fs::read_dir(dir.path())? {
            let entry = entry?;
            if entry
                .file_name()
                .to_string_lossy()
                .starts_with(".qperiapt-report-")
            {
                pending.push(entry.path());
            }
        }
        assert_eq!(pending.len(), 1);
        let path = pending.pop().expect("staged report");
        assert_eq!(staged.metadata()?.len(), 0);
        #[cfg(target_os = "macos")]
        let private = acl(&path)?.is_empty();
        #[cfg(windows)]
        let private = inspect(
            &path,
            r#"$ErrorActionPreference='Stop'
$acl=[System.IO.File]::GetAccessControl($env:QPERIAPT_REPORT_FIXTURE)
$entries=$acl.GetAccessRules($true,$true,[System.Security.Principal.SecurityIdentifier])
$acl.AreAccessRulesProtected -and $entries.Count -eq 1 -and $entries[0].IdentityReference.Value -eq 'S-1-3-4' -and $entries[0].AccessControlType -eq 'Allow'"#,
        )?.trim_ascii() == b"True";
        assert!(
            private,
            "staged report access differs from the private descriptor"
        );
        staged.write_all(b"complete report")
    })?;
    assert_eq!(fs::read(&target)?, b"complete report");
    #[cfg(target_os = "macos")]
    let published = acl(&target)?;
    #[cfg(windows)]
    let published = inspect(&target, ORIGINAL)?;
    assert_eq!(published, original);
    Ok(())
}
