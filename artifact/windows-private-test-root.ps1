# Create an empty, owner-only directory for the NTFS persistence qualification.
[CmdletBinding()]
param([Parameter(Mandatory)][ValidateSet('installed-c', 'continuity-first-use')][string]$Label)

$ErrorActionPreference = 'Stop'
$parent = [Environment]::GetFolderPath([Environment+SpecialFolder]::LocalApplicationData)
if ([string]::IsNullOrEmpty($parent) -or -not [IO.Directory]::Exists($parent)) {
    throw 'The runner has no local user profile for the private NTFS fixture.'
}
$drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($parent))
if ($drive.DriveType -ne [IO.DriveType]::Fixed -or $drive.DriveFormat -cne 'NTFS') {
    throw "Private storage qualification requires a fixed local NTFS profile volume, found $($drive.DriveType) $($drive.DriveFormat)."
}

$path = Join-Path $parent ("qperiapt-{0}-{1}" -f $Label, [guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $path) { throw 'Private fixture path already exists.' }
$user = [Security.Principal.WindowsIdentity]::GetCurrent().User
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($user)
$acl.SetAccessRuleProtection($true, $false)
$inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
$rule = [Security.AccessControl.FileSystemAccessRule]::new(
    $user, [Security.AccessControl.FileSystemRights]::FullControl, $inherit,
    [Security.AccessControl.PropagationFlags]::None, [Security.AccessControl.AccessControlType]::Allow)
$acl.AddAccessRule($rule)
$directory = [IO.DirectoryInfo]::new($path)
[IO.FileSystemAclExtensions]::Create($directory, $acl)

$directory.Refresh()
$installed = [IO.FileSystemAclExtensions]::GetAccessControl($directory)
$rules = @($installed.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
if (($directory.Attributes -band [IO.FileAttributes]::ReparsePoint) -or
    $installed.GetOwner([Security.Principal.SecurityIdentifier]) -ne $user -or
    -not $installed.AreAccessRulesProtected -or $rules.Count -ne 1 -or
    $rules[0].IdentityReference -ne $user -or $rules[0].IsInherited -or
    $rules[0].AccessControlType -ne $rule.AccessControlType -or
    $rules[0].FileSystemRights -ne $rule.FileSystemRights -or
    $rules[0].InheritanceFlags -ne $inherit -or $rules[0].PropagationFlags -ne $rule.PropagationFlags) {
    throw 'Created directory does not have the requested private fixture permissions.'
}
Write-Host "Private storage fixture uses $($drive.Name) $($drive.DriveFormat) with the verified owner-only ACL."
$directory.FullName
