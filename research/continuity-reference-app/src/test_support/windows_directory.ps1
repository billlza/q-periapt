# Create one fresh test child with a current-user-only DACL on Windows PowerShell.
$ErrorActionPreference = 'Stop'
$path = $env:QPERIAPT_NEW_TEST_DIRECTORY
if ([IO.Directory]::Exists($path) -or [IO.File]::Exists($path)) { throw 'Fixture child already exists' }
$user = [Security.Principal.WindowsIdentity]::GetCurrent().User
$acl = [Security.AccessControl.DirectorySecurity]::new()
$acl.SetOwner($user)
$acl.SetAccessRuleProtection($true, $false)
$inherit = [Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
$rule = [Security.AccessControl.FileSystemAccessRule]::new(
    $user, [Security.AccessControl.FileSystemRights]::FullControl,
    $inherit, [Security.AccessControl.PropagationFlags]::None,
    [Security.AccessControl.AccessControlType]::Allow)
$acl.AddAccessRule($rule)
[void][IO.Directory]::CreateDirectory($path, $acl)
