[CmdletBinding()]
param([string]$OutputRoot = $env:TEMP)
$ErrorActionPreference = 'Stop'
$source = Get-Content -LiteralPath (Join-Path $PSScriptRoot 'SOURCE.json') -Raw | ConvertFrom-Json
if ($source.product_source -ne '60c9cc999f6070e77cebd6011e89d1eee3174607') { throw 'Unexpected product commit' }
foreach ($member in $source.files.PSObject.Properties) {
    $path = Join-Path $PSScriptRoot $member.Name
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $member.Value) { throw "Digest mismatch $($member.Name)" }
}
$volume = [IO.DriveInfo]::new([IO.Path]::GetPathRoot([IO.Path]::GetFullPath($OutputRoot)))
if ($volume.DriveType -ne 'Fixed' -or $volume.DriveFormat -cne 'NTFS') { throw 'Local fixed NTFS is required' }
$destination = Join-Path $OutputRoot ("QPeriapt-030-" + $source.kind + '-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $destination
$caseResults = @()
if ($source.kind -eq 'witness') {
    $binary = Join-Path $PSScriptRoot 'witness-test.exe'
    $cases = @('witness::windows_observation_qualification::standalone_queries_authenticate_each_attempt_without_writing_the_clean_anchor')
    $env:QPERIAPT_WITNESS_PRIVATE_ROOT = & (Join-Path $PSScriptRoot 'windows-private-test-root.ps1') -Label 'continuity-first-use'
} elseif ($source.kind -eq 'host') {
    $binary = Join-Path $PSScriptRoot 'host.exe'
    $cases = @('filesystem::ordered_close::tests::original_file_remains_exclusive_after_shutdown_reaches_unlock', 'filesystem::ordered_close::tests::operation_and_worker_errors_withhold_the_reply', 'filesystem::ordered_close::tests::a_resource_refusal_closes_both_real_owners_in_original_order', 'filesystem::ordered_close::tests::missing_close_signal_returns_an_error_and_releases_the_file', 'filesystem::ordered_close::tests::a_deferred_database_shutdown_withholds_the_reply', 'filesystem::ordered_close::tests::a_failed_unlock_preserves_its_error_for_the_handler', 'filesystem::windows::tests::published_database_retains_original_lock_and_committed_state', 'filesystem::windows::tests::explicit_private_creation_and_no_replace_preserve_bytes')
} else { throw 'Unexpected test group' }
$list = @(& $binary --list)
if ($LASTEXITCODE -ne 0) { throw 'Test inventory failed' }
[IO.File]::WriteAllLines((Join-Path $destination 'inventory.txt'), [string[]]$list)
foreach ($case in $cases) {
    if (@($list | Where-Object { $_ -ceq ($case + ': test') }).Count -ne 1) { throw "Missing original test $case" }
    $index = $caseResults.Count
    $out = Join-Path $destination "$index.stdout"
    $err = Join-Path $destination "$index.stderr"
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $child = Start-Process -FilePath $binary -ArgumentList @('--exact',$case,'--nocapture','--test-threads=1') -WorkingDirectory $destination -RedirectStandardOutput $out -RedirectStandardError $err -NoNewWindow -PassThru
    $finished = $child.WaitForExit(30000)
    if (-not $finished) { $child.Kill(); $child.WaitForExit() }
    $timer.Stop()
    $pass = $finished -and $child.ExitCode -eq 0 -and (Get-Content -Raw -LiteralPath $out) -match '1 passed; 0 failed; 0 ignored'
    $caseResults += [PSCustomObject]@{name=$case;pass=[bool]$pass;exit=$child.ExitCode;seconds=$timer.Elapsed.TotalSeconds;stdout=(Get-FileHash $out).Hash.ToLowerInvariant();stderr=(Get-FileHash $err).Hash.ToLowerInvariant()}
}
$ok = @($caseResults | Where-Object { -not $_.pass }).Count -eq 0
$receipt = [ordered]@{host=$env:COMPUTERNAME;source=$source.product_source;operator=$source.operator;kind=$source.kind;filesystem=$volume.DriveFormat;os=[Environment]::OSVersion.VersionString;architecture=$env:PROCESSOR_ARCHITECTURE;binary_sha256=(Get-FileHash $binary).Hash.ToLowerInvariant();deadline_seconds=30;cases=$caseResults;passed=$ok}
$json = $receipt | ConvertTo-Json -Depth 6
[IO.File]::WriteAllText((Join-Path $destination 'RESULT.json'),$json,[Text.UTF8Encoding]::new($false))
Copy-Item (Join-Path $PSScriptRoot 'SOURCE.json') $destination
$zip = "$destination.zip"; Compress-Archive -Path (Join-Path $destination '*') -DestinationPath $zip
Write-Output ('QPERIAPT_RECEIPT ' + $zip)
Write-Output ('QPERIAPT_HASH ' + (Get-FileHash $zip).Hash.ToLowerInvariant())
Write-Output ('QPERIAPT_RESULT ' + ($receipt | ConvertTo-Json -Depth 6 -Compress))
if (-not $ok) { exit 1 }
