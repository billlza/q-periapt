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
$destination = Join-Path $OutputRoot ("QPeriapt-030-recovery" + '-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $destination
$caseResults = @()
if ($source.kind -ne 'host') { throw 'Expected original host test binary' }
$binary = Join-Path $PSScriptRoot 'host.exe'
$cases = @('filesystem::directory_publication::windows_tests::process::windows_directory_process_cuts_preserve_publication_state', 'filesystem::maintenance::attempt::tests::actual_cleanup_process_cuts_recover_original_receipts', 'filesystem::ordered_close::tests::host_snapshot::a_failed_recovery_host_shutdown_withholds_the_reply_after_unlock', 'filesystem::ordered_close::tests::host_snapshot::an_interrupted_local_writer_recovers_the_original_committed_marker', 'filesystem::ordered_close::tests::host_snapshot::an_outstanding_read_snapshot_releases_the_host_lock_before_reply', 'filesystem::ordered_close::tests::host_snapshot::clean_host_reads_preserve_the_original_file_bytes', 'filesystem::ordered_close::tests::host_snapshot::recovered_request_returns_its_final_sync_error_and_preserves_committed_state', 'filesystem::publication::database_tests::database_process_cuts_preserve_exclusion_and_original_published_genesis')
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
$receipt = [ordered]@{host=$env:COMPUTERNAME;source=$source.product_source;operator=$source.operator;kind='recovery';filesystem=$volume.DriveFormat;os=[Environment]::OSVersion.VersionString;architecture=$env:PROCESSOR_ARCHITECTURE;binary_sha256=(Get-FileHash $binary).Hash.ToLowerInvariant();deadline_seconds=30;cases=$caseResults;passed=$ok}
$json = $receipt | ConvertTo-Json -Depth 6
[IO.File]::WriteAllText((Join-Path $destination 'RESULT.json'),$json,[Text.UTF8Encoding]::new($false))
Copy-Item (Join-Path $PSScriptRoot 'SOURCE.json') $destination
$zip = "$destination.zip"; Compress-Archive -Path (Join-Path $destination '*') -DestinationPath $zip
Write-Output ('QPERIAPT_RECEIPT ' + $zip)
Write-Output ('QPERIAPT_HASH ' + (Get-FileHash $zip).Hash.ToLowerInvariant())
Write-Output ('QPERIAPT_RESULT ' + ($receipt | ConvertTo-Json -Depth 6 -Compress))
if (-not $ok) { exit 1 }
