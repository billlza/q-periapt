#!/usr/bin/env pwsh
# Build, package, and re-verify the Windows x64 MSVC ABI2 C SDK.

[CmdletBinding()]
param(
    [ValidateSet("legacy", "sdk-021")]
    [string] $Profile = "legacy",

    [string] $OutputRoot = "",

    [ValidateSet("Build", "VerifyArchive")]
    [string] $Mode = "Build",

    [string] $Archive = "",

    [string] $ExpectedSha256 = "",

    [string] $ExpectedManifestSha256 = "",

    [string] $ExpectedContractSha256 = "",

    [string] $ExpectedGitCommit = "",

    [string] $ExpectedGitTree = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$PSNativeCommandUseErrorActionPreference = $false
$Profile = $Profile.ToLowerInvariant()

$Root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
Set-Location -LiteralPath $Root

$Version = "0.1.5"
$Target = "x86_64-pc-windows-msvc"
$OutRoot = Join-Path $Root "target/qperiapt-windows-package"
$ContractRelative = "crates/q-periapt-ffi/abi/q-periapt-c-abi-v2.json"
$EmbeddedContract = "share/q-periapt/abi/q-periapt-c-abi-v2.json"
if ($Profile -eq "sdk-021") {
    $Version = "0.2.1"
    $ContractRelative = "crates/q-periapt-ffi/abi/q-periapt-c-abi-v2-sdk-021.json"
    $EmbeddedContract = "share/q-periapt/abi/q-periapt-c-abi-v2-sdk-021.json"
    $OutRoot = Join-Path $Root "target/qperiapt-windows-sdk-021"
    if ($OutputRoot) {
        $OutRoot = [System.IO.Path]::GetFullPath($OutputRoot)
        $targetPrefix = [System.IO.Path]::GetFullPath((Join-Path $Root "target")) + [System.IO.Path]::DirectorySeparatorChar
        if (-not $OutRoot.StartsWith($targetPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
            throw "SDK output must be under this checkout's target directory"
        }
    }
    if ($Mode -eq "Build" -and (Test-Path -LiteralPath $OutRoot)) {
        throw "SDK output already exists; retain the attempt and select a fresh -OutputRoot"
    }
} elseif ($OutputRoot) {
    throw "-OutputRoot is available only with -Profile sdk-021"
}
$PackageName = "q-periapt-c-abi2-$Version-$Target"
$PackageRoot = Join-Path $OutRoot $PackageName
$DefaultArchive = Join-Path $OutRoot "$PackageName.zip"
$VerifyRoot = Join-Path $OutRoot "verify-$PackageName"
$DynamicTarget = Join-Path $Root "target/qperiapt-windows-dynamic"
$StaticTarget = Join-Path $Root "target/qperiapt-windows-static"
if ($Profile -eq "sdk-021") {
    $DynamicTarget = Join-Path $OutRoot "native-dynamic"
    $StaticTarget = Join-Path $OutRoot "native-static"
    $VerifyRoot = [System.IO.Path]::GetFullPath((Join-Path ([System.IO.Path]::GetTempPath()) (
        "qperiapt-windows-sdk-consumer-" + [System.Guid]::NewGuid().ToString("N")
    )))
    if ($VerifyRoot.StartsWith($Root + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "installed SDK consumers must be outside the checkout"
    }
    Write-Host "WINDOWS_SDK_CONSUMER_ROOT=$VerifyRoot"
}
$Header = Join-Path $Root "crates/q-periapt-ffi/include/q_periapt.h"
$Contract = Join-Path $Root $ContractRelative
$Fixture = Join-Path $Root "bindings/c/signed_policy_fixture.h"
$Smoke = Join-Path $Root "bindings/c/smoke.c"
$MsvcVersionProbe = Join-Path $Root "artifact/msvc-version-probe.c"
$Python = (Get-Command python -ErrorAction Stop).Source

function Invoke-Captured {
    param(
        [Parameter(Mandatory)] [string] $FilePath,
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $Arguments,
        [switch] $Echo,
        [switch] $RedactArguments,
        # Only use with a tool mode whose entire output is explicitly public.
        [switch] $PublicOutput
    )

    $process = $null
    $stdout = ""
    $stderr = ""
    $exitStatus = "not-started"
    try {
        $startInfo = [System.Diagnostics.ProcessStartInfo]::new()
        $startInfo.FileName = $FilePath
        $startInfo.WorkingDirectory = $Root
        $startInfo.UseShellExecute = $false
        $startInfo.RedirectStandardOutput = $true
        $startInfo.RedirectStandardError = $true
        foreach ($argument in $Arguments) {
            [void] $startInfo.ArgumentList.Add($argument)
        }
        $process = [System.Diagnostics.Process]::new()
        $process.StartInfo = $startInfo
        if (-not $process.Start()) {
            throw "failed to start native command: $FilePath"
        }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        $process.WaitForExit()
        $stdout = $stdoutTask.GetAwaiter().GetResult()
        $stderr = $stderrTask.GetAwaiter().GetResult()
        $exitStatus = [string] $process.ExitCode
        if ($Echo -and (-not $RedactArguments -or $PublicOutput)) {
            if ($stdout.Length -gt 0) { [Console]::Out.Write($stdout) }
            if ($stderr.Length -gt 0) { [Console]::Error.Write($stderr) }
        }
        if ($process.ExitCode -ne 0) {
            if ($RedactArguments) {
                throw "native command failed ($($process.ExitCode)): <redacted invocation and output>"
            }
            $detail = ($stderr + "`n" + $stdout).Trim()
            throw "native command failed ($($process.ExitCode)): $FilePath $($Arguments -join ' ')`n$detail"
        }
        if ($Profile -eq "sdk-021" -and ($stdout + "`n" + $stderr) -match '(?im)\b(?:warning|error)(?:\s+[A-Z]+\d+)?\s*:|\bCMake (?:Deprecation )?(?:Warning|Error)\b') {
            throw "SDK command emitted a warning or error despite its zero exit status"
        }
        return [pscustomobject]@{
            Stdout = $stdout
            Stderr = $stderr
        }
    }
    catch {
        if ($RedactArguments) {
            $detail = if ($PublicOutput) { "`n" + ($stderr + "`n" + $stdout).Trim() } else { "" }
            $redactionLabel = if ($PublicOutput) { "<redacted invocation>" } else { "<redacted invocation and output>" }
            throw [System.InvalidOperationException]::new(
                "native command failed (exit=$exitStatus): $redactionLabel$detail"
            )
        }
        throw
    }
    finally {
        if ($null -ne $process) {
            $process.Dispose()
        }
    }
}

function Invoke-Checked {
    param(
        [Parameter(Mandatory)] [string] $FilePath,
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [string[]] $Arguments,
        [switch] $RedactArguments,
        [switch] $PublicOutput
    )
    [void] (Invoke-Captured `
        -FilePath $FilePath `
        -Arguments $Arguments `
        -Echo `
        -RedactArguments:$RedactArguments `
        -PublicOutput:$PublicOutput)
}

function Invoke-PythonChecked {
    param(
        [Parameter(Mandatory)] [string[]] $Arguments,
        [switch] $RedactArguments,
        [switch] $PublicOutput
    )

    $invocationArguments = @(
        "-I", "-S", "-B", "-W", "error", "artifact/python_bootstrap.py"
    ) + $Arguments
    Invoke-Checked `
        -FilePath $Python `
        -Arguments $invocationArguments `
        -RedactArguments:$RedactArguments `
        -PublicOutput:$PublicOutput
}

function Get-TrimmedOutput {
    param(
        [Parameter(Mandatory)] [string] $FilePath,
        [Parameter(Mandatory)] [string[]] $Arguments
    )
    $result = Invoke-Captured -FilePath $FilePath -Arguments $Arguments
    return $result.Stdout.Trim()
}

function Assert-SourceSnapshot {
    param(
        [Parameter(Mandatory)] [string] $ExpectedCommit,
        [Parameter(Mandatory)] [string] $ExpectedTree
    )

    $status = Get-TrimmedOutput -FilePath "git.exe" -Arguments @(
        "status", "--porcelain=v1", "--untracked-files=all"
    )
    if ($status) {
        throw "Windows package source changed during release build"
    }
    $actualCommit = Get-TrimmedOutput -FilePath "git.exe" -Arguments @(
        "rev-parse", "--verify", "HEAD^{commit}"
    )
    $actualTree = Get-TrimmedOutput -FilePath "git.exe" -Arguments @(
        "rev-parse", "--verify", "HEAD^{tree}"
    )
    if ($actualCommit -cne $ExpectedCommit -or $actualTree -cne $ExpectedTree) {
        throw "Windows package source commit or tree changed during release build"
    }
}

function Write-Utf8File {
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [string] $Content
    )
    [System.IO.File]::WriteAllText(
        $Path,
        $Content.Replace("`r`n", "`n"),
        [System.Text.UTF8Encoding]::new($false)
    )
}

function Assert-TrustedBuildEnvironment {
    $exactOverrides = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase
    )
    foreach ($name in @(
        "AR", "ARFLAGS", "CC", "CC_SHELL_ESCAPED_FLAGS", "CFLAGS",
        "CPPFLAGS", "CXX", "CXXFLAGS", "CL", "_CL_", "LINK", "_LINK_",
        "CARGO_BUILD_BUILD_DIR", "CARGO_BUILD_RUSTC",
        "CARGO_BUILD_INCREMENTAL",
        "CARGO_BUILD_RUSTC_WRAPPER", "CARGO_BUILD_RUSTC_WORKSPACE_WRAPPER",
        "CARGO_BUILD_RUSTDOC", "CARGO_BUILD_RUSTDOCFLAGS",
        "CARGO_BUILD_RUSTFLAGS", "CARGO_BUILD_TARGET",
        "CARGO_BUILD_TARGET_DIR", "CARGO_ENCODED_RUSTDOCFLAGS",
        "CARGO_ENCODED_RUSTFLAGS", "CARGO_TARGET_DIR", "CC_FORCE_DISABLE",
        "COMPILER_PATH", "CPATH", "CPLUS_INCLUDE_PATH", "CROSS_COMPILE",
        "CRATE_CC_NO_DEFAULTS", "C_INCLUDE_PATH", "GCC_EXEC_PREFIX",
        "HOST_AR", "HOST_ARFLAGS", "HOST_CC", "HOST_CFLAGS",
        "HOST_CPPFLAGS", "HOST_CXX", "HOST_CXXFLAGS", "HOST_RANLIB",
        "HOST_RANLIBFLAGS", "LD", "LDFLAGS", "LIBRARY_PATH",
        "OBJC_INCLUDE_PATH", "RANLIB", "RANLIBFLAGS", "RUSTC",
        "RUSTC_BOOTSTRAP", "RUSTC_LINKER", "RUSTC_WORKSPACE_WRAPPER",
        "RUSTC_WRAPPER", "RUSTDOC", "RUSTDOCFLAGS", "RUSTUP_TOOLCHAIN",
        "SOURCE_DATE_EPOCH", "TARGET_AR", "TARGET_ARFLAGS", "TARGET_CC",
        "TARGET_CFLAGS", "TARGET_CPPFLAGS", "TARGET_CXX", "TARGET_CXXFLAGS",
        "TARGET_RANLIB", "TARGET_RANLIBFLAGS", "ZERO_AR_DATE",
        "CMAKE_C_COMPILER_LAUNCHER", "CMAKE_C_LINKER_LAUNCHER",
        "CMAKE_CROSSCOMPILING_EMULATOR", "CMAKE_GENERATOR",
        "CMAKE_GENERATOR_INSTANCE",
        "CMAKE_GENERATOR_PLATFORM", "CMAKE_GENERATOR_TOOLSET",
        "CMAKE_MODULE_PATH", "CMAKE_PREFIX_PATH", "CMAKE_PROGRAM_PATH",
        "CMAKE_PROJECT_INCLUDE", "CMAKE_PROJECT_INCLUDE_BEFORE",
        "CMAKE_PROJECT_TOP_LEVEL_INCLUDES", "CMAKE_TEST_LAUNCHER",
        "CMAKE_TOOLCHAIN_FILE",
        "CMAKE_USER_MAKE_RULES_OVERRIDE", "CMAKE_USER_MAKE_RULES_OVERRIDE_C",
        "QPeriaptABI2_ROOT",
        "GIT_ALTERNATE_OBJECT_DIRECTORIES", "GIT_CEILING_DIRECTORIES",
        "GIT_COMMON_DIR", "GIT_CONFIG_COUNT", "GIT_CONFIG_GLOBAL",
        "GIT_CONFIG_NOSYSTEM", "GIT_CONFIG_PARAMETERS", "GIT_CONFIG_SYSTEM",
        "GIT_DIR", "GIT_DISCOVERY_ACROSS_FILESYSTEM", "GIT_INDEX_FILE",
        "GIT_NAMESPACE", "GIT_OBJECT_DIRECTORY", "GIT_REPLACE_REF_BASE",
        "GIT_SHALLOW_FILE", "GIT_WORK_TREE"
    )) {
        [void] $exactOverrides.Add($name)
    }
    $pattern = [regex]::new(
        '^(?:AR|ARFLAGS|CC|CFLAGS|CPPFLAGS|CXX|CXXFLAGS|RANLIB|RANLIBFLAGS)_.+$|' +
        '^.+_(?:AR|ARFLAGS|CC|CFLAGS|CPPFLAGS|CXX|CXXFLAGS|RANLIB|RANLIBFLAGS)$|' +
        '^CARGO_PROFILE_.+$|' +
        '^AWS_LC_(?:FIPS_)?SYS_.+$|' +
        '^CARGO_TARGET_.+_(?:AR|LINKER|RUNNER|RUSTDOCFLAGS|RUSTFLAGS)$|' +
        '^GIT_CONFIG_(?:KEY|VALUE)_[0-9]+$',
        [System.Text.RegularExpressions.RegexOptions]::IgnoreCase -bor
            [System.Text.RegularExpressions.RegexOptions]::CultureInvariant
    )
    $rejected = [System.Collections.Generic.List[string]]::new()
    foreach ($entry in [System.Environment]::GetEnvironmentVariables(
        "Process"
    ).GetEnumerator()) {
        $name = [string] $entry.Key
        $value = [string] $entry.Value
        if ([string]::Equals(
            $name,
            "RUSTFLAGS",
            [System.StringComparison]::OrdinalIgnoreCase
        )) {
            if ($value -cne "-D warnings") { [void] $rejected.Add($name) }
            continue
        }
        if ([string]::Equals(
            $name,
            "CARGO_INCREMENTAL",
            [System.StringComparison]::OrdinalIgnoreCase
        )) {
            if ($value -cne "0") { [void] $rejected.Add($name) }
            continue
        }
        if ($exactOverrides.Contains($name) -or $pattern.IsMatch($name)) {
            [void] $rejected.Add($name)
        }
    }
    if ($rejected.Count -ne 0) {
        $names = @($rejected | Sort-Object -Unique) -join ", "
        throw "Windows package tooling rejects caller build/provenance overrides: $names"
    }
}

function Resolve-CargoHome {
    $cargoHomeText = $env:CARGO_HOME
    if (-not $cargoHomeText) {
        $userHome = if ($env:USERPROFILE) { $env:USERPROFILE } else { $env:HOME }
        if (-not $userHome) {
            throw "Windows package tooling requires CARGO_HOME or a user home"
        }
        $cargoHomeText = Join-Path $userHome ".cargo"
    }
    if (-not [System.IO.Path]::IsPathFullyQualified($cargoHomeText)) {
        throw "Cargo home must be absolute for Windows package tooling"
    }
    $cargoHome = [System.IO.Path]::GetFullPath($cargoHomeText)
    if (-not (Test-Path -LiteralPath $cargoHome -PathType Container)) {
        throw "Cargo home must be an existing directory for Windows package tooling"
    }
    return $cargoHome
}

function Assert-NoAmbientCargoConfiguration {
    param(
        [Parameter(Mandatory)] [string] $SourceRoot,
        [Parameter(Mandatory)] [string] $CargoHome
    )

    if (-not [System.IO.Path]::IsPathFullyQualified($SourceRoot)) {
        throw "Windows package source root must be absolute"
    }
    if (-not [System.IO.Path]::IsPathFullyQualified($CargoHome)) {
        throw "Cargo home must be absolute for Windows package tooling"
    }

    $candidates = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase
    )
    $cargoHomePath = [System.IO.Path]::GetFullPath($CargoHome)
    foreach ($name in @("config", "config.toml")) {
        [void] $candidates.Add((Join-Path $cargoHomePath $name))
    }
    $directory = [System.IO.DirectoryInfo]::new(
        [System.IO.Path]::GetFullPath($SourceRoot)
    )
    while ($null -ne $directory) {
        foreach ($name in @("config", "config.toml")) {
            [void] $candidates.Add((Join-Path $directory.FullName ".cargo/$name"))
        }
        $directory = $directory.Parent
    }
    foreach ($candidate in $candidates) {
        if (Test-Path -LiteralPath $candidate) {
            throw "Windows package tooling rejects ambient Cargo configuration files"
        }
    }
}

function New-SdkCargoHome {
    # Keep the cache separate from the checkout so every compiler remap has a
    # distinct root. Leave it in place for inspection, including failed builds.
    $privateCache = [System.IO.Path]::GetFullPath((Join-Path ([System.IO.Path]::GetTempPath()) (
        "qperiapt-windows-sdk-cargo-" + [System.Guid]::NewGuid().ToString("N")
    )))
    New-Item -ItemType Directory -Path $privateCache | Out-Null
    return $privateCache
}

function Get-SdkStaticSymbolEntries {
    param([Parameter(Mandatory)] [string] $Nm, [Parameter(Mandatory)] [string] $Library)
    $text = Get-TrimmedOutput -FilePath $Nm -Arguments @("--extern-only", "--format=posix", $Library)
    $entries = [System.Collections.Generic.List[string]]::new()
    foreach ($line in ($text -split "`r?`n")) {
        if (-not $line -or $line.EndsWith(':', [System.StringComparison]::Ordinal)) { continue }
        $record = [regex]::Match($line, '^(\S+)\s+([A-Za-z?])\s+([0-9a-fA-F]+)\s+([0-9a-fA-F]+)$')
        if (-not $record.Success) { throw "LLVM external symbol entry has an unexpected format" }
        [void] $entries.Add(($record.Groups[1..4].Value -join ' '))
    }
    if ($entries.Count -eq 0) { throw "SDK static archive has no external symbol entries" }
    return $entries -join "`n"
}

function New-SdkStaticDistributionLibrary {
    param(
        [Parameter(Mandatory)] [string] $Source,
        [Parameter(Mandatory)] [string] $Destination,
        [Parameter(Mandatory)] [string] $Strip,
        [Parameter(Mandatory)] [string] $Ar,
        [Parameter(Mandatory)] [string] $Nm
    )
    if (Test-Path -LiteralPath $Destination) { throw "SDK static distribution output already exists" }
    $sourceHash = (Get-FileHash -LiteralPath $Source -Algorithm SHA256).Hash
    $before = Get-SdkStaticSymbolEntries -Nm $Nm -Library $Source
    # Preserve the compiler archive. First normalize FILE filenames, then let
    # LLVM strip copied CodeView-bearing NASM objects. Plain objects and short
    # imports stay byte-identical when LLVM rebuilds the archive index.
    $filenameCopy = $Destination + ".filenames"
    Invoke-PythonChecked -Arguments @(
        "artifact/windows_package.py", "create-static-distribution-copy",
        "--source", $Source, "--destination", $filenameCopy
    )
    Invoke-PythonChecked -Arguments @(
        "artifact/windows_package.py", "strip-static-debug",
        "--source", $filenameCopy, "--destination", $Destination,
        "--llvm-strip", $Strip, "--llvm-ar", $Ar
    )
    $after = Get-SdkStaticSymbolEntries -Nm $Nm -Library $Destination
    if (-not $before -or $before -cne $after) { throw "SDK static debug copy changed external symbol entries" }
    if ((Get-FileHash -LiteralPath $Source -Algorithm SHA256).Hash -cne $sourceHash) {
        throw "SDK static debug copy changed its source archive"
    }
    Write-Host "WINDOWS_SDK_STATIC_DEBUG_COPY_PASS"
}

function Get-WindowsShortPath {
    param([Parameter(Mandatory)] [string] $Path)
    if (-not [System.OperatingSystem]::IsWindows()) { throw "Windows path aliases require Windows" }
    if (-not ("QPeriapt.BuildPathNames" -as [type])) {
        Add-Type -TypeDefinition @'
using System.Runtime.InteropServices;
using System.Text;
namespace QPeriapt {
    public static class BuildPathNames {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, ExactSpelling = true, SetLastError = true)]
        public static extern uint GetShortPathNameW(string path, StringBuilder buffer, uint capacity);
    }
}
'@
    }
    $capacity = [QPeriapt.BuildPathNames]::GetShortPathNameW($Path, $null, 0)
    if ($capacity -eq 0 -or $capacity -gt 32768) { throw "Windows short path size query failed" }
    $buffer = [System.Text.StringBuilder]::new([int] $capacity)
    $length = [QPeriapt.BuildPathNames]::GetShortPathNameW($Path, $buffer, $capacity)
    if ($length -eq 0 -or $length -ge $capacity) { throw "Windows short path changed or could not be resolved" }
    return $buffer.ToString()
}

function Assert-SdkCPathRemapping {
    param(
        [Parameter(Mandatory)] [string] $Compiler,
        [Parameter(Mandatory)] [string[]] $Flags,
        [Parameter(Mandatory)] [string] $OutputDirectory,
        [Parameter(Mandatory)] [string] $CargoDirectory
    )
    foreach ($probe in @(
        @{ Scope = "source"; Directory = $OutputDirectory; Prefix = "qperiapt-source" },
        @{ Scope = "cargo"; Directory = $CargoDirectory; Prefix = "qperiapt-cargo-home" }
    )) {
        $path = Join-Path $probe.Directory "qperiapt-pathmap-probe.c"
        Write-Utf8File -Path $path -Content "__FILE__`n"
        foreach ($spelling in @(
            @{ Kind = "long"; Path = $path },
            @{ Kind = "short"; Path = (Get-WindowsShortPath -Path $path) }
        )) {
            $literal = Get-TrimmedOutput -FilePath $Compiler -Arguments (@("/nologo", "/EP") + $Flags + @($spelling.Path))
            try { $mappedPath = ConvertFrom-Json -InputObject $literal -NoEnumerate }
            catch { throw "MSVC path remap probe emitted noncanonical preprocessing output" }
            $mapped = $mappedPath -is [string] -and $mappedPath.Replace('/', '\').StartsWith(
                $probe.Prefix + '\', [System.StringComparison]::Ordinal)
            Write-Host "WINDOWS_SDK_C_PATHMAP scope=$($probe.Scope) spelling=$($spelling.Kind) mapped=$mapped"
            if (-not $mapped) { throw "MSVC $($probe.Scope) path remapping did not affect __FILE__" }
        }
    }
}

function New-EncodedReleaseRustFlags {
    param(
        [Parameter(Mandatory)] [string] $SourceRoot,
        [Parameter(Mandatory)] [string] $CargoHome,
        [Parameter(Mandatory)] [string] $RustSysroot
    )

    $mappings = @(
        [pscustomobject] @{ Label = "source root"; Source = $SourceRoot; Target = "qperiapt-source" },
        [pscustomobject] @{ Label = "Cargo home"; Source = $CargoHome; Target = "qperiapt-cargo-home" },
        [pscustomobject] @{ Label = "Rust sysroot"; Source = $RustSysroot; Target = "qperiapt-rust-sysroot" }
    )
    $separators = [char[]] @(
        [System.IO.Path]::DirectorySeparatorChar,
        [System.IO.Path]::AltDirectorySeparatorChar
    )
    foreach ($mapping in $mappings) {
        if (-not [System.IO.Path]::IsPathFullyQualified($mapping.Source)) {
            throw "Windows release Rust remap $($mapping.Label) must be absolute"
        }
        $mapping.Source = [System.IO.Path]::GetFullPath($mapping.Source)
        if (-not (Test-Path -LiteralPath $mapping.Source -PathType Container)) {
            throw "Windows release Rust remap $($mapping.Label) must be an existing directory"
        }
        if ($mapping.Source.IndexOf([char] 0x1f) -ge 0) {
            throw "Windows release Rust remap $($mapping.Label) contains the encoded flag separator"
        }
        # rustc deliberately permits '=' inside FROM and separates at the final
        # '='; each fixed Target above contains no '='.
        $volumeRoot = [System.IO.Path]::GetPathRoot($mapping.Source)
        if (
            -not $volumeRoot -or
            $mapping.Source.TrimEnd($separators).Equals(
                $volumeRoot.TrimEnd($separators),
                [System.StringComparison]::OrdinalIgnoreCase
            )
        ) {
            throw "Windows release Rust remap $($mapping.Label) cannot be a volume root"
        }
    }
    for ($leftIndex = 0; $leftIndex -lt $mappings.Count; $leftIndex++) {
        for ($rightIndex = $leftIndex + 1; $rightIndex -lt $mappings.Count; $rightIndex++) {
            $left = $mappings[$leftIndex].Source.TrimEnd($separators)
            $right = $mappings[$rightIndex].Source.TrimEnd($separators)
            $leftPrefix = $left + [System.IO.Path]::DirectorySeparatorChar
            $rightPrefix = $right + [System.IO.Path]::DirectorySeparatorChar
            if (
                $left.Equals($right, [System.StringComparison]::OrdinalIgnoreCase) -or
                $left.StartsWith($rightPrefix, [System.StringComparison]::OrdinalIgnoreCase) -or
                $right.StartsWith($leftPrefix, [System.StringComparison]::OrdinalIgnoreCase)
            ) {
                throw "Windows release Rust remap roots must be distinct and non-overlapping"
            }
        }
    }

    $arguments = [System.Collections.Generic.List[string]]::new()
    [void] $arguments.Add("-D")
    [void] $arguments.Add("warnings")
    foreach ($mapping in $mappings) {
        [void] $arguments.Add(
            "--remap-path-prefix=$($mapping.Source)=$($mapping.Target)"
        )
        $portableSource = $mapping.Source.Replace('\', '/')
        if ($portableSource -cne $mapping.Source) {
            [void] $arguments.Add(
                "--remap-path-prefix=$portableSource=$($mapping.Target)"
            )
        }
    }
    return [string]::Join([char] 0x1f, [string[]] $arguments)
}

function Get-ReleaseProducerRoots {
    param(
        [Parameter(Mandatory)] [string] $SourceRoot,
        [Parameter(Mandatory)] [string] $CargoHome,
        [Parameter(Mandatory)] [string] $RustSysroot,
        [Parameter(Mandatory)] [string] $MsvcInstallation
    )

    $candidates = [System.Collections.Generic.List[object]]::new()
    foreach ($candidate in @(
        [pscustomobject] @{ Label = "source root"; Path = $SourceRoot },
        [pscustomobject] @{ Label = "Cargo home"; Path = $CargoHome },
        [pscustomobject] @{ Label = "Rust sysroot"; Path = $RustSysroot },
        [pscustomobject] @{ Label = "MSVC installation"; Path = $MsvcInstallation }
    )) {
        [void] $candidates.Add($candidate)
    }
    foreach ($name in @("USERPROFILE", "HOME", "RUSTUP_HOME", "TEMP", "TMP")) {
        $path = [System.Environment]::GetEnvironmentVariable($name, "Process")
        if (-not $path) { continue }
        if (-not [System.IO.Path]::IsPathFullyQualified($path)) {
            throw "Windows package producer path $name must be absolute"
        }
        [void] $candidates.Add(
            [pscustomobject] @{ Label = $name; Path = $path }
        )
    }

    $separators = [char[]] @(
        [System.IO.Path]::DirectorySeparatorChar,
        [System.IO.Path]::AltDirectorySeparatorChar
    )
    $roots = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase
    )
    foreach ($candidate in $candidates) {
        $label = [string] $candidate.Label
        $path = [string] $candidate.Path
        if (
            $path.Length -gt 32767 -or
            $path -cnotmatch '^[\x20-\x7e]+$'
        ) {
            throw "Windows package producer scan root must contain only printable ASCII: $label"
        }
        $windowsPath = $path.Replace('/', '\')
        if (
            $windowsPath.StartsWith(
                '\\?\',
                [System.StringComparison]::Ordinal
            ) -or
            $windowsPath.StartsWith(
                '\\.\',
                [System.StringComparison]::Ordinal
            ) -or
            $windowsPath.StartsWith(
                '\??\',
                [System.StringComparison]::Ordinal
            )
        ) {
            throw "Windows package producer scan root must not use a device or namespace prefix: $label"
        }
        if (-not [System.IO.Path]::IsPathFullyQualified($windowsPath)) {
            throw "Windows package producer scan root must be absolute: $label"
        }
        $pathRoot = [System.IO.Path]::GetPathRoot($windowsPath)
        if (-not $pathRoot) {
            throw "Windows package producer scan root cannot be canonicalized: $label"
        }
        $components = [System.Collections.Generic.List[string]]::new()
        $trimmedPathRoot = $pathRoot.TrimEnd($separators)
        if ($trimmedPathRoot.StartsWith(
            '\\',
            [System.StringComparison]::Ordinal
        )) {
            $uncRootComponents = [string[]] @(
                $trimmedPathRoot.Substring(2).Split('\')
            )
            if (
                $uncRootComponents.Count -ne 2 -or
                -not $uncRootComponents[0] -or
                -not $uncRootComponents[1]
            ) {
                throw "Windows package producer scan root must use a canonical UNC root: $label"
            }
            foreach ($component in $uncRootComponents) {
                [void] $components.Add($component)
            }
        }
        $relativeText = $windowsPath.Substring($pathRoot.Length).TrimEnd(
            $separators
        )
        if ($relativeText.Length -gt 0) {
            foreach ($component in @($relativeText.Split('\'))) {
                [void] $components.Add($component)
            }
        }
        foreach ($component in $components) {
            if (
                $component.Length -eq 0 -or
                $component -ceq '.' -or
                $component -ceq '..' -or
                $component.EndsWith(
                    '.',
                    [System.StringComparison]::Ordinal
                ) -or
                $component.EndsWith(
                    ' ',
                    [System.StringComparison]::Ordinal
                ) -or
                $component -match '[<>:"|?*]'
            ) {
                throw "Windows package producer scan root must use canonical path components: $label"
            }
        }
        # The raw spelling has now passed the alias-sensitive checks.  Let
        # GetFullPath normalize only benign drive/UNC spelling details; the
        # Python scanner independently requires the resulting canonical path.
        try {
            $fullPath = [System.IO.Path]::GetFullPath($windowsPath).TrimEnd(
                $separators
            )
        }
        catch {
            throw "Windows package producer scan root cannot be canonicalized: $label"
        }
        if (
            $fullPath.Length -gt 32767 -or
            $fullPath -cnotmatch '^[\x20-\x7e]+$'
        ) {
            throw "Windows package resolved producer scan root must contain only printable ASCII: $label"
        }
        $volumeRoot = [System.IO.Path]::GetPathRoot($fullPath)
        if (
            -not $volumeRoot -or
            $fullPath.Equals(
                $volumeRoot.TrimEnd($separators),
                [System.StringComparison]::OrdinalIgnoreCase
            )
        ) {
            throw "Windows package producer scan root cannot be a volume root: $label"
        }
        $rawPath = $windowsPath.TrimEnd($separators)
        [void] $roots.Add($rawPath)
        [void] $roots.Add($fullPath)
    }
    return [string[]] @($roots | Sort-Object -CaseSensitive)
}

function Resolve-TrustedToolchainFile {
    param(
        [Parameter(Mandatory)] [string] $Path,
        [Parameter(Mandatory)] [string] $TrustedRoot,
        [Parameter(Mandatory)] [string] $ExpectedName
    )

    if (
        -not [System.IO.Path]::IsPathFullyQualified($Path) -or
        -not [System.IO.Path]::IsPathFullyQualified($TrustedRoot)
    ) {
        throw "trusted toolchain paths must be absolute"
    }
    $fullPath = [System.IO.Path]::GetFullPath($Path)
    $fullTrustedRoot = [System.IO.Path]::GetFullPath($TrustedRoot)
    $separators = [char[]] @(
        [System.IO.Path]::DirectorySeparatorChar,
        [System.IO.Path]::AltDirectorySeparatorChar
    )
    $trustedPrefix = $fullTrustedRoot.TrimEnd($separators) +
        [System.IO.Path]::DirectorySeparatorChar
    if (-not $fullPath.StartsWith(
        $trustedPrefix,
        [System.StringComparison]::OrdinalIgnoreCase
    )) {
        throw "toolchain file is outside the trusted installation: $fullPath"
    }
    if (-not [System.IO.Path]::GetFileName($fullPath).Equals(
        $ExpectedName,
        [System.StringComparison]::OrdinalIgnoreCase
    )) {
        throw "toolchain filename differs from the expected identity: $fullPath"
    }
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        throw "toolchain path is not a regular file: $fullPath"
    }

    $volumeRoot = [System.IO.Path]::GetPathRoot($fullPath)
    if (-not $volumeRoot) {
        throw "cannot determine the toolchain volume root: $fullPath"
    }
    $cursor = $volumeRoot
    $relative = $fullPath.Substring($volumeRoot.Length)
    $components = $relative.Split(
        $separators,
        [System.StringSplitOptions]::RemoveEmptyEntries
    )
    foreach ($component in $components) {
        $cursor = Join-Path $cursor $component
        $attributes = [System.IO.File]::GetAttributes($cursor)
        if (
            ($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0
        ) {
            throw "toolchain path contains a reparse point: $cursor"
        }
    }
    $leafAttributes = [System.IO.File]::GetAttributes($fullPath)
    if (($leafAttributes -band [System.IO.FileAttributes]::Directory) -ne 0) {
        throw "toolchain path is not a regular file: $fullPath"
    }
    return $fullPath
}

function Resolve-TrustedCommandProcessor {
    param([Parameter(Mandatory)] [string] $SystemDirectory)

    if (-not [System.IO.Path]::IsPathFullyQualified($SystemDirectory)) {
        throw "Windows system directory must be absolute"
    }
    $fullSystemDirectory = [System.IO.Path]::GetFullPath($SystemDirectory)
    $commandProcessor = Resolve-TrustedToolchainFile `
        -Path (Join-Path $fullSystemDirectory "cmd.exe") `
        -TrustedRoot $fullSystemDirectory `
        -ExpectedName "cmd.exe"
    if ($env:ComSpec) {
        if (
            -not [System.IO.Path]::IsPathFullyQualified($env:ComSpec) -or
            -not [System.IO.Path]::GetFullPath($env:ComSpec).Equals(
                $commandProcessor,
                [System.StringComparison]::OrdinalIgnoreCase
            )
        ) {
            throw "ComSpec does not identify the trusted Windows command processor"
        }
    }
    return $commandProcessor
}

function Resolve-TrustedMsvcX64Tools {
    param([Parameter(Mandatory)] [string] $MsvcInstallation)

    if (
        $env:VSCMD_ARG_HOST_ARCH -cne "x64" -or
        $env:VSCMD_ARG_TGT_ARCH -cne "x64"
    ) {
        throw "vcvars64 must select the x64 host and x64 target toolchain"
    }
    if (
        -not $env:VSINSTALLDIR -or
        -not $env:VCINSTALLDIR -or
        -not $env:VCToolsInstallDir -or
        -not [System.IO.Path]::IsPathFullyQualified($MsvcInstallation) -or
        -not [System.IO.Path]::IsPathFullyQualified($env:VSINSTALLDIR) -or
        -not [System.IO.Path]::IsPathFullyQualified($env:VCINSTALLDIR) -or
        -not [System.IO.Path]::IsPathFullyQualified($env:VCToolsInstallDir)
    ) {
        throw "MSVC installation directories must all be absolute"
    }
    $separators = [char[]] @(
        [System.IO.Path]::DirectorySeparatorChar,
        [System.IO.Path]::AltDirectorySeparatorChar
    )
    $fullInstallation = [System.IO.Path]::GetFullPath($MsvcInstallation).TrimEnd(
        $separators
    )
    $vsInstallation = [System.IO.Path]::GetFullPath(
        $env:VSINSTALLDIR
    ).TrimEnd($separators)
    $vcInstallation = [System.IO.Path]::GetFullPath(
        $env:VCINSTALLDIR
    ).TrimEnd($separators)
    $expectedVcInstallation = [System.IO.Path]::GetFullPath(
        (Join-Path $fullInstallation "VC")
    ).TrimEnd($separators)
    if (
        -not $vsInstallation.Equals(
            $fullInstallation,
            [System.StringComparison]::OrdinalIgnoreCase
        ) -or
        -not $vcInstallation.Equals(
            $expectedVcInstallation,
            [System.StringComparison]::OrdinalIgnoreCase
        )
    ) {
        throw "vcvars64 selected a different Visual Studio installation"
    }
    $versionsRoot = [System.IO.Path]::GetFullPath(
        (Join-Path $fullInstallation "VC/Tools/MSVC")
    ).TrimEnd($separators)
    $vcTools = [System.IO.Path]::GetFullPath(
        $env:VCToolsInstallDir
    ).TrimEnd($separators)
    $vcToolsParent = [System.IO.Directory]::GetParent($vcTools)
    $vcToolsVersion = [System.IO.Path]::GetFileName($vcTools)
    if (
        $null -eq $vcToolsParent -or
        -not $vcToolsParent.FullName.Equals(
            $versionsRoot,
            [System.StringComparison]::OrdinalIgnoreCase
        ) -or
        $vcToolsVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+$'
    ) {
        throw "VCToolsInstallDir is not one version directly below the trusted MSVC tools root"
    }
    $bin = [System.IO.Path]::GetFullPath(
        (Join-Path $vcTools "bin/Hostx64/x64")
    )
    $cl = Resolve-TrustedToolchainFile `
        -Path (Join-Path $bin "cl.exe") `
        -TrustedRoot $bin `
        -ExpectedName "cl.exe"
    $linker = Resolve-TrustedToolchainFile `
        -Path (Join-Path $bin "link.exe") `
        -TrustedRoot $bin `
        -ExpectedName "link.exe"
    $dumpbin = Resolve-TrustedToolchainFile `
        -Path (Join-Path $bin "dumpbin.exe") `
        -TrustedRoot $bin `
        -ExpectedName "dumpbin.exe"
    return [pscustomobject] @{
        Bin = $bin
        Cl = $cl
        Dumpbin = $dumpbin
        Linker = $linker
    }
}

function Resolve-TrustedRustLlvmTools {
    param(
        [Parameter(Mandatory)] [string] $RustSysroot,
        [Parameter(Mandatory)] [string] $RustHost
    )

    if ($RustHost -cne "x86_64-pc-windows-msvc") {
        throw "Rust host must be exactly x86_64-pc-windows-msvc"
    }
    if (-not [System.IO.Path]::IsPathFullyQualified($RustSysroot)) {
        throw "Rust sysroot must be absolute"
    }
    $llvmToolsRoot = [System.IO.Path]::GetFullPath(
        (Join-Path $RustSysroot "lib/rustlib/$RustHost/bin")
    )
    $llvmAr = Resolve-TrustedToolchainFile `
        -Path (Join-Path $llvmToolsRoot "llvm-ar.exe") `
        -TrustedRoot $llvmToolsRoot `
        -ExpectedName "llvm-ar.exe"
    $llvmNm = Resolve-TrustedToolchainFile `
        -Path (Join-Path $llvmToolsRoot "llvm-nm.exe") `
        -TrustedRoot $llvmToolsRoot `
        -ExpectedName "llvm-nm.exe"
    return [pscustomobject] @{
        Bin = $llvmToolsRoot
        Ar = $llvmAr
        Nm = $llvmNm
    }
}

function Assert-TrustedMsvcPath {
    param(
        [Parameter(Mandatory)] [string] $TrustedBin,
        [Parameter(Mandatory)] [string] $Linker
    )

    if (
        -not [System.IO.Path]::IsPathFullyQualified($TrustedBin) -or
        -not [System.IO.Path]::IsPathFullyQualified($Linker) -or
        -not [System.IO.Path]::GetFileName($Linker).Equals(
            "link.exe",
            [System.StringComparison]::OrdinalIgnoreCase
        )
    ) {
        throw "trusted MSVC PATH inputs must be absolute and name link.exe"
    }
    $fullTrustedBin = [System.IO.Path]::GetFullPath($TrustedBin)
    $fullLinker = [System.IO.Path]::GetFullPath($Linker)
    $resolvedLinker = Resolve-TrustedToolchainFile `
        -Path $fullLinker `
        -TrustedRoot $fullTrustedBin `
        -ExpectedName "link.exe"
    if (
        -not $resolvedLinker.Equals(
            $fullLinker,
            [System.StringComparison]::OrdinalIgnoreCase
        ) -or
        -not [System.IO.Path]::GetDirectoryName($fullLinker).Equals(
            $fullTrustedBin,
            [System.StringComparison]::OrdinalIgnoreCase
        )
    ) {
        throw "trusted link.exe must be a file directly inside the MSVC bin directory"
    }
    if (-not $env:PATH) {
        throw "PATH is unavailable for deterministic MSVC linker selection"
    }

    $entries = @($env:PATH.Split([System.IO.Path]::PathSeparator))
    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase
    )
    $linkerCandidates = [System.Collections.Generic.List[string]]::new()
    foreach ($entry in $entries) {
        if (-not $entry -or -not [System.IO.Path]::IsPathFullyQualified($entry)) {
            throw "PATH contains an empty or relative MSVC linker search directory"
        }
        $fullEntry = [System.IO.Path]::GetFullPath($entry)
        if (-not $seen.Add($fullEntry)) {
            throw "controlled PATH contains a duplicate directory"
        }
        $candidate = Join-Path $fullEntry "link.exe"
        if (Test-Path -LiteralPath $candidate) {
            if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
                throw "MSVC linker search resolved link.exe to a non-file path"
            }
            [void] $linkerCandidates.Add(
                [System.IO.Path]::GetFullPath($candidate)
            )
        }
    }
    if (
        -not [System.IO.Path]::GetFullPath($entries[0]).Equals(
            $fullTrustedBin,
            [System.StringComparison]::OrdinalIgnoreCase
        ) -or
        $linkerCandidates.Count -ne 1 -or
        -not $linkerCandidates[0].Equals(
            $fullLinker,
            [System.StringComparison]::OrdinalIgnoreCase
        )
    ) {
        throw "controlled PATH does not resolve only the trusted MSVC linker"
    }
}

function Set-TrustedMsvcPath {
    param(
        [Parameter(Mandatory)] [string] $TrustedBin,
        [Parameter(Mandatory)] [string] $Linker
    )

    if (
        -not [System.IO.Path]::IsPathFullyQualified($TrustedBin) -or
        -not [System.IO.Path]::IsPathFullyQualified($Linker) -or
        -not [System.IO.Path]::GetFileName($Linker).Equals(
            "link.exe",
            [System.StringComparison]::OrdinalIgnoreCase
        )
    ) {
        throw "trusted MSVC PATH inputs must be absolute and name link.exe"
    }
    $fullTrustedBin = [System.IO.Path]::GetFullPath($TrustedBin)
    $fullLinker = Resolve-TrustedToolchainFile `
        -Path ([System.IO.Path]::GetFullPath($Linker)) `
        -TrustedRoot $fullTrustedBin `
        -ExpectedName "link.exe"
    if (-not $env:PATH) {
        throw "PATH is unavailable for deterministic MSVC linker selection"
    }

    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase
    )
    [void] $seen.Add($fullTrustedBin)
    $retained = [System.Collections.Generic.List[string]]::new()
    foreach ($entry in $env:PATH.Split([System.IO.Path]::PathSeparator)) {
        if (-not $entry -or -not [System.IO.Path]::IsPathFullyQualified($entry)) {
            throw "PATH contains an empty or relative MSVC linker search directory"
        }
        $fullEntry = [System.IO.Path]::GetFullPath($entry)
        $candidate = Join-Path $fullEntry "link.exe"
        if (Test-Path -LiteralPath $candidate) {
            if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) {
                throw "MSVC linker search resolved link.exe to a non-file path"
            }
            # The trusted directory is prepended exactly once below. Every
            # other link.exe provider is removed instead of becoming a hidden
            # fallback candidate.
            continue
        }
        if ($seen.Add($fullEntry)) { [void] $retained.Add($fullEntry) }
    }
    $env:PATH = (@($fullTrustedBin) + @($retained)) -join (
        [System.IO.Path]::PathSeparator
    )
    Assert-TrustedMsvcPath -TrustedBin $fullTrustedBin -Linker $fullLinker
}

function Assert-BareMsvcLinkerSearchBoundary {
    param(
        [Parameter(Mandatory)] [string] $TrustedBin,
        [Parameter(Mandatory)] [string] $Linker,
        [Parameter(Mandatory)] [string] $RustToolsSearchDirectory,
        [Parameter(Mandatory)] [string] $RustApplicationDirectory,
        [Parameter(Mandatory)] [string] $SystemDirectory,
        [Parameter(Mandatory)] [string] $WindowsDirectory
    )

    Assert-TrustedMsvcPath -TrustedBin $TrustedBin -Linker $Linker
    $fullLinker = [System.IO.Path]::GetFullPath($Linker)
    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [System.StringComparer]::OrdinalIgnoreCase
    )
    foreach ($directory in @(
        $RustToolsSearchDirectory,
        $RustApplicationDirectory,
        $SystemDirectory,
        $WindowsDirectory
    )) {
        if (-not [System.IO.Path]::IsPathFullyQualified($directory)) {
            throw "bare MSVC linker search directory must be absolute"
        }
        $fullDirectory = [System.IO.Path]::GetFullPath($directory)
        if (
            -not (Test-Path -LiteralPath $fullDirectory -PathType Container) -or
            -not $seen.Add($fullDirectory)
        ) {
            throw "bare MSVC linker search directory is missing or duplicated"
        }
        $candidate = Join-Path $fullDirectory "link.exe"
        if (
            (Test-Path -LiteralPath $candidate) -and
            -not [System.IO.Path]::GetFullPath($candidate).Equals(
                $fullLinker,
                [System.StringComparison]::OrdinalIgnoreCase
            )
        ) {
            throw "bare link.exe search has an untrusted higher-priority provider"
        }
    }
}

function Get-TrustedMsvcLinkerFingerprint {
    param(
        [Parameter(Mandatory)] [string] $MsvcInstallation,
        [Parameter(Mandatory)] [string] $ExpectedBin,
        [Parameter(Mandatory)] [string] $ExpectedLinker,
        [Parameter(Mandatory)] [string] $RustToolsSearchDirectory,
        [Parameter(Mandatory)] [string] $RustApplicationDirectory,
        [Parameter(Mandatory)] [string] $SystemDirectory,
        [Parameter(Mandatory)] [string] $WindowsDirectory,
        [switch] $NormalizePath
    )

    $resolved = Resolve-TrustedMsvcX64Tools -MsvcInstallation $MsvcInstallation
    if (
        -not $resolved.Bin.Equals(
            $ExpectedBin,
            [System.StringComparison]::OrdinalIgnoreCase
        ) -or
        -not $resolved.Linker.Equals(
            $ExpectedLinker,
            [System.StringComparison]::OrdinalIgnoreCase
        )
    ) {
        throw "MSVC linker identity changed during the release build"
    }
    if ($NormalizePath) {
        Set-TrustedMsvcPath -TrustedBin $resolved.Bin -Linker $resolved.Linker
    }
    Assert-BareMsvcLinkerSearchBoundary `
        -TrustedBin $resolved.Bin `
        -Linker $resolved.Linker `
        -RustToolsSearchDirectory $RustToolsSearchDirectory `
        -RustApplicationDirectory $RustApplicationDirectory `
        -SystemDirectory $SystemDirectory `
        -WindowsDirectory $WindowsDirectory
    $item = Get-Item -LiteralPath $resolved.Linker -Force
    return [pscustomobject] @{
        Path = $resolved.Linker
        Sha256 = (Get-FileHash -LiteralPath $resolved.Linker -Algorithm SHA256).Hash
        Length = [int64] $item.Length
        LastWriteTimeUtcTicks = [int64] $item.LastWriteTimeUtc.Ticks
        PathEnvironment = $env:PATH
    }
}

function Assert-MsvcLinkerFingerprintUnchanged {
    param(
        [Parameter(Mandatory)] [pscustomobject] $Before,
        [Parameter(Mandatory)] [pscustomobject] $After
    )

    foreach ($property in @(
        "Path",
        "Sha256",
        "Length",
        "LastWriteTimeUtcTicks",
        "PathEnvironment"
    )) {
        if (
            $null -eq $Before.PSObject.Properties[$property] -or
            $null -eq $After.PSObject.Properties[$property]
        ) {
            throw "MSVC linker fingerprint is incomplete"
        }
    }
    if (
        $After.Path -cne $Before.Path -or
        $After.Sha256 -cne $Before.Sha256 -or
        $After.Length -ne $Before.Length -or
        $After.LastWriteTimeUtcTicks -ne $Before.LastWriteTimeUtcTicks -or
        $After.PathEnvironment -cne $Before.PathEnvironment
    ) {
        throw "MSVC linker file or search path changed during the release build"
    }
}

function Initialize-MsvcEnvironment {
    $commandProcessor = Resolve-TrustedCommandProcessor `
        -SystemDirectory ([System.Environment]::SystemDirectory)
    $vswhereCandidates = @(
        @(
            "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe",
            "$env:ProgramFiles\Microsoft Visual Studio\Installer\vswhere.exe"
        ) | Where-Object { $_ -and (Test-Path -LiteralPath $_ -PathType Leaf) }
    )
    if ($vswhereCandidates.Count -ne 1) {
        throw "Visual Studio vswhere.exe must be available exactly once"
    }
    $candidate = $vswhereCandidates[0]
    $pathSeparators = [char[]] @(
        [System.IO.Path]::DirectorySeparatorChar,
        [System.IO.Path]::AltDirectorySeparatorChar
    )
    $programFilesRoots = @(
        @(
            $env:ProgramFiles,
            ${env:ProgramFiles(x86)}
        ) | Where-Object {
            $_ -and $candidate.StartsWith(
                [System.IO.Path]::GetFullPath($_).TrimEnd($pathSeparators) +
                [System.IO.Path]::DirectorySeparatorChar,
                [System.StringComparison]::OrdinalIgnoreCase
            )
        }
    )
    if ($programFilesRoots.Count -ne 1) {
        throw "vswhere.exe must belong to exactly one Program Files root"
    }
    $vswhere = Resolve-TrustedToolchainFile `
        -Path $candidate `
        -TrustedRoot $programFilesRoots[0] `
        -ExpectedName "vswhere.exe"
    $installation = Get-TrimmedOutput -FilePath $vswhere -Arguments @(
        "-latest", "-products", "*", "-requires", "Microsoft.VisualStudio.Component.VC.Tools.x86.x64", "-property", "installationPath"
    )
    if (-not $installation -or -not [System.IO.Path]::IsPathFullyQualified($installation)) {
        throw "Visual Studio with the x64 MSVC toolchain is unavailable"
    }
    $installation = [System.IO.Path]::GetFullPath($installation)
    $vcvars = Resolve-TrustedToolchainFile `
        -Path (Join-Path $installation "VC/Auxiliary/Build/vcvars64.bat") `
        -TrustedRoot $installation `
        -ExpectedName "vcvars64.bat"
    $environmentLines = & $commandProcessor /d /s /c "`"$vcvars`" >nul && set"
    if ($LASTEXITCODE -ne 0) {
        throw "vcvars64.bat failed with exit code $LASTEXITCODE"
    }
    foreach ($line in $environmentLines) {
        $separator = $line.IndexOf("=")
        if ($separator -gt 0) {
            $name = $line.Substring(0, $separator)
            $value = $line.Substring($separator + 1)
            [System.Environment]::SetEnvironmentVariable($name, $value, "Process")
        }
    }
    foreach ($tool in @("cmake.exe", "ctest.exe")) {
        [void] (Get-Command $tool -ErrorAction Stop)
    }
    return $installation
}

function Assert-ImportLibrarySymbols {
    param(
        [Parameter(Mandatory)] [string] $Output
    )

    if ($Output -notmatch '__IMPORT_DESCRIPTOR_q_periapt_ffi_abi2\b') {
        throw "import library is not bound to q_periapt_ffi_abi2.dll"
    }
    $expected = @(
        "q_periapt_abi_version",
        "q_periapt_decapsulate",
        "q_periapt_decision_from_signed_policy",
        "q_periapt_encapsulate",
        "q_periapt_fixed_suite_id",
        "q_periapt_fixed_suite_id_len",
        "q_periapt_generate_keypair",
        "q_periapt_status_name",
        "q_periapt_version"
    )
    if ($Profile -eq "sdk-021") {
        $contractDocument = Get-Content -LiteralPath $Contract -Raw | ConvertFrom-Json
        $expected = @($contractDocument.abi.exports | ForEach-Object { $_.name } | Sort-Object -CaseSensitive)
        if ($expected.Count -ne 51 -or @($expected | Sort-Object -Unique -CaseSensitive).Count -ne 51) {
            throw "SDK import-library contract export inventory differs"
        }
        # /LINKERMEMBER:1 emits each public symbol with its member offset.
        # Both the callable thunk and its import-address symbol are required.
        foreach ($prefix in @("", "__imp_")) {
            $pattern = '(?m)^[ \t]*[0-9A-Fa-f]+[ \t]+' + $prefix + '(?<name>q_periapt_[^\s]+)[ \t]*\r?$'
            $observed = @([regex]::Matches($Output, $pattern) | ForEach-Object { $_.Groups["name"].Value } | Sort-Object -CaseSensitive)
            if ($observed.Count -ne $expected.Count -or ($observed -join ",") -cne ($expected -join ",")) {
                throw "SDK import-library public symbols differ from the exact 51-export contract"
            }
        }
    }
    foreach ($symbol in $expected) {
        if ($Output -notmatch "(?m)\b$([regex]::Escape($symbol))\b") {
            throw "import library is missing ABI2 symbol: $symbol"
        }
    }
    if ($Output -match '(?m)\bq_periapt_(?:combine|hybrid_|mlkem|x25519)') {
        throw "import library exposes a forbidden legacy/raw symbol"
    }
}

function Assert-ImportLibrary {
    param(
        [Parameter(Mandatory)] [string] $ImportLibrary,
        [Parameter(Mandatory)] [string] $Dumpbin
    )

    $output = (Invoke-Captured -FilePath $Dumpbin -Arguments @("/nologo", "/linkermember:1", $ImportLibrary)).Stdout
    Assert-ImportLibrarySymbols -Output $output
}

function Assert-IncompatibleStaticCrtRejected {
    param(
        [Parameter(Mandatory)] [string] $Extracted,
        [Parameter(Mandatory)] [string] $Cl,
        [Parameter(Mandatory)] [string] $StaticLibrary,
        [Parameter(Mandatory)] [string[]] $NativeStaticLibraries,
        [Parameter(Mandatory)] [string] $ConsumerRoot
    )

    foreach ($runtime in @("/MT", "/MTd")) {
        $runtimeLabel = $runtime.Substring(1).ToLowerInvariant()
        $negativeExe = Join-Path $ConsumerRoot "static-smoke-$runtimeLabel.exe"
        $negativeObject = Join-Path $ConsumerRoot "static-smoke-$runtimeLabel.obj"
        $negativeArguments = @(
            "/nologo", "/std:c11", "/W4", "/WX", "/utf-8", $runtime,
            (Join-Path $Extracted "share/q-periapt/smoke.c"),
            "/I$Extracted\include\qperiapt\abi2",
            "/Fe:$negativeExe", "/Fo:$negativeObject",
            "/link", "/WX", $StaticLibrary
        ) + $NativeStaticLibraries
        $failure = $null
        try {
            [void] (Invoke-Captured `
                -FilePath $Cl `
                -Arguments $negativeArguments)
        }
        catch {
            $failure = $_.Exception.Message
        }
        if ($null -eq $failure) {
            throw "incompatible static CRT unexpectedly linked: $runtime"
        }
        if (
            -not $failure.Contains("LNK4098", [System.StringComparison]::Ordinal) -or
            -not $failure.Contains("LNK1218", [System.StringComparison]::Ordinal)
        ) {
            throw "incompatible static CRT failed outside the expected linker contract: $runtime"
        }
        if (Test-Path -LiteralPath $negativeExe -PathType Leaf) {
            throw "incompatible static CRT produced an executable: $runtime"
        }
    }
    Write-Host "WINDOWS_INCOMPATIBLE_STATIC_CRT_REJECTION_PASS"
}

function Assert-NativePackage {
    param(
        [Parameter(Mandatory)] [string] $Extracted,
        [Parameter(Mandatory)] [string] $Cl,
        [Parameter(Mandatory)] [string] $LlvmNm,
        [Parameter(Mandatory)] [string] $Dumpbin,
        [Parameter(Mandatory)] [string[]] $NativeStaticLibraries,
        [Parameter(Mandatory)] [string[]] $ProducerRoots,
        [Parameter(Mandatory)] [string] $TrustedGitCommit,
        [Parameter(Mandatory)] [string] $TrustedGitTree
    )

    $dll = Join-Path $Extracted "bin/q_periapt_ffi_abi2.dll"
    $importLibrary = Join-Path $Extracted "lib/q_periapt_ffi_abi2.lib"
    $staticLibrary = Join-Path $Extracted "lib/q_periapt_ffi_abi2_static.lib"
    foreach ($path in @($dll, $importLibrary, $staticLibrary)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "required extracted Windows library is missing: $path"
        }
    }
    Assert-ImportLibrary -ImportLibrary $importLibrary -Dumpbin $Dumpbin
    Invoke-PythonChecked -Arguments @(
        "artifact/c_abi_contract.py",
        "--contract", (Join-Path $Extracted $EmbeddedContract),
        "--header", (Join-Path $Extracted "include/qperiapt/abi2/q_periapt.h"),
        "--library", $dll,
        "--static-library", $staticLibrary,
        "--llvm-nm", $LlvmNm,
        "--platform", "windows"
    )
    $manifestVerificationArguments = @(
        "artifact/windows_package.py", "verify",
        "--profile", $Profile,
        "--package-root", $Extracted,
        "--repository-root", $Root,
        "--dumpbin", $Dumpbin,
        "--expected-git-commit", $TrustedGitCommit,
        "--expected-git-tree", $TrustedGitTree
    )
    foreach ($path in $ProducerRoots) {
        $manifestVerificationArguments += @(
            "--forbid-windows-path",
            $path
        )
    }
    Invoke-PythonChecked `
        -Arguments ([string[]] $manifestVerificationArguments) `
        -RedactArguments
    Write-Host "WINDOWS_PACKAGE_MANIFEST_VERIFY_PASS"

    $ConsumerRoot = Join-Path $VerifyRoot "native-consumers"
    New-Item -ItemType Directory -Path $ConsumerRoot -Force | Out-Null
    $dynamicExe = Join-Path $ConsumerRoot "dynamic-smoke.exe"
    $staticExe = Join-Path $ConsumerRoot "static-smoke.exe"
    $legacyInclude = Join-Path $Extracted "include/qperiapt/abi2"
    if ($Profile -eq "sdk-021") {
        $legacyInclude = Join-Path $Extracted "share/q-periapt/legacy"
        # Put the selected archive's DLL beside the executable, ahead of the
        # working directory and PATH in Windows' normal DLL search order.
        Copy-Item -LiteralPath $dll -Destination (Join-Path $ConsumerRoot "q_periapt_ffi_abi2.dll")
    }
    Invoke-Checked -FilePath $Cl -Arguments @(
        "/nologo", "/std:c11", "/W4", "/WX", "/utf-8", "/MD",
        (Join-Path $Extracted "share/q-periapt/smoke.c"),
        "/I$legacyInclude",
        "/I$Extracted\include\qperiapt\abi2",
        "/Fe:$dynamicExe", "/Fo:$ConsumerRoot\dynamic-smoke.obj",
        "/link", "/WX", $importLibrary
    )
    $savedPath = $env:PATH
    try {
        $env:PATH = (Join-Path $Extracted "bin") + ";" + $savedPath
        Invoke-Checked -FilePath $dynamicExe -Arguments @()
    }
    finally {
        $env:PATH = $savedPath
    }

    $staticArguments = @(
        "/nologo", "/std:c11", "/W4", "/WX", "/utf-8", "/MD",
        (Join-Path $Extracted "share/q-periapt/smoke.c"),
        "/I$legacyInclude",
        "/I$Extracted\include\qperiapt\abi2",
        "/Fe:$staticExe", "/Fo:$ConsumerRoot\static-smoke.obj",
        "/link", "/WX", $staticLibrary
    ) + $NativeStaticLibraries
    Invoke-Checked -FilePath $Cl -Arguments $staticArguments
    $savedPath = $env:PATH
    try {
        $env:PATH = "$env:SystemRoot\System32"
        Invoke-Checked -FilePath $staticExe -Arguments @()
    }
    finally {
        $env:PATH = $savedPath
    }
    $staticDependencies = (Invoke-Captured -FilePath $Dumpbin -Arguments @("/nologo", "/dependents", $staticExe)).Stdout
    if ($staticDependencies -match '(?i)q_periapt_ffi_abi2\.dll') {
        throw "static consumer unexpectedly depends on q_periapt_ffi_abi2.dll"
    }
    Assert-IncompatibleStaticCrtRejected `
        -Extracted $Extracted `
        -Cl $Cl `
        -StaticLibrary $staticLibrary `
        -NativeStaticLibraries $NativeStaticLibraries `
        -ConsumerRoot $ConsumerRoot

    if ($Profile -eq "sdk-021") {
        # The published 0.2.1 header still requires a caller-side extern "C".
        # Exercise direct C++ inclusion on newly built packages only.
        if ($Mode -eq "Build") {
            $cppSource = Join-Path $ConsumerRoot "sdk-direct.cpp"
            Write-Utf8File -Path $cppSource -Content @'
#include <q_periapt.h>
#include <cstring>
int main() {
    const char *version = q_periapt_version();
    return q_periapt_abi_version() != Q_PERIAPT_ABI_VERSION ||
           !version || std::strcmp(version, "@VERSION@") != 0;
}
'@.Replace("@VERSION@", $Version)
        }
        foreach ($linkage in @("dynamic", "static")) {
            $sdkExe = Join-Path $ConsumerRoot "sdk-$linkage-smoke.exe"
            $sdkLibrary = if ($linkage -eq "dynamic") { $importLibrary } else { $staticLibrary }
            $sdkArguments = @(
                "/nologo", "/std:c11", "/W4", "/WX", "/utf-8", "/MD",
                (Join-Path $Extracted "share/q-periapt/sdk_smoke.c"),
                "/I$Extracted\include\qperiapt\abi2",
                "/Fe:$sdkExe", "/Fo:$ConsumerRoot\sdk-$linkage-smoke.obj",
                "/link", "/WX", $sdkLibrary
            )
            if ($linkage -eq "static") { $sdkArguments += $NativeStaticLibraries }
            Invoke-Checked -FilePath $Cl -Arguments $sdkArguments
            $savedPath = $env:PATH
            try {
                $env:PATH = "$env:SystemRoot\System32"
                Invoke-Checked -FilePath $sdkExe -Arguments @()
            } finally {
                $env:PATH = $savedPath
            }
            $sdkDependencies = (Invoke-Captured -FilePath $Dumpbin -Arguments @("/nologo", "/dependents", $sdkExe)).Stdout
            if (($linkage -eq "static") -and ($sdkDependencies -match '(?i)q_periapt_ffi_abi2\.dll')) {
                throw "static SDK consumer unexpectedly depends on q_periapt_ffi_abi2.dll"
            }
            if ($Mode -eq "Build") {
                $cppExe = Join-Path $ConsumerRoot "sdk-$linkage-direct.exe"
                $cppArguments = @(
                    "/nologo", "/std:c++17", "/W4", "/WX", "/utf-8", "/MD",
                    $cppSource, "/I$Extracted\include\qperiapt\abi2",
                    "/Fe:$cppExe", "/Fo:$ConsumerRoot\sdk-$linkage-direct.obj",
                    "/link", "/WX", $sdkLibrary
                )
                if ($linkage -eq "static") { $cppArguments += $NativeStaticLibraries }
                Invoke-Checked -FilePath $Cl -Arguments $cppArguments
                $cppImports = (Invoke-Captured -FilePath $Dumpbin -Arguments @("/nologo", "/dependents", $cppExe)).Stdout
                if (($cppImports -match '(?i)q_periapt_ffi_abi2\.dll') -ne ($linkage -eq "dynamic")) {
                    throw "unexpected C++ SDK dependency for $linkage linkage"
                }
                Invoke-Checked -FilePath $cppExe -Arguments @()
            }
        }
    }

    $cmakeSource = Join-Path $VerifyRoot "cmake-consumer-source"
    $cmakeBuild = Join-Path $VerifyRoot "cmake-consumer-build"
    New-Item -ItemType Directory -Path $cmakeSource -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $Extracted "share/q-periapt/smoke.c") -Destination (Join-Path $cmakeSource "smoke.c")
    $cmakeLists = @'
cmake_minimum_required(VERSION 3.20)
cmake_policy(SET CMP0091 NEW)
project(QPeriaptWindowsConsumer C)
find_package(QPeriaptABI2 2.0.0 EXACT CONFIG REQUIRED)
if(NOT QPeriaptABI2_RELEASE_VERSION STREQUAL "@VERSION@")
  message(FATAL_ERROR "QPeriapt release version mismatch")
endif()
if(NOT QPeriaptABI2_STATIC_MSVC_RUNTIME_LIBRARY STREQUAL "MultiThreadedDLL")
  message(FATAL_ERROR "QPeriapt static MSVC runtime contract mismatch")
endif()
add_executable(dynamic-smoke smoke.c)
set_property(TARGET dynamic-smoke PROPERTY
  MSVC_RUNTIME_LIBRARY "MultiThreadedDLL")
target_compile_features(dynamic-smoke PRIVATE c_std_11)
target_compile_options(dynamic-smoke PRIVATE /W4 /WX /utf-8)
target_link_options(dynamic-smoke PRIVATE /WX)
target_link_libraries(dynamic-smoke PRIVATE QPeriaptABI2::qperiapt)
add_custom_command(TARGET dynamic-smoke POST_BUILD
  COMMAND ${CMAKE_COMMAND} -E copy_if_different
    "$<TARGET_FILE:QPeriaptABI2::qperiapt>" "$<TARGET_FILE_DIR:dynamic-smoke>")
add_executable(static-smoke smoke.c)
set_property(TARGET static-smoke PROPERTY
  MSVC_RUNTIME_LIBRARY "${QPeriaptABI2_STATIC_MSVC_RUNTIME_LIBRARY}")
target_compile_features(static-smoke PRIVATE c_std_11)
target_compile_options(static-smoke PRIVATE /W4 /WX /utf-8)
target_link_options(static-smoke PRIVATE /WX)
target_link_libraries(static-smoke PRIVATE QPeriaptABI2::qperiapt_static)
enable_testing()
add_test(NAME dynamic-smoke COMMAND dynamic-smoke)
add_test(NAME static-smoke COMMAND static-smoke)
'@.Replace("@VERSION@", $Version)
    if ($Profile -eq "sdk-021") {
        Copy-Item -LiteralPath (Join-Path $Extracted "share/q-periapt/sdk_smoke.c") -Destination (Join-Path $cmakeSource "sdk_smoke.c")
        Copy-Item -LiteralPath (Join-Path $Extracted "share/q-periapt/legacy/q_periapt.h") -Destination (Join-Path $cmakeSource "q_periapt.h")
        # The old smoke uses the frozen header next to its source. Keep the SDK
        # source in its own directory so it sees the new imported include path.
        $sdkSource = Join-Path $cmakeSource "sdk"
        New-Item -ItemType Directory -Path $sdkSource | Out-Null
        Move-Item -LiteralPath (Join-Path $cmakeSource "sdk_smoke.c") -Destination (Join-Path $sdkSource "sdk_smoke.c")
        $cmakeLists += @'

foreach(linkage IN ITEMS dynamic static)
  add_executable(sdk-${linkage}-smoke sdk/sdk_smoke.c)
  set_property(TARGET sdk-${linkage}-smoke PROPERTY MSVC_RUNTIME_LIBRARY "MultiThreadedDLL")
  target_compile_features(sdk-${linkage}-smoke PRIVATE c_std_11)
  target_compile_options(sdk-${linkage}-smoke PRIVATE /W4 /WX /utf-8)
  target_link_options(sdk-${linkage}-smoke PRIVATE /WX)
  if(linkage STREQUAL "dynamic")
    target_link_libraries(sdk-${linkage}-smoke PRIVATE QPeriaptABI2::qperiapt)
    add_custom_command(TARGET sdk-${linkage}-smoke POST_BUILD
      COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "$<TARGET_FILE:QPeriaptABI2::qperiapt>" "$<TARGET_FILE_DIR:sdk-${linkage}-smoke>")
  else()
    target_link_libraries(sdk-${linkage}-smoke PRIVATE QPeriaptABI2::qperiapt_static)
  endif()
  add_test(NAME sdk-${linkage}-smoke COMMAND sdk-${linkage}-smoke)
endforeach()
'@
        if ($Mode -eq "Build") {
            # Historical packages lack this property. Check new imports only.
            $cmakeLists += @'

# U+4E2D U+6587, encoded as UTF-8 with a source BOM and as raw GBK.
string(ASCII 239 187 191 bom)
string(ASCII 228 184 173 230 150 135 utf8)
string(ASCII 214 208 206 196 gbk)
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/default.c" "${bom}const char text[] = \"${utf8}\";\n"
  "typedef char check_utf8[(sizeof(text) == 7) ? 1 : -1];\n")
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/manual.c" "const char text[] = \"${gbk}\";\n"
  "typedef char check_gbk[(sizeof(text) == 5) ? 1 : -1];\n")
set_property(SOURCE "${CMAKE_CURRENT_BINARY_DIR}/manual.c" APPEND PROPERTY COMPILE_OPTIONS
  /source-charset:.936 /execution-charset:.936)
file(WRITE "${CMAKE_CURRENT_BINARY_DIR}/bridge.c" [=[
#include <q_periapt.h>
int check_abi(void) { return q_periapt_abi_version() == 2; }
]=])
set_property(SOURCE "${CMAKE_CURRENT_BINARY_DIR}/bridge.c" APPEND PROPERTY COMPILE_OPTIONS /utf-8)
foreach(lib IN ITEMS qperiapt qperiapt_static)
  foreach(mode IN ITEMS default manual)
    set(probe "${lib}-${mode}-encoding")
    add_library(${probe} OBJECT "${CMAKE_CURRENT_BINARY_DIR}/${mode}.c")
    target_compile_features(${probe} PRIVATE c_std_11)
    target_compile_options(${probe} PRIVATE /W4 /WX)
    target_link_libraries(${probe} PRIVATE QPeriaptABI2::${lib})
    if(mode STREQUAL "manual")
      set_property(TARGET ${probe} PROPERTY QPERIAPT_ABI2_MANUAL_MSVC_CHARSET ON)
      target_sources(${probe} PRIVATE "${CMAKE_CURRENT_BINARY_DIR}/bridge.c")
    endif()
  endforeach()
endforeach()
'@
        }
    }
    Write-Utf8File -Path (Join-Path $cmakeSource "CMakeLists.txt") -Content $cmakeLists
    Invoke-Checked -FilePath "cmake.exe" -Arguments @(
        "-S", $cmakeSource, "-B", $cmakeBuild, "-A", "x64",
        "-DCMAKE_PREFIX_PATH=$Extracted",
        "-DQPeriaptABI2_DIR=$Extracted/lib/cmake/QPeriaptABI2",
        "-DCMAKE_FIND_PACKAGE_PREFER_CONFIG=ON",
        "-DCMAKE_FIND_USE_PACKAGE_REGISTRY=OFF",
        "-DCMAKE_FIND_USE_SYSTEM_PACKAGE_REGISTRY=OFF"
    )
    Invoke-Checked -FilePath "cmake.exe" -Arguments @("--build", $cmakeBuild, "--config", "Release")
    Invoke-Checked -FilePath "ctest.exe" -Arguments @("--test-dir", $cmakeBuild, "-C", "Release", "--output-on-failure")
    if ($Profile -eq "sdk-021") {
        $testList = (Get-TrimmedOutput -FilePath "ctest.exe" -Arguments @("--test-dir", $cmakeBuild, "-C", "Release", "--show-only=json-v1")) | ConvertFrom-Json
        $testNames = @($testList.tests | ForEach-Object { $_.name } | Sort-Object)
        if (($testNames -join ",") -cne "dynamic-smoke,sdk-dynamic-smoke,sdk-static-smoke,static-smoke") {
            throw "Windows SDK CMake consumer test inventory differs"
        }
    }

    $negativeSource = Join-Path $VerifyRoot "cmake-negative-source"
    $negativeBuild = Join-Path $VerifyRoot "cmake-negative-build"
    New-Item -ItemType Directory -Path $negativeSource -Force | Out-Null
    Write-Utf8File -Path (Join-Path $negativeSource "CMakeLists.txt") -Content @'
cmake_minimum_required(VERSION 3.20)
project(QPeriaptWindowsNegative NONE)
find_package(QPeriaptABI2 2.0.1 EXACT CONFIG QUIET PATHS "${QPERIAPT_PREFIX}" NO_DEFAULT_PATH)
if(QPeriaptABI2_FOUND)
  message(FATAL_ERROR "wrong ABI compatibility version unexpectedly resolved")
endif()
'@
    Invoke-Checked -FilePath "cmake.exe" -Arguments @(
        "-S", $negativeSource, "-B", $negativeBuild,
        "-DQPERIAPT_PREFIX=$Extracted",
        "-DCMAKE_FIND_USE_PACKAGE_REGISTRY=OFF",
        "-DCMAKE_FIND_USE_SYSTEM_PACKAGE_REGISTRY=OFF"
    )
    if ($Profile -eq "sdk-021") {
        $originalDll = (Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash
        foreach ($consumerDll in @(
            (Join-Path $ConsumerRoot "q_periapt_ffi_abi2.dll"),
            (Join-Path $cmakeBuild "Release/q_periapt_ffi_abi2.dll")
        )) {
            if ((Get-FileHash -LiteralPath $consumerDll -Algorithm SHA256).Hash -cne $originalDll) {
                throw "Windows SDK consumer selected different DLL bytes"
            }
        }
        Invoke-PythonChecked -Arguments ([string[]] $manifestVerificationArguments) -RedactArguments
    }
}

function Verify-WindowsArchive {
    param(
        [Parameter(Mandatory)] [string] $ArchivePath,
        [Parameter(Mandatory)] [string] $ExpectedArchiveSha256,
        [Parameter(Mandatory)] [string] $Cl,
        [Parameter(Mandatory)] [string] $LlvmNm,
        [Parameter(Mandatory)] [string] $Dumpbin,
        [Parameter(Mandatory)] [string[]] $NativeStaticLibraries,
        [Parameter(Mandatory)] [string[]] $ProducerRoots,
        [Parameter(Mandatory)] [string] $TrustedGitCommit,
        [Parameter(Mandatory)] [string] $TrustedGitTree
    )

    if (-not (Test-Path -LiteralPath $ArchivePath -PathType Leaf)) {
        throw "Windows package archive is missing: $ArchivePath"
    }
    if (Test-Path -LiteralPath $VerifyRoot) {
        if ($Profile -eq "sdk-021") { throw "SDK consumer directory already exists; retain the previous attempt" }
        Remove-Item -LiteralPath $VerifyRoot -Recurse -Force
    }
    $extracted = Join-Path $VerifyRoot $PackageName
    Invoke-PythonChecked -Arguments @(
        "artifact/deterministic_archive.py", "extract-zip",
        "--archive", $ArchivePath,
        "--destination", $VerifyRoot,
        "--root", $PackageName,
        "--sha256", $ExpectedArchiveSha256
    )
    [void] (Assert-NativePackage `
        -Extracted $extracted `
        -Cl $Cl `
        -LlvmNm $LlvmNm `
        -Dumpbin $Dumpbin `
        -NativeStaticLibraries $NativeStaticLibraries `
        -ProducerRoots $ProducerRoots `
        -TrustedGitCommit $TrustedGitCommit `
        -TrustedGitTree $TrustedGitTree)
    if ((Get-FileHash -LiteralPath $ArchivePath -Algorithm SHA256).Hash.ToLowerInvariant() -cne $ExpectedArchiveSha256) {
        throw "Windows archive changed during consumer execution"
    }
    Write-Host "WINDOWS_C_ABI_PACKAGE_VERIFY_PASS"
}

Assert-TrustedBuildEnvironment
$CargoHome = Resolve-CargoHome
$OriginalCargoHome = $CargoHome
Assert-NoAmbientCargoConfiguration -SourceRoot $Root -CargoHome $CargoHome
if ($Profile -eq "sdk-021" -and $Mode -eq "Build") {
    # Do not inherit ambient Cargo configuration or credentials. Both Rust and
    # C dependency paths receive their own explicit compiler remap below.
    $CargoHome = New-SdkCargoHome
    Write-Host "WINDOWS_SDK_CARGO_HOME=$CargoHome"
}
$MsvcInstallation = Initialize-MsvcEnvironment
Assert-TrustedBuildEnvironment
$MsvcTools = Resolve-TrustedMsvcX64Tools -MsvcInstallation $MsvcInstallation
$Cl = $MsvcTools.Cl
$Dumpbin = $MsvcTools.Dumpbin
$Linker = $MsvcTools.Linker
[void] (Set-TrustedMsvcPath -TrustedBin $MsvcTools.Bin -Linker $Linker)
$RustSysrootText = Get-TrimmedOutput -FilePath "rustc.exe" -Arguments @("+1.98.1", "--print", "sysroot")
if (-not [System.IO.Path]::IsPathFullyQualified($RustSysrootText)) {
    throw "Rust sysroot must be absolute"
}
$RustSysroot = [System.IO.Path]::GetFullPath($RustSysrootText)
if (-not (Test-Path -LiteralPath $RustSysroot -PathType Container)) {
    throw "Rust sysroot must be an existing directory"
}
$RustApplicationDirectory = [System.IO.Path]::GetFullPath(
    (Join-Path $RustSysroot "bin")
)
$SystemDirectory = [System.IO.Path]::GetFullPath(
    [System.Environment]::SystemDirectory
)
$WindowsDirectory = [System.IO.Path]::GetFullPath(
    [System.Environment]::GetFolderPath(
        [System.Environment+SpecialFolder]::Windows
    )
)
$RustHostOutput = Get-TrimmedOutput -FilePath "rustc.exe" -Arguments @("+1.98.1", "-vV")
$RustHostMatch = [regex]::Match($RustHostOutput, '(?m)^host:\s*(?<host>\S+)\s*$')
if (-not $RustHostMatch.Success) {
    throw "cannot determine the Rust host triple"
}
$RustcVersion = Get-TrimmedOutput -FilePath "rustc.exe" -Arguments @("+1.98.1", "--version")
if ($RustcVersion -cne "rustc 1.98.1 (48a229cea 2026-09-01)") {
    throw "Windows release package requires rustc 1.98.1: $RustcVersion"
}
$CargoVersion = Get-TrimmedOutput -FilePath "cargo.exe" -Arguments @("+1.98.1", "--version")
if ($CargoVersion -cne "cargo 1.98.1 (797e8a9bc 2026-08-05)") {
    throw "Windows release package requires cargo 1.98.1: $CargoVersion"
}
$RustLlvmTools = Resolve-TrustedRustLlvmTools `
    -RustSysroot $RustSysroot `
    -RustHost $RustHostMatch.Groups['host'].Value
$LlvmAr = $RustLlvmTools.Ar
$LlvmNm = $RustLlvmTools.Nm
if ($Profile -eq "sdk-021" -and $Mode -eq "Build") {
    $LlvmStrip = Resolve-TrustedToolchainFile `
        -Path (Join-Path $RustLlvmTools.Bin "llvm-strip.exe") `
        -TrustedRoot $RustLlvmTools.Bin -ExpectedName "llvm-strip.exe"
}
$ProducerRoots = Get-ReleaseProducerRoots `
    -SourceRoot $Root `
    -CargoHome $CargoHome `
    -RustSysroot $RustSysroot `
    -MsvcInstallation $MsvcInstallation
if ($Profile -eq "sdk-021") {
    # aws-lc-sys 0.45 converts its manifest/output paths with GetShortPathNameW.
    # Map and scan both spellings; never assume the compiler sees Cargo's long
    # path. Keep the original cache in the scan to diagnose unexpected reuse.
    $SdkShortSourceRoot = Get-WindowsShortPath -Path $Root
    $SdkShortCargoHome = Get-WindowsShortPath -Path $CargoHome
    $SdkShortOriginalCargoHome = Get-WindowsShortPath -Path $OriginalCargoHome
    $sdkProducerRoots = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($path in @($ProducerRoots) + @(
        $SdkShortSourceRoot, $SdkShortCargoHome, $OriginalCargoHome, $SdkShortOriginalCargoHome
    )) { [void] $sdkProducerRoots.Add($path.Replace('/', '\').TrimEnd([char[]] @('\', '/'))) }
    $ProducerRoots = [string[]] @($sdkProducerRoots | Sort-Object -CaseSensitive)
}

if ($Mode -eq "VerifyArchive") {
    if (-not $Archive) {
        throw "-Archive is required in VerifyArchive mode"
    }
    foreach ($expected in @(
        $ExpectedSha256,
        $ExpectedManifestSha256,
        $ExpectedContractSha256
    )) {
        if ($expected -cnotmatch '^[0-9a-f]{64}$') {
            throw "VerifyArchive requires each expected SHA-256 as 64 lowercase hexadecimal characters"
        }
    }
    foreach ($expected in @($ExpectedGitCommit, $ExpectedGitTree)) {
        if ($expected -cnotmatch '^[0-9a-f]{40,64}$') {
            throw "VerifyArchive requires trusted lowercase hexadecimal Git commit and tree identities"
        }
    }
    $manifestScratch = if ($Profile -eq "sdk-021") { "$VerifyRoot-input" } else { Join-Path $OutRoot "verify-input" }
    if (Test-Path -LiteralPath $manifestScratch) {
        if ($Profile -eq "sdk-021") { throw "SDK verification input directory already exists" }
        Remove-Item -LiteralPath $manifestScratch -Recurse -Force
    }
    New-Item -ItemType Directory -Path $OutRoot -Force | Out-Null
    $scratchExtract = Join-Path $manifestScratch $PackageName
    Invoke-PythonChecked -Arguments @(
        "artifact/deterministic_archive.py", "extract-zip",
        "--archive", ([System.IO.Path]::GetFullPath($Archive)),
        "--destination", $manifestScratch,
        "--root", $PackageName,
        "--sha256", $ExpectedSha256
    )
    $actualManifestSha256 = (Get-FileHash -LiteralPath (Join-Path $scratchExtract "MANIFEST.json") -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualManifestSha256 -cne $ExpectedManifestSha256) {
        throw "extracted Windows MANIFEST.json SHA-256 differs from the trusted distribution manifest"
    }
    $actualContractSha256 = (Get-FileHash -LiteralPath (Join-Path $scratchExtract $EmbeddedContract) -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actualContractSha256 -cne $ExpectedContractSha256) {
        throw "extracted Windows ABI contract SHA-256 differs from the trusted distribution manifest"
    }
    $config = Get-Content -LiteralPath (Join-Path $scratchExtract "lib/cmake/QPeriaptABI2/QPeriaptABI2Config.cmake") -Raw
    $nativeMatch = [regex]::Match($config, '(?m)^set\(_QPERIAPT_ABI2_STATIC_NATIVE_LIBS(?<values>[^\r\n]*)\)\s*$')
    if (-not $nativeMatch.Success) {
        throw "cannot recover static native libraries from the extracted CMake config"
    }
    $nativeLibraries = @([regex]::Matches($nativeMatch.Groups["values"].Value, '"(?<name>[A-Za-z0-9_.-]+\.lib)"') | ForEach-Object { $_.Groups["name"].Value })
    if ($nativeLibraries.Count -eq 0) {
        throw "extracted CMake config contains no native static libraries"
    }
    if ($Profile -eq "legacy") { Remove-Item -LiteralPath $manifestScratch -Recurse -Force }
    Verify-WindowsArchive `
        -ArchivePath ([System.IO.Path]::GetFullPath($Archive)) `
        -ExpectedArchiveSha256 $ExpectedSha256 `
        -Cl $Cl `
        -LlvmNm $LlvmNm `
        -Dumpbin $Dumpbin `
        -NativeStaticLibraries $nativeLibraries `
        -ProducerRoots $ProducerRoots `
        -TrustedGitCommit $ExpectedGitCommit `
        -TrustedGitTree $ExpectedGitTree
    exit 0
}

$EncodedReleaseRustFlags = New-EncodedReleaseRustFlags `
    -SourceRoot $Root `
    -CargoHome $CargoHome `
    -RustSysroot $RustSysroot

if ($Archive) {
    throw "-Archive is only valid in VerifyArchive mode"
}
if (
    $ExpectedSha256 -or
    $ExpectedManifestSha256 -or
    $ExpectedContractSha256 -or
    $ExpectedGitCommit -or
    $ExpectedGitTree
) {
    throw "expected digest parameters are only valid in VerifyArchive mode"
}

$gitStatus = Get-TrimmedOutput -FilePath "git.exe" -Arguments @(
    "status", "--porcelain=v1", "--untracked-files=all"
)
if ($gitStatus) {
    throw "Windows release packaging requires a clean worktree"
}
$GitCommit = Get-TrimmedOutput -FilePath "git.exe" -Arguments @("rev-parse", "--verify", "HEAD^{commit}")
if ($GitCommit -notmatch '^[0-9a-f]{40}$') {
    throw "Windows package source commit is malformed: $GitCommit"
}
if ($env:QPERIAPT_EXPECTED_GIT_COMMIT -and $GitCommit -ne $env:QPERIAPT_EXPECTED_GIT_COMMIT) {
    throw "Windows package source commit differs from QPERIAPT_EXPECTED_GIT_COMMIT"
}
$GitTree = Get-TrimmedOutput -FilePath "git.exe" -Arguments @("rev-parse", "--verify", "HEAD^{tree}")
if ($GitTree -notmatch '^[0-9a-f]{40,64}$') {
    throw "Windows package source tree is malformed: $GitTree"
}
Assert-SourceSnapshot -ExpectedCommit $GitCommit -ExpectedTree $GitTree
$SourceDateEpochText = Get-TrimmedOutput -FilePath "git.exe" -Arguments @("show", "-s", "--format=%ct", "HEAD")
if ($SourceDateEpochText -notmatch '^(0|[1-9][0-9]*)$') {
    throw "source commit timestamp is malformed: $SourceDateEpochText"
}
$SourceDateEpoch = [int64] $SourceDateEpochText
$metadata = (Get-TrimmedOutput -FilePath "cargo.exe" -Arguments @("+1.98.1", "metadata", "--locked", "--format-version", "1", "--no-deps")) | ConvertFrom-Json
$ffiPackage = @($metadata.packages | Where-Object { $_.name -eq "q-periapt-ffi" })
if ($ffiPackage.Count -ne 1 -or $ffiPackage[0].version -ne $Version) {
    throw "q-periapt-ffi package version must be $Version"
}

$targetRoot = [System.IO.Path]::GetFullPath((Join-Path $Root "target")) + [System.IO.Path]::DirectorySeparatorChar
foreach ($path in @($OutRoot, $DynamicTarget, $StaticTarget)) {
    $full = [System.IO.Path]::GetFullPath($path)
    if (-not $full.StartsWith($targetRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "refusing to mutate a path outside target: $full"
    }
    if (Test-Path -LiteralPath $full) {
        if ($Profile -eq "legacy") {
            Remove-Item -LiteralPath $full -Recurse -Force
        } elseif ($full -cne $OutRoot) {
            throw "SDK native build directory already exists; retain the previous attempt"
        }
    }
}
New-Item -ItemType Directory -Path $PackageRoot -Force | Out-Null

$generatedHeader = Join-Path $OutRoot "q_periapt.generated.h"
Invoke-Checked -FilePath "cbindgen.exe" -Arguments @(
    "--config", "crates/q-periapt-ffi/cbindgen.toml",
    "--crate", "q-periapt-ffi",
    "--output", $generatedHeader
)
if (
    (Get-FileHash -LiteralPath $generatedHeader -Algorithm SHA256).Hash -ne
    (Get-FileHash -LiteralPath $Header -Algorithm SHA256).Hash
) {
    throw "generated C header differs from the checked-in ABI2 header"
}
Assert-SourceSnapshot -ExpectedCommit $GitCommit -ExpectedTree $GitTree

$savedCargoTarget = $env:CARGO_TARGET_DIR
$savedCargoHome = [System.Environment]::GetEnvironmentVariable("CARGO_HOME", "Process")
$savedRustFlags = [System.Environment]::GetEnvironmentVariable("RUSTFLAGS", "Process")
$savedCargoEncodedRustFlags = [System.Environment]::GetEnvironmentVariable(
    "CARGO_ENCODED_RUSTFLAGS",
    "Process"
)
$savedCargoIncremental = $env:CARGO_INCREMENTAL
$savedCc = $env:CC
$savedCFlags = $env:CFLAGS
$savedAr = $env:AR
$savedCargoTermColor = $env:CARGO_TERM_COLOR
$savedShellEscapedCFlags = $env:CC_SHELL_ESCAPED_FLAGS
$savedCargoNetOffline = $env:CARGO_NET_OFFLINE
$targetCompilerEnvironment = @{
    "AR_x86_64-pc-windows-msvc" = $LlvmAr
    "AR_x86_64_pc_windows_msvc" = $LlvmAr
    "CC_x86_64-pc-windows-msvc" = $Cl
    "CC_x86_64_pc_windows_msvc" = $Cl
}
if ($Profile -eq "sdk-021") {
    $sdkCompilerArguments = [string[]] @(
        "/experimental:deterministic", "/WX",
        "/pathmap:$Root=qperiapt-source", "/pathmap:$CargoHome=qperiapt-cargo-home"
    )
    if ($SdkShortSourceRoot -cne $Root) { $sdkCompilerArguments += "/pathmap:$SdkShortSourceRoot=qperiapt-source" }
    if ($SdkShortCargoHome -cne $CargoHome) { $sdkCompilerArguments += "/pathmap:$SdkShortCargoHome=qperiapt-cargo-home" }
    $sdkCompilerFlags = ($sdkCompilerArguments | ForEach-Object { '"' + $_ + '"' }) -join ' '
    # AWS-LC is a private static dependency of this DLL. Its bundled jitter
    # header declares dllexport even for static builds. Remove only that
    # storage-class modifier in AWS-LC's x64 MSVC compilation; dllimport,
    # alignment, noinline and every entropy/crypto operation stay intact.
    # Rust's 51 public exports are unaffected. The final export gate is exact.
    $targetCompilerEnvironment["AWS_LC_SYS_STATIC_x86_64_pc_windows_msvc"] = "1"
    $targetCompilerEnvironment["AWS_LC_SYS_USE_SYSTEM_x86_64_pc_windows_msvc"] = "0"
    $targetCompilerEnvironment["AWS_LC_SYS_CFLAGS_x86_64_pc_windows_msvc"] = $sdkCompilerFlags + ' /Ddllexport='
}
$savedTargetCompilerEnvironment = @{}
foreach ($name in $targetCompilerEnvironment.Keys) {
    $savedTargetCompilerEnvironment[$name] =
        [System.Environment]::GetEnvironmentVariable($name, "Process")
}
try {
    [System.Environment]::SetEnvironmentVariable(
        "CARGO_HOME",
        $CargoHome,
        "Process"
    )
    [System.Environment]::SetEnvironmentVariable("RUSTFLAGS", $null, "Process")
    [System.Environment]::SetEnvironmentVariable(
        "CARGO_ENCODED_RUSTFLAGS",
        $EncodedReleaseRustFlags,
        "Process"
    )
    $env:CARGO_INCREMENTAL = "0"
    $env:CARGO_TERM_COLOR = "never"
    $env:CC = $Cl
    $env:CFLAGS = "/experimental:deterministic /pathmap:$Root=qperiapt-source"
    if ($Profile -eq "sdk-021") {
        $env:CC_SHELL_ESCAPED_FLAGS = "1"
        $env:CFLAGS = $sdkCompilerFlags
        Assert-SdkCPathRemapping -Compiler $Cl -Flags $sdkCompilerArguments `
            -OutputDirectory $OutRoot -CargoDirectory $CargoHome
        Invoke-Checked -FilePath "cargo.exe" -Arguments @("+1.98.1", "fetch", "--locked")
        $env:CARGO_NET_OFFLINE = "true"
    }
    $env:AR = $LlvmAr
    foreach ($name in $targetCompilerEnvironment.Keys) {
        [System.Environment]::SetEnvironmentVariable(
            $name,
            $targetCompilerEnvironment[$name],
            "Process"
        )
    }
    $env:CARGO_TARGET_DIR = $DynamicTarget
    $linkArgumentsLog = Join-Path $OutRoot "dynamic-link-arguments.txt"
    $linkerFingerprintBefore = Get-TrustedMsvcLinkerFingerprint `
        -MsvcInstallation $MsvcInstallation `
        -ExpectedBin $MsvcTools.Bin `
        -ExpectedLinker $Linker `
        -RustToolsSearchDirectory $RustLlvmTools.Bin `
        -RustApplicationDirectory $RustApplicationDirectory `
        -SystemDirectory $SystemDirectory `
        -WindowsDirectory $WindowsDirectory `
        -NormalizePath
    Invoke-Checked -FilePath "cargo.exe" -Arguments @(
        "+1.98.1", "rustc", "-p", "q-periapt-ffi", "--release", "--locked", "--crate-type", "cdylib", "--",
        "-Clinker=link.exe", "--print", "link-args=$linkArgumentsLog", "-Cstrip=debuginfo",
        "-Clink-arg=/WX", "-Clink-arg=/DEBUG:NONE",
        "-Clink-arg=/Brepro", "-Clink-arg=/NOCOFFGRPINFO",
        "-Clink-arg=/OPT:REF,NOICF",
        "-Dlinker-messages"
    )
    $linkerFingerprintAfter = Get-TrustedMsvcLinkerFingerprint `
        -MsvcInstallation $MsvcInstallation `
        -ExpectedBin $MsvcTools.Bin `
        -ExpectedLinker $Linker `
        -RustToolsSearchDirectory $RustLlvmTools.Bin `
        -RustApplicationDirectory $RustApplicationDirectory `
        -SystemDirectory $SystemDirectory `
        -WindowsDirectory $WindowsDirectory
    Assert-MsvcLinkerFingerprintUnchanged `
        -Before $linkerFingerprintBefore `
        -After $linkerFingerprintAfter
    Invoke-PythonChecked -Arguments @(
        "artifact/windows_package.py", "verify-linker-invocation",
        "--link-arguments", $linkArgumentsLog,
        "--expected-linker", $Linker
    )
    $env:CARGO_TARGET_DIR = $StaticTarget
    $staticBuild = Invoke-Captured -FilePath "cargo.exe" -Arguments @(
        "+1.98.1", "rustc", "-p", "q-periapt-ffi", "--release", "--locked", "--crate-type", "staticlib", "--",
        "--print", "native-static-libs", "-Cstrip=debuginfo"
    ) -Echo
    $nativeStaticLibrariesLog = Join-Path $OutRoot "native-static-libraries.txt"
    Write-Utf8File `
        -Path $nativeStaticLibrariesLog `
        -Content ($staticBuild.Stdout + "`n" + $staticBuild.Stderr)
    $nativeLibrariesJson = Get-TrimmedOutput -FilePath $Python -Arguments @(
        "-I", "-S", "-B", "-W", "error", "artifact/python_bootstrap.py",
        "artifact/windows_package.py", "parse-native-static-libraries",
        "--profile", $Profile,
        "--compiler-output", $nativeStaticLibrariesLog
    )
    $decodedNativeStaticLibraries = ConvertFrom-Json `
        -InputObject $nativeLibrariesJson `
        -NoEnumerate
    if ($decodedNativeStaticLibraries -isnot [System.Array]) {
        throw "Python verifier must emit a JSON array of native static libraries"
    }
    $expectedNativeStaticLibraries = [string[]] @(
        "kernel32.lib",
        "ntdll.lib",
        "userenv.lib",
        "ws2_32.lib",
        "dbghelp.lib",
        "msvcrt.lib"
    )
    if ($Profile -eq "sdk-021") {
        $expectedNativeStaticLibraries = [string[]] @(
            "bcrypt.lib", "advapi32.lib"
        ) + $expectedNativeStaticLibraries
    }
    if ($decodedNativeStaticLibraries.Count -ne $expectedNativeStaticLibraries.Count) {
        throw "Python verifier emitted an unexpected native static library count"
    }
    for ($index = 0; $index -lt $expectedNativeStaticLibraries.Count; $index++) {
        $library = $decodedNativeStaticLibraries[$index]
        if ($library -isnot [string]) {
            throw "Python verifier emitted a non-string native static library"
        }
        if (-not [string]::Equals(
            $library,
            $expectedNativeStaticLibraries[$index],
            [System.StringComparison]::Ordinal
        )) {
            throw "Python verifier emitted an unexpected native static library"
        }
    }
    $NativeStaticLibraries = [string[]] $decodedNativeStaticLibraries
}
finally {
    $env:CARGO_TARGET_DIR = $savedCargoTarget
    [System.Environment]::SetEnvironmentVariable(
        "CARGO_HOME",
        $savedCargoHome,
        "Process"
    )
    [System.Environment]::SetEnvironmentVariable(
        "RUSTFLAGS",
        $savedRustFlags,
        "Process"
    )
    [System.Environment]::SetEnvironmentVariable(
        "CARGO_ENCODED_RUSTFLAGS",
        $savedCargoEncodedRustFlags,
        "Process"
    )
    $env:CARGO_INCREMENTAL = $savedCargoIncremental
    $env:CC = $savedCc
    $env:CFLAGS = $savedCFlags
    $env:CC_SHELL_ESCAPED_FLAGS = $savedShellEscapedCFlags
    $env:AR = $savedAr
    $env:CARGO_TERM_COLOR = $savedCargoTermColor
    $env:CARGO_NET_OFFLINE = $savedCargoNetOffline
    foreach ($name in $savedTargetCompilerEnvironment.Keys) {
        [System.Environment]::SetEnvironmentVariable(
            $name,
            $savedTargetCompilerEnvironment[$name],
            "Process"
        )
    }
}
Assert-SourceSnapshot -ExpectedCommit $GitCommit -ExpectedTree $GitTree

$dynamicDll = Join-Path $DynamicTarget "release/q_periapt_ffi_abi2.dll"
$dynamicImport = Join-Path $DynamicTarget "release/q_periapt_ffi_abi2.dll.lib"
$staticLibrary = Join-Path $StaticTarget "release/q_periapt_ffi_abi2.lib"
foreach ($path in @($dynamicDll, $dynamicImport, $staticLibrary)) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "expected Rust Windows build output is missing: $path"
    }
}
if ($Profile -eq "sdk-021") {
    $distributionStaticLibrary = Join-Path $OutRoot "q_periapt_ffi_abi2_static.lib"
    New-SdkStaticDistributionLibrary -Source $staticLibrary -Destination $distributionStaticLibrary `
        -Strip $LlvmStrip -Ar $LlvmAr -Nm $LlvmNm
    $staticLibrary = $distributionStaticLibrary
}
$compilerRootScanArguments = [System.Collections.Generic.List[string]]::new()
if ($Profile -eq "sdk-021") {
    foreach ($known in @(
        @{ Kind = "source"; Value = $Root }, @{ Kind = "cargo"; Value = $CargoHome },
        @{ Kind = "rust-sysroot"; Value = $RustSysroot },
        @{ Kind = "source-short"; Value = $SdkShortSourceRoot },
        @{ Kind = "cargo-short"; Value = $SdkShortCargoHome },
        @{ Kind = "original-cargo"; Value = $OriginalCargoHome },
        @{ Kind = "original-cargo-short"; Value = $SdkShortOriginalCargoHome }
    )) {
        $knownPath = $known.Value.Replace('/', '\').TrimEnd([char[]] @('\', '/'))
        $indices = @(for ($index = 0; $index -lt $ProducerRoots.Count; $index++) {
            if ([string]::Equals($ProducerRoots[$index], $knownPath, [System.StringComparison]::OrdinalIgnoreCase)) { $index }
        })
        if ($indices.Count -ne 1) { throw "producer scan root index is missing or ambiguous" }
        Write-Host "WINDOWS_RELEASE_ROOT_INDEX kind=$($known.Kind) index=$($indices[0])"
    }
}
[void] $compilerRootScanArguments.Add("artifact/release_binary_scan.py")
[void] $compilerRootScanArguments.Add("--redact-paths")
foreach ($path in @($dynamicDll, $dynamicImport, $staticLibrary)) {
    [void] $compilerRootScanArguments.Add($path)
}
foreach ($path in $ProducerRoots) {
    [void] $compilerRootScanArguments.Add("--forbid-windows-path")
    [void] $compilerRootScanArguments.Add($path)
}
Invoke-PythonChecked `
    -Arguments ([string[]] $compilerRootScanArguments) `
    -RedactArguments -PublicOutput
Write-Host "WINDOWS_RELEASE_PRODUCER_ROOT_SCAN_PASS"
$unexpectedPdbs = @(
    Get-ChildItem `
        -LiteralPath (Join-Path $DynamicTarget "release") `
        -Filter "q_periapt_ffi_abi2*.pdb" `
        -File `
        -Recurse `
        -Force `
        -ErrorAction Stop
)
if ($unexpectedPdbs.Count -ne 0) {
    throw "Windows release DLL build unexpectedly generated a q_periapt_ffi_abi2 PDB"
}

$directories = @(
    "bin", "include/qperiapt/abi2", "lib", "lib/cmake/QPeriaptABI2",
    "share/q-periapt/abi", "share/q-periapt/bom", "LICENSES",
    "THIRD_PARTY/mlkem-native"
)
foreach ($relative in $directories) {
    New-Item -ItemType Directory -Path (Join-Path $PackageRoot $relative) -Force | Out-Null
}
Copy-Item -LiteralPath $dynamicDll -Destination (Join-Path $PackageRoot "bin/q_periapt_ffi_abi2.dll")
Copy-Item -LiteralPath $dynamicImport -Destination (Join-Path $PackageRoot "lib/q_periapt_ffi_abi2.lib")
Copy-Item -LiteralPath $staticLibrary -Destination (Join-Path $PackageRoot "lib/q_periapt_ffi_abi2_static.lib")
Copy-Item -LiteralPath $Header -Destination (Join-Path $PackageRoot "include/qperiapt/abi2/q_periapt.h")
Copy-Item -LiteralPath $Fixture -Destination (Join-Path $PackageRoot "include/qperiapt/abi2/signed_policy_fixture.h")
Copy-Item -LiteralPath $Contract -Destination (Join-Path $PackageRoot $EmbeddedContract)
Copy-Item -LiteralPath $Smoke -Destination (Join-Path $PackageRoot "share/q-periapt/smoke.c")
Copy-Item -LiteralPath (Join-Path $Root "LICENSE") -Destination (Join-Path $PackageRoot "LICENSE")
Copy-Item -LiteralPath (Join-Path $Root "LICENSES/Apache-2.0.txt") -Destination (Join-Path $PackageRoot "LICENSES/Apache-2.0.txt")
Copy-Item -LiteralPath (Join-Path $Root "LICENSES/MIT.txt") -Destination (Join-Path $PackageRoot "LICENSES/MIT.txt")
if ($Profile -eq "sdk-021") {
    New-Item -ItemType Directory -Path (Join-Path $PackageRoot "share/q-periapt/legacy") | Out-Null
    Copy-Item -LiteralPath (Join-Path $Root "bindings/c/sdk_smoke.c") -Destination (Join-Path $PackageRoot "share/q-periapt/sdk_smoke.c")
    Copy-Item -LiteralPath (Join-Path $Root "bindings/c/sdk_policy_update_fixture.h") -Destination (Join-Path $PackageRoot "include/qperiapt/abi2/sdk_policy_update_fixture.h")
    Copy-Item -LiteralPath (Join-Path $Root "crates/q-periapt-ffi/abi/v0.1.5/q_periapt.h") -Destination (Join-Path $PackageRoot "share/q-periapt/legacy/q_periapt.h")
    $rustNotice = Join-Path $Root "LICENSES/Rust-1.98.1-library.html"
    if ((Get-FileHash -LiteralPath $rustNotice -Algorithm SHA256).Hash -cne
        (Get-FileHash -LiteralPath (Join-Path $RustSysroot "share/doc/rust/COPYRIGHT-library.html") -Algorithm SHA256).Hash) {
        throw "Windows Rust standard-library notice differs from the exact build toolchain"
    }
    Copy-Item -LiteralPath $rustNotice -Destination (Join-Path $PackageRoot "LICENSES/Rust-1.98.1-library.html")
}
foreach ($name in @("INVENTORY.sha256", "LICENSE-INVENTORY.md", "LICENSE.mlkem-native", "PROVENANCE.md")) {
    Copy-Item -LiteralPath (Join-Path $Root "crates/q-periapt-mlkem-native-sys/vendor/$name") -Destination (Join-Path $PackageRoot "THIRD_PARTY/mlkem-native/$name")
}
$savedBomRustFlags = $env:RUSTFLAGS
$savedBomCargoIncremental = $env:CARGO_INCREMENTAL
$savedBomCargoHome = $env:CARGO_HOME
$savedBomCargoNetOffline = $env:CARGO_NET_OFFLINE
try {
    $env:RUSTFLAGS = "-D warnings"
    $env:CARGO_INCREMENTAL = "0"
    if ($Profile -eq "sdk-021") {
        $env:CARGO_HOME = $CargoHome
        $env:CARGO_NET_OFFLINE = "true"
    }
    $cbomArguments = @("+1.98.1", "run", "--locked", "--quiet", "-p", "q-periapt-cli", "--bin", "qperiapt")
    if ($Profile -eq "sdk-021") { $cbomArguments += @("--features", "sdk-cbom") }
    $cbomArguments += @("--", "cbom", "--out", (Join-Path $PackageRoot "share/q-periapt/bom/cbom.cdx.json"))
    if ($Profile -eq "sdk-021") { $cbomArguments += @("--native-sdk") }
    Invoke-Checked -FilePath "cargo.exe" -Arguments $cbomArguments
    Invoke-Checked -FilePath "cargo.exe" -Arguments @(
        "+1.98.1", "run", "--locked", "--quiet", "-p", "q-periapt-cli", "--bin", "qperiapt", "--",
        "sbom", "--subject", "q-periapt-hybrid-suite", "--lock", "Cargo.lock", "--out", (Join-Path $PackageRoot "share/q-periapt/bom/sbom.cdx.json")
    )
    Invoke-PythonChecked -Arguments @(
        "artifact/third_party_licenses.py", "create",
        "--root", $Root,
        "--package-root", $PackageRoot,
        "--target", $Target
    )
}
finally {
    $env:RUSTFLAGS = $savedBomRustFlags
    $env:CARGO_INCREMENTAL = $savedBomCargoIncremental
    $env:CARGO_HOME = $savedBomCargoHome
    $env:CARGO_NET_OFFLINE = $savedBomCargoNetOffline
}

$nativeCmake = ($NativeStaticLibraries | ForEach-Object { '"' + $_ + '"' }) -join " "
$configTemplate = @'
include_guard(GLOBAL)
if(NOT DEFINED QPeriaptABI2_FIND_VERSION OR
   NOT QPeriaptABI2_FIND_VERSION VERSION_EQUAL "2.0.0" OR
   NOT QPeriaptABI2_FIND_VERSION_EXACT)
  message(FATAL_ERROR "QPeriaptABI2 must be requested as find_package(QPeriaptABI2 2.0.0 EXACT CONFIG REQUIRED)")
endif()
get_filename_component(_QPERIAPT_ABI2_PREFIX "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)
set(QPeriaptABI2_VERSION "2.0.0")
set(QPeriaptABI2_ABI_MAJOR "2")
set(QPeriaptABI2_RELEASE_VERSION "@VERSION@")
set(QPeriaptABI2_STATIC_MSVC_RUNTIME_LIBRARY "MultiThreadedDLL")
set(QPeriaptABI2_INCLUDE_DIR "${_QPERIAPT_ABI2_PREFIX}/include/qperiapt/abi2")
set(QPeriaptABI2_LIBRARY "${_QPERIAPT_ABI2_PREFIX}/bin/q_periapt_ffi_abi2.dll")
set(QPeriaptABI2_IMPORT_LIBRARY "${_QPERIAPT_ABI2_PREFIX}/lib/q_periapt_ffi_abi2.lib")
set(QPeriaptABI2_STATIC_LIBRARY "${_QPERIAPT_ABI2_PREFIX}/lib/q_periapt_ffi_abi2_static.lib")
set(_QPERIAPT_ABI2_STATIC_NATIVE_LIBS @NATIVE_LIBS@)
foreach(_required IN ITEMS
    "${QPeriaptABI2_INCLUDE_DIR}/q_periapt.h"
    "${QPeriaptABI2_LIBRARY}"
    "${QPeriaptABI2_IMPORT_LIBRARY}"
    "${QPeriaptABI2_STATIC_LIBRARY}")
  if(NOT EXISTS "${_required}")
    message(FATAL_ERROR "QPeriapt ABI2 package file is missing: ${_required}")
  endif()
endforeach()
# The unqualified TARGET_PROPERTY is read on the consuming target.
set(_QPERIAPT_ABI2_UTF8 "$<$<AND:$<COMPILE_LANG_AND_ID:C,MSVC>,$<NOT:$<BOOL:$<TARGET_PROPERTY:QPERIAPT_ABI2_MANUAL_MSVC_CHARSET>>>>:/utf-8>")
if(NOT TARGET QPeriaptABI2::qperiapt)
  add_library(QPeriaptABI2::qperiapt SHARED IMPORTED)
  set_target_properties(QPeriaptABI2::qperiapt PROPERTIES
    IMPORTED_LOCATION "${QPeriaptABI2_LIBRARY}"
    IMPORTED_IMPLIB "${QPeriaptABI2_IMPORT_LIBRARY}"
    INTERFACE_COMPILE_OPTIONS "${_QPERIAPT_ABI2_UTF8}"
    INTERFACE_INCLUDE_DIRECTORIES "${QPeriaptABI2_INCLUDE_DIR}")
endif()
if(NOT TARGET QPeriaptABI2::qperiapt_static)
  add_library(QPeriaptABI2::qperiapt_static STATIC IMPORTED)
  set_target_properties(QPeriaptABI2::qperiapt_static PROPERTIES
    IMPORTED_LOCATION "${QPeriaptABI2_STATIC_LIBRARY}"
    INTERFACE_COMPILE_OPTIONS "${_QPERIAPT_ABI2_UTF8}"
    INTERFACE_INCLUDE_DIRECTORIES "${QPeriaptABI2_INCLUDE_DIR}")
  set_property(TARGET QPeriaptABI2::qperiapt_static APPEND PROPERTY
    INTERFACE_LINK_LIBRARIES ${_QPERIAPT_ABI2_STATIC_NATIVE_LIBS})
endif()
unset(_QPERIAPT_ABI2_UTF8)
'@
$config = $configTemplate.Replace("@VERSION@", $Version).Replace("@NATIVE_LIBS@", $nativeCmake)
Write-Utf8File -Path (Join-Path $PackageRoot "lib/cmake/QPeriaptABI2/QPeriaptABI2Config.cmake") -Content $config
Write-Utf8File -Path (Join-Path $PackageRoot "lib/cmake/QPeriaptABI2/QPeriaptABI2ConfigVersion.cmake") -Content @'
set(PACKAGE_VERSION "2.0.0")
if(PACKAGE_FIND_VERSION VERSION_EQUAL PACKAGE_VERSION)
  set(PACKAGE_VERSION_EXACT TRUE)
  set(PACKAGE_VERSION_COMPATIBLE TRUE)
else()
  set(PACKAGE_VERSION_COMPATIBLE FALSE)
  set(PACKAGE_VERSION_UNSUITABLE TRUE)
endif()
'@
$readmeTemplate = @'
# Q-Periapt C ABI 2 — @VERSION@ (x86_64-pc-windows-msvc)

This SDK supports Windows x64 with the MSVC ABI. It includes the
ABI2 DLL, its import library, a separate static library, headers, CMake config,
the frozen ABI contract, SBOM/CBOM, third-party notices, and checksums.

The DLL is explicitly marked **unsigned SDK without Authenticode** because no
trusted Windows Authenticode credential was available. Do not confuse the
GitHub immutable-release/artifact attestations with Authenticode trust.

Use `find_package(QPeriaptABI2 2.0.0 EXACT CONFIG REQUIRED)` and link either
`QPeriaptABI2::qperiapt` or `QPeriaptABI2::qperiapt_static`.

Compile C sources that include the UTF-8 headers with `/utf-8` on MSVC.
Both imports apply it to all MSVC C files in a consuming target, changing
both source and execution character sets. For mixed encodings, set
`QPERIAPT_ABI2_MANUAL_MSVC_CHARSET` to `ON` on that consumer and apply `/utf-8`
only to sources using the headers, or isolate legacy code in an OBJECT library.

The static library is built against the dynamically linked MSVC runtime.
Static consumers must compile with `/MD`, represented by CMake's
`MultiThreadedDLL` value exported as declarative
`QPeriaptABI2_STATIC_MSVC_RUNTIME_LIBRARY` contract metadata. This CRT setting does
not modify a consuming target automatically. Apply that value to its
`MSVC_RUNTIME_LIBRARY` property. Do not mix `/MT`/LIBCMT with this static
library. Metadata strings returned by the ABI are library-owned static storage
and must not be freed; all operation buffers remain caller-owned.
'@
if ($Profile -eq "sdk-021") {
    $readmeTemplate += @'

## Owned SDK 0.2.1

Download the [Windows x64 MSVC archive](https://github.com/billlza/q-periapt/releases/download/abi2-platforms-v0.2.1/q-periapt-c-abi2-0.2.1-x86_64-pc-windows-msvc.zip) and extract it with
`Expand-Archive -Path q-periapt-c-abi2-0.2.1-x86_64-pc-windows-msvc.zip -DestinationPath .`.

The SDK uses ABI 2 with the exact 51-export SDK surface,
including the original nine declarations. sdk_smoke.c exercises verified
runtime owners, platform randomness, expert transfer, purpose derivation,
revocation and failure handling. The supplied policies are public test data;
applications must pin their own trust roots and persist policy state.

Windows persistent-store entry points explicitly return
Q_PERIAPT_ERR_UNSUPPORTED_PLATFORM; no weaker filesystem fallback is used.
The caller owns transport and durable policy storage. This package includes
the 37-asset native SDK CBOM and notices for the exact Rust 1.98.1 library.
Authenticode trust and release readiness require their respective verification
receipts. See the repository's docs/SDK_WINDOWS_PACKAGE.md for qualification.
'@
}
Write-Utf8File -Path (Join-Path $PackageRoot "README.md") -Content $readmeTemplate.Replace("@VERSION@", $Version)

$packagedDll = Join-Path $PackageRoot "bin/q_periapt_ffi_abi2.dll"
Assert-ImportLibrary `
    -ImportLibrary (Join-Path $PackageRoot "lib/q_periapt_ffi_abi2.lib") `
    -Dumpbin $Dumpbin
Invoke-PythonChecked -Arguments @(
    "artifact/c_abi_contract.py",
    "--contract", (Join-Path $PackageRoot $EmbeddedContract),
    "--header", (Join-Path $PackageRoot "include/qperiapt/abi2/q_periapt.h"),
    "--library", $packagedDll,
    "--static-library", (Join-Path $PackageRoot "lib/q_periapt_ffi_abi2_static.lib"),
    "--llvm-nm", $LlvmNm,
    "--platform", "windows"
)
$clVersionResult = Invoke-Captured -FilePath $Python -Arguments @(
    "-I", "-S", "-B", "-W", "error", "artifact/python_bootstrap.py",
    "artifact/windows_package.py", "inspect-msvc-version",
    "--cl", $Cl,
    "--probe", $MsvcVersionProbe
)
if ($clVersionResult.Stderr.Length -ne 0) {
    throw "MSVC compiler version inspector emitted diagnostics"
}
$clVersion = $clVersionResult.Stdout.Trim()
if ($clVersion -cnotmatch '^MSVC [1-9][0-9]\.[0-9]{2}\.(0|[1-9][0-9]{0,4})\.(0|[1-9][0-9]{0,9})$') {
    throw "MSVC compiler version inspector returned a malformed contract"
}
Assert-SourceSnapshot -ExpectedCommit $GitCommit -ExpectedTree $GitTree
$ManifestRustcVersion = Get-TrimmedOutput -FilePath "rustc.exe" -Arguments @("+1.98.1", "--version")
$ManifestCargoVersion = Get-TrimmedOutput -FilePath "cargo.exe" -Arguments @("+1.98.1", "--version")
if ($ManifestRustcVersion -cne $RustcVersion -or $ManifestCargoVersion -cne $CargoVersion) {
    throw "Windows Rust toolchain changed during release package construction"
}
$manifestArguments = @(
    "artifact/windows_package.py", "create",
    "--profile", $Profile,
    "--package-root", $PackageRoot,
    "--repository-root", $Root,
    "--package-name", $PackageName,
    "--version", $Version,
    "--git-commit", $GitCommit,
    "--git-tree", $GitTree,
    "--source-date-epoch", $SourceDateEpochText,
    "--rustc", $ManifestRustcVersion,
    "--cargo", $ManifestCargoVersion,
    "--cl", $clVersion,
    "--dumpbin", $Dumpbin
)
foreach ($path in $ProducerRoots) {
    $manifestArguments += @(
        "--forbid-windows-path",
        $path
    )
}
Invoke-PythonChecked `
    -Arguments ([string[]] $manifestArguments) `
    -RedactArguments
Write-Host "WINDOWS_PACKAGE_MANIFEST_CREATE_PASS"
Assert-SourceSnapshot -ExpectedCommit $GitCommit -ExpectedTree $GitTree

Invoke-PythonChecked -Arguments @(
    "artifact/deterministic_archive.py", "create-zip",
    "--source", $PackageRoot,
    "--output", $DefaultArchive,
    "--root", $PackageName,
    "--mtime", $SourceDateEpochText
)
$builtArchiveSha256 = (Get-FileHash -LiteralPath $DefaultArchive -Algorithm SHA256).Hash.ToLowerInvariant()
Verify-WindowsArchive `
    -ArchivePath $DefaultArchive `
    -ExpectedArchiveSha256 $builtArchiveSha256 `
    -Cl $Cl `
    -LlvmNm $LlvmNm `
    -Dumpbin $Dumpbin `
    -NativeStaticLibraries $NativeStaticLibraries `
    -ProducerRoots $ProducerRoots `
    -TrustedGitCommit $GitCommit `
    -TrustedGitTree $GitTree
Assert-SourceSnapshot -ExpectedCommit $GitCommit -ExpectedTree $GitTree
Write-Host "WINDOWS_C_ABI_PACKAGE_ARCHIVE=$DefaultArchive"
Write-Host "WINDOWS_C_ABI_PACKAGE_PASS"
