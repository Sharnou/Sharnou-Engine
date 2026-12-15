[CmdletBinding()]
param(
    [string] $GuardPath = (Join-Path $PSScriptRoot '..\..\tools\size_guard.ps1'),
    [string] $ReportPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$guard = [System.IO.Path]::GetFullPath($GuardPath)
if (-not [System.IO.File]::Exists($guard)) {
    throw "Size-guard test target does not exist: $guard"
}

$hostProcess = Get-Process -Id $PID
$hostExecutable = [string]$hostProcess.Path
if ([string]::IsNullOrWhiteSpace($hostExecutable) -or
    -not [System.IO.File]::Exists($hostExecutable)) {
    throw 'Unable to resolve the active PowerShell executable for isolated test execution.'
}

function Quote-ProcessArgument {
    param([string] $Value)
    return '"' + $Value.Replace('"', '\"') + '"'
}

function New-ManifestMember {
    param(
        [string] $Path,
        [long] $Size,
        [string] $Hash
    )
    return [pscustomobject]@{
        path = $Path
        size_bytes = $Size
        sha256 = $Hash
    }
}

function Invoke-GuardProcess {
    param(
        [string] $Manifest,
        [string] $PackageRoot,
        [string] $ReportPath,
        [long] $Limit
    )

    $start = [System.Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $hostExecutable
    $start.Arguments = (
        '-NoLogo -NoProfile -NonInteractive -File {0} -ManifestPath {1} -PackageRoot {2} -LimitBytes {3} -ReportPath {4}' -f
        (Quote-ProcessArgument $guard),
        (Quote-ProcessArgument $Manifest),
        (Quote-ProcessArgument $PackageRoot),
        $Limit,
        (Quote-ProcessArgument $ReportPath)
    )
    $start.WorkingDirectory = $PackageRoot
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true

    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $start
    try {
        if (-not $process.Start()) {
            throw 'Windows did not start the isolated size-guard process.'
        }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(30000)) {
            try { $process.Kill() } catch {}
            $process.WaitForExit()
            throw 'Size-guard child process exceeded the 30-second test timeout.'
        }
        $process.WaitForExit()
        return [pscustomobject]@{
            exit_code = $process.ExitCode
            stdout = $stdoutTask.Result
            stderr = $stderrTask.Result
            report_path = $ReportPath
        }
    } finally {
        $process.Dispose()
    }
}

$caseResults = [System.Collections.Generic.List[object]]::new()
$passed = 0
$failed = 0

function Invoke-SizeGuardCase {
    param(
        [Parameter(Mandatory = $true)][string] $Name,
        [object[]] $Files = @(),
        [object[]] $ManifestMembers = $null,
        [long] $LimitBytes = 10,
        [bool] $ExpectedPass = $false,
        [string] $ManifestOverride = '',
        [switch] $OmitManifest,
        [switch] $ManifestBom,
        [switch] $ManifestInvalidUtf8,
        [switch] $PlaceManifestInsidePackage,
        [switch] $PlaceReportInsidePackage
    )

    $caseRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('sharnou-size-guard-' + [guid]::NewGuid().ToString('N'))
    [System.IO.Directory]::CreateDirectory($caseRoot) | Out-Null
    $packageRoot = Join-Path $caseRoot 'package'
    [System.IO.Directory]::CreateDirectory($packageRoot) | Out-Null
    $manifestPath = Join-Path $caseRoot 'package-manifest.json'
    if ($PlaceManifestInsidePackage) {
        $manifestPath = Join-Path $packageRoot 'package-manifest.json'
    }
    $reportPath = Join-Path $caseRoot 'guard-report.json'
    if ($PlaceReportInsidePackage) {
        $reportPath = Join-Path $packageRoot 'guard-report.json'
    }
    $createdMembers = [System.Collections.Generic.List[object]]::new()

    try {
        foreach ($file in $Files) {
            if ($file.ContainsKey('create') -and $file['create'] -eq $false) { continue }

            $relative = [string]$file.path
            $destination = Join-Path $packageRoot ($relative.Replace('/', [System.IO.Path]::DirectorySeparatorChar))
            $parent = [System.IO.Path]::GetDirectoryName($destination)
            if (-not [string]::IsNullOrWhiteSpace($parent)) {
                [System.IO.Directory]::CreateDirectory($parent) | Out-Null
            }

            $bytes = [System.Text.Encoding]::UTF8.GetBytes([string]$file.content)
            [System.IO.File]::WriteAllBytes($destination, $bytes)
            $actualHash = (Get-FileHash -LiteralPath $destination -Algorithm SHA256).Hash.ToLowerInvariant()
            $actualSize = [long]$bytes.Length
            $memberSize = if ($file.ContainsKey('declared_size')) { [long]$file['declared_size'] } else { $actualSize }
            $memberHash = if ($file.ContainsKey('declared_hash')) { [string]$file['declared_hash'] } else { $actualHash }
            $createdMembers.Add((New-ManifestMember -Path $relative -Size $memberSize -Hash $memberHash))
        }

        if ($null -ne $ManifestMembers) {
            $membersForManifest = @($ManifestMembers)
        } else {
            $membersForManifest = $createdMembers.ToArray()
        }

        if (-not $OmitManifest) {
            if ($ManifestOverride -ne '') {
                $manifestText = $ManifestOverride
            } else {
                $manifestObject = [pscustomobject]@{
                    schema = 'sharnou-runtime-binary-package/1'
                    package_id = 'fixture'
                    members = $membersForManifest
                }
                $manifestText = $manifestObject | ConvertTo-Json -Depth 20
            }

            if ($ManifestInvalidUtf8) {
                [System.IO.File]::WriteAllBytes($manifestPath, [byte[]](0xC3, 0x28))
            } elseif ($ManifestBom) {
                $payload = [System.Text.UTF8Encoding]::new($false).GetBytes($manifestText)
                $withBom = [byte[]](0xEF, 0xBB, 0xBF) + $payload
                [System.IO.File]::WriteAllBytes($manifestPath, $withBom)
            } else {
                [System.IO.File]::WriteAllText(
                    $manifestPath,
                    $manifestText,
                    [System.Text.UTF8Encoding]::new($false)
                )
            }
        }

        $processResult = Invoke-GuardProcess -Manifest $manifestPath -PackageRoot $packageRoot -Limit $LimitBytes -ReportPath $reportPath
        $actualPass = ($processResult.exit_code -eq 0)
        $casePassed = ($actualPass -eq $ExpectedPass)
        if ($casePassed -and $ExpectedPass) {
            if (-not [System.IO.File]::Exists($processResult.report_path)) {
                $casePassed = $false
            } else {
                $reportObject = Get-Content -LiteralPath $processResult.report_path -Raw | ConvertFrom-Json
                if ($reportObject.schema -cne 'sharnou-size-guard-report/1' -or
                    [long]$reportObject.limit_bytes -ne $LimitBytes) {
                    $casePassed = $false
                }
            }
        }

        if ($casePassed) {
            $script:passed++
            Write-Host "PASS: $Name"
        } else {
            $script:failed++
            Write-Host "FAIL: $Name (expected pass=$ExpectedPass; exit=$($processResult.exit_code))"
            if ($processResult.stdout) { Write-Host $processResult.stdout }
            if ($processResult.stderr) { Write-Host $processResult.stderr }
        }

        $caseResults.Add([pscustomobject]@{
            name = $Name
            expected_pass = $ExpectedPass
            actual_pass = $actualPass
            exit_code = $processResult.exit_code
            result = if ($casePassed) { 'PASS' } else { 'FAIL' }
            stdout = $processResult.stdout.Trim()
            stderr = $processResult.stderr.Trim()
        })
    } finally {
        if ([System.IO.Directory]::Exists($caseRoot)) {
            Remove-Item -LiteralPath $caseRoot -Recurse -Force
        }
    }
}

# Positive: verified package below the configured threshold.
Invoke-SizeGuardCase -Name 'valid package below limit' -Files @(
    @{ path = 'SharnouEngine.exe'; content = 'engine' },
    @{ path = 'runtime/graphics.dll'; content = 'dll' }
) -LimitBytes 32 -ExpectedPass $true

# Positive boundary: exactly the configured limit is allowed.
Invoke-SizeGuardCase -Name 'package exactly at limit' -Files @(
    @{ path = 'SharnouEngine.exe'; content = '12345' },
    @{ path = 'runtime.dll'; content = '67890' }
) -LimitBytes 10 -ExpectedPass $true

# Negative boundary: one byte above the limit must fail.
Invoke-SizeGuardCase -Name 'package one byte over limit' -Files @(
    @{ path = 'SharnouEngine.exe'; content = '12345' },
    @{ path = 'runtime.dll'; content = '678901' }
) -LimitBytes 10 -ExpectedPass $false

Invoke-SizeGuardCase -Name 'missing manifest fails closed' -Files @(
    @{ path = 'SharnouEngine.exe'; content = 'engine' }
) -OmitManifest -ExpectedPass $false

Invoke-SizeGuardCase -Name 'malformed JSON fails closed' -ManifestOverride '{ "schema": ' -ExpectedPass $false

Invoke-SizeGuardCase -Name 'empty member list fails closed' -ManifestOverride '{"schema":"sharnou-runtime-binary-package/1","package_id":"fixture","members":[]}' -ExpectedPass $false

Invoke-SizeGuardCase -Name 'missing required SharnouEngine executable fails' -Files @(
    @{ path = 'runtime.dll'; content = 'dll' }
) -ExpectedPass $false

Invoke-SizeGuardCase -Name 'missing listed member fails' -Files @(
    @{ path = 'SharnouEngine.exe'; content = 'engine' },
    @{ path = 'missing.dll'; content = ''; create = $false }
) -ManifestMembers @(
    (New-ManifestMember -Path 'SharnouEngine.exe' -Size 6 -Hash 'ed9f6f25068608efd412958da4dfc19328ca3511251fa6d5f9c42baf230e32f8'),
    (New-ManifestMember -Path 'missing.dll' -Size 4 -Hash 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa')
) -ExpectedPass $false

Invoke-SizeGuardCase -Name 'declared byte-count mismatch fails' -Files @(
    @{ path = 'SharnouEngine.exe'; content = 'engine'; declared_size = 99 }
) -ExpectedPass $false

Invoke-SizeGuardCase -Name 'SHA-256 mismatch fails' -Files @(
    @{ path = 'SharnouEngine.exe'; content = 'engine'; declared_hash = ('0' * 64) }
) -ExpectedPass $false

Invoke-SizeGuardCase -Name 'path traversal fails' -ManifestMembers @(
    (New-ManifestMember -Path '../SharnouEngine.exe' -Size 6 -Hash ('0' * 64))
) -ExpectedPass $false

Invoke-SizeGuardCase -Name 'drive-rooted path fails' -ManifestMembers @(
    (New-ManifestMember -Path 'C:/SharnouEngine.exe' -Size 6 -Hash ('0' * 64))
) -ExpectedPass $false

Invoke-SizeGuardCase -Name 'duplicate member path fails' -Files @(
    @{ path = 'SharnouEngine.exe'; content = 'engine' }
) -ManifestMembers @(
    (New-ManifestMember -Path 'SharnouEngine.exe' -Size 6 -Hash 'ed9f6f25068608efd412958da4dfc19328ca3511251fa6d5f9c42baf230e32f8'),
    (New-ManifestMember -Path 'sharnouengine.EXE' -Size 6 -Hash 'ed9f6f25068608efd412958da4dfc19328ca3511251fa6d5f9c42baf230e32f8')
) -ExpectedPass $false

Invoke-SizeGuardCase -Name 'unsupported member extension fails' -Files @(
    @{ path = 'SharnouEngine.exe'; content = 'engine' },
    @{ path = 'payload.gltfz'; content = 'data' }
) -ExpectedPass $false


Invoke-SizeGuardCase -Name 'unlisted DLL in package root fails' -Files @(
    @{ path = 'SharnouEngine.exe'; content = 'engine' },
    @{ path = 'runtime.dll'; content = 'dll' }
) -ManifestMembers @(
    (New-ManifestMember -Path 'SharnouEngine.exe' -Size 6 -Hash 'ed9f6f25068608efd412958da4dfc19328ca3511251fa6d5f9c42baf230e32f8')
) -ExpectedPass $false

Invoke-SizeGuardCase -Name 'unlisted second executable in package root fails' -Files @(
    @{ path = 'SharnouEngine.exe'; content = 'engine' },
    @{ path = 'Unexpected.exe'; content = 'other' }
) -ManifestMembers @(
    (New-ManifestMember -Path 'SharnouEngine.exe' -Size 6 -Hash 'ed9f6f25068608efd412958da4dfc19328ca3511251fa6d5f9c42baf230e32f8')
) -ExpectedPass $false


Invoke-SizeGuardCase -Name 'missing package_id fails' -Files @(
    @{ path = 'SharnouEngine.exe'; content = 'engine' }
) -ManifestOverride '{"schema":"sharnou-runtime-binary-package/1","members":[{"path":"SharnouEngine.exe","size_bytes":6,"sha256":"ed9f6f25068608efd412958da4dfc19328ca3511251fa6d5f9c42baf230e32f8"}]}' -ExpectedPass $false

Invoke-SizeGuardCase -Name 'unknown root property fails' -Files @(
    @{ path = 'SharnouEngine.exe'; content = 'engine' }
) -ManifestOverride '{"schema":"sharnou-runtime-binary-package/1","package_id":"fixture","members":[{"path":"SharnouEngine.exe","size_bytes":6,"sha256":"ed9f6f25068608efd412958da4dfc19328ca3511251fa6d5f9c42baf230e32f8"}],"unexpected":true}' -ExpectedPass $false

Invoke-SizeGuardCase -Name 'unknown member property fails' -Files @(
    @{ path = 'SharnouEngine.exe'; content = 'engine' }
) -ManifestOverride '{"schema":"sharnou-runtime-binary-package/1","package_id":"fixture","members":[{"path":"SharnouEngine.exe","size_bytes":6,"sha256":"ed9f6f25068608efd412958da4dfc19328ca3511251fa6d5f9c42baf230e32f8","unexpected":true}]}' -ExpectedPass $false

Invoke-SizeGuardCase -Name 'duplicate root JSON property fails' -Files @(
    @{ path = 'SharnouEngine.exe'; content = 'engine' }
) -ManifestOverride '{"schema":"sharnou-runtime-binary-package/1","package_id":"fixture","package_id":"duplicate","members":[{"path":"SharnouEngine.exe","size_bytes":6,"sha256":"ed9f6f25068608efd412958da4dfc19328ca3511251fa6d5f9c42baf230e32f8"}]}' -ExpectedPass $false

Invoke-SizeGuardCase -Name 'duplicate member JSON property fails' -Files @(
    @{ path = 'SharnouEngine.exe'; content = 'engine' }
) -ManifestOverride '{"schema":"sharnou-runtime-binary-package/1","package_id":"fixture","members":[{"path":"SharnouEngine.exe","path":"SharnouEngine.exe","size_bytes":6,"sha256":"ed9f6f25068608efd412958da4dfc19328ca3511251fa6d5f9c42baf230e32f8"}]}' -ExpectedPass $false

Invoke-SizeGuardCase -Name 'fractional member size fails' -Files @(
    @{ path = 'SharnouEngine.exe'; content = 'engine' }
) -ManifestOverride '{"schema":"sharnou-runtime-binary-package/1","package_id":"fixture","members":[{"path":"SharnouEngine.exe","size_bytes":6.5,"sha256":"ed9f6f25068608efd412958da4dfc19328ca3511251fa6d5f9c42baf230e32f8"}]}' -ExpectedPass $false

Invoke-SizeGuardCase -Name 'UTF-8 BOM manifest fails' -ManifestOverride '{"schema":"sharnou-runtime-binary-package/1","package_id":"fixture","members":[{"path":"SharnouEngine.exe","size_bytes":6,"sha256":"ed9f6f25068608efd412958da4dfc19328ca3511251fa6d5f9c42baf230e32f8"}]}' -ManifestBom -ExpectedPass $false

Invoke-SizeGuardCase -Name 'invalid UTF-8 manifest fails' -ManifestInvalidUtf8 -ExpectedPass $false


Invoke-SizeGuardCase -Name 'manifest inside binary package root fails' -Files @(
    @{ path = 'SharnouEngine.exe'; content = 'engine' }
) -PlaceManifestInsidePackage -ExpectedPass $false

Invoke-SizeGuardCase -Name 'report inside binary package root fails' -Files @(
    @{ path = 'SharnouEngine.exe'; content = 'engine' }
) -PlaceReportInsidePackage -ExpectedPass $false

$report = [pscustomobject]@{
    schema = 'sharnou-size-guard-tests/1'
    powershell_version = $PSVersionTable.PSVersion.ToString()
    powershell_edition = $PSVersionTable.PSEdition
    operating_system = [System.Environment]::OSVersion.VersionString
    guard_path = $guard
    total = $caseResults.Count
    passed = $passed
    failed = $failed
    outcome = if ($failed -eq 0) { 'PASS' } else { 'FAIL' }
    cases = $caseResults.ToArray()
}

if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
    $fullReportPath = [System.IO.Path]::GetFullPath($ReportPath)
    $reportParent = [System.IO.Path]::GetDirectoryName($fullReportPath)
    if (-not [string]::IsNullOrWhiteSpace($reportParent)) {
        [System.IO.Directory]::CreateDirectory($reportParent) | Out-Null
    }
    [System.IO.File]::WriteAllText(
        $fullReportPath,
        (($report | ConvertTo-Json -Depth 30) + [Environment]::NewLine),
        [System.Text.UTF8Encoding]::new($false)
    )
}

Write-Host ("Size-guard regression tests: {0} passed, {1} failed, {2} total." -f $passed, $failed, $caseResults.Count)
if ($failed -ne 0) {
    exit 1
}
