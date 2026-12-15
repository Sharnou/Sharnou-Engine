[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($PSVersionTable.PSVersion.Major -ne 5) {
    throw "This regression suite must run under Windows PowerShell 5.1; current host is $($PSVersionTable.PSVersion)."
}

$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$guardPath = Join-Path $repoRoot 'tools\size_guard.ps1'
if (-not (Test-Path -LiteralPath $guardPath -PathType Leaf)) {
    throw "Size guard script is missing: $guardPath"
}

$testRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("SharnouSizeGuard-" + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $testRoot -Force
$passed = 0
$failed = 0
$results = New-Object System.Collections.Generic.List[object]

function Write-Utf8NoBom {
    param([string] $Path, [string] $Text)
    [System.IO.File]::WriteAllText($Path, $Text, [System.Text.UTF8Encoding]::new($false))
}

function New-PackageFixture {
    param([string] $Name)
    $root = Join-Path $testRoot $Name
    $null = New-Item -ItemType Directory -Path (Join-Path $root 'Build\Runtime') -Force
    [byte[]]$exeBytes = @(0x4D,0x5A,0x10,0x20,0x30,0x40)
    [byte[]]$dllBytes = @(0x4D,0x5A,0x50,0x60,0x70)
    $exePath = Join-Path $root 'Build\Runtime\SharnouEngine.exe'
    $dllPath = Join-Path $root 'Build\Runtime\SharnouRuntime.dll'
    [System.IO.File]::WriteAllBytes($exePath, $exeBytes)
    [System.IO.File]::WriteAllBytes($dllPath, $dllBytes)

    $members = @(
        [pscustomobject]@{
            path = 'Build/Runtime/SharnouEngine.exe'
            bytes = $exeBytes.Length
            sha256 = (Get-FileHash -LiteralPath $exePath -Algorithm SHA256).Hash.ToLowerInvariant()
            role = 'engine-executable'
        },
        [pscustomobject]@{
            path = 'Build/Runtime/SharnouRuntime.dll'
            bytes = $dllBytes.Length
            sha256 = (Get-FileHash -LiteralPath $dllPath -Algorithm SHA256).Hash.ToLowerInvariant()
            role = 'runtime-library'
        }
    )
    $manifestPath = Join-Path $root 'package.manifest.json'
    $manifest = [pscustomobject]@{
        schema = 'sharnou-runtime-package-manifest/1'
        members = $members
    }
    Write-Utf8NoBom -Path $manifestPath -Text ($manifest | ConvertTo-Json -Depth 8)
    return [pscustomobject]@{
        root = $root
        manifest = $manifestPath
        members = @($members)
        total = ($exeBytes.Length + $dllBytes.Length)
        exe = $exePath
        dll = $dllPath
    }
}

function Write-FixtureManifest {
    param([string] $ManifestPath, [object[]] $Members)
    $manifest = [pscustomobject]@{
        schema = 'sharnou-runtime-package-manifest/1'
        members = @($Members)
    }
    Write-Utf8NoBom -Path $ManifestPath -Text ($manifest | ConvertTo-Json -Depth 8)
}

function Invoke-Guard {
    param(
        [Parameter(Mandatory = $true)][object] $Fixture,
        [Parameter(Mandatory = $true)][long] $Limit
    )
    $windowsPowerShell = Join-Path $PSHOME 'powershell.exe'
    $output = & $windowsPowerShell -NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $guardPath -Root $Fixture.root -ManifestPath $Fixture.manifest -LimitBytes $Limit 2>&1
    $exitCode = $LASTEXITCODE
    return [pscustomobject]@{
        exit_code = $exitCode
        output = ($output | Out-String)
    }
}

function Record-Test {
    param(
        [Parameter(Mandatory = $true)][string] $Name,
        [Parameter(Mandatory = $true)][bool] $ExpectedPass,
        [Parameter(Mandatory = $true)][scriptblock] $Action
    )
    try {
        $result = & $Action
        $actualPass = [bool]$result
        if ($actualPass -ne $ExpectedPass) {
            throw "Expected pass=$ExpectedPass but received pass=$actualPass."
        }
        $script:passed++
        $script:results.Add([pscustomobject]@{ name = $Name; outcome = 'PASS'; detail = 'Expected disposition observed.' })
        Write-Host "PASS: $Name"
    }
    catch {
        $script:failed++
        $script:results.Add([pscustomobject]@{ name = $Name; outcome = 'FAIL'; detail = $_.Exception.Message })
        Write-Host "FAIL: $Name - $($_.Exception.Message)"
    }
}

try {
    $valid = New-PackageFixture -Name 'valid'
    $under = Invoke-Guard -Fixture $valid -Limit ($valid.total + 1)
    Record-Test -Name 'valid manifest and exact runtime-binary closure' -ExpectedPass $true -Action {
        if ($under.exit_code -ne 0) { throw $under.output }
        return $true
    }

    $equal = Invoke-Guard -Fixture $valid -Limit $valid.total
    Record-Test -Name 'exact limit is rejected' -ExpectedPass $true -Action {
        if ($equal.exit_code -eq 0) { throw 'Guard accepted a package exactly equal to the configured limit.' }
        return $true
    }

    $over = Invoke-Guard -Fixture $valid -Limit ($valid.total - 1)
    Record-Test -Name 'over-limit package is rejected' -ExpectedPass $true -Action {
        if ($over.exit_code -eq 0) { throw 'Guard accepted an over-limit package.' }
        return $true
    }

    $missing = New-PackageFixture -Name 'missing-manifest'
    Remove-Item -LiteralPath $missing.manifest -Force
    $r = Invoke-Guard -Fixture $missing -Limit 100
    Record-Test -Name 'missing manifest fails closed' -ExpectedPass $true -Action {
        if ($r.exit_code -eq 0) { throw 'Guard accepted a missing manifest.' }
        return $true
    }

    $malformed = New-PackageFixture -Name 'malformed-json'
    Write-Utf8NoBom -Path $malformed.manifest -Text '{"schema":'
    $r = Invoke-Guard -Fixture $malformed -Limit 100
    Record-Test -Name 'malformed JSON fails closed' -ExpectedPass $true -Action {
        if ($r.exit_code -eq 0) { throw 'Guard accepted malformed JSON.' }
        return $true
    }

    $empty = New-PackageFixture -Name 'empty-members'
    Write-FixtureManifest -ManifestPath $empty.manifest -Members @()
    $r = Invoke-Guard -Fixture $empty -Limit 100
    Record-Test -Name 'empty member list fails closed' -ExpectedPass $true -Action {
        if ($r.exit_code -eq 0) { throw 'Guard accepted an empty manifest.' }
        return $true
    }

    $duplicate = New-PackageFixture -Name 'duplicate-member'
    $duplicateMembers = @($duplicate.members) + @($duplicate.members[0])
    Write-FixtureManifest -ManifestPath $duplicate.manifest -Members $duplicateMembers
    $r = Invoke-Guard -Fixture $duplicate -Limit 100
    Record-Test -Name 'duplicate manifest paths fail closed' -ExpectedPass $true -Action {
        if ($r.exit_code -eq 0) { throw 'Guard accepted duplicate paths.' }
        return $true
    }

    $traversal = New-PackageFixture -Name 'traversal-path'
    $bad = [pscustomobject]@{
        path = '../SharnouRuntime.dll'
        bytes = 5
        sha256 = ('0' * 64)
        role = 'runtime-library'
    }
    Write-FixtureManifest -ManifestPath $traversal.manifest -Members (@($traversal.members[0]) + @($bad))
    $r = Invoke-Guard -Fixture $traversal -Limit 100
    Record-Test -Name 'parent traversal paths fail closed' -ExpectedPass $true -Action {
        if ($r.exit_code -eq 0) { throw 'Guard accepted a parent traversal path.' }
        return $true
    }

    $byteMismatch = New-PackageFixture -Name 'byte-mismatch'
    $m = @($byteMismatch.members)
    $m[0] = [pscustomobject]@{
        path = $m[0].path; bytes = ([long]$m[0].bytes + 1); sha256 = $m[0].sha256; role = $m[0].role
    }
    Write-FixtureManifest -ManifestPath $byteMismatch.manifest -Members $m
    $r = Invoke-Guard -Fixture $byteMismatch -Limit 100
    Record-Test -Name 'declared byte-count mismatch fails closed' -ExpectedPass $true -Action {
        if ($r.exit_code -eq 0) { throw 'Guard accepted a byte-count mismatch.' }
        return $true
    }

    $hashMismatch = New-PackageFixture -Name 'hash-mismatch'
    $m = @($hashMismatch.members)
    $m[0] = [pscustomobject]@{
        path = $m[0].path; bytes = $m[0].bytes; sha256 = ('0' * 64); role = $m[0].role
    }
    Write-FixtureManifest -ManifestPath $hashMismatch.manifest -Members $m
    $r = Invoke-Guard -Fixture $hashMismatch -Limit 100
    Record-Test -Name 'declared SHA-256 mismatch fails closed' -ExpectedPass $true -Action {
        if ($r.exit_code -eq 0) { throw 'Guard accepted a SHA-256 mismatch.' }
        return $true
    }

    $missingMember = New-PackageFixture -Name 'missing-member'
    Remove-Item -LiteralPath $missingMember.dll -Force
    $r = Invoke-Guard -Fixture $missingMember -Limit 100
    Record-Test -Name 'missing manifest member fails closed' -ExpectedPass $true -Action {
        if ($r.exit_code -eq 0) { throw 'Guard accepted a missing member.' }
        return $true
    }

    $unmanifested = New-PackageFixture -Name 'unmanifested-dll'
    [System.IO.File]::WriteAllBytes((Join-Path $unmanifested.root 'Build\Runtime\Unlisted.dll'), [byte[]]@(1,2,3))
    $r = Invoke-Guard -Fixture $unmanifested -Limit 100
    Record-Test -Name 'unmanifested runtime DLL fails closed' -ExpectedPass $true -Action {
        if ($r.exit_code -eq 0) { throw 'Guard accepted an unmanifested runtime DLL.' }
        return $true
    }

    $noExe = New-PackageFixture -Name 'missing-engine-exe'
    Write-FixtureManifest -ManifestPath $noExe.manifest -Members @($noExe.members[1])
    Remove-Item -LiteralPath $noExe.exe -Force
    $r = Invoke-Guard -Fixture $noExe -Limit 100
    Record-Test -Name 'missing Engine executable fails closed' -ExpectedPass $true -Action {
        if ($r.exit_code -eq 0) { throw 'Guard accepted a package without SharnouEngine.exe.' }
        return $true
    }

    $report = [pscustomobject]@{
        schema = 'sharnou-powershell-size-guard-tests/1'
        powershell_version = $PSVersionTable.PSVersion.ToString()
        source_commit = $env:GITHUB_SHA
        passed = $passed
        failed = $failed
        total = ($passed + $failed)
        results = @($results.ToArray())
    }
    $reportPath = Join-Path $repoRoot 'Build\Evidence\PowerShellSizeGuardTests.json'
    $reportDirectory = Split-Path -Parent $reportPath
    $null = New-Item -ItemType Directory -Path $reportDirectory -Force
    Write-Utf8NoBom -Path $reportPath -Text ($report | ConvertTo-Json -Depth 8)

    Write-Host "SIZE_GUARD_TESTS=$passed/$($passed + $failed)"
    Write-Host "EVIDENCE=$reportPath"
    if ($failed -ne 0) {
        throw "PowerShell size-guard regression suite failed: $failed failure(s)."
    }
}
finally {
    if (Test-Path -LiteralPath $testRoot) {
        Remove-Item -LiteralPath $testRoot -Recurse -Force
    }
}
