[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$guard = Join-Path $repo 'tools\size_guard.ps1'
if (-not (Test-Path -LiteralPath $guard -PathType Leaf)) { throw "Size guard is missing: $guard" }

$temporaryRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('sharnou-size-guard-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temporaryRoot -Force | Out-Null
$passed = 0
$failed = 0
$results = [System.Collections.Generic.List[object]]::new()

function Write-FixtureFile {
    param([string]$Path, [byte[]]$Bytes)
    $full = Join-Path $script:fixtureRoot $Path
    $parent = Split-Path -Parent $full
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    [System.IO.File]::WriteAllBytes($full, $Bytes)
    return [pscustomobject]@{
        path = $Path.Replace('\', '/')
        bytes = $Bytes.Length
        sha256 = ([System.Security.Cryptography.SHA256]::Create().ComputeHash($Bytes) | ForEach-Object { $_.ToString('x2') }) -join ''
        kind = if ([System.IO.Path]::GetExtension($Path) -ieq '.exe') { 'executable' }
               elseif ([System.IO.Path]::GetExtension($Path) -ieq '.dll') { 'dynamic-library' }
               else { 'asset' }
    }
}

function Write-Manifest {
    param([object[]]$Files, [string[]]$Required = @('SharnouEngine.exe'), [string]$Name = 'manifest.json')
    $manifest = [pscustomobject]@{
        schema = 'sharnou-runtime-package/1'
        packageId = 'SharnouEngine-TestFixture'
        requiredRuntimeBinaries = $Required
        files = @($Files)
    }
    $path = Join-Path $script:fixtureRoot $Name
    $json = $manifest | ConvertTo-Json -Depth 8
    [System.IO.File]::WriteAllText($path, $json, [System.Text.UTF8Encoding]::new($false))
    return $path
}

function Invoke-Guard {
    param([string]$Manifest, [long]$Limit = 1024)
    $output = & $script:guard -ManifestPath $Manifest -PackageRoot $script:fixtureRoot -LimitBytes $Limit
    if (-not $?) { throw 'Size guard returned a failing status.' }
    if ($output -notmatch '"outcome":"PASS"') { throw "Unexpected guard output: $output" }
    return $output
}

function Assert-Pass {
    param([string]$Name, [scriptblock]$Action)
    try {
        & $Action | Out-Null
        $script:passed++
        $script:results.Add([pscustomobject]@{name=$Name; outcome='PASS'})
    } catch {
        $script:failed++
        $script:results.Add([pscustomobject]@{name=$Name; outcome='FAIL'; detail=$_.Exception.Message})
    }
}

function Assert-Fail {
    param([string]$Name, [scriptblock]$Action)
    try {
        & $Action | Out-Null
        $script:failed++
        $script:results.Add([pscustomobject]@{name=$Name; outcome='FAIL'; detail='Expected rejection but command succeeded.'})
    } catch {
        $script:passed++
        $script:results.Add([pscustomobject]@{name=$Name; outcome='PASS'})
    }
}

try {
    $script:fixtureRoot = Join-Path $temporaryRoot 'package'
    New-Item -ItemType Directory -Path $script:fixtureRoot -Force | Out-Null
    $engineBytes = [byte[]](1..100)
    $engine = Write-FixtureFile -Path 'SharnouEngine.exe' -Bytes $engineBytes

    Assert-Pass 'valid package below limit' {
        $manifest = Write-Manifest -Files @($engine)
        Invoke-Guard -Manifest $manifest -Limit 1024
    }

    Assert-Pass 'package exactly at configured limit' {
        $exactBytes = New-Object byte[] 1024
        $exactEngine = Write-FixtureFile -Path 'SharnouEngine.exe' -Bytes $exactBytes
        $manifest = Write-Manifest -Files @($exactEngine)
        Invoke-Guard -Manifest $manifest -Limit 1024
    }

    Assert-Fail 'package over configured limit' {
        $largeBytes = New-Object byte[] 1025
        $largeEngine = Write-FixtureFile -Path 'SharnouEngine.exe' -Bytes $largeBytes
        $manifest = Write-Manifest -Files @($largeEngine)
        Invoke-Guard -Manifest $manifest -Limit 1024
    }

    Assert-Fail 'missing manifest' {
        Invoke-Guard -Manifest (Join-Path $script:fixtureRoot 'missing.json')
    }

    Assert-Fail 'empty member list' {
        $manifest = Write-Manifest -Files @()
        Invoke-Guard -Manifest $manifest
    }

    Assert-Fail 'hash mismatch' {
        $bad = $engine.PSObject.Copy()
        $bad.sha256 = ('0' * 64)
        $manifest = Write-Manifest -Files @($bad)
        Invoke-Guard -Manifest $manifest
    }

    Assert-Fail 'byte-count mismatch' {
        $bad = $engine.PSObject.Copy()
        $bad.bytes = 101
        $manifest = Write-Manifest -Files @($bad)
        Invoke-Guard -Manifest $manifest
    }

    Assert-Fail 'missing required executable' {
        $dllBytes = [byte[]](4..20)
        $dll = Write-FixtureFile -Path 'sample.dll' -Bytes $dllBytes
        $manifest = Write-Manifest -Files @($dll)
        Invoke-Guard -Manifest $manifest
    }

    Remove-Item -LiteralPath (Join-Path $script:fixtureRoot 'sample.dll') -Force

    Assert-Fail 'unmanifested DLL cannot be omitted from size accounting' {
        $unlistedBytes = [byte[]](1..32)
        Write-FixtureFile -Path 'unlisted.dll' -Bytes $unlistedBytes | Out-Null
        $manifest = Write-Manifest -Files @($engine)
        Invoke-Guard -Manifest $manifest
    }
    Remove-Item -LiteralPath (Join-Path $script:fixtureRoot 'unlisted.dll') -Force

    Assert-Fail 'path traversal' {
        $bad = $engine.PSObject.Copy()
        $bad.path = '../outside.exe'
        $manifest = Write-Manifest -Files @($bad)
        Invoke-Guard -Manifest $manifest
    }

    Assert-Fail 'duplicate member path' {
        $manifest = Write-Manifest -Files @($engine, $engine)
        Invoke-Guard -Manifest $manifest
    }

    $report = [pscustomobject]@{
        schema = 'sharnou-size-guard-tests/1'
        passed = $passed
        failed = $failed
        total = $passed + $failed
        tests = @($results.ToArray())
    }
    $report | ConvertTo-Json -Depth 8
    if ($failed -ne 0) { throw "Size guard fixtures failed: $failed of $($passed + $failed)." }
} finally {
    if (Test-Path -LiteralPath $temporaryRoot) {
        Remove-Item -LiteralPath $temporaryRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
