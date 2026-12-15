# Windows PowerShell 5.1 regression tests for the runtime package manifest producer.
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$manifestTool = Join-Path $repoRoot 'tools\New-SharnouRuntimePackageManifest.ps1'
$sizeGuardTool = Join-Path $repoRoot 'tools\size_guard.ps1'
if (-not (Test-Path -LiteralPath $manifestTool -PathType Leaf)) {
    throw "Package manifest producer is missing: $manifestTool"
}
if (-not (Test-Path -LiteralPath $sizeGuardTool -PathType Leaf)) {
    throw "Package size guard is missing: $sizeGuardTool"
}

$testRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('SharnouPackageManifestTests-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $testRoot -Force
$passed = 0
$total = 0

function New-PackageRoot {
    param([string] $Name)
    $root = Join-Path $script:testRoot $Name
    $null = New-Item -ItemType Directory -Path $root -Force
    return $root
}

function Write-PackageFixture {
    param([string] $Root, [string] $RelativePath, [string] $Text)
    $fullPath = Join-Path $Root ($RelativePath.Replace('/', [System.IO.Path]::DirectorySeparatorChar))
    $parent = Split-Path -Parent $fullPath
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $parent -Force
    }
    [System.IO.File]::WriteAllBytes($fullPath, [System.Text.Encoding]::UTF8.GetBytes($Text))
    return $fullPath
}

function Invoke-ChildTool {
    param(
        [string] $ScriptPath,
        [string] $Arguments
    )
    $start = New-Object System.Diagnostics.ProcessStartInfo
    $start.FileName = 'powershell.exe'
    $start.Arguments = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $ScriptPath + '" ' + $Arguments
    $start.WorkingDirectory = $script:repoRoot
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $start
    try {
        if (-not $process.Start()) {
            throw "Could not start powershell.exe for $ScriptPath."
        }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(30000)) {
            try { $process.Kill() } catch {}
            $process.WaitForExit()
            throw "Child tool exceeded the 30-second watchdog: $ScriptPath"
        }
        $process.WaitForExit()
        return [pscustomobject]@{
            ExitCode = $process.ExitCode
            StdOut = $stdoutTask.Result
            StdErr = $stderrTask.Result
        }
    } finally {
        $process.Dispose()
    }
}

function Invoke-ManifestProducer {
    param([string] $Root, [string] $ExtraArguments = '')
    $arguments = '-PackageRoot "' + $Root + '" ' + $ExtraArguments
    return Invoke-ChildTool -ScriptPath $script:manifestTool -Arguments $arguments
}

function Invoke-ManifestProducerWithMembers {
    param(
        [string] $Root,
        [string[]] $Members
    )
    $quotedMembers = @($Members | ForEach-Object { "'" + $_.Replace("'", "''") + "'" }) -join ','
    $commandText = "& '$script:manifestTool' -PackageRoot '$Root' -RequiredRuntimeMember @($quotedMembers)"
    $start = New-Object System.Diagnostics.ProcessStartInfo
    $start.FileName = 'powershell.exe'
    $start.Arguments = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' + $commandText + '"'
    $start.WorkingDirectory = $script:repoRoot
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $start
    try {
        if (-not $process.Start()) {
            throw 'Could not start powershell.exe for required-member manifest tests.'
        }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(30000)) {
            try { $process.Kill() } catch {}
            $process.WaitForExit()
            throw 'Required-member manifest test exceeded the 30-second watchdog.'
        }
        $process.WaitForExit()
        return [pscustomobject]@{
            ExitCode = $process.ExitCode
            StdOut = $stdoutTask.Result
            StdErr = $stderrTask.Result
        }
    } finally {
        $process.Dispose()
    }
}

function Assert-ManifestCase {
    param(
        [string] $Name,
        [object] $Result,
        [int] $ExpectedExitCode,
        [string] $ExpectedDiagnostic = ''
    )
    $script:total++
    $combined = $Result.StdOut + $Result.StdErr
    $ok = $Result.ExitCode -eq $ExpectedExitCode
    if ($ok -and $ExpectedExitCode -eq 0) {
        $ok = $combined -match 'PACKAGE_MANIFEST_RESULT=PASS'
    }
    if ($ok -and $ExpectedExitCode -ne 0) {
        $ok = $combined -match 'PACKAGE_MANIFEST_FAIL:'
    }
    if ($ok -and -not [string]::IsNullOrWhiteSpace($ExpectedDiagnostic)) {
        $ok = $combined.IndexOf($ExpectedDiagnostic, [System.StringComparison]::OrdinalIgnoreCase) -ge 0
    }
    if (-not $ok) {
        Write-Host ("FAIL: {0} expected exit={1} actual exit={2}" -f $Name, $ExpectedExitCode, $Result.ExitCode) -ForegroundColor Red
        if ($Result.StdOut) { Write-Host ("stdout: " + $Result.StdOut) }
        if ($Result.StdErr) { Write-Host ("stderr: " + $Result.StdErr) }
        return
    }
    $script:passed++
    Write-Host ("PASS: " + $Name) -ForegroundColor Green
}

function Invoke-SizeGuard {
    param([string] $ManifestPath, [long] $MaximumBytes = 1048576)
    $arguments = '-ManifestPath "' + $ManifestPath + '" -MaximumBytes ' + $MaximumBytes
    return Invoke-ChildTool -ScriptPath $script:sizeGuardTool -Arguments $arguments
}

function Assert-NoTemporaryFiles {
    param([string] $Root)
    $matches = @(Get-ChildItem -LiteralPath $Root -File -Force | Where-Object { $_.Name -match '\.(?:tmp|backup)\.' })
    return ($matches.Count -eq 0)
}

try {
    $validRoot = New-PackageRoot -Name 'valid-package'
    $enginePath = Write-PackageFixture -Root $validRoot -RelativePath 'SharnouEngine.exe' -Text 'fake PE fixture for manifest tests'
    $dllPath = Write-PackageFixture -Root $validRoot -RelativePath 'Runtime/SharnouRbxAbi.dll' -Text 'runtime DLL fixture'
    $assetPath = Write-PackageFixture -Root $validRoot -RelativePath 'Data/asset.bin' -Text 'binary asset fixture'

    $generated = Invoke-ManifestProducer -Root $validRoot
    Assert-ManifestCase -Name 'valid package manifest generated' -Result $generated -ExpectedExitCode 0
    $manifestPath = Join-Path $validRoot 'package.manifest.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw 'Manifest producer reported success without writing package.manifest.json.'
    }

    $manifestBytes = [System.IO.File]::ReadAllBytes($manifestPath)
    if ($manifestBytes.Length -lt 3 -or
        ($manifestBytes[0] -eq 0xEF -and $manifestBytes[1] -eq 0xBB -and $manifestBytes[2] -eq 0xBF)) {
        throw 'Manifest must be UTF-8 without a BOM.'
    }
    if ($manifestBytes -contains [byte]13) {
        throw 'Manifest must use LF-only line endings.'
    }

    $document = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    if ($document.schema -cne 'sharnou-runtime-package-manifest/1') {
        throw "Unexpected manifest schema: $($document.schema)"
    }
    if (@($document.files).Count -ne 3) {
        throw "Expected 3 package members, found $(@($document.files).Count)."
    }
    if (@($document.required_runtime_members).Count -ne 1 -or
        $document.required_runtime_members[0] -cne 'SharnouEngine.exe') {
        throw 'Default required-runtime member set is not the canonical Engine executable.'
    }

    foreach ($pair in @(
        [pscustomobject]@{ Path = 'SharnouEngine.exe'; FullPath = $enginePath },
        [pscustomobject]@{ Path = 'Runtime/SharnouRbxAbi.dll'; FullPath = $dllPath },
        [pscustomobject]@{ Path = 'Data/asset.bin'; FullPath = $assetPath }
    )) {
        $record = @($document.files | Where-Object { $_.path -ceq $pair.Path })
        if ($record.Count -ne 1) { throw "Manifest must contain exactly one record for $($pair.Path)." }
        $actualBytes = [System.IO.File]::ReadAllBytes($pair.FullPath)
        $actualHash = (Get-FileHash -LiteralPath $pair.FullPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ([long]$record[0].size_bytes -ne $actualBytes.Length) { throw "Byte count mismatch for $($pair.Path)." }
        if ([string]$record[0].sha256 -cne $actualHash) { throw "SHA-256 mismatch for $($pair.Path)." }
    }

    $guard = Invoke-SizeGuard -ManifestPath $manifestPath
    if ($guard.ExitCode -ne 0 -or $guard.StdOut -notmatch '"outcome"\s*:\s*"PASS"') {
        throw "Manifest producer output did not pass the consuming size guard. stdout=$($guard.StdOut) stderr=$($guard.StdErr)"
    }
    $script:total++
    $script:passed++
    Write-Host 'PASS: generated manifest accepted by the consuming package size guard' -ForegroundColor Green

    $stableBytesBefore = [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($manifestPath))
    $stableGeneration = Invoke-ManifestProducer -Root $validRoot -ExtraArguments '-Force'
    Assert-ManifestCase -Name 'Force regenerates existing manifest deterministically' -Result $stableGeneration -ExpectedExitCode 0
    $stableBytesAfter = [Convert]::ToBase64String([System.IO.File]::ReadAllBytes($manifestPath))
    if ($stableBytesBefore -cne $stableBytesAfter) {
        throw 'Manifest content changed across identical deterministic generations.'
    }
    if (-not (Assert-NoTemporaryFiles -Root $validRoot)) {
        throw 'Temporary or backup files remained after manifest generation.'
    }

    $noForce = Invoke-ManifestProducer -Root $validRoot
    Assert-ManifestCase -Name 'existing manifest is protected without Force' -Result $noForce -ExpectedExitCode 1 -ExpectedDiagnostic 'already exists'

    $assetPath = Write-PackageFixture -Root $validRoot -RelativePath 'Data/asset.bin' -Text 'changed asset payload'
    $forceRefresh = Invoke-ManifestProducer -Root $validRoot -ExtraArguments '-Force'
    Assert-ManifestCase -Name 'Force refreshes hashes after package content changes' -Result $forceRefresh -ExpectedExitCode 0
    $refreshed = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    $refreshedAsset = @($refreshed.files | Where-Object { $_.path -ceq 'Data/asset.bin' })
    $refreshedHash = (Get-FileHash -LiteralPath $assetPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($refreshedAsset.Count -ne 1 -or $refreshedAsset[0].sha256 -cne $refreshedHash) {
        throw 'Force refresh did not update the changed package member hash.'
    }
    if (-not (Assert-NoTemporaryFiles -Root $validRoot)) {
        throw 'Temporary or backup files remained after Force refresh.'
    }

    $emptyRoot = New-PackageRoot -Name 'empty-package'
    $emptyResult = Invoke-ManifestProducer -Root $emptyRoot
    Assert-ManifestCase -Name 'empty package rejected' -Result $emptyResult -ExpectedExitCode 1 -ExpectedDiagnostic 'no payload files'

    $missingEngineRoot = New-PackageRoot -Name 'missing-engine'
    Write-PackageFixture -Root $missingEngineRoot -RelativePath 'Runtime/Only.dll' -Text 'only a DLL' | Out-Null
    $missingEngine = Invoke-ManifestProducer -Root $missingEngineRoot
    Assert-ManifestCase -Name 'package without Engine executable rejected' -Result $missingEngine -ExpectedExitCode 1 -ExpectedDiagnostic 'Required runtime member is missing'

    $wrongManifestName = Invoke-ManifestProducer -Root $validRoot -ExtraArguments '-ManifestName manifest.json -Force'
    Assert-ManifestCase -Name 'non-canonical manifest filename rejected' -Result $wrongManifestName -ExpectedExitCode 1 -ExpectedDiagnostic 'ManifestName must be exactly'

    $traversalRequired = Invoke-ManifestProducerWithMembers -Root $validRoot -Members @('SharnouEngine.exe', '../escape.dll')
    Assert-ManifestCase -Name 'traversal in required-runtime path rejected' -Result $traversalRequired -ExpectedExitCode 1 -ExpectedDiagnostic 'Required runtime member path contains an empty, traversal'

    $missingRequired = Invoke-ManifestProducerWithMembers -Root $validRoot -Members @('SharnouEngine.exe', 'Missing.dll')
    Assert-ManifestCase -Name 'missing explicitly required runtime member rejected' -Result $missingRequired -ExpectedExitCode 1 -ExpectedDiagnostic 'Required runtime member is missing'

    $duplicateRequired = Invoke-ManifestProducerWithMembers -Root $validRoot -Members @('SharnouEngine.exe', 'SharnouEngine.exe')
    Assert-ManifestCase -Name 'duplicate explicitly required runtime member rejected' -Result $duplicateRequired -ExpectedExitCode 1 -ExpectedDiagnostic 'Duplicate required runtime member'

    Write-Host ("PACKAGE_MANIFEST_TESTS={0} passed={1} total={2}" -f $(if ($passed -eq $total) { 'PASS' } else { 'FAIL' }), $passed, $total)
    if ($passed -ne $total) {
        exit 1
    }
    exit 0
} finally {
    if (Test-Path -LiteralPath $testRoot) {
        Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
