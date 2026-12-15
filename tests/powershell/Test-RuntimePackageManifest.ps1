[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repositoryRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$generatorPath = Join-Path $repositoryRoot 'tools/new-runtime-package-manifest.ps1'
$sizeGuardPath = Join-Path $repositoryRoot 'tools/size_guard.ps1'
if (-not (Test-Path -LiteralPath $generatorPath -PathType Leaf)) { throw "Package manifest generator is missing: $generatorPath" }
if (-not (Test-Path -LiteralPath $sizeGuardPath -PathType Leaf)) { throw "Binary size guard is missing: $sizeGuardPath" }

$temporaryRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("sharnou-package-manifest-tests-" + [guid]::NewGuid().ToString('N'))
[System.IO.Directory]::CreateDirectory($temporaryRoot) | Out-Null
$caseResults = [System.Collections.Generic.List[object]]::new()
$caseCount = 0
$passedCount = 0

function New-TestBytes {
    param([int] $Length, [byte] $Seed = 23)
    $bytes = [byte[]]::new($Length)
    for ($i = 0; $i -lt $Length; $i++) { $bytes[$i] = [byte](($Seed + $i) % 251) }
    return ,$bytes
}

function Write-PackageFile {
    param([string] $Root, [string] $RelativePath, [byte[]] $Bytes)
    $path = Join-Path $Root ($RelativePath.Replace('/', [string][System.IO.Path]::DirectorySeparatorChar))
    $parent = [System.IO.Path]::GetDirectoryName($path)
    [System.IO.Directory]::CreateDirectory($parent) | Out-Null
    [System.IO.File]::WriteAllBytes($path, $Bytes)
    return $path
}

function Invoke-ExpectedFailure {
    param([string] $Name, [scriptblock] $Action, [string] $ExpectedMarker = 'PACKAGE_MANIFEST_REJECTED')
    $script:caseCount++
    $rejected = $false
    $failure = ''
    try { & $Action }
    catch {
        $rejected = $true
        $failure = $_.Exception.Message
    }
    if (-not $rejected) { throw "CASE FAILED [$Name]: invalid package was accepted." }
    if ($failure -notlike "*$ExpectedMarker*") {
        throw "CASE FAILED [$Name]: unexpected rejection: $failure"
    }
    $script:passedCount++
    $script:caseResults.Add([pscustomobject]@{
        case = $Name
        expected = 'REJECT'
        observed = 'REJECT'
        detail = 'Observed expected fail-closed rejection.'
    })
}

function Assert-NoTemporaryManifest {
    param([string] $Root, [string] $Name)
    $temps = @(Get-ChildItem -LiteralPath $Root -Force -File -Filter '.runtime-package-*.tmp' -ErrorAction SilentlyContinue)
    if ($temps.Count -ne 0) { throw "CASE FAILED [$Name]: stale manifest temporary file remains." }
}

try {
    # Positive: enumerate the actual package, include EXE/DLL only, compute hashes and produce a manifest
    # that the size guard accepts. Non-binary package documentation is not miscounted.
    $root = Join-Path $temporaryRoot 'valid-package'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $exePath = Write-PackageFile -Root $root -RelativePath 'SharnouEngine.exe' -Bytes (New-TestBytes -Length 32)
    $dllPath = Write-PackageFile -Root $root -RelativePath 'runtime/EngineCore.dll' -Bytes (New-TestBytes -Length 17 -Seed 71)
    [System.IO.File]::WriteAllText((Join-Path $root 'README.txt'), 'Package documentation is not a binary runtime member.')

    $output = @(& $generatorPath -PackageRoot $root -PackageId 'honour-war-win64')
    $result = ConvertFrom-Json -InputObject ($output -join [Environment]::NewLine)
    $manifestPath = Join-Path $root 'runtime-package.json'
    if ($result.schema -cne 'sharnou-runtime-binary-package-manifest-result/1' -or
        $result.outcome -cne 'PASS' -or
        $result.memberCount -ne 2 -or
        -not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw 'CASE FAILED [valid package manifest]: unexpected generator result.'
    }

    $manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
    if ($manifest.schema -cne 'sharnou-runtime-binary-package/1' -or
        $manifest.packageId -cne 'honour-war-win64' -or
        $manifest.members.Count -ne 2) {
        throw 'CASE FAILED [valid package manifest]: output manifest contract mismatch.'
    }
    foreach ($member in $manifest.members) {
        $memberPath = Join-Path $root ($member.path.Replace('/', [string][System.IO.Path]::DirectorySeparatorChar))
        $actualHash = (Get-FileHash -LiteralPath $memberPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($member.sha256 -cne $actualHash -or $member.sizeBytes -ne (Get-Item -LiteralPath $memberPath).Length) {
            throw "CASE FAILED [valid package manifest]: size/hash mismatch for $($member.path)."
        }
    }
    $guardOutput = @(& $sizeGuardPath -ManifestPath $manifestPath -LimitBytes 1024)
    $guardReport = ConvertFrom-Json -InputObject ($guardOutput -join [Environment]::NewLine)
    if ($guardReport.outcome -cne 'PASS' -or $guardReport.totalBytes -ne 49 -or $guardReport.memberCount -ne 2) {
        throw 'CASE FAILED [generator-to-size-guard integration]: generated manifest was not accepted.'
    }
    Assert-NoTemporaryManifest -Root $root -Name 'valid package manifest'
    $script:caseCount++
    $script:passedCount++
    $script:caseResults.Add([pscustomobject]@{
        case = 'valid package produces closed manifest and size-guard accepts it'
        expected = 'PASS'
        observed = 'PASS'
        memberCount = [int]$result.memberCount
        totalBytes = [long]$guardReport.totalBytes
    })

    $root = Join-Path $temporaryRoot 'whitespace-package-id'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    Write-PackageFile -Root $root -RelativePath 'SharnouEngine.exe' -Bytes (New-TestBytes -Length 8)
    Invoke-ExpectedFailure -Name 'whitespace-only package identifier rejected' -Action {
        & $generatorPath -PackageRoot $root -PackageId '   ' | Out-Null
    }

    $root = Join-Path $temporaryRoot 'missing-executable'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    Write-PackageFile -Root $root -RelativePath 'runtime/EngineCore.dll' -Bytes (New-TestBytes -Length 8)
    Invoke-ExpectedFailure -Name 'required canonical executable missing' -Action {
        & $generatorPath -PackageRoot $root -PackageId 'missing-exe' | Out-Null
    }

    $root = Join-Path $temporaryRoot 'nested-executable'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    Write-PackageFile -Root $root -RelativePath 'runtime/SharnouEngine.exe' -Bytes (New-TestBytes -Length 8)
    Invoke-ExpectedFailure -Name 'executable is not at package root' -Action {
        & $generatorPath -PackageRoot $root -PackageId 'nested-exe' | Out-Null
    }

    $root = Join-Path $temporaryRoot 'multiple-executables'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    Write-PackageFile -Root $root -RelativePath 'SharnouEngine.exe' -Bytes (New-TestBytes -Length 8)
    Write-PackageFile -Root $root -RelativePath 'tools/Unexpected.exe' -Bytes (New-TestBytes -Length 8 -Seed 80)
    Invoke-ExpectedFailure -Name 'multiple executable members' -Action {
        & $generatorPath -PackageRoot $root -PackageId 'multiple-exe' | Out-Null
    }

    $root = Join-Path $temporaryRoot 'empty-executable'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    Write-PackageFile -Root $root -RelativePath 'SharnouEngine.exe' -Bytes ([byte[]]@())
    Invoke-ExpectedFailure -Name 'empty executable member' -Action {
        & $generatorPath -PackageRoot $root -PackageId 'empty-exe' | Out-Null
    }

    $root = Join-Path $temporaryRoot 'existing-manifest'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    Write-PackageFile -Root $root -RelativePath 'SharnouEngine.exe' -Bytes (New-TestBytes -Length 8)
    $existingManifest = Join-Path $root 'runtime-package.json'
    [System.IO.File]::WriteAllText($existingManifest, 'preserve')
    Invoke-ExpectedFailure -Name 'existing manifest is not overwritten' -Action {
        & $generatorPath -PackageRoot $root -PackageId 'no-overwrite' | Out-Null
    }
    if ([System.IO.File]::ReadAllText($existingManifest) -cne 'preserve') {
        throw 'CASE FAILED [existing manifest is not overwritten]: existing file changed.'
    }

    $root = Join-Path $temporaryRoot 'missing-root'
    Invoke-ExpectedFailure -Name 'missing package root' -Action {
        & $generatorPath -PackageRoot $root -PackageId 'missing-root' | Out-Null
    }

    $root = Join-Path $temporaryRoot 'wrong-case-executable'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    Write-PackageFile -Root $root -RelativePath 'sharnouengine.exe' -Bytes (New-TestBytes -Length 8)
    Invoke-ExpectedFailure -Name 'wrong-case executable name is not canonical' -Action {
        & $generatorPath -PackageRoot $root -PackageId 'case-mismatch' | Out-Null
    }

    $root = Join-Path $temporaryRoot 'unreadable-empty-dll'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    Write-PackageFile -Root $root -RelativePath 'SharnouEngine.exe' -Bytes (New-TestBytes -Length 8)
    Write-PackageFile -Root $root -RelativePath 'runtime/Empty.dll' -Bytes ([byte[]]@())
    Invoke-ExpectedFailure -Name 'empty DLL member' -Action {
        & $generatorPath -PackageRoot $root -PackageId 'empty-dll' | Out-Null
    }

    $root = Join-Path $temporaryRoot 'unsafe-reparse'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    Write-PackageFile -Root $root -RelativePath 'SharnouEngine.exe' -Bytes (New-TestBytes -Length 8)
    $target = Join-Path $root 'target'
    [System.IO.Directory]::CreateDirectory($target) | Out-Null
    $linkPath = Join-Path $root 'link'
    try {
        New-Item -ItemType Junction -Path $linkPath -Target $target -ErrorAction Stop | Out-Null
        Invoke-ExpectedFailure -Name 'reparse point directory rejected' -Action {
            & $generatorPath -PackageRoot $root -PackageId 'reparse' | Out-Null
        }
    }
    catch {
        if ($_.Exception.Message -like '*CASE FAILED*' -or $_.Exception.Message -like '*PACKAGE_MANIFEST_REJECTED*') { throw }
        # Hosted Windows may disallow junction creation. This is recorded as a platform-limited fixture,
        # not counted as a pass or silently treated as a rejection.
        $caseResults.Add([pscustomobject]@{
            case = 'reparse point directory rejected'
            expected = 'NOT_RUN'
            observed = 'NOT_RUN'
            detail = 'Runner could not create a junction; directory reparse-point fixture unavailable.'
        })
    }
}
finally {
    if (Test-Path -LiteralPath $temporaryRoot) {
        Remove-Item -LiteralPath $temporaryRoot -Recurse -Force
    }
}

if ($passedCount -ne $caseCount -or $caseCount -lt 11) {
    throw "Package manifest tests incomplete: $passedCount/$caseCount cases."
}
$reportRoot = Join-Path $repositoryRoot 'Build/PowerShellEvidence'
[System.IO.Directory]::CreateDirectory($reportRoot) | Out-Null
$reportPath = Join-Path $reportRoot 'RuntimePackageManifestTests.json'
$report = [pscustomobject]@{
    schema = 'sharnou-runtime-package-manifest-tests/1'
    outcome = 'PASS'
    testedScript = 'tools/new-runtime-package-manifest.ps1'
    testCount = $caseCount
    passed = $passedCount
    failed = 0
    notRun = @($caseResults | Where-Object { $_.observed -eq 'NOT_RUN' }).Count
    cases = @($caseResults)
}
[System.IO.File]::WriteAllText($reportPath, ($report | ConvertTo-Json -Depth 8), [System.Text.UTF8Encoding]::new($false))
Write-Host 'RUNTIME_PACKAGE_MANIFEST_TESTS=PASS'
Write-Host "RUNTIME_PACKAGE_MANIFEST_CASES=$passedCount/$caseCount"
Write-Host "RUNTIME_PACKAGE_MANIFEST_REPORT=$reportPath"
