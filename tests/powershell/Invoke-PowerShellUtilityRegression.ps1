[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repositoryRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$evidenceRoot = Join-Path $repositoryRoot 'Build/PowerShellEvidence'
[System.IO.Directory]::CreateDirectory($evidenceRoot) | Out-Null

function Get-GitBlobSha1 {
    param([Parameter(Mandatory = $true)][string] $Path)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $header = [System.Text.Encoding]::ASCII.GetBytes("blob $($bytes.Length)$([char]0)")
    $blobBytes = [byte[]]::new($header.Length + $bytes.Length)
    [System.Buffer]::BlockCopy($header, 0, $blobBytes, 0, $header.Length)
    [System.Buffer]::BlockCopy($bytes, 0, $blobBytes, $header.Length, $bytes.Length)
    $sha1 = [System.Security.Cryptography.SHA1]::Create()
    try {
        return ([System.BitConverter]::ToString($sha1.ComputeHash($blobBytes))).Replace('-', '').ToLowerInvariant()
    }
    finally {
        $sha1.Dispose()
    }
}

$testSuites = @(
    [pscustomobject]@{
        path = 'tests/powershell/Test-SizeGuard.ps1'
        report = 'Build/PowerShellEvidence/SizeGuardTests.json'
        schema = 'sharnou-size-guard-tests/1'
        minimum = 20
    },
    [pscustomobject]@{
        path = 'tests/powershell/Test-PolicyGuard.ps1'
        report = 'Build/PowerShellEvidence/PolicyGuardTests.json'
        schema = 'sharnou-policy-guard-tests/1'
        minimum = 14
    },
    [pscustomobject]@{
        path = 'tests/powershell/Test-GltfTransport.ps1'
        report = 'Build/PowerShellEvidence/GltfTransportTests.json'
        schema = 'sharnou-gltf-transport-tests/1'
        minimum = 16
    },
    [pscustomobject]@{
        path = 'tests/powershell/Test-RuntimePackageManifest.ps1'
        report = 'Build/PowerShellEvidence/RuntimePackageManifestTests.json'
        schema = 'sharnou-runtime-package-manifest-tests/1'
        minimum = 11
    },
    [pscustomobject]@{
        path = 'tests/powershell/Test-ToolchainBoundary.ps1'
        report = 'Build/PowerShellEvidence/ToolchainBoundaryTests.json'
        schema = 'sharnou-toolchain-boundary-tests/1'
        minimum = 8
    }
)

$reports = [System.Collections.Generic.List[object]]::new()
foreach ($suite in $testSuites) {
    $scriptPath = Join-Path $repositoryRoot $suite.path
    if (-not (Test-Path -LiteralPath $scriptPath -PathType Leaf)) {
        throw "Regression suite is missing: $($suite.path)"
    }

    Write-Host ("=== Running {0} ===" -f $suite.path) -ForegroundColor Cyan
    & $scriptPath

    $reportPath = Join-Path $repositoryRoot ($suite.report.Replace('/', [string][System.IO.Path]::DirectorySeparatorChar))
    if (-not (Test-Path -LiteralPath $reportPath -PathType Leaf)) {
        throw "Regression report is missing: $($suite.report)"
    }
    $reportText = [System.IO.File]::ReadAllText($reportPath, [System.Text.Encoding]::UTF8)
    $report = $null
    try { $report = ConvertFrom-Json -InputObject $reportText -ErrorAction Stop }
    catch { throw "Regression report is not valid JSON: $($suite.report): $($_.Exception.Message)" }

    if ($report.schema -cne $suite.schema -or
        $report.outcome -cne 'PASS' -or
        [int]$report.passed -ne [int]$report.testCount -or
        [int]$report.failed -ne 0 -or
        [int]$report.testCount -lt [int]$suite.minimum) {
        throw "Regression report failed independent summary validation: $($suite.report)"
    }

    $reports.Add([pscustomobject]@{
        path = $suite.report
        schema = [string]$report.schema
        outcome = [string]$report.outcome
        testCount = [int]$report.testCount
        passed = [int]$report.passed
        failed = [int]$report.failed
        sha256 = (Get-FileHash -LiteralPath $reportPath -Algorithm SHA256).Hash.ToLowerInvariant()
    })
}

$inputPaths = @(
    'tools/size_guard.ps1',
    'tools/sharnou-policy.ps1',
    'tools/sharnou-policy.rules.json',
    'tools/sharnou-gltf-pack.ps1',
    'tools/new-runtime-package-manifest.ps1',
    'toolchain/verify-sharnou-toolchain.ps1',
    'toolchain/build-sharnou-engine.ps1',
    'tests/powershell/Test-SizeGuard.ps1',
    'tests/powershell/Test-PolicyGuard.ps1',
    'tests/powershell/Test-GltfTransport.ps1',
    'tests/powershell/Test-RuntimePackageManifest.ps1',
    'tests/powershell/Test-ToolchainBoundary.ps1',
    'tests/powershell/Invoke-PowerShellUtilityRegression.ps1',
    '.github/workflows/powershell-utilities.yml'
)

$sourceFacts = [System.Collections.Generic.List[object]]::new()
foreach ($relativePath in $inputPaths) {
    $fullPath = Join-Path $repositoryRoot ($relativePath.Replace('/', [string][System.IO.Path]::DirectorySeparatorChar))
    if (-not (Test-Path -LiteralPath $fullPath -PathType Leaf)) {
        throw "Evidence input is missing: $relativePath"
    }
    $file = Get-Item -LiteralPath $fullPath
    $sourceFacts.Add([pscustomobject]@{
        path = $relativePath
        sizeBytes = [long]$file.Length
        sha256 = (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256).Hash.ToLowerInvariant()
        gitBlobSha1 = Get-GitBlobSha1 -Path $fullPath
    })
}

$os = Get-CimInstance -ClassName Win32_OperatingSystem
$sourceSha = if ($env:GITHUB_SHA) { [string]$env:GITHUB_SHA } else { 'NOT_PROVIDED' }
$evidence = [pscustomobject]@{
    schema = 'sharnou-powershell-utility-evidence/1'
    outcome = 'PASS'
    sourceSha = $sourceSha
    runner = [pscustomobject]@{
        osCaption = $os.Caption
        osVersion = $os.Version
        osBuild = $os.BuildNumber
        powerShellVersion = $PSVersionTable.PSVersion.ToString()
        powerShellEdition = $PSVersionTable.PSEdition
        architecture = if ($env:RUNNER_ARCH) { $env:RUNNER_ARCH } else { [System.Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString() }
    }
    sourceInputs = @($sourceFacts)
    testReports = @($reports)
    totalAssertions = [int](($reports | Measure-Object -Property passed -Sum).Sum)
    failedAssertions = 0
}
$evidencePath = Join-Path $evidenceRoot 'PowerShellUtilityEvidence.json'
[System.IO.File]::WriteAllText($evidencePath, ($evidence | ConvertTo-Json -Depth 10), [System.Text.UTF8Encoding]::new($false))

Write-Host 'POWERSHELL_UTILITY_REGRESSION=PASS' -ForegroundColor Green
Write-Host ("POWERSHELL_UTILITY_SOURCE_INPUTS={0}" -f $sourceFacts.Count)
Write-Host ("POWERSHELL_UTILITY_REPORTS={0}" -f $reports.Count)
Write-Host ("POWERSHELL_UTILITY_ASSERTIONS={0}" -f $evidence.totalAssertions)
Write-Host ("POWERSHELL_UTILITY_EVIDENCE={0}" -f $evidencePath)
