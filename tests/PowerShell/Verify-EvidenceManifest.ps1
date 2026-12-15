[CmdletBinding()]
param(
    [string] $EvidenceDirectory = (Join-Path $PSScriptRoot '..\..\Build\Evidence\PowerShell')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$directory = [System.IO.Path]::GetFullPath($EvidenceDirectory)
$manifestPath = Join-Path $directory 'Manifest.json'
if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
    throw 'PowerShell evidence manifest is missing.'
}

$expectedNames = @(
    'Environment.json',
    'SizeGuardTests.json',
    'PolicyTests.json',
    'GltfTransportTests.json',
    'RepositoryPolicy.json'
)
$manifestBytes = [System.IO.File]::ReadAllBytes($manifestPath)
if ($manifestBytes.Length -eq 0) { throw 'PowerShell evidence manifest is empty.' }
try {
    $manifestText = [System.Text.UTF8Encoding]::new($false, $true).GetString($manifestBytes)
    $manifest = $manifestText | ConvertFrom-Json -ErrorAction Stop
} catch {
    throw "PowerShell evidence manifest is invalid UTF-8 JSON: $($_.Exception.Message)"
}
if ([string]$manifest.schema -cne 'sharnou-powershell-evidence/1') {
    throw 'Unsupported PowerShell evidence manifest schema.'
}
if ([string]$manifest.sourceSha -cne [string]$env:GITHUB_SHA) {
    throw 'Evidence manifest source SHA does not match the executing workflow revision.'
}
if ($null -eq $manifest.files -or $manifest.files -isnot [System.Array] -or $manifest.files.Count -ne $expectedNames.Count) {
    throw "Evidence manifest must contain exactly $($expectedNames.Count) file records."
}

$seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
$verified = [System.Collections.Generic.List[object]]::new()
foreach ($record in $manifest.files) {
    $relative = [string]$record.path
    if ($relative -notin $expectedNames) { throw "Unexpected evidence manifest path: $relative" }
    if (-not $seen.Add($relative)) { throw "Duplicate evidence manifest path: $relative" }
    if ($null -eq $record.bytes -or [string]$record.sha256 -cnotmatch '^[0-9a-fA-F]{64}$') {
        throw "Malformed evidence record: $relative"
    }
    $path = Join-Path $directory $relative
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Evidence file is missing: $relative" }
    $item = Get-Item -LiteralPath $path -Force
    if ([long]$item.Length -ne [long]$record.bytes) { throw "Evidence byte count mismatch: $relative" }
    $hash = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($hash -cne ([string]$record.sha256).ToLowerInvariant()) { throw "Evidence SHA-256 mismatch: $relative" }
    $verified.Add([pscustomobject]@{path=$relative;bytes=[long]$item.Length;sha256=$hash})
}

$actualNames = @(Get-ChildItem -LiteralPath $directory -File -Force | ForEach-Object { $_.Name })
$expectedPackageNames = @($expectedNames + 'Manifest.json')
$actualPackageSet = @($actualNames | Sort-Object)
$expectedPackageSet = @($expectedPackageNames | Sort-Object)
$actualPackageSetText = [string]::Join('|', $actualPackageSet)
$expectedPackageSetText = [string]::Join('|', $expectedPackageSet)
if ($actualPackageSetText -cne $expectedPackageSetText) {
    throw "Evidence directory file-set closure mismatch. Actual=$($actualNames -join ', ')"
}

$environment = Get-Content -LiteralPath (Join-Path $directory 'Environment.json') -Raw | ConvertFrom-Json
if ([string]$environment.sourceSha -cne [string]$env:GITHUB_SHA) { throw 'Environment report source SHA mismatch.' }
$size = Get-Content -LiteralPath (Join-Path $directory 'SizeGuardTests.json') -Raw | ConvertFrom-Json
$policy = Get-Content -LiteralPath (Join-Path $directory 'PolicyTests.json') -Raw | ConvertFrom-Json
$gltf = Get-Content -LiteralPath (Join-Path $directory 'GltfTransportTests.json') -Raw | ConvertFrom-Json
$repository = Get-Content -LiteralPath (Join-Path $directory 'RepositoryPolicy.json') -Raw | ConvertFrom-Json
if ($size.schema -cne 'sharnou-size-guard-tests/1' -or $size.passed -ne 11 -or $size.failed -ne 0) {
    throw 'Evidence records do not prove the required 11/11 size-guard fixtures.'
}
if ($policy.schema -cne 'sharnou-policy-tests/1' -or $policy.passed -ne 11 -or $policy.failed -ne 0) {
    throw 'Evidence records do not prove the required 11/11 policy-validator fixtures.'
}
if ($gltf.schema -cne 'sharnou-gltf-transport-tests/1' -or $gltf.passed -ne 11 -or $gltf.failed -ne 0) {
    throw 'Evidence records do not prove the required 11/11 gzip-transport fixtures.'
}
if ($repository.schema -cne 'sharnou-policy-report/1' -or $repository.outcome -cne 'PASS' -or $repository.violationCount -ne 0) {
    throw 'Repository policy report is not a zero-violation PASS.'
}

$result = [pscustomobject]@{
    schema = 'sharnou-powershell-evidence-verification/1'
    outcome = 'PASS'
    sourceSha = [string]$env:GITHUB_SHA
    manifestSha256 = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
    verifiedFiles = @($verified.ToArray())
    verifiedCount = $verified.Count
    fixtureCounts = [pscustomobject]@{sizeGuard=$size.passed;policy=$policy.passed;gltfTransport=$gltf.passed}
    repositoryScannedFiles = $repository.scannedFiles
    violations = 0
}
Write-Output ($result | ConvertTo-Json -Depth 8 -Compress)
