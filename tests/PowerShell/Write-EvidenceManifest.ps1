[CmdletBinding()]
param(
    [string] $EvidenceDirectory = (Join-Path $PSScriptRoot '..\..\Build\Evidence\PowerShell')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$directory = [System.IO.Path]::GetFullPath($EvidenceDirectory)
if (-not (Test-Path -LiteralPath $directory -PathType Container)) {
    throw "PowerShell evidence directory is missing: $directory"
}

$expected = @(
    'Environment.json',
    'SizeGuardTests.json',
    'PolicyTests.json',
    'GltfTransportTests.json',
    'RepositoryPolicy.json'
)
$actual = @(Get-ChildItem -LiteralPath $directory -File -Force | ForEach-Object { $_.Name })
$actualSet = @($actual | Sort-Object)
$expectedSet = @($expected | Sort-Object)
$actualSetText = [string]::Join('|', $actualSet)
$expectedSetText = [string]::Join('|', $expectedSet)
if ($actualSetText -cne $expectedSetText) {
    throw "Unexpected PowerShell evidence file set. Expected=$($expected -join ', ') Actual=$($actual -join ', ')"
}

$records = [System.Collections.Generic.List[object]]::new()
foreach ($name in $expected) {
    $path = Join-Path $directory $name
    $item = Get-Item -LiteralPath $path -Force
    $records.Add([pscustomobject]@{
        path = $name
        bytes = [long]$item.Length
        sha256 = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    })
}
$manifest = [pscustomobject]@{
    schema = 'sharnou-powershell-evidence/1'
    sourceSha = [string]$env:GITHUB_SHA
    files = @($records.ToArray())
}
$manifestPath = Join-Path $directory 'Manifest.json'
$json = $manifest | ConvertTo-Json -Depth 8
[System.IO.File]::WriteAllText($manifestPath, $json, [System.Text.UTF8Encoding]::new($false))
$manifestHash = (Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
Write-Output ([pscustomobject]@{
    schema = 'sharnou-powershell-evidence-manifest-result/1'
    manifestPath = $manifestPath
    manifestSha256 = $manifestHash
    recordCount = $records.Count
    sourceSha = [string]$env:GITHUB_SHA
} | ConvertTo-Json -Depth 5 -Compress)
