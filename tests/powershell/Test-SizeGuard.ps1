[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repositoryRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$guardPath = Join-Path $repositoryRoot 'tools/size_guard.ps1'
if (-not (Test-Path -LiteralPath $guardPath -PathType Leaf)) { throw "Size guard is missing: $guardPath" }

$temporaryRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("sharnou-size-guard-tests-" + [guid]::NewGuid().ToString('N'))
[System.IO.Directory]::CreateDirectory($temporaryRoot) | Out-Null
$caseResults = [System.Collections.Generic.List[object]]::new()
$caseCount = 0
$passedCount = 0

function Write-Utf8NoBom {
    param([string] $Path, [string] $Text)
    [System.IO.File]::WriteAllText($Path, $Text, [System.Text.UTF8Encoding]::new($false))
}

function New-TestBytes {
    param([int] $Length, [byte] $Seed = 11)
    $bytes = [byte[]]::new($Length)
    for ($i = 0; $i -lt $Length; $i++) { $bytes[$i] = [byte](($Seed + $i) % 251) }
    return ,$bytes
}

function Add-PackageBinary {
    param([string] $Root, [string] $RelativePath, [string] $Kind, [byte[]] $Bytes)
    $fullPath = Join-Path $Root ($RelativePath.Replace('/', [string][System.IO.Path]::DirectorySeparatorChar))
    $parent = [System.IO.Path]::GetDirectoryName($fullPath)
    [System.IO.Directory]::CreateDirectory($parent) | Out-Null
    [System.IO.File]::WriteAllBytes($fullPath, $Bytes)
    return @{
        path = $RelativePath
        kind = $Kind
        sizeBytes = [long]$Bytes.Length
        sha256 = (Get-FileHash -LiteralPath $fullPath -Algorithm SHA256).Hash.ToLowerInvariant()
    }
}

function Write-PackageManifest {
    param([string] $Root, [object[]] $Members, [string[]] $ExtraProperties = @())
    $manifest = [ordered]@{
        schema = 'sharnou-runtime-binary-package/1'
        packageId = 'SharnouEngine-test'
        members = @($Members)
    }
    foreach ($property in $ExtraProperties) { $manifest[$property] = 'unexpected' }
    $path = Join-Path $Root 'runtime-package.json'
    Write-Utf8NoBom -Path $path -Text ($manifest | ConvertTo-Json -Depth 8)
    return $path
}

function New-ValidFixture {
    param([string] $Root, [int] $ExecutableBytes = 8, [switch] $AddLibrary)
    $members = [System.Collections.Generic.List[object]]::new()
    $members.Add((Add-PackageBinary -Root $Root -RelativePath 'SharnouEngine.exe' -Kind 'exe' -Bytes (New-TestBytes -Length $ExecutableBytes)))
    if ($AddLibrary) {
        $members.Add((Add-PackageBinary -Root $Root -RelativePath 'runtime/EngineCore.dll' -Kind 'dll' -Bytes (New-TestBytes -Length 4 -Seed 71)))
    }
    return Write-PackageManifest -Root $Root -Members $members.ToArray()
}

function Invoke-GuardCase {
    param(
        [string] $Name,
        [string] $ManifestPath,
        [long] $LimitBytes = 16,
        [bool] $ExpectedPass = $false,
        [string] $ExpectedReportSchema = 'sharnou-runtime-binary-size-report/1'
    )
    $script:caseCount++
    $rejected = $false
    $failure = ''
    $output = $null
    try {
        $output = @(& $guardPath -ManifestPath $ManifestPath -LimitBytes $LimitBytes)
    }
    catch {
        $rejected = $true
        $failure = $_.Exception.Message
    }

    if ($ExpectedPass) {
        if ($rejected) { throw "CASE FAILED [$Name]: expected PASS but guard rejected input: $failure" }
        $joined = ($output -join [Environment]::NewLine).Trim()
        try { $report = ConvertFrom-Json -InputObject $joined -ErrorAction Stop }
        catch { throw "CASE FAILED [$Name]: success output was not valid JSON: $joined" }
        if ($report.outcome -cne 'PASS' -or $report.schema -cne $ExpectedReportSchema) {
            throw "CASE FAILED [$Name]: unexpected report outcome/schema."
        }
    }
    else {
        if (-not $rejected) { throw "CASE FAILED [$Name]: expected rejection but guard returned success." }
    }

    $script:passedCount++
    $script:caseResults.Add([pscustomobject]@{
        case = $Name
        expected = if ($ExpectedPass) { 'PASS' } else { 'REJECT' }
        observed = if ($rejected) { 'REJECT' } else { 'PASS' }
        detail = if ($rejected) { 'Observed expected fail-closed rejection.' } else { 'Validated manifest, binary closure, byte lengths and SHA-256.' }
    })
}

try {
    # Positive: a closed package containing the required executable and a DLL remains under the limit.
    $root = Join-Path $temporaryRoot 'valid-under-limit'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $manifest = New-ValidFixture -Root $root -ExecutableBytes 8 -AddLibrary
    Invoke-GuardCase -Name 'valid executable plus nested DLL under limit' -ManifestPath $manifest -LimitBytes 16 -ExpectedPass $true

    # Negative: the limit is exclusive, including an exact-boundary package.
    $root = Join-Path $temporaryRoot 'exact-limit'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $manifest = New-ValidFixture -Root $root -ExecutableBytes 16
    Invoke-GuardCase -Name 'exactly at exclusive size limit' -ManifestPath $manifest -LimitBytes 16

    $root = Join-Path $temporaryRoot 'over-limit'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $manifest = New-ValidFixture -Root $root -ExecutableBytes 17
    Invoke-GuardCase -Name 'over size limit' -ManifestPath $manifest -LimitBytes 16

    $root = Join-Path $temporaryRoot 'missing-manifest'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    Invoke-GuardCase -Name 'missing manifest' -ManifestPath (Join-Path $root 'runtime-package.json')

    $root = Join-Path $temporaryRoot 'empty-manifest'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $manifest = Join-Path $root 'runtime-package.json'
    Write-Utf8NoBom -Path $manifest -Text ''
    Invoke-GuardCase -Name 'empty manifest' -ManifestPath $manifest

    $root = Join-Path $temporaryRoot 'malformed-json'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $manifest = Join-Path $root 'runtime-package.json'
    Write-Utf8NoBom -Path $manifest -Text '{ this is not JSON'
    Invoke-GuardCase -Name 'malformed JSON' -ManifestPath $manifest

    $root = Join-Path $temporaryRoot 'invalid-utf8-manifest'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $manifest = Join-Path $root 'runtime-package.json'
    [System.IO.File]::WriteAllBytes($manifest, [byte[]]@(0x7B, 0x22, 0xFF, 0x22, 0x3A, 0x31, 0x7D))
    Invoke-GuardCase -Name 'invalid UTF-8 manifest bytes' -ManifestPath $manifest

    $root = Join-Path $temporaryRoot 'utf8-bom-manifest'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $manifest = Join-Path $root 'runtime-package.json'
    $jsonBytes = [System.Text.Encoding]::UTF8.GetBytes('{"schema":"sharnou-runtime-binary-package/1","packageId":"bom","members":[]}')
    $bomBytes = [byte[]]::new($jsonBytes.Length + 3)
    $bomBytes[0] = 0xEF
    $bomBytes[1] = 0xBB
    $bomBytes[2] = 0xBF
    [System.Array]::Copy($jsonBytes, 0, $bomBytes, 3, $jsonBytes.Length)
    [System.IO.File]::WriteAllBytes($manifest, $bomBytes)
    Invoke-GuardCase -Name 'UTF-8 BOM is rejected' -ManifestPath $manifest

    $root = Join-Path $temporaryRoot 'duplicate-json-property'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $duplicateJson = '{"schema":"sharnou-runtime-binary-package/1","schema":"sharnou-runtime-binary-package/1","packageId":"dup","members":[]}'
    $manifest = Join-Path $root 'runtime-package.json'
    Write-Utf8NoBom -Path $manifest -Text $duplicateJson
    Invoke-GuardCase -Name 'duplicate JSON member name' -ManifestPath $manifest

    $root = Join-Path $temporaryRoot 'empty-members'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $manifest = Write-PackageManifest -Root $root -Members @()
    Invoke-GuardCase -Name 'empty members array' -ManifestPath $manifest

    $root = Join-Path $temporaryRoot 'missing-member'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $members = @(@{ path='SharnouEngine.exe'; kind='exe'; sizeBytes=8; sha256=('0' * 64) })
    $manifest = Write-PackageManifest -Root $root -Members $members
    Invoke-GuardCase -Name 'manifest-listed executable missing' -ManifestPath $manifest

    $root = Join-Path $temporaryRoot 'duplicate-path'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $member = Add-PackageBinary -Root $root -RelativePath 'SharnouEngine.exe' -Kind 'exe' -Bytes (New-TestBytes -Length 8)
    $manifest = Write-PackageManifest -Root $root -Members @($member, $member)
    Invoke-GuardCase -Name 'duplicate manifest path' -ManifestPath $manifest

    $root = Join-Path $temporaryRoot 'duplicate-path-case'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $member = Add-PackageBinary -Root $root -RelativePath 'SharnouEngine.exe' -Kind 'exe' -Bytes (New-TestBytes -Length 8)
    $caseVariant = @{} + $member
    $caseVariant.path = 'sharnouengine.exe'
    $manifest = Write-PackageManifest -Root $root -Members @($member, $caseVariant)
    Invoke-GuardCase -Name 'case-insensitive duplicate manifest path' -ManifestPath $manifest

    $root = Join-Path $temporaryRoot 'traversal-path'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $outside = Join-Path $temporaryRoot 'outside.dll'
    [System.IO.File]::WriteAllBytes($outside, (New-TestBytes -Length 4))
    $exe = Add-PackageBinary -Root $root -RelativePath 'SharnouEngine.exe' -Kind 'exe' -Bytes (New-TestBytes -Length 8)
    $outsideMember = @{
        path = '../outside.dll'; kind='dll'; sizeBytes=4
        sha256 = (Get-FileHash -LiteralPath $outside -Algorithm SHA256).Hash.ToLowerInvariant()
    }
    $manifest = Write-PackageManifest -Root $root -Members @($exe, $outsideMember)
    Invoke-GuardCase -Name 'parent traversal path' -ManifestPath $manifest

    $root = Join-Path $temporaryRoot 'absolute-path'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $absoluteMember = @{ path = [System.IO.Path]::GetFullPath((Join-Path $root 'SharnouEngine.exe')); kind='exe'; sizeBytes=8; sha256=('0' * 64) }
    $manifest = Write-PackageManifest -Root $root -Members @($absoluteMember)
    Invoke-GuardCase -Name 'absolute member path' -ManifestPath $manifest

    $root = Join-Path $temporaryRoot 'byte-length-mismatch'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $member = Add-PackageBinary -Root $root -RelativePath 'SharnouEngine.exe' -Kind 'exe' -Bytes (New-TestBytes -Length 8)
    $member.sizeBytes = 9
    $manifest = Write-PackageManifest -Root $root -Members @($member)
    Invoke-GuardCase -Name 'declared byte length mismatch' -ManifestPath $manifest

    $root = Join-Path $temporaryRoot 'hash-mismatch'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $member = Add-PackageBinary -Root $root -RelativePath 'SharnouEngine.exe' -Kind 'exe' -Bytes (New-TestBytes -Length 8)
    $member.sha256 = '0' * 64
    $manifest = Write-PackageManifest -Root $root -Members @($member)
    Invoke-GuardCase -Name 'SHA-256 mismatch' -ManifestPath $manifest

    $root = Join-Path $temporaryRoot 'unlisted-binary'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $manifest = New-ValidFixture -Root $root -ExecutableBytes 8
    [System.IO.File]::WriteAllBytes((Join-Path $root 'Extra.dll'), (New-TestBytes -Length 4))
    Invoke-GuardCase -Name 'unlisted executable or DLL in package root' -ManifestPath $manifest

    $root = Join-Path $temporaryRoot 'missing-executable'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $member = Add-PackageBinary -Root $root -RelativePath 'EngineCore.dll' -Kind 'dll' -Bytes (New-TestBytes -Length 4)
    $manifest = Write-PackageManifest -Root $root -Members @($member)
    Invoke-GuardCase -Name 'required canonical executable absent' -ManifestPath $manifest

    $root = Join-Path $temporaryRoot 'wrong-kind'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $member = Add-PackageBinary -Root $root -RelativePath 'SharnouEngine.exe' -Kind 'dll' -Bytes (New-TestBytes -Length 8)
    $manifest = Write-PackageManifest -Root $root -Members @($member)
    Invoke-GuardCase -Name 'member kind and extension mismatch' -ManifestPath $manifest

    $root = Join-Path $temporaryRoot 'unknown-property'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $manifest = New-ValidFixture -Root $root -ExecutableBytes 8
    $text = [System.IO.File]::ReadAllText($manifest)
    $text = $text.TrimEnd() -replace '\}$', ',"extra":"not-allowed"}'
    Write-Utf8NoBom -Path $manifest -Text $text
    Invoke-GuardCase -Name 'unknown manifest property' -ManifestPath $manifest

    $root = Join-Path $temporaryRoot 'zero-size-limit'
    [System.IO.Directory]::CreateDirectory($root) | Out-Null
    $manifest = New-ValidFixture -Root $root -ExecutableBytes 8
    Invoke-GuardCase -Name 'zero size limit' -ManifestPath $manifest -LimitBytes 0
}
finally {
    if (Test-Path -LiteralPath $temporaryRoot) {
        Remove-Item -LiteralPath $temporaryRoot -Recurse -Force
    }
}

if ($passedCount -ne $caseCount -or $caseCount -lt 22) {
    throw "Size-guard tests incomplete: $passedCount/$caseCount cases."
}
$reportRoot = Join-Path $repositoryRoot 'Build/PowerShellEvidence'
[System.IO.Directory]::CreateDirectory($reportRoot) | Out-Null
$reportPath = Join-Path $reportRoot 'SizeGuardTests.json'
$report = [pscustomobject]@{
    schema = 'sharnou-size-guard-tests/1'
    outcome = 'PASS'
    testedScript = 'tools/size_guard.ps1'
    testCount = $caseCount
    passed = $passedCount
    failed = 0
    cases = @($caseResults)
}
Write-Utf8NoBom -Path $reportPath -Text ($report | ConvertTo-Json -Depth 8)
Write-Host "SIZE_GUARD_TESTS=PASS"
Write-Host "SIZE_GUARD_CASES=$passedCount/$caseCount"
Write-Host "SIZE_GUARD_REPORT=$reportPath"
