[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$generator = Join-Path $repo 'tools\new-runtime-package-manifest.ps1'
$guard = Join-Path $repo 'tools\size_guard.ps1'
foreach ($required in @($generator, $guard)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Required package utility not found: $required"
    }
}

$temp = Join-Path ([System.IO.Path]::GetTempPath()) ('sharnou-package-manifest-tests-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp -Force | Out-Null
$script:passed = 0
$script:failed = 0
$script:failures = New-Object 'System.Collections.Generic.List[string]'
$results = New-Object 'System.Collections.Generic.List[object]'

function Add-TestResult {
    param([string]$Name, [bool]$ExpectedPass, [scriptblock]$Action)
    $actualPass = $false
    $errorText = ''
    try {
        & $Action
        $actualPass = $true
    } catch {
        $errorText = $_.Exception.Message
        $actualPass = $false
    }
    if ($actualPass -eq $ExpectedPass) { $script:passed++ }
    else {
        $script:failed++
        $script:failures.Add("$Name expected pass=$ExpectedPass actual pass=$actualPass error=$errorText")
    }
    $results.Add([pscustomobject]@{
        name = $Name
        expected = if ($ExpectedPass) { 'PASS' } else { 'REJECT' }
        actual = if ($actualPass) { 'PASS' } else { 'REJECT' }
        error = $errorText
    })
}

function New-PackageRoot {
    param([string]$Name, [bool]$IncludePrimary = $true)
    $root = Join-Path $temp $Name
    New-Item -ItemType Directory -Path $root -Force | Out-Null
    if ($IncludePrimary) {
        [System.IO.File]::WriteAllBytes((Join-Path $root 'SharnouEngine.exe'), [System.Text.Encoding]::UTF8.GetBytes('EXECUTABLE'))
    }
    [System.IO.File]::WriteAllBytes((Join-Path $root 'Runtime.dll'), [System.Text.Encoding]::UTF8.GetBytes('DLLDATA'))
    [System.IO.File]::WriteAllBytes((Join-Path $root 'config.bin'), [System.Text.Encoding]::UTF8.GetBytes('CONFIG'))
    return $root
}

try {
    $validRoot = New-PackageRoot -Name 'valid'
    $validManifest = Join-Path $temp 'valid.manifest.json'
    $generationReport = & $generator -PackageRoot $validRoot -OutputPath $validManifest
    $document = Get-Content -LiteralPath $validManifest -Raw | ConvertFrom-Json
    if ($generationReport.schema -cne 'sharnou-package-manifest-generation-report/1' -or
        $generationReport.outcome -cne 'PASS' -or
        $document.schema -cne 'sharnou-runtime-package/1' -or
        $document.members.Count -ne 3 -or
        @($document.members | Where-Object { $_.role -eq 'primary-executable' }).Count -ne 1) {
        throw 'Valid package manifest generation report or manifest fields were inconsistent.'
    }
    $script:passed++
    $results.Add([pscustomobject]@{name='valid-manifest-generation';expected='PASS';actual='PASS';error=''})

    Add-TestResult -Name 'generated-manifest-passes-size-guard' -ExpectedPass $true -Action {
        $null = & $guard -ManifestPath $validManifest -PackageRoot $validRoot -LimitBytes 1024
    }

    Add-TestResult -Name 'existing-manifest-atomically-replaced-and-backup-cleaned' -ExpectedPass $true -Action {
        $newData = [System.Text.Encoding]::UTF8.GetBytes('additional package data')
        [System.IO.File]::WriteAllBytes((Join-Path $validRoot 'additional.bin'), $newData)
        $updatedReport = & $generator -PackageRoot $validRoot -OutputPath $validManifest
        $updatedManifest = Get-Content -LiteralPath $validManifest -Raw | ConvertFrom-Json
        if ($updatedReport.outcome -cne 'PASS' -or
            $updatedManifest.members.Count -ne 4 -or
            @($updatedManifest.members | Where-Object { $_.path -eq 'additional.bin' }).Count -ne 1) {
            throw 'Existing manifest was not atomically replaced with the updated closed file set.'
        }
        if (Get-ChildItem -LiteralPath $temp -File -Filter '*.bak' -ErrorAction SilentlyContinue) {
            throw 'Manifest replacement left a backup file behind.'
        }
        $null = & $guard -ManifestPath $validManifest -PackageRoot $validRoot -LimitBytes 1024
    }

    $missingPrimary = New-PackageRoot -Name 'missing-primary' -IncludePrimary $false
    Add-TestResult -Name 'missing-primary-executable-rejected' -ExpectedPass $false -Action {
        & $generator -PackageRoot $missingPrimary -OutputPath (Join-Path $temp 'missing-primary.json')
    }

    $emptyRoot = Join-Path $temp 'empty'
    New-Item -ItemType Directory -Path $emptyRoot -Force | Out-Null
    Add-TestResult -Name 'empty-package-rejected' -ExpectedPass $false -Action {
        & $generator -PackageRoot $emptyRoot -OutputPath (Join-Path $temp 'empty.json')
    }

    Add-TestResult -Name 'manifest-output-inside-package-rejected' -ExpectedPass $false -Action {
        & $generator -PackageRoot $validRoot -OutputPath (Join-Path $validRoot 'manifest.json')
    }

    Add-TestResult -Name 'traversal-primary-path-rejected' -ExpectedPass $false -Action {
        & $generator -PackageRoot $validRoot -OutputPath (Join-Path $temp 'traversal.json') -PrimaryExecutable '../outside.exe'
    }

    $extraExeRoot = New-PackageRoot -Name 'extra-executable'
    [System.IO.File]::WriteAllText((Join-Path $extraExeRoot 'Helper.exe'), 'OTHER')
    Add-TestResult -Name 'additional-executable-rejected' -ExpectedPass $false -Action {
        & $generator -PackageRoot $extraExeRoot -OutputPath (Join-Path $temp 'extra.json')
    }

    $transportRoot = New-PackageRoot -Name 'transport-only-gzip'
    [System.IO.File]::WriteAllBytes((Join-Path $transportRoot 'scene.gltfz'), [System.Text.Encoding]::UTF8.GetBytes('GZIP-TRANSPORT'))
    Add-TestResult -Name 'transport-only-gltfz-rejected-by-manifest-producer' -ExpectedPass $false -Action {
        & $generator -PackageRoot $transportRoot -OutputPath (Join-Path $temp 'transport.json')
    }

    $guardTransportRoot = New-PackageRoot -Name 'guard-transport-only-gzip'
    [System.IO.File]::WriteAllBytes((Join-Path $guardTransportRoot 'scene.gltfz'), [System.Text.Encoding]::UTF8.GetBytes('GZIP-TRANSPORT'))
    $guardMembers = New-Object 'System.Collections.Generic.List[object]'
    foreach ($packageFile in @(Get-ChildItem -LiteralPath $guardTransportRoot -File -Recurse)) {
        $relativePath = $packageFile.FullName.Substring($guardTransportRoot.Length + 1).Replace([string][char]92, '/')
        $role = if ($packageFile.Extension -ieq '.exe') { 'primary-executable' } elseif ($packageFile.Extension -ieq '.dll') { 'runtime-dll' } else { 'runtime-data' }
        $guardMembers.Add([pscustomobject]@{
            path = $relativePath
            role = $role
            bytes = $packageFile.Length
            sha256 = (Get-FileHash -LiteralPath $packageFile.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
        })
    }
    $guardManifest = Join-Path $temp 'transport-manifest.json'
    $guardDocument = [pscustomobject]@{
        schema = 'sharnou-runtime-package/1'
        primaryExecutable = 'SharnouEngine.exe'
        members = @($guardMembers.ToArray())
    }
    [System.IO.File]::WriteAllText($guardManifest, ($guardDocument | ConvertTo-Json -Depth 8), [System.Text.UTF8Encoding]::new($false))
    Add-TestResult -Name 'transport-only-gltfz-rejected-by-size-guard' -ExpectedPass $false -Action {
        & $guard -ManifestPath $guardManifest -PackageRoot $guardTransportRoot -LimitBytes 4096
    }

    $outcome = [pscustomobject]@{
        schema = 'sharnou-package-manifest-tests/1'
        outcome = if ($script:failed -eq 0) { 'PASS' } else { 'FAIL' }
        passed = $script:passed
        failed = $script:failed
        total = $script:passed + $script:failed
        cases = @($results.ToArray())
        failures = @($script:failures.ToArray())
    }
    Write-Output ($outcome | ConvertTo-Json -Depth 10)
    if ($script:failed -ne 0) { throw "Package manifest generator tests failed: $($script:failed) failure(s)." }
} finally {
    if (Test-Path -LiteralPath $temp) {
        Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
    }
}
