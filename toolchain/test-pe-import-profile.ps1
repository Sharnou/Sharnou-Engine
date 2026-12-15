[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$lockPath = Join-Path $PSScriptRoot 'compiler.lock.json'
$verifierPath = Join-Path $PSScriptRoot 'vendor\Tools\SharnouPEVerify.ps1'
$enginePath = Join-Path $repo 'Build\Runtime\SharnouEngine.exe'
$verificationPath = Join-Path $repo 'Build\Runtime\SharnouEngine.Verify.exe'
$evidenceRoot = Join-Path $repo 'Build\Evidence'
$reportPath = Join-Path $evidenceRoot 'PeImportProfileTests.json'

foreach ($required in @($lockPath, $verifierPath, $enginePath, $verificationPath)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Required PE import-profile test input is missing: $required"
    }
}

$lock = Get-Content -LiteralPath $lockPath -Raw | ConvertFrom-Json
if ([string]$lock.pe_import_profile.schema -cne 'sharnou-pe-import-profile/1') {
    throw 'Compiler lock does not contain the expected PE import profile.'
}

$tempRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('sharnou-pe-profile-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tempRoot -Force | Out-Null
$passed = 0
$failed = 0
$results = [System.Collections.Generic.List[object]]::new()

function Record-Result {
    param([string]$Name, [bool]$Success, [string]$Detail = '')
    if ($Success) {
        $script:passed++
        $script:results.Add([pscustomobject]@{name=$Name;outcome='PASS'})
        Write-Host "PASS: $Name" -ForegroundColor Green
    } else {
        $script:failed++
        $script:results.Add([pscustomobject]@{name=$Name;outcome='FAIL';detail=$Detail})
        Write-Host "FAIL: $Name - $Detail" -ForegroundColor Red
    }
}

function Invoke-ExpectedPass {
    param([string]$Name, [string]$BinaryPath)
    $success = $false
    $detail = ''
    try {
        $output = & $script:verifierPath -Path $BinaryPath -ImportProfilePath $script:lockPath *>&1 | Out-String
        if ($output -notmatch 'PE verifier:\s*PASS') {
            throw "PE verifier did not emit PASS. Output: $output"
        }
        $success = $true
    } catch {
        $detail = [string]$_.Exception.Message
    }
    Record-Result -Name $Name -Success $success -Detail $detail
}

function Invoke-ExpectedReject {
    param(
        [string]$Name,
        [string]$BinaryPath,
        [string]$ProfilePath,
        [string]$ExpectedError
    )
    $rejected = $false
    $detail = ''
    try {
        $null = & $script:verifierPath -Path $BinaryPath -ImportProfilePath $ProfilePath *>&1
    } catch {
        $detail = [string]$_.Exception.Message
        if ($detail.IndexOf($ExpectedError, [System.StringComparison]::OrdinalIgnoreCase) -ge 0) {
            $rejected = $true
        } else {
            $detail = "Unexpected verifier failure. Expected marker '$ExpectedError'; actual: $detail"
        }
    }
    if (-not $rejected -and [string]::IsNullOrWhiteSpace($detail)) {
        $detail = 'Verifier returned normally for a deliberately mismatched import profile.'
    }
    Record-Result -Name $Name -Success $rejected -Detail $detail
}

function Write-LockFixture {
    param([object]$Document, [string]$Name)
    $path = Join-Path $script:tempRoot $Name
    $json = $Document | ConvertTo-Json -Depth 64
    [System.IO.File]::WriteAllText($path, $json, [System.Text.UTF8Encoding]::new($false))
    return $path
}

try {
    $script:verifierPath = $verifierPath
    $script:lockPath = $lockPath
    $script:tempRoot = $tempRoot

    Invoke-ExpectedPass -Name 'interactive Engine matches exact five-DLL/28-symbol profile' -BinaryPath $enginePath
    Invoke-ExpectedPass -Name 'bounded verification Engine matches exact five-DLL/28-symbol profile' -BinaryPath $verificationPath

    $wrongModuleJson = $lock | ConvertTo-Json -Depth 64
    $wrongModule = $wrongModuleJson | ConvertFrom-Json
    $wrongModule.pe_import_profile.import_modules[0] = 'UNEXPECTED.dll'
    $wrongModulePath = Write-LockFixture -Document $wrongModule -Name 'wrong-module.json'
    Invoke-ExpectedReject -Name 'unexpected DLL profile is rejected' -BinaryPath $enginePath -ProfilePath $wrongModulePath -ExpectedError 'Exact DLL import profile mismatch'

    $wrongApiJson = $lock | ConvertTo-Json -Depth 64
    $wrongApi = $wrongApiJson | ConvertFrom-Json
    $wrongApi.pe_import_profile.import_symbols[0] = 'UnexpectedApi'
    $wrongApiPath = Write-LockFixture -Document $wrongApi -Name 'wrong-api.json'
    Invoke-ExpectedReject -Name 'unexpected API profile is rejected' -BinaryPath $enginePath -ProfilePath $wrongApiPath -ExpectedError 'Exact API import profile mismatch'

    $wrongSchemaJson = $lock | ConvertTo-Json -Depth 64
    $wrongSchema = $wrongSchemaJson | ConvertFrom-Json
    $wrongSchema.pe_import_profile.schema = 'unsupported-import-profile/0'
    $wrongSchemaPath = Write-LockFixture -Document $wrongSchema -Name 'wrong-schema.json'
    Invoke-ExpectedReject -Name 'unsupported import profile schema is rejected' -BinaryPath $enginePath -ProfilePath $wrongSchemaPath -ExpectedError 'Unsupported pinned PE import profile schema'

    $report = [pscustomobject]@{
        schema = 'sharnou-pe-import-profile-tests/1'
        sourceSha = [string]$env:GITHUB_SHA
        profileSchema = [string]$lock.pe_import_profile.schema
        expectedDllCount = @($lock.pe_import_profile.import_modules).Count
        expectedApiCount = @($lock.pe_import_profile.import_symbols).Count
        passed = $passed
        failed = $failed
        total = $passed + $failed
        tests = @($results.ToArray())
    }
    New-Item -ItemType Directory -Path $evidenceRoot -Force | Out-Null
    $reportJson = $report | ConvertTo-Json -Depth 8
    [System.IO.File]::WriteAllText($reportPath, $reportJson, [System.Text.UTF8Encoding]::new($false))
    Write-Output $reportJson
    if ($failed -ne 0) { throw "PE import-profile regression tests failed: $failed of $($passed + $failed)." }
} finally {
    if (Test-Path -LiteralPath $tempRoot) {
        Remove-Item -LiteralPath $tempRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
