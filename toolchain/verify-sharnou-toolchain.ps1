[CmdletBinding()]
param(
    [string] $Compiler = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))

Write-Host '=== Sharnou compiler presence and compatibility boundary ===' -ForegroundColor Cyan

$candidates = @()
if (-not [string]::IsNullOrWhiteSpace($Compiler)) {
    $candidates += [System.IO.Path]::GetFullPath($Compiler)
}
else {
    $candidates += @(
        (Join-Path $Root 'toolchain\bin\sharnou-cxx.exe'),
        (Join-Path $Root 'toolchain\bin\sharnoucc.exe'),
        (Join-Path $Root 'Build\Toolchain\sharnou-cxx.exe'),
        (Join-Path $Root 'Build\Toolchain\sharnoucc.exe')
    )
}

$found = $candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
if (-not $found) {
    [pscustomobject]@{
        schema = 'sharnou-compiler-presence/1'
        outcome = 'DEFER'
        status = 'MISSING'
        compilerPath = $null
        compilerCliCompatibility = 'NOT_PROVEN'
        sourceLanguageCompatibility = 'NOT_PROVEN'
        engineBuildAuthorized = $false
        reason = 'No approved self-contained Sharnou compiler executable is present.'
    } | ConvertTo-Json -Compress
    Write-Host 'STATUS=MISSING' -ForegroundColor Yellow
    Write-Host 'COMPILER_CLI_COMPATIBILITY=NOT_PROVEN'
    Write-Host 'SOURCE_LANGUAGE_COMPATIBILITY=NOT_PROVEN'
    Write-Host 'ENGINE_BUILD_AUTHORIZED=false'
    Write-Host 'No external compiler will be downloaded.'
    exit 2
}

$bytes = [System.IO.File]::ReadAllBytes($found)
if ($bytes.Length -lt 0x40 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
    throw "Compiler candidate is not a structurally recognizable MZ PE image: $found"
}

$peOffset = [System.BitConverter]::ToInt32($bytes, 0x3C)
if ($peOffset -lt 0 -or ($peOffset + 24) -gt $bytes.Length) {
    throw "Compiler candidate PE header offset is outside the file: $found"
}
if ($bytes[$peOffset] -ne 0x50 -or $bytes[$peOffset + 1] -ne 0x45 -or
    $bytes[$peOffset + 2] -ne 0 -or $bytes[$peOffset + 3] -ne 0) {
    throw "Compiler candidate PE signature is invalid: $found"
}

$machine = [System.BitConverter]::ToUInt16($bytes, $peOffset + 4)
if ($machine -ne 0x8664) {
    throw ("Compiler candidate is not AMD64. Machine=0x{0:X4}" -f $machine)
}
$optionalHeaderSize = [System.BitConverter]::ToUInt16($bytes, $peOffset + 20)
$optionalHeaderOffset = $peOffset + 24
if ($optionalHeaderSize -lt 2 -or ($optionalHeaderOffset + $optionalHeaderSize) -gt $bytes.Length) {
    throw 'Compiler candidate optional header is truncated.'
}
$optionalMagic = [System.BitConverter]::ToUInt16($bytes, $optionalHeaderOffset)
if ($optionalMagic -ne 0x020B) {
    throw ("Compiler candidate is not PE32+. OptionalHeaderMagic=0x{0:X4}" -f $optionalMagic)
}

$file = Get-Item -LiteralPath $found
$hashStream = $null
$shaProvider = $null
try {
    $hashStream = [System.IO.File]::OpenRead($found)
    $shaProvider = [System.Security.Cryptography.SHA256]::Create()
    $sha256 = ([System.BitConverter]::ToString($shaProvider.ComputeHash($hashStream))).Replace('-', '').ToLowerInvariant()
}
finally {
    if ($null -ne $shaProvider) { $shaProvider.Dispose() }
    if ($null -ne $hashStream) { $hashStream.Dispose() }
}

# A valid AMD64 PE is only a binary-format observation. It does not prove that
# the file implements the pinned Sharnou source language or the Engine build CLI.
[pscustomobject]@{
    schema = 'sharnou-compiler-presence/1'
    outcome = 'DEFER'
    status = 'PRESENT_UNQUALIFIED'
    compilerPath = [System.IO.Path]::GetFullPath($found)
    sizeBytes = [long]$file.Length
    sha256 = $sha256
    peMachine = '0x8664'
    peOptionalHeader = '0x020B'
    compilerCliCompatibility = 'NOT_PROVEN'
    sourceLanguageCompatibility = 'NOT_PROVEN'
    engineBuildAuthorized = $false
    blockingGates = @('#83', '#88', '#89', '#76')
    reason = 'AMD64 PE identity does not establish Sharnou-language or Engine CLI compatibility.'
} | ConvertTo-Json -Depth 5 -Compress

Write-Host 'STATUS=PRESENT_UNQUALIFIED' -ForegroundColor Yellow
Write-Host 'PE_MACHINE=0x8664'
Write-Host 'PE_OPTIONAL_HEADER=0x020B'
Write-Host ("COMPILER_SHA256={0}" -f $sha256)
Write-Host 'COMPILER_CLI_COMPATIBILITY=NOT_PROVEN'
Write-Host 'SOURCE_LANGUAGE_COMPATIBILITY=NOT_PROVEN'
Write-Host 'ENGINE_BUILD_AUTHORIZED=false'
Write-Host 'A compiler/source compatibility qualification is required before any Engine build invocation.'
exit 3
