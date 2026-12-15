[CmdletBinding()]
param(
    [string] $Compiler = '',
    [string] $ContractPath = (Join-Path $PSScriptRoot 'sharnou-toolchain.contract.json'),
    [string] $ReportPath = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-VerificationResult {
    param(
        [Parameter(Mandatory = $true)][string] $Status,
        [Parameter(Mandatory = $true)][int] $ExitCode,
        [string] $Detail = '',
        [object] $Facts = $null
    )

    $result = [pscustomobject]@{
        schema = 'sharnou-toolchain-verification/2'
        status = $Status
        approved_for_engine_build = ($ExitCode -eq 0)
        exit_code = $ExitCode
        detail = $Detail
        facts = $Facts
    }
    $json = $result | ConvertTo-Json -Depth 10
    Write-Output $json

    if (-not [string]::IsNullOrWhiteSpace($ReportPath)) {
        $fullReportPath = [System.IO.Path]::GetFullPath($ReportPath)
        $reportDirectory = Split-Path -Parent $fullReportPath
        if (-not (Test-Path -LiteralPath $reportDirectory -PathType Container)) {
            New-Item -ItemType Directory -Path $reportDirectory -Force | Out-Null
        }
        [System.IO.File]::WriteAllText($fullReportPath, $json + [Environment]::NewLine, [System.Text.UTF8Encoding]::new($false))
    }

    exit $ExitCode
}

function Read-Contract {
    param([Parameter(Mandatory = $true)][string] $Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Toolchain contract is missing: $Path"
    }
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -eq 0 -or $bytes.Length -gt 1048576) {
        throw 'Toolchain contract must contain between 1 byte and 1 MiB.'
    }
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        throw 'Toolchain contract must be UTF-8 without a BOM.'
    }
    $utf8 = [System.Text.UTF8Encoding]::new($false, $true)
    $text = $utf8.GetString($bytes)
    return ConvertFrom-Json -InputObject $text -ErrorAction Stop
}

function Get-PeObservation {
    param([Parameter(Mandatory = $true)][string] $Path)

    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -lt 0x40 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
        return [pscustomobject]@{ valid = $false; reason = 'MZ_SIGNATURE_MISSING'; file_bytes = $bytes.Length }
    }

    $peOffset = [BitConverter]::ToInt32($bytes, 0x3C)
    if ($peOffset -lt 0x40 -or ($peOffset + 24) -gt $bytes.Length) {
        return [pscustomobject]@{ valid = $false; reason = 'PE_HEADER_OUT_OF_BOUNDS'; file_bytes = $bytes.Length }
    }
    if ($bytes[$peOffset] -ne 0x50 -or $bytes[$peOffset + 1] -ne 0x45 -or
        $bytes[$peOffset + 2] -ne 0 -or $bytes[$peOffset + 3] -ne 0) {
        return [pscustomobject]@{ valid = $false; reason = 'PE_SIGNATURE_MISSING'; file_bytes = $bytes.Length }
    }

    $machine = [BitConverter]::ToUInt16($bytes, $peOffset + 4)
    $optionalHeaderSize = [BitConverter]::ToUInt16($bytes, $peOffset + 20)
    $optionalOffset = $peOffset + 24
    if ($optionalHeaderSize -lt 70 -or ($optionalOffset + $optionalHeaderSize) -gt $bytes.Length) {
        return [pscustomobject]@{ valid = $false; reason = 'OPTIONAL_HEADER_OUT_OF_BOUNDS'; file_bytes = $bytes.Length; machine = ('0x{0:X4}' -f $machine) }
    }

    $optionalMagic = [BitConverter]::ToUInt16($bytes, $optionalOffset)
    if ($optionalMagic -ne 0x020B) {
        return [pscustomobject]@{
            valid = $false
            reason = 'PE32_PLUS_REQUIRED'
            file_bytes = $bytes.Length
            machine = ('0x{0:X4}' -f $machine)
            optional_magic = ('0x{0:X4}' -f $optionalMagic)
        }
    }

    $subsystem = [BitConverter]::ToUInt16($bytes, $optionalOffset + 68)
    return [pscustomobject]@{
        valid = $true
        file_bytes = $bytes.Length
        sha256 = (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
        pe_offset = $peOffset
        machine = ('0x{0:X4}' -f $machine)
        optional_magic = ('0x{0:X4}' -f $optionalMagic)
        subsystem = $subsystem
        amd64 = ($machine -eq 0x8664)
        pe32_plus = $true
    }
}

try {
    $contract = Read-Contract -Path $ContractPath
} catch {
    Write-VerificationResult -Status 'INVALID_CONTRACT' -ExitCode 5 -Detail $_.Exception.Message
}

if ($contract.schema -cne 'sharnou-toolchain-contract/3') {
    Write-VerificationResult -Status 'UNSUPPORTED_CONTRACT_SCHEMA' -ExitCode 5 -Detail 'Expected sharnou-toolchain-contract/3.'
}
if ($null -eq $contract.compiler -or $contract.compiler.required -ne $true -or
    $contract.compiler.download_if_missing -ne $false -or
    $contract.compiler.fail_closed_if_missing -ne $true) {
    Write-VerificationResult -Status 'INVALID_COMPILER_POLICY' -ExitCode 5 -Detail 'Compiler required/download/fail-closed policy is absent or inconsistent.'
}

$candidates = New-Object 'System.Collections.Generic.List[string]'
if (-not [string]::IsNullOrWhiteSpace($Compiler)) {
    $candidates.Add([System.IO.Path]::GetFullPath($Compiler))
} else {
    $root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
    foreach ($candidate in @(
        (Join-Path $root 'toolchain\bin\sharnou-cxx.exe'),
        (Join-Path $root 'toolchain\bin\sharnoucc.exe'),
        (Join-Path $root 'Build\Toolchain\sharnou-cxx.exe'),
        (Join-Path $root 'Build\Toolchain\sharnoucc.exe')
    )) {
        $candidates.Add($candidate)
    }
}
$found = $candidates.ToArray() | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1

if ($null -eq $found) {
    Write-VerificationResult -Status 'MISSING_COMPILER' -ExitCode 2 -Detail 'No self-contained Sharnou compiler binary exists in an approved location. No external compiler will be downloaded.'
}

try {
    $pe = Get-PeObservation -Path $found
} catch {
    Write-VerificationResult -Status 'PE_INSPECTION_FAILED' -ExitCode 3 -Detail $_.Exception.Message
}
if (-not $pe.valid) {
    Write-VerificationResult -Status 'INVALID_PE' -ExitCode 3 -Detail ('Compiler candidate is not a bounded PE32+ image: ' + $pe.reason) -Facts ([pscustomobject]@{
        compiler_path = $found
        pe_observation = $pe
    })
}
if (-not $pe.amd64) {
    Write-VerificationResult -Status 'WRONG_MACHINE' -ExitCode 3 -Detail 'Compiler candidate is not AMD64.' -Facts ([pscustomobject]@{
        compiler_path = $found
        pe_observation = $pe
    })
}

$compilerPolicy = $contract.compiler
$requiredCompilerFields = @(
    'source_language',
    'current_engine_source_language',
    'expected_engine_source_language',
    'expected_cli_profile',
    'cli_contract_qualified',
    'source_language_compatibility_qualified',
    'abi_ffi_qualified',
    'engine_vertical_slice_qualified',
    'product_build_authorized',
    'approved_sha256',
    'qualification_source_sha',
    'qualification_evidence',
    'blocking_issues'
)
foreach ($fieldName in $requiredCompilerFields) {
    if ($null -eq $compilerPolicy.PSObject.Properties[$fieldName]) {
        Write-VerificationResult -Status 'INVALID_COMPATIBILITY_CONTRACT' -ExitCode 5 -Detail "Required compiler contract field is missing: $fieldName"
    }
}

$flagNames = @(
    'cli_contract_qualified',
    'source_language_compatibility_qualified',
    'abi_ffi_qualified',
    'engine_vertical_slice_qualified',
    'product_build_authorized'
)
foreach ($flagName in $flagNames) {
    $flagValue = $compilerPolicy.$flagName
    if ($flagValue -isnot [bool]) {
        Write-VerificationResult -Status 'INVALID_COMPATIBILITY_FLAGS' -ExitCode 5 -Detail "Compiler qualification flag must be a JSON boolean: $flagName"
    }
}

if ([string]$compilerPolicy.source_language -cne [string]$compilerPolicy.expected_engine_source_language) {
    Write-VerificationResult -Status 'BLOCKED_COMPILER_LANGUAGE_PROFILE_MISMATCH' -ExitCode 4 -Detail 'The declared compiler source language does not match the contract engine source language.'
}
if ([string]$compilerPolicy.current_engine_source_language -cne [string]$compilerPolicy.expected_engine_source_language) {
    Write-VerificationResult -Status 'BLOCKED_ENGINE_SOURCE_LANGUAGE_MISMATCH' -ExitCode 4 -Detail 'The current Engine source tree is not in the compiler contract source language; a PE identity cannot authorize this build.' -Facts ([pscustomobject]@{
        compiler_path = $found
        pe_observation = $pe
        source_language = $compilerPolicy.source_language
        current_engine_source_language = $compilerPolicy.current_engine_source_language
        expected_engine_source_language = $compilerPolicy.expected_engine_source_language
        expected_cli_profile = $compilerPolicy.expected_cli_profile
        blocking_issues = @($compilerPolicy.blocking_issues)
    })
}
if ([string]$compilerPolicy.expected_cli_profile -cne 'sharnou-engine-native-driver/1') {
    Write-VerificationResult -Status 'BLOCKED_UNRECOGNIZED_CLI_PROFILE' -ExitCode 4 -Detail 'The compiler CLI profile is not the registered Sharnou Engine native-driver profile.'
}
if ($compilerPolicy.blocking_issues -isnot [System.Array] -or $compilerPolicy.blocking_issues.Count -gt 0) {
    Write-VerificationResult -Status 'BLOCKED_QUALIFICATION_ISSUES_OPEN' -ExitCode 4 -Detail 'Compiler/build qualification issues remain open or the blocking issue list is malformed.' -Facts ([pscustomobject]@{
        blocking_issues = @($compilerPolicy.blocking_issues)
    })
}

$compatibilityFlags = @(
    $compilerPolicy.cli_contract_qualified,
    $compilerPolicy.source_language_compatibility_qualified,
    $compilerPolicy.abi_ffi_qualified,
    $compilerPolicy.engine_vertical_slice_qualified,
    $compilerPolicy.product_build_authorized
)
if ($compatibilityFlags -contains $false) {
    Write-VerificationResult -Status 'BLOCKED_COMPATIBILITY_UNQUALIFIED' -ExitCode 4 -Detail 'The candidate has a valid AMD64 PE32+ identity, but source-language, CLI, ABI/FFI, native vertical-slice and product-build qualification are not all accepted.' -Facts ([pscustomobject]@{
        compiler_path = $found
        pe_observation = $pe
        compiler_source_language = $compilerPolicy.source_language
        current_engine_source_language = $compilerPolicy.current_engine_source_language
        expected_engine_source_language = $compilerPolicy.expected_engine_source_language
        expected_cli_profile = $compilerPolicy.expected_cli_profile
        blocking_issues = @($compilerPolicy.blocking_issues)
        compatibility_flags = [pscustomobject]@{
            cli_contract_qualified = $compilerPolicy.cli_contract_qualified
            source_language_compatibility_qualified = $compilerPolicy.source_language_compatibility_qualified
            abi_ffi_qualified = $compilerPolicy.abi_ffi_qualified
            engine_vertical_slice_qualified = $compilerPolicy.engine_vertical_slice_qualified
            product_build_authorized = $compilerPolicy.product_build_authorized
        }
    })
}

$approvedHash = [string]$compilerPolicy.approved_sha256
if ($approvedHash -notmatch '^[0-9A-Fa-f]{64}$' -or $approvedHash.ToLowerInvariant() -cne $pe.sha256) {
    Write-VerificationResult -Status 'APPROVED_COMPILER_HASH_MISSING_OR_MISMATCHED' -ExitCode 6 -Detail 'A fully qualified compiler requires an exact approved SHA-256 matching the candidate binary.' -Facts ([pscustomobject]@{
        compiler_path = $found
        actual_sha256 = $pe.sha256
        approved_sha256 = $compilerPolicy.approved_sha256
        pe_observation = $pe
    })
}

if ([string]$compilerPolicy.qualification_source_sha -notmatch '^[0-9a-fA-F]{40}$' -or
    [string]::IsNullOrWhiteSpace([string]$compilerPolicy.qualification_evidence)) {
    Write-VerificationResult -Status 'COMPILER_QUALIFICATION_EVIDENCE_MISSING' -ExitCode 6 -Detail 'A compiler approval pin must be bound to a 40-hex source commit and a non-empty qualification evidence reference.'
}

Write-VerificationResult -Status 'COMPATIBILITY_RECORD_MATCHED' -ExitCode 0 -Detail 'The pinned compiler hash and qualification record match the contract. This is an eligibility check; the actual Engine build and final executable still require their own build/import/runtime qualification.' -Facts ([pscustomobject]@{
    compiler_path = $found
    pe_observation = $pe
    qualification_source_sha = $compilerPolicy.qualification_source_sha
    qualification_evidence = $compilerPolicy.qualification_evidence
})
