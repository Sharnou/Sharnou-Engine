[CmdletBinding()]
param(
    [string] $Compiler = '',
    [string] $ContractPath = (Join-Path $PSScriptRoot 'sharnou-toolchain.contract.json'),
    [string] $LockPath = (Join-Path $PSScriptRoot 'compiler.lock.json')
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Write-CompilerGateBlocked {
    param(
        [Parameter(Mandatory = $true)][string] $Code,
        [Parameter(Mandatory = $true)][string] $Message,
        [Parameter(Mandatory = $true)][int] $ExitCode
    )
    Write-Host 'COMPILER_GATE_STATUS=BLOCKED' -ForegroundColor Yellow
    Write-Host "COMPILER_GATE_CODE=$Code"
    Write-Host "COMPILER_GATE_MESSAGE=$Message"
    exit $ExitCode
}

function Get-CompilerPeMachine {
    param([Parameter(Mandatory = $true)][byte[]] $Bytes)

    if ($Bytes.Length -lt 0x40 -or $Bytes[0] -ne 0x4D -or $Bytes[1] -ne 0x5A) {
        return [pscustomobject]@{ valid = $false; machine = 0; reason = 'MISSING_OR_INVALID_MZ_HEADER' }
    }
    $peOffset = [BitConverter]::ToInt32($Bytes, 0x3C)
    if ($peOffset -lt 0 -or ($peOffset + 6) -gt $Bytes.Length) {
        return [pscustomobject]@{ valid = $false; machine = 0; reason = 'PE_HEADER_OFFSET_OUT_OF_RANGE' }
    }
    if ($Bytes[$peOffset] -ne 0x50 -or $Bytes[$peOffset + 1] -ne 0x45 -or
        $Bytes[$peOffset + 2] -ne 0 -or $Bytes[$peOffset + 3] -ne 0) {
        return [pscustomobject]@{ valid = $false; machine = 0; reason = 'PE_SIGNATURE_INVALID' }
    }
    return [pscustomobject]@{
        valid = $true
        machine = [int][BitConverter]::ToUInt16($Bytes, $peOffset + 4)
        reason = ''
    }
}

try {
    $contractFullPath = [System.IO.Path]::GetFullPath($ContractPath)
    $lockFullPath = [System.IO.Path]::GetFullPath($LockPath)

    if (-not (Test-Path -LiteralPath $contractFullPath -PathType Leaf)) {
        Write-CompilerGateBlocked -Code 'TOOLCHAIN_CONTRACT_MISSING' -Message "Toolchain contract is missing: $contractFullPath" -ExitCode 7
    }
    if (-not (Test-Path -LiteralPath $lockFullPath -PathType Leaf)) {
        Write-CompilerGateBlocked -Code 'COMPILER_LOCK_MISSING' -Message "Pinned compiler lock is missing: $lockFullPath" -ExitCode 7
    }

    try {
        $contract = Get-Content -LiteralPath $contractFullPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        $lock = Get-Content -LiteralPath $lockFullPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
    }
    catch {
        Write-CompilerGateBlocked -Code 'TOOLCHAIN_METADATA_INVALID' -Message $_.Exception.Message -ExitCode 7
    }

    if ($contract.schema -cne 'sharnou-toolchain-contract/3') {
        Write-CompilerGateBlocked -Code 'TOOLCHAIN_CONTRACT_SCHEMA_UNSUPPORTED' -Message "Expected sharnou-toolchain-contract/3; found '$($contract.schema)'." -ExitCode 7
    }
    if ($lock.schema -cne 'sharnou-engine-compiler-lock/1') {
        Write-CompilerGateBlocked -Code 'COMPILER_LOCK_SCHEMA_UNSUPPORTED' -Message "Expected sharnou-engine-compiler-lock/1; found '$($lock.schema)'." -ExitCode 7
    }

    $contractCompiler = $contract.compiler
    $lockCompiler = $lock.compiler
    $identityMatches =
        ($contractCompiler.source_repository -ceq $lockCompiler.repository) -and
        ($contractCompiler.source_commit -ceq $lockCompiler.commit) -and
        ($contractCompiler.source_entry -ceq $lockCompiler.source.entry) -and
        ($contractCompiler.source_blob_sha1 -ceq $lockCompiler.source.git_blob_sha1) -and
        ($contractCompiler.source_language -ceq $lockCompiler.source.language) -and
        ($contractCompiler.cli_profile -ceq $lockCompiler.command_line.profile) -and
        ($contractCompiler.engine_entry_source -ceq $lockCompiler.engine_compatibility.source_path) -and
        ($contractCompiler.engine_entry_language -ceq $lockCompiler.engine_compatibility.source_language) -and
        ($contractCompiler.engine_required_cli_profile -ceq $lockCompiler.engine_compatibility.required_profile) -and
        ($contractCompiler.engine_compatible -eq [bool]$lockCompiler.engine_compatibility.compatible) -and
        ($contractCompiler.compatibility_disposition -ceq $lockCompiler.engine_compatibility.disposition) -and
        ($contractCompiler.executable_available -eq ($lockCompiler.executable.status -ceq 'ACCEPTED')) -and
        ($contractCompiler.executable_sha256 -ceq $lockCompiler.executable.sha256) -and
        ($contractCompiler.executable_path -ceq $lockCompiler.executable.path)

    if (-not $identityMatches) {
        Write-CompilerGateBlocked -Code 'TOOLCHAIN_LOCK_CONTRACT_MISMATCH' -Message 'Compiler lock and toolchain contract do not describe the same source, language, CLI and compatibility state.' -ExitCode 7
    }

    if ($lockCompiler.repository -cne 'Sharnou/Sharnou-Compiler' -or
        $lockCompiler.commit -cnotmatch '^[0-9a-f]{40}$' -or
        $lockCompiler.source.entry -cne 'Stage0/SharnouCompiler.ps1' -or
        $lockCompiler.source.git_blob_sha1 -cnotmatch '^[0-9a-f]{40}$' -or
        $lockCompiler.source.language -cne 'Sharnou' -or
        $lockCompiler.command_line.profile -cne 'sharnou-stage0-powershell/1' -or
        @($lockCompiler.command_line.parameters).Count -ne 3 -or
        ($lockCompiler.command_line.parameters -join '|') -cne '-Source|-Output|-OutputKind' -or
        $lockCompiler.command_line.accepts_cpp -ne $false -or
        $contractCompiler.download_if_missing -ne $false -or
        $contractCompiler.fail_closed_if_missing -ne $true) {
        Write-CompilerGateBlocked -Code 'COMPILER_SOURCE_IDENTITY_INVALID' -Message 'Compiler source/Stage0 identity does not match the declared pin contract.' -ExitCode 7
    }

    if ($lock.policy.external_compilers -ne $false -or
        $lock.policy.automatic_downloads -ne $false -or
        $lock.policy.arbitrary_pe_substitution -ne $false -or
        $lock.policy.execute_unpinned_candidates -ne $false) {
        Write-CompilerGateBlocked -Code 'COMPILER_POLICY_WEAKENED' -Message 'The compiler lock weakens the no-external-tools or no-unpinned-execution policy.' -ExitCode 7
    }

    $approvedHash = [string]$lockCompiler.executable.sha256
    if ($null -ne $lockCompiler.executable.sha256 -and $approvedHash -notmatch '^[0-9a-fA-F]{64}$') {
        Write-CompilerGateBlocked -Code 'APPROVED_COMPILER_HASH_INVALID' -Message 'The compiler lock contains an invalid executable SHA-256.' -ExitCode 7
    }

    $candidatePaths = New-Object System.Collections.Generic.List[string]
    if (-not [string]::IsNullOrWhiteSpace($Compiler)) {
        $candidatePaths.Add([System.IO.Path]::GetFullPath($Compiler))
    } else {
        foreach ($candidate in @(
            (Join-Path (Split-Path -Parent $PSScriptRoot) 'toolchain\bin\sharnou-cxx.exe'),
            (Join-Path (Split-Path -Parent $PSScriptRoot) 'toolchain\bin\sharnoucc.exe'),
            (Join-Path (Split-Path -Parent $PSScriptRoot) 'Build\Toolchain\sharnou-cxx.exe'),
            (Join-Path (Split-Path -Parent $PSScriptRoot) 'Build\Toolchain\sharnoucc.exe')
        )) {
            $candidatePaths.Add($candidate)
        }
    }

    $candidate = $null
    foreach ($candidatePath in $candidatePaths) {
        if (Test-Path -LiteralPath $candidatePath -PathType Leaf) {
            $candidate = $candidatePath
            break
        }
    }

    Write-Host "COMPILER_SOURCE_REPOSITORY=$($lockCompiler.repository)"
    Write-Host "COMPILER_SOURCE_COMMIT=$($lockCompiler.commit)"
    Write-Host "COMPILER_STAGE0_BLOB=$($lockCompiler.source.git_blob_sha1)"
    Write-Host "COMPILER_STAGE0_CLI=$($lockCompiler.command_line.profile)"
    Write-Host "ENGINE_SOURCE_LANGUAGE=$($lockCompiler.engine_compatibility.source_language)"
    Write-Host "ENGINE_REQUIRED_CLI=$($lockCompiler.engine_compatibility.required_profile)"
    Write-Host "ENGINE_COMPATIBILITY=$($lockCompiler.engine_compatibility.disposition)"

    if ($null -eq $candidate) {
        Write-Host 'COMPILER_CANDIDATE_STATUS=MISSING'
        Write-CompilerGateBlocked -Code 'APPROVED_COMPILER_NOT_AVAILABLE' -Message 'No compiler candidate exists at the approved paths. The pinned Stage0 source does not provide the Engine C++ CLI and no approved Engine-compatible compiler executable is published.' -ExitCode 2
    }

    $candidateInfo = Get-Item -LiteralPath $candidate -Force
    if (($candidateInfo.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
        Write-CompilerGateBlocked -Code 'COMPILER_CANDIDATE_REPARSE_POINT' -Message 'Compiler candidate must not be a reparse point.' -ExitCode 3
    }
    $candidateBytes = [System.IO.File]::ReadAllBytes($candidate)
    $pe = Get-CompilerPeMachine -Bytes $candidateBytes
    if (-not $pe.valid) {
        Write-CompilerGateBlocked -Code 'COMPILER_CANDIDATE_NOT_PE' -Message "Candidate is not a valid PE executable: $($pe.reason)." -ExitCode 3
    }
    if ($pe.machine -ne 0x8664) {
        Write-CompilerGateBlocked -Code 'COMPILER_CANDIDATE_WRONG_MACHINE' -Message ('Expected AMD64 PE machine 0x8664; found 0x{0:X4}.' -f $pe.machine) -ExitCode 3
    }

    $candidateHash = (Get-FileHash -LiteralPath $candidate -Algorithm SHA256).Hash.ToLowerInvariant()
    Write-Host "COMPILER_CANDIDATE_PATH=$candidate"
    Write-Host "COMPILER_CANDIDATE_SHA256=$candidateHash"
    Write-Host 'COMPILER_CANDIDATE_MACHINE=0x8664'

    if ([string]::IsNullOrWhiteSpace($approvedHash)) {
        Write-Host 'COMPILER_CANDIDATE_STATUS=UNPINNED'
        Write-CompilerGateBlocked -Code 'COMPILER_EXECUTABLE_NOT_PINNED' -Message 'An MZ/AMD64 file is not compiler identity. The compiler lock has no approved executable SHA-256; the candidate will not be executed.' -ExitCode 4
    }
    if ($candidateHash -cne $approvedHash.ToLowerInvariant()) {
        Write-CompilerGateBlocked -Code 'COMPILER_EXECUTABLE_HASH_MISMATCH' -Message 'Compiler candidate SHA-256 does not match the exact approved executable identity.' -ExitCode 5
    }

    if (-not [bool]$lockCompiler.engine_compatibility.compatible -or
        $lockCompiler.engine_compatibility.disposition -cne 'ACCEPT' -or
        [string]::IsNullOrWhiteSpace([string]$lockCompiler.engine_compatibility.accepted_evidence)) {
        Write-CompilerGateBlocked -Code 'COMPILER_SOURCE_CLI_INCOMPATIBLE' -Message 'The pinned Stage0 compiler source/CLI is not qualified for the current Engine entry source. A verified file hash cannot establish C++ or CLI compatibility.' -ExitCode 6
    }

    if ([string]$lockCompiler.executable.status -cne 'ACCEPTED' -or
        [string]$lockCompiler.executable.path -cne $candidateInfo.FullName -or
        [string]$lockCompiler.executable.machine -cne 'AMD64') {
        Write-CompilerGateBlocked -Code 'COMPILER_EXECUTABLE_LOCK_INCOMPLETE' -Message 'The compiler lock does not contain a complete accepted executable identity.' -ExitCode 6
    }

    Write-Host 'COMPILER_GATE_STATUS=PASS' -ForegroundColor Green
    Write-Host 'COMPILER_GATE_CODE=APPROVED_PINNED_COMPILER'
    Write-Host 'COMPILER_GATE_MESSAGE=Compiler executable identity and compatibility evidence match the lock.'
    exit 0
}
catch {
    $message = if ($_.Exception) { $_.Exception.Message } else { [string]$_ }
    [Console]::Error.WriteLine("COMPILER_GATE_ERROR=$message")
    exit 7
}
