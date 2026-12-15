[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$verifier = Join-Path $repo 'toolchain\verify-sharnou-toolchain.ps1'
$buildScript = Join-Path $repo 'toolchain\build-sharnou-engine.ps1'
$contractPath = Join-Path $repo 'toolchain\sharnou-toolchain.contract.json'
foreach ($required in @($verifier, $buildScript, $contractPath)) {
    if (-not (Test-Path -LiteralPath $required -PathType Leaf)) {
        throw "Required toolchain input is missing: $required"
    }
}

$temp = Join-Path ([System.IO.Path]::GetTempPath()) ('sharnou-toolchain-guard-tests-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp -Force | Out-Null
$script:passed = 0
$script:failed = 0
$script:cases = New-Object 'System.Collections.Generic.List[object]'
$script:failures = New-Object 'System.Collections.Generic.List[string]'
$powerShellExe = (Get-Process -Id $PID).Path

function Invoke-PowerShellScript {
    param(
        [Parameter(Mandatory = $true)][string] $ScriptPath,
        [Parameter(Mandatory = $true)][string[]] $Arguments
    )

    $quoted = New-Object 'System.Collections.Generic.List[string]'
    $quoted.Add('-NoLogo')
    $quoted.Add('-NoProfile')
    $quoted.Add('-ExecutionPolicy')
    $quoted.Add('Bypass')
    $quoted.Add('-File')
    $quoted.Add(('"' + $ScriptPath.Replace('"', '\"') + '"'))
    foreach ($argument in $Arguments) {
        $quoted.Add(('"' + $argument.Replace('"', '\"') + '"'))
    }

    $start = [System.Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $powerShellExe
    $start.Arguments = $quoted -join ' '
    $start.WorkingDirectory = $repo
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true

    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $start
    try {
        if (-not $process.Start()) {
            throw "Could not start PowerShell host: $powerShellExe"
        }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(30000)) {
            try { $process.Kill() } catch {}
            $process.WaitForExit()
            throw "PowerShell subprocess exceeded 30 seconds: $ScriptPath"
        }
        $process.WaitForExit()
        return [pscustomobject]@{
            exit_code = $process.ExitCode
            stdout = $stdoutTask.Result
            stderr = $stderrTask.Result
        }
    } finally {
        $process.Dispose()
    }
}

function Write-PeFixture {
    param(
        [Parameter(Mandatory = $true)][string] $Path,
        [UInt16] $Machine = 0x8664,
        [switch] $CorruptSignature,
        [switch] $TruncateOptionalHeader
    )

    $bytes = New-Object byte[] 512
    $bytes[0] = 0x4D
    $bytes[1] = 0x5A
    [Array]::Copy([BitConverter]::GetBytes([UInt32]0x80), 0, $bytes, 0x3C, 4)
    if (-not $CorruptSignature) {
        $bytes[0x80] = 0x50
        $bytes[0x81] = 0x45
        $bytes[0x82] = 0
        $bytes[0x83] = 0
    } else {
        $bytes[0x80] = 0x58
        $bytes[0x81] = 0x58
        $bytes[0x82] = 0
        $bytes[0x83] = 0
    }
    [Array]::Copy([BitConverter]::GetBytes($Machine), 0, $bytes, 0x84, 2)
    [Array]::Copy([BitConverter]::GetBytes([UInt16]1), 0, $bytes, 0x86, 2)
    [Array]::Copy([BitConverter]::GetBytes([UInt16]0xF0), 0, $bytes, 0x94, 2)
    [Array]::Copy([BitConverter]::GetBytes([UInt16]0x020B), 0, $bytes, 0x98, 2)
    [Array]::Copy([BitConverter]::GetBytes([UInt16]3), 0, $bytes, 0xDC, 2)

    if ($TruncateOptionalHeader) {
        $bytes = New-Object byte[] 0xA0
        $bytes[0] = 0x4D
        $bytes[1] = 0x5A
        [Array]::Copy([BitConverter]::GetBytes([UInt32]0x80), 0, $bytes, 0x3C, 4)
        $bytes[0x80] = 0x50
        $bytes[0x81] = 0x45
        [Array]::Copy([BitConverter]::GetBytes($Machine), 0, $bytes, 0x84, 2)
        [Array]::Copy([BitConverter]::GetBytes([UInt16]0xF0), 0, $bytes, 0x94, 2)
    }
    [System.IO.File]::WriteAllBytes($Path, $bytes)
}

function Invoke-ExpectedVerifierCase {
    param(
        [string] $Name,
        [string] $CompilerPath,
        [string] $Contract = $contractPath,
        [string] $ExpectedStatus,
        [int] $ExpectedExitCode
    )

    $result = Invoke-PowerShellScript -ScriptPath $verifier -Arguments @(
        '-Compiler', $CompilerPath,
        '-ContractPath', $Contract
    )
    $json = $null
    try {
        $json = $result.stdout | ConvertFrom-Json -ErrorAction Stop
    } catch {
        throw "Verifier did not emit machine-readable JSON for $Name. stdout=$($result.stdout) stderr=$($result.stderr)"
    }

    $passed = ($result.exit_code -eq $ExpectedExitCode -and $json.status -ceq $ExpectedStatus -and
        $json.approved_for_engine_build -eq $false)
    if ($passed) {
        $script:passed++
    } else {
        $script:failed++
        $script:failures.Add("$Name expected status=$ExpectedStatus exit=$ExpectedExitCode; actual status=$($json.status) exit=$($result.exit_code)")
    }
    $script:cases.Add([pscustomobject]@{
        name = $Name
        expected_status = $ExpectedStatus
        actual_status = [string]$json.status
        expected_exit_code = $ExpectedExitCode
        actual_exit_code = $result.exit_code
        approved_for_engine_build = [bool]$json.approved_for_engine_build
    })
    return $json
}

function Add-BuildBlockedCase {
    param([string] $Name, [string] $CompilerPath)
    $outputRoot = Join-Path $temp $Name
    $outputPath = Join-Path $outputRoot 'SharnouEngine.exe'
    $result = Invoke-PowerShellScript -ScriptPath $buildScript -Arguments @(
        '-SourceRoot', (Join-Path $repo 'src'),
        '-Output', $outputPath,
        '-Compiler', $CompilerPath
    )
    $outputExists = Test-Path -LiteralPath $outputPath -PathType Leaf
    $directoryExists = Test-Path -LiteralPath $outputRoot -PathType Container
    $passed = ($result.exit_code -ne 0 -and -not $outputExists -and -not $directoryExists)
    if ($passed) {
        $script:passed++
    } else {
        $script:failed++
        $script:failures.Add("$Name expected build to block before output creation; exit=$($result.exit_code), output=$outputExists, directory=$directoryExists")
    }
    $script:cases.Add([pscustomobject]@{
        name = $Name
        expected = 'BLOCK_BEFORE_OUTPUT_CREATION'
        actual = if ($passed) { 'BLOCKED' } else { 'UNEXPECTED_RESULT' }
        exit_code = $result.exit_code
        output_exists = $outputExists
        output_directory_exists = $directoryExists
    })
}

try {
    $missing = Join-Path $temp 'missing-compiler.exe'
    $missingResult = Invoke-ExpectedVerifierCase -Name 'missing-compiler-rejected' -CompilerPath $missing -ExpectedStatus 'MISSING_COMPILER' -ExpectedExitCode 2

    $malformed = Join-Path $temp 'malformed.exe'
    [System.IO.File]::WriteAllBytes($malformed, [System.Text.Encoding]::ASCII.GetBytes('NOT-PE'))
    $null = Invoke-ExpectedVerifierCase -Name 'malformed-pe-rejected' -CompilerPath $malformed -ExpectedStatus 'INVALID_PE' -ExpectedExitCode 3

    $wrongMachine = Join-Path $temp 'wrong-machine.exe'
    Write-PeFixture -Path $wrongMachine -Machine 0x014C
    $null = Invoke-ExpectedVerifierCase -Name 'wrong-machine-rejected' -CompilerPath $wrongMachine -ExpectedStatus 'WRONG_MACHINE' -ExpectedExitCode 3

    $peShaped = Join-Path $temp 'amd64-pe-shaped-not-a-compiler.exe'
    Write-PeFixture -Path $peShaped -Machine 0x8664
    $peHash = (Get-FileHash -LiteralPath $peShaped -Algorithm SHA256).Hash.ToLowerInvariant()
    $blocked = Invoke-ExpectedVerifierCase -Name 'amd64-pe-with-unqualified-contract-still-blocked' -CompilerPath $peShaped -ExpectedStatus 'BLOCKED_ENGINE_SOURCE_LANGUAGE_MISMATCH' -ExpectedExitCode 4
    if ($blocked.facts.pe_observation.sha256 -cne $peHash -or $blocked.facts.pe_observation.amd64 -ne $true) {
        throw 'The PE-shaped fixture was not correctly identified as AMD64 while remaining blocked.'
    }

    $invalidContract = Join-Path $temp 'old-contract.json'
    $oldContract = Get-Content -LiteralPath $contractPath -Raw | ConvertFrom-Json
    $oldContract.schema = 'sharnou-toolchain-contract/2'
    [System.IO.File]::WriteAllText($invalidContract, ($oldContract | ConvertTo-Json -Depth 12), [System.Text.UTF8Encoding]::new($false))
    $null = Invoke-ExpectedVerifierCase -Name 'old-contract-schema-rejected' -CompilerPath $peShaped -Contract $invalidContract -ExpectedStatus 'UNSUPPORTED_CONTRACT_SCHEMA' -ExpectedExitCode 5

    $invalidBooleanContract = Join-Path $temp 'invalid-boolean-contract.json'
    $badBoolean = Get-Content -LiteralPath $contractPath -Raw | ConvertFrom-Json
    $badBoolean.compiler.cli_contract_qualified = 'true'
    [System.IO.File]::WriteAllText($invalidBooleanContract, ($badBoolean | ConvertTo-Json -Depth 12), [System.Text.UTF8Encoding]::new($false))
    $null = Invoke-ExpectedVerifierCase -Name 'string-valued-qualification-flag-rejected' -CompilerPath $peShaped -Contract $invalidBooleanContract -ExpectedStatus 'INVALID_COMPATIBILITY_FLAGS' -ExpectedExitCode 5

    $languageMismatchContract = Join-Path $temp 'language-mismatch-contract.json'
    $languageMismatch = Get-Content -LiteralPath $contractPath -Raw | ConvertFrom-Json
    $languageMismatch.compiler.cli_contract_qualified = $true
    $languageMismatch.compiler.source_language_compatibility_qualified = $true
    $languageMismatch.compiler.abi_ffi_qualified = $true
    $languageMismatch.compiler.engine_vertical_slice_qualified = $true
    $languageMismatch.compiler.product_build_authorized = $true
    $languageMismatch.compiler.blocking_issues = @()
    $languageMismatch.compiler.approved_sha256 = $null
    $languageMismatch.compiler.qualification_source_sha = ('a' * 40)
    $languageMismatch.compiler.qualification_evidence = 'fixture-only; not a real qualification record'
    [System.IO.File]::WriteAllText($languageMismatchContract, ($languageMismatch | ConvertTo-Json -Depth 12), [System.Text.UTF8Encoding]::new($false))
    $null = Invoke-ExpectedVerifierCase -Name 'all-flags-true-but-engine-still-cxx23-blocked' -CompilerPath $peShaped -Contract $languageMismatchContract -ExpectedStatus 'BLOCKED_ENGINE_SOURCE_LANGUAGE_MISMATCH' -ExpectedExitCode 4

    $blockingIssueContract = Join-Path $temp 'blocking-issues-contract.json'
    $blockedIssues = Get-Content -LiteralPath $contractPath -Raw | ConvertFrom-Json
    $blockedIssues.compiler.cli_contract_qualified = $true
    $blockedIssues.compiler.source_language_compatibility_qualified = $true
    $blockedIssues.compiler.abi_ffi_qualified = $true
    $blockedIssues.compiler.engine_vertical_slice_qualified = $true
    $blockedIssues.compiler.product_build_authorized = $true
    $blockedIssues.compiler.current_engine_source_language = 'Sharnou'
    $blockedIssues.compiler.blocking_issues = @('#83', '#88', '#89', '#76')
    $blockedIssues.compiler.approved_sha256 = $null
    [System.IO.File]::WriteAllText($blockingIssueContract, ($blockedIssues | ConvertTo-Json -Depth 12), [System.Text.UTF8Encoding]::new($false))
    $null = Invoke-ExpectedVerifierCase -Name 'all-flags-true-but-blocking-issues-remain' -CompilerPath $peShaped -Contract $blockingIssueContract -ExpectedStatus 'BLOCKED_QUALIFICATION_ISSUES_OPEN' -ExpectedExitCode 4

    $missingPinContract = Join-Path $temp 'missing-pin-contract.json'
    $pinContract = Get-Content -LiteralPath $contractPath -Raw | ConvertFrom-Json
    $pinContract.compiler.cli_contract_qualified = $true
    $pinContract.compiler.source_language_compatibility_qualified = $true
    $pinContract.compiler.abi_ffi_qualified = $true
    $pinContract.compiler.engine_vertical_slice_qualified = $true
    $pinContract.compiler.product_build_authorized = $true
    $pinContract.compiler.current_engine_source_language = 'Sharnou'
    $pinContract.compiler.blocking_issues = @()
    $pinContract.compiler.approved_sha256 = $null
    $pinContract.compiler.qualification_source_sha = ('a' * 40)
    $pinContract.compiler.qualification_evidence = 'fixture-only; not a real qualification record'
    [System.IO.File]::WriteAllText($missingPinContract, ($pinContract | ConvertTo-Json -Depth 12), [System.Text.UTF8Encoding]::new($false))
    $null = Invoke-ExpectedVerifierCase -Name 'missing-approved-hash-rejected' -CompilerPath $peShaped -Contract $missingPinContract -ExpectedStatus 'APPROVED_COMPILER_HASH_MISSING_OR_MISMATCHED' -ExpectedExitCode 6

    $mismatchPinContract = Join-Path $temp 'mismatch-pin-contract.json'
    $pinContract.compiler.approved_sha256 = ('0' * 64)
    [System.IO.File]::WriteAllText($mismatchPinContract, ($pinContract | ConvertTo-Json -Depth 12), [System.Text.UTF8Encoding]::new($false))
    $null = Invoke-ExpectedVerifierCase -Name 'mismatched-approved-hash-rejected' -CompilerPath $peShaped -Contract $mismatchPinContract -ExpectedStatus 'APPROVED_COMPILER_HASH_MISSING_OR_MISMATCHED' -ExpectedExitCode 6

    Add-BuildBlockedCase -Name 'build-wrapper-no-compiler-no-output' -CompilerPath $missing
    Add-BuildBlockedCase -Name 'build-wrapper-amd64-pe-no-output' -CompilerPath $peShaped

    $outcome = [pscustomobject]@{
        schema = 'sharnou-toolchain-guard-tests/1'
        outcome = if ($script:failed -eq 0) { 'PASS' } else { 'FAIL' }
        passed = $script:passed
        failed = $script:failed
        total = $script:passed + $script:failed
        cases = @($script:cases.ToArray())
        failures = @($script:failures.ToArray())
        fixture_warning = 'The AMD64 PE-shaped fixture is inert test data. It is never executed or loaded as a compiler.'
    }
    Write-Output ($outcome | ConvertTo-Json -Depth 12)
    if ($script:failed -gt 0) {
        throw "Toolchain guard fixtures failed: $($script:failed) failure(s)."
    }
} finally {
    if (Test-Path -LiteralPath $temp) {
        Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
    }
}
