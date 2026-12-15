[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($PSVersionTable.PSVersion.Major -ne 5 -or $PSVersionTable.PSVersion.Minor -ne 1) {
    throw "Expected Windows PowerShell 5.1; found $($PSVersionTable.PSVersion)."
}

$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$verifier = Join-Path $repoRoot 'toolchain\verify-sharnou-toolchain.ps1'
$buildScript = Join-Path $repoRoot 'toolchain\build-sharnou-engine.ps1'
$contract = Join-Path $repoRoot 'toolchain\sharnou-toolchain.contract.json'
$lock = Join-Path $repoRoot 'toolchain\compiler.lock.json'
$lockSchema = Join-Path $repoRoot 'toolchain\schemas\sharnou-engine-compiler-lock-1.schema.json'
$testRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('SharnouToolchainGate-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $testRoot -Force
$passed = 0
$failed = 0
$cases = New-Object System.Collections.Generic.List[object]

function Assert-Case {
    param([bool] $Condition, [string] $Name, [string] $Detail = '')
    if ($Condition) {
        $script:passed++
        $script:cases.Add([pscustomobject]@{ name = $Name; outcome = 'PASS'; detail = '' })
        Write-Host "PASS: $Name"
    } else {
        $script:failed++
        $script:cases.Add([pscustomobject]@{ name = $Name; outcome = 'FAIL'; detail = $Detail })
        Write-Host "FAIL: $Name $Detail"
    }
}

function Write-Utf8NoBom {
    param([string] $Path, [string] $Text)
    [System.IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

function Invoke-Verifier {
    param(
        [string] $CompilerPath = '',
        [string] $ContractPath = $script:contract,
        [string] $LockPath = $script:lock
    )
    $powerShellExe = Join-Path $PSHOME 'powershell.exe'
    $arguments = @(
        '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
        '-File', $script:verifier,
        '-ContractPath', $ContractPath,
        '-LockPath', $LockPath
    )
    if (-not [string]::IsNullOrWhiteSpace($CompilerPath)) {
        $arguments += @('-Compiler', $CompilerPath)
    }
    $output = & $powerShellExe @arguments 2>&1
    return [pscustomobject]@{
        code = $LASTEXITCODE
        output = ($output | Out-String)
    }
}

function New-FakePe {
    param([string] $Path, [UInt16] $Machine)
    [byte[]]$bytes = New-Object byte[] 512
    $bytes[0] = 0x4D
    $bytes[1] = 0x5A
    [BitConverter]::GetBytes([int]0x80).CopyTo($bytes, 0x3C)
    $bytes[0x80] = 0x50
    $bytes[0x81] = 0x45
    $bytes[0x82] = 0
    $bytes[0x83] = 0
    [BitConverter]::GetBytes($Machine).CopyTo($bytes, 0x84)
    [System.IO.File]::WriteAllBytes($Path, $bytes)
}

try {
    if (-not (Test-Path -LiteralPath $verifier -PathType Leaf) -or
        -not (Test-Path -LiteralPath $buildScript -PathType Leaf) -or
        -not (Test-Path -LiteralPath $contract -PathType Leaf) -or
        -not (Test-Path -LiteralPath $lock -PathType Leaf) -or
        -not (Test-Path -LiteralPath $lockSchema -PathType Leaf)) {
        throw 'Required compiler gate input is missing from the repository.'
    }

    $lockData = Get-Content -LiteralPath $lock -Raw | ConvertFrom-Json
    $contractData = Get-Content -LiteralPath $contract -Raw | ConvertFrom-Json
    $lockSchemaData = Get-Content -LiteralPath $lockSchema -Raw | ConvertFrom-Json
    Assert-Case (
        $lockData.compiler.commit -eq '915ca1cfd9b6bd2644744a6964cdb5319ebf4e67' -and
        $lockData.compiler.source.git_blob_sha1 -eq '23d0dd2a99093f25abae5cc4bf1829f7f0e6a469' -and
        $contractData.compiler.source_commit -eq $lockData.compiler.commit -and
        $lockSchemaData.'$id' -eq 'https://sharnou.engine/schemas/sharnou-engine-compiler-lock-1.schema.json'
    ) 'compiler source pin, Stage0 blob and lock schema are declared consistently'

    $missing = Invoke-Verifier
    Assert-Case (
        $missing.code -eq 2 -and
        $missing.output.Contains('COMPILER_GATE_CODE=APPROVED_COMPILER_NOT_AVAILABLE') -and
        $missing.output.Contains('ENGINE_COMPATIBILITY=BLOCKED_SOURCE_AND_CLI_MISMATCH')
    ) 'missing Engine-compatible compiler is reported as a bounded blocker' $missing.output

    $nonexistent = Join-Path $testRoot 'missing\sharnou-cxx.exe'
    $missingExplicit = Invoke-Verifier -CompilerPath $nonexistent
    Assert-Case (
        $missingExplicit.code -eq 2 -and
        $missingExplicit.output.Contains('COMPILER_CANDIDATE_STATUS=MISSING')
    ) 'explicit nonexistent compiler path remains blocked' $missingExplicit.output

    $fakeAmd64 = Join-Path $testRoot 'arbitrary-amd64.exe'
    New-FakePe -Path $fakeAmd64 -Machine ([UInt16]0x8664)
    $arbitrary = Invoke-Verifier -CompilerPath $fakeAmd64
    Assert-Case (
        $arbitrary.code -eq 4 -and
        $arbitrary.output.Contains('COMPILER_CANDIDATE_STATUS=UNPINNED') -and
        $arbitrary.output.Contains('COMPILER_EXECUTABLE_NOT_PINNED')
    ) 'arbitrary AMD64 PE is rejected as unpinned, not accepted as a compiler' $arbitrary.output

    $fakeX86 = Join-Path $testRoot 'wrong-machine.exe'
    New-FakePe -Path $fakeX86 -Machine ([UInt16]0x014C)
    $wrongMachine = Invoke-Verifier -CompilerPath $fakeX86
    Assert-Case (
        $wrongMachine.code -eq 3 -and
        $wrongMachine.output.Contains('COMPILER_CANDIDATE_WRONG_MACHINE')
    ) 'wrong-machine PE candidate is rejected' $wrongMachine.output

    $missingLock = Join-Path $testRoot 'missing-lock.json'
    $noLock = Invoke-Verifier -LockPath $missingLock
    Assert-Case (
        $noLock.code -eq 7 -and
        $noLock.output.Contains('COMPILER_LOCK_MISSING')
    ) 'missing compiler provenance lock fails closed' $noLock.output

    $mismatchedContract = Join-Path $testRoot 'mismatched-contract.json'
    $mutatedContract = $contractData | ConvertTo-Json -Depth 12
    $mutatedContract = $mutatedContract.Replace(
        '915ca1cfd9b6bd2644744a6964cdb5319ebf4e67',
        '0000000000000000000000000000000000000000'
    )
    Write-Utf8NoBom -Path $mismatchedContract -Text $mutatedContract
    $mismatch = Invoke-Verifier -ContractPath $mismatchedContract
    Assert-Case (
        $mismatch.code -eq 7 -and
        $mismatch.output.Contains('TOOLCHAIN_LOCK_CONTRACT_MISMATCH')
    ) 'contract and compiler-lock source mismatch is rejected' $mismatch.output

    $buildOutput = Join-Path $testRoot 'must-not-exist\SharnouEngine.exe'
    $powerShellExe = Join-Path $PSHOME 'powershell.exe'
    $buildArgs = @(
        '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
        '-File', $buildScript,
        '-Compiler', $fakeAmd64,
        '-Output', $buildOutput
    )
    $previousErrorActionPreference = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $buildOutputText = & $powerShellExe @buildArgs 2>&1
        $buildExit = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousErrorActionPreference
    }
    $buildOutputString = $buildOutputText | Out-String
    Write-Host 'BUILD_WRAPPER_CAPTURE_BEGIN'
    Write-Host $buildOutputString
    Write-Host 'BUILD_WRAPPER_CAPTURE_END'
    $outputParent = Split-Path -Parent $buildOutput
    Assert-Case (
        $buildExit -ne 0 -and
        -not (Test-Path -LiteralPath $outputParent) -and
        -not (Test-Path -LiteralPath $buildOutput) -and
        $buildOutputString.Contains('COMPILER_EXECUTABLE_NOT_PINNED') -and
        $buildOutputString.Contains('BUILD_GATE_BLOCKED')
    ) 'build wrapper stops before invoking arbitrary PE or creating output paths' $buildOutputString

    $outcome = if ($failed -eq 0) { 'PASS' } else { 'FAIL' }
    $report = [pscustomobject]@{
        schema = 'sharnou-toolchain-gate-tests/1'
        outcome = $outcome
        passed = $passed
        failed = $failed
        total = ($passed + $failed)
        powershell = $PSVersionTable.PSVersion.ToString()
        os = [Environment]::OSVersion.VersionString
        runner_os = [string]$env:RUNNER_OS
        runner_arch = [string]$env:RUNNER_ARCH
        source_commit = [string]$env:GITHUB_SHA
        source_ref = [string]$env:GITHUB_REF
        workflow_run_id = [string]$env:GITHUB_RUN_ID
        compiler_source_commit = [string]$lockData.compiler.commit
        compiler_stage0_blob_sha1 = [string]$lockData.compiler.source.git_blob_sha1
        input_sha256 = [pscustomobject]@{
            lock = (Get-FileHash -LiteralPath $lock -Algorithm SHA256).Hash.ToLowerInvariant()
            lock_schema = (Get-FileHash -LiteralPath $lockSchema -Algorithm SHA256).Hash.ToLowerInvariant()
            contract = (Get-FileHash -LiteralPath $contract -Algorithm SHA256).Hash.ToLowerInvariant()
            verifier = (Get-FileHash -LiteralPath $verifier -Algorithm SHA256).Hash.ToLowerInvariant()
            build_script = (Get-FileHash -LiteralPath $buildScript -Algorithm SHA256).Hash.ToLowerInvariant()
            regression_tests = (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        cases = @($cases.ToArray())
    }
    $reportDirectory = Join-Path $repoRoot 'Build\Evidence'
    $null = New-Item -ItemType Directory -Path $reportDirectory -Force
    $reportPath = Join-Path $reportDirectory 'ToolchainGateRegression.json'
    Write-Utf8NoBom -Path $reportPath -Text ($report | ConvertTo-Json -Depth 10)

    Write-Host "TOOLCHAIN_GATE_TESTS=$passed/$($passed + $failed)"
    Write-Host "TOOLCHAIN_GATE_OUTCOME=$outcome"
    Write-Host "TOOLCHAIN_GATE_EVIDENCE=$reportPath"
    if ($failed -ne 0) {
        throw "Toolchain provenance gate regression suite failed: $failed case(s)."
    }
}
finally {
    if (Test-Path -LiteralPath $testRoot) {
        Remove-Item -LiteralPath $testRoot -Recurse -Force
    }
}
