[CmdletBinding()]
param(
    [string] $SourceRoot = '',
    [string] $Output = '',
    [string] $Compiler = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Resolve paths after the script file has been bound. This avoids relying on
# automatic script-root variables during parameter default evaluation.
$scriptFile = [string]$MyInvocation.MyCommand.Path
if ([string]::IsNullOrWhiteSpace($scriptFile)) {
    $scriptFile = [string]$PSCommandPath
}
if ([string]::IsNullOrWhiteSpace($scriptFile)) {
    throw 'BUILD_GATE_BLOCKED: script path could not be resolved.'
}
$toolchainRoot = [System.IO.Path]::GetDirectoryName([System.IO.Path]::GetFullPath($scriptFile))
$repo = [System.IO.Path]::GetDirectoryName($toolchainRoot)
if ([string]::IsNullOrWhiteSpace($repo)) {
    throw 'BUILD_GATE_BLOCKED: repository root could not be resolved from the build script path.'
}
if ([string]::IsNullOrWhiteSpace($SourceRoot)) {
    $SourceRoot = Join-Path $repo 'src'
}
if ([string]::IsNullOrWhiteSpace($Output)) {
    $Output = Join-Path $repo 'Build\Runtime\SharnouEngine.exe'
}

Write-Host '=== Sharnou Engine native build gate ===' -ForegroundColor Cyan
Write-Host 'Project: honour-war'
Write-Host 'Target: Windows 10 x64'
Write-Host 'Engine: SharnouEngine'
Write-Host "BUILD_SCRIPT_PATH=$scriptFile"
Write-Host "BUILD_REPOSITORY_ROOT=$repo"

$contractPath = Join-Path $toolchainRoot 'sharnou-toolchain.contract.json'
$lockPath = Join-Path $toolchainRoot 'compiler.lock.json'
$verifierPath = Join-Path $toolchainRoot 'verify-sharnou-toolchain.ps1'

foreach ($requiredFile in @($contractPath, $lockPath, $verifierPath)) {
    if (-not (Test-Path -LiteralPath $requiredFile -PathType Leaf)) {
        throw "BUILD_GATE_BLOCKED: required compiler provenance input is missing: $requiredFile"
    }
}

# Provenance, source-language and CLI verification runs before creating output
# directories or invoking the candidate compiler. The verifier never executes
# a candidate and rejects an MZ/AMD64 file without an approved lock hash.
$verifierArguments = @(
    '-NoLogo',
    '-NoProfile',
    '-NonInteractive',
    '-ExecutionPolicy', 'Bypass',
    '-File', $verifierPath,
    '-ContractPath', $contractPath,
    '-LockPath', $lockPath
)
if (-not [string]::IsNullOrWhiteSpace($Compiler)) {
    $verifierArguments += @('-Compiler', [System.IO.Path]::GetFullPath($Compiler))
}
& powershell.exe @verifierArguments
$verificationExitCode = $LASTEXITCODE
if ($verificationExitCode -ne 0) {
    Write-Host 'SHARNOU_ENGINE_BUILD_STATUS=BLOCKED'
    Write-Host "SHARNOU_ENGINE_BUILD_BLOCKER_EXIT=$verificationExitCode"
    throw "BUILD_GATE_BLOCKED: compiler provenance/source/CLI gate returned $verificationExitCode. No candidate was invoked and no output directory was created."
}

if (-not (Test-Path -LiteralPath $SourceRoot -PathType Container)) {
    throw "Engine source root does not exist: $SourceRoot"
}
$sourceRootFull = [System.IO.Path]::GetFullPath($SourceRoot)
$engineSource = Join-Path $sourceRootFull 'SharnouEngine.cpp'
if (-not (Test-Path -LiteralPath $engineSource -PathType Leaf)) {
    throw "Engine C++ entry point is missing: $engineSource"
}

if ([string]::IsNullOrWhiteSpace($Compiler)) {
    $candidates = @(
        (Join-Path $repo 'toolchain\bin\sharnou-cxx.exe'),
        (Join-Path $repo 'toolchain\bin\sharnoucc.exe'),
        (Join-Path $repo 'Build\Toolchain\sharnou-cxx.exe'),
        (Join-Path $repo 'Build\Toolchain\sharnoucc.exe')
    )
    $Compiler = $candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
}
if ([string]::IsNullOrWhiteSpace($Compiler)) {
    throw 'BUILD_GATE_BLOCKED: compiler verifier passed without resolving a compiler candidate.'
}
$Compiler = [System.IO.Path]::GetFullPath($Compiler)

$outputFull = [System.IO.Path]::GetFullPath($Output)
$outputParent = Split-Path -Parent $outputFull
if (-not (Test-Path -LiteralPath $outputParent -PathType Container)) {
    $null = New-Item -ItemType Directory -Path $outputParent -Force
}

# This driver command remains unavailable until the lock records an ACCEPTED
# Engine-compatible source/CLI profile. The current locked state is explicitly
# BLOCKED because Stage0 accepts Sharnou source, not this C++ translation unit.
Write-Host 'BUILD_GATE_STATUS=PASS'
Write-Host "BUILD_SOURCE=$engineSource"
Write-Host "BUILD_COMPILER=$Compiler"
$compilerArguments = @(
    '--target', 'windows-x64',
    '--subsystem', 'windows',
    '--source-root', $sourceRootFull,
    '--entry', $engineSource,
    '--output', $outputFull
)
& $Compiler @compilerArguments

$compilerExitCode = $LASTEXITCODE
if ($compilerExitCode -ne 0) {
    throw "Sharnou compiler failed with exit code $compilerExitCode."
}
if (-not (Test-Path -LiteralPath $outputFull -PathType Leaf)) {
    throw "Compiler returned success but produced no Engine executable: $outputFull"
}
Write-Host "SHARNOU_ENGINE_BUILD_STATUS=OUTPUT_PRODUCED"
Write-Host "SHARNOU_ENGINE_BUILD_OUTPUT=$outputFull"
Write-Host "SHARNOU_ENGINE_BUILD_SHA256=$((Get-FileHash -LiteralPath $outputFull -Algorithm SHA256).Hash.ToLowerInvariant())"
