param(
    [string]$SourceRoot = (Join-Path $PSScriptRoot '..\src'),
    [string]$Output = (Join-Path $PSScriptRoot '..\Build\Runtime\SharnouEngine.exe'),
    [string]$Compiler = ''
)

$ErrorActionPreference = 'Stop'
$repo = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))

Write-Host '=== Sharnou Engine self-contained build ===' -ForegroundColor Cyan
Write-Host 'Project: honour-war'
Write-Host 'Target: Windows 10 x64'
Write-Host 'Engine: SharnouEngine'

$contract = Join-Path $PSScriptRoot 'sharnou-toolchain.contract.json'
if (-not (Test-Path -LiteralPath $contract -PathType Leaf)) {
    throw "Missing Sharnou toolchain contract: $contract"
}

$verifier = Join-Path $PSScriptRoot 'verify-sharnou-toolchain.ps1'
& powershell.exe -NoProfile -ExecutionPolicy Bypass -File $verifier -Compiler $Compiler
$verificationExitCode = $LASTEXITCODE

if ($verificationExitCode -eq 2) {
    throw 'ENGINE_BUILD_BLOCKED: no approved self-contained compiler executable is present. No external tool bootstrap is permitted.'
}
if ($verificationExitCode -eq 3) {
    throw 'ENGINE_BUILD_BLOCKED: a compiler PE may be present, but Sharnou source-language and Engine CLI compatibility are NOT PROVEN. Resolve #83/#88/#89 before attempting a product build.'
}
if ($verificationExitCode -ne 0) {
    throw "ENGINE_BUILD_BLOCKED: compiler presence/format verification failed with exit code $verificationExitCode."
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
    throw 'Approved standalone Sharnou compiler executable is missing at the configured path.'
}
if (-not (Test-Path -LiteralPath $Compiler -PathType Leaf)) {
    throw "Compiler not found: $Compiler"
}
if (-not (Test-Path -LiteralPath $SourceRoot -PathType Container)) {
    throw "Source root not found: $SourceRoot"
}

$engineSource = Join-Path $SourceRoot 'SharnouEngine.cpp'
if (-not (Test-Path -LiteralPath $engineSource -PathType Leaf)) {
    throw "Missing engine entry point: $engineSource"
}

New-Item -ItemType Directory -Force (Split-Path -Path $Output -Parent) | Out-Null

# Invocation is unreachable until the compiler compatibility verifier returns zero.
$compilerArguments = @(
    '--target', 'windows-x64',
    '--subsystem', 'windows',
    '--source-root', $SourceRoot,
    '--entry', $engineSource,
    '--output', $Output
)
& $Compiler @compilerArguments

if ($LASTEXITCODE -ne 0) {
    throw "Sharnou compiler failed with exit code $LASTEXITCODE"
}
if (-not (Test-Path -LiteralPath $Output -PathType Leaf)) {
    throw "Compiler reported success but produced no executable: $Output"
}

Write-Host "PASS: $Output" -ForegroundColor Green
