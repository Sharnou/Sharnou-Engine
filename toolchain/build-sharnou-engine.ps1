[CmdletBinding()]
param(
    [string] $SourceRoot = (Join-Path $PSScriptRoot '..\src'),
    [string] $Output = (Join-Path $PSScriptRoot '..\Build\Runtime\SharnouEngine.exe'),
    [string] $Compiler = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$repo = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$verifier = Join-Path $PSScriptRoot 'verify-sharnou-toolchain.ps1'
$lock = Join-Path $PSScriptRoot 'compiler.lock.json'
$report = Join-Path $repo 'Build\Evidence\CompilerVerification.json'

Write-Host '=== Sharnou Engine native build gate ===' -ForegroundColor Cyan
Write-Host 'Project: honour-war'
Write-Host 'Target: Windows 10 x64'
Write-Host 'Engine: SharnouEngine'

if (-not (Test-Path -LiteralPath $verifier -PathType Leaf)) {
    throw "Compiler verifier is missing: $verifier"
}
if (-not (Test-Path -LiteralPath $lock -PathType Leaf)) {
    Write-Host 'ENGINE_BUILD_RESULT=BLOCKED' -ForegroundColor Yellow
    Write-Host 'ENGINE_BUILD_REASON=COMPILER_DISTRIBUTION_LOCK_MISSING'
    throw 'No immutable Sharnou compiler distribution lock exists. No compiler will be selected or executed.'
}
if (-not (Test-Path -LiteralPath $SourceRoot -PathType Container)) {
    throw "Source root is missing: $SourceRoot"
}

$windowsPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
if (-not (Test-Path -LiteralPath $windowsPowerShell -PathType Leaf)) {
    throw 'Windows PowerShell executable is unavailable.'
}

$verifyArgs = @(
    '-NoLogo', '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass',
    '-File', $verifier,
    '-RepositoryRoot', $repo,
    '-LockPath', $lock,
    '-ReportPath', $report
)
if (-not [string]::IsNullOrWhiteSpace($Compiler)) {
    $verifyArgs += @('-Compiler', $Compiler)
}

Write-Host '=== Verify the single immutable compiler identity ===' -ForegroundColor Cyan
$verificationOutput = & $windowsPowerShell @verifyArgs 2>&1 | Out-String
$verificationExit = [int]$LASTEXITCODE
Write-Host $verificationOutput

if (-not (Test-Path -LiteralPath $report -PathType Leaf)) {
    Write-Host 'ENGINE_BUILD_RESULT=BLOCKED' -ForegroundColor Yellow
    Write-Host 'ENGINE_BUILD_REASON=COMPILER_VERIFICATION_REPORT_MISSING'
    throw 'Compiler verification produced no structured report. Build is blocked.'
}

$verification = Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
if ($verificationExit -ne 0 -or $verification.outcome -cne 'PASS' -or
    $verification.engine_build_authorized -ne $true -or
    [string]::IsNullOrWhiteSpace([string]$verification.compiler.path)) {
    Write-Host 'ENGINE_BUILD_RESULT=BLOCKED' -ForegroundColor Yellow
    Write-Host "ENGINE_BUILD_REASON=$($verification.reason_code)"
    Write-Host "ENGINE_BUILD_DETAIL=$($verification.reason)"
    exit 2
}

$resolvedCompiler = [System.IO.Path]::GetFullPath([string]$verification.compiler.path)
if (-not (Test-Path -LiteralPath $resolvedCompiler -PathType Leaf)) {
    throw "Verified compiler path disappeared before build: $resolvedCompiler"
}
if (-not (Test-Path -LiteralPath (Join-Path $SourceRoot 'SharnouEngine.cpp') -PathType Leaf)) {
    throw 'Engine C++ entry point is missing.'
}

$engineSource = Join-Path $SourceRoot 'SharnouEngine.cpp'
$outputFullPath = [System.IO.Path]::GetFullPath($Output)
$outputParent = Split-Path -Parent $outputFullPath
if (-not (Test-Path -LiteralPath $outputParent -PathType Container)) {
    $null = New-Item -ItemType Directory -Path $outputParent -Force
}

Write-Host '=== Execute only the compiler path returned by the immutable lock verifier ===' -ForegroundColor Cyan
$compilerArgs = @(
    '--target', 'windows-x64',
    '--subsystem', 'windows',
    '--source-root', [System.IO.Path]::GetFullPath($SourceRoot),
    '--entry', [System.IO.Path]::GetFullPath($engineSource),
    '--output', $outputFullPath
)
& $resolvedCompiler @compilerArgs
$compilerExit = [int]$LASTEXITCODE
if ($compilerExit -ne 0) {
    throw "Approved Sharnou compiler exited with code $compilerExit."
}
if (-not (Test-Path -LiteralPath $outputFullPath -PathType Leaf)) {
    throw "Compiler returned success but did not create the Engine executable: $outputFullPath"
}

Write-Host 'ENGINE_BUILD_RESULT=BUILT_NOT_RUNTIME_QUALIFIED' -ForegroundColor Green
Write-Host "ENGINE_EXECUTABLE=$outputFullPath"
Write-Host "ENGINE_COMPILER=$resolvedCompiler"
Write-Host 'ENGINE_PRODUCT_ACCEPTANCE=NOT_CLAIMED'
