[CmdletBinding()]
param(
    [string] $Output = '',
    [int] $RuntimeTimeoutSeconds = 90
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$lockPath = Join-Path $PSScriptRoot 'compiler.lock.json'
$lock = Get-Content -LiteralPath $lockPath -Raw | ConvertFrom-Json
$vendorRoot = Join-Path $PSScriptRoot 'vendor'
$compilerPath = Join-Path $vendorRoot 'Stage0\SharnouCompiler.ps1'
$testPath = Join-Path $vendorRoot 'Tests\Test-Stage7A.ps1'
$sourcePath = Join-Path $repo 'src\native\SharnouEngine.sharnou'
$validationSourcePath = Join-Path $repo 'src\native\SharnouEngineValidation.sharnou'
if ([string]::IsNullOrWhiteSpace($Output)) {
    $outputPath = Join-Path $repo 'Build\Runtime\SharnouEngine.exe'
} elseif ([System.IO.Path]::IsPathRooted($Output)) {
    $outputPath = [System.IO.Path]::GetFullPath($Output)
} else {
    $outputPath = [System.IO.Path]::GetFullPath((Join-Path $repo $Output))
}
$validationOutputPath = Join-Path $repo 'Build\Runtime\SharnouEngineValidation.exe'
$frameCapturePath = Join-Path $repo 'Build\Evidence\triangle-frame.rgba'
$evidenceRoot = Join-Path $repo 'Build\Evidence'
$compilerLog = Join-Path $evidenceRoot 'compiler-stage7a.log'
$buildLog = Join-Path $evidenceRoot 'compiler-build.log'
$runtimeLog = Join-Path $evidenceRoot 'runtime.log'
$runtimeExitFile = Join-Path $evidenceRoot 'runtime-exit-code.txt'

function Get-GitBlobSha1 {
    param([Parameter(Mandatory = $true)][string] $Path, [Parameter(Mandatory = $true)][string] $RelativePath)
    $output = & git -C $repo hash-object ("--path={0}" -f $RelativePath) -- $Path 2>&1
    if ($LASTEXITCODE -ne 0) { throw "Git could not compute the canonical blob identity for $RelativePath : $output" }
    $hash = ([string]($output | Select-Object -Last 1)).Trim().ToLowerInvariant()
    if ($hash -notmatch '^[0-9a-f]{40}$') { throw "Git returned an invalid blob identity for $RelativePath : $hash" }
    return $hash
}
function Assert-VendorPins {
    foreach ($item in @($lock.vendored_files)) {
        $path = Join-Path $repo ([string]$item.path)
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Pinned compiler input is missing: $($item.path)" }
        $actual = Get-GitBlobSha1 -Path $path -RelativePath ([string]$item.path)
        if ($actual -cne ([string]$item.sha1).ToLowerInvariant()) {
            throw "Pinned compiler input changed: $($item.path). Expected Git blob $($item.sha1); actual $actual."
        }
    }
}
function Write-Utf8NoBom {
    param([string] $Path, [string] $Text)
    $encoding = [System.Text.UTF8Encoding]::new($false)
    [System.IO.File]::WriteAllText($Path, $Text, $encoding)
}

if ($RuntimeTimeoutSeconds -ne 90) { throw 'This evidence profile fixes the runtime watchdog at exactly 90 seconds.' }
if (-not [Environment]::Is64BitOperatingSystem) { throw 'The pinned compiler emits AMD64 PE32+ executables and requires 64-bit Windows.' }
if ([string]$lock.compiler.repository -cne 'Sharnou/Sharnou-Compiler' -or [string]$lock.compiler.commit -cne 'a460d4b5131bd8a7d1cfcb3ff34ae6cd18224fb3') {
    throw 'Compiler lock does not identify the reviewed Sharnou compiler source commit.'
}
if ([string]$lock.source.entry -cne 'src/native/SharnouEngine.sharnou') { throw 'Unexpected native Engine entry source in compiler lock.' }
if ([string]$lock.source.validation_entry -cne 'src/native/SharnouEngineValidation.sharnou') { throw 'Unexpected native Engine validation source in compiler lock.' }

New-Item -ItemType Directory -Path $evidenceRoot -Force | Out-Null
$outputDirectory = Split-Path -Parent $outputPath
New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
foreach ($path in @($outputPath, $validationOutputPath, $frameCapturePath, $compilerLog, $buildLog, $runtimeLog, $runtimeExitFile, (Join-Path $evidenceRoot 'EngineBuildEvidence.json'))) {
    if (Test-Path -LiteralPath $path -PathType Leaf) { Remove-Item -LiteralPath $path -Force }
}

Write-Host '=== Sharnou Engine native Sharnou build ===' -ForegroundColor Cyan
Write-Host ('Compiler source: {0}@{1}' -f $lock.compiler.repository, $lock.compiler.commit)
Write-Host ('Target: {0} / {1} / {2}' -f $lock.output.target, $lock.output.machine, $lock.output.pe_optional_header)
Write-Host ('Entry source: {0}' -f $lock.source.entry)

Assert-VendorPins
if (-not (Test-Path -LiteralPath $compilerPath -PathType Leaf)) { throw 'Vendored Sharnou Stage0 compiler is missing.' }
if (-not (Test-Path -LiteralPath $testPath -PathType Leaf)) { throw 'Vendored compiler regression suite is missing.' }
if (-not (Test-Path -LiteralPath $sourcePath -PathType Leaf)) { throw 'Native Engine interactive .sharnou entry source is missing.' }
if (-not (Test-Path -LiteralPath $validationSourcePath -PathType Leaf)) { throw 'Native Engine validation .sharnou entry source is missing.' }

Write-Host '=== Run pinned compiler regression suite ===' -ForegroundColor Cyan
try {
    & $testPath *>&1 | Tee-Object -FilePath $compilerLog
} catch {
    Write-Host "Compiler regression suite failed: $($_.Exception.Message)" -ForegroundColor Red
    throw
}
$testText = [System.IO.File]::ReadAllText($compilerLog)
if ($testText -notmatch 'Stage 7A tests:\s*23 passed,\s*0 failed,\s*23 total\.') {
    throw 'The pinned Sharnou compiler regression suite did not report exactly 23/23 passing tests.'
}
Write-Host 'PASS: pinned Sharnou compiler regression suite 23/23.' -ForegroundColor Green

Write-Host '=== Compile persistent interactive SharnouEngine.exe ===' -ForegroundColor Cyan
try {
    & $compilerPath -Source $sourcePath -Output $outputPath *>&1 | Tee-Object -FilePath $buildLog
    if ($LASTEXITCODE -ne 0) { throw "Interactive Engine compilation failed with exit code $LASTEXITCODE." }
    if (-not (Test-Path -LiteralPath $outputPath -PathType Leaf)) { throw 'Compiler returned without producing SharnouEngine.exe.' }
    & $compilerPath -Source $validationSourcePath -Output $validationOutputPath *>&1 | Tee-Object -FilePath $buildLog -Append
    if ($LASTEXITCODE -ne 0) { throw "Engine validation compilation failed with exit code $LASTEXITCODE." }
} catch {
    Write-Host "Native Engine compilation failed: $($_.Exception.Message)" -ForegroundColor Red
    throw
}
foreach ($binary in @($outputPath,$validationOutputPath)) {
    if (-not (Test-Path -LiteralPath $binary -PathType Leaf)) { throw "Compiler did not produce required executable: $binary" }
    if ((Get-Item -LiteralPath $binary).Length -lt 1024) { throw "Generated PE is unexpectedly small: $binary" }
}

Write-Host '=== Execute bounded native indexed-triangle validation executable ===' -ForegroundColor Cyan
$start = [System.Diagnostics.ProcessStartInfo]::new()
$start.FileName = $validationOutputPath
$start.WorkingDirectory = $repo
$start.UseShellExecute = $false
$start.CreateNoWindow = $true
$start.RedirectStandardOutput = $true
$start.RedirectStandardError = $true
$process = [System.Diagnostics.Process]::new()
$process.StartInfo = $start
$stdoutTask = $null
$stderrTask = $null
try {
    if (-not $process.Start()) { throw 'Windows refused to start the generated Engine executable.' }
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    if (-not $process.WaitForExit($RuntimeTimeoutSeconds * 1000)) {
        try { $process.Kill() } catch {}
        $process.WaitForExit()
        $partialOut = if ($null -ne $stdoutTask) { $stdoutTask.Result } else { '' }
        $partialErr = if ($null -ne $stderrTask) { $stderrTask.Result } else { '' }
        Write-Utf8NoBom -Path $runtimeLog -Text ("TIMEOUT after {0}s{3}--- stdout ---{3}{1}{3}--- stderr ---{3}{2}{3}" -f $RuntimeTimeoutSeconds, $partialOut, $partialErr, [Environment]::NewLine)
        Write-Utf8NoBom -Path $runtimeExitFile -Text 'TIMEOUT'
        throw "Generated Engine runtime exceeded the $RuntimeTimeoutSeconds second watchdog."
    }
    $process.WaitForExit()
    $stdout = $stdoutTask.Result
    $stderr = $stderrTask.Result
    $runtimeText = "EXIT_CODE=$($process.ExitCode)$([Environment]::NewLine)--- stdout ---$([Environment]::NewLine)$stdout$([Environment]::NewLine)--- stderr ---$([Environment]::NewLine)$stderr"
    Write-Utf8NoBom -Path $runtimeLog -Text $runtimeText
    Write-Utf8NoBom -Path $runtimeExitFile -Text ([string]$process.ExitCode + [Environment]::NewLine)
    if ($process.ExitCode -ne 0) { throw "Generated Engine validation executable exited with code $($process.ExitCode)." }
    if (-not (Test-Path -LiteralPath $frameCapturePath -PathType Leaf)) { throw 'Native runtime did not emit the raw RGBA frame capture.' }
    if ((Get-Item -LiteralPath $frameCapturePath).Length -ne 2073600) { throw 'Captured RGBA frame does not have the expected 960x540x4 byte length.' }
    $requiredMarkers = @(
        'D3D11: window=PASS device=PASS swapchain=PASS rtv=PASS indexed_draw=3 pixel_green=',
        'INDEXED_TRIANGLE=PASS',
        'CAPTURED_FRAME_PIXEL_VALIDATION=PASS',
        'ENGINE_BUILD_RESULT=PASS'
    )
    foreach ($marker in $requiredMarkers) {
        if ($runtimeText.IndexOf($marker, [System.StringComparison]::Ordinal) -lt 0) {
            throw "Generated Engine runtime did not emit required evidence marker: $marker"
        }
    }
} finally {
    $process.Dispose()
}

Write-Host 'PASS: the interactive Engine PE and bounded 3-frame indexed-triangle validation PE were generated.' -ForegroundColor Green
Write-Host 'PASS: indexed D3D11 draw and GPU-to-CPU pixel capture completed.' -ForegroundColor Green
& (Join-Path $PSScriptRoot 'verify-sharnou-engine-build.ps1') -WriteEvidence


$exeHash = (Get-FileHash -LiteralPath $outputPath -Algorithm SHA256).Hash
$exeSize = (Get-Item -LiteralPath $outputPath).Length
Write-Host 'NATIVE_BUILD_RESULT=PASS'
Write-Host ('EXECUTABLE={0}' -f $outputPath)
Write-Host ('INTERACTIVE_EXECUTABLE_SIZE={0}' -f $exeSize)
Write-Host ('INTERACTIVE_EXECUTABLE_SHA256={0}' -f $exeHash)
$validationHash = (Get-FileHash -LiteralPath $validationOutputPath -Algorithm SHA256).Hash
Write-Host ('VALIDATION_EXECUTABLE_SHA256={0}' -f $validationHash)
Write-Host ('CAPTURED_FRAME_SHA256={0}' -f (Get-FileHash -LiteralPath $frameCapturePath -Algorithm SHA256).Hash)
Write-Host ('EVIDENCE={0}' -f (Join-Path $evidenceRoot 'EngineBuildEvidence.json'))
