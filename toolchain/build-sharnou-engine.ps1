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
if ([string]::IsNullOrWhiteSpace($Output)) {`n    $outputPath = Join-Path $repo 'Build\Runtime\SharnouEngine.exe'`n} elseif ([System.IO.Path]::IsPathRooted($Output)) {`n    $outputPath = [System.IO.Path]::GetFullPath($Output)`n} else {`n    $outputPath = [System.IO.Path]::GetFullPath((Join-Path $repo $Output))`n}
$evidenceRoot = Join-Path $repo 'Build\Evidence'
$compilerLog = Join-Path $evidenceRoot 'compiler-stage7a.log'
$buildLog = Join-Path $evidenceRoot 'compiler-build.log'
$runtimeLog = Join-Path $evidenceRoot 'runtime.log'
$runtimeExitFile = Join-Path $evidenceRoot 'runtime-exit-code.txt'

function Get-GitBlobSha1 {
    param([Parameter(Mandatory = $true)][string] $Path)
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    $header = [System.Text.Encoding]::ASCII.GetBytes(('blob {0}' -f $bytes.Length) + [char]0)
    $all = [byte[]]::new($header.Length + $bytes.Length)
    [System.Buffer]::BlockCopy($header, 0, $all, 0, $header.Length)
    [System.Buffer]::BlockCopy($bytes, 0, $all, $header.Length, $bytes.Length)
    $sha = [System.Security.Cryptography.SHA1]::Create()
    try { return ([System.BitConverter]::ToString($sha.ComputeHash($all))).Replace('-', '').ToLowerInvariant() }
    finally { $sha.Dispose() }
}
function Assert-VendorPins {
    foreach ($item in @($lock.vendored_files)) {
        $path = Join-Path $repo ([string]$item.path)
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Pinned compiler input is missing: $($item.path)" }
        $actual = Get-GitBlobSha1 -Path $path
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

if ($RuntimeTimeoutSeconds -lt 10 -or $RuntimeTimeoutSeconds -gt 600) { throw 'RuntimeTimeoutSeconds must be between 10 and 600.' }
if (-not [Environment]::Is64BitOperatingSystem) { throw 'The pinned compiler emits AMD64 PE32+ executables and requires 64-bit Windows.' }
if ([string]$lock.compiler.repository -cne 'Sharnou/Sharnou-Compiler' -or [string]$lock.compiler.commit -cne 'a460d4b5131bd8a7d1cfcb3ff34ae6cd18224fb3') {
    throw 'Compiler lock does not identify the reviewed Sharnou compiler source commit.'
}
if ([string]$lock.source.entry -cne 'src/native/SharnouEngine.sharnou') { throw 'Unexpected native Engine entry source in compiler lock.' }

New-Item -ItemType Directory -Path $evidenceRoot -Force | Out-Null
$outputDirectory = Split-Path -Parent $outputPath
New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
foreach ($path in @($outputPath, $compilerLog, $buildLog, $runtimeLog, $runtimeExitFile, (Join-Path $evidenceRoot 'EngineBuildEvidence.json'))) {
    if (Test-Path -LiteralPath $path -PathType Leaf) { Remove-Item -LiteralPath $path -Force }
}

Write-Host '=== Sharnou Engine native Sharnou build ===' -ForegroundColor Cyan
Write-Host ('Compiler source: {0}@{1}' -f $lock.compiler.repository, $lock.compiler.commit)
Write-Host ('Target: {0} / {1} / {2}' -f $lock.output.target, $lock.output.machine, $lock.output.pe_optional_header)
Write-Host ('Entry source: {0}' -f $lock.source.entry)

Assert-VendorPins
if (-not (Test-Path -LiteralPath $compilerPath -PathType Leaf)) { throw 'Vendored Sharnou Stage0 compiler is missing.' }
if (-not (Test-Path -LiteralPath $testPath -PathType Leaf)) { throw 'Vendored compiler regression suite is missing.' }
if (-not (Test-Path -LiteralPath $sourcePath -PathType Leaf)) { throw 'Native Engine .sharnou entry source is missing.' }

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

Write-Host '=== Compile native Engine entry source ===' -ForegroundColor Cyan
try {
    & $compilerPath -Source $sourcePath -Output $outputPath *>&1 | Tee-Object -FilePath $buildLog
} catch {
    Write-Host "Native Engine compilation failed: $($_.Exception.Message)" -ForegroundColor Red
    throw
}
if (-not (Test-Path -LiteralPath $outputPath -PathType Leaf)) { throw 'Compiler returned without producing SharnouEngine.exe.' }
if ((Get-Item -LiteralPath $outputPath).Length -lt 1024) { throw 'Generated Engine PE is unexpectedly small.' }

Write-Host '=== Execute the generated native Engine runtime probe ===' -ForegroundColor Cyan
$start = [System.Diagnostics.ProcessStartInfo]::new()
$start.FileName = $outputPath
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
    if ($process.ExitCode -ne 0) { throw "Generated Engine runtime exited with code $($process.ExitCode)." }
    $requiredMarkers = @(
        'D3D11: window=PASS device=PASS swapchain=PASS rtv=PASS frames=3 elapsed_ms=',
        'RUNTIME_D3D11_CLEAR_PRESENT=PASS',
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

Write-Host 'PASS: generated executable completed the bounded native D3D11 clear/present probe.' -ForegroundColor Green
& (Join-Path $PSScriptRoot 'verify-sharnou-engine-build.ps1') -WriteEvidence


$exeHash = (Get-FileHash -LiteralPath $outputPath -Algorithm SHA256).Hash
$exeSize = (Get-Item -LiteralPath $outputPath).Length
Write-Host 'NATIVE_BUILD_RESULT=PASS'
Write-Host ('EXECUTABLE={0}' -f $outputPath)
Write-Host ('EXECUTABLE_SIZE={0}' -f $exeSize)
Write-Host ('EXECUTABLE_SHA256={0}' -f $exeHash)
Write-Host ('EVIDENCE={0}' -f (Join-Path $evidenceRoot 'EngineBuildEvidence.json'))
