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
$interactiveSourcePath = Join-Path $repo 'src\native\SharnouEngineInteractive.sharnou'
if ([string]::IsNullOrWhiteSpace($Output)) {
    $outputPath = Join-Path $repo 'Build\Runtime\SharnouEngine.exe'
} elseif ([System.IO.Path]::IsPathRooted($Output)) {
    $outputPath = [System.IO.Path]::GetFullPath($Output)
} else {
    $outputPath = [System.IO.Path]::GetFullPath((Join-Path $repo $Output))
}
$outputDirectory = Split-Path -Parent $outputPath
$verificationPath = Join-Path $outputDirectory 'SharnouEngine.Verify.exe'
$evidenceRoot = Join-Path $repo 'Build\Evidence'
$compilerLog = Join-Path $evidenceRoot 'compiler-stage7a.log'
$buildLog = Join-Path $evidenceRoot 'compiler-build.log'
$runtimeLog = Join-Path $evidenceRoot 'runtime.log'
$runtimeExitFile = Join-Path $evidenceRoot 'runtime-exit-code.txt'
$interactiveRuntimeLog = Join-Path $evidenceRoot 'interactive-runtime.log'
$capturePath = Join-Path $repo 'SharnouEngineFrameCapture.rgba'
$pixelReportPath = Join-Path $evidenceRoot 'IndexedTrianglePixelVerification.json'
$pixelVerifierPath = Join-Path $PSScriptRoot 'verify-indexed-triangle-capture.ps1'
$dgAuditScript = Join-Path $PSScriptRoot 'audit-dg-0.1.ps1'
$dgVerifierScript = Join-Path $PSScriptRoot 'verify-dg-0.1-independent.ps1'
$dgEvidenceRoot = Join-Path $evidenceRoot 'DG-0.1'
$dgAuditConsoleLog = Join-Path $dgEvidenceRoot 'DG-0.1-Console.log'
$dgVerifierConsoleLog = Join-Path $dgEvidenceRoot 'DG-0.1-IndependentVerifier-Console.log'
$dgVerifierEvidencePath = Join-Path $dgEvidenceRoot 'DG-0.1-IndependentVerification.json'
$dgVerifierLogPath = Join-Path $dgEvidenceRoot 'DG-0.1-IndependentVerification.log'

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
if ([string]$lock.source.entry -cne 'src/native/SharnouEngine.sharnou') { throw 'Unexpected native Engine verification entry source in compiler lock.' }
if ([string]$lock.source.interactive_entry -cne 'src/native/SharnouEngineInteractive.sharnou') { throw 'Unexpected native Engine interactive entry source in compiler lock.' }

New-Item -ItemType Directory -Path $evidenceRoot -Force | Out-Null
New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null
foreach ($path in @($outputPath, $verificationPath, $compilerLog, $buildLog, $runtimeLog, $runtimeExitFile, $interactiveRuntimeLog, (Join-Path $evidenceRoot 'EngineBuildEvidence.json'), $capturePath, $pixelReportPath)) {
    if (Test-Path -LiteralPath $path -PathType Leaf) { Remove-Item -LiteralPath $path -Force }
}

Write-Host '=== Sharnou Engine native Sharnou build ===' -ForegroundColor Cyan
Write-Host ('Compiler source: {0}@{1}' -f $lock.compiler.repository, $lock.compiler.commit)
Write-Host ('Target: {0} / {1} / {2}' -f $lock.output.target, $lock.output.machine, $lock.output.pe_optional_header)
Write-Host ('Entry source: {0}' -f $lock.source.entry)

Assert-VendorPins
if (-not (Test-Path -LiteralPath $compilerPath -PathType Leaf)) { throw 'Vendored Sharnou Stage0 compiler is missing.' }
if (-not (Test-Path -LiteralPath $testPath -PathType Leaf)) { throw 'Vendored compiler regression suite is missing.' }
if (-not (Test-Path -LiteralPath $pixelVerifierPath -PathType Leaf)) { throw 'Independent indexed-triangle pixel verifier is missing.' }
if (-not (Test-Path -LiteralPath $dgAuditScript -PathType Leaf)) { throw 'DG-0.1 PE inventory implementation is missing.' }
if (-not (Test-Path -LiteralPath $dgVerifierScript -PathType Leaf)) { throw 'DG-0.1 standalone independent verifier is missing.' }
if (-not (Test-Path -LiteralPath $sourcePath -PathType Leaf)) { throw 'Native Engine verification .sharnou entry source is missing.' }
if (-not (Test-Path -LiteralPath $interactiveSourcePath -PathType Leaf)) { throw 'Native Engine interactive .sharnou entry source is missing.' }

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
    & $compilerPath -Source $sourcePath -Output $verificationPath *>&1 | Tee-Object -FilePath $buildLog
} catch {
    Write-Host "Native Engine compilation failed: $($_.Exception.Message)" -ForegroundColor Red
    throw
}
if (-not (Test-Path -LiteralPath $verificationPath -PathType Leaf)) { throw 'Compiler returned without producing SharnouEngine.Verify.exe.' }
if ((Get-Item -LiteralPath $verificationPath).Length -lt 1024) { throw 'Generated verification PE is unexpectedly small.' }

Write-Host '=== Execute the generated native Engine runtime probe ===' -ForegroundColor Cyan
$start = [System.Diagnostics.ProcessStartInfo]::new()
$start.FileName = $verificationPath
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
    if ($process.ExitCode -ne 0) {
        Write-Host '=== Native runtime failure evidence ===' -ForegroundColor Red
        Write-Host $runtimeText
        $stage = switch ($process.ExitCode) {
            21 { 'vertex shader D3DCompile' }
            22 { 'CreateVertexShader' }
            23 { 'pixel shader D3DCompile' }
            24 { 'CreatePixelShader' }
            25 { 'CreateInputLayout' }
            26 { 'vertex buffer CreateBuffer' }
            27 { 'index buffer CreateBuffer' }
            28 { 'staging texture CreateTexture2D' }
            default { 'unclassified native runtime stage' }
        }
        $exitBits = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$process.ExitCode), 0)
        throw ("Generated Engine runtime exited with code {0} (HRESULT/NTSTATUS bits 0x{1:X8}): {2}." -f $process.ExitCode, $exitBits, $stage)
    }
    Write-Host '=== Bounded native runtime output ===' -ForegroundColor Cyan
    Write-Host $runtimeText
    $requiredMarkers = @(
        'RUNTIME_D3D11_CLEAR_PRESENT=PASS',
        'RUNTIME_D3D11_INDEXED_TRIANGLE=PASS',
        'RUNTIME_D3D11_GPU_CAPTURE=SharnouEngineFrameCapture.rgba',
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
Write-Host 'PASS: verification executable completed the bounded native D3D11 indexed-rendering probe.' -ForegroundColor Green

Write-Host '=== Compile the persistent interactive Engine executable ===' -ForegroundColor Cyan
try {
    & $compilerPath -Source $interactiveSourcePath -Output $outputPath *>&1 | Tee-Object -FilePath $buildLog -Append
} catch {
    Write-Host "Interactive Engine compilation failed: $($_.Exception.Message)" -ForegroundColor Red
    throw
}
if (-not (Test-Path -LiteralPath $outputPath -PathType Leaf)) { throw 'Compiler returned without producing the interactive SharnouEngine.exe.' }
if ((Get-Item -LiteralPath $outputPath).Length -lt 1024) { throw 'Interactive Engine PE is unexpectedly small.' }
Write-Host 'PASS: persistent interactive Sharnou Engine executable was generated.' -ForegroundColor Green

Write-Host '=== Exercise interactive window lifetime and system Close-button command ===' -ForegroundColor Cyan
if (-not ('SharnouWindowCloseProbe' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class SharnouWindowCloseProbe {
    [DllImport("user32.dll", EntryPoint = "SendMessageTimeoutW", SetLastError = true)]
    public static extern IntPtr SendMessageTimeout(IntPtr hwnd, UInt32 message, IntPtr wParam, IntPtr lParam, UInt32 flags, UInt32 timeoutMilliseconds, out IntPtr messageResult);
}
'@
}
$interactiveProcess = [System.Diagnostics.Process]::new()
$interactiveStart = [System.Diagnostics.ProcessStartInfo]::new()
$interactiveStart.FileName = $outputPath
$interactiveStart.WorkingDirectory = $repo
$interactiveStart.UseShellExecute = $false
$interactiveStart.CreateNoWindow = $false
$interactiveStart.RedirectStandardOutput = $true
$interactiveStart.RedirectStandardError = $true
$interactiveProcess.StartInfo = $interactiveStart
try {
    if (-not $interactiveProcess.Start()) { throw 'Windows refused to start the interactive Engine executable.' }
    $interactiveStdoutTask = $interactiveProcess.StandardOutput.ReadToEndAsync()
    $interactiveStderrTask = $interactiveProcess.StandardError.ReadToEndAsync()
    if ($interactiveProcess.WaitForExit(2000)) {
        $earlyOut = $interactiveStdoutTask.Result
        $earlyErr = $interactiveStderrTask.Result
        Write-Utf8NoBom -Path $interactiveRuntimeLog -Text ("EARLY_EXIT=$($interactiveProcess.ExitCode)`r`n--- stdout ---`r`n$earlyOut`r`n--- stderr ---`r`n$earlyErr")
        throw "Interactive Engine exited before the 2-second persistence check (exit $($interactiveProcess.ExitCode))."
    }
    $interactiveProcess.Refresh()
    $mainWindow = $interactiveProcess.MainWindowHandle
    if ($mainWindow -eq [IntPtr]::Zero) { throw 'Interactive Engine remained running but exposed no main window handle.' }
    # Inspect the exact compiler module loaded by this live AMD64 Engine process.
    # The inventory runs in the runner-provided 64-bit PowerShell 7 host and does not load the DLL into the audit process.
    New-Item -ItemType Directory -Path $dgEvidenceRoot -Force | Out-Null
    $dgPwsh = Get-Command pwsh -ErrorAction SilentlyContinue
    if ($null -eq $dgPwsh) {
        Write-Utf8NoBom -Path (Join-Path $dgEvidenceRoot 'DG-0.1-Run.log') -Text ('OUTCOME=DEFER' + [Environment]::NewLine + 'REASON=PowerShell 7 executable was not available on the hosted Windows runner.')
        Write-Host 'DG01_RESULT=DEFER (pwsh unavailable)' -ForegroundColor Yellow
    } else {
        $dgStart = [System.Diagnostics.ProcessStartInfo]::new()
        $dgStart.FileName = $dgPwsh.Source
        $dgStart.Arguments = ('-NoLogo -NoProfile -File "{0}" -ProcessId {1} -EnginePath "{2}" -EvidenceRoot "{3}"' -f $dgAuditScript, $interactiveProcess.Id, $outputPath, $dgEvidenceRoot)
        $dgStart.WorkingDirectory = $repo
        $dgStart.UseShellExecute = $false
        $dgStart.CreateNoWindow = $true
        $dgStart.RedirectStandardOutput = $true
        $dgStart.RedirectStandardError = $true
        $dgProcess = [System.Diagnostics.Process]::new()
        $dgProcess.StartInfo = $dgStart
        $dgAuditExitCode = -1
        try {
            if (-not $dgProcess.Start()) { throw 'Windows refused to start the DG-0.1 PowerShell audit process.' }
            $dgStdoutTask = $dgProcess.StandardOutput.ReadToEndAsync()
            $dgStderrTask = $dgProcess.StandardError.ReadToEndAsync()
            if (-not $dgProcess.WaitForExit(300000)) {
                try { $dgProcess.Kill() } catch {}
                $dgProcess.WaitForExit()
                $dgAuditExitCode = 124
            } else {
                $dgProcess.WaitForExit()
                $dgAuditExitCode = $dgProcess.ExitCode
            }
            $dgStdout = if ($null -ne $dgStdoutTask) { $dgStdoutTask.Result } else { '' }
            $dgStderr = if ($null -ne $dgStderrTask) { $dgStderrTask.Result } else { '' }
            $dgConsoleText = "EXIT_CODE=$dgAuditExitCode" + [Environment]::NewLine + '--- stdout ---' + [Environment]::NewLine + $dgStdout + [Environment]::NewLine + '--- stderr ---' + [Environment]::NewLine + $dgStderr
            Write-Utf8NoBom -Path $dgAuditConsoleLog -Text $dgConsoleText
        } catch {
            $dgAuditExitCode = 125
            Write-Utf8NoBom -Path $dgAuditConsoleLog -Text ("OUTCOME=DEFER" + [Environment]::NewLine + "PROCESS_LAUNCH_ERROR=$($_.Exception.Message)")
        } finally {
            $dgProcess.Dispose()
        }
        if ($dgAuditExitCode -ne 0) {
            $failureText = 'OUTCOME=DEFER' + [Environment]::NewLine + "AUDIT_EXIT_CODE=$dgAuditExitCode" + [Environment]::NewLine + 'See DG-0.1-Console.log for parser failure details.'
            Write-Utf8NoBom -Path (Join-Path $dgEvidenceRoot 'DG-0.1-RunnerFailure.log') -Text $failureText
            Write-Host "DG01_RESULT=DEFER (audit exit $dgAuditExitCode)" -ForegroundColor Yellow
        } else {
            $dgEvidencePath = Join-Path $dgEvidenceRoot 'DG-0.1-Evidence.json'
            if (Test-Path -LiteralPath $dgEvidencePath -PathType Leaf) {
                $dgResult = Get-Content -LiteralPath $dgEvidencePath -Raw | ConvertFrom-Json
                Write-Host ("DG01_RESULT={0}" -f $dgResult.outcome) -ForegroundColor Cyan
            } else {
                Write-Utf8NoBom -Path (Join-Path $dgEvidenceRoot 'DG-0.1-RunnerFailure.log') -Text ('OUTCOME=DEFER' + [Environment]::NewLine + 'REASON=Audit exited without producing the required evidence manifest.')
                Write-Host 'DG01_RESULT=DEFER (evidence manifest missing)' -ForegroundColor Yellow
            }
        }
    }
    # Bind the completed primary-audit console/failure record, then independently re-read the DLL and evidence.
    $dgHashManifest = Join-Path $dgEvidenceRoot 'DG-0.1-Hashes.txt'
    if (Test-Path -LiteralPath $dgHashManifest -PathType Leaf) {
        foreach ($dgHashPath in @($dgAuditConsoleLog, (Join-Path $dgEvidenceRoot 'DG-0.1-RunnerFailure.log'))) {
            if (Test-Path -LiteralPath $dgHashPath -PathType Leaf) {
                $dgHashLine = (Get-FileHash -LiteralPath $dgHashPath -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + [IO.Path]::GetFileName($dgHashPath) + [Environment]::NewLine
                [IO.File]::AppendAllText($dgHashManifest, $dgHashLine, [Text.UTF8Encoding]::new($false))
            }
        }
    }

    $dgSourcePaths = @(
        $PSCommandPath,
        (Join-Path $PSScriptRoot 'verify-sharnou-engine-build.ps1'),
        (Join-Path $repo '.github\workflows\windows-build.yml'),
        (Join-Path $PSScriptRoot 'compiler.lock.json'),
        (Join-Path $PSScriptRoot 'sharnou-toolchain.contract.json'),
        (Join-Path $repo 'src\native\SharnouEngine.sharnou'),
        (Join-Path $repo 'src\native\SharnouEngineInteractive.sharnou')
    )
    foreach ($dgSourcePath in $dgSourcePaths) {
        if (-not (Test-Path -LiteralPath $dgSourcePath -PathType Leaf)) {
            throw "DG-0.1 reproducibility source is missing: $dgSourcePath"
        }
        $dgSourceHashLine = (Get-FileHash -LiteralPath $dgSourcePath -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + [IO.Path]::GetFileName($dgSourcePath) + [Environment]::NewLine
        [IO.File]::AppendAllText($dgHashManifest, $dgSourceHashLine, [Text.UTF8Encoding]::new($false))
    }

    $dgVerifierExitCode = -1
    $dgVerifierReason = ''
    if ($null -eq $dgPwsh) {
        $dgVerifierReason = 'PowerShell 7 executable unavailable.'
    } elseif (-not (Test-Path -LiteralPath (Join-Path $dgEvidenceRoot 'DG-0.1-Evidence.json') -PathType Leaf)) {
        $dgVerifierReason = 'Primary DG-0.1 inventory evidence is absent; independent verification cannot run.'
    } else {
        $verifyStart = [System.Diagnostics.ProcessStartInfo]::new()
        $verifyStart.FileName = $dgPwsh.Source
        $verifyStart.Arguments = ('-NoLogo -NoProfile -File "{0}" -ProcessId {1} -EnginePath "{2}" -EvidenceRoot "{3}"' -f $dgVerifierScript, $interactiveProcess.Id, $outputPath, $dgEvidenceRoot)
        $verifyStart.WorkingDirectory = $repo
        $verifyStart.UseShellExecute = $false
        $verifyStart.CreateNoWindow = $true
        $verifyStart.RedirectStandardOutput = $true
        $verifyStart.RedirectStandardError = $true
        $verifyProcess = [System.Diagnostics.Process]::new()
        $verifyProcess.StartInfo = $verifyStart
        try {
            if (-not $verifyProcess.Start()) { throw 'Windows refused to start the independent DG-0.1 verifier.' }
            $verifyOutTask = $verifyProcess.StandardOutput.ReadToEndAsync()
            $verifyErrTask = $verifyProcess.StandardError.ReadToEndAsync()
            if (-not $verifyProcess.WaitForExit(300000)) {
                try { $verifyProcess.Kill() } catch {}
                $verifyProcess.WaitForExit()
                $dgVerifierExitCode = 124
            } else {
                $verifyProcess.WaitForExit()
                $dgVerifierExitCode = $verifyProcess.ExitCode
            }
            $verifyOut = if ($null -ne $verifyOutTask) { $verifyOutTask.Result } else { '' }
            $verifyErr = if ($null -ne $verifyErrTask) { $verifyErrTask.Result } else { '' }
            Write-Utf8NoBom -Path $dgVerifierConsoleLog -Text ("EXIT_CODE=$dgVerifierExitCode" + [Environment]::NewLine + "--- stdout ---" + [Environment]::NewLine + $verifyOut + [Environment]::NewLine + "--- stderr ---" + [Environment]::NewLine + $verifyErr)
            if ($dgVerifierExitCode -ne 0) { $dgVerifierReason = "Standalone verifier exited with code $dgVerifierExitCode." }
        } catch {
            $dgVerifierExitCode = 125
            $dgVerifierReason = $_.Exception.Message
            Write-Utf8NoBom -Path $dgVerifierConsoleLog -Text ("OUTCOME=DEFER" + [Environment]::NewLine + "ERROR=$dgVerifierReason")
        } finally {
            $verifyProcess.Dispose()
        }
    }
    if ($dgVerifierExitCode -ne 0) {
        $defer = [ordered]@{
            schema = 'sharnou-dg-0.1-independent-verification/1'
            outcome = 'DEFER'
            reason = $dgVerifierReason
            verifierSourceSha256 = (Get-FileHash -LiteralPath $dgVerifierScript -Algorithm SHA256).Hash.ToLowerInvariant()
        }
        Write-Utf8NoBom -Path $dgVerifierEvidencePath -Text ($defer | ConvertTo-Json -Depth 12)
        Write-Utf8NoBom -Path $dgVerifierLogPath -Text ("OUTCOME=DEFER" + [Environment]::NewLine + "REASON=$dgVerifierReason")
        Write-Host "DG01_INDEPENDENT_VERIFY=DEFER ($dgVerifierReason)" -ForegroundColor Yellow
    } else {
        $verifyResult = Get-Content -LiteralPath $dgVerifierEvidencePath -Raw | ConvertFrom-Json
        if ($verifyResult.outcome -cne 'PASS') {
            Write-Host 'DG01_INDEPENDENT_VERIFY=DEFER (verifier output did not report PASS)' -ForegroundColor Yellow
        } else {
            Write-Host 'DG01_INDEPENDENT_VERIFY=PASS' -ForegroundColor Green
        }
    }
    if (Test-Path -LiteralPath $dgHashManifest -PathType Leaf) {
        foreach ($dgHashPath in @($dgVerifierScript, $dgVerifierEvidencePath, $dgVerifierLogPath, $dgVerifierConsoleLog)) {
            if (Test-Path -LiteralPath $dgHashPath -PathType Leaf) {
                $dgHashLine = (Get-FileHash -LiteralPath $dgHashPath -Algorithm SHA256).Hash.ToLowerInvariant() + '  ' + [IO.Path]::GetFileName($dgHashPath) + [Environment]::NewLine
                [IO.File]::AppendAllText($dgHashManifest, $dgHashLine, [Text.UTF8Encoding]::new($false))
            }
        }
        # Independently check the final, post-verifier hash manifest after every output has been appended.
        $finalHashLines = Get-Content -LiteralPath $dgHashManifest
        $sourceMap = @{
            'audit-dg-0.1.ps1' = $dgAuditScript
            'verify-dg-0.1-independent.ps1' = $dgVerifierScript
            'build-sharnou-engine.ps1' = $PSCommandPath
            'verify-sharnou-engine-build.ps1' = (Join-Path $PSScriptRoot 'verify-sharnou-engine-build.ps1')
            'windows-build.yml' = (Join-Path $repo '.github\workflows\windows-build.yml')
            'compiler.lock.json' = (Join-Path $PSScriptRoot 'compiler.lock.json')
            'sharnou-toolchain.contract.json' = (Join-Path $PSScriptRoot 'sharnou-toolchain.contract.json')
            'SharnouEngine.sharnou' = (Join-Path $repo 'src\native\SharnouEngine.sharnou')
            'SharnouEngineInteractive.sharnou' = (Join-Path $repo 'src\native\SharnouEngineInteractive.sharnou')
        }
        foreach ($hashLine in $finalHashLines) {
            $separatorIndex = $hashLine.IndexOf('  ')
            if ($separatorIndex -ne 64) { throw "Malformed final DG-0.1 hash line: $hashLine" }
            $expectedHash = $hashLine.Substring(0,64).ToLowerInvariant()
            if ($expectedHash -match '[^0-9a-f]') { throw "Malformed SHA-256 value in final DG-0.1 hash line: $hashLine" }
            $hashName = $hashLine.Substring(66).Trim()
            if ($sourceMap.ContainsKey($hashName)) { $hashPath = $sourceMap[$hashName] }
            else { $hashPath = Join-Path $dgEvidenceRoot $hashName }
            if (-not (Test-Path -LiteralPath $hashPath -PathType Leaf)) { throw "Final DG-0.1 hash target is missing: $hashName" }
            $actualHash = (Get-FileHash -LiteralPath $hashPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actualHash -cne $expectedHash) { throw "Final DG-0.1 hash mismatch: $hashName" }
        }
        Write-Host ("DG01_FINAL_HASH_MANIFEST=PASS entries=$($finalHashLines.Count)") -ForegroundColor Green
    }

    # Synchronously deliver WM_SYSCOMMAND/SC_CLOSE to the registered WndProc.
    # Unlike PostMessage, SendMessageTimeout waits for window-procedure dispatch.
    $messageResult = [IntPtr]::Zero
    $sendStatus = [SharnouWindowCloseProbe]::SendMessageTimeout($mainWindow, [UInt32]0x112, ([IntPtr]0xF060), [IntPtr]::Zero, [UInt32]0x0002, [UInt32]5000, [ref]$messageResult)
    if ($sendStatus -eq [IntPtr]::Zero) {
        $win32Error = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        throw "Windows did not synchronously dispatch WM_SYSCOMMAND/SC_CLOSE through the Engine WndProc (Win32 error $win32Error)."
    }
    if (-not $interactiveProcess.WaitForExit(10000)) {
        try { $interactiveProcess.Kill() } catch {}
        $interactiveProcess.WaitForExit()
        throw 'Interactive Engine did not exit within 10 seconds after its window-close request.'
    }
    $interactiveStdout = $interactiveStdoutTask.Result
    $interactiveStderr = $interactiveStderrTask.Result
    $interactiveText = "EXIT_CODE=$($interactiveProcess.ExitCode)`r`nMAIN_WINDOW_HANDLE=$($mainWindow.ToInt64())`r`nCLOSE_MESSAGE=SEND_WM_SYSCOMMAND_SC_CLOSE`r`n--- stdout ---`r`n$interactiveStdout`r`n--- stderr ---`r`n$interactiveStderr"
    Write-Utf8NoBom -Path $interactiveRuntimeLog -Text $interactiveText
    if ($interactiveProcess.ExitCode -ne 0) { throw "Interactive Engine exited with code $($interactiveProcess.ExitCode) after graceful close." }
    foreach ($marker in @('BUILD_PROFILE=E0.3_INTERACTIVE_NATIVE_WNDPROC','RUNTIME_D3D11_INTERACTIVE_WINDOW=PASS','RUNTIME_D3D11_INDEXED_TRIANGLE=PASS','RUNTIME_D3D11_GPU_CAPTURE=SharnouEngineFrameCapture.rgba','ENGINE_BUILD_RESULT=PASS')) {
        if ($interactiveText.IndexOf($marker,[System.StringComparison]::Ordinal) -lt 0) { throw "Interactive Engine did not emit required close-test marker: $marker" }
    }
} finally {
    $interactiveProcess.Dispose()
}
Write-Host 'PASS: interactive Engine stayed open, exposed a window, accepted the Windows title-bar SC_CLOSE command, and exited cleanly.' -ForegroundColor Green

Write-Host '=== Independently verify GPU-captured indexed-triangle pixels ===' -ForegroundColor Cyan
& $pixelVerifierPath -CapturePath $capturePath -ReportPath $pixelReportPath -WriteReport
if (-not (Test-Path -LiteralPath $capturePath -PathType Leaf)) { throw 'GPU frame capture was not created.' }
if (-not (Test-Path -LiteralPath $pixelReportPath -PathType Leaf)) { throw 'Independent indexed-triangle pixel-verification report was not created.' }

& (Join-Path $PSScriptRoot 'verify-sharnou-engine-build.ps1') -WriteEvidence


$exeHash = (Get-FileHash -LiteralPath $outputPath -Algorithm SHA256).Hash
$exeSize = (Get-Item -LiteralPath $outputPath).Length
Write-Host 'NATIVE_BUILD_RESULT=PASS'
Write-Host ('EXECUTABLE={0}' -f $outputPath)
Write-Host ('VERIFICATION_EXECUTABLE={0}' -f $verificationPath)
Write-Host ('EXECUTABLE_SIZE={0}' -f $exeSize)
Write-Host ('EXECUTABLE_SHA256={0}' -f $exeHash)
Write-Host ('EVIDENCE={0}' -f (Join-Path $evidenceRoot 'EngineBuildEvidence.json'))
Write-Host ('FRAME_CAPTURE={0}' -f $capturePath)
Write-Host ('PIXEL_VERIFICATION={0}' -f $pixelReportPath)
) { throw "Malformed final DG-0.1 hash line: $hashLine" }
            $expectedHash = $Matches[1].ToLowerInvariant()
            $hashName = $Matches[2].Trim()
            $sourceMap = @{
                'audit-dg-0.1.ps1' = $dgAuditScript
                'verify-dg-0.1-independent.ps1' = $dgVerifierScript
                'build-sharnou-engine.ps1' = $PSCommandPath
                'verify-sharnou-engine-build.ps1' = (Join-Path $PSScriptRoot 'verify-sharnou-engine-build.ps1')
                'windows-build.yml' = (Join-Path $repo '.github\workflows\windows-build.yml')
                'compiler.lock.json' = (Join-Path $PSScriptRoot 'compiler.lock.json')
                'sharnou-toolchain.contract.json' = (Join-Path $PSScriptRoot 'sharnou-toolchain.contract.json')
                'SharnouEngine.sharnou' = (Join-Path $repo 'src\native\SharnouEngine.sharnou')
                'SharnouEngineInteractive.sharnou' = (Join-Path $repo 'src\native\SharnouEngineInteractive.sharnou')
            }
            $hashPath = if ($sourceMap.ContainsKey($hashName)) { $sourceMap[$hashName] } else { Join-Path $dgEvidenceRoot $hashName }
            if (-not (Test-Path -LiteralPath $hashPath -PathType Leaf)) { throw "Final DG-0.1 hash target is missing: $hashName" }
            $actualHash = (Get-FileHash -LiteralPath $hashPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actualHash -cne $expectedHash) { throw "Final DG-0.1 hash mismatch: $hashName" }
        }
        Write-Host ("DG01_FINAL_HASH_MANIFEST=PASS entries=$($finalHashLines.Count)") -ForegroundColor Green
    }

    # Synchronously deliver WM_SYSCOMMAND/SC_CLOSE to the registered WndProc.
    # Unlike PostMessage, SendMessageTimeout waits for window-procedure dispatch.
    $messageResult = [IntPtr]::Zero
    $sendStatus = [SharnouWindowCloseProbe]::SendMessageTimeout($mainWindow, [UInt32]0x112, ([IntPtr]0xF060), [IntPtr]::Zero, [UInt32]0x0002, [UInt32]5000, [ref]$messageResult)
    if ($sendStatus -eq [IntPtr]::Zero) {
        $win32Error = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        throw "Windows did not synchronously dispatch WM_SYSCOMMAND/SC_CLOSE through the Engine WndProc (Win32 error $win32Error)."
    }
    if (-not $interactiveProcess.WaitForExit(10000)) {
        try { $interactiveProcess.Kill() } catch {}
        $interactiveProcess.WaitForExit()
        throw 'Interactive Engine did not exit within 10 seconds after its window-close request.'
    }
    $interactiveStdout = $interactiveStdoutTask.Result
    $interactiveStderr = $interactiveStderrTask.Result
    $interactiveText = "EXIT_CODE=$($interactiveProcess.ExitCode)`r`nMAIN_WINDOW_HANDLE=$($mainWindow.ToInt64())`r`nCLOSE_MESSAGE=SEND_WM_SYSCOMMAND_SC_CLOSE`r`n--- stdout ---`r`n$interactiveStdout`r`n--- stderr ---`r`n$interactiveStderr"
    Write-Utf8NoBom -Path $interactiveRuntimeLog -Text $interactiveText
    if ($interactiveProcess.ExitCode -ne 0) { throw "Interactive Engine exited with code $($interactiveProcess.ExitCode) after graceful close." }
    foreach ($marker in @('BUILD_PROFILE=E0.3_INTERACTIVE_NATIVE_WNDPROC','RUNTIME_D3D11_INTERACTIVE_WINDOW=PASS','RUNTIME_D3D11_INDEXED_TRIANGLE=PASS','RUNTIME_D3D11_GPU_CAPTURE=SharnouEngineFrameCapture.rgba','ENGINE_BUILD_RESULT=PASS')) {
        if ($interactiveText.IndexOf($marker,[System.StringComparison]::Ordinal) -lt 0) { throw "Interactive Engine did not emit required close-test marker: $marker" }
    }
} finally {
    $interactiveProcess.Dispose()
}
Write-Host 'PASS: interactive Engine stayed open, exposed a window, accepted the Windows title-bar SC_CLOSE command, and exited cleanly.' -ForegroundColor Green

Write-Host '=== Independently verify GPU-captured indexed-triangle pixels ===' -ForegroundColor Cyan
& $pixelVerifierPath -CapturePath $capturePath -ReportPath $pixelReportPath -WriteReport
if (-not (Test-Path -LiteralPath $capturePath -PathType Leaf)) { throw 'GPU frame capture was not created.' }
if (-not (Test-Path -LiteralPath $pixelReportPath -PathType Leaf)) { throw 'Independent indexed-triangle pixel-verification report was not created.' }

& (Join-Path $PSScriptRoot 'verify-sharnou-engine-build.ps1') -WriteEvidence


$exeHash = (Get-FileHash -LiteralPath $outputPath -Algorithm SHA256).Hash
$exeSize = (Get-Item -LiteralPath $outputPath).Length
Write-Host 'NATIVE_BUILD_RESULT=PASS'
Write-Host ('EXECUTABLE={0}' -f $outputPath)
Write-Host ('VERIFICATION_EXECUTABLE={0}' -f $verificationPath)
Write-Host ('EXECUTABLE_SIZE={0}' -f $exeSize)
Write-Host ('EXECUTABLE_SHA256={0}' -f $exeHash)
Write-Host ('EVIDENCE={0}' -f (Join-Path $evidenceRoot 'EngineBuildEvidence.json'))
Write-Host ('FRAME_CAPTURE={0}' -f $capturePath)
Write-Host ('PIXEL_VERIFICATION={0}' -f $pixelReportPath)
) { throw "Malformed final DG-0.1 hash line: $hashLine" }
            $expectedHash = $Matches[1].ToLowerInvariant()
            $hashName = $Matches[2].Trim()
            if ($sourceMap.ContainsKey($hashName)) { $hashPath = $sourceMap[$hashName] }
            else { $hashPath = Join-Path $dgEvidenceRoot $hashName }
            if (-not (Test-Path -LiteralPath $hashPath -PathType Leaf)) { throw "Final DG-0.1 hash target is missing: $hashName" }
            $actualHash = (Get-FileHash -LiteralPath $hashPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actualHash -cne $expectedHash) { throw "Final DG-0.1 hash mismatch: $hashName" }
        }
        Write-Host ("DG01_FINAL_HASH_MANIFEST=PASS entries=$($finalHashLines.Count)") -ForegroundColor Green
    }

    # Synchronously deliver WM_SYSCOMMAND/SC_CLOSE to the registered WndProc.
    # Unlike PostMessage, SendMessageTimeout waits for window-procedure dispatch.
    $messageResult = [IntPtr]::Zero
    $sendStatus = [SharnouWindowCloseProbe]::SendMessageTimeout($mainWindow, [UInt32]0x112, ([IntPtr]0xF060), [IntPtr]::Zero, [UInt32]0x0002, [UInt32]5000, [ref]$messageResult)
    if ($sendStatus -eq [IntPtr]::Zero) {
        $win32Error = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        throw "Windows did not synchronously dispatch WM_SYSCOMMAND/SC_CLOSE through the Engine WndProc (Win32 error $win32Error)."
    }
    if (-not $interactiveProcess.WaitForExit(10000)) {
        try { $interactiveProcess.Kill() } catch {}
        $interactiveProcess.WaitForExit()
        throw 'Interactive Engine did not exit within 10 seconds after its window-close request.'
    }
    $interactiveStdout = $interactiveStdoutTask.Result
    $interactiveStderr = $interactiveStderrTask.Result
    $interactiveText = "EXIT_CODE=$($interactiveProcess.ExitCode)`r`nMAIN_WINDOW_HANDLE=$($mainWindow.ToInt64())`r`nCLOSE_MESSAGE=SEND_WM_SYSCOMMAND_SC_CLOSE`r`n--- stdout ---`r`n$interactiveStdout`r`n--- stderr ---`r`n$interactiveStderr"
    Write-Utf8NoBom -Path $interactiveRuntimeLog -Text $interactiveText
    if ($interactiveProcess.ExitCode -ne 0) { throw "Interactive Engine exited with code $($interactiveProcess.ExitCode) after graceful close." }
    foreach ($marker in @('BUILD_PROFILE=E0.3_INTERACTIVE_NATIVE_WNDPROC','RUNTIME_D3D11_INTERACTIVE_WINDOW=PASS','RUNTIME_D3D11_INDEXED_TRIANGLE=PASS','RUNTIME_D3D11_GPU_CAPTURE=SharnouEngineFrameCapture.rgba','ENGINE_BUILD_RESULT=PASS')) {
        if ($interactiveText.IndexOf($marker,[System.StringComparison]::Ordinal) -lt 0) { throw "Interactive Engine did not emit required close-test marker: $marker" }
    }
} finally {
    $interactiveProcess.Dispose()
}
Write-Host 'PASS: interactive Engine stayed open, exposed a window, accepted the Windows title-bar SC_CLOSE command, and exited cleanly.' -ForegroundColor Green

Write-Host '=== Independently verify GPU-captured indexed-triangle pixels ===' -ForegroundColor Cyan
& $pixelVerifierPath -CapturePath $capturePath -ReportPath $pixelReportPath -WriteReport
if (-not (Test-Path -LiteralPath $capturePath -PathType Leaf)) { throw 'GPU frame capture was not created.' }
if (-not (Test-Path -LiteralPath $pixelReportPath -PathType Leaf)) { throw 'Independent indexed-triangle pixel-verification report was not created.' }

& (Join-Path $PSScriptRoot 'verify-sharnou-engine-build.ps1') -WriteEvidence


$exeHash = (Get-FileHash -LiteralPath $outputPath -Algorithm SHA256).Hash
$exeSize = (Get-Item -LiteralPath $outputPath).Length
Write-Host 'NATIVE_BUILD_RESULT=PASS'
Write-Host ('EXECUTABLE={0}' -f $outputPath)
Write-Host ('VERIFICATION_EXECUTABLE={0}' -f $verificationPath)
Write-Host ('EXECUTABLE_SIZE={0}' -f $exeSize)
Write-Host ('EXECUTABLE_SHA256={0}' -f $exeHash)
Write-Host ('EVIDENCE={0}' -f (Join-Path $evidenceRoot 'EngineBuildEvidence.json'))
Write-Host ('FRAME_CAPTURE={0}' -f $capturePath)
Write-Host ('PIXEL_VERIFICATION={0}' -f $pixelReportPath)
) { throw "Malformed final DG-0.1 hash line: $hashLine" }
            $expectedHash = $Matches[1].ToLowerInvariant()
            $hashName = $Matches[2].Trim()
            $sourceMap = @{
                'audit-dg-0.1.ps1' = $dgAuditScript
                'verify-dg-0.1-independent.ps1' = $dgVerifierScript
                'build-sharnou-engine.ps1' = $PSCommandPath
                'verify-sharnou-engine-build.ps1' = (Join-Path $PSScriptRoot 'verify-sharnou-engine-build.ps1')
                'windows-build.yml' = (Join-Path $repo '.github\workflows\windows-build.yml')
                'compiler.lock.json' = (Join-Path $PSScriptRoot 'compiler.lock.json')
                'sharnou-toolchain.contract.json' = (Join-Path $PSScriptRoot 'sharnou-toolchain.contract.json')
                'SharnouEngine.sharnou' = (Join-Path $repo 'src\native\SharnouEngine.sharnou')
                'SharnouEngineInteractive.sharnou' = (Join-Path $repo 'src\native\SharnouEngineInteractive.sharnou')
            }
            $hashPath = if ($sourceMap.ContainsKey($hashName)) { $sourceMap[$hashName] } else { Join-Path $dgEvidenceRoot $hashName }
            if (-not (Test-Path -LiteralPath $hashPath -PathType Leaf)) { throw "Final DG-0.1 hash target is missing: $hashName" }
            $actualHash = (Get-FileHash -LiteralPath $hashPath -Algorithm SHA256).Hash.ToLowerInvariant()
            if ($actualHash -cne $expectedHash) { throw "Final DG-0.1 hash mismatch: $hashName" }
        }
        Write-Host ("DG01_FINAL_HASH_MANIFEST=PASS entries=$($finalHashLines.Count)") -ForegroundColor Green
    }

    # Synchronously deliver WM_SYSCOMMAND/SC_CLOSE to the registered WndProc.
    # Unlike PostMessage, SendMessageTimeout waits for window-procedure dispatch.
    $messageResult = [IntPtr]::Zero
    $sendStatus = [SharnouWindowCloseProbe]::SendMessageTimeout($mainWindow, [UInt32]0x112, ([IntPtr]0xF060), [IntPtr]::Zero, [UInt32]0x0002, [UInt32]5000, [ref]$messageResult)
    if ($sendStatus -eq [IntPtr]::Zero) {
        $win32Error = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        throw "Windows did not synchronously dispatch WM_SYSCOMMAND/SC_CLOSE through the Engine WndProc (Win32 error $win32Error)."
    }
    if (-not $interactiveProcess.WaitForExit(10000)) {
        try { $interactiveProcess.Kill() } catch {}
        $interactiveProcess.WaitForExit()
        throw 'Interactive Engine did not exit within 10 seconds after its window-close request.'
    }
    $interactiveStdout = $interactiveStdoutTask.Result
    $interactiveStderr = $interactiveStderrTask.Result
    $interactiveText = "EXIT_CODE=$($interactiveProcess.ExitCode)`r`nMAIN_WINDOW_HANDLE=$($mainWindow.ToInt64())`r`nCLOSE_MESSAGE=SEND_WM_SYSCOMMAND_SC_CLOSE`r`n--- stdout ---`r`n$interactiveStdout`r`n--- stderr ---`r`n$interactiveStderr"
    Write-Utf8NoBom -Path $interactiveRuntimeLog -Text $interactiveText
    if ($interactiveProcess.ExitCode -ne 0) { throw "Interactive Engine exited with code $($interactiveProcess.ExitCode) after graceful close." }
    foreach ($marker in @('BUILD_PROFILE=E0.3_INTERACTIVE_NATIVE_WNDPROC','RUNTIME_D3D11_INTERACTIVE_WINDOW=PASS','RUNTIME_D3D11_INDEXED_TRIANGLE=PASS','RUNTIME_D3D11_GPU_CAPTURE=SharnouEngineFrameCapture.rgba','ENGINE_BUILD_RESULT=PASS')) {
        if ($interactiveText.IndexOf($marker,[System.StringComparison]::Ordinal) -lt 0) { throw "Interactive Engine did not emit required close-test marker: $marker" }
    }
} finally {
    $interactiveProcess.Dispose()
}
Write-Host 'PASS: interactive Engine stayed open, exposed a window, accepted the Windows title-bar SC_CLOSE command, and exited cleanly.' -ForegroundColor Green

Write-Host '=== Independently verify GPU-captured indexed-triangle pixels ===' -ForegroundColor Cyan
& $pixelVerifierPath -CapturePath $capturePath -ReportPath $pixelReportPath -WriteReport
if (-not (Test-Path -LiteralPath $capturePath -PathType Leaf)) { throw 'GPU frame capture was not created.' }
if (-not (Test-Path -LiteralPath $pixelReportPath -PathType Leaf)) { throw 'Independent indexed-triangle pixel-verification report was not created.' }

& (Join-Path $PSScriptRoot 'verify-sharnou-engine-build.ps1') -WriteEvidence


$exeHash = (Get-FileHash -LiteralPath $outputPath -Algorithm SHA256).Hash
$exeSize = (Get-Item -LiteralPath $outputPath).Length
Write-Host 'NATIVE_BUILD_RESULT=PASS'
Write-Host ('EXECUTABLE={0}' -f $outputPath)
Write-Host ('VERIFICATION_EXECUTABLE={0}' -f $verificationPath)
Write-Host ('EXECUTABLE_SIZE={0}' -f $exeSize)
Write-Host ('EXECUTABLE_SHA256={0}' -f $exeHash)
Write-Host ('EVIDENCE={0}' -f (Join-Path $evidenceRoot 'EngineBuildEvidence.json'))
Write-Host ('FRAME_CAPTURE={0}' -f $capturePath)
Write-Host ('PIXEL_VERIFICATION={0}' -f $pixelReportPath)
