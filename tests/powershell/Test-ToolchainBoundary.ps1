[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repositoryRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$verifierPath = Join-Path $repositoryRoot 'toolchain/verify-sharnou-toolchain.ps1'
$buildPath = Join-Path $repositoryRoot 'toolchain/build-sharnou-engine.ps1'
if (-not (Test-Path -LiteralPath $verifierPath -PathType Leaf)) { throw "Compiler verifier is missing: $verifierPath" }
if (-not (Test-Path -LiteralPath $buildPath -PathType Leaf)) { throw "Engine build wrapper is missing: $buildPath" }

$windowsPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
if (-not (Test-Path -LiteralPath $windowsPowerShell -PathType Leaf)) {
    throw 'Built-in Windows PowerShell 5.1 is unavailable on this Windows runner.'
}

$temporaryRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("sharnou-toolchain-boundary-" + [guid]::NewGuid().ToString('N'))
[System.IO.Directory]::CreateDirectory($temporaryRoot) | Out-Null
$caseResults = [System.Collections.Generic.List[object]]::new()
$caseCount = 0
$passedCount = 0

function Quote-ProcessArgument {
    param([string] $Value)
    return '"' + $Value.Replace('"', '\"') + '"'
}

function Invoke-WindowsPowerShell {
    param(
        [string] $ScriptPath,
        [string[]] $Arguments
    )
    $start = [System.Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $windowsPowerShell
    $argumentParts = @('-NoLogo', '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', (Quote-ProcessArgument $ScriptPath))
    foreach ($argument in $Arguments) { $argumentParts += (Quote-ProcessArgument $argument) }
    $start.Arguments = $argumentParts -join ' '
    $start.WorkingDirectory = $repositoryRoot
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true

    $process = [System.Diagnostics.Process]::new()
    $process.StartInfo = $start
    try {
        if (-not $process.Start()) { throw "Could not start Windows PowerShell for $ScriptPath." }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(30000)) {
            try { $process.Kill() } catch {}
            $process.WaitForExit()
            throw "Windows PowerShell timed out while executing $ScriptPath."
        }
        $process.WaitForExit()
        return [pscustomobject]@{
            exitCode = [int]$process.ExitCode
            stdout = $stdoutTask.Result
            stderr = $stderrTask.Result
        }
    }
    finally {
        $process.Dispose()
    }
}

function New-PeFixture {
    param(
        [string] $Path,
        [UInt16] $Machine = 0x8664,
        [UInt16] $OptionalMagic = 0x020B,
        [int] $PeOffset = 0x80
    )
    $bytes = [byte[]]::new(512)
    $bytes[0] = 0x4D
    $bytes[1] = 0x5A
    [System.Array]::Copy([System.BitConverter]::GetBytes([int]$PeOffset), 0, $bytes, 0x3C, 4)

    if ($PeOffset -ge 0 -and ($PeOffset + 24) -lt $bytes.Length) {
        $bytes[$PeOffset] = 0x50
        $bytes[$PeOffset + 1] = 0x45
        $bytes[$PeOffset + 2] = 0
        $bytes[$PeOffset + 3] = 0
        [System.Array]::Copy([System.BitConverter]::GetBytes([UInt16]$Machine), 0, $bytes, $PeOffset + 4, 2)
        [System.Array]::Copy([System.BitConverter]::GetBytes([UInt16]1), 0, $bytes, $PeOffset + 6, 2)
        [System.Array]::Copy([System.BitConverter]::GetBytes([UInt16]240), 0, $bytes, $PeOffset + 20, 2)
        [System.Array]::Copy([System.BitConverter]::GetBytes([UInt16]$OptionalMagic), 0, $bytes, $PeOffset + 24, 2)
    }
    [System.IO.File]::WriteAllBytes($Path, $bytes)
    return $Path
}

function Assert-Case {
    param([string] $Name, [bool] $Passed, [string] $Detail)
    $script:caseCount++
    if (-not $Passed) { throw "CASE FAILED [$Name]: $Detail" }
    $script:passedCount++
    $script:caseResults.Add([pscustomobject]@{
        case = $Name
        expected = 'PASS'
        observed = 'PASS'
        detail = $Detail
    })
}

try {
    # Missing compiler: preserve the explicit MISSING disposition and exit code 2.
    $missingPath = Join-Path $temporaryRoot 'not-present.exe'
    $missing = Invoke-WindowsPowerShell -ScriptPath $verifierPath -Arguments @('-Compiler', $missingPath)
    Assert-Case -Name 'missing compiler is reported as missing' -Passed (
        $missing.exitCode -eq 2 -and
        $missing.stdout.Contains('STATUS=MISSING') -and
        $missing.stdout.Contains('"status":"MISSING"') -and
        $missing.stdout.Contains('ENGINE_BUILD_AUTHORIZED=false')
    ) -Detail 'Exit 2, structured MISSING report, and build authorization false.'

    # A structurally plausible AMD64 PE32+ is still not proof of the compiler CLI or language.
    $amd64Path = New-PeFixture -Path (Join-Path $temporaryRoot 'amd64-unqualified.exe')
    $amd64 = Invoke-WindowsPowerShell -ScriptPath $verifierPath -Arguments @('-Compiler', $amd64Path)
    Assert-Case -Name 'AMD64 PE presence does not qualify compiler compatibility' -Passed (
        $amd64.exitCode -eq 3 -and
        $amd64.stdout.Contains('STATUS=PRESENT_UNQUALIFIED') -and
        $amd64.stdout.Contains('"compilerCliCompatibility":"NOT_PROVEN"') -and
        $amd64.stdout.Contains('"sourceLanguageCompatibility":"NOT_PROVEN"') -and
        $amd64.stdout.Contains('ENGINE_BUILD_AUTHORIZED=false') -and
        -not $amd64.stdout.Contains('PASS: compiler found')
    ) -Detail 'Exit 3; PE presence is explicitly UNQUALIFIED and the CLI is not invoked.'

    # Invalid PE identity must never receive PRESENT_UNQUALIFIED.
    $invalidPath = Join-Path $temporaryRoot 'invalid.exe'
    [System.IO.File]::WriteAllBytes($invalidPath, [byte[]]@(0x00, 0x01, 0x02, 0x03))
    $invalid = Invoke-WindowsPowerShell -ScriptPath $verifierPath -Arguments @('-Compiler', $invalidPath)
    Assert-Case -Name 'invalid MZ file is rejected' -Passed (
        $invalid.exitCode -ne 0 -and -not $invalid.stdout.Contains('STATUS=PRESENT_UNQUALIFIED')
    ) -Detail 'Malformed binary is rejected before any compatibility claim.'

    $wrongMachinePath = New-PeFixture -Path (Join-Path $temporaryRoot 'x86.exe') -Machine 0x014C -OptionalMagic 0x010B
    $wrongMachine = Invoke-WindowsPowerShell -ScriptPath $verifierPath -Arguments @('-Compiler', $wrongMachinePath)
    Assert-Case -Name 'non-AMD64 PE is rejected' -Passed (
        $wrongMachine.exitCode -ne 0 -and -not $wrongMachine.stdout.Contains('STATUS=PRESENT_UNQUALIFIED')
    ) -Detail 'Wrong machine type is rejected before any compatibility claim.'

    $wrongFormatPath = New-PeFixture -Path (Join-Path $temporaryRoot 'pe32.exe') -OptionalMagic 0x010B
    $wrongFormat = Invoke-WindowsPowerShell -ScriptPath $verifierPath -Arguments @('-Compiler', $wrongFormatPath)
    Assert-Case -Name 'PE32 is rejected where PE32+ is required' -Passed (
        $wrongFormat.exitCode -ne 0 -and -not $wrongFormat.stdout.Contains('STATUS=PRESENT_UNQUALIFIED')
    ) -Detail 'Wrong optional-header format is rejected before any compatibility claim.'

    $badOffsetPath = New-PeFixture -Path (Join-Path $temporaryRoot 'bad-offset.exe') -PeOffset 0x7FFFFF
    $badOffset = Invoke-WindowsPowerShell -ScriptPath $verifierPath -Arguments @('-Compiler', $badOffsetPath)
    Assert-Case -Name 'out-of-range PE header offset is rejected' -Passed (
        $badOffset.exitCode -ne 0 -and -not $badOffset.stdout.Contains('STATUS=PRESENT_UNQUALIFIED')
    ) -Detail 'Out-of-range PE metadata is rejected.'

    # The build wrapper must stop at exit code 3 and must not attempt to execute the fake compiler.
    $buildOutput = Join-Path $temporaryRoot 'SharnouEngine.exe'
    $build = Invoke-WindowsPowerShell -ScriptPath $buildPath -Arguments @(
        '-Compiler', $amd64Path,
        '-Output', $buildOutput
    )
    $buildOutputText = $build.stdout + [Environment]::NewLine + $build.stderr
    Assert-Case -Name 'build wrapper blocks an unqualified AMD64 compiler' -Passed (
        $build.exitCode -ne 0 -and
        $buildOutputText.Contains('ENGINE_BUILD_BLOCKED:') -and
        $buildOutputText.Contains('NOT PROVEN') -and
        -not (Test-Path -LiteralPath $buildOutput)
    ) -Detail 'Build exits before the compiler invocation and produces no executable.'

    Assert-Case -Name 'blocked compiler status is not described as product build success' -Passed (
        $buildOutputText -notmatch '(?i)ENGINE_BUILD_RESULT=PASS|PASS:\s+.*SharnouEngine\.exe'
    ) -Detail 'No product-build success marker is emitted for the unqualified compiler candidate.'

    # A missing compiler must also stop the build wrapper before any compiler invocation.
    $missingBuildOutput = Join-Path $temporaryRoot 'MissingCompilerEngine.exe'
    $missingBuild = Invoke-WindowsPowerShell -ScriptPath $buildPath -Arguments @(
        '-Compiler', $missingPath,
        '-Output', $missingBuildOutput
    )
    $missingBuildText = $missingBuild.stdout + [Environment]::NewLine + $missingBuild.stderr
    Assert-Case -Name 'build wrapper blocks when approved compiler is missing' -Passed (
        $missingBuild.exitCode -ne 0 -and
        $missingBuildText.Contains('ENGINE_BUILD_BLOCKED:') -and
        $missingBuildText.Contains('no approved self-contained compiler executable is present') -and
        -not (Test-Path -LiteralPath $missingBuildOutput)
    ) -Detail 'Missing compiler is classified as BLOCKED and no executable is produced.'
}
finally {
    if (Test-Path -LiteralPath $temporaryRoot) {
        Remove-Item -LiteralPath $temporaryRoot -Recurse -Force
    }
}

if ($passedCount -ne $caseCount -or $caseCount -ne 9) {
    throw "Toolchain boundary tests incomplete: $passedCount/$caseCount cases."
}

$reportRoot = Join-Path $repositoryRoot 'Build/PowerShellEvidence'
[System.IO.Directory]::CreateDirectory($reportRoot) | Out-Null
$reportPath = Join-Path $reportRoot 'ToolchainBoundaryTests.json'
$report = [pscustomobject]@{
    schema = 'sharnou-toolchain-boundary-tests/1'
    outcome = 'PASS'
    testedScripts = @('toolchain/verify-sharnou-toolchain.ps1', 'toolchain/build-sharnou-engine.ps1')
    testCount = $caseCount
    passed = $passedCount
    failed = 0
    cases = @($caseResults)
}
[System.IO.File]::WriteAllText($reportPath, ($report | ConvertTo-Json -Depth 8), [System.Text.UTF8Encoding]::new($false))
Write-Host 'TOOLCHAIN_BOUNDARY_TESTS=PASS'
Write-Host "TOOLCHAIN_BOUNDARY_CASES=$passedCount/$caseCount"
Write-Host "TOOLCHAIN_BOUNDARY_REPORT=$reportPath"
