# Windows PowerShell 5.1 regression tests for tools/sharnou-policy.ps1.
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$policyScript = Join-Path $repoRoot 'tools\sharnou-policy.ps1'
if (-not (Test-Path -LiteralPath $policyScript -PathType Leaf)) {
    throw "Policy validator under test is missing: $policyScript"
}

$testRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('SharnouPolicyTests-' + [Guid]::NewGuid().ToString('N'))
$null = New-Item -ItemType Directory -Path $testRoot -Force
$passed = 0
$total = 0
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)

function New-PolicyRoot {
    param([string] $Name)
    $root = Join-Path $script:testRoot $Name
    $null = New-Item -ItemType Directory -Path $root -Force
    return $root
}

function Add-FixtureFile {
    param([string] $Root, [string] $RelativePath, [string] $Text)
    $fullPath = Join-Path $Root ($RelativePath.Replace('/', [System.IO.Path]::DirectorySeparatorChar))
    $parent = Split-Path -Parent $fullPath
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $parent -Force
    }
    [System.IO.File]::WriteAllText($fullPath, $Text, $script:utf8NoBom)
}

function Invoke-PolicyValidator {
    param([string] $Root)
    $start = New-Object System.Diagnostics.ProcessStartInfo
    $start.FileName = 'powershell.exe'
    $start.Arguments = '-NoLogo -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "' + $script:policyScript + '" -Root "' + $Root + '"'
    $start.WorkingDirectory = $script:repoRoot
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    $process = New-Object System.Diagnostics.Process
    $process.StartInfo = $start
    try {
        if (-not $process.Start()) {
            throw 'Could not start powershell.exe for policy-validator test.'
        }
        $stdoutTask = $process.StandardOutput.ReadToEndAsync()
        $stderrTask = $process.StandardError.ReadToEndAsync()
        if (-not $process.WaitForExit(30000)) {
            try { $process.Kill() } catch {}
            $process.WaitForExit()
            throw 'Policy validator exceeded the 30-second test watchdog.'
        }
        $process.WaitForExit()
        return [pscustomobject]@{
            ExitCode = $process.ExitCode
            StdOut = $stdoutTask.Result
            StdErr = $stderrTask.Result
        }
    } finally {
        $process.Dispose()
    }
}

function Assert-PolicyCase {
    param(
        [string] $Name,
        [string] $Root,
        [int] $ExpectedExitCode,
        [string] $ExpectedDiagnostic = ''
    )
    $script:total++
    $result = Invoke-PolicyValidator -Root $Root
    $combined = $result.StdOut + $result.StdErr
    $ok = $result.ExitCode -eq $ExpectedExitCode
    if ($ok -and $ExpectedExitCode -eq 0) {
        $ok = $combined -match 'POLICY_RESULT=PASS violations=0'
    }
    if ($ok -and $ExpectedExitCode -ne 0) {
        $ok = $combined -match 'POLICY_RESULT=FAIL'
    }
    if ($ok -and -not [string]::IsNullOrWhiteSpace($ExpectedDiagnostic)) {
        $ok = $combined.IndexOf($ExpectedDiagnostic, [System.StringComparison]::OrdinalIgnoreCase) -ge 0
    }
    if (-not $ok) {
        Write-Host ("FAIL: {0} expected exit={1} actual exit={2}" -f $Name, $ExpectedExitCode, $result.ExitCode) -ForegroundColor Red
        if ($result.StdOut) { Write-Host ("stdout: " + $result.StdOut) }
        if ($result.StdErr) { Write-Host ("stderr: " + $result.StdErr) }
        return
    }
    $script:passed++
    Write-Host ("PASS: " + $Name) -ForegroundColor Green
}

try {
    $clean = New-PolicyRoot -Name 'clean-baseline'
    Add-FixtureFile -Root $clean -RelativePath 'assets/textures/hero.ktx2' -Text 'KTX2 fixture bytes'
    Add-FixtureFile -Root $clean -RelativePath 'assets/textures/ui.avif' -Text 'AVIF fixture bytes'
    Add-FixtureFile -Root $clean -RelativePath 'assets/models/hero.gltf' -Text '{"asset":{"version":"2.0"}}'
    Add-FixtureFile -Root $clean -RelativePath 'contracts/toolchain.json' -Text '{"forbidden":["Visual Studio","MSBuild","CMake","vcpkg"]}'
    Assert-PolicyCase -Name 'approved baseline formats and declarative contract accepted' -Root $clean -ExpectedExitCode 0

    $forbiddenFile = New-PolicyRoot -Name 'forbidden-build-file'
    Add-FixtureFile -Root $forbiddenFile -RelativePath 'CMakeLists.txt' -Text '# forbidden build definition'
    Assert-PolicyCase -Name 'forbidden CMakeLists file rejected' -Root $forbiddenFile -ExpectedExitCode 1 -ExpectedDiagnostic 'FORBIDDEN BUILD FILE'

    $slnFile = New-PolicyRoot -Name 'forbidden-solution-file'
    Add-FixtureFile -Root $slnFile -RelativePath 'Project.sln' -Text 'Visual Studio Solution File'
    Assert-PolicyCase -Name 'Visual Studio solution file rejected' -Root $slnFile -ExpectedExitCode 1 -ExpectedDiagnostic 'FORBIDDEN BUILD FILE'

    $directPowerShell = New-PolicyRoot -Name 'direct-powershell-command'
    Add-FixtureFile -Root $directPowerShell -RelativePath 'scripts/build.ps1' -Text 'cmake.exe --version'
    Assert-PolicyCase -Name 'direct PowerShell tool invocation rejected' -Root $directPowerShell -ExpectedExitCode 1 -ExpectedDiagnostic 'FORBIDDEN ACTIVE TOOL COMMAND'

    $startProcess = New-PolicyRoot -Name 'start-process-command'
    Add-FixtureFile -Root $startProcess -RelativePath 'scripts/build.ps1' -Text "Start-Process -FilePath 'msbuild.exe' -ArgumentList '/version'"
    Assert-PolicyCase -Name 'Start-Process tool launch rejected' -Root $startProcess -ExpectedExitCode 1 -ExpectedDiagnostic 'FORBIDDEN ACTIVE TOOL PROCESS ARGUMENT'

    $commentsOnly = New-PolicyRoot -Name 'comment-only'
    Add-FixtureFile -Root $commentsOnly -RelativePath 'scripts/notes.ps1' -Text @'
# cmake.exe --version
# Do not use MSBuild or Visual Studio.
Write-Host 'Do not invoke cmake.exe or msbuild.exe.'
'@
    Add-FixtureFile -Root $commentsOnly -RelativePath 'scripts/notes.cmd' -Text @'
REM cmake.exe --version
:: msbuild.exe /version
echo Do not install CMake
'@
    Assert-PolicyCase -Name 'PowerShell and batch comments/descriptive text do not trigger false positives' -Root $commentsOnly -ExpectedExitCode 0

    $yamlComments = New-PolicyRoot -Name 'workflow-comments'
    Add-FixtureFile -Root $yamlComments -RelativePath '.github/workflows/notes.yml' -Text @'
# run: cmake --version
name: CMake documentation only
description: "MSBuild is not invoked here"
jobs:
  test:
    steps:
      - name: Describe policy
        run: echo "CMake is not used"
'@
    Assert-PolicyCase -Name 'workflow comments and descriptive strings accepted' -Root $yamlComments -ExpectedExitCode 0

    $yamlRun = New-PolicyRoot -Name 'workflow-active-run'
    Add-FixtureFile -Root $yamlRun -RelativePath '.github/workflows/build.yml' -Text @'
name: test
jobs:
  build:
    steps:
      - name: prohibited
        run: |
          cmake --version
'@
    Assert-PolicyCase -Name 'active workflow command rejected' -Root $yamlRun -ExpectedExitCode 1 -ExpectedDiagnostic 'FORBIDDEN ACTIVE WORKFLOW TOOL'

    $yamlAction = New-PolicyRoot -Name 'workflow-prohibited-action'
    Add-FixtureFile -Root $yamlAction -RelativePath '.github/workflows/build.yml' -Text @'
jobs:
  build:
    steps:
      - uses: vendor/setup-cmake@v1
'@
    Assert-PolicyCase -Name 'workflow tool-bootstrap action rejected' -Root $yamlAction -ExpectedExitCode 1 -ExpectedDiagnostic 'FORBIDDEN WORKFLOW TOOL ACTION'

    $batchCommand = New-PolicyRoot -Name 'batch-active-command'
    Add-FixtureFile -Root $batchCommand -RelativePath 'scripts/build.cmd' -Text @'
@echo off
cmake.exe --version
'@
    Assert-PolicyCase -Name 'active batch tool invocation rejected' -Root $batchCommand -ExpectedExitCode 1 -ExpectedDiagnostic 'FORBIDDEN ACTIVE TOOL COMMAND'

    $legacy = New-PolicyRoot -Name 'legacy-exclusion'
    Add-FixtureFile -Root $legacy -RelativePath 'legacy/CMakeLists.txt' -Text 'legacy only'
    Add-FixtureFile -Root $legacy -RelativePath 'legacy/build.ps1' -Text 'cmake.exe --version'
    Assert-PolicyCase -Name 'legacy directory explicitly excluded' -Root $legacy -ExpectedExitCode 0

    $badTexture = New-PolicyRoot -Name 'unsupported-texture'
    Add-FixtureFile -Root $badTexture -RelativePath 'assets/textures/hero.png' -Text 'not an approved runtime texture'
    Assert-PolicyCase -Name 'unsupported runtime texture rejected' -Root $badTexture -ExpectedExitCode 1 -ExpectedDiagnostic 'REJECTED TEXTURE FORMAT'

    $badModel = New-PolicyRoot -Name 'unsupported-model'
    Add-FixtureFile -Root $badModel -RelativePath 'assets/models/hero.obj' -Text 'not a runtime scene container'
    Assert-PolicyCase -Name 'source interchange model rejected from runtime models folder' -Root $badModel -ExpectedExitCode 1 -ExpectedDiagnostic 'REJECTED RUNTIME MODEL FORMAT'

    $nativeComment = New-PolicyRoot -Name 'native-comment'
    Add-FixtureFile -Root $nativeComment -RelativePath 'src/example.cpp' -Text @'
 // system("cmake --version");
 int main() { return 0; }
'@
    Assert-PolicyCase -Name 'native-source comments do not trigger false positives' -Root $nativeComment -ExpectedExitCode 0

    $nativeLaunch = New-PolicyRoot -Name 'native-launch'
    Add-FixtureFile -Root $nativeLaunch -RelativePath 'src/example.cpp' -Text 'int main() { system("cmake --version"); return 0; }'
    Assert-PolicyCase -Name 'native process launch of prohibited tool rejected' -Root $nativeLaunch -ExpectedExitCode 1 -ExpectedDiagnostic 'FORBIDDEN ACTIVE NATIVE TOOL LAUNCH'

    $invalidPowerShell = New-PolicyRoot -Name 'unparseable-powershell'
    Add-FixtureFile -Root $invalidPowerShell -RelativePath 'scripts/broken.ps1' -Text 'if ('
    Assert-PolicyCase -Name 'unparseable PowerShell source rejected' -Root $invalidPowerShell -ExpectedExitCode 1 -ExpectedDiagnostic 'UNPARSEABLE POWERSHELL'

    Write-Host ("POLICY_TESTS={0} passed={1} total={2}" -f $(if ($passed -eq $total) { 'PASS' } else { 'FAIL' }), $passed, $total)
    if ($passed -ne $total) {
        exit 1
    }
    exit 0
} finally {
    if (Test-Path -LiteralPath $testRoot) {
        Remove-Item -LiteralPath $testRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
