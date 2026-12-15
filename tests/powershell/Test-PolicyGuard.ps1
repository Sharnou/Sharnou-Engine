[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repositoryRoot = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$policyScript = Join-Path $repositoryRoot 'tools/sharnou-policy.ps1'
$rulesPath = Join-Path $repositoryRoot 'tools/sharnou-policy.rules.json'
if (-not (Test-Path -LiteralPath $policyScript -PathType Leaf)) { throw "Policy validator is missing: $policyScript" }
if (-not (Test-Path -LiteralPath $rulesPath -PathType Leaf)) { throw "Policy rule set is missing: $rulesPath" }

$temporaryRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("sharnou-policy-tests-" + [guid]::NewGuid().ToString('N'))
[System.IO.Directory]::CreateDirectory($temporaryRoot) | Out-Null
$caseResults = [System.Collections.Generic.List[object]]::new()
$caseCount = 0
$passedCount = 0

function Write-TestFile {
    param([string] $Root, [string] $RelativePath, [string] $Text = 'fixture')
    $path = Join-Path $Root ($RelativePath.Replace('/', [string][System.IO.Path]::DirectorySeparatorChar))
    $parent = [System.IO.Path]::GetDirectoryName($path)
    [System.IO.Directory]::CreateDirectory($parent) | Out-Null
    [System.IO.File]::WriteAllText($path, $Text, [System.Text.UTF8Encoding]::new($false))
}

function New-CleanPolicyFixture {
    param([string] $Root)
    Write-TestFile -Root $Root -RelativePath 'README.md' -Text 'The project explicitly rejects CMake, MSBuild and Visual Studio.'
    Write-TestFile -Root $Root -RelativePath 'contracts/toolchain.json' -Text '{"forbidden":["cmake","msbuild","vcpkg"]}'
    Write-TestFile -Root $Root -RelativePath 'tools/CommentOnly.ps1' -Text "# cmake --build .
Write-Host 'Do not invoke msbuild.exe or vcpkg.'"
    Write-TestFile -Root $Root -RelativePath 'workflow/commented.yml' -Text "# run: cmake --build .
name: documentation-only sample"
    Write-TestFile -Root $Root -RelativePath 'assets/textures/login.avif'
    Write-TestFile -Root $Root -RelativePath 'assets/textures/terrain.ktx2'
    Write-TestFile -Root $Root -RelativePath 'assets/models/character.gltf'
    Write-TestFile -Root $Root -RelativePath 'assets/models/world.glb'
    Write-TestFile -Root $Root -RelativePath 'legacy/CMakeLists.txt'
    Write-TestFile -Root $Root -RelativePath 'legacy/build.ps1' -Text '& cmake --build .'
    Write-TestFile -Root $Root -RelativePath 'tools/sharnou-policy.ps1' -Text '& msbuild.exe /m'
}

function Invoke-PolicyCase {
    param(
        [string] $Name,
        [scriptblock] $Populate,
        [bool] $ExpectedPass,
        [string] $ExpectedCode = ''
    )
    $script:caseCount++
    $fixtureRoot = Join-Path $temporaryRoot $Name
    [System.IO.Directory]::CreateDirectory($fixtureRoot) | Out-Null
    New-CleanPolicyFixture -Root $fixtureRoot
    & $Populate $fixtureRoot

    $reportPath = Join-Path $temporaryRoot ($Name + '-report.json')
    $rejected = $false
    $failure = ''
    try {
        $null = & $policyScript -Root $fixtureRoot -RulesPath $rulesPath -ReportPath $reportPath
    }
    catch {
        $rejected = $true
        $failure = $_.Exception.Message
    }

    if (-not (Test-Path -LiteralPath $reportPath -PathType Leaf)) {
        throw "CASE FAILED [$Name]: validator did not emit its evidence report."
    }
    $report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
    if ($report.schema -cne 'sharnou-engine-policy-report/1') {
        throw "CASE FAILED [$Name]: unexpected report schema."
    }

    $violationCodes = @()
    if ($report.violations) {
        $violationCodes = @($report.violations | ForEach-Object { [string]$_.code })
    }

    if ($ExpectedPass) {
        if ($rejected -or $report.outcome -cne 'PASS' -or $report.violationCount -ne 0) {
            throw "CASE FAILED [$Name]: expected PASS; rejected=$rejected; report=$($report | ConvertTo-Json -Depth 8); error=$failure"
        }
    }
    else {
        if (-not $rejected -or $report.outcome -cne 'REJECT' -or $report.violationCount -lt 1) {
            throw "CASE FAILED [$Name]: expected policy rejection; rejected=$rejected; report=$($report | ConvertTo-Json -Depth 8)"
        }
        if ($ExpectedCode -and $violationCodes -notcontains $ExpectedCode) {
            throw "CASE FAILED [$Name]: expected violation code '$ExpectedCode'; got '$($violationCodes -join ', ')'."
        }
    }

    $script:passedCount++
    $script:caseResults.Add([pscustomobject]@{
        case = $Name
        expected = if ($ExpectedPass) { 'PASS' } else { 'REJECT' }
        observed = if ($rejected) { 'REJECT' } else { 'PASS' }
        violationCount = [int]$report.violationCount
        violationCodes = $violationCodes
    })
}

try {
    Invoke-PolicyCase -Name 'documentation-contract-comments-and-legacy-are-not-executed' -ExpectedPass $true -Populate {
        param($root)
    }

    Invoke-PolicyCase -Name 'forbidden-project-file' -ExpectedPass $false -ExpectedCode 'FORBIDDEN_BUILD_FILE' -Populate {
        param($root)
        Write-TestFile -Root $root -RelativePath 'CMakeLists.txt' -Text 'project(Forbidden)'
    }

    Invoke-PolicyCase -Name 'powershell-direct-tool-launch' -ExpectedPass $false -ExpectedCode 'FORBIDDEN_ACTIVE_TOOL_INVOCATION' -Populate {
        param($root)
        Write-TestFile -Root $root -RelativePath 'scripts/build.ps1' -Text '& cmake --build .'
    }

    Invoke-PolicyCase -Name 'powershell-start-process-tool-launch' -ExpectedPass $false -ExpectedCode 'FORBIDDEN_ACTIVE_TOOL_INVOCATION' -Populate {
        param($root)
        Write-TestFile -Root $root -RelativePath 'scripts/build.ps1' -Text "Start-Process -FilePath 'C:\Program Files\CMake\bin\cmake.exe' -ArgumentList '--build .'"
    }

    Invoke-PolicyCase -Name 'batch-tool-launch' -ExpectedPass $false -ExpectedCode 'FORBIDDEN_ACTIVE_TOOL_INVOCATION' -Populate {
        param($root)
        Write-TestFile -Root $root -RelativePath 'scripts/build.cmd' -Text 'msbuild.exe /m'
    }

    Invoke-PolicyCase -Name 'yaml-single-line-run-command' -ExpectedPass $false -ExpectedCode 'FORBIDDEN_ACTIVE_TOOL_INVOCATION' -Populate {
        param($root)
        Write-TestFile -Root $root -RelativePath '.github/workflows/build.yml' -Text "steps:
  - name: forbidden
    run: cmake --build ."
    }

    Invoke-PolicyCase -Name 'yaml-multiline-run-command' -ExpectedPass $false -ExpectedCode 'FORBIDDEN_ACTIVE_TOOL_INVOCATION' -Populate {
        param($root)
        $yaml = "steps:" + [Environment]::NewLine + "  - name: forbidden" + [Environment]::NewLine + "    run: |" + [Environment]::NewLine + "      vcpkg install"
        Write-TestFile -Root $root -RelativePath '.github/workflows/build.yml' -Text $yaml
    }

    Invoke-PolicyCase -Name 'native-source-process-launch' -ExpectedPass $false -ExpectedCode 'FORBIDDEN_ACTIVE_TOOL_INVOCATION' -Populate {
        param($root)
        Write-TestFile -Root $root -RelativePath 'src/build.cpp' -Text 'int main() { return std::system("cmake --build ."); }'
    }

    Invoke-PolicyCase -Name 'texture-format-rejected' -ExpectedPass $false -ExpectedCode 'REJECTED_TEXTURE_FORMAT' -Populate {
        param($root)
        Write-TestFile -Root $root -RelativePath 'assets/textures/hero.png'
    }

    Invoke-PolicyCase -Name 'model-source-format-rejected-from-runtime-folder' -ExpectedPass $false -ExpectedCode 'REJECTED_RUNTIME_MODEL_FORMAT' -Populate {
        param($root)
        Write-TestFile -Root $root -RelativePath 'assets/models/hero.fbx'
    }

    Invoke-PolicyCase -Name 'powershell-inline-documentation-not-launch' -ExpectedPass $true -Populate {
        param($root)
        Write-TestFile -Root $root -RelativePath 'tools/safe.ps1' -Text "Write-Host 'cmake --build is prohibited by policy'"
    }

    Invoke-PolicyCase -Name 'yaml-documentary-text-not-run' -ExpectedPass $true -Populate {
        param($root)
        Write-TestFile -Root $root -RelativePath '.github/workflows/notes.yml' -Text "name: notes
# run: msbuild.exe /m
steps:
  - name: explain
    run: echo 'do not run cmake'"
    }

    Invoke-PolicyCase -Name 'nested-forbidden-file-detected' -ExpectedPass $false -ExpectedCode 'FORBIDDEN_BUILD_FILE' -Populate {
        param($root)
        Write-TestFile -Root $root -RelativePath 'nested/project/Old.sln'
    }

    Invoke-PolicyCase -Name 'forbidden-command-case-insensitive' -ExpectedPass $false -ExpectedCode 'FORBIDDEN_ACTIVE_TOOL_INVOCATION' -Populate {
        param($root)
        Write-TestFile -Root $root -RelativePath 'scripts/build.sh' -Text 'UnrealBuildTool.exe project.uproject'
    }
}
finally {
    if (Test-Path -LiteralPath $temporaryRoot) {
        Remove-Item -LiteralPath $temporaryRoot -Recurse -Force
    }
}

if ($passedCount -ne $caseCount -or $caseCount -lt 14) {
    throw "Policy-guard tests incomplete: $passedCount/$caseCount cases."
}
$reportRoot = Join-Path $repositoryRoot 'Build/PowerShellEvidence'
[System.IO.Directory]::CreateDirectory($reportRoot) | Out-Null
$reportPath = Join-Path $reportRoot 'PolicyGuardTests.json'
$report = [pscustomobject]@{
    schema = 'sharnou-policy-guard-tests/1'
    outcome = 'PASS'
    testedScript = 'tools/sharnou-policy.ps1'
    testCount = $caseCount
    passed = $passedCount
    failed = 0
    cases = @($caseResults)
}
[System.IO.File]::WriteAllText($reportPath, ($report | ConvertTo-Json -Depth 8), [System.Text.UTF8Encoding]::new($false))
Write-Host 'POLICY_GUARD_TESTS=PASS'
Write-Host "POLICY_GUARD_CASES=$passedCount/$caseCount"
Write-Host "POLICY_GUARD_REPORT=$reportPath"
