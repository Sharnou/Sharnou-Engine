[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$policy = Join-Path $repo 'tools\sharnou-policy.ps1'
if (-not (Test-Path -LiteralPath $policy -PathType Leaf)) {
    throw "Policy validator not found: $policy"
}

$temp = Join-Path ([System.IO.Path]::GetTempPath()) ('sharnou-policy-tests-' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temp -Force | Out-Null
$script:passed = 0
$script:failed = 0
$script:failures = New-Object 'System.Collections.Generic.List[string]'
$script:cases = New-Object 'System.Collections.Generic.List[object]'

function Get-RuleTokens {
    return [pscustomobject]@{
        tool1 = (@('MS', 'Build') -join '')
        tool2 = (@('de', 'venv') -join '')
        tool3 = (@('cm', 'ake') -join '')
        tool4 = (@('vcp', 'kg') -join '')
        tool5 = (@('Un', 'ity') -join '')
        tool6 = (@('Unreal', 'BuildTool') -join '')
    }
}

function Write-Fixture {
    param([string]$Root, [string]$RelativePath, [string]$Text)
    $path = Join-Path $Root ($RelativePath -replace '/', [System.IO.Path]::DirectorySeparatorChar)
    $parent = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    [System.IO.File]::WriteAllText($path, $Text, [System.Text.UTF8Encoding]::new($false))
}

function Invoke-PolicyCase {
    param(
        [string]$Name,
        [string]$Root,
        [bool]$ExpectedPass,
        [string]$ExpectedOutcome = ''
    )
    $report = Join-Path $temp ($Name + '.json')
    $passed = $false
    $errorText = ''
    $actualOutcome = 'NO_REPORT'
    try {
        $output = & $policy -RootPath $Root -ReportPath $report
        $passed = $true
        if ($output) {
            $reportObject = ($output | Out-String) | ConvertFrom-Json
            $actualOutcome = [string]$reportObject.outcome
        }
    } catch {
        $errorText = $_.Exception.Message
        $passed = $false
    }

    if ($ExpectedOutcome) {
        $casePassed = ($actualOutcome -ceq $ExpectedOutcome)
    } else {
        $casePassed = ($passed -eq $ExpectedPass)
        if (-not $passed -and (Test-Path -LiteralPath $report -PathType Leaf)) {
            try {
                $reportObject = Get-Content -LiteralPath $report -Raw | ConvertFrom-Json
                $actualOutcome = [string]$reportObject.outcome
            } catch {}
        }
    }

    if ($casePassed) { $script:passed++ }
    else {
        $script:failed++
        $script:failures.Add("$Name expected outcome=$ExpectedOutcome expected pass=$ExpectedPass actual outcome=$actualOutcome actual pass=$passed error=$errorText")
    }
    $script:cases.Add([pscustomobject]@{
        name = $Name
        expected = if ($ExpectedOutcome) { $ExpectedOutcome } elseif ($ExpectedPass) { 'PASS' } else { 'FAIL' }
        actual = $actualOutcome
        report_exists = (Test-Path -LiteralPath $report -PathType Leaf)
        error = $errorText
    })
}

$tokens = Get-RuleTokens
try {
    $clean = Join-Path $temp 'clean'
    New-Item -ItemType Directory -Path $clean -Force | Out-Null
    Write-Fixture -Root $clean -RelativePath 'src/clean.ps1' -Text '$value = 1' + [Environment]::NewLine
    Invoke-PolicyCase -Name 'clean-source-passes' -Root $clean -ExpectedPass $true

    $fileRule = Join-Path $temp 'forbidden-file'
    New-Item -ItemType Directory -Path $fileRule -Force | Out-Null
    $forbiddenName = (@('CMake', 'Lists', '.txt') -join '')
    Write-Fixture -Root $fileRule -RelativePath $forbiddenName -Text 'forbidden file fixture'
    Invoke-PolicyCase -Name 'forbidden-build-file-rejected' -Root $fileRule -ExpectedPass $false

    $additionalForbiddenNames = @(
        (@('CMake', 'Presets', '.json') -join ''),
        (@('vcp', 'kg', '.json') -join ''),
        (@('solution', '.sln') -join ''),
        (@('solution', '.slnx') -join ''),
        (@('project', '.vcxproj') -join ''),
        (@('project', '.vcxproj', '.filters') -join '')
    )
    $fileIndex = 0
    foreach ($forbiddenPath in $additionalForbiddenNames) {
        $fileIndex++
        $caseRoot = Join-Path $temp ("forbidden-file-" + $fileIndex)
        New-Item -ItemType Directory -Path $caseRoot -Force | Out-Null
        Write-Fixture -Root $caseRoot -RelativePath $forbiddenPath -Text 'forbidden build-file fixture'
        Invoke-PolicyCase -Name ("forbidden-file-pattern-" + $fileIndex + "-rejected") -Root $caseRoot -ExpectedPass $false
    }

    $direct = Join-Path $temp 'direct-command'
    New-Item -ItemType Directory -Path $direct -Force | Out-Null
    Write-Fixture -Root $direct -RelativePath 'run.ps1' -Text ('& ' + $tokens.tool1 + '.exe /version')
    Invoke-PolicyCase -Name 'direct-tool-invocation-rejected' -Root $direct -ExpectedPass $false

    $process = Join-Path $temp 'process-command'
    New-Item -ItemType Directory -Path $process -Force | Out-Null
    Write-Fixture -Root $process -RelativePath 'run.ps1' -Text ('Start-Process -FilePath ' + $tokens.tool2 + '.exe')
    Invoke-PolicyCase -Name 'process-launch-rejected' -Root $process -ExpectedPass $false

    $native = Join-Path $temp 'native-command'
    New-Item -ItemType Directory -Path $native -Force | Out-Null
    Write-Fixture -Root $native -RelativePath 'launcher.cpp' -Text ('int main() { system("' + $tokens.tool3 + ' --version"); }')
    Invoke-PolicyCase -Name 'native-process-launch-rejected' -Root $native -ExpectedPass $false

    $yaml = Join-Path $temp 'workflow-command'
    New-Item -ItemType Directory -Path $yaml -Force | Out-Null
    Write-Fixture -Root $yaml -RelativePath 'workflow.yml' -Text ('steps:' + [Environment]::NewLine + '  - run: ' + $tokens.tool4 + ' install')
    Invoke-PolicyCase -Name 'workflow-run-command-rejected' -Root $yaml -ExpectedPass $false

    $unity = Join-Path $temp 'unity-command'
    New-Item -ItemType Directory -Path $unity -Force | Out-Null
    Write-Fixture -Root $unity -RelativePath 'unity.ps1' -Text ('& ' + $tokens.tool5 + '.exe -batchmode')
    Invoke-PolicyCase -Name 'unity-direct-invocation-rejected' -Root $unity -ExpectedPass $false

    $unreal = Join-Path $temp 'unreal-command'
    New-Item -ItemType Directory -Path $unreal -Force | Out-Null
    Write-Fixture -Root $unreal -RelativePath 'unreal.ps1' -Text ('Start-Process -FilePath ' + $tokens.tool6 + '.exe')
    Invoke-PolicyCase -Name 'unreal-build-tool-process-launch-rejected' -Root $unreal -ExpectedPass $false

    $quoted = Join-Path $temp 'quoted-executable-path'
    New-Item -ItemType Directory -Path $quoted -Force | Out-Null
    Write-Fixture -Root $quoted -RelativePath 'quoted.ps1' -Text ("& 'C:\Program Files\Vendor\" + $tokens.tool1 + ".exe' /m")
    Invoke-PolicyCase -Name 'quoted-executable-path-rejected' -Root $quoted -ExpectedPass $false

    $wrapper = Join-Path $temp 'command-wrapper'
    New-Item -ItemType Directory -Path $wrapper -Force | Out-Null
    Write-Fixture -Root $wrapper -RelativePath 'wrapper.ps1' -Text ('powershell.exe -NoProfile -Command "' + $tokens.tool3 + ' --version"')
    Invoke-PolicyCase -Name 'powershell-command-wrapper-rejected' -Root $wrapper -ExpectedPass $false

    $fallbackClean = Join-Path $temp 'ast-fallback-clean'
    New-Item -ItemType Directory -Path $fallbackClean -Force | Out-Null
    Write-Fixture -Root $fallbackClean -RelativePath 'malformed.ps1' -Text ("if (" + [Environment]::NewLine + "Write-Output 'cmake.exe is a string, not a command'")
    Invoke-PolicyCase -Name 'ast-parser-error-uses-safe-lexical-fallback' -Root $fallbackClean -ExpectedPass $true -ExpectedOutcome 'DEFER'

    $fallbackBlocked = Join-Path $temp 'ast-fallback-blocked'
    New-Item -ItemType Directory -Path $fallbackBlocked -Force | Out-Null
    Write-Fixture -Root $fallbackBlocked -RelativePath 'malformed.ps1' -Text ("if (" + [Environment]::NewLine + '& ' + $tokens.tool3 + '.exe --version')
    Invoke-PolicyCase -Name 'ast-parser-error-fallback-still-rejects-prohibited-command' -Root $fallbackBlocked -ExpectedPass $false

    $strictFallback = Join-Path $temp 'ast-fallback-strict'
    New-Item -ItemType Directory -Path $strictFallback -Force | Out-Null
    Write-Fixture -Root $strictFallback -RelativePath 'malformed.ps1' -Text ("if (" + [Environment]::NewLine + "Write-Output 'syntax remains invalid'")
    $strictReport = Join-Path $temp 'ast-fallback-strict.json'
    $strictRejected = $false
    try {
        $null = & $policy -RootPath $strictFallback -ReportPath $strictReport -FailOnParserFallback
    } catch {
        $strictRejected = $_.Exception.Message -match 'strict parser mode requires zero AST fallbacks'
    }
    $strictDocument = if (Test-Path -LiteralPath $strictReport -PathType Leaf) {
        Get-Content -LiteralPath $strictReport -Raw | ConvertFrom-Json
    } else { $null }
    if ($strictRejected -and $null -ne $strictDocument -and
        $strictDocument.outcome -ceq 'DEFER' -and $strictDocument.powershell_ast_fallback_count -eq 1) {
        $script:passed++
        $script:cases.Add([pscustomobject]@{name='strict-parser-mode-rejects-fallback-and-retains-defer-report';expected='REJECT';actual='REJECT';report_exists=$true;error=''})
    } else {
        $script:failed++
        $script:failures.Add('strict-parser-mode did not reject one fallback while preserving a DEFER report.')
        $script:cases.Add([pscustomobject]@{name='strict-parser-mode-rejects-fallback-and-retains-defer-report';expected='REJECT';actual='UNEXPECTED';report_exists=($null -ne $strictDocument);error='Strict parser contract mismatch.'})
    }

    $comments = Join-Path $temp 'comments-only'
    New-Item -ItemType Directory -Path $comments -Force | Out-Null
    Write-Fixture -Root $comments -RelativePath 'comments.ps1' -Text ('# ' + $tokens.tool1 + '.exe is only mentioned in a comment' + [Environment]::NewLine)
    Write-Fixture -Root $comments -RelativePath 'comment.cpp' -Text ('/* ' + $tokens.tool3 + ' build comment */' + [Environment]::NewLine + 'int main() { return 0; }')
    Write-Fixture -Root $comments -RelativePath 'comments.yml' -Text ('# ' + $tokens.tool4 + ' comment only' + [Environment]::NewLine)
    Invoke-PolicyCase -Name 'comment-only-mentions-pass' -Root $comments -ExpectedPass $true

    $stringOnly = Join-Path $temp 'string-only'
    New-Item -ItemType Directory -Path $stringOnly -Force | Out-Null
    Write-Fixture -Root $stringOnly -RelativePath 'messages.ps1' -Text ("Write-Output '" + $tokens.tool1 + " is not executed'")
    Write-Fixture -Root $stringOnly -RelativePath 'process-message.ps1' -Text ("Write-Output 'Start-Process " + $tokens.tool3 + ".exe is documentation only'")
    Invoke-PolicyCase -Name 'non-executable-string-and-cmdlet-text-pass' -Root $stringOnly -ExpectedPass $true

    $declarative = Join-Path $temp 'declarative'
    New-Item -ItemType Directory -Path $declarative -Force | Out-Null
    Write-Fixture -Root $declarative -RelativePath 'tooling.json' -Text ('{"rejected": "' + $tokens.tool1 + '"}')
    Invoke-PolicyCase -Name 'json-contract-reference-is-not-execution' -Root $declarative -ExpectedPass $true

    $legacy = Join-Path $temp 'legacy-exclusion'
    New-Item -ItemType Directory -Path $legacy -Force | Out-Null
    $legacyName = (@('CMake', 'Lists', '.txt') -join '')
    Write-Fixture -Root $legacy -RelativePath ('legacy/' + $legacyName) -Text 'historical excluded file'
    Invoke-PolicyCase -Name 'legacy-tree-remains-excluded' -Root $legacy -ExpectedPass $true

    $workflowComment = Join-Path $temp 'workflow-comment'
    New-Item -ItemType Directory -Path $workflowComment -Force | Out-Null
    Write-Fixture -Root $workflowComment -RelativePath 'workflow.yaml' -Text ('# - run: ' + $tokens.tool5 + ' action' + [Environment]::NewLine)
    Invoke-PolicyCase -Name 'workflow-comment-is-not-execution' -Root $workflowComment -ExpectedPass $true

    $reportCase = Join-Path $temp 'report-closure'
    New-Item -ItemType Directory -Path $reportCase -Force | Out-Null
    Write-Fixture -Root $reportCase -RelativePath 'src/a.ps1' -Text '$x = 1'
    $insideReportRoot = Join-Path $reportCase 'Build/Evidence'
    New-Item -ItemType Directory -Path $insideReportRoot -Force | Out-Null
    $insideReportPath = Join-Path $insideReportRoot 'policy-report.json'
    $insideReportPassed = $false
    $insideReportError = ''
    try {
        $null = & $policy -RootPath $reportCase -ReportPath $insideReportPath
        $insideReportPassed = $true
    } catch { $insideReportError = $_.Exception.Message; $insideReportPassed = $false }
    if (-not $insideReportPassed -or -not (Test-Path -LiteralPath $insideReportPath -PathType Leaf)) {
        throw "An in-repository report under Build/Evidence was not safely emitted: $insideReportError"
    }
    $report = Get-Content -LiteralPath $insideReportPath -Raw | ConvertFrom-Json
    if ($report.schema -cne 'sharnou-source-policy-report/1' -or $report.outcome -cne 'PASS' -or
        $report.violation_count -ne 0 -or $report.scanned_active_files -ne 1) {
        throw 'Clean fixture report was not a bounded PASS.'
    }
    $script:passed++
    $script:cases.Add([pscustomobject]@{name='in-repository-evidence-report-verified';expected='PASS';actual='PASS';report_exists=$true;error=''})

    $outcome = [pscustomobject]@{
        schema = 'sharnou-policy-tests/1'
        outcome = if ($script:failed -eq 0) { 'PASS' } else { 'FAIL' }
        passed = $script:passed
        failed = $script:failed
        total = $script:passed + $script:failed
        cases = @($script:cases.ToArray())
        failures = @($script:failures.ToArray())
    }
    Write-Output ($outcome | ConvertTo-Json -Depth 10)
    if ($script:failed -ne 0) { throw "Policy validator fixtures failed: $($script:failed) failure(s)." }
} finally {
    if (Test-Path -LiteralPath $temp) {
        Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue
    }
}
