[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repo = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$policy = Join-Path $repo 'tools\sharnou-policy.ps1'
$rules = Join-Path $repo 'tools\sharnou-policy.rules.json'
if (-not (Test-Path -LiteralPath $policy -PathType Leaf)) { throw "Policy validator is missing: $policy" }
if (-not (Test-Path -LiteralPath $rules -PathType Leaf)) { throw "Policy rule set is missing: $rules" }

$temporaryRoot = Join-Path ([System.IO.Path]::GetTempPath()) ('sharnou-policy-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $temporaryRoot -Force | Out-Null
$passed = 0
$failed = 0
$results = [System.Collections.Generic.List[object]]::new()

function New-TestFile {
    param([string]$RelativePath, [string]$Content = '')
    $path = Join-Path $script:fixtureRoot $RelativePath
    $parent = Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) {
        New-Item -ItemType Directory -Path $parent -Force | Out-Null
    }
    [System.IO.File]::WriteAllText($path, $Content, [System.Text.UTF8Encoding]::new($false))
    return $path
}

function Invoke-PolicyTest {
    $output = & $script:policy -Root $script:fixtureRoot -RuleSetPath $script:rules
    if (-not $?) { throw 'Policy validator returned a failing status.' }
    if ($output -notmatch '"outcome":"PASS"') { throw "Unexpected policy result: $output" }
}

function Assert-Pass {
    param([string]$Name, [scriptblock]$Action)
    try {
        & $Action | Out-Null
        $script:passed++
        $script:results.Add([pscustomobject]@{name=$Name; outcome='PASS'})
    } catch {
        $script:failed++
        $script:results.Add([pscustomobject]@{name=$Name; outcome='FAIL'; detail=$_.Exception.Message})
    }
}

function Assert-Fail {
    param([string]$Name, [scriptblock]$Action)
    try {
        & $Action | Out-Null
        $script:failed++
        $script:results.Add([pscustomobject]@{name=$Name; outcome='FAIL'; detail='Expected policy rejection but validation passed.'})
    } catch {
        $message = [string]$_.Exception.Message
        if ($message -match 'Sharnou policy rejected the repository:') {
            $script:passed++
            $script:results.Add([pscustomobject]@{name=$Name; outcome='PASS'})
        } else {
            $script:failed++
            $script:results.Add([pscustomobject]@{name=$Name; outcome='FAIL'; detail=("Unexpected failure instead of policy rejection: " + $message)})
        }
    }
}

try {
    $script:fixtureRoot = Join-Path $temporaryRoot 'repository'
    New-Item -ItemType Directory -Path $script:fixtureRoot -Force | Out-Null
    $script:policy = $policy
    $script:rules = $rules

    Assert-Pass 'documentary tool references do not trigger' {
        New-TestFile 'tools\sample.ps1' @'
# cmake.exe and msbuild.exe are prohibited build tools.
Write-Host "Do not invoke cmake or msbuild."
'@ | Out-Null
        New-TestFile 'assets\textures\README.md' 'Approved formats are AVIF and KTX2.' | Out-Null
        New-TestFile 'assets\models\README.md' 'GLTF and GLB are approved runtime scene formats.' | Out-Null
        Invoke-PolicyTest
    }

    Assert-Fail 'direct forbidden command invocation is detected' {
        New-TestFile 'tools\bad.ps1' 'cmake.exe --build .' | Out-Null
        $null = & $script:policy -Root $script:fixtureRoot -RuleSetPath $script:rules
    }

    Remove-Item -LiteralPath (Join-Path $script:fixtureRoot 'tools\bad.ps1') -Force
    Assert-Fail 'Start-Process forbidden executable is detected' {
        $commandText = 'Start-' + "Process -FilePath 'msbuild.exe' -ArgumentList 'project'"
        New-TestFile 'tools\bad.ps1' $commandText | Out-Null
        $null = & $script:policy -Root $script:fixtureRoot -RuleSetPath $script:rules
    }

    Remove-Item -LiteralPath (Join-Path $script:fixtureRoot 'tools\bad.ps1') -Force
    Assert-Fail 'cmd wrapper forbidden invocation is detected' {
        $wrapper = 'cmd.exe /c '
        $toolName = 'cma' + 'ke.exe'
        New-TestFile 'tools\bad.ps1' ($wrapper + $toolName + ' --build .') | Out-Null
        $null = & $script:policy -Root $script:fixtureRoot -RuleSetPath $script:rules
    }
    Remove-Item -LiteralPath (Join-Path $script:fixtureRoot 'tools\bad.ps1') -Force

    Assert-Fail 'PowerShell command wrapper forbidden invocation is detected' {
        $wrapper = 'pwsh.exe -Command '
        $toolName = 'ms' + 'build.exe'
        New-TestFile 'tools\bad.ps1' ($wrapper + $toolName + ' solution') | Out-Null
        $null = & $script:policy -Root $script:fixtureRoot -RuleSetPath $script:rules
    }
    Remove-Item -LiteralPath (Join-Path $script:fixtureRoot 'tools\bad.ps1') -Force

    Assert-Fail 'Start-Process executable path containing spaces is detected' {
        $prefix = 'Start-' + 'Process -FilePath "C:\Program Files\Build Tools\'
        $toolName = 'cm' + 'ake.exe'
        New-TestFile 'tools\bad.ps1' ($prefix + $toolName + '"') | Out-Null
        $null = & $script:policy -Root $script:fixtureRoot -RuleSetPath $script:rules
    }
    Remove-Item -LiteralPath (Join-Path $script:fixtureRoot 'tools\bad.ps1') -Force

    Assert-Fail 'nested forbidden build project is detected' {
        New-TestFile 'nested\project.vcxproj' '<Project />' | Out-Null
        $null = & $script:policy -Root $script:fixtureRoot -RuleSetPath $script:rules
    }
    Remove-Item -LiteralPath (Join-Path $script:fixtureRoot 'nested') -Recurse -Force

    Assert-Pass 'legacy directory is excluded' {
        New-TestFile 'legacy\old.sln' '<Solution />' | Out-Null
        Invoke-PolicyTest
    }

    Assert-Fail 'unapproved runtime texture is detected' {
        New-TestFile 'assets\textures\wrong.png' 'not a real texture' | Out-Null
        $null = & $script:policy -Root $script:fixtureRoot -RuleSetPath $script:rules
    }
    Remove-Item -LiteralPath (Join-Path $script:fixtureRoot 'assets\textures\wrong.png') -Force

    Assert-Fail 'source interchange model is rejected from runtime model directory' {
        New-TestFile 'assets\models\source.obj' 'v 0 0 0' | Out-Null
        $null = & $script:policy -Root $script:fixtureRoot -RuleSetPath $script:rules
    }
    Remove-Item -LiteralPath (Join-Path $script:fixtureRoot 'assets\models\source.obj') -Force

    Assert-Pass 'approved scene and texture extensions pass' {
        New-TestFile 'assets\models\scene.gltf' '{}' | Out-Null
        New-TestFile 'assets\models\scene.glb' 'binary-fixture' | Out-Null
        New-TestFile 'assets\textures\albedo.ktx2' 'binary-fixture' | Out-Null
        New-TestFile 'assets\textures\ui.avif' 'binary-fixture' | Out-Null
        Invoke-PolicyTest
    }

    foreach ($case in $results) {
        $detailText = if ($case.PSObject.Properties['detail']) { [string]$case.detail } else { '' }
        Write-Host ('FIXTURE_RESULT ' + $case.name + ' ' + $case.outcome + ' ' + $detailText)
    }

    if ($failed -gt 0) {
        $debugPath = Join-Path $repo 'Build\Evidence\PowerShell\PolicyDiagnostics.debug.json'
        $debugDirectory = Split-Path -Parent $debugPath
        if (-not (Test-Path -LiteralPath $debugDirectory -PathType Container)) {
            New-Item -ItemType Directory -Path $debugDirectory -Force | Out-Null
        }
        $debugJson = @($results.ToArray()) | ConvertTo-Json -Depth 8
        [System.IO.File]::WriteAllText($debugPath, $debugJson, [System.Text.UTF8Encoding]::new($false))
    }

    $report = [pscustomobject]@{
        schema = 'sharnou-policy-tests/1'
        passed = $passed
        failed = $failed
        total = $passed + $failed
        tests = @($results.ToArray())
    }
    $report | ConvertTo-Json -Depth 8
    if ($failed -ne 0) { throw "Policy validator fixtures failed: $failed of $($passed + $failed)." }
} finally {
    if (Test-Path -LiteralPath $temporaryRoot) {
        Remove-Item -LiteralPath $temporaryRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
}
