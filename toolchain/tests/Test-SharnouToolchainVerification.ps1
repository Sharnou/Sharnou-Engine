[CmdletBinding()]
param([string] $ReportPath = '')

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\..'))
$verifier = Join-Path $root 'toolchain\verify-sharnou-toolchain.ps1'
$build = Join-Path $root 'toolchain\build-sharnou-engine.ps1'
$sourceLock = Join-Path $root 'toolchain\compiler.lock.json'
$schema = Join-Path $root 'toolchain\compiler-lock.schema.json'
$psExe = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
if ([string]::IsNullOrWhiteSpace($ReportPath)) { $ReportPath = Join-Path $root 'Build\Evidence\ToolchainVerifierTests.json' }

$cases = New-Object 'System.Collections.Generic.List[object]'
$passed = 0
$failed = 0
$temp = Join-Path ([System.IO.Path]::GetTempPath()) ('Sharnou-ToolchainTest-' + [Guid]::NewGuid().ToString('N'))
$fixtureRoot = Join-Path $temp 'repository'
$fixtureLock = Join-Path $fixtureRoot 'toolchain\compiler.lock.json'
$reportRoot = Join-Path $temp 'reports'

function Record([bool] $ok,[string] $name,[string] $detail = '') {
    if ($ok) { $script:passed++; $result='PASS'; Write-Host "PASS: $name" -ForegroundColor Green }
    else { $script:failed++; $result='FAIL'; Write-Host "FAIL: $name $detail" -ForegroundColor Red }
    $script:cases.Add([pscustomobject]@{name=$name;outcome=$result;detail=$detail})
}
function Save-Text([string] $path,[string] $text) {
    $parent=Split-Path -Parent $path
    if (-not (Test-Path -LiteralPath $parent -PathType Container)) { $null=New-Item -ItemType Directory -Path $parent -Force }
    [System.IO.File]::WriteAllText($path,$text,[System.Text.UTF8Encoding]::new($false))
}
function Run-Verifier([string] $lock,[string] $report,[string] $compiler='') {
    $args=@('-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$script:verifier,'-RepositoryRoot',$script:fixtureRoot,'-LockPath',$lock,'-ReportPath',$report)
    if (-not [string]::IsNullOrWhiteSpace($compiler)) { $args+=@('-Compiler',$compiler) }
    $output=& $script:psExe @args 2>&1 | Out-String
    $code=[int]$LASTEXITCODE
    $json=if (Test-Path -LiteralPath $report -PathType Leaf) { Get-Content -LiteralPath $report -Raw | ConvertFrom-Json } else { $null }
    return [pscustomobject]@{code=$code;output=$output;report=$json}
}
function Input-Hash([string] $path) {
    return [pscustomobject]@{path=$path.Substring($script:root.Length).TrimStart([char[]]@('\','/')).Replace('\','/');sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant();size_bytes=(Get-Item -LiteralPath $path).Length}
}

try {
    if (-not (Test-Path -LiteralPath $psExe -PathType Leaf)) { throw 'Windows PowerShell executable is missing.' }
    if (-not (Test-Path -LiteralPath $sourceLock -PathType Leaf)) { throw 'Compiler source-only lock is missing.' }
    $null=New-Item -ItemType Directory -Path $fixtureRoot,$reportRoot -Force
    $null=New-Item -ItemType Directory -Path (Split-Path -Parent $fixtureLock) -Force
    [System.IO.File]::Copy($sourceLock,$fixtureLock,$true)

    $r=Run-Verifier $fixtureLock (Join-Path $reportRoot 'source-only.json')
    $ok=($r.code -eq 2 -and $null -ne $r.report -and $r.report.outcome -ceq 'BLOCKED' -and $r.report.reason_code -ceq 'COMPILER_SOURCE_OR_DRIVER_CONTRACT_NOT_QUALIFIED' -and $r.report.engine_build_authorized -eq $false -and $r.report.source.commit -ceq '915ca1cfd9b6bd2644744a6964cdb5319ebf4e67')
    Record $ok 'pinned Stage0 source-only state reports BLOCKED and cannot authorize Engine build' $r.output

    $fakePath=Join-Path $fixtureRoot 'toolchain\bin\sharnou-cxx.exe'
    $null=New-Item -ItemType Directory -Path (Split-Path -Parent $fakePath) -Force
    $fake=[byte[]]::new(512)
    $fake[0]=0x4D; $fake[1]=0x5A
    [Array]::Copy([System.BitConverter]::GetBytes([int]0x80),0,$fake,0x3C,4)
    [Array]::Copy([byte[]]@(0x50,0x45,0,0),0,$fake,0x80,4)
    [Array]::Copy([System.BitConverter]::GetBytes([UInt16]0x8664),0,$fake,0x84,2)
    [System.IO.File]::WriteAllBytes($fakePath,$fake)
    $r=Run-Verifier $fixtureLock (Join-Path $reportRoot 'arbitrary-amd64.json') $fakePath
    $ok=($r.code -eq 2 -and $r.report.outcome -ceq 'BLOCKED' -and $null -eq $r.report.compiler.path -and $r.report.engine_build_authorized -eq $false)
    Record $ok 'arbitrary AMD64 MZ/PE cannot override absent approved distribution' $r.output

    $r=Run-Verifier (Join-Path $fixtureRoot 'missing-lock.json') (Join-Path $reportRoot 'missing-lock.json')
    Record ($r.code -eq 2 -and $r.report.outcome -ceq 'BLOCKED' -and $r.report.reason_code -ceq 'COMPILER_DISTRIBUTION_LOCK_MISSING') 'missing compiler lock is BLOCKED with nonzero exit and structured report' $r.output

    $malformed=Join-Path $fixtureRoot 'toolchain\malformed.json'
    Save-Text $malformed '{"schema":'
    $r=Run-Verifier $malformed (Join-Path $reportRoot 'malformed.json')
    Record ($r.code -eq 1 -and $r.report.outcome -ceq 'REJECTED') 'malformed compiler lock is REJECTED' $r.output

    $wrong=Join-Path $fixtureRoot 'toolchain\wrong-schema.json'
    Save-Text $wrong '{"schema":"wrong/1","status":"SOURCE_PIN_ONLY_NOT_DISTRIBUTED","source":{},"binary_distribution":{"status":"NOT_PUBLISHED","members":[]},"engine_driver_contract":{},"limitations":[]}'
    $r=Run-Verifier $wrong (Join-Path $reportRoot 'wrong-schema.json')
    Record ($r.code -eq 1 -and $r.report.outcome -ceq 'REJECTED') 'unsupported compiler lock schema is REJECTED' $r.output

    $empty=Join-Path $fixtureRoot 'toolchain\empty-approved.json'
    $obj=Get-Content -LiteralPath $fixtureLock -Raw | ConvertFrom-Json
    $obj.status='APPROVED_DISTRIBUTION'; $obj.binary_distribution.status='APPROVED'
    $obj.engine_driver_contract.status='ACCEPTED'; $obj.engine_driver_contract.qualification_disposition='ACCEPT'
    $obj.binary_distribution.members=@()
    Save-Text $empty ($obj | ConvertTo-Json -Depth 16)
    $r=Run-Verifier $empty (Join-Path $reportRoot 'empty-approved.json')
    Record ($r.code -eq 1 -and $r.report.outcome -ceq 'REJECTED' -and $r.report.reason.Contains('exactly one executable')) 'approved label without a binary member is REJECTED' $r.output

    $traversal=Join-Path $fixtureRoot 'toolchain\traversal.json'
    $obj=Get-Content -LiteralPath $fixtureLock -Raw | ConvertFrom-Json
    $obj.status='APPROVED_DISTRIBUTION'; $obj.binary_distribution.status='APPROVED'
    $obj.engine_driver_contract.status='ACCEPTED'; $obj.engine_driver_contract.qualification_disposition='ACCEPT'
    $obj.binary_distribution.members=@([pscustomobject]@{path='../outside.exe';size_bytes=512;sha256=('0'*64);machine='0x8664';optional_header='0x020B';subsystem=3})
    Save-Text $traversal ($obj | ConvertTo-Json -Depth 16)
    $r=Run-Verifier $traversal (Join-Path $reportRoot 'traversal.json')
    Record ($r.code -eq 1 -and $r.report.outcome -ceq 'REJECTED' -and $r.report.reason.Contains('Unsafe compiler distribution member path')) 'compiler distribution path traversal is REJECTED' $r.output

    $engineOutput=Join-Path $temp 'unexpected-SharnouEngine.exe'
    $args=@('-NoLogo','-NoProfile','-NonInteractive','-ExecutionPolicy','Bypass','-File',$build,'-SourceRoot',(Join-Path $root 'src'),'-Output',$engineOutput,'-Compiler',$fakePath)
    $buildOutput=& $psExe @args 2>&1 | Out-String
    $buildCode=[int]$LASTEXITCODE
    Record ($buildCode -eq 2 -and $buildOutput.Contains('ENGINE_BUILD_RESULT=BLOCKED') -and -not (Test-Path -LiteralPath $engineOutput)) 'build wrapper blocks arbitrary PE and emits no Engine binary' $buildOutput

    $identities=@((Input-Hash $verifier),(Input-Hash $build),(Input-Hash $sourceLock),(Input-Hash $schema),(Input-Hash $PSCommandPath))
    $badIdentities=@($identities | Where-Object {$_.sha256 -notmatch '^[0-9a-f]{64}
}
catch {
    Record $false 'toolchain verifier test harness completed without infrastructure errors' $_.Exception.Message
}
finally {
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue }
}

$outcome=if ($failed -eq 0) {'PASS'} else {'FAIL'}
$report=[pscustomobject]@{
    schema='sharnou-toolchain-verifier-tests/1';outcome=$outcome;passed=$passed;failed=$failed;total=($passed+$failed)
    powershell=$PSVersionTable.PSVersion.ToString();os=[System.Environment]::OSVersion.VersionString
    runner_os=$env:RUNNER_OS;runner_arch=$env:RUNNER_ARCH;source_commit=$env:GITHUB_SHA
    cases=@($cases.ToArray())
    inputs=@((Input-Hash $verifier),(Input-Hash $build),(Input-Hash $sourceLock),(Input-Hash $schema),(Input-Hash $PSCommandPath))
}
$parent=Split-Path -Parent $ReportPath
if (-not (Test-Path -LiteralPath $parent -PathType Container)) { $null=New-Item -ItemType Directory -Path $parent -Force }
$json=$report | ConvertTo-Json -Depth 16
[System.IO.File]::WriteAllText($ReportPath,$json,[System.Text.UTF8Encoding]::new($false))
Write-Host "TOOLCHAIN_VERIFIER_TEST_RESULT=$outcome"
Write-Host "TOOLCHAIN_VERIFIER_PASSED=$passed"
Write-Host "TOOLCHAIN_VERIFIER_FAILED=$failed"
Write-Host "TOOLCHAIN_VERIFIER_TOTAL=$($passed+$failed)"
if ($failed -gt 0) { exit 1 }
exit 0
})
    Record (@($identities).Count -eq 5 -and $badIdentities.Count -eq 0) 'all verifier inputs have exact size and SHA-256 identities' ''
}
catch {
    Record $false 'toolchain verifier test harness completed without infrastructure errors' $_.Exception.Message
}
finally {
    if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue }
}

$outcome=if ($failed -eq 0) {'PASS'} else {'FAIL'}
$report=[pscustomobject]@{
    schema='sharnou-toolchain-verifier-tests/1';outcome=$outcome;passed=$passed;failed=$failed;total=($passed+$failed)
    powershell=$PSVersionTable.PSVersion.ToString();os=[System.Environment]::OSVersion.VersionString
    runner_os=$env:RUNNER_OS;runner_arch=$env:RUNNER_ARCH;source_commit=$env:GITHUB_SHA
    cases=@($cases.ToArray())
    inputs=@((Input-Hash $verifier),(Input-Hash $build),(Input-Hash $sourceLock),(Input-Hash $schema),(Input-Hash $PSCommandPath))
}
$parent=Split-Path -Parent $ReportPath
if (-not (Test-Path -LiteralPath $parent -PathType Container)) { $null=New-Item -ItemType Directory -Path $parent -Force }
$json=$report | ConvertTo-Json -Depth 16
[System.IO.File]::WriteAllText($ReportPath,$json,[System.Text.UTF8Encoding]::new($false))
Write-Host "TOOLCHAIN_VERIFIER_TEST_RESULT=$outcome"
Write-Host "TOOLCHAIN_VERIFIER_PASSED=$passed"
Write-Host "TOOLCHAIN_VERIFIER_FAILED=$failed"
Write-Host "TOOLCHAIN_VERIFIER_TOTAL=$($passed+$failed)"
if ($failed -gt 0) { exit 1 }
exit 0
