[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$CandidateRoot,
    [Parameter(Mandatory=$true)][string]$EngineHead,
    [Parameter(Mandatory=$true)][string]$ReviewOutput
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$checks=New-Object 'System.Collections.Generic.List[object]'
$failures=New-Object 'System.Collections.Generic.List[string]'
$root=[IO.Path]::GetFullPath($CandidateRoot)
$out=[IO.Path]::GetFullPath($ReviewOutput)
$sha=[Security.Cryptography.SHA256]::Create()
function Hash([byte[]]$Bytes){return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant()}
function Check([string]$Name,[bool]$Passed,[string]$Detail=''){
    $checks.Add([pscustomobject]@{name=$Name;passed=$Passed;detail=$Detail})
    if(-not $Passed){$failures.Add($Name+': '+$Detail)}
}
try{
    $manifest=Join-Path $root 'evidence-manifest.tsv'
    $reportPath=Join-Path $root 'candidate/REA6.1-Specification-Report.json'
    $grammarPath=Join-Path $root 'candidate/spec/REA6.1-HLSL-Subset.json'
    $corpusPath=Join-Path $root 'candidate/spec/REA6.1-Corpus.json'
    Check 'Manifest exists' (Test-Path $manifest -PathType Leaf)
    Check 'Report exists' (Test-Path $reportPath -PathType Leaf)
    Check 'Grammar exists in downloaded artifact' (Test-Path $grammarPath -PathType Leaf)
    Check 'Corpus exists in downloaded artifact' (Test-Path $corpusPath -PathType Leaf)
    if((Test-Path $manifest) -and (Test-Path $reportPath) -and (Test-Path $grammarPath) -and (Test-Path $corpusPath)){
        $rows=@{}
        foreach($line in [IO.File]::ReadAllLines($manifest)){
            $parts=$line.Split([char]9,3)
            if($parts.Count -ne 3 -or $parts[0] -notmatch '^[0-9a-f]{64}$' -or $parts[1] -notmatch '^\d+$' -or -not $parts[2]){throw 'Malformed manifest row'}
            if($rows.ContainsKey($parts[2])){throw ('Duplicate manifest path '+$parts[2])}
            $rows[$parts[2]]=[pscustomobject]@{sha=$parts[0];bytes=[int64]$parts[1]}
        }
        $files=@(Get-ChildItem -LiteralPath $root -File -Recurse | Where-Object {$_.FullName -ne $manifest})
        Check 'Manifest is closed over every artifact file except itself' ($files.Count -eq $rows.Count)
        foreach($file in $files){
            $relative=$file.FullName.Substring($root.Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\','/')
            if(-not $rows.ContainsKey($relative)){Check ('Manifest row '+$relative) $false 'row missing';continue}
            $expected=$rows[$relative]
            Check ('Manifest SHA/bytes '+$relative) ((Hash ([IO.File]::ReadAllBytes($file.FullName))) -eq $expected.sha -and [int64]$file.Length -eq $expected.bytes)
        }
        $report=Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
        $grammar=Get-Content -LiteralPath $grammarPath -Raw | ConvertFrom-Json
        $corpus=Get-Content -LiteralPath $corpusPath -Raw | ConvertFrom-Json
        Check 'Report binds the independent Engine workflow head' ($report.engine_head -eq $EngineHead)
        Check 'Report exact Engine source SHA-256 values' ($report.source_hashes.engine -eq 'fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1' -and $report.source_hashes.macro -eq '4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f')
        Check 'Source Git blob IDs match pinned REA6.0 source head' ($report.source_blobs.engine -eq '33bd48b65d01a6c2755c857b1afd29d98df137de' -and $report.source_blobs.macro -eq '778cbdb5e91ea18b4f92c50c772e7059941b3508' -and $report.source_blobs.attributes -eq '9cece8e905c0ce40f820a276edeee47879ad29d9')
        Check 'Grammar and corpus schemas are exact' ($grammar.schema -eq 'sharnou-rea6.1-hlsl-subset/1' -and $corpus.schema -eq 'sharnou-rea6.1-front-end-corpus/1')
        $memberKeys=@($grammar.types.members | ForEach-Object { $_.receiver+'.'+$_.member+'->'+$_.returns })
        Check 'Independent review confirms Engine shader swizzle type signatures' (($memberKeys -join '|') -eq 'float4.x->float|float4.rgb->float3|float4.a->float')
        Check 'Report is specification-only; parser/DXBC remain unqualified' ($report.specification_only -and -not $report.parser_implementation_started -and -not $report.parser_behavior_qualified -and -not $report.dxbc_qualified -and -not $grammar.scope.parser_implementation_started)
        Check 'Positive/negative counts match corpus' ($report.positive_case_count -eq 4 -and $report.negative_case_count -eq 22 -and $report.grammar_case_count -eq 26 -and $corpus.cases.Count -eq 26)
        $ids=@($corpus.cases | ForEach-Object {$_.id})
        Check 'Corpus case IDs remain unique' ($ids.Count -eq @($ids|Sort-Object -Unique).Count)
        $badDiagnostics=@($corpus.cases | Where-Object {$_.class -eq 'negative' -and $_.expected.diagnostic -notin $grammar.stable_diagnostics})
        Check 'Every negative case maps to a stable diagnostic' ($badDiagnostics.Count -eq 0)
        $caseFiles=@(Get-ChildItem -LiteralPath (Join-Path $root 'candidate/fixtures') -Filter '*.hlsl' -File)
        Check 'All corpus fixtures and two exact source files are packaged' ($caseFiles.Count -eq 28)
        $byId=@{}
        foreach($file in $caseFiles){$byId[$file.BaseName]=$file}
        foreach($case in $corpus.cases){
            if(-not $byId.ContainsKey([string]$case.id)){Check ('Materialized case '+$case.id) $false 'missing fixture';continue}
            $bytes=[IO.File]::ReadAllBytes($byId[[string]$case.id].FullName)
            $record=@($report.materialized_cases | Where-Object {$_.id -eq $case.id})
            Check ('Materialized case hash '+$case.id) ($record.Count -eq 1 -and (Hash $bytes) -eq $record[0].sha256)
        }
        Check 'Report did not claim parser execution' ($report.parser_implementation_started -eq $false -and $report.parser_behavior_qualified -eq $false)
        $binaries=@(Get-ChildItem -LiteralPath $root -File -Recurse | Where-Object {$_.Extension -in @('.dll','.exe')})
        Check 'Specification artifact contains no executable or DLL' ($binaries.Count -eq 0)
        $workflowHead=(& git rev-parse HEAD).Trim()
        Check 'Independent review checkout equals workflow head' ($workflowHead -eq $EngineHead)
    }
}catch{
    $failures.Add('Independent package review exception: '+$_.Exception.Message)
}
$passed=0
foreach($item in $checks){if($item.passed){$passed++}}
$review=[ordered]@{
    schema='sharnou-rea6.1-independent-review/1'
    disposition=if($failures.Count -eq 0){'PASS_REA6_1_PACKAGE_REVIEW'}else{'FAIL_REA6_1_PACKAGE_REVIEW'}
    checks=$checks.ToArray()
    check_count=$checks.Count
    passed=$passed
    failed=$failures.Count
    failures=$failures.ToArray()
    milestone_acceptance=$false
    parser_implementation_qualified=$false
}
New-Item -ItemType Directory -Path (Split-Path -Parent $out) -Force | Out-Null
[IO.File]::WriteAllText($out,($review|ConvertTo-Json -Depth 20)+[Environment]::NewLine,(New-Object System.Text.UTF8Encoding($false)))
$sha.Dispose()
Write-Host ('REA6.1 independent review: '+$review.disposition+' checks='+$checks.Count+' failures='+$failures.Count)
if($failures.Count -ne 0){exit 1}
