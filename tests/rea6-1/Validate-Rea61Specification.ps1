[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$RepositoryRoot,
    [Parameter(Mandatory=$true)][string]$EvidenceRoot,
    [Parameter(Mandatory=$true)][string]$EngineHead
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath($RepositoryRoot)
$evidence = [IO.Path]::GetFullPath($EvidenceRoot)
$fixtureOut = Join-Path $evidence 'candidate/fixtures'
$specOut = Join-Path $evidence 'candidate/spec'
$logOut = Join-Path $evidence 'logs'
New-Item -ItemType Directory -Path $fixtureOut,$specOut,$logOut -Force | Out-Null
$errors = New-Object 'System.Collections.Generic.List[string]'
$checks = New-Object 'System.Collections.Generic.List[object]'
$hashAlgorithm = [Security.Cryptography.SHA256]::Create()
$utf8 = New-Object System.Text.UTF8Encoding($false)
function Add-Check([string]$Name,[bool]$Passed,[string]$Detail='') {
    $checks.Add([pscustomobject]@{name=$Name;passed=$Passed;detail=$Detail})
    if (-not $Passed) { $errors.Add($Name + ': ' + $Detail) }
}
function Get-Hash([byte[]]$Bytes) {
    return ([BitConverter]::ToString($hashAlgorithm.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant()
}
function Read-AsciiSource([string]$Path,[int]$ExpectedBytes,[string]$ExpectedHash) {
    $full = Join-Path $root $Path
    [byte[]]$bytes = [IO.File]::ReadAllBytes($full)
    $bad = $false
    if ($bytes.Length -ne $ExpectedBytes) { $bad = $true }
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) { $bad = $true }
    foreach ($b in $bytes) { if ($b -eq 0 -or $b -gt 0x7F -or $b -eq 0x0D) { $bad = $true; break } }
    $actualHash = Get-Hash $bytes
    if ($actualHash -ne $ExpectedHash) { $bad = $true }
    if ($bad) { throw ("Frozen source mismatch for {0}: bytes={1}, sha256={2}" -f $Path,$bytes.Length,$actualHash) }
    return [Text.Encoding]::ASCII.GetString($bytes)
}
function Apply-Mutations([string]$Text,[object[]]$Mutations,[string]$CaseId) {
    $value = $Text
    foreach ($mutation in $Mutations) {
        switch ([string]$mutation.op) {
            'prepend' { $value = [string]$mutation.text + $value; break }
            'append' { $value = $value + [string]$mutation.text; break }
            'replace_once' {
                $anchor = [string]$mutation.anchor
                $first = $value.IndexOf($anchor,[StringComparison]::Ordinal)
                if ($first -lt 0) { throw "Corpus anchor missing: $CaseId / $anchor" }
                $last = $value.LastIndexOf($anchor,[StringComparison]::Ordinal)
                if ($last -ne $first) { throw "Corpus anchor is not unique: $CaseId / $anchor" }
                $value = $value.Substring(0,$first) + [string]$mutation.text + $value.Substring($first+$anchor.Length)
                break
            }
            default { throw "Unknown mutation op in $CaseId : $($mutation.op)" }
        }
    }
    return $value
}
try {
    $branch = (& git -C $root rev-parse --abbrev-ref HEAD).Trim()
    $head = (& git -C $root rev-parse HEAD).Trim()
    Add-Check 'Repository is at exact workflow head' ($head -eq $EngineHead -and $head -match '^[0-9a-f]{40}$') $head
    Add-Check 'Runner is Windows AMD64 PowerShell host' ($env:RUNNER_OS -eq 'Windows' -and $env:RUNNER_ARCH -eq 'X64' -and [Environment]::Is64BitProcess) ("$env:RUNNER_OS/$env:RUNNER_ARCH")
    $hlslBlob = (& git -C $root rev-parse 'HEAD:tests/rea4/engine_shader.hlsl').Trim()
    $macroBlob = (& git -C $root rev-parse 'HEAD:tests/rea4/macro_probe.hlsl').Trim()
    $attrsBlob = (& git -C $root rev-parse 'HEAD:tests/rea4/.gitattributes').Trim()
    Add-Check 'Engine HLSL Git blob identity pinned' ($hlslBlob -eq '33bd48b65d01a6c2755c857b1afd29d98df137de') $hlslBlob
    Add-Check 'Macro HLSL Git blob identity pinned' ($macroBlob -eq '778cbdb5e91ea18b4f92c50c772e7059941b3508') $macroBlob
    Add-Check 'LF preservation attribute Git blob identity pinned' ($attrsBlob -eq '9cece8e905c0ce40f820a276edeee47879ad29d9') $attrsBlob
    $engineText = Read-AsciiSource 'tests/rea4/engine_shader.hlsl' 603 'fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1'
    $macroText = Read-AsciiSource 'tests/rea4/macro_probe.hlsl' 357 '4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f'
    Add-Check 'Engine source exact byte count and SHA-256' $true '603 / fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1'
    Add-Check 'Macro source exact byte count and SHA-256' $true '357 / 4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f'
    $grammarPath = Join-Path $root 'tests/rea6-1/REA6.1-HLSL-Subset.json'
    $corpusPath = Join-Path $root 'tests/rea6-1/REA6.1-Corpus.json'
    $grammar = Get-Content -LiteralPath $grammarPath -Raw | ConvertFrom-Json
    $corpus = Get-Content -LiteralPath $corpusPath -Raw | ConvertFrom-Json
    Add-Check 'Grammar schema is the pinned REA6.1 schema' ($grammar.schema -eq 'sharnou-rea6.1-hlsl-subset/1')
    Add-Check 'Grammar explicitly denies general HLSL compatibility' ($grammar.scope.general_hlsl_compatibility -eq $false)
    Add-Check 'Parser implementation remains unstarted and unqualified' ($grammar.scope.parser_implementation_started -eq $false -and $grammar.scope.parser_behavior_qualified -eq $false)
    Add-Check 'Grammar binds both frozen source files and exact hashes' (@($grammar.scope.inputs).Count -eq 2 -and $grammar.scope.inputs[0].sha256 -eq 'fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1' -and $grammar.scope.inputs[1].sha256 -eq '4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f')
    Add-Check 'Grammar Git blob bindings agree with actual checkout' ($grammar.scope.inputs[0].git_blob -eq $hlslBlob -and $grammar.scope.inputs[1].git_blob -eq $macroBlob -and $grammar.scope.gitattributes.required_rule -eq '*.hlsl -text')
    $requiredDirectives = @('#ifndef IDENT','#if IDENT == DECIMAL_INTEGER','#if IDENT != DECIMAL_INTEGER','#else','#endif','#error message...')
    Add-Check 'All six supported preprocessor forms are explicit' (@($requiredDirectives | Where-Object {$_ -notin $grammar.preprocessor.supported}).Count -eq 0 -and @($grammar.preprocessor.supported).Count -eq 6)
    Add-Check 'Macro success is one exact REA4_TINT_MODE=7 definition' ($grammar.preprocessor.macro_table.permitted_name -eq 'REA4_TINT_MODE' -and $grammar.preprocessor.macro_table.permitted_success_value -eq '7' -and $grammar.preprocessor.macro_table.macro_probe_requires_exactly_one_definition)
    Add-Check 'Nesting cap is consistent with REA5 design ceiling' ($grammar.preprocessor.max_nesting_depth -eq 32 -and $grammar.limits.max_conditional_nesting_depth -eq 32)
    Add-Check 'Required numeric/vector/matrix types exist' (@(@('float','float2','float3','float4','float4x4') | Where-Object {$_ -notin $grammar.types.numeric}).Count -eq 0)
    Add-Check 'Required semantic type map exists' ($grammar.types.semantics.POSITION -eq 'float3' -and $grammar.types.semantics.NORMAL -eq 'float3' -and $grammar.types.semantics.TEXCOORD0 -eq 'float2' -and $grammar.types.semantics.SV_POSITION -eq 'float4' -and $grammar.types.semantics.SV_TARGET -eq 'float4')
    Add-Check 'Required intrinsic signatures exist' (@(@('mul','normalize','dot','max') | Where-Object {$_ -notin @($grammar.types.intrinsics | ForEach-Object {$_.name})}).Count -eq 0)
    Add-Check 'Required texture sample signature exists' (@($grammar.types.resource_methods).Count -eq 1 -and $grammar.types.resource_methods[0].receiver -eq 'Albedo:Texture2D' -and $grammar.types.resource_methods[0].name -eq 'Sample')
    $memberKeys = @($grammar.types.members | ForEach-Object { $_.receiver + '.' + $_.member + '->' + $_.returns })
    Add-Check 'Required float4.x, float4.rgb and float4.a selectors are pinned' (($memberKeys -join '|') -eq 'float4.x->float|float4.rgb->float3|float4.a->float')
    Add-Check 'Excluded language features are enumerated' (@(@('#include','arrays','function-like macros','loops','geometry stage','shader model 5.1+') | Where-Object {$_ -notin $grammar.explicitly_excluded}).Count -eq 0)
    Add-Check 'Corpus schema is pinned' ($corpus.schema -eq 'sharnou-rea6.1-front-end-corpus/1')
    $caseIds = @($corpus.cases | ForEach-Object {$_.id})
    Add-Check 'Corpus case identifiers are unique' ($caseIds.Count -eq (@($caseIds | Sort-Object -Unique)).Count)
    $positive = @($corpus.cases | Where-Object {$_.class -eq 'positive'})
    $negative = @($corpus.cases | Where-Object {$_.class -eq 'negative'})
    Add-Check 'Corpus contains four positive controls' ($positive.Count -eq 4)
    Add-Check 'Corpus contains twenty-two negative controls' ($negative.Count -eq 22)
    $stableCodes = @($grammar.stable_diagnostics)
    foreach ($case in $corpus.cases) {
        if ($case.source -eq 'engine_hlsl') { $sourceText = $engineText }
        elseif ($case.source -eq 'macro_hlsl') { $sourceText = $macroText }
        else { throw "Unknown corpus source ID: $($case.source)" }
        $materialized = Apply-Mutations $sourceText @($case.mutations) ([string]$case.id)
        [byte[]]$materializedBytes = [Text.Encoding]::ASCII.GetBytes($materialized)
        if ($materialized -match '[^\x00-\x7F]') { throw "Non-ASCII text produced by corpus mutation: $($case.id)" }
        $casePath = Join-Path $fixtureOut ($case.id + '.hlsl')
        [IO.File]::WriteAllBytes($casePath,$materializedBytes)
        $caseSha = Get-Hash $materializedBytes
        if ($case.class -eq 'positive') {
            if (-not $case.expected.accepted -or $case.expected.PSObject.Properties['diagnostic']) { throw "Invalid positive oracle: $($case.id)" }
        } elseif ($case.class -eq 'negative') {
            if ($case.expected.accepted -or $case.expected.diagnostic -notin $stableCodes) { throw "Invalid negative oracle: $($case.id)" }
        } else { throw "Unknown corpus class: $($case.id)" }
        foreach ($definition in $case.defines) {
            if ([string]$definition.name -notmatch '^[A-Za-z_][A-Za-z0-9_]*$' -or [string]$definition.value -notmatch '^[0-9]+$') {
                throw "Invalid macro record encoding in $($case.id)"
            }
        }
        $checks.Add([pscustomobject]@{name=('Corpus materialized: '+$case.id);passed=$true;detail=('class='+$case.class+'; bytes='+$materializedBytes.Length+'; sha256='+$caseSha+'; oracle='+$(if($case.class -eq 'positive'){'ACCEPT'}else{$case.expected.diagnostic}) )})
    }
    $expectedEntry = @(@('VS','vs_5_0'),@('PS','ps_5_0'),@('PS','ps_5_0'))
    Add-Check 'Corpus binds the three accepted entrypoint/profile combinations' ($positive[0].entrypoint -eq 'VS' -and $positive[0].target -eq 'vs_5_0' -and $positive[1].entrypoint -eq 'PS' -and $positive[1].target -eq 'ps_5_0' -and $positive[2].entrypoint -eq 'PS' -and $positive[2].target -eq 'ps_5_0')
    Add-Check 'Controlled missing-entrypoint case is retained' (@($negative | Where-Object {$_.expected.diagnostic -eq 'SHN_COMPILE_ENTRYPOINT_NOT_FOUND'}).Count -eq 1)
    Copy-Item -LiteralPath $grammarPath -Destination (Join-Path $specOut 'REA6.1-HLSL-Subset.json') -Force
    Copy-Item -LiteralPath $corpusPath -Destination (Join-Path $specOut 'REA6.1-Corpus.json') -Force
    Copy-Item -LiteralPath (Join-Path $root 'docs/Implementation/REA6.1-HLSL-Subset-Specification.md') -Destination (Join-Path $specOut 'REA6.1-HLSL-Subset-Specification.md') -Force
    Copy-Item -LiteralPath (Join-Path $root 'tests/rea4/engine_shader.hlsl') -Destination (Join-Path $fixtureOut 'engine_shader.hlsl') -Force
    Copy-Item -LiteralPath (Join-Path $root 'tests/rea4/macro_probe.hlsl') -Destination (Join-Path $fixtureOut 'macro_probe.hlsl') -Force
    $diagnosticCases = @($negative | Group-Object {$_.expected.diagnostic} | ForEach-Object {[pscustomobject]@{diagnostic=$_.Name;cases=$_.Count}})
    $passedCount = @($checks | Where-Object {$_.passed}).Count
    $report = [ordered]@{
        schema='sharnou-rea6.1-specification-validation/1'
        disposition=if($errors.Count -eq 0){'PASS_REA6_1_SPECIFICATION_AND_CORPUS'}else{'FAIL_REA6_1_SPECIFICATION'}
        engine_repository='Sharnou/Sharnou-Engine'
        engine_head=$head
        branch=$branch
        runner=[ordered]@{os=$env:RUNNER_OS;arch=$env:RUNNER_ARCH;is64bit=[Environment]::Is64BitProcess;windows_build=[Environment]::OSVersion.Version.Build;powershell=$PSVersionTable.PSVersion.ToString()}
        source_blobs=[ordered]@{engine=$hlslBlob;macro=$macroBlob;attributes=$attrsBlob}
        source_hashes=[ordered]@{engine='fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1';macro='4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f'}
        grammar_case_count=$corpus.cases.Count
        positive_case_count=$positive.Count
        negative_case_count=$negative.Count
        diagnostic_distribution=$diagnosticCases
        materialized_cases=@($corpus.cases | ForEach-Object {[pscustomobject]@{id=$_.id;class=$_.class;entrypoint=$_.entrypoint;target=$_.target;expected=$_.expected;path=('fixtures/'+$_.id+'.hlsl');sha256=(Get-Hash ([IO.File]::ReadAllBytes((Join-Path $fixtureOut ($_.id+'.hlsl')))))}})
        checks=$checks.ToArray()
        check_count=$checks.Count
        passed=$passedCount
        failed=$errors.Count
        failures=$errors.ToArray()
        specification_only=$true
        parser_implementation_started=$false
        parser_behavior_qualified=$false
        dxbc_qualified=$false
    }
    $reportPath = Join-Path $evidence 'candidate/REA6.1-Specification-Report.json'
    [IO.File]::WriteAllText($reportPath,($report | ConvertTo-Json -Depth 30)+[Environment]::NewLine,$utf8)
    $logLines = @($checks | ForEach-Object { if($_.passed){"PASS: $($_.name) - $($_.detail)"}else{"FAIL: $($_.name) - $($_.detail)"} }) + @($errors)
    [IO.File]::WriteAllLines((Join-Path $logOut 'specification-validation.log'),$logLines,$utf8)
    $hashRows = New-Object 'System.Collections.Generic.List[string]'
    foreach($file in (Get-ChildItem -LiteralPath $evidence -Recurse -File | Sort-Object FullName)) {
        if($file.Name -eq 'evidence-manifest.tsv'){continue}
        $relative=$file.FullName.Substring($evidence.Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\','/')
        $hashRows.Add((Get-Hash ([IO.File]::ReadAllBytes($file.FullName)))+[char]9+[string]$file.Length+[char]9+$relative)
    }
    [IO.File]::WriteAllLines((Join-Path $evidence 'evidence-manifest.tsv'),$hashRows.ToArray(),$utf8)
    Write-Host ("REA6.1 spec validation: "+$report.disposition+" checks="+$checks.Count+" failures="+$errors.Count)
    if($errors.Count -ne 0){exit 1}
} finally {
    $hashAlgorithm.Dispose()
}
