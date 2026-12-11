[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$CompilerRoot,
    [Parameter(Mandatory=$true)][string]$EvidenceRoot,
    [Parameter(Mandatory=$true)][string]$FrozenCorpusRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$EngineRoot=$env:GITHUB_WORKSPACE
$ExpectedEngineHead='2d96f2525d7d57cb4ba0a141af34af666472c701'
$CompilerPin='915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
$FrozenCorpusSha='78491fab6b9c1173d665ef03c4691e6d009c23638867e026299b2cb238f87bad'
$ExpectedE4DllSha='00d27b7e3f1719bafff28c3b8c8a1598595aa0aa90f4b53d5216704448598d7f'

$script:allocations=[Collections.Generic.List[object]]::new()
$script:checks=[Collections.Generic.List[object]]::new()
$script:ledger=[Collections.Generic.List[object]]::new()
$script:suites=[Collections.Generic.List[object]]::new()
$script:module= [IntPtr]::Zero
$script:delegate=$null
$script:interop=$null
function Check([string]$name,[bool]$ok,[string]$detail=''){
    $script:checks.Add([pscustomobject]@{name=$name;passed=$ok;detail=$detail})
    if(-not $ok){throw "CHECK FAILED: $name :: $detail"}
}
function HashBytes([byte[]]$Bytes){
    $h=[Security.Cryptography.SHA256]::Create()
    try{return ([BitConverter]::ToString($h.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant()}
    finally{$h.Dispose()}
}
function HashFile([string]$Path){return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
function EqBytes([byte[]]$A,[byte[]]$B){
    if($null -eq $A -or $null -eq $B){return ($null -eq $A -and $null -eq $B)}
    if($A.Length -ne $B.Length){return $false}
    for($i=0;$i -lt $A.Length;$i++){if($A[$i] -ne $B[$i]){return $false}}
    return $true
}
function ReadBytes([string]$Path){return ,([IO.File]::ReadAllBytes($Path))}
function WriteBytes([string]$Path,[byte[]]$Data){
    $dir=Split-Path -Parent $Path
    if($dir){New-Item -ItemType Directory -Path $dir -Force|Out-Null}
    [IO.File]::WriteAllBytes($Path,$Data)
}
function ReadJson([string]$Path){return (Get-Content -LiteralPath $Path -Raw|ConvertFrom-Json)}
function WriteJson([string]$Path,$Value){
    $dir=Split-Path -Parent $Path
    if($dir){New-Item -ItemType Directory -Path $dir -Force|Out-Null}
    [IO.File]::WriteAllText($Path,($Value|ConvertTo-Json -Depth 50),$utf8)
}
function FromBase64([string]$Value){return ,([Convert]::FromBase64String($Value))}
function GitValue([string]$Root,[string[]]$Arguments){
    $v=& git -C $Root @Arguments
    if($LASTEXITCODE -ne 0){throw "git failed: $($Arguments -join ' ')"}
    return ([string]$v).Trim()
}
function FreeAllocations {
    foreach($span in $script:allocations){
        try{if($span.allocator -eq 'VirtualAlloc'){[Sharnou.E35B.PageGuard]::VirtualFree($span.base,[UIntPtr]::Zero,0x8000)|Out-Null}
            else{[Runtime.InteropServices.Marshal]::FreeHGlobal($span.base)}}catch{}
    }
    $script:allocations.Clear()
}
$null=New-Item -ItemType Directory -Force -Path $EvidenceRoot
$e35=Join-Path $EngineRoot 'tests\rea6-1b2\e3-5'
. (Join-Path $e35 'REA6.1B.2-E3.5-B.Core.ps1')
. (Join-Path $e35 'REA6.1B.2-E3.5-B.Matrix.ps1')
. (Join-Path $EngineRoot 'tests\rea6-1b2\b3\a4\B3A4-E4-B2-Compatibility-Matrix.ps1')
$script:allocations=[Collections.Generic.List[object]]::new()
$script:checks=[Collections.Generic.List[object]]::new()
$script:ledger=[Collections.Generic.List[object]]::new()
$script:suites=[Collections.Generic.List[object]]::new()
$script:module=[IntPtr]::Zero
$script:delegate=$null

$runHead=GitValue $EngineRoot @('rev-parse','HEAD')
$compilerHead=GitValue $CompilerRoot @('rev-parse','HEAD')
$corpusPath=Join-Path $FrozenCorpusRoot 'tests\rea6-1b2\b3\REA6.1B.3-B3-0-Canonical-Exact-Byte-Corpus.json'
$corpusBytes=ReadBytes $corpusPath
Check 'Native runner uses exact accepted B3-0 97-case corpus bytes' ((HashBytes $corpusBytes) -eq $FrozenCorpusSha) (HashBytes $corpusBytes)
$corpus=ReadJson $corpusPath
Check 'B3-0 canonical schema and ACCEPT disposition are pinned' ($corpus.schema -eq 'sharnou-rea61b3-b3-0-canonical-exact-byte-corpus/1' -and $corpus.disposition -eq 'ACCEPT') "$($corpus.schema)/$($corpus.disposition)"
Check 'B3-0 frozen population is exactly 69 core plus 28 B3RE cases' ($corpus.cases.Count -eq 97 -and @($corpus.cases|Where-Object population -eq 'B3O_CORE').Count -eq 69 -and @($corpus.cases|Where-Object population -eq 'B3RE_CANDIDATE').Count -eq 28) "count=$($corpus.cases.Count)"
$caseIds=@($corpus.cases|ForEach-Object case_id)
Check 'B3-0 case IDs are unique and all C2-adjudicated ACCEPT' ((@($caseIds|Sort-Object -Unique).Count -eq 97) -and @($corpus.cases|Where-Object c2_disposition -ne 'ACCEPT').Count -eq 0) ''
Check 'B3 runtime evidence provenance remains protocol-derived, not E4-C observed' (@($corpus.cases|Where-Object runtime_evidence_class -ne 'PROTOCOL_DERIVED_NOT_OBSERVED_IN_E4_C').Count -eq 0) ''

$buildPath=Join-Path $EvidenceRoot 'B3A4-Build-Report.json'
if(-not(Test-Path -LiteralPath $buildPath -PathType Leaf)){throw 'A4 build qualification report missing.'}
$build=Get-Content -LiteralPath $buildPath -Raw|ConvertFrom-Json -Depth 25
$probe=Join-Path $EvidenceRoot 'native\Sharnou-A4-Lexer-Candidate.dll'
$baseline=Join-Path $EvidenceRoot 'native\Sharnou-E4C-Control.dll'
if(-not(Test-Path -LiteralPath $probe -PathType Leaf) -or -not(Test-Path -LiteralPath $baseline -PathType Leaf)){throw 'A4 candidate or E4-C control DLL missing.'}
Check 'A4 build report is static PASS and exact head/compiler pinned' ($build.disposition -eq 'BUILD_PASS_NOT_QUALIFIED' -and $build.ancestry.engine_commit -eq $runHead -and $build.ancestry.compiler_commit -eq $CompilerPin) "disposition=$($build.disposition); head=$($build.ancestry.engine_commit); compiler=$($build.ancestry.compiler_commit)"
Check 'Rebuilt E4-C control DLL matches accepted product SHA-256' ((HashFile $baseline) -eq $ExpectedE4DllSha) (HashFile $baseline)
Check 'A4 production candidate has its own exact build hash' ((HashFile $probe) -eq $build.candidate.sha256) (HashFile $probe)

$delegateType=NewDelegateType
$invoke=$delegateType.GetMethod('Invoke')
$params=$invoke.GetParameters()
Check 'Native ABI delegate is int32 (IntPtr,u32,IntPtr,u32)' ($invoke.ReturnType -eq [int] -and $params.Count -eq 4 -and $params[0].ParameterType -eq [IntPtr] -and $params[1].ParameterType -eq [UInt32] -and $params[2].ParameterType -eq [IntPtr] -and $params[3].ParameterType -eq [UInt32]) ''
$isolatedRoot=Join-Path $env:RUNNER_TEMP 'B3A4-Isolated-Runtime'
if(Test-Path -LiteralPath $isolatedRoot){Remove-Item -LiteralPath $isolatedRoot -Recurse -Force}
$baselineDir=Join-Path $isolatedRoot 'E4C-Control'
$candidateDir=Join-Path $isolatedRoot 'A4-Candidate'
$null=New-Item -ItemType Directory -Force -Path $baselineDir,$candidateDir
$baselineOnly=Join-Path $baselineDir 'Sharnou.dll'
$candidateOnly=Join-Path $candidateDir 'Sharnou.dll'
Copy-Item -LiteralPath $baseline -Destination $baselineOnly -Force
Copy-Item -LiteralPath $probe -Destination $candidateOnly -Force
$baselineFiles=@(Get-ChildItem -LiteralPath $baselineDir -Force)
$candidateFiles=@(Get-ChildItem -LiteralPath $candidateDir -Force)
Check 'E4-C runtime isolation directory contains only Sharnou.dll' ($baselineFiles.Count -eq 1 -and $baselineFiles[0].Name -eq 'Sharnou.dll') ($baselineFiles.Name -join ',')
Check 'A4 runtime isolation directory contains only Sharnou.dll' ($candidateFiles.Count -eq 1 -and $candidateFiles[0].Name -eq 'Sharnou.dll') ($candidateFiles.Name -join ',')
Check 'Isolated E4-C DLL hash equals accepted baseline' ((HashFile $baselineOnly) -eq $ExpectedE4DllSha) (HashFile $baselineOnly)
Check 'Isolated A4 DLL hash equals exact build report' ((HashFile $candidateOnly) -eq $build.candidate.sha256) (HashFile $candidateOnly)

$modules=[Collections.Generic.List[IntPtr]]::new()
$moduleBaseline=[IntPtr]::Zero
$moduleCandidate=[IntPtr]::Zero
try {
    $moduleBaseline=[IntPtr][Runtime.InteropServices.NativeLibrary]::Load([string]$baselineOnly)
    $moduleCandidate=[IntPtr][Runtime.InteropServices.NativeLibrary]::Load([string]$candidateOnly)
    if($moduleBaseline -eq [IntPtr]::Zero -or $moduleCandidate -eq [IntPtr]::Zero){throw 'Could not load one of the isolated native DLLs.'}
    $modules.Add($moduleBaseline);$modules.Add($moduleCandidate)
    $addrBaseline=[IntPtr][Runtime.InteropServices.NativeLibrary]::GetExport($moduleBaseline,'Lexer')
    $addrCandidate=[IntPtr][Runtime.InteropServices.NativeLibrary]::GetExport($moduleCandidate,'Lexer')
    if($addrBaseline -eq [IntPtr]::Zero -or $addrCandidate -eq [IntPtr]::Zero){throw 'Lexer export not found in one or both isolated images.'}
    $delegateBaseline=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($addrBaseline,$delegateType)
    $delegateCandidate=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($addrCandidate,$delegateType)
    Check 'Both isolated DLLs resolve only the established Lexer function pointer' ($addrBaseline -ne [IntPtr]::Zero -and $addrCandidate -ne [IntPtr]::Zero) ''

    # Primary tagged SHNP1 path: all 97 frozen requests are sent through the actual Lexer export.
    $b3Root=Join-Path $EvidenceRoot 'b3-native'
    $null=New-Item -ItemType Directory -Force -Path $b3Root,(Join-Path $b3Root 'responses'),(Join-Path $b3Root 'payloads')
    $b3Ledger=[Collections.Generic.List[object]]::new()
    $b3Index=0
    foreach($case in $corpus.cases){
        $b3Index++
        [byte[]]$request=FromBase64 ([string]$case.request.base64)
        [byte[]]$expected=FromBase64 ([string]$case.response.base64)
        $expectedLength=[int]$case.response.bytes
        if($request.Length -ne [int]$case.request.bytes -or (HashBytes $request) -ne $case.request.sha256){throw "Frozen request bytes/hash mismatch: $($case.case_id)"}
        if($expected.Length -ne $expectedLength -or (HashBytes $expected) -ne $case.response.sha256){throw "Frozen response bytes/hash mismatch: $($case.case_id)"}
        $capacity=$expectedLength
        if($null -ne $case.request.capacity){$capacity=[int]$case.request.capacity}
        if($capacity -lt 0 -or $expectedLength -gt $capacity){throw "Frozen response exceeds declared capacity: $($case.case_id)"}
        $inputSpan=NewGuardedSpan -Payload $request -Capacity $request.Length -IsInput $true -PageGuard $false
        [byte[]]$outputSeed=@(0)
        $outputSpan=NewGuardedSpan -Payload $outputSeed -Capacity $capacity -IsInput $false -PageGuard $false
        [byte[]]$inputBefore=ReadPtr $inputSpan.data $request.Length
        $ret=[int]$delegateCandidate.Invoke($inputSpan.data,[UInt32]$request.Length,$outputSpan.data,[UInt32]$capacity)
        [byte[]]$actual=ReadPtr $outputSpan.data $capacity
        [byte[]]$written=[byte[]]::new($expectedLength)
        if($expectedLength -gt 0){[Buffer]::BlockCopy($actual,0,$written,0,$expectedLength)}
        $tailClean=$true
        for($i=$expectedLength;$i -lt $actual.Length;$i++){if($actual[$i] -ne 0xA5){$tailClean=$false;break}}
        $sourceClean=EqBytes (ReadPtr $inputSpan.data $request.Length) $inputBefore
        $guards=(GuardOk $inputSpan -and GuardOk $outputSpan)
        $returnOk=($ret -eq [int]$case.response.transport_return)
        $bytesOk=EqBytes $written $expected
        $ok=$returnOk -and $bytesOk -and $tailClean -and $sourceClean -and $guards
        if(-not $ok){throw "B3 native mismatch $($case.case_id): return=$ret expected=$($case.response.transport_return), bytes=$bytesOk, tail=$tailClean, source=$sourceClean, guards=$guards"}
        Check "B3 native Lexer case $($case.case_id)" $true "result=$($case.response.fields.result_code); response_sha256=$(HashBytes $written)"
        $responseRel=('responses/{0:D3}-{1}.bin' -f $b3Index,$case.case_id)
        WriteBytes (Join-Path $b3Root $responseRel) $written
        $fields=$case.response.fields
        $payloadBytes=if($null -eq $fields){0}else{[int]$fields.payload_bytes}
        $resultCode=if($null -eq $fields){$null}else{[int]$fields.result_code}
        [byte[]]$payload=[byte[]]::new($payloadBytes)
        if($payloadBytes -gt 0){
            if($expectedLength -lt 36+$payloadBytes){throw "SHP1 payload length exceeds response: $($case.case_id)"}
            [Buffer]::BlockCopy($written,36,$payload,0,$payloadBytes)
        }
        $payloadRel=''
        if($payloadBytes -gt 0){$payloadRel=('payloads/{0:D3}-{1}.bin' -f $b3Index,$case.case_id);WriteBytes (Join-Path $b3Root $payloadRel) $payload}
        $projectionOk=$true
        if($resultCode -eq 0){
            $projectionOk=($payloadBytes -eq [int]$case.source_fixture.bytes -or $null -eq $case.source_fixture)
        }
        $b3Ledger.Add([pscustomobject]@{
            index=$b3Index;case_id=$case.case_id;population=$case.population
            request_bytes=$request.Length;request_sha256=$case.request.sha256
            capacity=$capacity;native_return=$ret;expected_return=$case.response.transport_return
            result_code=$resultCode
            diagnostic=$case.response.diagnostic
            expected_response_bytes=$expectedLength;actual_response_bytes=$written.Length
            expected_response_sha256=$case.response.sha256;actual_response_sha256=(HashBytes $written)
            payload_bytes=$payloadBytes;payload_sha256=$(if($payloadBytes -gt 0){HashBytes $payload}else{HashBytes ([byte[]]@())})
            response_path=$responseRel;payload_path=$payloadRel
            response_exact=$bytesOk;tail_untouched=$tailClean;input_immutable=$sourceClean;guards_preserved=$guards
            projection_length_valid=$projectionOk;disposition='PASS'
        })
        $script:allocations.Remove($inputSpan)|Out-Null
        [Runtime.InteropServices.Marshal]::FreeHGlobal($inputSpan.base)
        $script:allocations.Remove($outputSpan)|Out-Null
        [Runtime.InteropServices.Marshal]::FreeHGlobal($outputSpan.base)
    }
    Check 'All 97 frozen tagged requests pass through the actual integrated Lexer export' ($b3Ledger.Count -eq 97 -and @($b3Ledger|Where-Object disposition -ne 'PASS').Count -eq 0) "$($b3Ledger.Count)/97"
    $b3Ledger.ToArray()|ConvertTo-Json -Depth 20|Set-Content -LiteralPath (Join-Path $b3Root 'B3A4-97-Case-Ledger.json') -Encoding utf8

    # B.2 control: reuse the immutable E4 48-call matrix against both control and candidate DLLs.
    $EngineRoot=$env:GITHUB_WORKSPACE
    $matrixPath=Join-Path $EngineRoot 'tests\rea6-1b2\e4\REA6.1B.2-E4-Qualification-Matrix.json'
    $matrix=ReadJson $matrixPath
    Check 'E4 B.2 matrix schema and frozen 48-call count match' ($matrix.schema -eq 'sharnou-rea61b2-e4-qualification-matrix/1' -and $matrix.planned_native_observations.primary_calls -eq 48) "$($matrix.schema); calls=$($matrix.planned_native_observations.primary_calls)"
    Check 'E4 B.2 matrix source blob is exact frozen identity' ((GitValue $EngineRoot @('rev-parse','HEAD:tests/rea6-1b2/e4/REA6.1B.2-E4-Qualification-Matrix.json')) -eq '5788920c37bb749ccbdbd534351fa0640ac3bb08') ''
    $matrixRoot=Join-Path $EvidenceRoot 'b2-matrix'
    $null=New-Item -ItemType Directory -Force -Path $matrixRoot
    $matrixCases=BuildE4Matrix $matrixRoot $matrix
    Check 'E4 B.2 compatibility matrix has exactly 48 planned native calls' ($matrixCases.cases.Count -eq 48) "$($matrixCases.cases.Count)/48"
    $baselineRoot=Join-Path $EvidenceRoot 'b2-e4c-control'
    $candidateRoot=Join-Path $EvidenceRoot 'b2-a4-candidate'
    foreach($d in @($baselineRoot,$candidateRoot)){foreach($sub in @('responses')){$null=New-Item -ItemType Directory -Force -Path (Join-Path $d $sub)}}
    $baselineLedger=[Collections.Generic.List[object]]::new()
    $candidateLedger=[Collections.Generic.List[object]]::new()
    $index=0
    $script:delegate=$delegateBaseline
    foreach($call in $matrixCases.cases){
        $index++
        $row=InvokeCase $call $index $baselineRoot
        $baselineLedger.Add($row)
        if(-not $row.passed){throw "E4-C B.2 baseline failed case $($call.case_id)/$($call.mode)"}
    }
    $index=0
    $script:delegate=$delegateCandidate
    foreach($call in $matrixCases.cases){
        $index++
        $row=InvokeCase $call $index $candidateRoot
        $candidateLedger.Add($row)
        if(-not $row.passed){throw "A4 non-tagged B.2 compatibility failed case $($call.case_id)/$($call.mode)"}
    }
    $parity=[Collections.Generic.List[object]]::new()
    for($i=0;$i -lt $matrixCases.cases.Count;$i++){
        $b=$baselineLedger[$i];$c=$candidateLedger[$i]
        [byte[]]$bBytes=ReadBytes (Join-Path $baselineRoot $b.output_path)
        [byte[]]$cBytes=ReadBytes (Join-Path $candidateRoot $c.output_path)
        $equal=EqBytes $bBytes $cBytes
        if(-not $equal){throw "A4/E4-C byte difference in inherited B.2 case $($b.case_id)/$($b.mode)"}
        $parity.Add([pscustomobject]@{
            index=$i+1;lane=$b.lane;case_id=$b.case_id;mode=$b.mode
            input_sha256=$b.input_sha256;input_bytes=$b.input_bytes;capacity=$b.output_capacity
            control_return=$b.transport_return;a4_return=$c.transport_return
            control_bytes=$b.output_file_bytes;a4_bytes=$c.output_file_bytes
            control_sha256=$b.output_sha256;a4_sha256=$c.output_sha256
            byte_identical=$equal;control_pass=$b.passed;a4_pass=$c.passed
        })
        Check "B.2 exact parity $($b.case_id)/$($b.mode)" $equal "control=$($b.output_sha256); A4=$($c.output_sha256)"
    }
    $baselineLedger.ToArray()|ConvertTo-Json -Depth 20|Set-Content -LiteralPath (Join-Path $baselineRoot 'B2-E4C-48-Call-Ledger.json') -Encoding utf8
    $candidateLedger.ToArray()|ConvertTo-Json -Depth 20|Set-Content -LiteralPath (Join-Path $candidateRoot 'B2-A4-48-Call-Ledger.json') -Encoding utf8
    $parity.ToArray()|ConvertTo-Json -Depth 20|Set-Content -LiteralPath (Join-Path $EvidenceRoot 'B3A4-B2-48-Case-Parity.json') -Encoding utf8
    Check 'All 48 inherited B.2 native calls are byte-identical to E4-C' ($parity.Count -eq 48 -and @($parity|Where-Object {-not $_.byte_identical -or -not $_.control_pass -or -not $_.a4_pass}).Count -eq 0) "$($parity.Count)/48"

    $b2LaneCounts=[ordered]@{
        b2_corpus=@($matrixCases.cases|Where-Object lane -eq 'B2_CORPUS').Count
        positive_short=@($matrixCases.cases|Where-Object lane -eq 'B2_SHORT_CAPACITY').Count
        extensions=@($matrixCases.cases|Where-Object lane -eq 'EXTENSION').Count
        transport=@($matrixCases.cases|Where-Object lane -eq 'TRANSPORT').Count
        high_address=@($matrixCases.cases|Where-Object lane -eq 'HIGH_ADDRESS').Count
        max_token_short=@($matrixCases.cases|Where-Object lane -eq 'MAX_TOKEN_SHORT_CAPACITY').Count
    }
    Check 'B.2 lane accounting is 22+10+8+5+2+1 = 48' ($b2LaneCounts.b2_corpus -eq 22 -and $b2LaneCounts.positive_short -eq 10 -and $b2LaneCounts.extensions -eq 8 -and $b2LaneCounts.transport -eq 5 -and $b2LaneCounts.high_address -eq 2 -and $b2LaneCounts.max_token_short -eq 1) ($b2LaneCounts|ConvertTo-Json -Compress)

    $nativeReport=[ordered]@{
        schema='sharnou-rea61b3-b3-a4-native-report/1'
        disposition='PRIMARY_NATIVE_PASS_PENDING_INDEPENDENT_REVIEW'
        ancestry=[ordered]@{engine_commit=$runHead;compiler_commit=$compilerHead;e4c_base=$ExpectedEngineHead;corpus_sha256=$FrozenCorpusSha}
        runner=[ordered]@{os=$env:RUNNER_OS;arch=$env:RUNNER_ARCH;name=$env:RUNNER_NAME;run_id=$env:GITHUB_RUN_ID;attempt=$env:GITHUB_RUN_ATTEMPT}
        candidate=[ordered]@{sha256=(HashFile $probe);bytes=(Get-Item $probe).Length}
        baseline=[ordered]@{sha256=(HashFile $baseline);bytes=(Get-Item $baseline).Length}
        b3=[ordered]@{required=97;passed=$b3Ledger.Count;core=69;b3re=28}
        b2=[ordered]@{required=48;passed=$parity.Count;byte_identical=$true;lanes=$b2LaneCounts}
        check_count=$script:checks.Count;pass_count=@($script:checks|Where-Object passed).Count
        fail_count=@($script:checks|Where-Object {-not $_.passed}).Count
        checks=$script:checks.ToArray()
        boundary='Only the isolated Sharnou.dll E4-C control and A4 integrated candidate were loaded. B3 requests invoked the A4 Lexer export. The E4 B.2 matrix ran against both E4-C control and A4 candidate; every exact response byte was compared. No test wrapper or extra export was loaded. Both isolated runtime directories contained only their DLL.'
    }
    $nativeReport|ConvertTo-Json -Depth 25|Set-Content -LiteralPath (Join-Path $EvidenceRoot 'B3A4-Native-Report.json') -Encoding utf8
    $script:checks.ToArray()|ConvertTo-Json -Depth 12|Set-Content -LiteralPath (Join-Path $EvidenceRoot 'B3A4-Native-Checks.json') -Encoding utf8
    $manifest=@()
    foreach($file in (Get-ChildItem -LiteralPath $EvidenceRoot -File -Recurse|Sort-Object FullName|Where-Object Name -ne 'B3A4-Native-SHA256SUMS.txt')){
        $rel=$file.FullName.Substring($EvidenceRoot.Length).TrimStart('\','/')
        $manifest+=('{0}  {1}  {2}' -f $file.Length,(HashFile $file.FullName),$rel)
    }
    $manifest|Set-Content -LiteralPath (Join-Path $EvidenceRoot 'B3A4-Native-SHA256SUMS.txt') -Encoding utf8
    $zip=Join-Path (Split-Path $EvidenceRoot -Parent) 'REA6.1B.3-B3-A4-Native-Evidence.zip'
    if(Test-Path -LiteralPath $zip){Remove-Item -LiteralPath $zip -Force}
    [IO.Compression.ZipFile]::CreateFromDirectory($EvidenceRoot,$zip,[IO.Compression.CompressionLevel]::Optimal,$false)
    Write-Host ("B3-A4 PRIMARY NATIVE PASS: B3 {0}/97; B.2 {1}/48 exact parity; checks {2}/{2}; {3}" -f $b3Ledger.Count,$parity.Count,$script:checks.Count,$zip) -ForegroundColor Green
}
finally {
    if($moduleCandidate -ne [IntPtr]::Zero){try{[Runtime.InteropServices.NativeLibrary]::Free($moduleCandidate)}catch{}}
    if($moduleBaseline -ne [IntPtr]::Zero){try{[Runtime.InteropServices.NativeLibrary]::Free($moduleBaseline)}catch{}}
    FreeAllocations
}
