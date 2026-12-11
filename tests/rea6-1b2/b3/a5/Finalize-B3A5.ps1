[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][string]$EngineRoot,
 [Parameter(Mandatory=$true)][string]$CompilerRoot,
 [Parameter(Mandatory=$true)][string]$EvidenceRoot,
 [Parameter(Mandatory=$true)][string]$FrozenCorpusPath,
 [Parameter(Mandatory=$true)][string]$PackageRoot,
 [Parameter(Mandatory=$true)][string]$PackagePath,
 [Parameter(Mandatory=$true)][string]$ClosurePath,
 [Parameter(Mandatory=$true)][string]$JobId
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$Base='2d96f2525d7d57cb4ba0a141af34af666472c701'
$Compiler='915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
$Stage0='23d0dd2a99093f25abae5cc4bf1829f7f0e6a469'
$CorpusSha='78491fab6b9c1173d665ef03c4691e6d009c23638867e026299b2cb238f87bad'
$E4SourceBlob='4f7fa39c7ee53861134f3150905aad449a46acf5'
$E4SourceSha='9e49c084fc5bf86362f1631ffa1db846b1463f0c6f83f793db55c2a7af14cbed'
$A1='450791a6932b6ddfbee0ef39f0013f04fc882c31'
$A2='190411da865fb3eaea250ec7de26b5027f352999'
$A3='f64ab87b01e089870cda365ee58670e5e35346bb'
$CandidateBlob='eaeb341534474dfd33562231b41be876d1e63238'
$CandidateSourceSha='97c7396d8da616f09bd066dc35f3ba031704325396139f1b091589f60e8baa77'
$E4Dll='00d27b7e3f1719bafff28c3b8c8a1598595aa0aa90f4b53d5216704448598d7f'
$CandidateDll='e0be96eb3cdd1347b6564eb2b9582d9b3a6cbf64275948f69e493e97e97754b7'
$EmptySha='e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
$script:checks=[Collections.Generic.List[object]]::new()
function Check([string]$Name,[bool]$Ok,[string]$Detail=''){
 $script:checks.Add([pscustomobject]@{name=$Name;passed=$Ok;detail=$Detail})
 if(-not $Ok){throw "B3-A5 evidence closure failure: $Name :: $Detail"}
}
function HashFile([string]$Path){
 $s=[IO.File]::OpenRead($Path);$h=[Security.Cryptography.SHA256]::Create()
 try{return ([BitConverter]::ToString($h.ComputeHash($s))).Replace('-','').ToLowerInvariant()}
 finally{$h.Dispose();$s.Dispose()}
}
function HashBytes([byte[]]$Bytes){
 $h=[Security.Cryptography.SHA256]::Create()
 try{return ([BitConverter]::ToString($h.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant()}
 finally{$h.Dispose()}
}
function ReadJson([string]$Path){return (Get-Content -LiteralPath $Path -Raw|ConvertFrom-Json -Depth 50)}
function GitValue([string]$Root,[string[]]$ArgsList){
 $v=& git -C $Root @ArgsList 2>&1
 if($LASTEXITCODE -ne 0){throw "git failed: $($ArgsList -join ' ') :: $($v -join ' ')"}
 return (($v|Out-String).Trim())
}
function SafeRelative([string]$Path){
 if([string]::IsNullOrWhiteSpace($Path) -or [IO.Path]::IsPathRooted($Path) -or $Path -match '(^|[\\/])\.\.([\\/]|$)'){throw "Unsafe relative evidence path: $Path"}
 return $Path.Replace('/',[IO.Path]::DirectorySeparatorChar)
}
function VerifyManifest([string]$Manifest,[string]$Root,[bool]$Complete){
 if(-not(Test-Path -LiteralPath $Manifest -PathType Leaf)){throw "Missing manifest: $Manifest"}
 $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);$rows=@()
 foreach($line in (Get-Content -LiteralPath $Manifest)){
  if([string]::IsNullOrWhiteSpace($line)){continue}
  $p=[regex]::Split([string]$line,'\s{2}',3)
  if($p.Count -ne 3 -or $p[0] -notmatch '^\d+$' -or $p[1] -notmatch '^[0-9a-f]{64}$'){throw "Invalid manifest row: $line"}
  $rel=SafeRelative $p[2]
  if(-not $seen.Add($rel)){throw "Duplicate manifest row: $rel"}
  $full=Join-Path $Root $rel
  if(-not(Test-Path -LiteralPath $full -PathType Leaf)){throw "Manifest target missing: $rel"}
  $f=Get-Item -LiteralPath $full;$sha=HashFile $full
  if([int64]$p[0] -ne $f.Length -or $p[1] -ne $sha){throw "Manifest size/hash mismatch: $rel"}
  $rows += [pscustomobject]@{path=$p[2];bytes=$f.Length;sha256=$sha}
 }
 if($rows.Count -eq 0){throw "Empty manifest: $Manifest"}
 if($Complete){
  $actual=@(Get-ChildItem -LiteralPath $Root -File -Recurse -Force|Where-Object FullName -ne $Manifest|ForEach-Object{$_.FullName.Substring($Root.Length).TrimStart('\','/').Replace('\','/')}|Sort-Object)
  $listed=@($rows|ForEach-Object{(SafeRelative $_.path).Replace('\','/')}|Sort-Object)
  if(($actual -join ([Environment]::NewLine)) -ne ($listed -join ([Environment]::NewLine))){throw "Manifest membership is incomplete: $Manifest"}
 }
 return ,$rows
}
function FileHashCheck([string]$Path,[string]$Expected,[string]$Label){
 if(-not(Test-Path -LiteralPath $Path -PathType Leaf)){throw "$Label missing: $Path"}
 $actual=HashFile $Path
 Check $Label ($actual -eq $Expected) "expected=$Expected actual=$actual"
}
function JsonCompact($Value){return (ConvertTo-Json -InputObject $Value -Depth 40 -Compress)}

$head=GitValue $EngineRoot @('rev-parse','HEAD')
$compilerHead=GitValue $CompilerRoot @('rev-parse','HEAD')
$stageBlob=GitValue $CompilerRoot @('rev-parse','HEAD:Stage0/SharnouCompiler.ps1')
$mergeBase=GitValue $EngineRoot @('merge-base','HEAD',$Base)
Check 'Exact Engine checkout matches workflow SHA' ($head -eq $env:GITHUB_SHA) "head=$head"
Check 'A5 head descends from accepted E4-C' ($mergeBase -eq $Base) $mergeBase
Check 'Pinned Compiler commit and Stage0 blob are exact' ($compilerHead -eq $Compiler -and $stageBlob -eq $Stage0) "$compilerHead/$stageBlob"
Check 'Qualification runner is Windows AMD64' ($env:RUNNER_OS -eq 'Windows' -and $env:RUNNER_ARCH -eq 'X64' -and [Environment]::Is64BitOperatingSystem -and [Environment]::Is64BitProcess) "$env:RUNNER_OS/$env:RUNNER_ARCH"

$corpus=ReadJson $FrozenCorpusPath
Check 'Frozen B3-0 corpus hash is exact' ((HashFile $FrozenCorpusPath) -eq $CorpusSha) (HashFile $FrozenCorpusPath)
Check 'Frozen corpus is ACCEPTed and contains exactly 69+28 cases' ($corpus.schema -eq 'sharnou-rea61b3-b3-0-canonical-exact-byte-corpus/1' -and $corpus.disposition -eq 'ACCEPT' -and $corpus.cases.Count -eq 97 -and @($corpus.cases|Where-Object population -eq 'B3O_CORE').Count -eq 69 -and @($corpus.cases|Where-Object population -eq 'B3RE_CANDIDATE').Count -eq 28) "count=$($corpus.cases.Count)"

$build=ReadJson (Join-Path $EvidenceRoot 'B3A4-Build-Report.json')
$native=ReadJson (Join-Path $EvidenceRoot 'B3A4-Native-Report.json')
Check 'Build report binds this exact A5 head, compiler and workflow run' ($build.ancestry.engine_commit -eq $head -and $build.ancestry.e4c_base -eq $Base -and $build.ancestry.compiler_commit -eq $Compiler -and $build.ancestry.compiler_stage0_blob -eq $Stage0 -and [string]$build.runner.run_id -eq [string]$env:GITHUB_RUN_ID) "head=$($build.ancestry.engine_commit); run=$($build.runner.run_id)"
Check 'Native report binds the same exact head/compiler/run/corpus' ($native.ancestry.engine_commit -eq $head -and $native.ancestry.compiler_commit -eq $Compiler -and $native.ancestry.e4c_base -eq $Base -and $native.ancestry.corpus_sha256 -eq $CorpusSha -and [string]$native.runner.run_id -eq [string]$env:GITHUB_RUN_ID) "head=$($native.ancestry.engine_commit); run=$($native.runner.run_id)"
Check 'Build and PE checks pass 38/38' ($build.disposition -eq 'BUILD_PASS_NOT_QUALIFIED' -and $build.check_count -eq 38 -and $build.pass_count -eq 38 -and $build.fail_count -eq 0 -and @($build.checks|Where-Object result -ne 'PASS').Count -eq 0) "$($build.pass_count)/$($build.check_count)"
Check 'Pinned Compiler regressions pass 93/93' ((@($build.compiler_regressions|Measure-Object -Property passed -Sum).Sum) -eq 93 -and @($build.compiler_regressions|Where-Object{$_.failed -ne 0 -or $_.exit_code -ne 0}).Count -eq 0) '26+33+11+23'
Check 'Native checks pass 165/165 with zero failures' ($native.disposition -eq 'PRIMARY_NATIVE_PASS_PENDING_INDEPENDENT_REVIEW' -and $native.check_count -eq 165 -and $native.pass_count -eq 165 -and $native.fail_count -eq 0 -and @($native.checks|Where-Object{-not $_.passed}).Count -eq 0) "$($native.pass_count)/$($native.check_count)"
Check 'Primary populations are complete' ($native.b3.required -eq 97 -and $native.b3.passed -eq 97 -and $native.b3.core -eq 69 -and $native.b3.b3re -eq 28 -and $native.b2.required -eq 48 -and $native.b2.passed -eq 48 -and $native.b2.byte_identical) 'B3 97/97; B.2 48/48'

Check 'E4-C/A1/A2/A3/A4 immutable source identities match' ($build.source.baseline_blob -eq $E4SourceBlob -and $build.source.baseline_sha256 -eq $E4SourceSha -and $build.source.a1_blob -eq $A1 -and $build.source.a2_blob -eq $A2 -and $build.source.a3_blob -eq $A3 -and $build.source.candidate_blob -eq $CandidateBlob -and $build.source.candidate_sha256 -eq $CandidateSourceSha -and $build.source.candidate_bytes -eq 200855) ($build.source|ConvertTo-Json -Compress)
FileHashCheck (Join-Path $EvidenceRoot 'native\Sharnou-E4C-Control.dll') $E4Dll 'Rebuilt E4-C control DLL hash'
FileHashCheck (Join-Path $EvidenceRoot 'native\Sharnou-A4-Lexer-Candidate.dll') $CandidateDll 'Rebuilt integrated Lexer DLL hash'
FileHashCheck (Join-Path $EvidenceRoot 'B3A4-Lexer-Integration-Candidate.sharnou') $CandidateSourceSha 'Integrated Lexer source SHA-256'

$pe=$build.candidate.pe
Check 'Actual image is AMD64 PE32+ DLL' ($pe.machine -eq 34404 -and $pe.pe32plus -eq 523 -and ($pe.characteristics -band 0x2000) -ne 0) "machine=$($pe.machine); magic=$($pe.pe32plus)"
Check 'Actual image has exactly one public Lexer export' (@($pe.exports).Count -eq 1 -and $pe.exports[0].name -ceq 'Lexer') (($pe.exports|ConvertTo-Json -Compress))
Check 'Actual PE import/IAT/TLS/bound/delay/CLR directories are zero' ($pe.zero_forbidden_directories -eq $true) ''
Check 'Actual .idata is 512 zero-filled bytes' ($pe.idata_bytes -eq 512 -and $pe.idata_zero -eq $true) "bytes=$($pe.idata_bytes)"
Check 'Actual .pdata/.xdata unwind records and sidecar match' ($pe.runtime_function_count -gt 0 -and $pe.xdata_bytes -gt 0 -and $pe.unwind_sidecar_match -eq $true -and $pe.exception_directory[0] -gt 0 -and $pe.exception_directory[1] -gt 0) "runtime_functions=$($pe.runtime_function_count)"
Check 'E4-C control preserves accepted one-export/zero-import boundary' ($build.baseline.pe.zero_forbidden_directories -eq $true -and $build.baseline.pe.idata_zero -eq $true -and @($build.baseline.pe.exports).Count -eq 1 -and $build.baseline.pe.exports[0].name -ceq 'Lexer') ''

$b3Root=Join-Path $EvidenceRoot 'b3-native'
$b3Ledger=@(ReadJson (Join-Path $b3Root 'B3A4-97-Case-Ledger.json'))
$caseMap=@{};foreach($case in $corpus.cases){$caseMap[[string]$case.case_id]=$case}
Check 'B3 native ledger is 97 unique ordered calls' ($b3Ledger.Count -eq 97 -and @($b3Ledger|ForEach-Object case_id|Sort-Object -Unique).Count -eq 97) "$($b3Ledger.Count)"
$payloadCount=0
foreach($row in $b3Ledger){
 if(-not $caseMap.ContainsKey([string]$row.case_id)){throw "Unknown B3 case: $($row.case_id)"}
 $case=$caseMap[[string]$row.case_id]
 if($row.disposition -ne 'PASS' -or -not $row.response_exact -or -not $row.tail_untouched -or -not $row.input_immutable -or -not $row.guards_preserved -or -not $row.projection_length_valid){throw "Native case did not pass: $($row.case_id)"}
 if($row.request_bytes -ne [int]$case.request.bytes -or $row.request_sha256 -ne $case.request.sha256 -or $row.native_return -ne [int]$case.response.transport_return){throw "Request/transport mismatch: $($row.case_id)"}
 [byte[]]$expected=[Convert]::FromBase64String([string]$case.response.base64)
 if($expected.Length -ne [int]$case.response.bytes -or (HashBytes $expected) -ne $case.response.sha256 -or $row.expected_response_sha256 -ne $case.response.sha256){throw "Expected response mismatch: $($row.case_id)"}
 $responseRel=SafeRelative ([string]$row.response_path)
 if(-not $responseRel.StartsWith(('responses'+[IO.Path]::DirectorySeparatorChar),[StringComparison]::OrdinalIgnoreCase)){throw "Unsafe response path: $responseRel"}
 $responsePath=Join-Path $b3Root $responseRel
 if(-not(Test-Path -LiteralPath $responsePath -PathType Leaf)){throw "Response missing: $($row.case_id)"}
 [byte[]]$actual=[IO.File]::ReadAllBytes($responsePath)
 if($actual.Length -ne $expected.Length -or (HashBytes $actual) -ne $case.response.sha256 -or $row.actual_response_sha256 -ne $case.response.sha256){throw "Response bytes/hash mismatch: $($row.case_id)"}
 if((JsonCompact $row.diagnostic) -ne (JsonCompact $case.response.diagnostic)){throw "Diagnostic tuple mismatch: $($row.case_id)"}
 $payloadBytes=0;if($null -ne $case.response.fields){$payloadBytes=[int]$case.response.fields.payload_bytes}
 if([int]$row.payload_bytes -ne $payloadBytes){throw "Projection length mismatch: $($row.case_id)"}
 if($payloadBytes -gt 0){
  $payloadCount++;$payloadRel=SafeRelative ([string]$row.payload_path)
  if(-not $payloadRel.StartsWith(('payloads'+[IO.Path]::DirectorySeparatorChar),[StringComparison]::OrdinalIgnoreCase)){throw "Unsafe payload path: $payloadRel"}
  $payloadPath=Join-Path $b3Root $payloadRel
  if(-not(Test-Path -LiteralPath $payloadPath -PathType Leaf)){throw "Payload missing: $($row.case_id)"}
  [byte[]]$payload=[IO.File]::ReadAllBytes($payloadPath);[byte[]]$projected=[byte[]]::new($payloadBytes)
  if($expected.Length -lt (36+$payloadBytes)){throw "Payload outside response span: $($row.case_id)"}
  [Buffer]::BlockCopy($expected,36,$projected,0,$payloadBytes)
  if($payload.Length -ne $payloadBytes -or (HashBytes $payload) -ne $row.payload_sha256 -or (HashBytes $payload) -ne (HashBytes $projected)){throw "Projection bytes/hash mismatch: $($row.case_id)"}
 } elseif(-not [string]::IsNullOrEmpty([string]$row.payload_path) -or $row.payload_sha256 -ne $EmptySha){throw "Unexpected payload in empty projection: $($row.case_id)"}
}
$responseCount=@(Get-ChildItem -LiteralPath (Join-Path $b3Root 'responses') -File).Count
$actualPayloadCount=@(Get-ChildItem -LiteralPath (Join-Path $b3Root 'payloads') -File).Count
Check '97 responses, 97 diagnostic tuples and all projection files close' ($responseCount -eq 97 -and $actualPayloadCount -eq $payloadCount) "responses=$responseCount; diagnostics=$($b3Ledger.Count); payloads=$actualPayloadCount"

$baseRoot=Join-Path $EvidenceRoot 'b2-e4c-control'
$candidateRoot=Join-Path $EvidenceRoot 'b2-a4-candidate'
$baseLedger=@(ReadJson (Join-Path $baseRoot 'B2-E4C-48-Call-Ledger.json'))
$candidateLedger=@(ReadJson (Join-Path $candidateRoot 'B2-A4-48-Call-Ledger.json'))
$parity=@(ReadJson (Join-Path $EvidenceRoot 'B3A4-B2-48-Case-Parity.json'))
$parityKeys=@($parity|ForEach-Object{"$($_.lane)|$($_.case_id)|$($_.mode)"})
Check 'B.2 control/candidate/parity ledgers contain 48 unique lane/case/mode observations' ($baseLedger.Count -eq 48 -and $candidateLedger.Count -eq 48 -and $parity.Count -eq 48 -and @($parityKeys|Sort-Object -Unique).Count -eq 48) "control=$($baseLedger.Count); integrated=$($candidateLedger.Count); parity=$($parity.Count); distinct_triplets=$(@($parityKeys|Sort-Object -Unique).Count)"
for($i=0;$i -lt 48;$i++){
 $b=$baseLedger[$i];$c=$candidateLedger[$i];$p=$parity[$i]
 if(-not $b.passed -or -not $c.passed -or -not $p.byte_identical -or -not $p.control_pass -or -not $p.a4_pass){throw "B.2 case failed: $($p.case_id)"}
 if($b.index -ne ($i+1) -or $c.index -ne ($i+1) -or $p.index -ne ($i+1) -or $b.case_id -ne $c.case_id -or $b.case_id -ne $p.case_id -or $b.lane -ne $c.lane -or $b.lane -ne $p.lane -or $b.mode -ne $c.mode -or $b.mode -ne $p.mode -or $b.input_sha256 -ne $c.input_sha256 -or $b.input_sha256 -ne $p.input_sha256){throw "B.2 ordered lane/case/mode/input identity mismatch at row $($i+1)"}
 if($b.transport_return -ne $c.transport_return -or $p.control_return -ne $b.transport_return -or $p.a4_return -ne $c.transport_return){throw "B.2 transport mismatch: $($p.case_id)"}
 $bOut=Join-Path $baseRoot (SafeRelative ([string]$b.output_path));$cOut=Join-Path $candidateRoot (SafeRelative ([string]$c.output_path))
 if(-not(Test-Path -LiteralPath $bOut -PathType Leaf) -or -not(Test-Path -LiteralPath $cOut -PathType Leaf)){throw "B.2 output missing: $($p.case_id)"}
 if((HashFile $bOut) -ne $b.output_sha256 -or (HashFile $cOut) -ne $c.output_sha256 -or $b.output_sha256 -ne $c.output_sha256 -or $b.output_file_bytes -ne $c.output_file_bytes -or $p.control_sha256 -ne $p.a4_sha256){throw "B.2 byte parity mismatch: $($p.case_id)"}
}
Check 'All 48 inherited B.2 outputs are byte-identical to E4-C' ($parity.Count -eq 48) '48/48 exact parity'

$buildManifest=VerifyManifest (Join-Path $EvidenceRoot 'B3A4-SHA256SUMS.txt') $EvidenceRoot $false
$nativeManifest=VerifyManifest (Join-Path $EvidenceRoot 'B3A4-Native-SHA256SUMS.txt') $EvidenceRoot $true
Check 'Both internal manifests verify and native manifest completely closes evidence folder' ($buildManifest.Count -gt 0 -and $nativeManifest.Count -gt 0) "build=$($buildManifest.Count); native=$($nativeManifest.Count)"

if(Test-Path -LiteralPath $PackageRoot){Remove-Item -LiteralPath $PackageRoot -Recurse -Force}
$null=New-Item -ItemType Directory -Force -Path $PackageRoot,(Join-Path $PackageRoot 'evidence'),(Join-Path $PackageRoot 'archives'),(Join-Path $PackageRoot 'metadata')
foreach($item in (Get-ChildItem -LiteralPath $EvidenceRoot -Force)){Copy-Item -LiteralPath $item.FullName -Destination (Join-Path $PackageRoot 'evidence') -Recurse -Force}
$buildZip=Join-Path (Split-Path $EvidenceRoot -Parent) 'REA6.1B.3-B3-A4-Build-Evidence.zip'
$nativeZip=Join-Path (Split-Path $EvidenceRoot -Parent) 'REA6.1B.3-B3-A4-Native-Evidence.zip'
Check 'Fresh build evidence archive exists' (Test-Path -LiteralPath $buildZip -PathType Leaf) $buildZip
Check 'Fresh native evidence archive exists' (Test-Path -LiteralPath $nativeZip -PathType Leaf) $nativeZip
Copy-Item -LiteralPath $buildZip -Destination (Join-Path $PackageRoot 'archives\B3A5-Build-Evidence.zip') -Force
Copy-Item -LiteralPath $nativeZip -Destination (Join-Path $PackageRoot 'archives\B3A5-Native-Evidence.zip') -Force

$pe=$build.candidate.pe
$envelope=[ordered]@{
 schema='sharnou-rea61b3-b3-a5-exact-head-qualification/1'
 disposition='PRIMARY_QUALIFICATION_PASS_PENDING_B3_B_REVIEW'
 source=[ordered]@{engine_commit=$head;e4c_ancestor=$Base;e4c_source_blob=$E4SourceBlob;e4c_source_sha256=$E4SourceSha;a1_blob=$A1;a2_blob=$A2;a3_blob=$A3;integrated_candidate_blob=$CandidateBlob;integrated_candidate_source_sha256=$CandidateSourceSha;compiler_commit=$Compiler;compiler_stage0_blob=$Stage0;frozen_b3_corpus_sha256=$CorpusSha}
 runner=[ordered]@{os=$env:RUNNER_OS;architecture=$env:RUNNER_ARCH;name=$env:RUNNER_NAME;workflow_run_id=[string]$env:GITHUB_RUN_ID;run_attempt=[string]$env:GITHUB_RUN_ATTEMPT;job_id=$JobId;workflow_ref=$env:GITHUB_WORKFLOW_REF;workflow_sha=$env:GITHUB_WORKFLOW_SHA}
 product=[ordered]@{e4c_control=[ordered]@{sha256=$E4Dll;bytes=(Get-Item (Join-Path $EvidenceRoot 'native\Sharnou-E4C-Control.dll')).Length};integrated_lexer=[ordered]@{sha256=$CandidateDll;bytes=(Get-Item (Join-Path $EvidenceRoot 'native\Sharnou-A4-Lexer-Candidate.dll')).Length;export='Lexer';machine='AMD64';format='PE32+';imports=0;iat=0;tls=0;bound_imports=0;delay_imports=0;clr=0;runtime_function_count=$pe.runtime_function_count;unwind_sidecar_match=$true}}
 execution=[ordered]@{build_checks='38/38';compiler_regressions='93/93';primary_checks='165/165';b3_cases='97/97';b3_core=69;b3re=28;b2_calls='48/48';b2_byte_parity=$true;diagnostic_tuples=$b3Ledger.Count;response_files=$responseCount;projection_files=$actualPayloadCount}
 evidence=[ordered]@{build_manifest_entries=$buildManifest.Count;native_manifest_entries=$nativeManifest.Count;native_manifest_complete=$true;sha256_manifests_verified=$true;primary_discrepancies=0}
 checks=$script:checks.ToArray()
 check_count=$script:checks.Count
 boundary='Fresh Windows AMD64 build using the exact pinned Sharnou Compiler. Rebuilt E4-C control reproduced the accepted DLL hash. Integrated Lexer candidate was rebuilt from the immutable accepted A4 source composition. All 97 frozen B3 requests and 48 inherited B.2 calls executed against isolated native DLLs; every B.2 output was byte-identical to E4-C. B3-B independent downloaded-package review and B3-C exact-head reconciliation remain mandatory.'
}
[IO.File]::WriteAllText((Join-Path $PackageRoot 'metadata\B3A5-Qualification-Envelope.json'),($envelope|ConvertTo-Json -Depth 40),[Text.UTF8Encoding]::new($false))
$entries=@()
foreach($f in (Get-ChildItem -LiteralPath $PackageRoot -File -Recurse -Force|Sort-Object FullName)){
 $rel=$f.FullName.Substring($PackageRoot.Length).TrimStart('\','/').Replace('\','/')
 $entries += [pscustomobject]@{path=$rel;bytes=$f.Length;sha256=(HashFile $f.FullName)}
}
$manifest=[ordered]@{schema='sharnou-rea61b3-b3-a5-package-manifest/1';engine_commit=$head;compiler_commit=$Compiler;workflow_run_id=[string]$env:GITHUB_RUN_ID;entries=$entries;file_count=$entries.Count}
$manifestPath=Join-Path $PackageRoot 'B3A5-Package-Manifest.json'
[IO.File]::WriteAllText($manifestPath,($manifest|ConvertTo-Json -Depth 30),[Text.UTF8Encoding]::new($false))
Check 'A5 package manifest lists every member exactly once' ($entries.Count -gt 0 -and @($entries|ForEach-Object path|Sort-Object -Unique).Count -eq $entries.Count) "entries=$($entries.Count)"
if(Test-Path -LiteralPath $PackagePath){Remove-Item -LiteralPath $PackagePath -Force}
$null=New-Item -ItemType Directory -Force -Path (Split-Path -Parent $PackagePath)
[IO.Compression.ZipFile]::CreateFromDirectory($PackageRoot,$PackagePath,[IO.Compression.CompressionLevel]::Optimal,$false)
$packageSha=HashFile $PackagePath
$closure=[ordered]@{schema='sharnou-rea61b3-b3-a5-artifact-closure/1';disposition='PRIMARY_QUALIFICATION_PASS_PENDING_B3_B_REVIEW';engine_commit=$head;compiler_commit=$Compiler;frozen_corpus_sha256=$CorpusSha;workflow_run_id=[string]$env:GITHUB_RUN_ID;job_id=$JobId;artifact_file=[IO.Path]::GetFileName($PackagePath);artifact_bytes=(Get-Item $PackagePath).Length;artifact_sha256=$packageSha;package_manifest_sha256=(HashFile $manifestPath);package_file_count=($entries.Count+1);build_evidence_zip_sha256=(HashFile (Join-Path $PackageRoot 'archives\B3A5-Build-Evidence.zip'));native_evidence_zip_sha256=(HashFile (Join-Path $PackageRoot 'archives\B3A5-Native-Evidence.zip'));hashes_are_integrity_evidence_not_signatures=$true}
[IO.File]::WriteAllText($ClosurePath,($closure|ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))
Write-Host "B3-A5 PRIMARY QUALIFICATION PASS: B3 97/97; B.2 48/48; build 38/38; compiler 93/93; evidence_checks=$($script:checks.Count); package_sha256=$packageSha" -ForegroundColor Green
