[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][string]$PrimaryArtifactZip,
 [Parameter(Mandatory=$true)][string]$IndependentArtifactZip,
 [Parameter(Mandatory=$true)][string]$EngineSourceRoot,
 [Parameter(Mandatory=$true)][string]$FrozenCorpusRoot,
 [Parameter(Mandatory=$true)][string]$EvidenceRoot,
 [Parameter(Mandatory=$true)][string]$ReviewerWorkflowSha,
 [Parameter(Mandatory=$true)][string]$ReviewerWorkflowBlobSha,
 [Parameter(Mandatory=$true)][string]$ReviewerScriptBlobSha,
 [Parameter(Mandatory=$true)][string]$PrimaryWorkflowHeadSha,
 [Parameter(Mandatory=$true)][string]$IndependentWorkflowRunHeadSha
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
trap { Write-Host ('B3C_ERROR_STACKTRACE=' + $_.ScriptStackTrace); throw }
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$E=[ordered]@{
 PrimaryArtifactId='16519522584'
 PrimaryRunId='48777526209'
 PrimaryOuterBytes=983377
 PrimaryOuterSha='21d9a994b0dd3b97de0d698ddd77437248a9628fed5c3c7dc875b549e3a8251a'
 PrimaryInnerName='REA6.1B.3-B3-A5-Exact-Head-Package.zip'
 PrimaryInnerBytes=1802788
 PrimaryInnerSha='5f02ea0bf4d7ca248d77882be547574910cba7aca2b9e7f16c940dde82766cc9'
 PrimaryManifestSha='28352ecdc49b86267b5c77fd74cccdf5686b74313fdcaac3e0982ffaa32cac24'
 EngineSha='4b570a462543dcee3f16287219236727e4b2c5ff'
 E4BaseSha='2d96f2525d7d57cb4ba0a141af34af666472c701'
 CompilerSha='915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
 CorpusSha='78491fab6b9c1173d665ef03c4691e6d009c23638867e026299b2cb238f87bad'
 CandidateSha='e0be96eb3cdd1347b6564eb2b9582d9b3a6cbf64275948f69e493e97e97754b7'
 CandidateBytes=179712
 ControlSha='00d27b7e3f1719bafff28c3b8c8a1598595aa0aa90f4b53d5216704448598d7f'
 ControlBytes=73216
 IndependentArtifactId='16534952957'
 IndependentRunId='48807232319'
 IndependentBytes=4333097
 IndependentSha='1b8c44408299f33a4569fd6cb5fe561f457aa9391f17cc5db096c984956c8f8e'
 IndependentReviewerSha='998969aad3515ef7df32b1eb5ca7970912f74c0b'
 IndependentWorkflowBlobSha='455851518e3c44bebdb9003a202baaf773b25780'
 IndependentScriptBlobSha='e333f69aef3292cb7cd5d49a257fca9b1fb9f26e'
}
$script:checks=[Collections.Generic.List[object]]::new()
$script:b3rows=[Collections.Generic.List[object]]::new()
$script:b2rows=[Collections.Generic.List[object]]::new()
function Check([string]$checkName,[bool]$passed,[string]$detail=''){
 $script:checks.Add([pscustomobject]@{name=$checkName;passed=$passed;detail=$detail})
 if(-not $passed){throw "B3C_RECONCILIATION_FAILED:$($checkName):$detail"}
}
function HashBytes([byte[]]$bytes){
 $sha=[Security.Cryptography.SHA256]::Create()
 try{return ([BitConverter]::ToString($sha.ComputeHash($bytes))).Replace('-','').ToLowerInvariant()}
 finally{$sha.Dispose()}
}
function HashFile([string]$path){
 $stream=[IO.File]::OpenRead($path);$sha=[Security.Cryptography.SHA256]::Create()
 try{return ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-','').ToLowerInvariant()}
 finally{$sha.Dispose();$stream.Dispose()}
}
function U32([byte[]]$bytes,[int]$offset){
 if($offset-lt 0-or $offset-gt $bytes.Length-4){throw "B3C_U32_RANGE:$offset"}
 return [BitConverter]::ToUInt32($bytes,$offset)
}
function SafeRelative([string]$relative){
 if([string]::IsNullOrWhiteSpace($relative)-or $relative.StartsWith('/')-or $relative.StartsWith('\')-or $relative.Contains(':')-or $relative-match '(^|[/\\])\.\.([/\\]|$)'-or $relative.Contains([char]0)){throw "B3C_UNSAFE_PATH:$relative"}
 return $relative.Replace('\','/')
}
function ZipCountAndCrc([string]$path){
 $zip=[IO.Compression.ZipFile]::OpenRead($path)
 try{
  foreach($entry in $zip.Entries){
   $stream=$entry.Open();$sha=[Security.Cryptography.SHA256]::Create()
   try{$null=$sha.ComputeHash($stream)}finally{$sha.Dispose();$stream.Dispose()}
  }
  return @($zip.Entries).Count
 }finally{$zip.Dispose()}
}
function ExpandZip([string]$zipPath,[string]$destination,[int]$expectedEntries){
 if(Test-Path -LiteralPath $destination){Remove-Item -LiteralPath $destination -Recurse -Force}
 [IO.Directory]::CreateDirectory($destination)|Out-Null
 $zip=[IO.Compression.ZipFile]::OpenRead($zipPath)
 try{
  if(@($zip.Entries).Count-ne $expectedEntries){throw "B3C_ZIP_ENTRY_COUNT:$(@($zip.Entries).Count)/$expectedEntries"}
  $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
  foreach($entry in $zip.Entries){
   $relative=SafeRelative ([string]$entry.FullName)
   if(-not $seen.Add($relative)){throw "B3C_ZIP_DUPLICATE_PATH:$relative"}
   if((($entry.ExternalAttributes-shr 16)-band 0xf000)-eq 0xa000){throw "B3C_ZIP_SYMLINK:$relative"}
   $root=[IO.Path]::GetFullPath($destination).TrimEnd([IO.Path]::DirectorySeparatorChar)+[IO.Path]::DirectorySeparatorChar
   $target=[IO.Path]::GetFullPath((Join-Path $destination $relative.Replace('/',[IO.Path]::DirectorySeparatorChar)))
   if(-not $target.StartsWith($root,[StringComparison]::OrdinalIgnoreCase)){throw "B3C_ZIP_PATH_ESCAPE:$relative"}
   if($entry.FullName.EndsWith('/')){[IO.Directory]::CreateDirectory($target)|Out-Null;continue}
   [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($target))|Out-Null
   $entryStream=$entry.Open();$output=[IO.File]::Open($target,[IO.FileMode]::CreateNew,[IO.FileAccess]::Write,[IO.FileShare]::None)
   try{$entryStream.CopyTo($output)}finally{$output.Dispose();$entryStream.Dispose()}
  }
 }finally{$zip.Dispose()}
 return @($zip.Entries).Count
}
function VerifyPrimaryManifest([string]$root,[string]$manifestPath){
 $manifest=Get-Content -LiteralPath $manifestPath -Raw|ConvertFrom-Json -Depth 100
 if(@($manifest.entries).Count-ne 359-or $manifest.file_count-ne 359){throw "B3C_PRIMARY_MANIFEST_COUNT:$(@($manifest.entries).Count)"}
 $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 foreach($entry in $manifest.entries){
  $relative=SafeRelative ([string]$entry.path)
  if(-not $seen.Add($relative)){throw "B3C_PRIMARY_MANIFEST_DUP:$relative"}
  $target=Join-Path $root $relative.Replace('/',[IO.Path]::DirectorySeparatorChar)
  if(-not(Test-Path -LiteralPath $target -PathType Leaf)){throw "B3C_PRIMARY_MANIFEST_MISSING:$relative"}
  if((Get-Item -LiteralPath $target).Length-ne [long]$entry.bytes-or (HashFile $target)-ne [string]$entry.sha256){throw "B3C_PRIMARY_MANIFEST_HASH:$relative"}
 }
 $manifestFull=[IO.Path]::GetFullPath($manifestPath)
 $rootFull=[IO.Path]::GetFullPath($root).TrimEnd([IO.Path]::DirectorySeparatorChar)
 $actual=@(Get-ChildItem -LiteralPath $root -File -Recurse|Where-Object {$_.FullName-ne $manifestFull})
 if(@($actual).Count-ne 359){throw "B3C_PRIMARY_CLOSED_MEMBERSHIP_COUNT:$(@($actual).Count)"}
 foreach($file in $actual){
  $relative=$file.FullName.Substring($rootFull.Length+1).Replace('\','/')
  if(-not $seen.Contains($relative)){throw "B3C_PRIMARY_UNMANIFESTED_MEMBER:$relative"}
 }
 return [pscustomobject]@{entries=@($manifest.entries).Count;manifest_sha256=(HashFile $manifestPath);closed_membership=$true}
}
function VerifyIndependentManifest([string]$root,[string]$manifestPath){
 $rows=@(Get-Content -LiteralPath $manifestPath|Where-Object {-not [string]::IsNullOrWhiteSpace($_)})
 if(@($rows).Count-ne 754){throw "B3C_INDEPENDENT_MANIFEST_COUNT:$(@($rows).Count)"}
 $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 foreach($line in $rows){
  if($line-notmatch '^\s*([0-9a-fA-F]{64})\s+(\d+)\s+(.+?)\s*$'){throw "B3C_INDEPENDENT_MANIFEST_ROW:$line"}
  $expectedSha=$Matches[1].ToLowerInvariant();$expectedBytes=[long]$Matches[2];$relative=SafeRelative $Matches[3]
  if(-not $seen.Add($relative)){throw "B3C_INDEPENDENT_MANIFEST_DUP:$relative"}
  $target=Join-Path $root $relative.Replace('/',[IO.Path]::DirectorySeparatorChar)
  if(-not(Test-Path -LiteralPath $target -PathType Leaf)){throw "B3C_INDEPENDENT_MANIFEST_MISSING:$relative"}
  if((Get-Item -LiteralPath $target).Length-ne $expectedBytes-or (HashFile $target)-ne $expectedSha){throw "B3C_INDEPENDENT_MANIFEST_HASH:$relative"}
 }
 $manifestFull=[IO.Path]::GetFullPath($manifestPath)
 $reportFull=[IO.Path]::GetFullPath((Join-Path $root 'B3B-Independent-Review-Report.json'))
 $rootFull=[IO.Path]::GetFullPath($root).TrimEnd([IO.Path]::DirectorySeparatorChar)
 $actual=@(Get-ChildItem -LiteralPath $root -File -Recurse|Where-Object {$_.FullName-ne $manifestFull-and $_.FullName-ne $reportFull})
 if(@($actual).Count-ne 754){throw "B3C_INDEPENDENT_CLOSED_MEMBERSHIP_COUNT:$(@($actual).Count)"}
 foreach($file in $actual){
  $relative=$file.FullName.Substring($rootFull.Length+1).Replace('\','/')
  if(-not $seen.Contains($relative)){throw "B3C_INDEPENDENT_UNMANIFESTED_MEMBER:$relative"}
 }
 return [pscustomobject]@{entries=@($rows).Count;closed_membership=$true}
}
function AssertEqual([object]$left,[object]$right,[string]$label){
 if([string]$left -cne [string]$right){throw "B3C_VALUE_MISMATCH:$($label):left=$left;right=$right"}
}
function AssertPe([object]$audit,[string]$role,[string]$expectedSha,[int]$expectedBytes,[int]$expectedFunctions){
 AssertEqual $audit.sha256 $expectedSha "$role.sha256"
 AssertEqual $audit.bytes $expectedBytes "$role.bytes"
 AssertEqual $audit.machine 34404 "$role.machine"
 AssertEqual $audit.pe32plus $true "$role.pe32plus"
 AssertEqual (@($audit.exports).Count) 1 "$role.exports.count"
 AssertEqual $audit.exports[0] 'Lexer' "$role.exports.name"
 foreach($field in @('imports','iat','tls','bound_imports','delay_imports','clr')){AssertEqual $audit.$field 0 "$role.$field"}
 AssertEqual $audit.zero_idata 512 "$role.zero_idata"
 AssertEqual $audit.runtime_functions $expectedFunctions "$role.runtime_functions"
 AssertEqual (@($audit.unwind_records).Count) $expectedFunctions "$role.unwind_records.count"
 $previous=[uint32]0
 foreach($record in $audit.unwind_records){
  if($record.version-ne 1-or $record.flags-ne 0-or $record.begin-ge $record.end-or $record.begin-lt $previous){throw "B3C_UNWIND_RECORD:$($role):$($record.index)"}
  $previous=[uint32]$record.end
 }
}
$engineHead=(& git -C $EngineSourceRoot rev-parse HEAD).Trim()
if($LASTEXITCODE-ne 0){throw 'B3C_ENGINE_GIT_HEAD'}
Check 'Exact Engine source checkout' ($engineHead-eq $E.EngineSha) $engineHead
$e4Ancestor=(& git -C $EngineSourceRoot merge-base $E.E4BaseSha HEAD).Trim()
if($LASTEXITCODE-ne 0){throw 'B3C_ENGINE_GIT_ANCESTRY'}
Check 'Engine source descends from accepted E4-C base' ($e4Ancestor-eq $E.E4BaseSha) $e4Ancestor
Check 'Primary qualification workflow completed on exact Engine head' ($PrimaryWorkflowHeadSha-eq $E.EngineSha) $PrimaryWorkflowHeadSha
Check 'Independent B3-B workflow completed on its pinned reviewer commit' ($IndependentWorkflowRunHeadSha-eq $E.IndependentReviewerSha) $IndependentWorkflowRunHeadSha
Check 'B3-C reviewer workflow provenance is separate and exact' ($ReviewerWorkflowSha-match '^[0-9a-f]{40}$'-and $ReviewerWorkflowBlobSha-match '^[0-9a-f]{40}$'-and $ReviewerScriptBlobSha-match '^[0-9a-f]{40}$') "reviewer=$ReviewerWorkflowSha"

Check 'Primary artifact exact byte count and SHA-256' ((Get-Item -LiteralPath $PrimaryArtifactZip).Length-eq $E.PrimaryOuterBytes-and (HashFile $PrimaryArtifactZip)-eq $E.PrimaryOuterSha) "bytes=$((Get-Item -LiteralPath $PrimaryArtifactZip).Length)"
Check 'Independent artifact exact byte count and SHA-256' ((Get-Item -LiteralPath $IndependentArtifactZip).Length-eq $E.IndependentBytes-and (HashFile $IndependentArtifactZip)-eq $E.IndependentSha) "bytes=$((Get-Item -LiteralPath $IndependentArtifactZip).Length)"
$primaryOuterCount=ZipCountAndCrc $PrimaryArtifactZip
$independentOuterCount=ZipCountAndCrc $IndependentArtifactZip
Check 'Primary and independent outer ZIPs pass CRC and expected entry counts' ($primaryOuterCount-eq 2-and $independentOuterCount-eq 756) "primary=$primaryOuterCount independent=$independentOuterCount"

$work=Join-Path $EvidenceRoot 'work'
$primaryOuter=Join-Path $work 'primary-outer';$primaryInner=Join-Path $work 'primary-inner';$independentRoot=Join-Path $work 'independent'
ExpandZip $PrimaryArtifactZip $primaryOuter 2|Out-Null
$closurePath=Join-Path $primaryOuter 'B3A5-Artifact-Closure.json'
$primaryInnerZip=Join-Path $primaryOuter $E.PrimaryInnerName
if(-not(Test-Path -LiteralPath $closurePath -PathType Leaf)-or -not(Test-Path -LiteralPath $primaryInnerZip -PathType Leaf)){throw 'B3C_PRIMARY_OUTER_MEMBERS'}
$closure=Get-Content -LiteralPath $closurePath -Raw|ConvertFrom-Json -Depth 80
Check 'Primary artifact closure identity and immutable nested package digest' ($closure.engine_commit-eq $E.EngineSha-and $closure.compiler_commit-eq $E.CompilerSha-and $closure.frozen_corpus_sha256-eq $E.CorpusSha-and [string]$closure.workflow_run_id-eq $E.PrimaryRunId-and $closure.artifact_bytes-eq $E.PrimaryInnerBytes-and $closure.artifact_sha256-eq $E.PrimaryInnerSha-and $closure.package_manifest_sha256-eq $E.PrimaryManifestSha) ''
Check 'Nested B3-A5 package exact bytes and SHA-256' ((Get-Item -LiteralPath $primaryInnerZip).Length-eq $E.PrimaryInnerBytes-and (HashFile $primaryInnerZip)-eq $E.PrimaryInnerSha) ''
$primaryInnerEntries=ZipCountAndCrc $primaryInnerZip
Check 'Nested primary package ZIP CRC and entry count' ($primaryInnerEntries-eq 360) "$primaryInnerEntries"
ExpandZip $primaryInnerZip $primaryInner 360|Out-Null
$primaryManifest=Join-Path $primaryInner 'B3A5-Package-Manifest.json'
Check 'Primary manifest exact pinned digest' ((HashFile $primaryManifest)-eq $E.PrimaryManifestSha) (HashFile $primaryManifest)
$primaryManifestResult=VerifyPrimaryManifest $primaryInner $primaryManifest
Check 'Primary package manifest verifies 359 files and closed membership' ($primaryManifestResult.entries-eq 359-and $primaryManifestResult.closed_membership) "$($primaryManifestResult.entries)"
$primaryBuildZip=Join-Path $primaryInner 'archives/B3A5-Build-Evidence.zip'
$primaryNativeZip=Join-Path $primaryInner 'archives/B3A5-Native-Evidence.zip'
Check 'Primary nested build/native archives match closure hashes' ((HashFile $primaryBuildZip)-eq $closure.build_evidence_zip_sha256-and (HashFile $primaryNativeZip)-eq $closure.native_evidence_zip_sha256) ''
Check 'Primary nested build/native archives pass CRC and entry counts' ((ZipCountAndCrc $primaryBuildZip)-eq 29-and (ZipCountAndCrc $primaryNativeZip)-eq 356) ''

ExpandZip $IndependentArtifactZip $independentRoot 756|Out-Null
$independentManifest=Join-Path $independentRoot 'B3B-Independent-Review-SHA256SUMS.txt'
$independentReportPath=Join-Path $independentRoot 'B3B-Independent-Review-Report.json'
$independentManifestResult=VerifyIndependentManifest $independentRoot $independentManifest
$independentReport=Get-Content -LiteralPath $independentReportPath -Raw|ConvertFrom-Json -Depth 100
Check 'Independent B3-B report schema and disposition' ($independentReport.schema-eq 'sharnou-rea61b3-b3-b-independent-downloaded-package-review/1'-and $independentReport.disposition-eq 'PASS_INDEPENDENT_B3_B_REVIEW_PENDING_B3_C_EXACT_HEAD_RECONCILIATION') ''
Check 'Independent report binds immutable B3-A5 artifact and exact Engine/compiler/corpus' ($independentReport.artifact.artifact_id-eq $E.PrimaryArtifactId-and $independentReport.artifact.primary_run_id-eq $E.PrimaryRunId-and $independentReport.artifact.outer_sha256-eq $E.PrimaryOuterSha-and $independentReport.artifact.inner_sha256-eq $E.PrimaryInnerSha-and $independentReport.artifact.manifest_entries-eq 359-and $independentReport.source.engine_source_sha-eq $E.EngineSha-and $independentReport.source.e4c_ancestor-eq $E.E4BaseSha-and $independentReport.source.compiler_pin-eq $E.CompilerSha-and $independentReport.source.corpus_sha256-eq $E.CorpusSha) ''
Check 'Independent reviewer commit, workflow/script blobs and run match fixed B3-B gate' ($independentReport.reviewer.workflow_commit_sha-eq $E.IndependentReviewerSha-and $independentReport.reviewer.workflow_blob_sha-eq $E.IndependentWorkflowBlobSha-and $independentReport.reviewer.script_blob_sha-eq $E.IndependentScriptBlobSha-and $independentReport.reviewer.run_id-eq $E.IndependentRunId-and $independentReport.reviewer.os-eq 'Windows'-and $independentReport.reviewer.process_architecture-eq 'X64'-and -not $independentReport.reviewer.primary_test_driver_imported-and -not $independentReport.reviewer.primary_in_memory_dll_used) ''
Check 'Independent report records full 97 + 48 populations, 168 checks and zero failures/discrepancies' ($independentReport.replay.b3_cases-eq 97-and $independentReport.replay.b3_core-eq 69-and $independentReport.replay.b3re-eq 28-and $independentReport.replay.b2_calls-eq 48-and $independentReport.replay.b2_byte_parity-eq 0-and $independentReport.replay.checks-eq 168-and $independentReport.replay.failed_checks-eq 0-and $independentReport.replay.discrepancies-eq 0) ''

$primaryLedgerPath=Join-Path $primaryInner 'evidence/b3-native/B3A4-97-Case-Ledger.json'
$primaryB2Path=Join-Path $primaryInner 'evidence/B3A4-B2-48-Case-Parity.json'
$primaryMatrixPath=Join-Path $primaryInner 'evidence/b2-matrix/prepared-48-call-matrix.json'
$independentB3Path=Join-Path $independentRoot 'B3B-97-Independent-Replay-Ledger.json'
$independentB2Path=Join-Path $independentRoot 'B3B-48-B2-Parity-Ledger.json'
$candidateAuditPath=Join-Path $independentRoot 'B3B-Candidate-PE-Audit.json'
$controlAuditPath=Join-Path $independentRoot 'B3B-Control-PE-Audit.json'
$primaryLedger=@(Get-Content -LiteralPath $primaryLedgerPath -Raw|ConvertFrom-Json -Depth 100)
$primaryB2=@(Get-Content -LiteralPath $primaryB2Path -Raw|ConvertFrom-Json -Depth 100)
$matrix=@(Get-Content -LiteralPath $primaryMatrixPath -Raw|ConvertFrom-Json -Depth 100)
$independentB3=@(Get-Content -LiteralPath $independentB3Path -Raw|ConvertFrom-Json -Depth 100)
$independentB2=@(Get-Content -LiteralPath $independentB2Path -Raw|ConvertFrom-Json -Depth 100)
$candidateAudit=Get-Content -LiteralPath $candidateAuditPath -Raw|ConvertFrom-Json -Depth 100
$controlAudit=Get-Content -LiteralPath $controlAuditPath -Raw|ConvertFrom-Json -Depth 100
Check 'Primary/independent B3 ledgers and B2 matrices have exact expected row counts' (@($primaryLedger).Count-eq 97-and @($independentB3).Count-eq 97-and @($primaryB2).Count-eq 48-and @($independentB2).Count-eq 48-and @($matrix).Count-eq 48) ''
Check 'Independent candidate/control PE and unwind evidence match pinned DLL images' ($candidateAudit.sha256-eq $E.CandidateSha-and $controlAudit.sha256-eq $E.ControlSha-and @($candidateAudit.unwind_records).Count-eq 35-and @($controlAudit.unwind_records).Count-eq 13) ''
AssertPe $candidateAudit 'candidate' $E.CandidateSha $E.CandidateBytes 35
AssertPe $controlAudit 'control' $E.ControlSha $E.ControlBytes 13
Check 'Candidate PE boundary has one Lexer export, zero imports and 35 unwind records' (@($candidateAudit.exports).Count-eq 1-and $candidateAudit.exports[0]-eq 'Lexer'-and $candidateAudit.imports-eq 0-and $candidateAudit.iat-eq 0-and $candidateAudit.tls-eq 0-and $candidateAudit.bound_imports-eq 0-and $candidateAudit.delay_imports-eq 0-and $candidateAudit.clr-eq 0-and $candidateAudit.runtime_functions-eq 35) ''
Check 'E4-C control PE boundary has one Lexer export, zero imports and 13 unwind records' (@($controlAudit.exports).Count-eq 1-and $controlAudit.exports[0]-eq 'Lexer'-and $controlAudit.imports-eq 0-and $controlAudit.iat-eq 0-and $controlAudit.tls-eq 0-and $controlAudit.bound_imports-eq 0-and $controlAudit.delay_imports-eq 0-and $controlAudit.clr-eq 0-and $controlAudit.runtime_functions-eq 13) ''

$primaryIds=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
$independentIds=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
for($i=0;$i-lt 97;$i++){
 $p=$primaryLedger[$i];$r=$independentB3[$i]
 if(-not $primaryIds.Add([string]$p.case_id)-or -not $independentIds.Add([string]$r.case_id)){throw "B3C_DUPLICATE_CASE:$i"}
 $fields=@(
  @('index',$p.index,$r.index),@('case_id',$p.case_id,$r.case_id),
  @('population',$p.population,$r.population),@('request_bytes',$p.request_bytes,$r.request_bytes),
  @('request_sha256',$p.request_sha256,$r.request_sha256),@('actual_response_bytes',$p.actual_response_bytes,$r.response_bytes),
  @('actual_response_sha256',$p.actual_response_sha256,$r.response_sha256),
  @('native_return',$p.native_return,$r.transport_return),@('result_code',$p.result_code,$r.result_code),
  @('payload_bytes',$p.payload_bytes,$r.payload_bytes),@('payload_sha256',$p.payload_sha256,$r.payload_sha256)
 )
 foreach($pair in $fields){AssertEqual $pair[1] $pair[2] "B3.$i.$($pair[0])"}
 if($p.expected_response_bytes-ne $p.actual_response_bytes-or -not $p.response_exact-or $p.disposition-ne 'PASS'){throw "B3C_PRIMARY_ROW_NOT_PASS:$($p.case_id)"}
 if(-not $r.source_immutable-or -not $r.tail_untouched-or -not $r.guards_preserved-or $r.disposition-notin @('PASS','PASS_NO_WRITE')){throw "B3C_INDEPENDENT_ROW_NOT_PASS:$($r.case_id)"}
 if($null-eq $p.diagnostic){
  if($r.response_bytes-eq 0){
   if($null-ne $r.diagnostic_offset-or $null-ne $r.diagnostic_length-or $null-ne $r.diagnostic_line-or $null-ne $r.diagnostic_column){throw "B3C_ZERO_WRITE_DIAGNOSTIC:$($p.case_id)"}
  }elseif($r.diagnostic_offset-ne 0-or $r.diagnostic_length-ne 0-or $r.diagnostic_line-ne 0-or $r.diagnostic_column-ne 0){throw "B3C_UNEXPECTED_DIAGNOSTIC:$($p.case_id)"}
 }else{
  AssertEqual $p.diagnostic.offset $r.diagnostic_offset "B3.$i.diagnostic.offset"
  AssertEqual $p.diagnostic.length $r.diagnostic_length "B3.$i.diagnostic.length"
  AssertEqual $p.diagnostic.line $r.diagnostic_line "B3.$i.diagnostic.line"
  AssertEqual $p.diagnostic.column $r.diagnostic_column "B3.$i.diagnostic.column"
 }
 $script:b3rows.Add([pscustomobject]@{index=$i+1;case_id=$p.case_id;population=$p.population;request_sha256=$p.request_sha256;primary_response_sha256=$p.actual_response_sha256;independent_response_sha256=$r.response_sha256;transport_return=$r.transport_return;result_code=$r.result_code;payload_sha256=$r.payload_sha256;disposition='MATCH'})
}
Check 'All 97 primary and independent B3 case rows reconcile one-to-one in corpus order' (@($script:b3rows).Count-eq 97-and $primaryIds.Count-eq 97-and $independentIds.Count-eq 97) ''

# The 48-call matrix intentionally repeats some corpus inputs across distinct mode/lane records; order and mode are reconciled below.
for($i=0;$i-lt 48;$i++){
 $p=$primaryB2[$i];$r=$independentB2[$i];$m=$matrix[$i]
 if($p.index-ne $i+1-or $r.index-ne $i+1-or $p.case_id-ne $r.case_id-or $p.case_id-ne $m.case_id-or $p.mode-ne $r.mode-or $p.mode-ne $m.mode){throw "B3C_B2_ORDER:$i"}
 AssertEqual $p.input_sha256 $r.input_sha256 "B2.$i.input_sha256"
 AssertEqual $p.input_sha256 $m.input_sha256 "B2.$i.matrix_input_sha256"
 AssertEqual $p.input_bytes $r.input_bytes "B2.$i.input_bytes"
 AssertEqual $p.input_bytes $m.input_bytes "B2.$i.matrix_input_bytes"
 AssertEqual $p.a4_return $r.candidate_return "B2.$i.candidate_return"
 AssertEqual $p.control_return $r.control_return "B2.$i.control_return"
 $expectedCandidateHash=if($p.a4_bytes-eq 0){''}else{[string]$p.a4_sha256}
 $expectedControlHash=if($p.control_bytes-eq 0){''}else{[string]$p.control_sha256}
 AssertEqual $expectedCandidateHash $r.candidate_output_sha256 "B2.$i.candidate_output_sha256"
 AssertEqual $expectedControlHash $r.control_output_sha256 "B2.$i.control_output_sha256"
 AssertEqual $p.byte_identical $r.byte_identical "B2.$i.byte_identical"
 if(-not $p.byte_identical-or -not $r.byte_identical-or -not $r.input_immutable-or -not $r.guards_preserved){throw "B3C_B2_GUARD_OR_PARITY:$($p.case_id)"}
 $expectedAllocatedOutputBytes=if([bool]$m.null_output){0}else{[int]$m.capacity}
 AssertEqual $p.a4_bytes $expectedAllocatedOutputBytes "B2.$i.candidate_output_capacity_bytes"
 AssertEqual $p.control_bytes $expectedAllocatedOutputBytes "B2.$i.control_output_capacity_bytes"
 if([bool]$m.null_output -and $m.expected_written_length-ne 0){throw "B3C_NULL_OUTPUT_EXPECTED_WRITE:$($p.case_id)"}
 if($null-eq $m.expected_header_fields){
  if($m.expected_written_length-ne 0){throw "B3C_NO_HEADER_EXPECTED_WRITE:$($p.case_id)"}
 }else{
  $expectedWrittenLength=36+(24*[int]$m.expected_token_count)
  AssertEqual $m.expected_written_length $expectedWrittenLength "B2.$i.expected_written_length"
  if($m.expected_written_length-lt 36-or $m.expected_written_length-gt $m.capacity){throw "B3C_OUTPUT_LENGTH_PROFILE:$($p.case_id)"}
 }
 AssertEqual $r.capacity $m.capacity "B2.$i.capacity"
 AssertEqual $r.expected_return $m.expected_return "B2.$i.expected_return"
 AssertEqual $p.a4_return $m.expected_return "B2.$i.matrix_candidate_return"
 AssertEqual $p.control_return $m.expected_return "B2.$i.matrix_control_return"
 if(@($r.header_fields).Count-ne 0){
  if(($r.header_fields-join '|')-ne ($m.expected_header_fields-join '|')){throw "B3C_B2_HEADER_FIELDS:$($p.case_id)"}
  AssertEqual $r.token_count $m.expected_token_count "B2.$i.token_count"
  if($r.token_count-gt 0){AssertEqual $r.token_sha256 $m.expected_token_sha256 "B2.$i.token_sha256"}
 }
 $script:b2rows.Add([pscustomobject]@{index=$i+1;case_id=$p.case_id;mode=$p.mode;input_sha256=$p.input_sha256;primary_candidate_output_sha256=$p.a4_sha256;independent_candidate_output_sha256=$r.candidate_output_sha256;primary_control_output_sha256=$p.control_sha256;independent_control_output_sha256=$r.control_output_sha256;candidate_return=$r.candidate_return;control_return=$r.control_return;byte_identical=$true;disposition='MATCH'})
}
Check 'All 48 primary/independent B2 calls reconcile input, mode, return, full output hashes and guards' (@($script:b2rows).Count-eq 48) ''
Check 'B3-A5 and B3-B preserve identical Engine, E4-C, Compiler and B3-0 corpus pins' ($closure.engine_commit-eq $independentReport.source.engine_source_sha-and $closure.engine_commit-eq $independentReport.source.engine_source_sha-and $closure.compiler_commit-eq $independentReport.source.compiler_pin-and $closure.frozen_corpus_sha256-eq $independentReport.source.corpus_sha256) ''

$corpusFile=Join-Path $FrozenCorpusRoot 'tests/rea6-1b2/b3/REA6.1B.3-B3-0-Canonical-Exact-Byte-Corpus.json'
$corpusBytes=[IO.File]::ReadAllBytes($corpusFile)
Check 'Frozen corpus checkout exact SHA-256' ((HashBytes $corpusBytes)-eq $E.CorpusSha) (HashBytes $corpusBytes)
$corpus=Get-Content -LiteralPath $corpusFile -Raw|ConvertFrom-Json -Depth 100
$core=@($corpus.cases|Where-Object {$_.population-eq 'B3O_CORE'})
$b3re=@($corpus.cases|Where-Object {$_.population-eq 'B3RE_CANDIDATE'})
Check 'Frozen B3-0 corpus is 97 ACCEPT cases with 69 core and 28 B3RE' ($corpus.disposition-eq 'ACCEPT'-and @($corpus.cases).Count-eq 97-and @($core).Count-eq 69-and @($b3re).Count-eq 28) ''
for($i=0;$i-lt 97;$i++){AssertEqual $corpus.cases[$i].case_id $primaryLedger[$i].case_id "CORPUS_ORDER.$i"}

[IO.Directory]::CreateDirectory($EvidenceRoot)|Out-Null
$sourceDir=Join-Path $EvidenceRoot 'input-artifacts';[IO.Directory]::CreateDirectory($sourceDir)|Out-Null
[IO.File]::Copy($PrimaryArtifactZip,(Join-Path $sourceDir 'B3-A5-Primary-Artifact-16519522584.zip'),$true)
[IO.File]::Copy($IndependentArtifactZip,(Join-Path $sourceDir 'B3-B-Independent-Artifact-16534952957.zip'),$true)
$report=[ordered]@{
 schema='sharnou-rea61b3-b3-c-exact-head-aggregate-reconciliation/1'
 disposition='ACCEPT'
 b3_aggregate_accepted=$true
 source=[ordered]@{engine_source_sha=$E.EngineSha;e4c_ancestor=$E.E4BaseSha;compiler_sha=$E.CompilerSha;frozen_corpus_sha256=$E.CorpusSha}
 primary=[ordered]@{artifact_id=$E.PrimaryArtifactId;workflow_run_id=$E.PrimaryRunId;workflow_commit_sha=$PrimaryWorkflowHeadSha;outer_bytes=$E.PrimaryOuterBytes;outer_sha256=$E.PrimaryOuterSha;inner_bytes=$E.PrimaryInnerBytes;inner_sha256=$E.PrimaryInnerSha;manifest_entries=359;primary_native_cases=97;primary_b2_cases=48}
 independent=[ordered]@{artifact_id=$E.IndependentArtifactId;workflow_run_id=$E.IndependentRunId;artifact_bytes=$E.IndependentBytes;artifact_sha256=$E.IndependentSha;reviewer_workflow_commit_sha=$independentReport.reviewer.workflow_commit_sha;reviewer_workflow_blob_sha=$independentReport.reviewer.workflow_blob_sha;reviewer_script_blob_sha=$independentReport.reviewer.script_blob_sha;manifest_entries=754;independent_native_cases=97;independent_b2_cases=48;checks=$independentReport.replay.checks;failed_checks=$independentReport.replay.failed_checks;discrepancies=$independentReport.replay.discrepancies}
 reviewer=[ordered]@{workflow_commit_sha=$ReviewerWorkflowSha;workflow_blob_sha=$ReviewerWorkflowBlobSha;script_blob_sha=$ReviewerScriptBlobSha;run_id=$env:GITHUB_RUN_ID;job=$env:GITHUB_JOB;os=$env:RUNNER_OS;process_architecture=[Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString()}
 reconciliation=[ordered]@{b3_case_rows=@($script:b3rows).Count;b3_case_discrepancies=0;b2_case_rows=@($script:b2rows).Count;b2_case_discrepancies=0;candidate_dll_sha256=$E.CandidateSha;candidate_runtime_functions=35;control_dll_sha256=$E.ControlSha;control_runtime_functions=13;candidate_imports=0;candidate_iat=0;candidate_tls=0;candidate_bound_imports=0;candidate_delay_imports=0;candidate_clr=0;control_imports=0;control_iat=0;control_tls=0;control_bound_imports=0;control_delay_imports=0;control_clr=0;manifest_entries_primary=359;manifest_entries_independent=754;checks=@($script:checks).Count;failed_checks=0;discrepancies=0}
 non_authorizations=@('B3-C does not authorize B.4.','B.4 requires its own qualification and separate explicit authorization.','No production source/DLL replacement, merge, release or default-branch promotion was performed.')
 hashes_are_integrity_evidence_not_signatures=$true
}
$reportPath=Join-Path $EvidenceRoot 'B3C-Final-Reconciliation-Report.json'
[IO.File]::WriteAllText($reportPath,($report|ConvertTo-Json -Depth 100),[Text.UTF8Encoding]::new($false))
$script:b3rows|ConvertTo-Json -Depth 40|Set-Content (Join-Path $EvidenceRoot 'B3C-97-Case-Reconciliation.json') -Encoding UTF8
$script:b2rows|ConvertTo-Json -Depth 40|Set-Content (Join-Path $EvidenceRoot 'B3C-48-B2-Reconciliation.json') -Encoding UTF8
$script:checks|ConvertTo-Json -Depth 40|Set-Content (Join-Path $EvidenceRoot 'B3C-Checks.json') -Encoding UTF8
$inputClosure=[ordered]@{
 primary=[ordered]@{artifact_id=$E.PrimaryArtifactId;bytes=$E.PrimaryOuterBytes;sha256=$E.PrimaryOuterSha;inner_bytes=$E.PrimaryInnerBytes;inner_sha256=$E.PrimaryInnerSha;manifest_sha256=$E.PrimaryManifestSha}
 independent=[ordered]@{artifact_id=$E.IndependentArtifactId;bytes=$E.IndependentBytes;sha256=$E.IndependentSha;manifest_entries=754}
 engine_source_sha=$E.EngineSha;compiler_sha=$E.CompilerSha;corpus_sha256=$E.CorpusSha
}
[IO.File]::WriteAllText((Join-Path $EvidenceRoot 'B3C-Input-Artifact-Closure.json'),($inputClosure|ConvertTo-Json -Depth 30),[Text.UTF8Encoding]::new($false))
$sum=[Collections.Generic.List[string]]::new()
Get-ChildItem -LiteralPath $EvidenceRoot -File -Recurse|Where-Object {$_.Name-ne 'B3C-SHA256SUMS.txt'}|Sort-Object FullName|ForEach-Object{
 $relative=$_.FullName.Substring([IO.Path]::GetFullPath($EvidenceRoot).TrimEnd([IO.Path]::DirectorySeparatorChar).Length+1).Replace('\','/')
 $sum.Add((HashFile $_.FullName)+[char]9+[string]$_.Length+[char]9+$relative)
}
[IO.File]::WriteAllLines((Join-Path $EvidenceRoot 'B3C-SHA256SUMS.txt'),$sum,[Text.UTF8Encoding]::new($false))
Write-Host "B3-C ACCEPT: 97/97 B3 rows, 48/48 B2 rows, 0 discrepancies, b3_aggregate_accepted=true."
