param(
 [ValidateSet('Preflight','Replay','Inspect')][string]$Phase,
 [Parameter(Mandatory=$true)][string]$EngineRoot,
 [Parameter(Mandatory=$true)][string]$CompilerRoot,
 [Parameter(Mandatory=$true)][string]$EvidenceRoot,
 [string]$Phase1Zip,
 [string]$ReviewZip
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$EngineRoot=[IO.Path]::GetFullPath($EngineRoot)
$CompilerRoot=[IO.Path]::GetFullPath($CompilerRoot)
$EvidenceRoot=[IO.Path]::GetFullPath($EvidenceRoot)
$script:head=[string]$env:GITHUB_SHA
$script:bRun=48216485518L
$script:bHead='4ea09cc73bf0f5efb86a3b89558208ad82dce520'
$script:bArtifact=16242892693L
$script:bOuter='d68fd9944314a0c6128727f15b28831c5d888aa3f387868e8cf89760332e55bf'
$script:bOuterBytes=355683
$script:bInner='61e957f57e07b468aa23a22fb6f42d1d4934d77552119ad245c554e7acfb1db8'
$script:bInnerBytes=777897
$script:bInspectArtifact=16243586202L
$script:bInspectOuter='f7eaf7ce31acfc680069d649fa7f56cb408e8208eca97ce16673dff0a404e4ee'
$script:bInspectBytes=894
$script:bInspectReport='199136bd4fb74a7ce245de1e619a53b13bc9a427453b54e237446d57a2758e38'
$script:dllSha='6ca8d9195c5d8c562a9bc42a06c02ab70fb133cb5431b270d2f854009104cc34'
$script:dllBytes=73216
$script:export='SharnouRea61B2LexerResponseV1'
$script:compiler='915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
$script:allocations=[Collections.Generic.List[object]]::new()
$script:ledger=[Collections.Generic.List[object]]::new()
$script:progress=[Collections.Generic.List[string]]::new()
$script:checks=[Collections.Generic.List[object]]::new()
$script:suites=[Collections.Generic.List[object]]::new()
$script:module=[IntPtr]::Zero
$script:delegate=$null
$script:utf8=[Text.UTF8Encoding]::new($false)

function HashBytes([byte[]]$Bytes){
 $s=[Security.Cryptography.SHA256]::Create()
 try{return ([BitConverter]::ToString($s.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant()}finally{$s.Dispose()}
}
function HashFile([string]$Path){return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
function EqualBytes([byte[]]$A,[byte[]]$B){if($null-eq $A -or $null-eq $B){return ($null-eq $A -and $null-eq $B)};if($A.Length-ne $B.Length){return $false};for($i=0;$i-lt $A.Length;$i++){if($A[$i]-ne $B[$i]){return $false}};return $true}
function ReadBytes([string]$Path){return ,([IO.File]::ReadAllBytes($Path))}
function WriteBytes([string]$Path,[byte[]]$Bytes){
 $d=Split-Path -Parent $Path;if($d){New-Item -ItemType Directory -Path $d -Force|Out-Null}
 [IO.File]::WriteAllBytes($Path,$Bytes)
}
function ReadJson([string]$Path){return (Get-Content -LiteralPath $Path -Raw|ConvertFrom-Json)}
function WriteJson([string]$Path,$Object){
 $d=Split-Path -Parent $Path;if($d){New-Item -ItemType Directory -Path $d -Force|Out-Null}
 [IO.File]::WriteAllText($Path,($Object|ConvertTo-Json -Depth 50),$script:utf8)
}
function FromHex([string]$Hex){
 if(($Hex.Length%2)-ne 0 -or $Hex -notmatch '^[0-9a-fA-F]*$'){throw 'Invalid source hex.'}
 [byte[]]$b=[byte[]]::new($Hex.Length/2)
 for($i=0;$i -lt $b.Length;$i++){$b[$i]=[Convert]::ToByte($Hex.Substring($i*2,2),16)}
 return ,$b
}
function ReadU16([byte[]]$B,[int]$O){if($O-lt 0 -or $O+2-gt $B.Length){throw 'U16 outside image.'};return [BitConverter]::ToUInt16($B,$O)}
function ReadU32([byte[]]$B,[int]$O){if($O-lt 0 -or $O+4-gt $B.Length){throw 'U32 outside image.'};return [BitConverter]::ToUInt32($B,$O)}
function ReadU64([byte[]]$B,[int]$O){if($O-lt 0 -or $O+8-gt $B.Length){throw 'U64 outside image.'};return [BitConverter]::ToUInt64($B,$O)}
function U32Bytes([uint32[]]$Fields){
 [byte[]]$b=[byte[]]::new($Fields.Length*4)
 for($i=0;$i -lt $Fields.Length;$i++){[Array]::Copy([BitConverter]::GetBytes($Fields[$i]),0,$b,$i*4,4)}
 return ,$b
}
function MakeHeader([uint32[]]$Fields){if($Fields.Length-ne 9){throw 'SHL1 header must have nine u32 fields.'};return ,(U32Bytes $Fields)}
function MakeToken([int]$Kind,[int]$Offset,[int]$Length,[int]$Line,[int]$Column){
 return ,(U32Bytes ([uint32[]]@($Kind,0,$Offset,$Length,$Line,$Column)))
}
function MakeSuccess([object[]]$Tokens){
 $m=[IO.MemoryStream]::new()
 try{
  foreach($t in $Tokens){[byte[]]$r=MakeToken $t.kind $t.offset $t.length $t.line $t.column;$m.Write($r,0,$r.Length)}
  [byte[]]$records=$m.ToArray();[uint32[]]$h=@(827082835,36,0,$Tokens.Count,0,0,0,0,0)
  [byte[]]$head=MakeHeader $h;[byte[]]$all=[byte[]]::new(36+$records.Length)
  [Array]::Copy($head,0,$all,0,36);if($records.Length){[Array]::Copy($records,0,$all,36,$records.Length)}
  return [pscustomobject]@{bytes=$all;header=$h;records=$records;token_count=$Tokens.Count;token_sha256=(HashBytes $records);status=0}
 }finally{$m.Dispose()}
}
function MakeStatus([int]$Status,[int]$Kind=0,[int]$Offset=0,[int]$Length=0,[int]$Line=0,[int]$Column=0){
 [uint32[]]$h=@(827082835,36,$Status,0,$Kind,$Offset,$Length,$Line,$Column)
 [byte[]]$b=MakeHeader $h
 return [pscustomobject]@{bytes=$b;header=$h;records=[byte[]]::new(0);token_count=0;token_sha256=(HashBytes ([byte[]]::new(0)));status=$Status}
}
function ReadZip([byte[]]$Bytes){
 $m=[IO.MemoryStream]::new([byte[]]$Bytes);$z=$null
 try{
  $z=[IO.Compression.ZipArchive]::new($m,[IO.Compression.ZipArchiveMode]::Read,$false)
  $map=@{}
  foreach($e in $z.Entries){
   if(-not $e.FullName){continue}
   $n=$e.FullName.Replace('\','/')
   if($n.StartsWith('/') -or $n-match '^[A-Za-z]:' -or @($n.Split('/')|Where-Object{$_-eq '..'}).Count){throw "Unsafe ZIP path: $n"}
   if($map.ContainsKey($n)){throw "Duplicate ZIP path: $n"}
   $s=$e.Open();$o=[IO.MemoryStream]::new()
   try{$s.CopyTo($o);[byte[]]$d=$o.ToArray()}finally{$s.Dispose();$o.Dispose()}
   if($d.Length-ne $e.Length){throw "ZIP length mismatch: $n"}
   $map[$n]=$d
  }
  return $map
 }finally{if($z){$z.Dispose()};$m.Dispose()}
}
function CheckManifest([hashtable]$Map,[string]$Name,[int]$RequiredRows=-1){
 if(-not $Map.ContainsKey($Name)){throw "Missing manifest $Name"}
 $lines=@([Text.Encoding]::UTF8.GetString($Map[$Name]) -split '\r?\n'|Where-Object{$_})
 if($RequiredRows-ge 0 -and $lines.Count-ne $RequiredRows){throw "Manifest row count mismatch $Name : $($lines.Count)"}
 $seen=@{}
 foreach($line in $lines){
  $p=@($line -split ([string][char]9),3)
  if($p.Count-ne 3 -or $p[0]-notmatch '^[0-9a-f]{64}$' -or $p[1]-notmatch '^\d+$'){throw "Malformed manifest row: $line"}
  $n=$p[2].Replace('\','/')
  if($n.StartsWith('/') -or $n-match '^[A-Za-z]:' -or @($n.Split('/')|Where-Object{$_-eq '..'}).Count){throw "Unsafe manifest payload: $n"}
  if($seen.ContainsKey($n) -or -not $Map.ContainsKey($n)){throw "Missing/duplicate manifest payload: $n"}
  [byte[]]$d=$Map[$n]
  if($d.Length-ne [int64]$p[1] -or (HashBytes $d)-ne $p[0]){throw "Payload digest/size mismatch: $n"}
  $seen[$n]=$true
 }
 $payload=@($Map.Keys|Where-Object{$_-ne $Name})
 if($payload.Count-ne $seen.Count){throw "Manifest closure failure: $Name"}
 foreach($n in $payload){if(-not $seen.ContainsKey($n)){throw "Unmanifested file: $n"}}
 return $seen.Count
}
function WriteJsonFile([string]$Root,[string]$Relative,$Object){WriteJson (Join-Path $Root ($Relative.Replace('/',[IO.Path]::DirectorySeparatorChar))) $Object}
function CreateClosedZip([string]$Root,[string]$ZipPath,[string]$ManifestName){
 $manifest=Join-Path $Root $ManifestName
 if(Test-Path $manifest){Remove-Item $manifest -Force}
 $prefix=$Root.TrimEnd([char[]]@('\','/'))+[IO.Path]::DirectorySeparatorChar
 $rows=[Collections.Generic.List[string]]::new()
 foreach($f in (Get-ChildItem -LiteralPath $Root -File -Recurse|Sort-Object FullName)){
  if($f.FullName-eq $manifest){continue}
  $rel=$f.FullName.Substring($prefix.Length).Replace('\','/')
  if($rel.StartsWith('/') -or @($rel.Split('/')|Where-Object{$_-eq '..'}).Count){throw "Unsafe evidence path $rel"}
  $rows.Add(('{0}{1}{2}{1}{3}' -f (HashFile $f.FullName),[char]9,$f.Length,$rel))
 }
 [IO.File]::WriteAllLines($manifest,[string[]]$rows.ToArray(),$script:utf8)
 if(Test-Path $ZipPath){Remove-Item $ZipPath -Force}
 [IO.Compression.ZipFile]::CreateFromDirectory($Root,$ZipPath,[IO.Compression.CompressionLevel]::Optimal,$false)
 $map=ReadZip (ReadBytes $ZipPath);$n=CheckManifest $map $ManifestName $rows.Count
 return [pscustomobject]@{path=$ZipPath;bytes=(Get-Item $ZipPath).Length;sha256=(HashFile $ZipPath);manifest_rows=$n}
}
function CopyMap([hashtable]$Map,[string]$Root){
 foreach($n in $Map.Keys){WriteBytes (Join-Path $Root ($n.Replace('/',[IO.Path]::DirectorySeparatorChar))) $Map[$n]}
}
function Check([string]$Name,[bool]$Pass,[string]$Detail=''){
 $script:checks.Add([pscustomobject]@{name=$Name;passed=$Pass;detail=$Detail})
 if(-not $Pass){throw "CHECK FAILED: $Name :: $Detail"}
}
function GetArtifact([long]$Id,[string]$ExpectedName,[string]$ExpectedSha,[long]$ExpectedBytes,[string]$OutputPath){
 if(-not $env:GITHUB_TOKEN){throw 'GITHUB_TOKEN required for exact immutable Actions artifact retrieval.'}
 $headers=@{Authorization="Bearer $env:GITHUB_TOKEN";Accept='application/vnd.github+json';'X-GitHub-Api-Version'='2022-11-28'}
 $base='https://api.github.com/repos/Sharnou/Sharnou-Engine'
 $meta=Invoke-RestMethod -Uri "$base/actions/artifacts/$Id" -Headers $headers
 if($meta.id-ne $Id -or $meta.name-ne $ExpectedName -or $meta.expired -or $meta.size_in_bytes-ne $ExpectedBytes -or (($meta.digest -replace '^sha256:','')-ne $ExpectedSha)){throw "Immutable artifact metadata mismatch for $Id"}
 Invoke-WebRequest -Uri $meta.archive_download_url -Headers $headers -OutFile $OutputPath -UseBasicParsing
 [byte[]]$b=ReadBytes $OutputPath
 if($b.Length-ne $ExpectedBytes -or (HashBytes $b)-ne $ExpectedSha){throw "Downloaded artifact bytes mismatch for $Id"}
 return [pscustomobject]@{id=$Id;name=$ExpectedName;bytes=$b.Length;sha256=(HashBytes $b);path=$OutputPath}
}
function VerifyFrozenInputs{
 $a='9fe95537d17169ea5e219f801ec3c72f3d55ac57';$e='5eed994db4438884a4b8e33f05e2f1f0539fc526'
 foreach($ancestor in @($a,$e,$script:bHead)){
  & git -C $EngineRoot merge-base --is-ancestor $ancestor $script:head
  if($LASTEXITCODE-ne 0){throw "Required ancestry missing: $ancestor"}
 }
 $pins=[ordered]@{
  'docs/Implementation/REA6.1B.2-Byte-Lexer-Specification.md'='9dda2201278926827ca2eb70adc452b47baa0b13'
  'tests/rea6-1b2/REA6.1B.2-Lexer-Contract.json'='f337576204d06726cddb3a6cef5f7a3b48c770b2'
  'tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json'='02a0ee8daa291e560890ebfb3e25865205bb5bec'
  'docs/Implementation/REA6.1B.2-Native-Response-Envelope-v1.md'='4ade25b5eb85c73da2054852eb9e110bdb67b305'
  'tests/rea6-1b2/REA6.1B.2-Response-Envelope-v1.json'='757bcec391ad4409bad00b2b11bb3bd1aec3bc92'
  'tests/rea6-1b2/e3-2/REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json'='cc3582e27c454570530cf370e472b001343bc017'
  'tests/rea6-1b2/e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Cases.json'='8d6351773aeee31c3b46d8fecc97785fce149d46'
  'tests/rea6-1b2/e3-4/REA6.1B.2-E3.4-Punctuation-Operators-Directives-Cases.json'='859f15d7aa1a51db3616dd627e903e334f0439ee'
  'tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Lexer-Response-Probe.sharnou'='e378cfb55afb80235c96c005eb5993a8992a658c'
  'tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Production-Response-Cases.json'='df8936c9ac6c9cff0d479753247c07bc4154202c'
  'docs/Implementation/REA6.1B.2-E3.5-Production-Token-Serialization-and-Response-Envelope-Integration.md'='f0280c70910cfb200bf0f26d72c9c7a2690e8e92'
  'tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Production-Token-Response-Qualification.json'='f38f6fc01d3cbc13f6ed3bd76cb4d3e86abdca33'
  'tests/rea4/engine_shader.hlsl'='33bd48b65d01a6c2755c857b1afd29d98df137de'
  'tests/rea4/macro_probe.hlsl'='778cbdb5e91ea18b4f92c50c772e7059941b3508'
 }
 foreach($p in $pins.Keys){
  $path=Join-Path $EngineRoot ($p.Replace('/',[IO.Path]::DirectorySeparatorChar))
  if(-not(Test-Path $path -PathType Leaf) -or ((& git -C $EngineRoot hash-object -- $path).Trim())-ne $pins[$p]){throw "Frozen Engine input mismatch: $p"}
 }
 & git -C $EngineRoot diff --quiet $script:bHead $script:head -- @($pins.Keys)
 if($LASTEXITCODE-ne 0){throw 'Frozen inputs changed between B and C heads.'}
 if((& git -C $CompilerRoot rev-parse HEAD).Trim()-ne $script:compiler){throw 'Compiler commit mismatch.'}
 $compilerSource='Stage0/SharnouCompiler.ps1'
 if((& git -C $CompilerRoot hash-object -- (Join-Path $CompilerRoot $compilerSource)).Trim()-ne '23d0dd2a99093f25abae5cc4bf1829f7f0e6a469'){throw 'Pinned Compiler source blob mismatch.'}
 return [pscustomobject]@{engine_head=$script:head;b_head=$script:bHead;a_head=$a;e34_anchor=$e;compiler_head=$script:compiler;compiler_source_blob='23d0dd2a99093f25abae5cc4bf1829f7f0e6a469';frozen_inputs=$pins}
}
function DownloadBInputs([string]$Root){
 $base='https://api.github.com/repos/Sharnou/Sharnou-Engine'
 $headers=@{Authorization="Bearer $env:GITHUB_TOKEN";Accept='application/vnd.github+json';'X-GitHub-Api-Version'='2022-11-28'}
 $run=Invoke-RestMethod -Uri "$base/actions/runs/$($script:bRun)" -Headers $headers
 if($run.id-ne $script:bRun -or $run.head_sha-ne $script:bHead -or $run.conclusion-ne 'success' -or $run.status-ne 'completed' -or $run.head_branch-ne 'implementation/dg-0.2c1-rea6-1b2-byte-lexer-20261208'){throw 'Pinned B Actions run is not exact successful completed run.'}
 $jobs=Invoke-RestMethod -Uri "$base/actions/runs/$($script:bRun)/jobs?per_page=100" -Headers $headers
 $completed=@($jobs.jobs|Where-Object{$_.status-eq 'completed' -and $_.conclusion-eq 'success'})
 if($completed.Count-ne 4){throw "Expected four successful B jobs, found $($completed.Count)"}
 $candidateOuter=Join-Path $Root 'B-primary-artifact.zip'
 $inspectOuter=Join-Path $Root 'B-independent-inspection-artifact.zip'
 $null=GetArtifact $script:bArtifact 'REA6.1B.2-E3.5-B-primary-candidate' $script:bOuter $script:bOuterBytes $candidateOuter
 $null=GetArtifact $script:bInspectArtifact 'REA6.1B.2-E3.5-B-downloaded-package-inspection' $script:bInspectOuter $script:bInspectBytes $inspectOuter
 $outer=ReadZip (ReadBytes $candidateOuter)
 if($outer.Count-ne 1 -or -not $outer.ContainsKey('REA6.1B.2-E3.5-Candidate.zip')){throw 'B artifact outer ZIP does not contain the exact candidate package only.'}
 [byte[]]$inner=$outer['REA6.1B.2-E3.5-Candidate.zip']
 if($inner.Length-ne $script:bInnerBytes -or (HashBytes $inner)-ne $script:bInner){throw 'B candidate nested ZIP size/SHA mismatch.'}
 $candidate=ReadZip $inner
 $rows=CheckManifest $candidate 'evidence-manifest.tsv' 444
 if($rows-ne 444){throw 'B candidate manifest is not the exact 444-row closure.'}
 if((HashBytes $candidate['A-DLL.dll'])-ne $script:dllSha -or $candidate['A-DLL.dll'].Length-ne $script:dllBytes){throw 'B candidate A DLL identity mismatch.'}
 $primary=ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($candidate['PrimaryReport.json']))
 if($primary.engine_head-ne $script:bHead -or $primary.native_invocations-ne 221 -or $primary.required_native_invocations-ne 221 -or $primary.compiler_regressions-ne '93/93' -or $primary.failed-ne 0 -or $primary.dll_sha256-ne $script:dllSha){throw 'B primary report does not match accepted primary execution evidence.'}
 $irOuter=ReadZip (ReadBytes $inspectOuter)
 if($irOuter.Count-ne 1 -or -not $irOuter.ContainsKey('E3.5-B-Downloaded-Package-Inspection.json')){throw 'B inspection outer ZIP unexpected content.'}
 [byte[]]$irBytes=$irOuter['E3.5-B-Downloaded-Package-Inspection.json']
 if((HashBytes $irBytes)-ne $script:bInspectReport){throw 'B independent inspection report hash mismatch.'}
 $inspection=ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($irBytes))
 if($inspection.disposition-ne 'ACCEPT_E3_5B_PRIMARY_LANE' -or $inspection.engine_head-ne $script:bHead -or $inspection.native_invocations-ne 221 -or $inspection.passed-ne 7 -or $inspection.failed-ne 0 -or -not $inspection.e3_5_b_primary_qualified -or $inspection.e3_5_accepted){throw 'B independent inspection does not prove B-only acceptance.'}
 WriteBytes (Join-Path $Root 'B-candidate.zip') $inner
 WriteBytes (Join-Path $Root 'B-inspection.json') $irBytes
 $provenance=[ordered]@{
  schema='rea61b2-e35c-pinned-b-provenance/1';b_run_id=$script:bRun;b_head=$script:bHead
  b_candidate_artifact_id=$script:bArtifact;b_candidate_outer_sha256=$script:bOuter;b_candidate_outer_bytes=$script:bOuterBytes
  b_candidate_zip='REA6.1B.2-E3.5-Candidate.zip';b_candidate_inner_sha256=$script:bInner;b_candidate_inner_bytes=$script:bInnerBytes
  b_inspection_artifact_id=$script:bInspectArtifact;b_inspection_outer_sha256=$script:bInspectOuter;b_inspection_json_sha256=$script:bInspectReport
  dll_sha256=$script:dllSha;dll_bytes=$script:dllBytes;b_calls=221;b_compiler='93/93';b_inspection_checks='7/7'
 }
 WriteJson (Join-Path $Root 'B-provenance.json') $provenance
}
function RunPreflight{
 if($env:RUNNER_OS-ne 'Windows' -or $env:RUNNER_ARCH-ne 'X64' -or -not [Environment]::Is64BitProcess -or [Environment]::OSVersion.Version.Build-ne 20348){throw 'C requires Windows Server 2022 AMD64 x64 process.'}
 New-Item -ItemType Directory -Path $EvidenceRoot -Force|Out-Null
 $identity=VerifyFrozenInputs
 $root=Join-Path $EvidenceRoot 'phase1';if(Test-Path $root){Remove-Item $root -Recurse -Force};New-Item -ItemType Directory -Path $root -Force|Out-Null
 DownloadBInputs $root
 WriteJson (Join-Path $root 'frozen-input-identities.json') $identity
 $preflight=[ordered]@{schema='rea61b2-e35c-phase1/1';disposition='PASS_E3_5C_PREFLIGHT_ONLY';engine_head=$script:head;b_run_id=$script:bRun;b_head=$script:bHead;b_candidate_artifact_id=$script:bArtifact;b_candidate_outer_sha256=$script:bOuter;b_candidate_inner_sha256=$script:bInner;b_inspection_artifact_id=$script:bInspectArtifact;downloaded_dll_sha256=$script:dllSha;native_invocations=0;check_count=5;passed=5;failed=0;e3_5_c_qualified=$false;e3_5_accepted=$false;e3_aggregate_accepted=$false;e4_authorized=$false}
 WriteJson (Join-Path $root 'C-Phase1.json') $preflight
 $pkg=CreateClosedZip $root (Join-Path $EvidenceRoot 'REA6.1B.2-E3.5-C-Phase1.zip') 'c-phase1-manifest.tsv'
 Write-Host "E3.5-C preflight passed; exact B candidate SHA $script:bInner; native_invocations=0; phase1 manifest=$($pkg.manifest_rows)"
}
function ReconstructCorpus([string]$Path,[string]$Schema,[string]$Status,[int]$Total,[int]$Complete,[int]$Diagnostics,[int]$OutOfScope){
 $doc=ReadJson $Path
 if($doc.schema-ne $Schema -or $doc.status-ne $Status -or $doc.cases.Count-ne $Total){throw "Frozen source/event corpus mismatch $Path"}
 $out=[Collections.Generic.List[object]]::new();$c=0;$d=0;$o=0
 foreach($r in $doc.cases){
  [byte[]]$src=FromHex ([string]$r.source_hex)
  $events=@($r.events)
  switch([string]$r.status){
   'complete'{$c++;if([int]$events[-1].kind-ne 5){throw "EOF event missing $($r.id)"}}
   'diagnostic'{$d++;if([int]$events[-1].kind-ne 7){throw "Diagnostic event missing $($r.id)"}}
   'out_of_scope_stop'{$o++;if([int]$events[-1].kind-ne 6){throw "OutOfScopeStop event missing $($r.id)"}}
   default{throw "Unknown source event status $($r.status)"}
  }
  $out.Add([pscustomobject]@{name=[string]$r.id;source_hex=([string]$r.source_hex).ToLowerInvariant();source=$src;events=$events;status=[string]$r.status})
 }
 if($c-ne $Complete -or $d-ne $Diagnostics -or $o-ne $OutOfScope){throw "Corpus status partition mismatch $Path"}
 return ,$out.ToArray()
}
function MakeEvent([int]$Kind,[int]$Off,[int]$Len,[int]$Line,[int]$Col,[int]$Diag=0){return [pscustomobject]@{kind=$Kind;source_byte_offset=$Off;source_byte_length=$Len;line=$Line;column=$Col;diagnostic_id=$Diag}}
function ReplaceOverlay([object[]]$Set,[string]$Name,[string]$Hex,[object[]]$Before,[object[]]$After,[string]$Why){
 $matches=@($Set|Where-Object{$_.name-eq $Name})
 if($matches.Count-ne 1){throw "Overlay row mismatch: $Name"}
 $c=$matches[0]
 if($c.source_hex-ne $Hex){throw "Overlay source identity mismatch: $Name"}
 if(@($c.events).Count-ne $Before.Count){throw "Overlay prior event count mismatch: $Name"}
 for($i=0;$i-lt $Before.Count;$i++){
  $a=$c.events[$i];$b=$Before[$i]
  if([int]$a.kind-ne [int]$b.kind -or [int]$a.source_byte_offset-ne [int]$b.source_byte_offset -or [int]$a.source_byte_length-ne [int]$b.source_byte_length -or [int]$a.line-ne [int]$b.line -or [int]$a.column-ne [int]$b.column -or [int]$a.diagnostic_id-ne [int]$b.diagnostic_id){throw "Overlay prior event identity mismatch: $Name"}
 }
 $c.events=@($After);$c.status='complete_after_overlay'
 return [pscustomobject]@{case_id=$Name;transition=$Why;source_hex=$Hex}
}
function ReconstructProjection{
 $p='tests/rea6-1b2/'
 $a=ReconstructCorpus (Join-Path $EngineRoot ($p+'e3-2/REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json')) 'sharnou-rea6-1b2-e3-2-ascii-identifiers-comments-cases/1' 'E3.2_INPUTS_AND_EXPECTED_EVENTS_ONLY' 24 10 9 5
 $b=ReconstructCorpus (Join-Path $EngineRoot ($p+'e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Cases.json')) 'sharnou-rea6-1b2-e3-3-decimal-numbers-cases/1' 'E3.3_INPUTS_AND_EXPECTED_EVENTS_ONLY' 24 12 8 4
 $c=ReconstructCorpus (Join-Path $EngineRoot ($p+'e3-4/REA6.1B.2-E3.4-Punctuation-Operators-Directives-Cases.json')) 'sharnou-rea6-1b2-e3-4-punctuation-operators-directives-cases/1' 'E3.4_INPUTS_AND_EXPECTED_EVENTS_ONLY' 33 23 10 0
 $over=[Collections.Generic.List[object]]::new()
 $over.Add((ReplaceOverlay $a 'out_of_scope_number' '6964656e746966696572203137' @((MakeEvent 1 0 10 1 1),(MakeEvent 2 10 1 1 11),(MakeEvent 6 11 0 1 12)) @((MakeEvent 1 0 10 1 1),(MakeEvent 2 10 1 1 11),(MakeEvent 8 11 2 1 12),(MakeEvent 5 13 0 1 14)) 'identifier then numeric integer'))
 $over.Add((ReplaceOverlay $a 'out_of_scope_punctuation' '6964656e7469666965723b' @((MakeEvent 1 0 10 1 1),(MakeEvent 6 10 0 1 11)) @((MakeEvent 1 0 10 1 1),(MakeEvent 18 10 1 1 11),(MakeEvent 5 11 0 1 12)) 'semicolon token'))
 $over.Add((ReplaceOverlay $a 'out_of_scope_operator' '6964656e7469666965722b6f74686572' @((MakeEvent 1 0 10 1 1),(MakeEvent 6 10 0 1 11)) @((MakeEvent 1 0 10 1 1),(MakeEvent 25 10 1 1 11),(MakeEvent 1 11 5 1 12),(MakeEvent 5 16 0 1 17)) 'plus token and following identifier'))
 $over.Add((ReplaceOverlay $a 'out_of_scope_directive' '23696620464f4f' @((MakeEvent 6 0 0 1 1)) @((MakeEvent 26 0 1 1 1),(MakeEvent 27 1 2 1 2),(MakeEvent 28 3 4 1 4),(MakeEvent 5 7 0 1 8)) 'directive tokens'))
 $over.Add((ReplaceOverlay $a 'unclassified_slash' '612f62' @((MakeEvent 1 0 1 1 1),(MakeEvent 6 1 0 1 2)) @((MakeEvent 1 0 1 1 1),(MakeEvent 25 1 1 1 2),(MakeEvent 1 2 1 1 3),(MakeEvent 5 3 0 1 4)) 'slash operator'))
 $over.Add((ReplaceOverlay $b 'out_of_scope_dot' '2e' @((MakeEvent 6 0 0 1 1)) @((MakeEvent 19 0 1 1 1),(MakeEvent 5 1 0 1 2)) 'dot token'))
 $over.Add((ReplaceOverlay $b 'out_of_scope_unary_minus' '2d37' @((MakeEvent 6 0 0 1 1)) @((MakeEvent 24 0 1 1 1),(MakeEvent 8 1 1 1 2),(MakeEvent 5 2 0 1 3)) 'minus then integer'))
 $over.Add((ReplaceOverlay $b 'out_of_scope_left_paren' '28' @((MakeEvent 6 0 0 1 1)) @((MakeEvent 10 0 1 1 1),(MakeEvent 5 1 0 1 2)) 'left parenthesis'))
 $over.Add((ReplaceOverlay $b 'out_of_scope_comma_after_integer' '312c' @((MakeEvent 8 0 1 1 1),(MakeEvent 6 1 0 1 2)) @((MakeEvent 8 0 1 1 1),(MakeEvent 16 1 1 1 2),(MakeEvent 5 2 0 1 3)) 'integer then comma'))
 $all=@($a)+@($b)+@($c)
 if($all.Count-ne 81 -or @($all|ForEach-Object{$_.name}|Sort-Object -Unique).Count-ne 81 -or @($all|ForEach-Object{$_.source_hex}|Sort-Object -Unique).Count-ne 80){throw 'Independent projection population must be 81 named rows / 80 unique sources.'}
 if(@($all|Where-Object{$_.source_hex-eq '2e'}).Count-ne 2){throw 'Intentional repeated dot source row missing.'}
 $good=0;$bad=0;$records=0
 foreach($row in $all){
  $tokens=[Collections.Generic.List[object]]::new();$diag=$null
  foreach($e in $row.events){
   $k=[int]$e.kind
   if($k-eq 1){$tokens.Add([pscustomobject]@{kind=1;offset=[int]$e.source_byte_offset;length=[int]$e.source_byte_length;line=[int]$e.line;column=[int]$e.column})}
   elseif($k-ge 2 -and $k-le 4){continue}
   elseif($k-eq 5){$tokens.Add([pscustomobject]@{kind=0;offset=[int]$e.source_byte_offset;length=[int]$e.source_byte_length;line=[int]$e.line;column=[int]$e.column})}
   elseif($k-eq 6){throw "Unresolved OutOfScopeStop in C independent reconstruction: $($row.name)"}
   elseif($k-eq 7){$diag=$e;break}
   elseif($k-eq 8){$tokens.Add([pscustomobject]@{kind=2;offset=[int]$e.source_byte_offset;length=[int]$e.source_byte_length;line=[int]$e.line;column=[int]$e.column})}
   elseif($k-eq 9){$tokens.Add([pscustomobject]@{kind=3;offset=[int]$e.source_byte_offset;length=[int]$e.source_byte_length;line=[int]$e.line;column=[int]$e.column})}
   elseif($k-ge 10 -and $k-le 28){$tokens.Add([pscustomobject]@{kind=$k-6;offset=[int]$e.source_byte_offset;length=[int]$e.source_byte_length;line=[int]$e.line;column=[int]$e.column})}
   else{throw "Unmapped event kind $k"}
  }
  if($null-ne $diag){
   $dm=@{1=1;2=4;3=3;4=2};$id=[int]$diag.diagnostic_id
   if(-not $dm.ContainsKey($id)){throw "Unknown diagnostic ID $id"}
   $response=MakeStatus 1 $dm[$id] ([int]$diag.source_byte_offset) ([int]$diag.source_byte_length) ([int]$diag.line) ([int]$diag.column);$bad++
  }else{
   if($tokens.Count-eq 0 -or $tokens[$tokens.Count-1].kind-ne 0){throw "EOF missing in reconstructed row $($row.name)"}
   $response=MakeSuccess $tokens.ToArray();$good++;$records+=$tokens.Count
  }
  $row|Add-Member -NotePropertyName response -NotePropertyValue $response -Force
 }
 if($good-ne 54 -or $bad-ne 27 -or $records-ne 267 -or $over.Count-ne 9){throw "Projection population mismatch $good/$bad/$records"}
 return [pscustomobject]@{rows=$all;overlays=$over.ToArray();success=$good;diagnostics=$bad;records=$records}
}
function AddCase([Collections.Generic.List[object]]$List,[string]$Lane,[string]$Id,[string]$Mode,[byte[]]$Source,[int]$Capacity,[int]$Return,[byte[]]$Expected,[int]$Written,[string]$Class,[int]$Count=0,[string]$TokenDigest='',[uint32[]]$Header=$null,[string]$SourcePath=''){
 $List.Add([pscustomobject]@{lane=$Lane;case_id=$Id;mode=$Mode;source=$Source;source_length=$Source.Length;source_sha256=(HashBytes $Source);capacity=$Capacity;expected_return=$Return;expected_bytes=$Expected;expected_written_length=$Written;expected_class=$Class;expected_token_count=$Count;expected_token_sha256=$TokenDigest;expected_header=$Header;source_path=$SourcePath;null_input=$false;null_output=$false})
}
function BuildCMatrix([string]$Root){
 foreach($d in @('inputs/b2','inputs/projection','inputs/boundary','expected/projection','responses')){New-Item -ItemType Directory -Path (Join-Path $Root $d) -Force|Out-Null}
 $cases=[Collections.Generic.List[object]]::new()
 $corpus=ReadJson (Join-Path $EngineRoot 'tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json')
 if($corpus.schema-ne 'sharnou-rea6-1b2-byte-lexer-corpus/1' -or $corpus.cases.Count-ne 22){throw 'B2 source-vector corpus identity mismatch.'}
 foreach($v in $corpus.cases){
  switch([string]$v.source.kind){
   'frozen'{
    if($v.source.id-eq 'engine_hlsl'){$sourceFile='tests/rea4/engine_shader.hlsl';$len=603;$sha='fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1'}
    elseif($v.source.id-eq 'macro_hlsl'){$sourceFile='tests/rea4/macro_probe.hlsl';$len=357;$sha='4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f'}
    else{throw 'Unknown frozen B2 source reference.'}
    [byte[]]$src=ReadBytes (Join-Path $EngineRoot $sourceFile)
    if($src.Length-ne $len -or (HashBytes $src)-ne $sha){throw "Frozen B2 source differs: $sourceFile"}
   }
   'inline_ascii'{
    $txt=[string]$v.source.text
    if($txt.ToCharArray()|Where-Object{[int]$_-gt 127}){throw "B2 inline vector is not ASCII: $($v.id)"}
    [byte[]]$src=[Text.Encoding]::ASCII.GetBytes($txt)
   }
   'hex_bytes'{[byte[]]$src=FromHex ([string]$v.source.hex)}
   default{throw "Unknown source kind $($v.source.kind)"}
  }
  $p="inputs/b2/$($v.id).bin"
  WriteBytes (Join-Path $Root $p) $src
  if($v.class-eq 'token_success'){
   $n=[int]$v.expected.token_count_including_eof;$length=36+24*$n
   if($length-gt 4194304){throw 'B2 response exceeds envelope maximum.'}
   [uint32[]]$h=@(827082835,36,0,$n,0,0,0,0,0);[byte[]]$short=MakeHeader (@(827082835,36,2,0,0,0,0,0,0))
   AddCase $cases 'B2' $v.id 'exact' $src $length 0 $null $length 'b2_success' $n ([string]$v.expected.token_record_sha256) $h $p
   AddCase $cases 'B2' $v.id 'one-byte-short' $src ($length-1) 0 $short 36 'header' 0 '' ([uint32[]]@(827082835,36,2,0,0,0,0,0,0)) $p
  }elseif($v.class-eq 'lexical_rejection'){
   $dm=@{'SHN_LEX_INVALID_CHARACTER'=1;'SHN_LEX_INVALID_NUMBER'=2;'SHN_LEX_UNTERMINATED_COMMENT'=3;'SHN_LEX_NON_ASCII_SOURCE'=4}
   $kind=[int]$dm[[string]$v.expected.diagnostic]
   [uint32[]]$h=@(827082835,36,1,0,$kind,[int]$v.expected.byte_offset,[int]$v.expected.byte_length,[int]$v.expected.line,[int]$v.expected.column)
   [byte[]]$exact=MakeHeader $h;AddCase $cases 'B2' $v.id 'exact' $src 36 0 $exact 36 'header' 0 '' $h $p
   AddCase $cases 'B2' $v.id 'one-byte-short' $src 35 -2 $null 0 'no-write' 0 '' $null $p
  }else{throw "Unknown B2 vector class $($v.class)"}
 }
 $proj=ReconstructProjection
 foreach($r in $proj.rows){
  $rel="inputs/projection/$($r.name).bin";WriteBytes (Join-Path $Root $rel) $r.source
  $expectedPath="expected/projection/$($r.name).bin"
  WriteBytes (Join-Path $Root $expectedPath) $r.response.bytes
  if($r.response.status-eq 0){
   $full=$r.response.bytes;$short=MakeStatus 2
   AddCase $cases 'PROJECTION' $r.name 'exact' $r.source $full.Length 0 $full $full.Length 'full' $r.response.token_count $r.response.token_sha256 $r.response.header $rel
   AddCase $cases 'PROJECTION' $r.name 'one-byte-short' $r.source ($full.Length-1) 0 $short.bytes 36 'header' 0 '' $short.header $rel
  }else{
   AddCase $cases 'PROJECTION' $r.name 'exact' $r.source 36 0 $r.response.bytes 36 'header' 0 '' $r.response.header $rel
   AddCase $cases 'PROJECTION' $r.name 'one-byte-short' $r.source 35 -2 $null 0 'no-write' 0 '' $null $rel
  }
 }
 [byte[]]$x=[Text.Encoding]::ASCII.GetBytes('x');[byte[]]$at=[Text.Encoding]::ASCII.GetBytes('@');[byte[]]$empty=[byte[]]::new(0)
 $s2=MakeStatus 2;$diag=MakeStatus 1 1 0 1 1 1
 $eof=MakeSuccess @([pscustomobject]@{kind=0;offset=0;length=0;line=1;column=1})
 $xresp=MakeSuccess @([pscustomobject]@{kind=1;offset=0;length=1;line=1;column=1},[pscustomobject]@{kind=0;offset=1;length=0;line=1;column=2})
 $many=[Collections.Generic.List[byte]]::new();$toks=[Collections.Generic.List[object]]::new()
 for($i=0;$i-lt 99999;$i++){
  $many.Add(97);$toks.Add([pscustomobject]@{kind=1;offset=2*$i;length=1;line=1;column=2*$i+1})
  if($i-lt 99998){$many.Add(32)}
 }
 $toks.Add([pscustomobject]@{kind=0;offset=199997;length=0;line=1;column=199998})
 $manyResponse=MakeSuccess $toks.ToArray()
 if($manyResponse.bytes.Length-ne 2400036){throw 'T14 expected response length is not 2,400,036.'}
 $white=[byte[]]::new(1048576);for($i=0;$i-lt $white.Length;$i++){$white[$i]=32}
 $whiteEof=MakeSuccess @([pscustomobject]@{kind=0;offset=1048576;length=0;line=1;column=1048577})
 $whitePlus=[byte[]]::new(1048577);for($i=0;$i-lt $whitePlus.Length;$i++){$whitePlus[$i]=32}
 $manyPlus=[byte[]]::new(199999);for($i=0;$i-lt 100000;$i++){$manyPlus[$i*2]=97;if($i-lt 99999){$manyPlus[$i*2+1]=32}}
 foreach($b in @(
  [pscustomobject]@{id='T01';src=$empty;cap=60;ret=-1;exp=$null;len=0;cls='no-write';ni=$true;no=$false},
  [pscustomobject]@{id='T02';src=$x;cap=84;ret=-1;exp=$null;len=0;cls='no-write';ni=$false;no=$true},
  [pscustomobject]@{id='T03';src=$empty;cap=60;ret=-1;exp=$null;len=0;cls='no-write';ni=$true;no=$true}
 )){
  $case=[pscustomobject]@{lane='BOUNDARY';case_id=$b.id;mode='single';source=$b.src;source_length=$b.src.Length;source_sha256=(HashBytes $b.src);capacity=$b.cap;expected_return=$b.ret;expected_bytes=$b.exp;expected_written_length=$b.len;expected_class=$b.cls;expected_token_count=0;expected_token_sha256='';expected_header=$null;source_path="inputs/boundary/$($b.id).bin";null_input=$b.ni;null_output=$b.no}
  WriteBytes (Join-Path $Root $case.source_path) $case.source;$cases.Add($case)
 }
 $boundary=[Collections.Generic.List[object]]::new()
 $boundary.Add([pscustomobject]@{id='T04';source=$x;capacity=0;ret=-2;expected=$null;written=0;class='no-write'})
 $boundary.Add([pscustomobject]@{id='T05';source=$x;capacity=35;ret=-2;expected=$null;written=0;class='no-write'})
 $boundary.Add([pscustomobject]@{id='T06';source=$empty;capacity=60;ret=0;expected=$eof.bytes;written=60;class='full';count=1;digest=$eof.token_sha256})
 $boundary.Add([pscustomobject]@{id='T07';source=$x;capacity=36;ret=0;expected=$s2.bytes;written=36;class='header'})
 $boundary.Add([pscustomobject]@{id='T08';source=$x;capacity=84;ret=0;expected=$xresp.bytes;written=84;class='full';count=2;digest=$xresp.token_sha256})
 $boundary.Add([pscustomobject]@{id='T09';source=$x;capacity=83;ret=0;expected=$s2.bytes;written=36;class='header'})
 $boundary.Add([pscustomobject]@{id='T10';source=$at;capacity=36;ret=0;expected=$diag.bytes;written=36;class='header'})
 $boundary.Add([pscustomobject]@{id='T11';source=$at;capacity=35;ret=-2;expected=$null;written=0;class='no-write'})
 $boundary.Add([pscustomobject]@{id='T12';source=$white;capacity=60;ret=0;expected=$whiteEof.bytes;written=60;class='full';count=1;digest=$whiteEof.token_sha256})
 $boundary.Add([pscustomobject]@{id='T13';source=$whitePlus;capacity=60;ret=0;expected=$s2.bytes;written=36;class='header'})
 $boundary.Add([pscustomobject]@{id='T14';source=[byte[]]$many.ToArray();capacity=2400036;ret=0;expected=$manyResponse.bytes;written=2400036;class='full';count=100000;digest=$manyResponse.token_sha256})
 $boundary.Add([pscustomobject]@{id='T15';source=$manyPlus;capacity=60;ret=0;expected=$s2.bytes;written=36;class='header'})
 foreach($b in $boundary){
  $id=[string]$b.id;[byte[]]$src=$b.source;$rel="inputs/boundary/$id.bin";WriteBytes (Join-Path $Root $rel) $src
  $head=$null;$count=0;$digest=''
  if($b.class-eq 'full'){$head=ReadU32Header $b.expected;$count=$b.count;$digest=$b.digest}
  elseif($b.class-eq 'header'){$head=ReadU32Header $b.expected}
  $cases.Add([pscustomobject]@{lane='BOUNDARY';case_id=$id;mode='single';source=$src;source_length=$src.Length;source_sha256=(HashBytes $src);capacity=$b.capacity;expected_return=$b.ret;expected_bytes=$b.expected;expected_written_length=$b.written;expected_class=$b.class;expected_token_count=$count;expected_token_sha256=$digest;expected_header=$head;source_path=$rel;null_input=$false;null_output=$false})
 }
 if($cases.Count-ne 221 -or @($cases|Where-Object{$_.lane-eq 'B2'}).Count-ne 44 -or @($cases|Where-Object{$_.lane-eq 'PROJECTION'}).Count-ne 162 -or @($cases|Where-Object{$_.lane-eq 'BOUNDARY'}).Count-ne 15){throw "C matrix count mismatch $($cases.Count)"}
 $rows=@($cases|ForEach-Object{[pscustomobject]@{lane=$_.lane;case_id=$_.case_id;mode=$_.mode;source_sha256=$_.source_sha256;source_bytes=$_.source_length;capacity=$_.capacity;expected_return=$_.expected_return;expected_written_length=$_.expected_written_length;expected_class=$_.expected_class;expected_token_count=$_.expected_token_count;expected_token_sha256=$_.expected_token_sha256;expected_header=$_.expected_header}})
 WriteJson (Join-Path $Root 'C-Expected-Reconstruction.json') ([ordered]@{schema='rea61b2-e35c-independent-expected/1';projection_rows=81;projection_unique_sources=80;overlays=$proj.overlays;projection_success=54;projection_diagnostics=27;projection_token_records=267;b2_vectors=22;b2_record_oracles='Normative B2 corpus record count and SHA-256; corpus does not contain full token record arrays.';calls=$rows})
 return $cases.ToArray()
}
function ReadU32Header([byte[]]$B){if($B.Length-lt 36){throw 'Expected SHL1 header shorter than 36 bytes.'};[uint32[]]$h=[uint32[]]::new(9);for($i=0;$i-lt 9;$i++){$h[$i]=[BitConverter]::ToUInt32($B,$i*4)};return ,$h}
function RvaToOffset([uint32]$Rva,[object[]]$Sections,[int]$Headers){
 if($Rva-lt $Headers){return [int]$Rva}
 foreach($s in $Sections){
  $span=[Math]::Max([uint64]$s.virtual_size,[uint64]$s.raw_size)
  if([uint64]$Rva-ge [uint64]$s.virtual_address -and [uint64]$Rva-lt ([uint64]$s.virtual_address+$span)){
   $delta=[uint64]$Rva-[uint64]$s.virtual_address
   if($delta-ge $s.raw_size){throw 'RVA points into non-file-backed section tail.'}
   return [int]([uint64]$s.raw_pointer+$delta)
  }
 }
 throw ("Unmapped PE RVA: 0x{0:X8}" -f $Rva)
}
function AuditPe([byte[]]$Image){
 if($Image.Length-ne $script:dllBytes -or (HashBytes $Image)-ne $script:dllSha){throw 'C downloaded DLL size/SHA differs from accepted A.'}
 if($Image[0]-ne 0x4d -or $Image[1]-ne 0x5a){throw 'DLL lacks MZ signature.'}
 $pe=[int](ReadU32 $Image 0x3c)
 if($pe-lt 0 -or $pe+24-gt $Image.Length -or $Image[$pe]-ne 0x50 -or $Image[$pe+1]-ne 0x45 -or $Image[$pe+2]-ne 0 -or $Image[$pe+3]-ne 0){throw 'Invalid PE signature.'}
 $coff=$pe+4;$machine=ReadU16 $Image $coff;$nsec=ReadU16 $Image ($coff+2);$optSize=ReadU16 $Image ($coff+16);$characteristics=ReadU16 $Image ($coff+18)
 $opt=$coff+20;if($machine-ne 0x8664 -or $nsec-lt 1 -or $nsec-gt 96 -or (($characteristics -band 0x2000)-eq 0) -or (ReadU16 $Image $opt)-ne 0x20b){throw 'Not an AMD64 PE32+ DLL.'}
 $sizeHeaders=[int](ReadU32 $Image ($opt+60));$numDirs=[int](ReadU32 $Image ($opt+108));if($numDirs-lt 16){throw 'PE32+ optional header omits required data directories.'}
 $dd=$opt+112;$sectionTable=$opt+$optSize
 if($sectionTable+$nsec*40-gt $Image.Length -or $sizeHeaders-gt $Image.Length){throw 'PE section table or headers exceed image bytes.'}
 $sections=[Collections.Generic.List[object]]::new()
 for($i=0;$i-lt $nsec;$i++){
  $o=$sectionTable+$i*40;$name=[Text.Encoding]::ASCII.GetString($Image,$o,8).Trim([char[]]@(0))
  $s=[pscustomobject]@{name=$name;virtual_size=(ReadU32 $Image ($o+8));virtual_address=(ReadU32 $Image ($o+12));raw_size=(ReadU32 $Image ($o+16));raw_pointer=(ReadU32 $Image ($o+20));characteristics=(ReadU32 $Image ($o+36))}
  if([uint64]$s.raw_pointer+$s.raw_size-gt $Image.Length){throw "Section raw bounds exceed image: $name"}
  $sections.Add($s)
 }
 $text=@($sections|Where-Object{$_.name-eq '.text'});$pdata=@($sections|Where-Object{$_.name-eq '.pdata'});$xdata=@($sections|Where-Object{$_.name-eq '.xdata'})
 if($text.Count-ne 1 -or $pdata.Count-ne 1 -or $xdata.Count-ne 1){throw 'Expected unique .text/.pdata/.xdata sections.'}
 $imports=for($i=1;$i-lt 2;$i++){[pscustomobject]@{rva=(ReadU32 $Image ($dd+$i*8));size=(ReadU32 $Image ($dd+$i*8+4))}}
 $delayRva=ReadU32 $Image ($dd+13*8);$delaySize=ReadU32 $Image ($dd+13*8+4);$clrRva=ReadU32 $Image ($dd+14*8);$clrSize=ReadU32 $Image ($dd+14*8+4)
 if($imports[0].rva-ne 0 -or $imports[0].size-ne 0 -or $delayRva-ne 0 -or $delaySize-ne 0 -or $clrRva-ne 0 -or $clrSize-ne 0){throw 'DLL contains normal, delay or CLR import directory entries.'}
 $expRva=ReadU32 $Image $dd;$expSize=ReadU32 $Image ($dd+4);if($expRva-eq 0 -or $expSize-lt 40){throw 'Export directory absent or truncated.'}
 $eo=RvaToOffset $expRva $sections.ToArray() $sizeHeaders
 $numFuncs=ReadU32 $Image ($eo+20);$numNames=ReadU32 $Image ($eo+24);$funcRva=ReadU32 $Image ($eo+28);$nameRva=ReadU32 $Image ($eo+32);$ordRva=ReadU32 $Image ($eo+36)
 if($numFuncs-ne 1 -or $numNames-ne 1){throw "Expected one named function export, found $numFuncs/$numNames"}
 $fo=RvaToOffset $funcRva $sections.ToArray() $sizeHeaders;$no=RvaToOffset $nameRva $sections.ToArray() $sizeHeaders;$oo=RvaToOffset $ordRva $sections.ToArray() $sizeHeaders
 $namePtr=ReadU32 $Image $no;$nameOff=RvaToOffset $namePtr $sections.ToArray() $sizeHeaders
 $end=$nameOff;while($end-lt $Image.Length -and $Image[$end]-ne 0){$end++};if($end-eq $Image.Length){throw 'Export name lacks terminator.'}
 $exportName=[Text.Encoding]::ASCII.GetString($Image,$nameOff,$end-$nameOff)
 $ordinalIndex=ReadU16 $Image $oo;$functionRvaValue=ReadU32 $Image ($fo+[int]$ordinalIndex*4)
 if($exportName-ne $script:export -or $functionRvaValue-eq 0 -or ($functionRvaValue-ge $expRva -and $functionRvaValue-lt ($expRva+$expSize))){throw 'Export name/function is incorrect or forwarded.'}
 $functionSection=@($sections|Where-Object{$functionRvaValue-ge $_.virtual_address -and $functionRvaValue-lt ($_.virtual_address+$_.virtual_size) -and ($_.characteristics-band 0x20000000)-ne 0})
 if($functionSection.Count-ne 1){throw 'Export RVA is not backed by one executable section.'}
 $excRva=ReadU32 $Image ($dd+24);$excSize=ReadU32 $Image ($dd+28)
 if($excRva-ne $pdata[0].virtual_address -or $excSize-ne 156 -or $excSize%12-ne 0){throw 'Exception directory does not map to expected 13-entry .pdata extent.'}
 $po=RvaToOffset $excRva $sections.ToArray() $sizeHeaders
 [byte[]]$pb=[byte[]]::new($excSize);[Array]::Copy($Image,$po,$pb,0,$excSize)
 if((HashBytes $pb)-ne 'ee8fc13d0c404cf1ca62cc15dd30966af6ca9fa93ab8415e59edc55dd135f5f2'){throw '.pdata bytes hash differs from accepted A inventory.'}
 $xo=[int]$xdata[0].raw_pointer;$xlen=[int]$xdata[0].virtual_size
 [byte[]]$xb=[byte[]]::new($xlen);[Array]::Copy($Image,$xo,$xb,0,$xlen)
 if($xlen-ne 156 -or (HashBytes $xb)-ne '3c039ee3777eeb7daf3f148e8a39ad92984121f76b7281f8f94c6ecd7fda7199'){throw '.xdata extent or hash differs from accepted A inventory.'}
 $functions=[Collections.Generic.List[object]]::new();$lastEnd=[uint32]0
 for($i=0;$i-lt 13;$i++){
  $off=$po+$i*12;$begin=ReadU32 $Image $off;$endRva=ReadU32 $Image ($off+4);$unwindRva=ReadU32 $Image ($off+8)
  if($begin-ge $endRva -or $begin-lt $text[0].virtual_address -or $endRva-gt ($text[0].virtual_address+$text[0].virtual_size) -or ($i-gt 0 -and $begin-lt $lastEnd)){throw "Invalid/overlapping RUNTIME_FUNCTION $i"}
  if($unwindRva-lt $xdata[0].virtual_address -or $unwindRva-ge ($xdata[0].virtual_address+$xdata[0].virtual_size) -or (($unwindRva -band 3)-ne 0)){throw "Unwind RVA is outside/alignment-invalid for xdata $i"}
  $uo=RvaToOffset $unwindRva $sections.ToArray() $sizeHeaders
  $v=$Image[$uo];$version=$v-band 7;$flags=$v-shr 3;$prolog=$Image[$uo+1];$codeCount=$Image[$uo+2];$frame=$Image[$uo+3]
  $slotCount=(([int]$codeCount+1) -band 0xFFFFFFFE)
  $recordBytes=4+$slotCount*2
  if($version-ne 1 -or $flags-ne 0 -or $prolog-gt ($endRva-$begin) -or ($unwindRva+$recordBytes)-gt ($xdata[0].virtual_address+$xdata[0].virtual_size)){throw "Malformed UNWIND_INFO header/extent for runtime function $i"}
  $functions.Add([pscustomobject]@{begin=$begin;end=$endRva;unwind=$unwindRva;version=$version;flags=$flags;prolog=$prolog;code_slots=$codeCount;frame=$frame;record_bytes=$recordBytes})
  $lastEnd=$endRva
 }
 return [ordered]@{schema='rea61b2-e35c-pe-audit/1';dll_sha256=(HashBytes $Image);dll_bytes=$Image.Length;machine='0x8664';optional_header='PE32+';dll_characteristic=$true;sections=@($sections.ToArray());normal_imports_absent=$true;delay_imports_absent=$true;clr_imports_absent=$true;export=$exportName;export_count=1;export_rva=$functionRvaValue;export_section=$functionSection[0].name;pdata_entries=13;pdata_sha256=(HashBytes $pb);xdata_virtual_bytes=$xlen;xdata_sha256=(HashBytes $xb);runtime_functions=$functions.ToArray()}
}
function NewDelegate{
 $an=[Reflection.AssemblyName]::new('E35CNativeDelegate')
 $ab=[Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly($an,[Reflection.Emit.AssemblyBuilderAccess]::Run)
 $m=$ab.DefineDynamicModule('E35CDelegateModule')
 $t=$m.DefineType('E35CFourCountedSlots',[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Class -bor [Reflection.TypeAttributes]::Sealed,[MulticastDelegate])
 $ca=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::RTSpecialName
 $ctor=$t.DefineConstructor($ca,[Reflection.CallingConventions]::Standard,[Type[]]@([object],[IntPtr]));$ctor.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
 $ia=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::Virtual
 $inv=$t.DefineMethod('Invoke',$ia,[int],[Type[]]@([IntPtr],[UInt32],[IntPtr],[UInt32]));$inv.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
 $ac=[Runtime.InteropServices.UnmanagedFunctionPointerAttribute].GetConstructor([Type[]]@([Runtime.InteropServices.CallingConvention]))
 $t.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($ac,[object[]]@([Runtime.InteropServices.CallingConvention]::Winapi)))
 return $t.CreateType()
}
function NewSpan([byte[]]$Initial,[int]$Logical,[bool]$CopySource){
 $pre=64;$post=65536;$total=$pre+[Math]::Max(1,$Logical)+$post
 $base=[Runtime.InteropServices.Marshal]::AllocHGlobal($total)
 if($base-eq [IntPtr]::Zero){throw 'AllocHGlobal returned null.'}
 for($i=0;$i-lt $total;$i++){[Runtime.InteropServices.Marshal]::WriteByte($base,$i,[byte]0xA5)}
 $data=[IntPtr]::Add($base,$pre)
 if($CopySource -and $Initial.Length-gt 0){[Runtime.InteropServices.Marshal]::Copy($Initial,0,$data,$Initial.Length)}
 $span=[pscustomobject]@{base=$base;data=$data;total=$total;logical=[Math]::Max(1,$Logical);prefix=$pre;suffix=$post;copy_source=$CopySource}
 $script:allocations.Add($span)
 return $span
}
function ReadPointer([IntPtr]$Pointer,[int]$Length){
 [byte[]]$b=[byte[]]::new([Math]::Max(0,$Length))
 if($Length-gt 0){[Runtime.InteropServices.Marshal]::Copy($Pointer,$b,0,$Length)}
 return ,$b
}
function RegionSentinel([IntPtr]$Pointer,[int]$Offset,[int]$Length){
 for($i=0;$i-lt $Length;$i++){if([Runtime.InteropServices.Marshal]::ReadByte($Pointer,$Offset+$i)-ne 0xA5){return $false}}
 return $true
}
function CaptureRegion([string]$Root,[string]$Relative,[IntPtr]$Pointer,[int]$Length){
 [byte[]]$b=ReadPointer $Pointer $Length
 WriteBytes (Join-Path $Root $Relative) $b
 $clean=$true;foreach($v in $b){if($v-ne 0xA5){$clean=$false;break}}
 return [pscustomobject]@{path=$Relative;bytes=$b.Length;sha256=(HashBytes $b);sentinel_untouched=$clean}
}
function InvokeC([object]$Case,[int]$Index,[string]$Root){
 $inSpan=$null;$outSpan=$null;$ip=[IntPtr]::Zero;$op=[IntPtr]::Zero;$ipText='NULL';$opText='NULL'
 try{
  if(-not $Case.null_input){
   $inSpan=NewSpan -Initial ([byte[]]$Case.source) -Logical ([Math]::Max(1,$Case.source_length)) -CopySource $true
   $ip=$inSpan.data;$ipText='0x{0:X16}' -f [uint64]$ip.ToInt64()
  }
  if(-not $Case.null_output){
   $outSpan=NewSpan -Initial ([byte[]]::new(0)) -Logical ([Math]::Max(1,$Case.capacity)) -CopySource $false
   $op=$outSpan.data;$opText='0x{0:X16}' -f [uint64]$op.ToInt64()
  }
  $ia=[uint64]0;$oa=[uint64]0
  if($ip-ne [IntPtr]::Zero){$ia=[uint64]$ip.ToInt64();if($ia-le 4294967295){throw "Input pointer below 4 GiB call $Index"}}
  if($op-ne [IntPtr]::Zero){$oa=[uint64]$op.ToInt64();if($oa-le 4294967295){throw "Output pointer below 4 GiB call $Index"}}
  $disjoint=$true
  if($null-ne $inSpan -and $null-ne $outSpan){
   $inEnd=[uint64]$inSpan.base.ToInt64()+[uint64]$inSpan.total
   $outEnd=[uint64]$outSpan.base.ToInt64()+[uint64]$outSpan.total
   $disjoint=($inEnd-le [uint64]$outSpan.base.ToInt64() -or $outEnd-le [uint64]$inSpan.base.ToInt64())
   if(-not $disjoint){throw "Input/output allocation overlap at call $Index"}
  }
  $script:progress.Add((ConvertTo-Json -Compress ([ordered]@{event='before';index=$Index;lane=$Case.lane;case_id=$Case.case_id;mode=$Case.mode;input_pointer=$ipText;output_pointer=$opText;input_bytes=$Case.source_length;output_capacity=$Case.capacity})))
  [int]$ret=$script:delegate.Invoke($ip,[uint32]$Case.source_length,$op,[uint32]$Case.capacity)
  $script:progress.Add((ConvertTo-Json -Compress ([ordered]@{event='returned';index=$Index;return=$ret})))
  [byte[]]$actual=[byte[]]::new(0)
  if($null-ne $outSpan){$actual=ReadPointer $op $Case.capacity}
  $srcAfter=[byte[]]::new(0)
  if($null-ne $inSpan){$srcAfter=ReadPointer $ip $Case.source_length}
  $sourceOk=($null-eq $inSpan -or (HashBytes $srcAfter)-eq $Case.source_sha256)
  $zeroLengthInputSentinel=($null-eq $inSpan -or $Case.source_length-ne 0 -or [Runtime.InteropServices.Marshal]::ReadByte($ip,0)-eq 0xA5)
  $zeroCapacityOutputSentinel=($null-eq $outSpan -or $Case.capacity-ne 0 -or [Runtime.InteropServices.Marshal]::ReadByte($op,0)-eq 0xA5)
  $inputGuard=$true;$outputGuard=$true;$tail=$true
  $inputPrefixEvidence=$null;$inputSuffixEvidence=$null;$outputPrefixEvidence=$null;$outputSuffixEvidence=$null
  $inputZeroProbePath='';$outputZeroProbePath=''
  if($null-ne $inSpan){
   $inputGuard=(RegionSentinel $inSpan.base 0 $inSpan.prefix) -and (RegionSentinel $inSpan.base ($inSpan.prefix+$inSpan.logical) $inSpan.suffix)
   $inputPrefixEvidence=CaptureRegion $Root ('memory/call-{0:D3}-input-prefix.bin' -f $Index) $inSpan.base $inSpan.prefix
   $inputSuffixEvidence=CaptureRegion $Root ('memory/call-{0:D3}-input-suffix.bin' -f $Index) ([IntPtr]::Add($inSpan.data,$inSpan.logical)) $inSpan.suffix
   if($Case.source_length-eq 0){$inputZeroProbePath=('memory/call-{0:D3}-input-zero-probe.bin' -f $Index);$null=CaptureRegion $Root $inputZeroProbePath $ip 1}
  }
  if($null-ne $outSpan){
   $outputGuard=(RegionSentinel $outSpan.base 0 $outSpan.prefix) -and (RegionSentinel $outSpan.base ($outSpan.prefix+$outSpan.logical) $outSpan.suffix)
   $outputPrefixEvidence=CaptureRegion $Root ('memory/call-{0:D3}-output-prefix.bin' -f $Index) $outSpan.base $outSpan.prefix
   $outputSuffixEvidence=CaptureRegion $Root ('memory/call-{0:D3}-output-suffix.bin' -f $Index) ([IntPtr]::Add($outSpan.data,$outSpan.logical)) $outSpan.suffix
   if($Case.capacity-eq 0){$outputZeroProbePath=('memory/call-{0:D3}-output-zero-probe.bin' -f $Index);$null=CaptureRegion $Root $outputZeroProbePath $op 1}
   for($i=$Case.expected_written_length;$i-lt $Case.capacity;$i++){if($actual[$i]-ne 0xA5){$tail=$false;break}}
  }
  if($ret-ne $Case.expected_return -or -not $sourceOk -or -not $zeroLengthInputSentinel -or -not $zeroCapacityOutputSentinel -or -not $inputGuard -or -not $outputGuard -or -not $tail){throw "C memory/return invariant failure at $Index ($($Case.case_id))"}
  $ok=$true
  if($Case.expected_class-eq 'no-write'){
   if(@($actual|Where-Object{$_-ne 0xA5}).Count-gt 0){$ok=$false}
  }elseif($Case.expected_class-eq 'b2_success'){
   if($actual.Length-ne $Case.capacity -or $actual.Length-lt 36){$ok=$false}else{
    [uint32[]]$h=ReadU32Header $actual
    if(($h-join ',')-ne ($Case.expected_header-join ',') -or $h[3]-ne $Case.expected_token_count){$ok=$false}
    $rlen=[int]$h[3]*24
    [byte[]]$records=[byte[]]::new($rlen);[Array]::Copy($actual,36,$records,0,$rlen)
    if((HashBytes $records)-ne $Case.expected_token_sha256){$ok=$false}
    $eofCount=0
    for($i=0;$i-lt $h[3];$i++){
     $o=36+$i*24;$kind=ReadU32 $actual $o;$flags=ReadU32 $actual ($o+4);$off=ReadU32 $actual ($o+8);$len=ReadU32 $actual ($o+12);$line=ReadU32 $actual ($o+16);$col=ReadU32 $actual ($o+20)
     if($flags-ne 0 -or $off-gt $Case.source_length -or $len-gt ($Case.source_length-$off) -or $line-eq 0 -or $col-eq 0 -or $kind-gt 28){$ok=$false}
     if($kind-eq 0){$eofCount++;if($i-ne ($h[3]-1) -or $len-ne 0){$ok=$false}}
    }
    if($eofCount-ne 1){$ok=$false}
   }
  }elseif($Case.expected_written_length-gt 0){
   if($actual.Length-lt $Case.expected_written_length){$ok=$false}else{
    [byte[]]$prefix=[byte[]]::new($Case.expected_written_length);[Array]::Copy($actual,0,$prefix,0,$prefix.Length)
    if($null-eq $Case.expected_bytes -or $Case.expected_bytes.Length-ne $prefix.Length){$ok=$false}
    elseif(-not (EqualBytes $prefix ([byte[]]$Case.expected_bytes))){$ok=$false}
    if($prefix.Length-ge 36 -and $null-ne $Case.expected_header){
     [uint32[]]$h=ReadU32Header $prefix;if(($h-join ',')-ne ($Case.expected_header-join ',')){$ok=$false}
    }
   }
  }
  $rel='responses/call-{0:D3}.bin' -f $Index
  WriteBytes (Join-Path $Root $rel) $actual
  $row=[pscustomobject]@{
   index=$Index;lane=$Case.lane;case_id=$Case.case_id;mode=$Case.mode;source_path=$Case.source_path
   source_bytes=$Case.source_length;source_sha256=$Case.source_sha256;capacity=$Case.capacity
   input_pointer=$ipText;output_pointer=$opText;non_null_pointers_above_4gib=(($ip-eq [IntPtr]::Zero -or $ia-gt 4294967295)-and($op-eq [IntPtr]::Zero -or $oa-gt 4294967295))
   input_allocation_base=$(if($null-ne $inSpan){'0x{0:X16}' -f [uint64]$inSpan.base.ToInt64()}else{'NULL'})
   output_allocation_base=$(if($null-ne $outSpan){'0x{0:X16}' -f [uint64]$outSpan.base.ToInt64()}else{'NULL'})
   input_allocation_bytes=$(if($null-ne $inSpan){$inSpan.total}else{0});output_allocation_bytes=$(if($null-ne $outSpan){$outSpan.total}else{0})
   input_prefix_bytes=$(if($null-ne $inSpan){$inSpan.prefix}else{0});input_suffix_bytes=$(if($null-ne $inSpan){$inSpan.suffix}else{0})
   output_prefix_bytes=$(if($null-ne $outSpan){$outSpan.prefix}else{0});output_suffix_bytes=$(if($null-ne $outSpan){$outSpan.suffix}else{0})
   input_prefix_guard_path=$(if($null-ne $inputPrefixEvidence){$inputPrefixEvidence.path}else{''});input_prefix_guard_sha256=$(if($null-ne $inputPrefixEvidence){$inputPrefixEvidence.sha256}else{''})
   input_suffix_guard_path=$(if($null-ne $inputSuffixEvidence){$inputSuffixEvidence.path}else{''});input_suffix_guard_sha256=$(if($null-ne $inputSuffixEvidence){$inputSuffixEvidence.sha256}else{''})
   output_prefix_guard_path=$(if($null-ne $outputPrefixEvidence){$outputPrefixEvidence.path}else{''});output_prefix_guard_sha256=$(if($null-ne $outputPrefixEvidence){$outputPrefixEvidence.sha256}else{''})
   output_suffix_guard_path=$(if($null-ne $outputSuffixEvidence){$outputSuffixEvidence.path}else{''});output_suffix_guard_sha256=$(if($null-ne $outputSuffixEvidence){$outputSuffixEvidence.sha256}else{''})
   input_zero_probe_path=$inputZeroProbePath;output_zero_probe_path=$outputZeroProbePath
   disjoint=$disjoint;native_return=$ret;expected_return=$Case.expected_return;output_bytes=$actual.Length
   output_path=$rel;output_sha256=(HashBytes $actual);expected_class=$Case.expected_class
   expected_written_length=$Case.expected_written_length;expected_token_count=$Case.expected_token_count
   expected_token_sha256=$Case.expected_token_sha256;source_immutable=$sourceOk;source_after_bytes=$srcAfter.Length;source_after_sha256=(HashBytes $srcAfter);zero_length_input_sentinel_untouched=$zeroLengthInputSentinel;zero_capacity_output_sentinel_untouched=$zeroCapacityOutputSentinel;input_guard_untouched=$inputGuard
   output_guard_untouched=$outputGuard;unused_tail_untouched=$tail;passed=$ok
  }
  if(-not $ok){throw "Response mismatch at call $Index ($($Case.lane)/$($Case.case_id)/$($Case.mode))"}
  $script:progress.Add((ConvertTo-Json -Compress ([ordered]@{event='passed';index=$Index})))
  return $row
 }finally{
  # Keep every allocation live through the complete 221-call lane. This prevents
  # allocator address reuse and makes the global 438-pointer uniqueness assertion meaningful.
 }
function RunSuites{
 $tests=@(
  [pscustomobject]@{name='pe-dll-exports';path='Tests/Test-PeDllExports.ps1';expected=26},
  [pscustomobject]@{name='pe-dll-host-invocation';path='Tests/Test-PeDllHostInvocation.ps1';expected=33},
  [pscustomobject]@{name='string-pointer-length-abi';path='Tests/Test-StringPointerLengthAbi.ps1';expected=11},
  [pscustomobject]@{name='stage7a';path='Test.ps1';expected=23}
 )
 $total=0
 foreach($test in $tests){
  $path=Join-Path $CompilerRoot $test.path;$log=Join-Path $EvidenceRoot ("compiler-"+$test.name+".log")
  if(-not(Test-Path $path -PathType Leaf)){throw "Missing pinned Compiler regression $($test.path)"}
  try{$out=& $path 2>&1 | Out-String}catch{throw "Compiler suite $($test.name) failed: $($_.Exception.Message)"}
  [IO.File]::WriteAllText($log,$out,$script:utf8)
  $passed=([regex]::Matches($out,'(?m)^PASS:')).Count
  $failed=([regex]::Matches($out,'(?m)^FAIL:')).Count
  if($passed-ne $test.expected -or $failed-ne 0){throw "Compiler suite $($test.name) $passed/$($test.expected), failures=$failed"}
  $total+=$passed;$script:suites.Add([pscustomobject]@{suite=$test.name;passed=$passed;required=$test.expected;failed=$failed;log=(Split-Path $log -Leaf)})
 }
 if($total-ne 93 -or $script:suites.Count-ne 4){throw "Compiler regressions not 93/93: $total"}
 return $total
}
function VerifyPhase1Zip([string]$Path){
 if(-not(Test-Path $Path -PathType Leaf)){throw 'C Phase1 zip missing.'}
 $map=ReadZip (ReadBytes $Path);$rows=CheckManifest $map 'c-phase1-manifest.tsv'
 $report=ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($map['C-Phase1.json']))
 if($report.disposition-ne 'PASS_E3_5C_PREFLIGHT_ONLY' -or $report.native_invocations-ne 0 -or $report.engine_head-ne $script:head -or $report.b_run_id-ne $script:bRun -or $report.b_head-ne $script:bHead){throw 'C Phase1 transport/report identity mismatch.'}
 $dir=Join-Path $EvidenceRoot 'phase1-extracted';if(Test-Path $dir){Remove-Item $dir -Recurse -Force};New-Item -ItemType Directory -Path $dir -Force|Out-Null
 CopyMap $map $dir
 return $dir
}
function RunReplay{
 if($env:RUNNER_OS-ne 'Windows' -or $env:RUNNER_ARCH-ne 'X64' -or -not [Environment]::Is64BitProcess -or [Environment]::OSVersion.Version.Build-ne 20348){throw 'C replay requires Windows Server 2022 AMD64.'}
 $phase=VerifyPhase1Zip $Phase1Zip
 $root=Join-Path $EvidenceRoot 'review';if(Test-Path $root){Remove-Item $root -Recurse -Force};New-Item -ItemType Directory -Path $root -Force|Out-Null
 $candidate=[IO.File]::ReadAllBytes((Join-Path $phase 'B-candidate.zip'))
 if($candidate.Length-ne $script:bInnerBytes -or (HashBytes $candidate)-ne $script:bInner){throw 'Transferred B candidate package differs from immutable B artifact.'}
 $bmap=ReadZip $candidate;$null=CheckManifest $bmap 'evidence-manifest.tsv' 444
 [byte[]]$dll=$bmap['A-DLL.dll'];$pe=AuditPe $dll
 $null=RunSuites
 WriteJson (Join-Path $root 'C-Downloaded-DLL-PE-Unwind-Audit.json') $pe
 WriteBytes (Join-Path $root 'B-candidate.zip') $candidate
 WriteBytes (Join-Path $root 'B-independent-inspection.json') (ReadBytes (Join-Path $phase 'B-inspection.json'))
 WriteJson (Join-Path $root 'B-provenance.json') (ReadJson (Join-Path $phase 'B-provenance.json'))
 WriteBytes (Join-Path $root 'A-DLL.dll') $dll
 $matrix=BuildCMatrix $root
 Write-Host 'E3.5-C: independently reconstructed 221 calls from normative corpus and original E3.2-E3.4 event corpora.'
 $dllPath=Join-Path $root 'A-DLL.dll'
 if((HashFile $dllPath)-ne $script:dllSha){throw 'C refuses any DLL other than exact B-downloaded A bytes.'}
 $script:module=[Runtime.InteropServices.NativeLibrary]::Load($dllPath)
 $addr=[Runtime.InteropServices.NativeLibrary]::GetExport($script:module,$script:export)
 if($addr-eq [IntPtr]::Zero){throw 'C named native export not found.'}
 $script:delegate=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($addr,(NewDelegate))
 $index=0
 foreach($case in $matrix){$index++;$row=InvokeC $case $index $root;$script:ledger.Add($row)}
 if($index-ne 221 -or $script:ledger.Count-ne 221 -or @($script:ledger|Where-Object{-not $_.passed}).Count-ne 0){throw 'C native replay is not 221/221.'}
 $allPointers=@(@($script:ledger|ForEach-Object{$_.input_pointer,$_.output_pointer}|Where-Object{$_-ne 'NULL'})|Sort-Object -Unique)
 $expectedPointers=@($script:ledger|Where-Object{$_.input_pointer-ne 'NULL'}).Count+@($script:ledger|Where-Object{$_.output_pointer-ne 'NULL'}).Count
 if($allPointers.Count-ne $expectedPointers){throw 'C replay reused a non-null pointer allocation.'}
 $b2=@($script:ledger|Where-Object{$_.lane-eq 'B2'}).Count;$proj=@($script:ledger|Where-Object{$_.lane-eq 'PROJECTION'}).Count;$bound=@($script:ledger|Where-Object{$_.lane-eq 'BOUNDARY'}).Count
 if($b2-ne 44 -or $proj-ne 162 -or $bound-ne 15){throw 'C replay lane population differs from 44/162/15.'}
 WriteJson (Join-Path $root 'C-native-call-ledger.json') $script:ledger.ToArray()
 [IO.File]::WriteAllLines((Join-Path $root 'C-native-call-progress.jsonl'),[string[]]$script:progress.ToArray(),$script:utf8)
 WriteJson (Join-Path $root 'C-Compiler-Suite-Results.json') $script:suites.ToArray()
 $report=[ordered]@{
  schema='rea61b2-e35c-independent-review/1';disposition='PASS_E3_5C_NATIVE_REPLAY_PENDING_DOWNLOADED_REVIEW_INSPECTION'
  c_head=$script:head;b_run_id=$script:bRun;b_head=$script:bHead;b_candidate_artifact_id=$script:bArtifact
  b_candidate_outer_sha256=$script:bOuter;b_candidate_inner_sha256=$script:bInner;b_independent_inspection_artifact_id=$script:bInspectArtifact
  dll_sha256=$script:dllSha;dll_bytes=$script:dllBytes;pe_unwind_audit='PASS';runtime_functions=13
  environment='Windows Server 2022 build 20348 AMD64';native_calls=221;passed=221;failed=0
  normative_calls=$b2;projection_calls=$proj;boundary_calls=$bound;unique_nonnull_pointers=$allPointers.Count
  projection_rows=81;projection_unique_raw_inputs=80;accepted_overlays=9;projection_success=54;projection_diagnostics=27;projection_success_records=267
  compiler_regressions='93/93';compiler_suites=$script:suites.ToArray()
  expected_reconstruction='Independent B2 corpus headers/counts/record SHA; full response bytes rebuilt from original E3.2/E3.3/E3.4 event corpora and nine overlays; independently constructed T01-T15 boundaries.'
  e3_5_c_independent_qualified=$false;e3_5_accepted=$false;e3_aggregate_accepted=$false;e4_authorized=$false
 }
 WriteJson (Join-Path $root 'C-IndependentReview.json') $report
 $reviewPath=Join-Path $EvidenceRoot 'REA6.1B.2-E3.5-Independent-Review.zip'
 $pkg=CreateClosedZip $root $reviewPath 'c-review-manifest.tsv'
 Write-Host "E3.5-C 221-call replay PASS; review package SHA $($pkg.sha256); manifest rows=$($pkg.manifest_rows)"
}
function VerifySentinelSnapshot([hashtable]$Map,[string]$Path,[string]$Digest,[int]$ExpectedLength,[string]$Label){
 if([string]::IsNullOrEmpty($Path) -or -not $Map.ContainsKey($Path)){throw "Missing $Label guard snapshot."}
 [byte[]]$b=$Map[$Path]
 if($b.Length-ne $ExpectedLength -or (HashBytes $b)-ne $Digest){throw "$Label guard snapshot length/hash mismatch."}
 foreach($v in $b){if($v-ne 0xA5){throw "$Label guard snapshot contains a modified canary."}}
 return $true
}
function ParseAddress([string]$Text,[string]$Label){
 if($Text -notmatch '^0x[0-9A-Fa-f]{16}
 $key="$($Case.lane)|$($Case.case_id)|$($Case.mode)"
 if($Row.lane-ne $Case.lane -or $Row.case_id-ne $Case.case_id -or $Row.mode-ne $Case.mode -or $Row.source_sha256-ne $Case.source_sha256 -or $Row.source_path-ne $Case.source_path -or $Row.capacity-ne $Case.capacity -or $Row.expected_return-ne $Case.expected_return -or $Row.native_return-ne $Case.expected_return -or -not $Row.passed){throw "C ledger identity/result mismatch: $key"}
 if(-not $Row.source_immutable -or -not $Row.zero_length_input_sentinel_untouched -or -not $Row.zero_capacity_output_sentinel_untouched -or -not $Row.input_guard_untouched -or -not $Row.output_guard_untouched -or -not $Row.unused_tail_untouched -or -not $Row.disjoint -or -not $Row.non_null_pointers_above_4gib){throw "C memory invariant did not persist: $key"}
 if(-not $Map.ContainsKey($Case.source_path) -or $Map[$Case.source_path].Length-ne $Case.source_length -or (HashBytes $Map[$Case.source_path])-ne $Case.source_sha256){throw "C frozen source payload mismatch: $key"}
 if($Row.source_after_bytes-ne $Case.source_length -or $Row.source_after_sha256-ne $Case.source_sha256){throw "C post-call source digest/length mismatch: $key"}
 $inBase=[uint64]0;$inPtr=[uint64]0;$outBase=[uint64]0;$outPtr=[uint64]0;$inEnd=[uint64]0;$outEnd=[uint64]0
 if($Case.null_input){
  if($Row.input_pointer-ne 'NULL' -or $Row.input_allocation_base-ne 'NULL' -or $Row.input_allocation_bytes-ne 0 -or $Row.input_prefix_guard_path -or $Row.input_suffix_guard_path){throw "C null-input allocation evidence mismatch: $key"}
 }else{
  $inPtr=ParseAddress $Row.input_pointer 'input';$inBase=ParseAddress $Row.input_allocation_base 'input allocation base'
  $inTotal=64+[Math]::Max(1,[int]$Case.source_length)+65536
  if($inPtr-le 4294967295 -or $inBase-le 4294967295 -or $inPtr-ne ($inBase+64) -or $Row.input_allocation_bytes-ne $inTotal -or $Row.input_prefix_bytes-ne 64 -or $Row.input_suffix_bytes-ne 65536){throw "C input span geometry mismatch: $key"}
  $inEnd=$inBase+[uint64]$inTotal
  $null=VerifySentinelSnapshot $Map $Row.input_prefix_guard_path $Row.input_prefix_guard_sha256 64 "$key input prefix"
  $null=VerifySentinelSnapshot $Map $Row.input_suffix_guard_path $Row.input_suffix_guard_sha256 65536 "$key input suffix"
  if($Case.source_length-eq 0){
   if(-not $Row.input_zero_probe_path -or -not $Map.ContainsKey($Row.input_zero_probe_path) -or $Map[$Row.input_zero_probe_path].Length-ne 1 -or $Map[$Row.input_zero_probe_path][0]-ne 0xA5){throw "C empty-input logical sentinel mismatch: $key"}
  }elseif($Row.input_zero_probe_path){throw "Unexpected C empty-input probe: $key"}
 }
 if($Case.null_output){
  if($Row.output_pointer-ne 'NULL' -or $Row.output_allocation_base-ne 'NULL' -or $Row.output_allocation_bytes-ne 0 -or $Row.output_prefix_guard_path -or $Row.output_suffix_guard_path){throw "C null-output allocation evidence mismatch: $key"}
 }else{
  $outPtr=ParseAddress $Row.output_pointer 'output';$outBase=ParseAddress $Row.output_allocation_base 'output allocation base'
  $outTotal=64+[Math]::Max(1,[int]$Case.capacity)+65536
  if($outPtr-le 4294967295 -or $outBase-le 4294967295 -or $outPtr-ne ($outBase+64) -or $Row.output_allocation_bytes-ne $outTotal -or $Row.output_prefix_bytes-ne 64 -or $Row.output_suffix_bytes-ne 65536){throw "C output span geometry mismatch: $key"}
  $outEnd=$outBase+[uint64]$outTotal
  $null=VerifySentinelSnapshot $Map $Row.output_prefix_guard_path $Row.output_prefix_guard_sha256 64 "$key output prefix"
  $null=VerifySentinelSnapshot $Map $Row.output_suffix_guard_path $Row.output_suffix_guard_sha256 65536 "$key output suffix"
  if($Case.capacity-eq 0){
   if(-not $Row.output_zero_probe_path -or -not $Map.ContainsKey($Row.output_zero_probe_path) -or $Map[$Row.output_zero_probe_path].Length-ne 1 -or $Map[$Row.output_zero_probe_path][0]-ne 0xA5){throw "C zero-capacity output logical sentinel mismatch: $key"}
  }elseif($Row.output_zero_probe_path){throw "Unexpected C zero-capacity output probe: $key"}
 }
 $rangesDisjoint=$true
 if(-not $Case.null_input -and -not $Case.null_output){$rangesDisjoint=($inEnd-le $outBase -or $outEnd-le $inBase)}
 if($rangesDisjoint-ne [bool]$Row.disjoint){throw "C allocation-range disjointness cannot be reproduced: $key"}
 if($Row.source_after_bytes-ne $Case.source_length -or $Row.source_after_sha256-ne $Case.source_sha256){throw "C post-call source digest/length mismatch: $key"}
 $inBase=[uint64]0;$inPtr=[uint64]0;$outBase=[uint64]0;$outPtr=[uint64]0;$inEnd=[uint64]0;$outEnd=[uint64]0
 if($Case.null_input){
  if($Row.input_pointer-ne 'NULL' -or $Row.input_allocation_base-ne 'NULL' -or $Row.input_allocation_bytes-ne 0 -or $Row.input_prefix_guard_path -or $Row.input_suffix_guard_path){throw "C null-input allocation evidence mismatch: $key"}
 }else{
  $inPtr=ParseAddress $Row.input_pointer 'input';$inBase=ParseAddress $Row.input_allocation_base 'input allocation base'
  $inTotal=64+[Math]::Max(1,[int]$Case.source_length)+65536
  if($inPtr-le 4294967295 -or $inBase-le 4294967295 -or $inPtr-ne ($inBase+64) -or $Row.input_allocation_bytes-ne $inTotal -or $Row.input_prefix_bytes-ne 64 -or $Row.input_suffix_bytes-ne 65536){throw "C input span geometry mismatch: $key"}
  $inEnd=$inBase+[uint64]$inTotal
  $null=VerifySentinelSnapshot $Map $Row.input_prefix_guard_path $Row.input_prefix_guard_sha256 64 "$key input prefix"
  $null=VerifySentinelSnapshot $Map $Row.input_suffix_guard_path $Row.input_suffix_guard_sha256 65536 "$key input suffix"
  if($Case.source_length-eq 0){
   if(-not $Row.input_zero_probe_path -or -not $Map.ContainsKey($Row.input_zero_probe_path) -or $Map[$Row.input_zero_probe_path].Length-ne 1 -or $Map[$Row.input_zero_probe_path][0]-ne 0xA5){throw "C empty-input logical sentinel mismatch: $key"}
  }elseif($Row.input_zero_probe_path){throw "Unexpected C empty-input probe: $key"}
 }
 if($Case.null_output){
  if($Row.output_pointer-ne 'NULL' -or $Row.output_allocation_base-ne 'NULL' -or $Row.output_allocation_bytes-ne 0 -or $Row.output_prefix_guard_path -or $Row.output_suffix_guard_path){throw "C null-output allocation evidence mismatch: $key"}
 }else{
  $outPtr=ParseAddress $Row.output_pointer 'output';$outBase=ParseAddress $Row.output_allocation_base 'output allocation base'
  $outTotal=64+[Math]::Max(1,[int]$Case.capacity)+65536
  if($outPtr-le 4294967295 -or $outBase-le 4294967295 -or $outPtr-ne ($outBase+64) -or $Row.output_allocation_bytes-ne $outTotal -or $Row.output_prefix_bytes-ne 64 -or $Row.output_suffix_bytes-ne 65536){throw "C output span geometry mismatch: $key"}
  $outEnd=$outBase+[uint64]$outTotal
  $null=VerifySentinelSnapshot $Map $Row.output_prefix_guard_path $Row.output_prefix_guard_sha256 64 "$key output prefix"
  $null=VerifySentinelSnapshot $Map $Row.output_suffix_guard_path $Row.output_suffix_guard_sha256 65536 "$key output suffix"
  if($Case.capacity-eq 0){
   if(-not $Row.output_zero_probe_path -or -not $Map.ContainsKey($Row.output_zero_probe_path) -or $Map[$Row.output_zero_probe_path].Length-ne 1 -or $Map[$Row.output_zero_probe_path][0]-ne 0xA5){throw "C zero-capacity output logical sentinel mismatch: $key"}
  }elseif($Row.output_zero_probe_path){throw "Unexpected C zero-capacity output probe: $key"}
 }
 $rangesDisjoint=$true
 if(-not $Case.null_input -and -not $Case.null_output){$rangesDisjoint=($inEnd-le $outBase -or $outEnd-le $inBase)}
 if($rangesDisjoint-ne [bool]$Row.disjoint){throw "C allocation-range disjointness cannot be reproduced: $key"}
 if(-not $Map.ContainsKey($Row.output_path)){throw "C response payload absent: $key"}
 [byte[]]$actual=$Map[$Row.output_path]
 if($actual.Length-ne $Row.output_bytes -or (HashBytes $actual)-ne $Row.output_sha256){throw "C response payload hash/length mismatch: $key"}
 $expectedAllocationBytes=if($Case.null_output){0}else{$Case.capacity}
 if($actual.Length-ne $expectedAllocationBytes){throw "C output allocation length mismatch: $key"}
 for($i=$Case.expected_written_length;$i-lt $actual.Length;$i++){if($actual[$i]-ne 0xA5){throw "C output tail canary mismatch: $key"}}
 if($Case.expected_class-eq 'no-write'){
  foreach($v in $actual){if($v-ne 0xA5){throw "C no-write response changed bytes: $key"}}
 }elseif($Case.expected_class-eq 'b2_success'){
  if($actual.Length-lt 36){throw "C B2 success response shorter than header: $key"}
  [uint32[]]$h=ReadU32Header $actual
  if(($h-join ',')-ne ($Case.expected_header-join ',') -or $h[3]-ne $Case.expected_token_count){throw "C B2 header mismatch: $key"}
  $rlen=[int]$h[3]*24;[byte[]]$records=[byte[]]::new($rlen);[Array]::Copy($actual,36,$records,0,$rlen)
  if((HashBytes $records)-ne $Case.expected_token_sha256){throw "C B2 normative token-record digest mismatch: $key"}
  $eof=0
  for($i=0;$i-lt $h[3];$i++){
   $o=36+$i*24;$kind=ReadU32 $actual $o;$flags=ReadU32 $actual ($o+4);$off=ReadU32 $actual ($o+8);$len=ReadU32 $actual ($o+12);$line=ReadU32 $actual ($o+16);$col=ReadU32 $actual ($o+20)
   if($flags-ne 0 -or $off-gt $Case.source_length -or $len-gt ($Case.source_length-$off) -or $line-eq 0 -or $col-eq 0 -or $kind-gt 28){throw "C B2 token record invariant failed: $key/$i"}
   if($kind-eq 0){$eof++;if($i-ne ($h[3]-1) -or $len-ne 0){throw "C B2 EOF placement invalid: $key"}}
  }
  if($eof-ne 1){throw "C B2 EOF count invalid: $key"}
 }elseif($Case.expected_written_length-gt 0){
  [byte[]]$head=[byte[]]::new($Case.expected_written_length);[Array]::Copy($actual,0,$head,0,$head.Length)
  if(-not (EqualBytes $head ([byte[]]$Case.expected_bytes))){throw "C independently reconstructed bytes differ: $key"}
  if($null-ne $Case.expected_header){
   [uint32[]]$h=ReadU32Header $head
   if(($h-join ',')-ne ($Case.expected_header-join ',')){throw "C independently reconstructed SHL1 header differs: $key"}
  }
 }
 return $true
}
function RunInspect{
 if(-not(Test-Path $ReviewZip -PathType Leaf)){throw 'C downloaded review package is missing.'}
 $bytes=ReadBytes $ReviewZip;$map=ReadZip $bytes;$rows=CheckManifest $map 'c-review-manifest.tsv'
 $report=ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($map['C-IndependentReview.json']))
 if($report.disposition-ne 'PASS_E3_5C_NATIVE_REPLAY_PENDING_DOWNLOADED_REVIEW_INSPECTION' -or $report.b_run_id-ne $script:bRun -or $report.c_head-ne $script:head -or $report.b_head-ne $script:bHead -or $report.native_calls-ne 221 -or $report.passed-ne 221 -or $report.failed-ne 0 -or $report.compiler_regressions-ne '93/93' -or $report.dll_sha256-ne $script:dllSha){throw 'C review report does not prove exact independent replay.'}
 [byte[]]$dll=$map['A-DLL.dll']
 $pe=AuditPe $dll
 $savedPe=ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($map['C-Downloaded-DLL-PE-Unwind-Audit.json']))
 if($savedPe.dll_sha256-ne $pe.dll_sha256 -or $savedPe.pdata_sha256-ne $pe.pdata_sha256 -or $savedPe.xdata_sha256-ne $pe.xdata_sha256 -or $savedPe.runtime_functions.Count-ne 13){throw 'C PE/unwind audit does not independently reproduce.'}
 if((HashBytes $map['B-candidate.zip'])-ne $script:bInner){throw 'C package contains a different B candidate.'}
 $bmap=ReadZip $map['B-candidate.zip'];$null=CheckManifest $bmap 'evidence-manifest.tsv' 444
 if((HashBytes $bmap['A-DLL.dll'])-ne $script:dllSha -or -not (EqualBytes $dll $bmap['A-DLL.dll'])){throw 'C A DLL differs from exact B downloaded DLL.'}
 $inspection=ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($map['B-independent-inspection.json']))
 if($inspection.disposition-ne 'ACCEPT_E3_5B_PRIMARY_LANE' -or -not $inspection.e3_5_b_primary_qualified -or $inspection.native_invocations-ne 221){throw 'C B prerequisite evidence is not accepted.'}
 $null=VerifyFrozenInputs
 $expectedRoot=Join-Path $EvidenceRoot 'c-independent-inspector-expected'
 if(Test-Path $expectedRoot){Remove-Item $expectedRoot -Recurse -Force}
 New-Item -ItemType Directory -Path $expectedRoot -Force|Out-Null
 $expectedCases=BuildCMatrix $expectedRoot
 $ledger=ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($map['C-native-call-ledger.json']))
 if($ledger.Count-ne 221){throw "C ledger count mismatch: $($ledger.Count)"}
 $expected=@{};foreach($c in $expectedCases){$expected["$($c.lane)|$($c.case_id)|$($c.mode)"]=$c}
 $seen=@{};$lane=@{B2=0;PROJECTION=0;BOUNDARY=0};$pointers=@{}
 foreach($row in $ledger){
  $key="$($row.lane)|$($row.case_id)|$($row.mode)"
  if($seen.ContainsKey($key) -or -not $expected.ContainsKey($key)){throw "Duplicate/unexpected C replay key: $key"}
  $seen[$key]=$true;$case=$expected[$key]
  $null=VerifyStoredCall $case $row $map
  $lane[$row.lane]++
  foreach($p in @($row.input_pointer,$row.output_pointer)){
   if($p-ne 'NULL'){
    if([Convert]::ToUInt64($p.Substring(2),16)-le 4294967295){throw "C low pointer in downloaded evidence: $key"}
    if($pointers.ContainsKey($p)){throw "C pointer address reused: $p"};$pointers[$p]=$true
   }
  }
 }
 if($seen.Count-ne 221 -or $lane.B2-ne 44 -or $lane.PROJECTION-ne 162 -or $lane.BOUNDARY-ne 15 -or $pointers.Count-ne 438){throw 'C independent replay totals/pointer uniqueness mismatch.'}
 $progress=[Text.Encoding]::UTF8.GetString($map['C-native-call-progress.jsonl']) -split '\r?\n'|Where-Object{$_}
 $events=@($progress|ForEach-Object{ConvertFrom-Json $_})
 foreach($n in @('before','returned','passed')){if(@($events|Where-Object{$_.event-eq $n}).Count-ne 221){throw "C progress count mismatch: $n"}}
 $final=[ordered]@{
  schema='rea61b2-e35c-downloaded-review-inspection/1';disposition='ACCEPT_E3_5C_INDEPENDENT_REPLAY'
  c_head=$script:head;b_run_id=$script:bRun;b_head=$script:bHead;b_candidate_artifact_id=$script:bArtifact
  review_package_sha256=(HashBytes $bytes);review_package_bytes=$bytes.Length;manifest_rows=$rows
  native_calls=221;passed_calls=221;failed_calls=0;normative_calls=$lane.B2;projection_calls=$lane.PROJECTION;boundary_calls=$lane.BOUNDARY
  unique_nonnull_pointers=$pointers.Count;compiler_regressions='93/93';pe_unwind='PASS';runtime_functions=13
  independent_expected_rows_reconstructed=221;projection_unique_sources=80;accepted_overlays=9
  checks=@('Exact accepted B run/artifact/inspection identities','Exact downloaded B candidate and DLL SHA-256','Independent AMD64 PE/export/import/unwind parse repeated from package bytes','221/221 separate C native invocations independently reconstructed','44 normative B2 vectors with record count and SHA-256 oracle checks','162 complete E3.2-E3.4 event-derived responses compared byte-for-byte','15 independently constructed transport/resource boundaries','438 unique fresh high pointers, disjoint spans, immutable sources, guards and unused tails','Compiler regression suites 93/93','Closed downloaded C review package and 221 response payloads')
  check_count=10;passed=10;failed=0;e3_5_c_independent_qualified=$true;e3_5_accepted=$false;e3_aggregate_accepted=$false;e4_authorized=$false
 }
 WriteJson (Join-Path $EvidenceRoot 'E3.5-C-Downloaded-Review-Inspection.json') $final
 Write-Host "E3.5-C independent downloaded-review inspection PASS: 221/221; manifest=$rows; C remains separately gated from D."
}
try{
 New-Item -ItemType Directory -Path $EvidenceRoot -Force|Out-Null
 if($Phase-eq 'Preflight'){RunPreflight}
 elseif($Phase-eq 'Replay'){RunReplay}
 elseif($Phase-eq 'Inspect'){RunInspect}
}catch{
 $failure=[ordered]@{schema='rea61b2-e35c-independent-failure/1';phase=$Phase;disposition='REVISE_OR_DEFER';error=[string]$_.Exception.Message;exception_type=$_.Exception.GetType().FullName;line=[int]$_.InvocationInfo.ScriptLineNumber;c_head=$script:head;native_invocations=$script:ledger.Count;checks=$script:checks.ToArray();failed=1}
 try{WriteJson (Join-Path $EvidenceRoot "$Phase-Failure.json") $failure}catch{}
 Write-Error ("E3.5-C $Phase failed: "+$_.Exception.Message)
 exit 1
}finally{
 if($script:module-ne [IntPtr]::Zero){try{[Runtime.InteropServices.NativeLibrary]::Free($script:module)}catch{}}
 foreach($a in $script:allocations){try{[Runtime.InteropServices.Marshal]::FreeHGlobal($a.base)}catch{}}
}
){throw "Malformed $Label address."}
 return [Convert]::ToUInt64($Text.Substring(2),16)
}
function VerifyStoredCall([object]$Case,[object]$Row,[hashtable]$Map){
 $key="$($Case.lane)|$($Case.case_id)|$($Case.mode)"
 if($Row.lane-ne $Case.lane -or $Row.case_id-ne $Case.case_id -or $Row.mode-ne $Case.mode -or $Row.source_sha256-ne $Case.source_sha256 -or $Row.source_path-ne $Case.source_path -or $Row.capacity-ne $Case.capacity -or $Row.expected_return-ne $Case.expected_return -or $Row.native_return-ne $Case.expected_return -or -not $Row.passed){throw "C ledger identity/result mismatch: $key"}
 if(-not $Row.source_immutable -or -not $Row.zero_length_input_sentinel_untouched -or -not $Row.zero_capacity_output_sentinel_untouched -or -not $Row.input_guard_untouched -or -not $Row.output_guard_untouched -or -not $Row.unused_tail_untouched -or -not $Row.disjoint -or -not $Row.non_null_pointers_above_4gib){throw "C memory invariant did not persist: $key"}
 if(-not $Map.ContainsKey($Case.source_path) -or $Map[$Case.source_path].Length-ne $Case.source_length -or (HashBytes $Map[$Case.source_path])-ne $Case.source_sha256){throw "C frozen source payload mismatch: $key"}
 if(-not $Map.ContainsKey($Row.output_path)){throw "C response payload absent: $key"}
 [byte[]]$actual=$Map[$Row.output_path]
 if($actual.Length-ne $Row.output_bytes -or (HashBytes $actual)-ne $Row.output_sha256){throw "C response payload hash/length mismatch: $key"}
 $expectedAllocationBytes=if($Case.null_output){0}else{$Case.capacity}
 if($actual.Length-ne $expectedAllocationBytes){throw "C output allocation length mismatch: $key"}
 for($i=$Case.expected_written_length;$i-lt $actual.Length;$i++){if($actual[$i]-ne 0xA5){throw "C output tail canary mismatch: $key"}}
 if($Case.expected_class-eq 'no-write'){
  foreach($v in $actual){if($v-ne 0xA5){throw "C no-write response changed bytes: $key"}}
 }elseif($Case.expected_class-eq 'b2_success'){
  if($actual.Length-lt 36){throw "C B2 success response shorter than header: $key"}
  [uint32[]]$h=ReadU32Header $actual
  if(($h-join ',')-ne ($Case.expected_header-join ',') -or $h[3]-ne $Case.expected_token_count){throw "C B2 header mismatch: $key"}
  $rlen=[int]$h[3]*24;[byte[]]$records=[byte[]]::new($rlen);[Array]::Copy($actual,36,$records,0,$rlen)
  if((HashBytes $records)-ne $Case.expected_token_sha256){throw "C B2 normative token-record digest mismatch: $key"}
  $eof=0
  for($i=0;$i-lt $h[3];$i++){
   $o=36+$i*24;$kind=ReadU32 $actual $o;$flags=ReadU32 $actual ($o+4);$off=ReadU32 $actual ($o+8);$len=ReadU32 $actual ($o+12);$line=ReadU32 $actual ($o+16);$col=ReadU32 $actual ($o+20)
   if($flags-ne 0 -or $off-gt $Case.source_length -or $len-gt ($Case.source_length-$off) -or $line-eq 0 -or $col-eq 0 -or $kind-gt 28){throw "C B2 token record invariant failed: $key/$i"}
   if($kind-eq 0){$eof++;if($i-ne ($h[3]-1) -or $len-ne 0){throw "C B2 EOF placement invalid: $key"}}
  }
  if($eof-ne 1){throw "C B2 EOF count invalid: $key"}
 }elseif($Case.expected_written_length-gt 0){
  [byte[]]$head=[byte[]]::new($Case.expected_written_length);[Array]::Copy($actual,0,$head,0,$head.Length)
  if(-not (EqualBytes $head ([byte[]]$Case.expected_bytes))){throw "C independently reconstructed bytes differ: $key"}
  if($null-ne $Case.expected_header){
   [uint32[]]$h=ReadU32Header $head
   if(($h-join ',')-ne ($Case.expected_header-join ',')){throw "C independently reconstructed SHL1 header differs: $key"}
  }
 }
 return $true
}
function RunInspect{
 if(-not(Test-Path $ReviewZip -PathType Leaf)){throw 'C downloaded review package is missing.'}
 $bytes=ReadBytes $ReviewZip;$map=ReadZip $bytes;$rows=CheckManifest $map 'c-review-manifest.tsv'
 $report=ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($map['C-IndependentReview.json']))
 if($report.disposition-ne 'PASS_E3_5C_NATIVE_REPLAY_PENDING_DOWNLOADED_REVIEW_INSPECTION' -or $report.b_run_id-ne $script:bRun -or $report.c_head-ne $script:head -or $report.b_head-ne $script:bHead -or $report.native_calls-ne 221 -or $report.passed-ne 221 -or $report.failed-ne 0 -or $report.compiler_regressions-ne '93/93' -or $report.dll_sha256-ne $script:dllSha){throw 'C review report does not prove exact independent replay.'}
 [byte[]]$dll=$map['A-DLL.dll']
 $pe=AuditPe $dll
 $savedPe=ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($map['C-Downloaded-DLL-PE-Unwind-Audit.json']))
 if($savedPe.dll_sha256-ne $pe.dll_sha256 -or $savedPe.pdata_sha256-ne $pe.pdata_sha256 -or $savedPe.xdata_sha256-ne $pe.xdata_sha256 -or $savedPe.runtime_functions.Count-ne 13){throw 'C PE/unwind audit does not independently reproduce.'}
 if((HashBytes $map['B-candidate.zip'])-ne $script:bInner){throw 'C package contains a different B candidate.'}
 $bmap=ReadZip $map['B-candidate.zip'];$null=CheckManifest $bmap 'evidence-manifest.tsv' 444
 if((HashBytes $bmap['A-DLL.dll'])-ne $script:dllSha -or -not (EqualBytes $dll $bmap['A-DLL.dll'])){throw 'C A DLL differs from exact B downloaded DLL.'}
 $inspection=ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($map['B-independent-inspection.json']))
 if($inspection.disposition-ne 'ACCEPT_E3_5B_PRIMARY_LANE' -or -not $inspection.e3_5_b_primary_qualified -or $inspection.native_invocations-ne 221){throw 'C B prerequisite evidence is not accepted.'}
 $null=VerifyFrozenInputs
 $expectedRoot=Join-Path $EvidenceRoot 'c-independent-inspector-expected'
 if(Test-Path $expectedRoot){Remove-Item $expectedRoot -Recurse -Force}
 New-Item -ItemType Directory -Path $expectedRoot -Force|Out-Null
 $expectedCases=BuildCMatrix $expectedRoot
 $ledger=ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($map['C-native-call-ledger.json']))
 if($ledger.Count-ne 221){throw "C ledger count mismatch: $($ledger.Count)"}
 $expected=@{};foreach($c in $expectedCases){$expected["$($c.lane)|$($c.case_id)|$($c.mode)"]=$c}
 $seen=@{};$lane=@{B2=0;PROJECTION=0;BOUNDARY=0};$pointers=@{}
 foreach($row in $ledger){
  $key="$($row.lane)|$($row.case_id)|$($row.mode)"
  if($seen.ContainsKey($key) -or -not $expected.ContainsKey($key)){throw "Duplicate/unexpected C replay key: $key"}
  $seen[$key]=$true;$case=$expected[$key]
  $null=VerifyStoredCall $case $row $map
  $lane[$row.lane]++
  foreach($p in @($row.input_pointer,$row.output_pointer)){
   if($p-ne 'NULL'){
    if([Convert]::ToUInt64($p.Substring(2),16)-le 4294967295){throw "C low pointer in downloaded evidence: $key"}
    if($pointers.ContainsKey($p)){throw "C pointer address reused: $p"};$pointers[$p]=$true
   }
  }
 }
 if($seen.Count-ne 221 -or $lane.B2-ne 44 -or $lane.PROJECTION-ne 162 -or $lane.BOUNDARY-ne 15 -or $pointers.Count-ne 438){throw 'C independent replay totals/pointer uniqueness mismatch.'}
 $progress=[Text.Encoding]::UTF8.GetString($map['C-native-call-progress.jsonl']) -split '\r?\n'|Where-Object{$_}
 $events=@($progress|ForEach-Object{ConvertFrom-Json $_})
 foreach($n in @('before','returned','passed')){if(@($events|Where-Object{$_.event-eq $n}).Count-ne 221){throw "C progress count mismatch: $n"}}
 $final=[ordered]@{
  schema='rea61b2-e35c-downloaded-review-inspection/1';disposition='ACCEPT_E3_5C_INDEPENDENT_REPLAY'
  c_head=$script:head;b_run_id=$script:bRun;b_head=$script:bHead;b_candidate_artifact_id=$script:bArtifact
  review_package_sha256=(HashBytes $bytes);review_package_bytes=$bytes.Length;manifest_rows=$rows
  native_calls=221;passed_calls=221;failed_calls=0;normative_calls=$lane.B2;projection_calls=$lane.PROJECTION;boundary_calls=$lane.BOUNDARY
  unique_nonnull_pointers=$pointers.Count;compiler_regressions='93/93';pe_unwind='PASS';runtime_functions=13
  independent_expected_rows_reconstructed=221;projection_unique_sources=80;accepted_overlays=9
  checks=@('Exact accepted B run/artifact/inspection identities','Exact downloaded B candidate and DLL SHA-256','Independent AMD64 PE/export/import/unwind parse repeated from package bytes','221/221 separate C native invocations independently reconstructed','44 normative B2 vectors with record count and SHA-256 oracle checks','162 complete E3.2-E3.4 event-derived responses compared byte-for-byte','15 independently constructed transport/resource boundaries','438 unique fresh high pointers, disjoint spans, immutable sources, guards and unused tails','Compiler regression suites 93/93','Closed downloaded C review package and 221 response payloads')
  check_count=10;passed=10;failed=0;e3_5_c_independent_qualified=$true;e3_5_accepted=$false;e3_aggregate_accepted=$false;e4_authorized=$false
 }
 WriteJson (Join-Path $EvidenceRoot 'E3.5-C-Downloaded-Review-Inspection.json') $final
 Write-Host "E3.5-C independent downloaded-review inspection PASS: 221/221; manifest=$rows; C remains separately gated from D."
}
try{
 New-Item -ItemType Directory -Path $EvidenceRoot -Force|Out-Null
 if($Phase-eq 'Preflight'){RunPreflight}
 elseif($Phase-eq 'Replay'){RunReplay}
 elseif($Phase-eq 'Inspect'){RunInspect}
}catch{
 $failure=[ordered]@{schema='rea61b2-e35c-independent-failure/1';phase=$Phase;disposition='REVISE_OR_DEFER';error=[string]$_.Exception.Message;exception_type=$_.Exception.GetType().FullName;line=[int]$_.InvocationInfo.ScriptLineNumber;c_head=$script:head;native_invocations=$script:ledger.Count;checks=$script:checks.ToArray();failed=1}
 try{WriteJson (Join-Path $EvidenceRoot "$Phase-Failure.json") $failure}catch{}
 Write-Error ("E3.5-C $Phase failed: "+$_.Exception.Message)
 exit 1
}finally{
 if($script:module-ne [IntPtr]::Zero){try{[Runtime.InteropServices.NativeLibrary]::Free($script:module)}catch{}}
 foreach($a in $script:allocations){try{[Runtime.InteropServices.Marshal]::FreeHGlobal($a.base)}catch{}}
}
