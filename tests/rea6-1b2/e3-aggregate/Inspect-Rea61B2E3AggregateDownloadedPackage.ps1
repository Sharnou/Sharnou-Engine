[CmdletBinding()]
param([string]$Repository='Sharnou/Sharnou-Engine',[string]$MatrixPath='tests/rea6-1b2/e3-aggregate/REA6.1B.2-E3-Aggregate-Acceptance.json',[string]$OutputRoot='Build/Evidence/REA6.1B.2-E3-Aggregate/Independent',[Parameter(Mandatory=$true)][long]$PrimaryArtifactId)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression
# Separate implementation: no dot-sourcing or invocation of the primary audit script.
$script:checks=[Collections.Generic.List[object]]::new()
$script:json=[Collections.Generic.List[object]]::new()
$script:nested=[Collections.Generic.List[object]]::new()
$script:manifests=[Collections.Generic.List[object]]::new()
$script:reviewZipDepthLimit=12
$script:reviewZipEntryLimit=50000
$script:reviewZipEntryCount=[long]0
$script:reviewZipExpandedByteLimit=[long](768*1024*1024)
$script:reviewZipExpandedBytes=[long]0
$script:reviewZipSingleEntryByteLimit=[long](64*1024*1024)
$script:crcTable=[uint32[]]::new(256)
for($a=0;$a-lt 256;$a++){$v=[uint32]$a;for($b=0;$b-lt 8;$b++){$v=if($v-band 1){[uint32](([uint64]$v-shr 1)-bxor [uint64]3988292384)}else{[uint32]($v-shr 1)}};$script:crcTable[$a]=$v}
function RCheck([string]$n,[bool]$ok,[string]$d=''){ $script:checks.Add([pscustomobject]@{name=$n;passed=$ok;detail=$d});Write-Host "INDEPENDENT $n : $(if($ok){'PASS'}else{'FAIL'}) $d";if(-not $ok){throw "E3 independent review failed: $n :: $d"} }
function RH([byte[]]$x){$a=[Security.Cryptography.SHA256]::Create();try{return ([BitConverter]::ToString($a.ComputeHash($x))).Replace('-','').ToLowerInvariant()}finally{$a.Dispose()}}
function RHF([string]$p){$a=[Security.Cryptography.SHA256]::Create();$s=[IO.File]::OpenRead($p);try{return ([BitConverter]::ToString($a.ComputeHash($s))).Replace('-','').ToLowerInvariant()}finally{$s.Dispose();$a.Dispose()}}
function RCRC([byte[]]$x){$c=[uint32]::MaxValue;foreach($b in $x){$i=[int](($c-bxor [uint32]$b)-band 255);$c=[uint32](($c-shr 8)-bxor $script:crcTable[$i])};'{0:x8}'-f [uint32]($c-bxor [uint32]::MaxValue)}
function RU16([byte[]]$x,[int]$p){if($p-lt 0-or $p+2-gt $x.Length){throw 'Reviewer ZIP U16 bounds'};[BitConverter]::ToUInt16($x,$p)}
function RU32([byte[]]$x,[int]$p){if($p-lt 0-or $p+4-gt $x.Length){throw 'Reviewer ZIP U32 bounds'};[BitConverter]::ToUInt32($x,$p)}
function RPath([string]$x){$n=$x.Replace('\','/');if($n.StartsWith('/')-or $n-match '^[A-Za-z]:'-or $n.Contains([char]0)){throw "Reviewer absolute ZIP path $x"};foreach($q in $n.Split('/')){if($q-eq '.'-or $q-eq '..'){throw "Reviewer ZIP traversal $x"}};$n}
function RApi([string]$u){$h=@{Authorization="Bearer $env:GITHUB_TOKEN";Accept='application/vnd.github+json';'X-GitHub-Api-Version'='2022-11-28'};Invoke-RestMethod -Method Get -Uri $u -Headers $h -TimeoutSec 60}
function RDownload([long]$id,[string]$dest){
  $uri="https://api.github.com/repos/$Repository/actions/artifacts/$id/zip";$handler=[Net.Http.HttpClientHandler]::new();$handler.AllowAutoRedirect=$false;$client=[Net.Http.HttpClient]::new($handler)
  try{$request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,$uri);$request.Headers.Authorization=[Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer',$env:GITHUB_TOKEN);$request.Headers.UserAgent.ParseAdd('Sharnou-E3Aggregate-Independent/1.0');$response=$client.SendAsync($request).GetAwaiter().GetResult()
    try{if([int]$response.StatusCode-in @(301,302,303,307,308)){$signed=$response.Headers.Location;if(-not $signed){throw "Missing signed redirect for artifact $id"};if(-not $signed.IsAbsoluteUri){$signed=[Uri]::new([Uri]$uri,$signed)}}elseif($response.IsSuccessStatusCode){$st=$response.Content.ReadAsStreamAsync().GetAwaiter().GetResult();$fs=[IO.File]::Create($dest);try{$st.CopyTo($fs)}finally{$fs.Dispose();$st.Dispose()};return}else{throw "Artifact API returned $([int]$response.StatusCode) for $id"}}finally{$response.Dispose();$request.Dispose()}
  }finally{$client.Dispose();$handler.Dispose()}
  # The API bearer token is never applied to the signed-storage request or redirects.
  $h2=[Net.Http.HttpClientHandler]::new();$h2.AllowAutoRedirect=$true;$c2=[Net.Http.HttpClient]::new($h2)
  try{$q2=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,$signed);if($q2.Headers.Authorization){throw 'API Authorization leaked to signed storage'};$z=$c2.SendAsync($q2).GetAwaiter().GetResult();try{if(-not $z.IsSuccessStatusCode){throw "Signed storage returned $([int]$z.StatusCode) for $id"};$st2=$z.Content.ReadAsStreamAsync().GetAwaiter().GetResult();$f2=[IO.File]::Create($dest);try{$st2.CopyTo($f2)}finally{$f2.Dispose();$st2.Dispose()}}finally{$z.Dispose();$q2.Dispose()}}finally{$c2.Dispose();$h2.Dispose()}
}
function RRows($node,[Collections.Generic.List[object]]$rows){
  if($null-eq $node){return}
  if($node -is [System.Collections.IDictionary]){
    $d=@{};foreach($k in $node.Keys){$d[$k.ToString().ToLowerInvariant()]=$node[$k]}
    $pk=@('path','file','name')|Where-Object{$d.ContainsKey($_)}|Select-Object -First 1;$hk=@('sha256','sha_256','hash')|Where-Object{$d.ContainsKey($_)}|Select-Object -First 1;$sk=@('bytes','size','size_bytes','length')|Where-Object{$d.ContainsKey($_)}|Select-Object -First 1
    if($pk-and $hk-and $sk){$rows.Add([pscustomobject]@{path=[string]$d[$pk];sha256=[string]$d[$hk];bytes=[long]$d[$sk]})}
    foreach($v in $node.Values){RRows $v $rows}
  }elseif($node -is [System.Collections.IEnumerable]-and $node -isnot [string]){foreach($v in $node){RRows $v $rows}}
}
function RManifest([string]$label,[hashtable]$map){
  foreach($manifest in @($map.Keys|Where-Object{$_ -match '(^|/)(evidence-manifest\.tsv|manifest\.sha256\.json|review-manifest\.sha256\.json)$'})){
    $rows=[Collections.Generic.List[object]]::new();$raw=[byte[]]$map[$manifest]
    if($manifest.EndsWith('.tsv')){foreach($line in ([Text.Encoding]::UTF8.GetString($raw)-split '\r?\n')){if([string]::IsNullOrWhiteSpace($line)){continue};$parts=$line.Split([char]9,3);if($parts.Count-ne 3){throw "Reviewer malformed manifest $manifest"};$rows.Add([pscustomobject]@{path=$parts[2];sha256=$parts[0];bytes=[long]$parts[1]})}}
    else{$obj=[Text.Encoding]::UTF8.GetString($raw)|ConvertFrom-Json -AsHashtable;RRows $obj $rows;if($rows.Count-eq 0){throw "Reviewer unrecognized JSON manifest $manifest"}}
    if($rows.Count-eq 0){throw "Reviewer empty manifest $manifest"};$included=@{}
    $slash=$manifest.LastIndexOf('/');$prefix=if($slash-ge 0){$manifest.Substring(0,$slash)}else{''}
    foreach($row in $rows){
      $p=RPath ([string]$row.path);$relative=$p
      if($prefix -and $p.StartsWith($prefix+'/',[StringComparison]::OrdinalIgnoreCase)){$relative=$p.Substring($prefix.Length+1)}
      $key=$relative.ToLowerInvariant();if($included.ContainsKey($key)-or $relative-eq (Split-Path -Leaf $manifest)){throw "Reviewer duplicate/self manifest path $p"};$included[$key]=$true
      $resolved=if($prefix -and -not $p.StartsWith($prefix+'/',[StringComparison]::OrdinalIgnoreCase)){$prefix+'/'+$p}else{$p}
      $matches=@($map.Keys|Where-Object{$_.ToLowerInvariant()-eq $resolved.ToLowerInvariant()});if($matches.Count-ne 1){throw "Reviewer manifest missing/ambiguous payload $label::$p"}
      $data=[byte[]]$map[$matches[0]];if((RH $data)-ne ([string]$row.sha256).ToLowerInvariant()-or $data.Length-ne [long]$row.bytes){throw "Reviewer manifest digest/size mismatch $p"}
    }
    # Independently enforce exact closure of this manifest's directory.
    $payloads=@($map.Keys|Where-Object{
      $inside=if($prefix){([string]$_).StartsWith($prefix+'/',[StringComparison]::OrdinalIgnoreCase)}else{$true}
      $inside -and -not [string]::Equals([string]$_,$manifest,[StringComparison]::OrdinalIgnoreCase)
    })
    $actualRelative=@{}
    foreach($payloadPath in $payloads){
      $relativePayload=if($prefix){([string]$payloadPath).Substring($prefix.Length+1)}else{[string]$payloadPath}
      $actualKey=$relativePayload.ToLowerInvariant()
      if($actualRelative.ContainsKey($actualKey)){throw "Reviewer duplicate/case-colliding payload $label::$relativePayload"}
      $actualRelative[$actualKey]=$true
    }
    if($actualRelative.Count-ne $included.Count){throw "Reviewer manifest file-set count mismatch $label::$manifest listed=$($included.Count) actual=$($actualRelative.Count)"}
    foreach($actualKey in $actualRelative.Keys){if(-not $included.ContainsKey($actualKey)){throw "Reviewer unmanifested payload $label::$actualKey"}}
    foreach($listedKey in $included.Keys){if(-not $actualRelative.ContainsKey($listedKey)){throw "Reviewer listed payload absent $label::$listedKey"}}
    $script:manifests.Add([pscustomobject]@{archive=$label;manifest=$manifest;rows=$rows.Count;closed=$true;sha256=(RH $raw)})
  }
}
function RInspect([byte[]]$data,[string]$label,[int]$depth=0){
  if($depth -gt $script:reviewZipDepthLimit){throw "Reviewer ZIP nesting limit $($script:reviewZipDepthLimit) exceeded $label"}
  $scan=[Math]::Max(0,$data.Length-65557);$end=-1;for($i=$data.Length-22;$i-ge $scan;$i--){if((RU32 $data $i)-eq 0x06054b50){$end=$i;break}}
  if($end-lt 0-or (RU16 $data ($end+4))-ne 0-or (RU16 $data ($end+6))-ne 0){throw "Reviewer invalid/split ZIP $label"}
  $total=RU16 $data ($end+10);$cdSize=RU32 $data ($end+12);$pos=[int](RU32 $data ($end+16));if($total-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw 'Reviewer ZIP64 excluded'};if(($script:reviewZipEntryCount+[long]$total)-gt $script:reviewZipEntryLimit){throw "Reviewer ZIP entry-count budget exceeded $label"};$script:reviewZipEntryCount += [long]$total
  $index=@{}
  for($j=0;$j-lt $total;$j++){if((RU32 $data $pos)-ne 0x02014b50){throw "Reviewer malformed central directory $label"};$flags=RU16 $data ($pos+8);$method=RU16 $data ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Reviewer encrypted/unsupported member $label"};$crc=RU32 $data ($pos+16);$size=RU32 $data ($pos+24);$nl=RU16 $data ($pos+28);$el=RU16 $data ($pos+30);$cl=RU16 $data ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($data,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=RPath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($index.ContainsKey($key)){throw "Reviewer duplicate ZIP member $name"};$index[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[long]$size};$pos+=46+$nl+$el+$cl}
  if([long]$pos-ne ([long](RU32 $data ($end+16))+[long]$cdSize)){throw "Reviewer central-directory bounds mismatch $label"}
  $mem=[IO.MemoryStream]::new($data);$zip=[IO.Compression.ZipArchive]::new($mem,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try {
    if($zip.Entries.Count -ne $index.Count){throw "Reviewer ZIP member count mismatch $label"}
    foreach($entry in $zip.Entries){
      $name=RPath $entry.FullName
      $key=$name.TrimEnd('/').ToLowerInvariant()
      if(-not $index.ContainsKey($key)){throw "Reviewer unindexed path $name"}
      if([long]$entry.Length -ne $index[$key].size){throw "Reviewer ZIP uncompressed size mismatch $name"}
      if([long]$entry.Length -gt $script:reviewZipSingleEntryByteLimit){throw "Reviewer ZIP member exceeds single-entry byte budget $name"}
      if($entry.FullName.EndsWith('/')){
        if($entry.Length -ne 0 -or $index[$key].crc -ne '00000000'){throw "Reviewer directory CRC invalid $name"}
        continue
      }
      $stream=$entry.Open()
      $memory=[IO.MemoryStream]::new()
      $buffer=[byte[]]::new(81920)
      [long]$entryBytes=0
      try{
        while(($read=$stream.Read($buffer,0,$buffer.Length)) -gt 0){
          $entryBytes += [long]$read
          if($entryBytes -gt [long]$entry.Length){throw "Reviewer inflated member exceeds declared length $name"}
          if(($script:reviewZipExpandedBytes+[long]$read) -gt $script:reviewZipExpandedByteLimit){throw "Reviewer aggregate ZIP expansion budget exceeded $label"}
          $script:reviewZipExpandedBytes += [long]$read
          $memory.Write($buffer,0,$read)
        }
        $content=$memory.ToArray()
      }finally{$memory.Dispose();$stream.Dispose()}
      if($entryBytes -ne [long]$entry.Length){throw "Reviewer inflated member length mismatch $name"}
      if((RCRC $content) -ne $index[$key].crc){throw "Reviewer CRC mismatch $name"}
      if($content.Length -ne [long]$index[$key].size){throw "Reviewer inflated length mismatch $name"}
      $map[$name]=$content
      if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(RH $content);text=[Text.Encoding]::UTF8.GetString($content)})}
      if($name.EndsWith('.zip')){$nestedHash=RH $content;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$nestedHash;bytes=$content.Length});RInspect $content "$label!/$name" ($depth+1)|Out-Null}
    }
  }finally{$zip.Dispose();$mem.Dispose()}
  RManifest $label $map
  [pscustomobject]@{entries=$total;files=$map.Count}
}
function RCompare([string]$repo,$edge){
  $edgeName=$repo
  if($edge -is [System.Collections.IDictionary]){if($edge.Contains('from')){$edgeName=[string]$edge['from']}}
  $v=RApi "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  RCheck "Lineage $edgeName count" ([int]$v.ahead_by-eq [int]$edge.ahead_by-and [int]$v.behind_by-eq 0) "ahead=$($v.ahead_by) behind=$($v.behind_by)"
  RCheck "Lineage $edgeName merge base" ($v.merge_base_commit.sha-eq $edge.merge_base) $v.merge_base_commit.sha
  [pscustomobject]@{from=$edgeName;base=$edge.base;head=$edge.head;ahead_by=$v.ahead_by;behind_by=$v.behind_by;merge_base=$v.merge_base_commit.sha}
}
function RWrite([string]$file,$data){[IO.File]::WriteAllText($file,($data|ConvertTo-Json -Depth 80),[Text.UTF8Encoding]::new($false))}
function RClosedManifest([string]$root){
  $path=Join-Path $root 'manifest.sha256.json';$doc=Get-Content -LiteralPath $path -Raw -Encoding UTF8|ConvertFrom-Json -AsHashtable
  if($doc.schema-ne 'sharnou-rea61b2-closed-manifest/1'){throw 'Primary candidate manifest schema mismatch'}
  $rows=@($doc.files);if($doc.file_count-ne $rows.Count){throw 'Primary candidate manifest count mismatch'};$set=@{}
  foreach($row in $rows){$p=RPath $row.path;$key=$p.ToLowerInvariant();if($set.ContainsKey($key)){throw "Duplicate candidate path $p"};$set[$key]=$true;$f=Join-Path $root $p.Replace('/',[IO.Path]::DirectorySeparatorChar);if(-not(Test-Path -LiteralPath $f -PathType Leaf)){throw "Missing candidate payload $p"};if((Get-Item $f).Length-ne [long]$row.bytes-or (RHF $f)-ne $row.sha256){throw "Candidate manifest mismatch $p"}}
  $actual=@(Get-ChildItem -LiteralPath $root -Recurse -File|Where-Object{$_.FullName-ne [IO.Path]::GetFullPath($path)});if($actual.Count-ne $rows.Count){throw 'Candidate manifest is not closed'};foreach($f in $actual){$rel=$f.FullName.Substring([IO.Path]::GetFullPath($root).TrimEnd('\').Length+1).Replace('\','/');if(-not $set.ContainsKey($rel.ToLowerInvariant())){throw "Unmanifested candidate file $rel"}}
  [pscustomobject]@{file_count=$rows.Count;closed=$true;manifest_sha256=(RHF $path)}
}

if([string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)){throw 'Reviewer requires read-only GITHUB_TOKEN'}
$repoRoot=(& git rev-parse --show-toplevel).Trim();RCheck 'Exact reviewer checkout' ((& git rev-parse HEAD).Trim()-eq $env:GITHUB_SHA) $env:GITHUB_SHA
$matrix=Get-Content -LiteralPath (Join-Path $repoRoot $MatrixPath) -Raw -Encoding UTF8|ConvertFrom-Json -AsHashtable
$out=Join-Path $repoRoot $OutputRoot;if(Test-Path $out){Remove-Item -LiteralPath $out -Recurse -Force};New-Item -ItemType Directory -Path $out -Force|Out-Null
$primaryMeta=RApi "https://api.github.com/repos/$Repository/actions/artifacts/$PrimaryArtifactId"
RCheck 'Exact primary artifact id/name/run' ([long]$primaryMeta.id-eq $PrimaryArtifactId-and $primaryMeta.name-eq 'REA6.1B.2-E3-Aggregate-Candidate'-and [long]$primaryMeta.workflow_run.id-eq [long]$env:GITHUB_RUN_ID) "name=$($primaryMeta.name) run=$($primaryMeta.workflow_run.id)"
RCheck 'Primary artifact unexpired' (-not [bool]$primaryMeta.expired) "expired=$($primaryMeta.expired)"
$primaryDownload=Join-Path $out 'primary-workflow-artifact.zip';RDownload $PrimaryArtifactId $primaryDownload
$primaryOuterHash=RHF $primaryDownload
RCheck 'Downloaded primary artifact has bytes and SHA-256' ((Get-Item $primaryDownload).Length-gt 0-and $primaryOuterHash-match '^[0-9a-f]{64}$') $primaryOuterHash
$beforeJson=$script:json.Count
$outerInfo=RInspect ([IO.File]::ReadAllBytes($primaryDownload)) 'primary-upload-artifact'
$primaryReportRow=@($script:json|Where-Object{$_.path-eq 'E3-aggregate-primary-report.json'}|Select-Object -First 1)
RCheck 'Primary report is present inside downloaded evidence' ($primaryReportRow.Count-eq 1) 'E3-aggregate-primary-report.json'
$primaryReport=$primaryReportRow[0].text|ConvertFrom-Json
RCheck 'Primary report exact aggregate head' ($primaryReport.exact_aggregate_head-eq $env:GITHUB_SHA) $primaryReport.exact_aggregate_head
RCheck 'Primary report remains candidate, not final ACCEPT' ($primaryReport.primary_audit_passed-eq $true-and $primaryReport.e3_aggregate_accepted-eq $false) "candidate_only=$($primaryReport.e3_aggregate_accepted)"
# Reopen the named candidate ZIP and verify its internally closed manifest as a second independent check.
$primaryUnpack=Join-Path $out 'primary-unpacked';[IO.Compression.ZipFile]::ExtractToDirectory($primaryDownload,$primaryUnpack)
$candidateFile=Join-Path $primaryUnpack 'REA6.1B.2-E3-Aggregate-Candidate.zip'
RCheck 'Primary candidate package ZIP present' (Test-Path -LiteralPath $candidateFile -PathType Leaf) 'candidate package'
$candidateBytes=[IO.File]::ReadAllBytes($candidateFile);$candidateInfo=RInspect $candidateBytes 'primary-candidate-package'
$candidateRoot=Join-Path $out 'candidate-unpacked';[IO.Compression.ZipFile]::ExtractToDirectory($candidateFile,$candidateRoot)
$candidateManifest=RClosedManifest $candidateRoot
RCheck 'Primary candidate package closed manifest' ($candidateManifest.closed-eq $true) "rows=$($candidateManifest.file_count)"

$sourceRoot=Join-Path $out 'source-artifacts';New-Item -ItemType Directory -Path $sourceRoot -Force|Out-Null
$register=[Collections.Generic.List[object]]::new()
foreach($artifact in $matrix.artifact_register){
  $id=[long]$artifact.id;$meta=RApi "https://api.github.com/repos/$Repository/actions/artifacts/$id"
  RCheck "Original artifact $id exact id/name/run" ([long]$meta.id-eq $id-and $meta.name-eq $artifact.name-and [long]$meta.workflow_run.id-eq [long]$artifact.run_id) "name=$($meta.name) run=$($meta.workflow_run.id)"
  RCheck "Original artifact $id unexpired" (-not [bool]$meta.expired) "expired=$($meta.expired)"
  $run=RApi "https://api.github.com/repos/$Repository/actions/runs/$($artifact.run_id)"
  RCheck "Original run $($artifact.run_id) success" ($run.status-eq 'completed'-and $run.conclusion-eq 'success') "status=$($run.status) conclusion=$($run.conclusion)"
  $file=Join-Path $sourceRoot "$id.zip";RDownload $id $file;$sha=RHF $file
  RCheck "Original artifact $id outer SHA-256" ($sha-eq $artifact.outer_sha256) $sha
  $priorN=$script:nested.Count;$priorJ=$script:json.Count;$info=RInspect ([IO.File]::ReadAllBytes($file)) "artifact:$id";$newNested=@($script:nested|Select-Object -Skip $priorN)
  if($artifact.ContainsKey('inner_sha256') -and $artifact.inner_sha256){RCheck "Original artifact $id nested package hash" (@($newNested|Where-Object{$_.sha256-eq $artifact.inner_sha256}).Count-ge 1) $artifact.inner_sha256}
  if($artifact.ContainsKey('inner_review_zip_sha256') -and $artifact.inner_review_zip_sha256){RCheck "Original artifact $id review ZIP hash" (@($newNested|Where-Object{$_.sha256-eq $artifact.inner_review_zip_sha256}).Count-ge 1) $artifact.inner_review_zip_sha256}
  if($artifact.ContainsKey('independent_acceptance_json_sha256') -and $artifact.independent_acceptance_json_sha256){$found=@($script:json|Select-Object -Skip $priorJ|Where-Object{$_.sha256-eq $artifact.independent_acceptance_json_sha256});RCheck "Original artifact $id acceptance JSON digest" ($found.Count-eq 1) "matches=$($found.Count)"}
  $register.Add([pscustomobject]@{stage=$artifact.stage;role=$artifact.role;artifact_id=$id;artifact_name=$meta.name;workflow_run_id=[long]$artifact.run_id;api_run_head=$run.head_sha;outer_sha256=$sha;zip_entries=$info.entries;nested_zip_count=$newNested.Count})
}
foreach($stageName in @('E3.1','E3.2','E3.3','E3.4','E3.5')){
  $stage=$matrix.accepted_stages[$stageName];$ids=@($matrix.artifact_register|Where-Object{$_.stage-eq $stageName}|ForEach-Object{[string]$_.id});$pattern='^artifact:('+($ids -join '|')+')(!|$)';$text=($script:json|Where-Object{$_.archive -match $pattern}|ForEach-Object{$_.text})-join [Environment]::NewLine
  $pin=if($stageName-eq 'E3.5'){$matrix.compiler_pins.E3_5}else{$matrix.compiler_pins.E3_1_through_E3_4}
  if($stageName-eq 'E3.5'){
    $testedEvidencePresent=$text.Contains($stage.tested_head)
    RCheck "$stageName independent reports contain exact tested head" $testedEvidencePresent "tested_head=$($stage.tested_head)"
    $recordEdges=@($matrix.engine_ancestry|Where-Object{$_.from-eq 'E3.5 D tested'-and $_.base-eq $stage.tested_head-and $_.head-eq $stage.acceptance_record_head})
    RCheck "$stageName acceptance-record head is pinned by exact ancestry edge" ($recordEdges.Count-eq 1) "tested=$($stage.tested_head) record=$($stage.acceptance_record_head) matches=$($recordEdges.Count)"
  }else{
    RCheck "$stageName independent report contains exact accepted head" ($text.Contains($stage.accepted_head)) "accepted_head=$($stage.accepted_head)"
  }
  RCheck "$stageName independent compiler pin" ($text.Contains($pin)) $pin
  if($stageName -in @('E3.1','E3.2','E3.3')){
    $primaryArtifact=@($matrix.artifact_register|Where-Object{$_.stage-eq $stageName-and $_.role-eq 'primary_candidate'})[0]
    $independentArtifact=@($matrix.artifact_register|Where-Object{$_.stage-eq $stageName-and $_.role-eq 'independent_review'})[0]
    $primaryRows=@($script:json|Where-Object{$_.archive -match ('^artifact:'+([string]$primaryArtifact.id)+'(!|$)')-and $_.path-eq 'PrimaryReport.json'})
    $independentRows=@($script:json|Where-Object{$_.archive -match ('^artifact:'+([string]$independentArtifact.id)+'(!|$)')-and $_.path-eq 'IndependentReview.json'})
    RCheck "$stageName exact primary report is present once" ($primaryRows.Count-eq 1) "matches=$($primaryRows.Count)"
    RCheck "$stageName exact independent report is present once" ($independentRows.Count-eq 1) "matches=$($independentRows.Count)"
    $primaryDoc=$primaryRows[0].text|ConvertFrom-Json -AsHashtable
    $independentDoc=$independentRows[0].text|ConvertFrom-Json -AsHashtable
    $primaryPass=($primaryDoc.disposition -match '^PASS_PRIMARY_NATIVE_')-and ($primaryDoc.engine_head-eq $stage.accepted_head)-and ($primaryDoc.compiler_head-eq $pin)-and ([int]$primaryDoc.failed-eq 0)-and ([int]$primaryDoc.passed-eq [int]$primaryDoc.check_count)
    $independentPass=($independentDoc.disposition -match '^PASS_INDEPENDENT_DOWNLOADED_')-and ($independentDoc.engine_head-eq $stage.accepted_head)-and ($independentDoc.compiler_head-eq $pin)-and ([int]$independentDoc.failed-eq 0)-and ([int]$independentDoc.passed-eq [int]$independentDoc.check_count)
    RCheck "$stageName primary report disposition, head, compiler and checks" $primaryPass "disposition=$($primaryDoc.disposition) passed=$($primaryDoc.passed)/$($primaryDoc.check_count) failed=$($primaryDoc.failed)"
    RCheck "$stageName independent report disposition, head, compiler and checks" $independentPass "disposition=$($independentDoc.disposition) passed=$($independentDoc.passed)/$($independentDoc.check_count) failed=$($independentDoc.failed)"
  }elseif($stageName-eq 'E3.4'){
    $aggregateRows=@($script:json|Where-Object{$_.archive -match '^artifact:16212461451(!|$)'-and $_.path-eq 'AggregateReport.json'})
    RCheck 'E3.4-D exact aggregate report is present once' ($aggregateRows.Count-eq 1) "matches=$($aggregateRows.Count)"
    $aggregateDoc=$aggregateRows[0].text|ConvertFrom-Json -AsHashtable
    $aggregatePass=($aggregateDoc.disposition-eq 'PASS_E3_4D_EXACT_HEAD_AGGREGATE_ACCEPTANCE')-and ($aggregateDoc.d_engine_head-eq $stage.accepted_head)-and ($aggregateDoc.exact_compiler_head-eq $pin)-and ($aggregateDoc.e3_4_d_accepted-eq $true)-and ($aggregateDoc.e3_4_accepted-eq $true)-and ([int]$aggregateDoc.check_count-eq 192)-and ([int]$aggregateDoc.passed-eq 192)-and ([int]$aggregateDoc.failed-eq 0)
    RCheck 'E3.4-D exact accepted aggregate disposition and 192/192' $aggregatePass "disposition=$($aggregateDoc.disposition) accepted=$($aggregateDoc.e3_4_accepted) passed=$($aggregateDoc.passed)/$($aggregateDoc.check_count) failed=$($aggregateDoc.failed)"
  }else{
    RCheck 'E3.5-D independent acceptance disposition is present' ($text.Contains('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW')) 'exact downloaded acceptance report'
  }
}
$e34Rows=@($script:json|Where-Object{$_.archive -match '^artifact:16212461451(!|$)'-and $_.path-eq 'AggregateReport.json'})
RCheck 'E3.4-D exact aggregate report is present once for independent reconciliation' ($e34Rows.Count-eq 1) "matches=$($e34Rows.Count)"
$e34Doc=$e34Rows[0].text|ConvertFrom-Json -AsHashtable
$e34AggregatePass=($e34Doc.disposition-eq 'PASS_E3_4D_EXACT_HEAD_AGGREGATE_ACCEPTANCE')-and ($e34Doc.d_engine_head-eq $matrix.accepted_stages['E3.4'].accepted_head)-and ($e34Doc.exact_compiler_head-eq $matrix.compiler_pins.E3_1_through_E3_4)-and ([int]$e34Doc.case_rows-eq 81)-and ([int]$e34Doc.unique_raw_inputs-eq 80)-and ([int]$e34Doc.event_transitions-eq 9)-and ([int]$e34Doc.manifest_mismatches-eq 0)-and ([int]$e34Doc.primary_compiler_passed-eq 93)-and ([int]$e34Doc.independent_compiler_passed-eq 93)-and ([int]$e34Doc.primary_native_invocations-eq 162)-and ([int]$e34Doc.independent_native_invocations-eq 162)-and ([int]$e34Doc.total_reconciled_native_invocations-eq 324)-and ([int]$e34Doc.check_count-eq 192)-and ([int]$e34Doc.passed-eq 192)-and ([int]$e34Doc.failed-eq 0)
RCheck 'E3.4-D 192/192, 162+162/324, 81/80/9 and zero manifest mismatches' $e34AggregatePass "checks=$($e34Doc.passed)/$($e34Doc.check_count) calls=$($e34Doc.primary_native_invocations)+$($e34Doc.independent_native_invocations)/$($e34Doc.total_reconciled_native_invocations) rows=$($e34Doc.case_rows) unique=$($e34Doc.unique_raw_inputs) transitions=$($e34Doc.event_transitions) manifest_mismatches=$($e34Doc.manifest_mismatches)"
$e35PrimaryRows=@($script:json|Where-Object{$_.archive -match '^artifact:16292233294(!|$)'-and $_.path-eq 'reports/D-primary-report.json'})
RCheck 'E3.5-D exact primary D report is present once in independently downloaded artifact' ($e35PrimaryRows.Count-eq 1) "matches=$($e35PrimaryRows.Count)"
$e35ReviewRows=@($script:json|Where-Object{$_.archive -match '^artifact:16292026930(!|$)'-and $_.path-eq 'D-independent-review-acceptance.json'})
RCheck 'E3.5-D exact independent acceptance JSON is present once' ($e35ReviewRows.Count-eq 1) "matches=$($e35ReviewRows.Count)"
$e35PrimaryDoc=$e35PrimaryRows[0].text|ConvertFrom-Json -AsHashtable
$e35ReviewDoc=$e35ReviewRows[0].text|ConvertFrom-Json -AsHashtable
$e35Population=$e35PrimaryDoc.population
$e35Response=$e35PrimaryDoc.response_reconciliation
$e35Memory=$e35PrimaryDoc.memory_reconciliation
$e35B=$e35PrimaryDoc.lane_results.B
$e35C=$e35PrimaryDoc.lane_results.C
$e35Projection=$e35PrimaryDoc.lane_results.projection
$e35ReviewNative=$e35ReviewDoc.native_reconciliation
$e35ReviewAccept=$e35ReviewDoc.acceptance
$e35CompilerB=$e35ReviewDoc.compiler_suites.B
$e35CompilerC=$e35ReviewDoc.compiler_suites.C
$e35PrimaryPass=($e35PrimaryDoc.schema-eq 'sharnou-rea61b2-e35d-primary-aggregate-report/1')-and ($e35PrimaryDoc.disposition-eq 'PASS_E3_5D_PRIMARY_PENDING_INDEPENDENT_REVIEW')-and ($e35PrimaryDoc.d_head-eq $stage.tested_head)-and ($e35PrimaryDoc.compiler_source.commit-eq $pin)-and ([int]$e35Population.B-eq 221)-and ([int]$e35Population.C-eq 221)-and ([int]$e35Population.one_to_one_pairs-eq 221)-and ([int]$e35Population.total_native_invocations-eq 442)-and ([int]$e35Population.duplicates-eq 0)-and ([int]$e35Population.missing-eq 0)-and ([int]$e35Population.unexplained_mismatches-eq 0)-and ([int]$e35Response.byte_identical_pairs-eq 221)-and ([int]$e35Response.expected_oracle_passes-eq 221)-and ($e35Response.all_nine_header_fields_checked-eq $true)-and ($e35Response.all_projection_exact_responses_byte_checked-eq $true)-and ($e35Response.all_token_payload_sha256_checked-eq $true)-and ($e35Memory.all_invariants_pass-eq $true)-and ([int]$e35Memory.guard_sentinel_tail_pairs-eq 221)-and ([int]$e35Memory.pointer_range_pairs-eq 221)-and ([int]$e35Memory.source_immutability_pairs-eq 221)-and ([int]$e35B.native_calls-eq 221)-and ([int]$e35C.native_calls-eq 221)-and ([int]$e35B.failed-eq 0)-and ([int]$e35C.failed-eq 0)-and ($e35B.compiler_regressions-eq '93/93')-and ($e35C.compiler_regressions-eq '93/93')-and ([int]$e35Projection.named_rows-eq 81)-and ([int]$e35Projection.unique_raw_inputs-eq 80)-and ([int]$e35Projection.accepted_overlays-eq 9)-and ([int]$e35PrimaryDoc.predecessor_inspections.B.checks_passed-eq 7)-and ([int]$e35PrimaryDoc.predecessor_inspections.B.checks_failed-eq 0)-and ([int]$e35PrimaryDoc.predecessor_inspections.C.checks_passed-eq 10)-and ([int]$e35PrimaryDoc.predecessor_inspections.C.checks_failed-eq 0)-and ($e35PrimaryDoc.source_packages.B.closed_path_set-eq 'PASS')-and ($e35PrimaryDoc.source_packages.B.zip_crc-eq 'PASS')-and ($e35PrimaryDoc.source_packages.C.closed_path_set-eq 'PASS')-and ($e35PrimaryDoc.source_packages.C.zip_crc-eq 'PASS')-and ($e35PrimaryDoc.status_fields.e3_5_d_primary_pass-eq $true)-and ($e35PrimaryDoc.status_fields.e3_5_d_independent_review_pass-eq $false)-and ($e35PrimaryDoc.status_fields.e3_aggregate_accepted-eq $false)-and ($e35PrimaryDoc.status_fields.e4_authorized-eq $false)
RCheck 'E3.5-D primary report independently reconstructed: 221+221/442, zero mismatch, exact response/memory invariants and closed B/C packages' $e35PrimaryPass "schema=$($e35PrimaryDoc.schema) disposition=$($e35PrimaryDoc.disposition) pairs=$($e35Population.one_to_one_pairs) total=$($e35Population.total_native_invocations) mismatches=$($e35Population.unexplained_mismatches) projection_rows=$($e35Projection.named_rows)"
$e35ReviewZipMatches=@($script:nested|Where-Object{$_.archive -match '^artifact:16292026930(!|$)'-and $_.sha256-eq $stage.D_independent_review_zip_sha256})
$e35ReviewPass=($e35ReviewDoc.schema-eq 'sharnou-rea61b2-e35d-downloaded-aggregate-review/1')-and ($e35ReviewDoc.disposition-eq 'ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW')-and ($e35ReviewRows[0].sha256-eq $stage.D_independent_acceptance_json_sha256)-and ([long]$e35ReviewDoc.d_aggregate_artifact.id-eq 16292233294)-and ($e35ReviewDoc.d_aggregate_artifact.name-eq 'REA6.1B.2-E3.5-D-aggregate-evidence')-and ([long]$e35ReviewDoc.d_aggregate_artifact.uploaded_workflow_run_id-eq 48317961851)-and ($e35ReviewDoc.d_aggregate_artifact.outer_sha256-eq $stage.D_aggregate_inner_sha256)-and ($e35ReviewDoc.d_aggregate_package.sha256-eq $stage.D_aggregate_inner_sha256)-and ($e35ReviewDoc.d_aggregate_package.manifest.crc-eq 'PASS')-and ($e35ReviewDoc.d_aggregate_package.manifest.path_set-eq 'CLOSED')-and ($e35ReviewZipMatches.Count-eq 1)-and ($e35ReviewAccept.e3_5_accepted-eq $true)-and ($e35ReviewAccept.e3_5_d_aggregate_qualified-eq $true)-and ($e35ReviewAccept.independent_downloaded_package_review_passed-eq $true)-and ($e35ReviewAccept.e3_aggregate_accepted-eq $false)-and ($e35ReviewAccept.e4_authorized-eq $false)-and ([int]$e35ReviewNative.B_native_invocations-eq 221)-and ([int]$e35ReviewNative.C_native_invocations-eq 221)-and ([int]$e35ReviewNative.one_to_one_pairs-eq 221)-and ([int]$e35ReviewNative.total_native_invocations-eq 442)-and ([int]$e35ReviewNative.duplicates-eq 0)-and ([int]$e35ReviewNative.missing-eq 0)-and ([int]$e35ReviewNative.mismatches-eq 0)-and ($e35ReviewNative.all_81_projection_exact_outputs_rechecked-eq $true)-and ($e35ReviewNative.all_call_output_buffers_compared-eq $true)-and ($e35ReviewNative.all_expected_headers_and_token_digests_rechecked-eq $true)-and ($e35ReviewNative.all_raw_input_bytes_compared-eq $true)-and ([int]$e35CompilerB.passed-eq 93)-and ([int]$e35CompilerB.required-eq 93)-and ([int]$e35CompilerB.failed-eq 0)-and ($e35CompilerB.independently_recounted-eq $true)-and ([int]$e35CompilerC.passed-eq 93)-and ([int]$e35CompilerC.required-eq 93)-and ([int]$e35CompilerC.failed-eq 0)-and ($e35CompilerC.independently_recounted-eq $true)
RCheck 'E3.5-D independent downloaded acceptance: exact report digests, 221 pairs, zero mismatch, 93/93 compiler lanes and E3/E4 safety flags' $e35ReviewPass "disposition=$($e35ReviewDoc.disposition) pairs=$($e35ReviewNative.one_to_one_pairs) total=$($e35ReviewNative.total_native_invocations) mismatches=$($e35ReviewNative.mismatches) review_zip_matches=$($e35ReviewZipMatches.Count)"
$edges=[Collections.Generic.List[object]]::new();foreach($edge in $matrix.engine_ancestry){$edges.Add((RCompare $Repository $edge))}
$cp=$matrix.compiler_pins.ancestry;$compiler=RCompare 'Sharnou/Sharnou-Compiler' $cp
$inv=$matrix.invocation_ledger;$p=0;$i=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4','E3_5')){$p+=[int]$inv[$k].primary;$i+=[int]$inv[$k].independent}
RCheck 'Independent primary count equals 547' ($p-eq 547-and $inv.aggregate.primary-eq 547) "$p"
RCheck 'Independent reviewer count equals 547' ($i-eq 547-and $inv.aggregate.independent-eq 547) "$i"
RCheck 'Independent reconstructed total equals 1,094' ($p+$i-eq 1094-and $inv.aggregate.total-eq 1094) "$($p+$i)"
RCheck '13 smoke calls remain separately itemized; new calls remain zero' ($inv.E3_5_A_smoke.total-eq 13-and $inv.E3_5_A_smoke.separate_from_1094-eq $true-and $inv.E3_aggregate_new_native_calls-eq 0) '13 separate; 0 aggregate calls'
RCheck 'At least one original nested closed manifest was independently reopened' ($script:manifests.Count-gt 0) "manifests=$($script:manifests.Count)"

$reviewPackage=Join-Path $out 'review-package';New-Item -ItemType Directory -Path $reviewPackage -Force|Out-Null
Copy-Item -LiteralPath $sourceRoot -Destination (Join-Path $reviewPackage 'source-artifacts') -Recurse
Copy-Item -LiteralPath $primaryDownload -Destination (Join-Path $reviewPackage 'primary-workflow-artifact.zip')
$reviewReport=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-independent-review/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='INDEPENDENT_REVIEW_PASS_PENDING_FINAL_JOB_RECONCILIATION';exact_aggregate_head=$env:GITHUB_SHA;primary_artifact_id=$PrimaryArtifactId;primary_download_sha256=$primaryOuterHash;primary_outer_zip_entries=$outerInfo.entries;candidate_package_sha256=(RH $candidateBytes);candidate_manifest=$candidateManifest;independent_review_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;primary_invocations=$p;independent_invocations=$i;total_invocations=($p+$i);E3_5_A_smoke_calls_separate=13;new_native_calls=0;manifest_count=$script:manifests.Count;zip_entry_count=$script:reviewZipEntryCount;zip_expanded_bytes=$script:reviewZipExpandedBytes;zip_expanded_byte_limit=$script:reviewZipExpandedByteLimit;zip_depth_limit=$script:reviewZipDepthLimit}
$manifestReview=[pscustomobject]@{schema='sharnou-rea61b2-downloaded-manifest-review/1';primary_package_manifest=$candidateManifest;original_artifact_manifests=$script:manifests.ToArray();original_artifact_manifest_count=$script:manifests.Count;original_zip_count=$script:nested.Count;primary_outer_artifact_sha256=$primaryOuterHash}
$reconciliation=[pscustomobject]@{artifacts=$register.ToArray();stage_compiler_pins=$matrix.compiler_pins;engine_ancestry=$edges.ToArray();compiler_ancestry=$compiler;invocation_ledger=$inv}
RWrite (Join-Path $out 'E3-aggregate-independent-review.json') $reviewReport
RWrite (Join-Path $out 'E3-downloaded-manifest-review.json') $manifestReview
RWrite (Join-Path $out 'E3-independent-reconciliation-ledger.json') $reconciliation
[IO.File]::WriteAllText((Join-Path $out 'E3-independent-discrepancy-ledger.json'),'[]',[Text.UTF8Encoding]::new($false))
foreach($name in @('E3-aggregate-independent-review.json','E3-downloaded-manifest-review.json','E3-independent-reconciliation-ledger.json','E3-independent-discrepancy-ledger.json')){Copy-Item (Join-Path $out $name) (Join-Path $reviewPackage $name)}
$rows=[Collections.Generic.List[object]]::new();foreach($f in (Get-ChildItem -LiteralPath $reviewPackage -Recurse -File|Sort-Object FullName)){$rel=$f.FullName.Substring([IO.Path]::GetFullPath($reviewPackage).TrimEnd('\').Length+1).Replace('\','/');$rows.Add([pscustomobject]@{path=$rel;sha256=(RHF $f.FullName);bytes=[long]$f.Length})}
RWrite (Join-Path $reviewPackage 'review-manifest.sha256.json') ([ordered]@{schema='sharnou-rea61b2-closed-manifest/1';file_count=$rows.Count;files=$rows.ToArray()})
$reviewZip=Join-Path $out 'REA6.1B.2-E3-Aggregate-Independent-Review.zip'
[IO.Compression.ZipFile]::CreateFromDirectory($reviewPackage,$reviewZip,[IO.Compression.CompressionLevel]::NoCompression,$false)
RCheck 'Independent review package created' ((Get-Item $reviewZip).Length-gt 0) "sha256=$(RHF $reviewZip)"
Write-Host 'E3_AGGREGATE_INDEPENDENT_REVIEW_PASS_PENDING_FINAL_JOB_RECONCILIATION'
