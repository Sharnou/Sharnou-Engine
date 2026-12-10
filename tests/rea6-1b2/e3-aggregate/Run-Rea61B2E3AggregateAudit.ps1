[CmdletBinding()]
param([string]$Repository='Sharnou/Sharnou-Engine',[string]$MatrixPath='tests/rea6-1b2/e3-aggregate/REA6.1B.2-E3-Aggregate-Acceptance.json',[string]$OutputRoot='Build/Evidence/REA6.1B.2-E3-Aggregate/Primary')
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression
$script:checks=[Collections.Generic.List[object]]::new()
$script:json=[Collections.Generic.List[object]]::new()
$script:nested=[Collections.Generic.List[object]]::new()
$script:manifests=[Collections.Generic.List[object]]::new()
$script:zipDepthLimit=12
$script:zipEntryLimit=50000
$script:zipEntryCount=[long]0
$script:zipExpandedByteLimit=[long](256*1024*1024)
$script:zipExpandedBytes=[long]0
$script:zipSingleEntryByteLimit=[long](64*1024*1024)
$script:crcTable=[uint32[]]::new(256)
for($n=0;$n-lt 256;$n++){$v=[uint32]$n;for($j=0;$j-lt 8;$j++){if($v-band 1){$v=[uint32](([uint64]$v-shr 1)-bxor [uint64]3988292384)}else{$v=[uint32]($v-shr 1)}};$script:crcTable[$n]=$v}
function Check([string]$n,[bool]$ok,[string]$d=''){ $script:checks.Add([pscustomobject]@{name=$n;passed=$ok;detail=$d});Write-Host "CHECK $n : $(if($ok){'PASS'}else{'FAIL'}) $d";if(-not $ok){throw "E3 aggregate primary failure: $n :: $d"} }
function HashBytes([byte[]]$b){$x=[Security.Cryptography.SHA256]::Create();try{return ([BitConverter]::ToString($x.ComputeHash($b))).Replace('-','').ToLowerInvariant()}finally{$x.Dispose()}}
function HF([string]$p){$x=[Security.Cryptography.SHA256]::Create();$s=[IO.File]::OpenRead($p);try{return ([BitConverter]::ToString($x.ComputeHash($s))).Replace('-','').ToLowerInvariant()}finally{$s.Dispose();$x.Dispose()}}
function CRC([byte[]]$b){$c=[uint32]::MaxValue;foreach($v in $b){$i=[int](($c-bxor [uint32]$v)-band 255);$c=[uint32](($c-shr 8)-bxor $script:crcTable[$i])};return ('{0:x8}'-f [uint32]($c-bxor [uint32]::MaxValue))}
function U16([byte[]]$b,[int]$o){if($o-lt 0 -or $o+2-gt $b.Length){throw 'ZIP U16 bounds'};[BitConverter]::ToUInt16($b,$o)}
function U32([byte[]]$b,[int]$o){if($o-lt 0 -or $o+4-gt $b.Length){throw 'ZIP U32 bounds'};[BitConverter]::ToUInt32($b,$o)}
function SafePath([string]$p){$p=$p.Replace('\','/');if([string]::IsNullOrWhiteSpace($p)-or $p.StartsWith('/')-or $p-match '^[A-Za-z]:'-or $p.Contains([char]0)){throw "Unsafe ZIP path $p"};foreach($x in $p.Split('/')){if($x-eq '.'-or $x-eq '..'){throw "ZIP traversal $p"}};return $p}
function Api([string]$u){$h=@{Authorization="Bearer $env:GITHUB_TOKEN";Accept='application/vnd.github+json';'X-GitHub-Api-Version'='2022-11-28'};Invoke-RestMethod -Method Get -Uri $u -Headers $h -TimeoutSec 60}
function Download([long]$id,[string]$path){
  $uri="https://api.github.com/repos/$Repository/actions/artifacts/$id/zip"
  $location=$null;$failure=[Collections.Generic.List[string]]::new()
  foreach($scheme in @('Bearer','token')){
    $handler=[Net.Http.HttpClientHandler]::new();$handler.AllowAutoRedirect=$false;$client=[Net.Http.HttpClient]::new($handler)
    try{
      $request=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,$uri)
      $request.Headers.Authorization=[Net.Http.Headers.AuthenticationHeaderValue]::new($scheme,$env:GITHUB_TOKEN)
      $request.Headers.UserAgent.ParseAdd('Sharnou-E3Aggregate/1.0')
      $request.Headers.Accept.ParseAdd('application/vnd.github+json')
      $request.Headers.Add('X-GitHub-Api-Version','2022-11-28')
      $response=$client.SendAsync($request).GetAwaiter().GetResult()
      try{
        if([int]$response.StatusCode-in @(301,302,303,307,308)){
          $location=$response.Headers.Location
          if(-not $location){throw "Artifact $id redirect omitted Location."}
          if(-not $location.IsAbsoluteUri){$location=[Uri]::new([Uri]$uri,$location)}
          break
        }
        if($response.IsSuccessStatusCode){
          $stream=$response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
          $file=[IO.File]::Create($path)
          try{$stream.CopyTo($file)}finally{$file.Dispose();$stream.Dispose()}
          return
        }
        $body=$response.Content.ReadAsStringAsync().GetAwaiter().GetResult()
        $failure.Add("scheme=$scheme status=$([int]$response.StatusCode) body=$body")
        if([int]$response.StatusCode -notin @(401,403)){break}
      }finally{$response.Dispose();$request.Dispose()}
    }finally{$client.Dispose();$handler.Dispose()}
  }
  if(-not $location){throw "Artifact $id download authorization failed: $($failure -join ' | ')"}
  # The signed-storage request is a new unauthenticated request; no GitHub bearer/token header is copied.
  $storageHandler=[Net.Http.HttpClientHandler]::new();$storageHandler.AllowAutoRedirect=$true;$storageClient=[Net.Http.HttpClient]::new($storageHandler)
  try{
    $storageRequest=[Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Get,$location)
    if($storageRequest.Headers.Authorization){throw 'GitHub API credentials must not be forwarded to signed storage.'}
    $storageResponse=$storageClient.SendAsync($storageRequest).GetAwaiter().GetResult()
    try{
      if(-not $storageResponse.IsSuccessStatusCode){throw "Signed artifact storage returned HTTP $([int]$storageResponse.StatusCode) for artifact $id."}
      $storageStream=$storageResponse.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
      $output=[IO.File]::Create($path)
      try{$storageStream.CopyTo($output)}finally{$output.Dispose();$storageStream.Dispose()}
    }finally{$storageResponse.Dispose();$storageRequest.Dispose()}
  }finally{$storageClient.Dispose();$storageHandler.Dispose()}
}
function ManifestRows($node,[Collections.Generic.List[object]]$rows){
  if($null-eq $node){return}
  if($node -is [System.Collections.IDictionary]){
    $d=@{};foreach($k in $node.Keys){$d[$k.ToString().ToLowerInvariant()]=$node[$k]}
    $pk=@('path','file','name')|Where-Object{$d.ContainsKey($_)}|Select-Object -First 1
    $hk=@('sha256','sha_256','hash')|Where-Object{$d.ContainsKey($_)}|Select-Object -First 1
    $sk=@('bytes','size','size_bytes','length')|Where-Object{$d.ContainsKey($_)}|Select-Object -First 1
    if($pk-and $hk-and $sk){$rows.Add([pscustomobject]@{path=[string]$d[$pk];sha256=[string]$d[$hk];bytes=[int64]$d[$sk]})}
    foreach($v in $node.Values){ManifestRows $v $rows}
  }elseif($node -is [System.Collections.IEnumerable]-and $node -isnot [string]){foreach($v in $node){ManifestRows $v $rows}}
}
function VerifyManifests([string]$label,[hashtable]$map){
  foreach($mn in @($map.Keys|Where-Object{$_ -match '(^|/)(evidence-manifest\.tsv|manifest\.sha256\.json|review-manifest\.sha256\.json)$'})){
    $rows=[Collections.Generic.List[object]]::new();$mb=[byte[]]$map[$mn]
    if($mn.EndsWith('.tsv')){foreach($line in ([Text.Encoding]::UTF8.GetString($mb)-split '\r?\n')){if([string]::IsNullOrWhiteSpace($line)){continue};$v=$line.Split([char]9,3);if($v.Count-ne 3-or $v[0]-notmatch '^[0-9a-fA-F]{64}$'-or $v[1]-notmatch '^[0-9]+$'){throw "Malformed manifest $label::$mn"};$rows.Add([pscustomobject]@{path=$v[2];sha256=$v[0];bytes=[int64]$v[1]})}}else{$o=[Text.Encoding]::UTF8.GetString($mb)|ConvertFrom-Json -AsHashtable;ManifestRows $o $rows;if($rows.Count-eq 0){throw "Unrecognized manifest schema $label::$mn"}}
    if($rows.Count-eq 0){throw "Empty manifest $label::$mn"};$listed=@{}
    $slash=$mn.LastIndexOf('/');$prefix=if($slash-ge 0){$mn.Substring(0,$slash)}else{''}
    foreach($row in $rows){
      $pn=SafePath ([string]$row.path);$relative=$pn
      if($prefix -and $pn.StartsWith($prefix+'/',[StringComparison]::OrdinalIgnoreCase)){$relative=$pn.Substring($prefix.Length+1)}
      $key=$relative.ToLowerInvariant();if($listed.ContainsKey($key)-or $relative-eq (Split-Path -Leaf $mn)){throw "Duplicate/self manifest path $label::$pn"};$listed[$key]=$true
      $resolved=if($prefix -and -not $pn.StartsWith($prefix+'/',[StringComparison]::OrdinalIgnoreCase)){$prefix+'/'+$pn}else{$pn}
      $actualKey=@($map.Keys|Where-Object{$_.ToLowerInvariant()-eq $resolved.ToLowerInvariant()});if($actualKey.Count-ne 1){throw "Manifest payload missing/ambiguous $label::$pn"}
      $bytes=[byte[]]$map[$actualKey[0]];if((HashBytes $bytes)-ne ([string]$row.sha256).ToLowerInvariant()-or $bytes.Length-ne [int64]$row.bytes){throw "Manifest hash/size mismatch $label::$pn"}
    }
    # Enforce an exact closed set: every payload in this manifest's directory
    # must be listed, hashed and sized; exclude only the manifest itself.
    $actual=@($map.Keys|Where-Object{
      $inside=if($prefix){([string]$_).StartsWith($prefix+'/',[StringComparison]::OrdinalIgnoreCase)}else{$true}
      $inside -and -not [string]::Equals([string]$_,$mn,[StringComparison]::OrdinalIgnoreCase)
    })
    $actualRelative=@{}
    foreach($actualPath in $actual){
      $relativeActual=if($prefix){([string]$actualPath).Substring($prefix.Length+1)}else{[string]$actualPath}
      $actualKey=$relativeActual.ToLowerInvariant()
      if($actualRelative.ContainsKey($actualKey)){throw "Duplicate/case-colliding manifest payload $label::$relativeActual"}
      $actualRelative[$actualKey]=$true
    }
    if($actualRelative.Count-ne $listed.Count){throw "Manifest file-set count mismatch $label::$mn listed=$($listed.Count) actual=$($actualRelative.Count)"}
    foreach($actualKey in $actualRelative.Keys){if(-not $listed.ContainsKey($actualKey)){throw "Unmanifested payload $label::$actualKey"}}
    foreach($listedKey in $listed.Keys){if(-not $actualRelative.ContainsKey($listedKey)){throw "Manifest-listed payload absent $label::$listedKey"}}
    $script:manifests.Add([pscustomobject]@{archive=$label;path=$mn;rows=$rows.Count;closed=$true;sha256=(HashBytes $mb)})
  }
}
function InspectZip([byte[]]$bytes,[string]$label,[int]$depth=0){
  if($depth -gt $script:zipDepthLimit){throw "ZIP nesting depth limit $($script:zipDepthLimit) exceeded $label"}
  $min=[Math]::Max(0,$bytes.Length-65557);$eocd=-1;for($i=$bytes.Length-22;$i-ge $min;$i--){if((U32 $bytes $i)-eq 0x06054b50){$eocd=$i;break}}
  if($eocd-lt 0-or (U16 $bytes ($eocd+4))-ne 0-or (U16 $bytes ($eocd+6))-ne 0){throw "Invalid/split ZIP $label"}
  $count=U16 $bytes ($eocd+10);$cdSize=U32 $bytes ($eocd+12);$pos=[int](U32 $bytes ($eocd+16));if($count-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw "ZIP64 excluded $label"};if(($script:zipEntryCount+[long]$count)-gt $script:zipEntryLimit){throw "ZIP entry-count budget exceeded $label"};$script:zipEntryCount += [long]$count
  $central=@{}
  for($n=0;$n-lt $count;$n++){if((U32 $bytes $pos)-ne 0x02014b50){throw "Bad central record $label"};$flags=U16 $bytes ($pos+8);$method=U16 $bytes ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Encrypted/unsupported ZIP member $label"};$crc=U32 $bytes ($pos+16);$size=U32 $bytes ($pos+24);$nl=U16 $bytes ($pos+28);$el=U16 $bytes ($pos+30);$cl=U16 $bytes ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($bytes,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=SafePath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($central.ContainsKey($key)){throw "Duplicate/case-colliding ZIP path $label::$name"};$central[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[uint64]$size};$pos+=46+$nl+$el+$cl}
  if([uint64]$pos-ne ([uint64](U32 $bytes ($eocd+16))+[uint64]$cdSize)){throw "Central directory size mismatch $label"}
  $ms=[IO.MemoryStream]::new($bytes);$zip=[IO.Compression.ZipArchive]::new($ms,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try {
    if($zip.Entries.Count -ne $central.Count){throw "ZIP entry count mismatch $label"}
    foreach($entry in $zip.Entries){
      $name=SafePath $entry.FullName
      $key=$name.TrimEnd('/').ToLowerInvariant()
      if(-not $central.ContainsKey($key)){throw "Missing central row $label::$name"}
      if([uint64]$entry.Length -ne $central[$key].size){throw "Declared length mismatch $label::$name"}
      if([long]$entry.Length -gt $script:zipSingleEntryByteLimit){throw "ZIP member exceeds single-entry byte budget $label::$name"}
      if($entry.FullName.EndsWith('/')){
        if($entry.Length -ne 0 -or $central[$key].crc -ne '00000000'){throw "Invalid directory ZIP row $label::$name"}
        continue
      }
      $stream=$entry.Open()
      $memory=[IO.MemoryStream]::new()
      $buffer=[byte[]]::new(81920)
      [long]$entryBytes=0
      try{
        while(($read=$stream.Read($buffer,0,$buffer.Length)) -gt 0){
          $entryBytes += [long]$read
          if($entryBytes -gt [long]$entry.Length){throw "Inflated member exceeds declared length $label::$name"}
          if(($script:zipExpandedBytes+[long]$read) -gt $script:zipExpandedByteLimit){throw "Aggregate ZIP expansion budget exceeded $label"}
          $script:zipExpandedBytes += [long]$read
          $memory.Write($buffer,0,$read)
        }
        $data=$memory.ToArray()
      }finally{$memory.Dispose();$stream.Dispose()}
      if($entryBytes -ne [long]$entry.Length){throw "Inflated member length mismatch $label::$name"}
      if((CRC $data) -ne $central[$key].crc -or [uint64]$data.Length -ne $central[$key].size){throw "CRC/inflated size failure $label::$name"}
      $map[$name]=$data
      if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(HashBytes $data);text=[Text.Encoding]::UTF8.GetString($data)})}
      if($name.EndsWith('.zip')){$sha=HashBytes $data;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$sha;bytes=$data.Length});InspectZip $data "$label!/$name" ($depth+1)|Out-Null}
    }
  }finally{$zip.Dispose();$ms.Dispose()}
  VerifyManifests $label $map
  return [pscustomobject]@{entry_count=$count;file_count=$map.Count}
}
function CompareEdge([string]$repo,$edge){
  $edgeName=$repo
  if($edge -is [System.Collections.IDictionary]){if($edge.Contains('from')){$edgeName=[string]$edge['from']}}
  $c=Api "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  Check "$edgeName ahead count" ([int]$c.ahead_by-eq [int]$edge.ahead_by) "actual=$($c.ahead_by)"
  Check "$edgeName zero behind" ([int]$c.behind_by-eq 0) "actual=$($c.behind_by)"
  Check "$edgeName merge base" ($c.merge_base_commit.sha-eq $edge.merge_base) "actual=$($c.merge_base_commit.sha)"
  [pscustomobject]@{from=$edgeName;base=$edge.base;head=$edge.head;ahead_by=$c.ahead_by;behind_by=$c.behind_by;merge_base=$c.merge_base_commit.sha}
}
function WriteJson([string]$p,$v){[IO.File]::WriteAllText($p,($v|ConvertTo-Json -Depth 80),[Text.UTF8Encoding]::new($false))}
function NewManifest([string]$root){
  $rows=[Collections.Generic.List[object]]::new();foreach($f in (Get-ChildItem -LiteralPath $root -Recurse -File|Sort-Object FullName)){$rel=$f.FullName.Substring([IO.Path]::GetFullPath($root).TrimEnd('\').Length+1).Replace('\','/');if($rel-ne 'manifest.sha256.json'){$rows.Add([pscustomobject]@{path=$rel;sha256=(HF $f.FullName);bytes=[long]$f.Length})}}
  WriteJson (Join-Path $root 'manifest.sha256.json') ([ordered]@{schema='sharnou-rea61b2-closed-manifest/1';file_count=$rows.Count;files=$rows.ToArray()})
}
if([string]::IsNullOrWhiteSpace($env:GITHUB_TOKEN)){throw 'Read-only GITHUB_TOKEN is required'}
$repoRoot=(& git rev-parse --show-toplevel).Trim();$head=(& git rev-parse HEAD).Trim();Check 'Exact workflow checkout' ($head-eq $env:GITHUB_SHA) $head
$matrix=Get-Content -LiteralPath (Join-Path $repoRoot $MatrixPath) -Raw -Encoding UTF8|ConvertFrom-Json -AsHashtable
Check 'Frozen implementation branch' ($matrix.implementation_branch-eq 'qualification/rea6-1b2-e3-aggregate-20261209') $matrix.implementation_branch
Check 'Frozen E3.5 acceptance starting head' ($matrix.exact_starting_engine_head-eq 'a65d6308f27fd5cf06a7bbd34fa812b4f8591458') $matrix.exact_starting_engine_head
$base=Api "https://api.github.com/repos/$Repository/compare/$($matrix.exact_starting_engine_head)...$head"
Check 'Implementation descends from exact E3.5 acceptance head' ($base.status-eq 'ahead'-and [int]$base.behind_by-eq 0-and $base.merge_base_commit.sha-eq $matrix.exact_starting_engine_head) "status=$($base.status) ahead=$($base.ahead_by) behind=$($base.behind_by)"
$out=Join-Path $repoRoot $OutputRoot;if(Test-Path $out){Remove-Item -LiteralPath $out -Recurse -Force};$src=Join-Path $out 'source-artifacts';New-Item -ItemType Directory -Path $src -Force|Out-Null
$register=[Collections.Generic.List[object]]::new()
foreach($a in $matrix.artifact_register){
  $id=[long]$a.id;$meta=Api "https://api.github.com/repos/$Repository/actions/artifacts/$id"
  Check "Artifact $id exact ID/name/run" ([long]$meta.id-eq $id-and $meta.name-eq $a.name-and [long]$meta.workflow_run.id-eq [long]$a.run_id) "name=$($meta.name) run=$($meta.workflow_run.id)"
  Check "Artifact $id not expired" (-not [bool]$meta.expired) "expired=$($meta.expired)"
  $run=Api "https://api.github.com/repos/$Repository/actions/runs/$($a.run_id)"
  Check "Run $($a.run_id) successful" ($run.status-eq 'completed'-and $run.conclusion-eq 'success') "status=$($run.status) conclusion=$($run.conclusion)"
  $file=Join-Path $src "$id.zip";Download $id $file;$sha=HF $file
  Check "Artifact $id outer SHA-256" ($sha-eq $a.outer_sha256) $sha
  $beforeN=$script:nested.Count;$beforeJ=$script:json.Count;Write-Host "ZIP TRACE: begin artifact=$id bytes=$((Get-Item -LiteralPath $file).Length)";try{$info=InspectZip ([IO.File]::ReadAllBytes($file)) "artifact:$id";Write-Host "ZIP TRACE: complete artifact=$id entries=$($info.entry_count)"}catch{Write-Host "ZIP TRACE: exception artifact=$id";Write-Host $_.ScriptStackTrace;($_|Format-List * -Force|Out-String)|Write-Host;throw}
  $newNestedArtifacts=@($script:nested|Select-Object -Skip $beforeN)
  if($a.ContainsKey('inner_sha256') -and $a.inner_sha256){Check "Artifact $id exact nested package hash" (@($newNestedArtifacts|Where-Object{$_.sha256-eq $a.inner_sha256}).Count-ge 1) $a.inner_sha256}
  if($a.ContainsKey('inner_review_zip_sha256') -and $a.inner_review_zip_sha256){Check "Artifact $id exact reviewer ZIP hash" (@($newNestedArtifacts|Where-Object{$_.sha256-eq $a.inner_review_zip_sha256}).Count-ge 1) $a.inner_review_zip_sha256}
  if($a.ContainsKey('independent_acceptance_json_sha256') -and $a.independent_acceptance_json_sha256){$j=@($script:json|Select-Object -Skip $beforeJ|Where-Object{$_.sha256-eq $a.independent_acceptance_json_sha256});Check "Artifact $id exact acceptance JSON hash" ($j.Count-eq 1) "matches=$($j.Count)"}
  $register.Add([pscustomobject]@{stage=$a.stage;role=$a.role;artifact_id=$id;artifact_name=$meta.name;workflow_run_id=[long]$a.run_id;api_run_head=$run.head_sha;api_run_branch=$run.head_branch;artifact_size_bytes=[long]$meta.size_in_bytes;outer_sha256=$sha;zip_entry_count=$info.entry_count;nested_zip_count=$newNestedArtifacts.Count})
}
$stageRows=[Collections.Generic.List[object]]::new()
foreach($sn in @('E3.1','E3.2','E3.3','E3.4','E3.5')){
  $s=$matrix.accepted_stages[$sn];$ids=@($matrix.artifact_register|Where-Object{$_.stage-eq $sn}|ForEach-Object{[string]$_.id});$pattern='^artifact:('+($ids -join '|')+')(!|$)';$group=($script:json|Where-Object{$_.archive -match $pattern}|ForEach-Object{$_.text})-join [Environment]::NewLine
  $pin=if($sn-eq 'E3.5'){$matrix.compiler_pins.E3_5}else{$matrix.compiler_pins.E3_1_through_E3_4}
  if($sn-eq 'E3.5'){
    $testedEvidencePresent=$group.Contains($s.tested_head)
    Check "$sn evidence reports contain exact tested head" $testedEvidencePresent "tested_head=$($s.tested_head)"
    $recordEdges=@($matrix.engine_ancestry|Where-Object{$_.from-eq 'E3.5 D tested'-and $_.base-eq $s.tested_head-and $_.head-eq $s.acceptance_record_head})
    Check "$sn acceptance-record head is pinned by exact ancestry edge" ($recordEdges.Count-eq 1) "tested=$($s.tested_head) record=$($s.acceptance_record_head) matches=$($recordEdges.Count)"
  }else{
    Check "$sn reports contain exact accepted head" ($group.Contains($s.accepted_head)) "accepted_head=$($s.accepted_head)"
  }
  Check "$sn reports contain exact Compiler pin" ($group.Contains($pin)) $pin
  if($sn -in @('E3.1','E3.2','E3.3')){
    $primaryArtifact=@($matrix.artifact_register|Where-Object{$_.stage-eq $sn-and $_.role-eq 'primary_candidate'})[0]
    $independentArtifact=@($matrix.artifact_register|Where-Object{$_.stage-eq $sn-and $_.role-eq 'independent_review'})[0]
    $primaryRows=@($script:json|Where-Object{$_.archive -match ('^artifact:'+([string]$primaryArtifact.id)+'(!|$)')-and $_.path-eq 'PrimaryReport.json'})
    $independentRows=@($script:json|Where-Object{$_.archive -match ('^artifact:'+([string]$independentArtifact.id)+'(!|$)')-and $_.path-eq 'IndependentReview.json'})
    Check "$sn exact primary report is present once" ($primaryRows.Count-eq 1) "matches=$($primaryRows.Count)"
    Check "$sn exact independent report is present once" ($independentRows.Count-eq 1) "matches=$($independentRows.Count)"
    $primaryDoc=$primaryRows[0].text|ConvertFrom-Json -AsHashtable
    $independentDoc=$independentRows[0].text|ConvertFrom-Json -AsHashtable
    $primaryPass=($primaryDoc.disposition -match '^PASS_PRIMARY_NATIVE_')-and ($primaryDoc.engine_head-eq $s.accepted_head)-and ($primaryDoc.compiler_head-eq $pin)-and ([int]$primaryDoc.failed-eq 0)-and ([int]$primaryDoc.passed-eq [int]$primaryDoc.check_count)
    $independentPass=($independentDoc.disposition -match '^PASS_INDEPENDENT_DOWNLOADED_')-and ($independentDoc.engine_head-eq $s.accepted_head)-and ($independentDoc.compiler_head-eq $pin)-and ([int]$independentDoc.failed-eq 0)-and ([int]$independentDoc.passed-eq [int]$independentDoc.check_count)
    Check "$sn primary report disposition, head, compiler and checks" $primaryPass "disposition=$($primaryDoc.disposition) passed=$($primaryDoc.passed)/$($primaryDoc.check_count) failed=$($primaryDoc.failed)"
    Check "$sn independent report disposition, head, compiler and checks" $independentPass "disposition=$($independentDoc.disposition) passed=$($independentDoc.passed)/$($independentDoc.check_count) failed=$($independentDoc.failed)"
  }elseif($sn-eq 'E3.4'){
    $aggregateRows=@($script:json|Where-Object{$_.archive -match '^artifact:16212461451(!|$)'-and $_.path-eq 'AggregateReport.json'})
    Check 'E3.4-D exact aggregate report is present once' ($aggregateRows.Count-eq 1) "matches=$($aggregateRows.Count)"
    $aggregateDoc=$aggregateRows[0].text|ConvertFrom-Json -AsHashtable
    $aggregatePass=($aggregateDoc.disposition-eq 'PASS_E3_4D_EXACT_HEAD_AGGREGATE_ACCEPTANCE')-and ($aggregateDoc.d_engine_head-eq $s.accepted_head)-and ($aggregateDoc.exact_compiler_head-eq $pin)-and ($aggregateDoc.e3_4_d_accepted-eq $true)-and ($aggregateDoc.e3_4_accepted-eq $true)-and ([int]$aggregateDoc.check_count-eq 192)-and ([int]$aggregateDoc.passed-eq 192)-and ([int]$aggregateDoc.failed-eq 0)
    Check 'E3.4-D exact accepted aggregate disposition and 192/192' $aggregatePass "disposition=$($aggregateDoc.disposition) accepted=$($aggregateDoc.e3_4_accepted) passed=$($aggregateDoc.passed)/$($aggregateDoc.check_count) failed=$($aggregateDoc.failed)"
  }else{
    Check 'E3.5-D independent acceptance disposition is present' ($group.Contains('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW')) 'exact downloaded acceptance report'
  }
  $n=$s.native_invocations;$pri=if($sn-eq 'E3.5'){$n.B_primary}else{$n.primary};$ind=if($sn-eq 'E3.5'){$n.C_independent}else{$n.independent}
  $acceptedHead=$null;$testedHead=$null;$acceptanceRecordHead=$null
  if($s.ContainsKey('accepted_head')){$acceptedHead=[string]$s.accepted_head}
  if($s.ContainsKey('tested_head')){$testedHead=[string]$s.tested_head}
  if($s.ContainsKey('acceptance_record_head')){$acceptanceRecordHead=[string]$s.acceptance_record_head}
  $stageRows.Add([pscustomobject]@{stage=$sn;accepted_head=$acceptedHead;tested_head=$testedHead;acceptance_record_head=$acceptanceRecordHead;compiler=$pin;primary=[int]$pri;independent=[int]$ind;total=[int]$n.total})
}
$e34Rows=@($script:json|Where-Object{$_.archive -match '^artifact:16212461451(!|$)'-and $_.path-eq 'AggregateReport.json'})
Check 'E3.4-D exact aggregate report is present once for aggregate reconciliation' ($e34Rows.Count-eq 1) "matches=$($e34Rows.Count)"
$e34Doc=$e34Rows[0].text|ConvertFrom-Json -AsHashtable
$e34AggregatePass=($e34Doc.disposition-eq 'PASS_E3_4D_EXACT_HEAD_AGGREGATE_ACCEPTANCE')-and ($e34Doc.d_engine_head-eq $matrix.accepted_stages['E3.4'].accepted_head)-and ($e34Doc.exact_compiler_head-eq $matrix.compiler_pins.E3_1_through_E3_4)-and ([int]$e34Doc.case_rows-eq 81)-and ([int]$e34Doc.unique_raw_inputs-eq 80)-and ([int]$e34Doc.event_transitions-eq 9)-and ([int]$e34Doc.manifest_mismatches-eq 0)-and ([int]$e34Doc.primary_compiler_passed-eq 93)-and ([int]$e34Doc.independent_compiler_passed-eq 93)-and ([int]$e34Doc.primary_native_invocations-eq 162)-and ([int]$e34Doc.independent_native_invocations-eq 162)-and ([int]$e34Doc.total_reconciled_native_invocations-eq 324)-and ([int]$e34Doc.check_count-eq 192)-and ([int]$e34Doc.passed-eq 192)-and ([int]$e34Doc.failed-eq 0)
Check 'E3.4-D 192/192, 162+162/324, 81/80/9 and zero manifest mismatches' $e34AggregatePass "checks=$($e34Doc.passed)/$($e34Doc.check_count) calls=$($e34Doc.primary_native_invocations)+$($e34Doc.independent_native_invocations)/$($e34Doc.total_reconciled_native_invocations) rows=$($e34Doc.case_rows) unique=$($e34Doc.unique_raw_inputs) transitions=$($e34Doc.event_transitions) manifest_mismatches=$($e34Doc.manifest_mismatches)"
$e35PrimaryRows=@($script:json|Where-Object{$_.archive -match '^artifact:16292233294(!|$)'-and $_.path-eq 'reports/D-primary-report.json'})
Check 'E3.5-D exact primary report is present once' ($e35PrimaryRows.Count-eq 1) "matches=$($e35PrimaryRows.Count)"
$e35ReviewRows=@($script:json|Where-Object{$_.archive -match '^artifact:16292026930(!|$)'-and $_.path-eq 'D-independent-review-acceptance.json'})
Check 'E3.5-D exact independent acceptance JSON is present once' ($e35ReviewRows.Count-eq 1) "matches=$($e35ReviewRows.Count)"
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
$e35PrimaryPass=($e35PrimaryDoc.schema-eq 'sharnou-rea61b2-e35d-primary-aggregate-report/1')-and ($e35PrimaryDoc.disposition-eq 'PASS_E3_5D_PRIMARY_PENDING_INDEPENDENT_REVIEW')-and ($e35PrimaryDoc.d_head-eq $s.tested_head)-and ($e35PrimaryDoc.compiler_source.commit-eq $pin)-and ([int]$e35Population.B-eq 221)-and ([int]$e35Population.C-eq 221)-and ([int]$e35Population.one_to_one_pairs-eq 221)-and ([int]$e35Population.total_native_invocations-eq 442)-and ([int]$e35Population.duplicates-eq 0)-and ([int]$e35Population.missing-eq 0)-and ([int]$e35Population.unexplained_mismatches-eq 0)-and ([int]$e35Response.byte_identical_pairs-eq 221)-and ([int]$e35Response.expected_oracle_passes-eq 221)-and ($e35Response.all_nine_header_fields_checked-eq $true)-and ($e35Response.all_projection_exact_responses_byte_checked-eq $true)-and ($e35Response.all_token_payload_sha256_checked-eq $true)-and ($e35Memory.all_invariants_pass-eq $true)-and ([int]$e35Memory.guard_sentinel_tail_pairs-eq 221)-and ([int]$e35Memory.pointer_range_pairs-eq 221)-and ([int]$e35Memory.source_immutability_pairs-eq 221)-and ([int]$e35B.native_calls-eq 221)-and ([int]$e35C.native_calls-eq 221)-and ([int]$e35B.failed-eq 0)-and ([int]$e35C.failed-eq 0)-and ($e35B.compiler_regressions-eq '93/93')-and ($e35C.compiler_regressions-eq '93/93')-and ([int]$e35Projection.named_rows-eq 81)-and ([int]$e35Projection.unique_raw_inputs-eq 80)-and ([int]$e35Projection.accepted_overlays-eq 9)-and ([int]$e35PrimaryDoc.predecessor_inspections.B.checks_passed-eq 7)-and ([int]$e35PrimaryDoc.predecessor_inspections.B.checks_failed-eq 0)-and ([int]$e35PrimaryDoc.predecessor_inspections.C.checks_passed-eq 10)-and ([int]$e35PrimaryDoc.predecessor_inspections.C.checks_failed-eq 0)-and ($e35PrimaryDoc.source_packages.B.closed_path_set-eq 'PASS')-and ($e35PrimaryDoc.source_packages.B.zip_crc-eq 'PASS')-and ($e35PrimaryDoc.source_packages.C.closed_path_set-eq 'PASS')-and ($e35PrimaryDoc.source_packages.C.zip_crc-eq 'PASS')-and ($e35PrimaryDoc.status_fields.e3_5_d_primary_pass-eq $true)-and ($e35PrimaryDoc.status_fields.e3_5_d_independent_review_pass-eq $false)-and ($e35PrimaryDoc.status_fields.e3_aggregate_accepted-eq $false)-and ($e35PrimaryDoc.status_fields.e4_authorized-eq $false)
Check 'E3.5-D primary report: 221+221/442, zero mismatch, exact response/memory invariants and closed B/C packages' $e35PrimaryPass "schema=$($e35PrimaryDoc.schema) disposition=$($e35PrimaryDoc.disposition) pairs=$($e35Population.one_to_one_pairs) total=$($e35Population.total_native_invocations) mismatches=$($e35Population.unexplained_mismatches) projection_rows=$($e35Projection.named_rows)"
$dArtifactRow=@($matrix.artifact_register|Where-Object{[long]$_.id-eq 16292233294})
$e35ReviewZipMatches=@($script:nested|Where-Object{$_.archive -match '^artifact:16292026930(!|$)'-and $_.sha256-eq $s.D_independent_review_zip_sha256})
$e35ReviewPass=($e35ReviewDoc.schema-eq 'sharnou-rea61b2-e35d-downloaded-aggregate-review/1')-and ($e35ReviewDoc.disposition-eq 'ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW')-and ($e35ReviewRows[0].sha256-eq $s.D_independent_acceptance_json_sha256)-and ([long]$e35ReviewDoc.d_aggregate_artifact.id-eq 16292233294)-and ($e35ReviewDoc.d_aggregate_artifact.name-eq 'REA6.1B.2-E3.5-D-aggregate-evidence')-and ([long]$e35ReviewDoc.d_aggregate_artifact.uploaded_workflow_run_id-eq 48317961851)-and ($e35ReviewDoc.d_aggregate_artifact.outer_sha256-eq $s.D_aggregate_inner_sha256)-and ($e35ReviewDoc.d_aggregate_package.sha256-eq $s.D_aggregate_inner_sha256)-and ($e35ReviewDoc.d_aggregate_package.manifest.crc-eq 'PASS')-and ($e35ReviewDoc.d_aggregate_package.manifest.path_set-eq 'CLOSED')-and ($e35ReviewZipMatches.Count-eq 1)-and ($e35ReviewAccept.e3_5_accepted-eq $true)-and ($e35ReviewAccept.e3_5_d_aggregate_qualified-eq $true)-and ($e35ReviewAccept.independent_downloaded_package_review_passed-eq $true)-and ($e35ReviewAccept.e3_aggregate_accepted-eq $false)-and ($e35ReviewAccept.e4_authorized-eq $false)-and ([int]$e35ReviewNative.B_native_invocations-eq 221)-and ([int]$e35ReviewNative.C_native_invocations-eq 221)-and ([int]$e35ReviewNative.one_to_one_pairs-eq 221)-and ([int]$e35ReviewNative.total_native_invocations-eq 442)-and ([int]$e35ReviewNative.duplicates-eq 0)-and ([int]$e35ReviewNative.missing-eq 0)-and ([int]$e35ReviewNative.mismatches-eq 0)-and ($e35ReviewNative.all_81_projection_exact_outputs_rechecked-eq $true)-and ($e35ReviewNative.all_call_output_buffers_compared-eq $true)-and ($e35ReviewNative.all_expected_headers_and_token_digests_rechecked-eq $true)-and ($e35ReviewNative.all_raw_input_bytes_compared-eq $true)-and ([int]$e35CompilerB.passed-eq 93)-and ([int]$e35CompilerB.required-eq 93)-and ([int]$e35CompilerB.failed-eq 0)-and ($e35CompilerB.independently_recounted-eq $true)-and ([int]$e35CompilerC.passed-eq 93)-and ([int]$e35CompilerC.required-eq 93)-and ([int]$e35CompilerC.failed-eq 0)-and ($e35CompilerC.independently_recounted-eq $true)
Check 'E3.5-D independently downloaded acceptance: exact report digests, 221 pairs, zero mismatch, 93/93 compiler lanes and E3/E4 safety flags' $e35ReviewPass "disposition=$($e35ReviewDoc.disposition) pairs=$($e35ReviewNative.one_to_one_pairs) total=$($e35ReviewNative.total_native_invocations) mismatches=$($e35ReviewNative.mismatches) review_zip_matches=$($e35ReviewZipMatches.Count)"
$inv=$matrix.invocation_ledger;$pc=0;$ic=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4','E3_5')){$pc+=[int]$inv[$k].primary;$ic+=[int]$inv[$k].independent}
Check 'Primary total is 547' ($pc-eq 547-and $inv.aggregate.primary-eq 547) "$pc"
Check 'Independent total is 547' ($ic-eq 547-and $inv.aggregate.independent-eq 547) "$ic"
Check 'Total is 1,094' ($pc+$ic-eq 1094-and $inv.aggregate.total-eq 1094) "$($pc+$ic)"
Check 'E3.5-A 13 smoke calls remain separate' ($inv.E3_5_A_smoke.total-eq 13-and $inv.E3_5_A_smoke.separate_from_1094-eq $true) '13 excluded from 1,094'
Check 'Aggregate audit adds zero native calls' ($inv.E3_aggregate_new_native_calls-eq 0) 'evidence-only'
Check 'Nested evidence packages expose closed manifests' ($script:manifests.Count -gt 0) "verified=$($script:manifests.Count)"
$engineEdges=[Collections.Generic.List[object]]::new();foreach($edge in $matrix.engine_ancestry){$engineEdges.Add((CompareEdge $Repository $edge))}
$ce=$matrix.compiler_pins.ancestry;$compilerEdge=CompareEdge 'Sharnou/Sharnou-Compiler' $ce
WriteJson (Join-Path $out 'E3-immutable-artifact-register.json') $register.ToArray()
WriteJson (Join-Path $out 'E3-stage-evidence-ledger.json') ([pscustomobject]@{stages=$stageRows.ToArray();primary_total=$pc;independent_total=$ic;total=($pc+$ic);E3_5_A_smoke_calls_separate=13;new_native_calls=0})
WriteJson (Join-Path $out 'E3-compiler-and-ancestry-reconciliation.json') ([pscustomobject]@{engine_edges=$engineEdges.ToArray();compiler_edge=$compilerEdge;compiler_pins=$matrix.compiler_pins})
[IO.File]::WriteAllText((Join-Path $out 'E3-discrepancy-ledger.json'),'[]',[Text.UTF8Encoding]::new($false))
$report=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-primary-report/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='PRIMARY_AUDIT_PASS_PENDING_SEPARATE_INDEPENDENT_REVIEW';exact_aggregate_head=$head;exact_starting_engine_head=$matrix.exact_starting_engine_head;primary_audit_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;primary_invocations=$pc;independent_invocations=$ic;total_invocations=($pc+$ic);new_native_invocations=0;production_rebuild_performed=$false;production_dll_modified=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;manifest_count=$script:manifests.Count;zip_count=$script:nested.Count;zip_entry_count=$script:zipEntryCount;zip_expanded_bytes=$script:zipExpandedBytes;zip_depth_limit=$script:zipDepthLimit}
WriteJson (Join-Path $out 'E3-aggregate-primary-report.json') $report
$pkg=Join-Path $out 'candidate-package';New-Item -ItemType Directory -Path $pkg -Force|Out-Null
Copy-Item -LiteralPath $src -Destination (Join-Path $pkg 'source-artifacts') -Recurse
foreach($name in @('E3-aggregate-primary-report.json','E3-stage-evidence-ledger.json','E3-immutable-artifact-register.json','E3-compiler-and-ancestry-reconciliation.json','E3-discrepancy-ledger.json')){Copy-Item (Join-Path $out $name) (Join-Path $pkg $name)}
NewManifest $pkg
$package=Join-Path $out 'REA6.1B.2-E3-Aggregate-Candidate.zip';[IO.Compression.ZipFile]::CreateFromDirectory($pkg,$package,[IO.Compression.CompressionLevel]::NoCompression,$false)
$pkgHash=HF $package;Check 'Primary candidate ZIP created' ((Get-Item $package).Length -gt 0-and $pkgHash-match '^[0-9a-f]{64}$') "sha256=$pkgHash"
Write-Host "E3_PRIMARY_PACKAGE_SHA256=$pkgHash"
Write-Host 'E3_AGGREGATE_PRIMARY_AUDIT_PASS_PENDING_INDEPENDENT_REVIEW'
