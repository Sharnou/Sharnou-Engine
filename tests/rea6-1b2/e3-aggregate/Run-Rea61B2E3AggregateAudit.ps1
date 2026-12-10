[CmdletBinding()]
param([string]$Repository='Sharnou/Sharnou-Engine',[string]$MatrixPath='tests/rea6-1b2/e3-aggregate/REA6.1B.2-E3-Aggregate-Acceptance.json',[string]$OutputRoot='Build/Evidence/REA6.1B.2-E3-Aggregate/Primary')
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression
$script:checks=[Collections.Generic.List[object]]::new()
$script:json=[Collections.Generic.List[object]]::new()
$script:nested=[Collections.Generic.List[object]]::new()
$script:manifests=[Collections.Generic.List[object]]::new()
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
function VerifyManifests([string]$label,[hashtable]$map) {
  $manifestNames = @($map.Keys | Where-Object { $_ -match '(^|/)(evidence-manifest\.tsv|manifest\.sha256\.json|review-manifest\.sha256\.json)$' })
  foreach ($manifestName in $manifestNames) {
    $rows = [Collections.Generic.List[object]]::new()
    $manifestBytes = [byte[]]$map[$manifestName]

    if ($manifestName.EndsWith('.tsv')) {
      foreach ($line in ([Text.Encoding]::UTF8.GetString($manifestBytes) -split '\r?\n')) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $parts = $line.Split([char]9, 3)
        if ($parts.Count -ne 3) { throw "Malformed TSV manifest $label::$manifestName" }
        if ($parts[0] -notmatch '^[0-9a-fA-F]{64}$') { throw "Malformed SHA-256 in manifest $label::$manifestName" }
        if ($parts[1] -notmatch '^(0|[1-9][0-9]*)$') { throw "Malformed byte count in manifest $label::$manifestName" }
        if ([string]::IsNullOrWhiteSpace($parts[2])) { throw "Empty path in manifest $label::$manifestName" }
        $rows.Add([pscustomobject]@{ path=$parts[2]; sha256=$parts[0]; bytes=[int64]$parts[1] })
      }
    }
    else {
      $manifestObject = [Text.Encoding]::UTF8.GetString($manifestBytes) | ConvertFrom-Json -AsHashtable
      ManifestRows $manifestObject $rows
      if ($rows.Count -eq 0) { throw "Unrecognized or empty JSON manifest $label::$manifestName" }
      $declaredCount = $manifestObject['file_count']
      if ($null -ne $declaredCount -and [int]$declaredCount -ne $rows.Count) {
        throw "Manifest declared file_count mismatch $label::$manifestName"
      }
    }

    if ($rows.Count -eq 0) { throw "Empty manifest $label::$manifestName" }
    $listed = @{}
    $slash = $manifestName.LastIndexOf('/')
    $prefix = if ($slash -ge 0) { $manifestName.Substring(0, $slash) } else { '' }

    foreach ($row in $rows) {
      $expectedHash = [string]$row.sha256
      $expectedBytes = [int64]$row.bytes
      if ($expectedHash -notmatch '^[0-9a-fA-F]{64}$' -or $expectedBytes -lt 0) {
        throw "Malformed manifest digest/size $label::$manifestName"
      }

      $manifestPath = SafePath ([string]$row.path)
      $relativePath = $manifestPath
      if ($prefix -and $manifestPath.StartsWith($prefix + '/', [StringComparison]::OrdinalIgnoreCase)) {
        $relativePath = $manifestPath.Substring($prefix.Length + 1)
      }

      $listedKey = $relativePath.ToLowerInvariant()
      if ($listed.ContainsKey($listedKey)) { throw "Duplicate manifest path $label::$manifestPath" }
      if ([string]::Equals($relativePath, (Split-Path -Leaf $manifestName), [StringComparison]::OrdinalIgnoreCase)) {
        throw "Manifest refers to itself $label::$manifestPath"
      }
      $listed[$listedKey] = $true

      $resolvedPath = if ($prefix -and -not $manifestPath.StartsWith($prefix + '/', [StringComparison]::OrdinalIgnoreCase)) {
        $prefix + '/' + $manifestPath
      } else {
        $manifestPath
      }
      $matches = @($map.Keys | Where-Object {
        [string]::Equals([string]$_, $resolvedPath, [StringComparison]::OrdinalIgnoreCase)
      })
      if ($matches.Count -ne 1) { throw "Manifest payload missing/ambiguous $label::$manifestPath" }

      $payloadBytes = [byte[]]$map[$matches[0]]
      if ((HashBytes $payloadBytes) -ne $expectedHash.ToLowerInvariant() -or $payloadBytes.Length -ne $expectedBytes) {
        throw "Manifest hash/size mismatch $label::$manifestPath"
      }
    }

    # Exact closed-set comparison: exclude only this manifest. Other manifests remain
    # payloads and therefore must be listed and hashed by the enclosing manifest.
    $actualPaths = @($map.Keys | Where-Object {
      $inside = if ($prefix) {
        ([string]$_).StartsWith($prefix + '/', [StringComparison]::OrdinalIgnoreCase)
      } else {
        $true
      }
      $inside -and -not [string]::Equals([string]$_, $manifestName, [StringComparison]::OrdinalIgnoreCase)
    })
    $actualRelative = @{}
    foreach ($actualPath in $actualPaths) {
      $relativePath = if ($prefix) { ([string]$actualPath).Substring($prefix.Length + 1) } else { [string]$actualPath }
      $actualKey = $relativePath.ToLowerInvariant()
      if ($actualRelative.ContainsKey($actualKey)) { throw "Duplicate/case-colliding manifest payload $label::$relativePath" }
      $actualRelative[$actualKey] = $true
    }
    if ($actualRelative.Count -ne $listed.Count) {
      throw "Manifest file-set count mismatch $label::$manifestName expected=$($listed.Count) actual=$($actualRelative.Count)"
    }
    foreach ($actualKey in $actualRelative.Keys) {
      if (-not $listed.ContainsKey($actualKey)) { throw "Unmanifested payload $label::$actualKey" }
    }
    foreach ($listedKey in $listed.Keys) {
      if (-not $actualRelative.ContainsKey($listedKey)) { throw "Manifest-listed payload absent from closed set $label::$listedKey" }
    }

    $script:manifests.Add([pscustomobject]@{
      archive=$label
      path=$manifestName
      rows=$rows.Count
      closed=$true
      sha256=(HashBytes $manifestBytes)
    })
  }
}
function InspectZip([byte[]]$bytes,[string]$label,[int]$depth=0){
  if($depth-gt 5){throw "ZIP nesting depth exceeded $label"}
  $min=[Math]::Max(0,$bytes.Length-65557);$eocd=-1;for($i=$bytes.Length-22;$i-ge $min;$i--){if((U32 $bytes $i)-eq 0x06054b50){$eocd=$i;break}}
  if($eocd-lt 0-or (U16 $bytes ($eocd+4))-ne 0-or (U16 $bytes ($eocd+6))-ne 0){throw "Invalid/split ZIP $label"}
  $count=U16 $bytes ($eocd+10);$cdSize=U32 $bytes ($eocd+12);$pos=[int](U32 $bytes ($eocd+16));if($count-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw "ZIP64 excluded $label"}
  $central=@{}
  for($n=0;$n-lt $count;$n++){if((U32 $bytes $pos)-ne 0x02014b50){throw "Bad central record $label"};$flags=U16 $bytes ($pos+8);$method=U16 $bytes ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Encrypted/unsupported ZIP member $label"};$crc=U32 $bytes ($pos+16);$size=U32 $bytes ($pos+24);$nl=U16 $bytes ($pos+28);$el=U16 $bytes ($pos+30);$cl=U16 $bytes ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($bytes,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=SafePath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($central.ContainsKey($key)){throw "Duplicate/case-colliding ZIP path $label::$name"};$central[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[uint64]$size};$pos+=46+$nl+$el+$cl}
  if([uint64]$pos-ne ([uint64](U32 $bytes ($eocd+16))+[uint64]$cdSize)){throw "Central directory size mismatch $label"}
  $ms=[IO.MemoryStream]::new($bytes);$zip=[IO.Compression.ZipArchive]::new($ms,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try{if($zip.Entries.Count-ne $central.Count){throw "ZIP entry count mismatch $label"};foreach($entry in $zip.Entries){$name=SafePath $entry.FullName;$key=$name.TrimEnd('/').ToLowerInvariant();if(-not $central.ContainsKey($key)){throw "Missing central row $label::$name"};if([uint64]$entry.Length-ne $central[$key].size){throw "Declared length mismatch $label::$name"};if($entry.FullName.EndsWith('/')){if($entry.Length-ne 0-or $central[$key].crc-ne '00000000'){throw "Invalid directory ZIP row $label::$name"};continue};$s=$entry.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$data=$m.ToArray()}finally{$m.Dispose();$s.Dispose()};if((CRC $data)-ne $central[$key].crc-or [uint64]$data.Length-ne $central[$key].size){throw "CRC/inflated size failure $label::$name"};$map[$name]=$data;if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(HashBytes $data);text=[Text.Encoding]::UTF8.GetString($data)})};if($name.EndsWith('.zip')){$sha=HashBytes $data;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$sha;bytes=$data.Length});InspectZip $data "$label!/$name" ($depth+1)|Out-Null}}}finally{$zip.Dispose();$ms.Dispose()}
  VerifyManifests $label $map
  return [pscustomobject]@{entry_count=$count;file_count=$map.Count}
}
function CompareEdge([string]$repo,$edge){
  $c=Api "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  Check "$($edge.from) ahead count" ([int]$c.ahead_by-eq [int]$edge.ahead_by) "actual=$($c.ahead_by)"
  Check "$($edge.from) zero behind" ([int]$c.behind_by-eq 0) "actual=$($c.behind_by)"
  Check "$($edge.from) merge base" ($c.merge_base_commit.sha-eq $edge.merge_base) "actual=$($c.merge_base_commit.sha)"
  [pscustomobject]@{from=$edge.from;base=$edge.base;head=$edge.head;ahead_by=$c.ahead_by;behind_by=$c.behind_by;merge_base=$c.merge_base_commit.sha}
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
  $headPass=if($sn-eq 'E3.5'){$group.Contains($s.tested_head)-and $group.Contains($s.acceptance_record_head)}else{$group.Contains($s.accepted_head)}
  Check "$sn reports contain exact head(s)" $headPass "stage=$sn"
  Check "$sn reports contain exact Compiler pin" ($group.Contains($pin)) $pin
  Check "$sn reports preserve ACCEPT disposition" ($group-match '"state"\s*:\s*"ACCEPT"|ACCEPT_E3_|"disposition"\s*:\s*"ACCEPT') "stage=$sn"
  $n=$s.native_invocations;$pri=if($sn-eq 'E3.5'){$n.B_primary}else{$n.primary};$ind=if($sn-eq 'E3.5'){$n.C_independent}else{$n.independent}
  $stageRows.Add([pscustomobject]@{stage=$sn;accepted_head=$s.accepted_head;tested_head=$s.tested_head;acceptance_record_head=$s.acceptance_record_head;compiler=$pin;primary=[int]$pri;independent=[int]$ind;total=[int]$n.total})
}
$e34=($script:json|Where-Object{$_.archive -match '^artifact:(16186484094|16192011328|16212461451)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
Check 'E3.4-D 192/192 checks present' ($e34.Contains('192/192')) 'D aggregate report'
Check 'E3.4 324 native observations present' ($e34.Contains('324')) '162 primary + 162 independent'
$e35=($script:json|Where-Object{$_.archive -match '^artifact:(16292233294|16292026930)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
foreach($v in @('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW','"pairs": 221','"mismatches": 0','"duplicates": 0','"missing": 0','"projection_outputs_rechecked": 81')){Check "E3.5-D field $v" ($e35.Contains($v)) $v}
$inv=$matrix.invocation_ledger;$pc=0;$ic=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4')){$pc+=[int]$inv[$k].primary;$ic+=[int]$inv[$k].independent};$pc+=[int]$inv.E3_5.B_primary;$ic+=[int]$inv.E3_5.C_independent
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
$report=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-primary-report/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='PRIMARY_AUDIT_PASS_PENDING_SEPARATE_INDEPENDENT_REVIEW';exact_aggregate_head=$head;exact_starting_engine_head=$matrix.exact_starting_engine_head;primary_audit_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;primary_invocations=$pc;independent_invocations=$ic;total_invocations=($pc+$ic);new_native_invocations=0;production_rebuild_performed=$false;production_dll_modified=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;manifest_count=$script:manifests.Count;zip_count=$script:nested.Count}
WriteJson (Join-Path $out 'E3-aggregate-primary-report.json') $report
$pkg=Join-Path $out 'candidate-package';New-Item -ItemType Directory -Path $pkg -Force|Out-Null
Copy-Item -LiteralPath $src -Destination (Join-Path $pkg 'source-artifacts') -Recurse
foreach($name in @('E3-aggregate-primary-report.json','E3-stage-evidence-ledger.json','E3-immutable-artifact-register.json','E3-compiler-and-ancestry-reconciliation.json','E3-discrepancy-ledger.json')){Copy-Item (Join-Path $out $name) (Join-Path $pkg $name)}
NewManifest $pkg
$package=Join-Path $out 'REA6.1B.2-E3-Aggregate-Candidate.zip';[IO.Compression.ZipFile]::CreateFromDirectory($pkg,$package,[IO.Compression.CompressionLevel]::NoCompression,$false)
$pkgHash=HF $package;Check 'Primary candidate ZIP created' ((Get-Item $package).Length -gt 0-and $pkgHash-match '^[0-9a-f]{64}$') "sha256=$pkgHash"
Write-Host "E3_PRIMARY_PACKAGE_SHA256=$pkgHash"
Write-Host 'E3_AGGREGATE_PRIMARY_AUDIT_PASS_PENDING_INDEPENDENT_REVIEW'

    })
    if($actual.Count-ne $rows.Count){throw "Manifest not closed $label::$mn"}
    foreach($x in $actual){$relative=if($prefix){$x.Substring($prefix.Length+1)}else{$x};if(-not $listed.ContainsKey($relative.ToLowerInvariant())){throw "Unmanifested payload $label::$x"}}
    $script:manifests.Add([pscustomobject]@{archive=$label;path=$mn;rows=$rows.Count;closed=$true;sha256=(HashBytes $mb)})
  }
}
function InspectZip([byte[]]$bytes,[string]$label,[int]$depth=0){
  if($depth-gt 5){throw "ZIP nesting depth exceeded $label"}
  $min=[Math]::Max(0,$bytes.Length-65557);$eocd=-1;for($i=$bytes.Length-22;$i-ge $min;$i--){if((U32 $bytes $i)-eq 0x06054b50){$eocd=$i;break}}
  if($eocd-lt 0-or (U16 $bytes ($eocd+4))-ne 0-or (U16 $bytes ($eocd+6))-ne 0){throw "Invalid/split ZIP $label"}
  $count=U16 $bytes ($eocd+10);$cdSize=U32 $bytes ($eocd+12);$pos=[int](U32 $bytes ($eocd+16));if($count-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw "ZIP64 excluded $label"}
  $central=@{}
  for($n=0;$n-lt $count;$n++){if((U32 $bytes $pos)-ne 0x02014b50){throw "Bad central record $label"};$flags=U16 $bytes ($pos+8);$method=U16 $bytes ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Encrypted/unsupported ZIP member $label"};$crc=U32 $bytes ($pos+16);$size=U32 $bytes ($pos+24);$nl=U16 $bytes ($pos+28);$el=U16 $bytes ($pos+30);$cl=U16 $bytes ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($bytes,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=SafePath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($central.ContainsKey($key)){throw "Duplicate/case-colliding ZIP path $label::$name"};$central[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[uint64]$size};$pos+=46+$nl+$el+$cl}
  if([uint64]$pos-ne ([uint64](U32 $bytes ($eocd+16))+[uint64]$cdSize)){throw "Central directory size mismatch $label"}
  $ms=[IO.MemoryStream]::new($bytes);$zip=[IO.Compression.ZipArchive]::new($ms,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try{if($zip.Entries.Count-ne $central.Count){throw "ZIP entry count mismatch $label"};foreach($entry in $zip.Entries){$name=SafePath $entry.FullName;$key=$name.TrimEnd('/').ToLowerInvariant();if(-not $central.ContainsKey($key)){throw "Missing central row $label::$name"};if([uint64]$entry.Length-ne $central[$key].size){throw "Declared length mismatch $label::$name"};if($entry.FullName.EndsWith('/')){if($entry.Length-ne 0-or $central[$key].crc-ne '00000000'){throw "Invalid directory ZIP row $label::$name"};continue};$s=$entry.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$data=$m.ToArray()}finally{$m.Dispose();$s.Dispose()};if((CRC $data)-ne $central[$key].crc-or [uint64]$data.Length-ne $central[$key].size){throw "CRC/inflated size failure $label::$name"};$map[$name]=$data;if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(HashBytes $data);text=[Text.Encoding]::UTF8.GetString($data)})};if($name.EndsWith('.zip')){$sha=HashBytes $data;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$sha;bytes=$data.Length});InspectZip $data "$label!/$name" ($depth+1)|Out-Null}}}finally{$zip.Dispose();$ms.Dispose()}
  VerifyManifests $label $map
  return [pscustomobject]@{entry_count=$count;file_count=$map.Count}
}
function CompareEdge([string]$repo,$edge){
  $c=Api "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  Check "$($edge.from) ahead count" ([int]$c.ahead_by-eq [int]$edge.ahead_by) "actual=$($c.ahead_by)"
  Check "$($edge.from) zero behind" ([int]$c.behind_by-eq 0) "actual=$($c.behind_by)"
  Check "$($edge.from) merge base" ($c.merge_base_commit.sha-eq $edge.merge_base) "actual=$($c.merge_base_commit.sha)"
  [pscustomobject]@{from=$edge.from;base=$edge.base;head=$edge.head;ahead_by=$c.ahead_by;behind_by=$c.behind_by;merge_base=$c.merge_base_commit.sha}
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
  $headPass=if($sn-eq 'E3.5'){$group.Contains($s.tested_head)-and $group.Contains($s.acceptance_record_head)}else{$group.Contains($s.accepted_head)}
  Check "$sn reports contain exact head(s)" $headPass "stage=$sn"
  Check "$sn reports contain exact Compiler pin" ($group.Contains($pin)) $pin
  Check "$sn reports preserve ACCEPT disposition" ($group-match '"state"\s*:\s*"ACCEPT"|ACCEPT_E3_|"disposition"\s*:\s*"ACCEPT') "stage=$sn"
  $n=$s.native_invocations;$pri=if($sn-eq 'E3.5'){$n.B_primary}else{$n.primary};$ind=if($sn-eq 'E3.5'){$n.C_independent}else{$n.independent}
  $stageRows.Add([pscustomobject]@{stage=$sn;accepted_head=$s.accepted_head;tested_head=$s.tested_head;acceptance_record_head=$s.acceptance_record_head;compiler=$pin;primary=[int]$pri;independent=[int]$ind;total=[int]$n.total})
}
$e34=($script:json|Where-Object{$_.archive -match '^artifact:(16186484094|16192011328|16212461451)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
Check 'E3.4-D 192/192 checks present' ($e34.Contains('192/192')) 'D aggregate report'
Check 'E3.4 324 native observations present' ($e34.Contains('324')) '162 primary + 162 independent'
$e35=($script:json|Where-Object{$_.archive -match '^artifact:(16292233294|16292026930)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
foreach($v in @('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW','"pairs": 221','"mismatches": 0','"duplicates": 0','"missing": 0','"projection_outputs_rechecked": 81')){Check "E3.5-D field $v" ($e35.Contains($v)) $v}
$inv=$matrix.invocation_ledger;$pc=0;$ic=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4')){$pc+=[int]$inv[$k].primary;$ic+=[int]$inv[$k].independent};$pc+=[int]$inv.E3_5.B_primary;$ic+=[int]$inv.E3_5.C_independent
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
$report=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-primary-report/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='PRIMARY_AUDIT_PASS_PENDING_SEPARATE_INDEPENDENT_REVIEW';exact_aggregate_head=$head;exact_starting_engine_head=$matrix.exact_starting_engine_head;primary_audit_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;primary_invocations=$pc;independent_invocations=$ic;total_invocations=($pc+$ic);new_native_invocations=0;production_rebuild_performed=$false;production_dll_modified=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;manifest_count=$script:manifests.Count;zip_count=$script:nested.Count}
WriteJson (Join-Path $out 'E3-aggregate-primary-report.json') $report
$pkg=Join-Path $out 'candidate-package';New-Item -ItemType Directory -Path $pkg -Force|Out-Null
Copy-Item -LiteralPath $src -Destination (Join-Path $pkg 'source-artifacts') -Recurse
foreach($name in @('E3-aggregate-primary-report.json','E3-stage-evidence-ledger.json','E3-immutable-artifact-register.json','E3-compiler-and-ancestry-reconciliation.json','E3-discrepancy-ledger.json')){Copy-Item (Join-Path $out $name) (Join-Path $pkg $name)}
NewManifest $pkg
$package=Join-Path $out 'REA6.1B.2-E3-Aggregate-Candidate.zip';[IO.Compression.ZipFile]::CreateFromDirectory($pkg,$package,[IO.Compression.CompressionLevel]::NoCompression,$false)
$pkgHash=HF $package;Check 'Primary candidate ZIP created' ((Get-Item $package).Length -gt 0-and $pkgHash-match '^[0-9a-f]{64}$') "sha256=$pkgHash"
Write-Host "E3_PRIMARY_PACKAGE_SHA256=$pkgHash"
Write-Host 'E3_AGGREGATE_PRIMARY_AUDIT_PASS_PENDING_INDEPENDENT_REVIEW'
-or $v[1]-notmatch '^(0|[1-9][0-9]*)$rows.Add([pscustomobject]@{path=$v[2];sha256=$v[0];bytes=[int64]$v[1]})}}else{$o=[Text.Encoding]::UTF8.GetString($mb)|ConvertFrom-Json -AsHashtable;ManifestRows $o $rows;if($rows.Count-eq 0){throw "Unrecognized manifest schema $label::$mn"}}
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
    # Require exact file-set equality inside this manifest's directory. Exclude only this manifest;
    # sibling/nested manifests remain payloads and must be covered by the enclosing manifest.
    $actual=@($map.Keys|Where-Object{
      $inside=if($prefix){$_.StartsWith($prefix+'/',[StringComparison]::OrdinalIgnoreCase)}else{$true}
      $inside -and $_ -ine $mn
    })
    $actualRelative=@{}
    foreach($actualPath in $actual){
      $relativePath=if($prefix){$actualPath.Substring($prefix.Length+1)}else{$actualPath}
      $actualKey=$relativePath.ToLowerInvariant()
      if($actualRelative.ContainsKey($actualKey)){throw "Duplicate/case-colliding manifest payload $label::$relativePath"}
      $actualRelative[$actualKey]=$true
    }
    if($actualRelative.Count-ne $listed.Count){throw "Manifest file-set count mismatch $label::$mn expected=$($listed.Count) actual=$($actualRelative.Count)"}
    foreach($actualKey in $actualRelative.Keys){if(-not $listed.ContainsKey($actualKey)){throw "Unmanifested payload $label::$actualKey"}}
    foreach($listedKey in $listed.Keys){if(-not $actualRelative.ContainsKey($listedKey)){throw "Manifest-listed payload absent from closed set $label::$listedKey"}}
    $script:manifests.Add([pscustomobject]@{archive=$label;path=$mn;rows=$rows.Count;closed=$true;sha256=(HashBytes $mb)})
  }
}
function InspectZip([byte[]]$bytes,[string]$label,[int]$depth=0){
  if($depth-gt 5){throw "ZIP nesting depth exceeded $label"}
  $min=[Math]::Max(0,$bytes.Length-65557);$eocd=-1;for($i=$bytes.Length-22;$i-ge $min;$i--){if((U32 $bytes $i)-eq 0x06054b50){$eocd=$i;break}}
  if($eocd-lt 0-or (U16 $bytes ($eocd+4))-ne 0-or (U16 $bytes ($eocd+6))-ne 0){throw "Invalid/split ZIP $label"}
  $count=U16 $bytes ($eocd+10);$cdSize=U32 $bytes ($eocd+12);$pos=[int](U32 $bytes ($eocd+16));if($count-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw "ZIP64 excluded $label"}
  $central=@{}
  for($n=0;$n-lt $count;$n++){if((U32 $bytes $pos)-ne 0x02014b50){throw "Bad central record $label"};$flags=U16 $bytes ($pos+8);$method=U16 $bytes ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Encrypted/unsupported ZIP member $label"};$crc=U32 $bytes ($pos+16);$size=U32 $bytes ($pos+24);$nl=U16 $bytes ($pos+28);$el=U16 $bytes ($pos+30);$cl=U16 $bytes ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($bytes,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=SafePath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($central.ContainsKey($key)){throw "Duplicate/case-colliding ZIP path $label::$name"};$central[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[uint64]$size};$pos+=46+$nl+$el+$cl}
  if([uint64]$pos-ne ([uint64](U32 $bytes ($eocd+16))+[uint64]$cdSize)){throw "Central directory size mismatch $label"}
  $ms=[IO.MemoryStream]::new($bytes);$zip=[IO.Compression.ZipArchive]::new($ms,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try{if($zip.Entries.Count-ne $central.Count){throw "ZIP entry count mismatch $label"};foreach($entry in $zip.Entries){$name=SafePath $entry.FullName;$key=$name.TrimEnd('/').ToLowerInvariant();if(-not $central.ContainsKey($key)){throw "Missing central row $label::$name"};if([uint64]$entry.Length-ne $central[$key].size){throw "Declared length mismatch $label::$name"};if($entry.FullName.EndsWith('/')){if($entry.Length-ne 0-or $central[$key].crc-ne '00000000'){throw "Invalid directory ZIP row $label::$name"};continue};$s=$entry.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$data=$m.ToArray()}finally{$m.Dispose();$s.Dispose()};if((CRC $data)-ne $central[$key].crc-or [uint64]$data.Length-ne $central[$key].size){throw "CRC/inflated size failure $label::$name"};$map[$name]=$data;if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(HashBytes $data);text=[Text.Encoding]::UTF8.GetString($data)})};if($name.EndsWith('.zip')){$sha=HashBytes $data;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$sha;bytes=$data.Length});InspectZip $data "$label!/$name" ($depth+1)|Out-Null}}}finally{$zip.Dispose();$ms.Dispose()}
  VerifyManifests $label $map
  return [pscustomobject]@{entry_count=$count;file_count=$map.Count}
}
function CompareEdge([string]$repo,$edge){
  $c=Api "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  Check "$($edge.from) ahead count" ([int]$c.ahead_by-eq [int]$edge.ahead_by) "actual=$($c.ahead_by)"
  Check "$($edge.from) zero behind" ([int]$c.behind_by-eq 0) "actual=$($c.behind_by)"
  Check "$($edge.from) merge base" ($c.merge_base_commit.sha-eq $edge.merge_base) "actual=$($c.merge_base_commit.sha)"
  [pscustomobject]@{from=$edge.from;base=$edge.base;head=$edge.head;ahead_by=$c.ahead_by;behind_by=$c.behind_by;merge_base=$c.merge_base_commit.sha}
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
  $headPass=if($sn-eq 'E3.5'){$group.Contains($s.tested_head)-and $group.Contains($s.acceptance_record_head)}else{$group.Contains($s.accepted_head)}
  Check "$sn reports contain exact head(s)" $headPass "stage=$sn"
  Check "$sn reports contain exact Compiler pin" ($group.Contains($pin)) $pin
  Check "$sn reports preserve ACCEPT disposition" ($group-match '"state"\s*:\s*"ACCEPT"|ACCEPT_E3_|"disposition"\s*:\s*"ACCEPT') "stage=$sn"
  $n=$s.native_invocations;$pri=if($sn-eq 'E3.5'){$n.B_primary}else{$n.primary};$ind=if($sn-eq 'E3.5'){$n.C_independent}else{$n.independent}
  $stageRows.Add([pscustomobject]@{stage=$sn;accepted_head=$s.accepted_head;tested_head=$s.tested_head;acceptance_record_head=$s.acceptance_record_head;compiler=$pin;primary=[int]$pri;independent=[int]$ind;total=[int]$n.total})
}
$e34=($script:json|Where-Object{$_.archive -match '^artifact:(16186484094|16192011328|16212461451)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
Check 'E3.4-D 192/192 checks present' ($e34.Contains('192/192')) 'D aggregate report'
Check 'E3.4 324 native observations present' ($e34.Contains('324')) '162 primary + 162 independent'
$e35=($script:json|Where-Object{$_.archive -match '^artifact:(16292233294|16292026930)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
foreach($v in @('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW','"pairs": 221','"mismatches": 0','"duplicates": 0','"missing": 0','"projection_outputs_rechecked": 81')){Check "E3.5-D field $v" ($e35.Contains($v)) $v}
$inv=$matrix.invocation_ledger;$pc=0;$ic=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4')){$pc+=[int]$inv[$k].primary;$ic+=[int]$inv[$k].independent};$pc+=[int]$inv.E3_5.B_primary;$ic+=[int]$inv.E3_5.C_independent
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
$report=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-primary-report/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='PRIMARY_AUDIT_PASS_PENDING_SEPARATE_INDEPENDENT_REVIEW';exact_aggregate_head=$head;exact_starting_engine_head=$matrix.exact_starting_engine_head;primary_audit_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;primary_invocations=$pc;independent_invocations=$ic;total_invocations=($pc+$ic);new_native_invocations=0;production_rebuild_performed=$false;production_dll_modified=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;manifest_count=$script:manifests.Count;zip_count=$script:nested.Count}
WriteJson (Join-Path $out 'E3-aggregate-primary-report.json') $report
$pkg=Join-Path $out 'candidate-package';New-Item -ItemType Directory -Path $pkg -Force|Out-Null
Copy-Item -LiteralPath $src -Destination (Join-Path $pkg 'source-artifacts') -Recurse
foreach($name in @('E3-aggregate-primary-report.json','E3-stage-evidence-ledger.json','E3-immutable-artifact-register.json','E3-compiler-and-ancestry-reconciliation.json','E3-discrepancy-ledger.json')){Copy-Item (Join-Path $out $name) (Join-Path $pkg $name)}
NewManifest $pkg
$package=Join-Path $out 'REA6.1B.2-E3-Aggregate-Candidate.zip';[IO.Compression.ZipFile]::CreateFromDirectory($pkg,$package,[IO.Compression.CompressionLevel]::NoCompression,$false)
$pkgHash=HF $package;Check 'Primary candidate ZIP created' ((Get-Item $package).Length -gt 0-and $pkgHash-match '^[0-9a-f]{64}$') "sha256=$pkgHash"
Write-Host "E3_PRIMARY_PACKAGE_SHA256=$pkgHash"
Write-Host 'E3_AGGREGATE_PRIMARY_AUDIT_PASS_PENDING_INDEPENDENT_REVIEW'

    })
    if($actual.Count-ne $rows.Count){throw "Manifest not closed $label::$mn"}
    foreach($x in $actual){$relative=if($prefix){$x.Substring($prefix.Length+1)}else{$x};if(-not $listed.ContainsKey($relative.ToLowerInvariant())){throw "Unmanifested payload $label::$x"}}
    $script:manifests.Add([pscustomobject]@{archive=$label;path=$mn;rows=$rows.Count;closed=$true;sha256=(HashBytes $mb)})
  }
}
function InspectZip([byte[]]$bytes,[string]$label,[int]$depth=0){
  if($depth-gt 5){throw "ZIP nesting depth exceeded $label"}
  $min=[Math]::Max(0,$bytes.Length-65557);$eocd=-1;for($i=$bytes.Length-22;$i-ge $min;$i--){if((U32 $bytes $i)-eq 0x06054b50){$eocd=$i;break}}
  if($eocd-lt 0-or (U16 $bytes ($eocd+4))-ne 0-or (U16 $bytes ($eocd+6))-ne 0){throw "Invalid/split ZIP $label"}
  $count=U16 $bytes ($eocd+10);$cdSize=U32 $bytes ($eocd+12);$pos=[int](U32 $bytes ($eocd+16));if($count-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw "ZIP64 excluded $label"}
  $central=@{}
  for($n=0;$n-lt $count;$n++){if((U32 $bytes $pos)-ne 0x02014b50){throw "Bad central record $label"};$flags=U16 $bytes ($pos+8);$method=U16 $bytes ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Encrypted/unsupported ZIP member $label"};$crc=U32 $bytes ($pos+16);$size=U32 $bytes ($pos+24);$nl=U16 $bytes ($pos+28);$el=U16 $bytes ($pos+30);$cl=U16 $bytes ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($bytes,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=SafePath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($central.ContainsKey($key)){throw "Duplicate/case-colliding ZIP path $label::$name"};$central[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[uint64]$size};$pos+=46+$nl+$el+$cl}
  if([uint64]$pos-ne ([uint64](U32 $bytes ($eocd+16))+[uint64]$cdSize)){throw "Central directory size mismatch $label"}
  $ms=[IO.MemoryStream]::new($bytes);$zip=[IO.Compression.ZipArchive]::new($ms,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try{if($zip.Entries.Count-ne $central.Count){throw "ZIP entry count mismatch $label"};foreach($entry in $zip.Entries){$name=SafePath $entry.FullName;$key=$name.TrimEnd('/').ToLowerInvariant();if(-not $central.ContainsKey($key)){throw "Missing central row $label::$name"};if([uint64]$entry.Length-ne $central[$key].size){throw "Declared length mismatch $label::$name"};if($entry.FullName.EndsWith('/')){if($entry.Length-ne 0-or $central[$key].crc-ne '00000000'){throw "Invalid directory ZIP row $label::$name"};continue};$s=$entry.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$data=$m.ToArray()}finally{$m.Dispose();$s.Dispose()};if((CRC $data)-ne $central[$key].crc-or [uint64]$data.Length-ne $central[$key].size){throw "CRC/inflated size failure $label::$name"};$map[$name]=$data;if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(HashBytes $data);text=[Text.Encoding]::UTF8.GetString($data)})};if($name.EndsWith('.zip')){$sha=HashBytes $data;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$sha;bytes=$data.Length});InspectZip $data "$label!/$name" ($depth+1)|Out-Null}}}finally{$zip.Dispose();$ms.Dispose()}
  VerifyManifests $label $map
  return [pscustomobject]@{entry_count=$count;file_count=$map.Count}
}
function CompareEdge([string]$repo,$edge){
  $c=Api "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  Check "$($edge.from) ahead count" ([int]$c.ahead_by-eq [int]$edge.ahead_by) "actual=$($c.ahead_by)"
  Check "$($edge.from) zero behind" ([int]$c.behind_by-eq 0) "actual=$($c.behind_by)"
  Check "$($edge.from) merge base" ($c.merge_base_commit.sha-eq $edge.merge_base) "actual=$($c.merge_base_commit.sha)"
  [pscustomobject]@{from=$edge.from;base=$edge.base;head=$edge.head;ahead_by=$c.ahead_by;behind_by=$c.behind_by;merge_base=$c.merge_base_commit.sha}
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
  $headPass=if($sn-eq 'E3.5'){$group.Contains($s.tested_head)-and $group.Contains($s.acceptance_record_head)}else{$group.Contains($s.accepted_head)}
  Check "$sn reports contain exact head(s)" $headPass "stage=$sn"
  Check "$sn reports contain exact Compiler pin" ($group.Contains($pin)) $pin
  Check "$sn reports preserve ACCEPT disposition" ($group-match '"state"\s*:\s*"ACCEPT"|ACCEPT_E3_|"disposition"\s*:\s*"ACCEPT') "stage=$sn"
  $n=$s.native_invocations;$pri=if($sn-eq 'E3.5'){$n.B_primary}else{$n.primary};$ind=if($sn-eq 'E3.5'){$n.C_independent}else{$n.independent}
  $stageRows.Add([pscustomobject]@{stage=$sn;accepted_head=$s.accepted_head;tested_head=$s.tested_head;acceptance_record_head=$s.acceptance_record_head;compiler=$pin;primary=[int]$pri;independent=[int]$ind;total=[int]$n.total})
}
$e34=($script:json|Where-Object{$_.archive -match '^artifact:(16186484094|16192011328|16212461451)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
Check 'E3.4-D 192/192 checks present' ($e34.Contains('192/192')) 'D aggregate report'
Check 'E3.4 324 native observations present' ($e34.Contains('324')) '162 primary + 162 independent'
$e35=($script:json|Where-Object{$_.archive -match '^artifact:(16292233294|16292026930)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
foreach($v in @('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW','"pairs": 221','"mismatches": 0','"duplicates": 0','"missing": 0','"projection_outputs_rechecked": 81')){Check "E3.5-D field $v" ($e35.Contains($v)) $v}
$inv=$matrix.invocation_ledger;$pc=0;$ic=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4')){$pc+=[int]$inv[$k].primary;$ic+=[int]$inv[$k].independent};$pc+=[int]$inv.E3_5.B_primary;$ic+=[int]$inv.E3_5.C_independent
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
$report=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-primary-report/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='PRIMARY_AUDIT_PASS_PENDING_SEPARATE_INDEPENDENT_REVIEW';exact_aggregate_head=$head;exact_starting_engine_head=$matrix.exact_starting_engine_head;primary_audit_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;primary_invocations=$pc;independent_invocations=$ic;total_invocations=($pc+$ic);new_native_invocations=0;production_rebuild_performed=$false;production_dll_modified=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;manifest_count=$script:manifests.Count;zip_count=$script:nested.Count}
WriteJson (Join-Path $out 'E3-aggregate-primary-report.json') $report
$pkg=Join-Path $out 'candidate-package';New-Item -ItemType Directory -Path $pkg -Force|Out-Null
Copy-Item -LiteralPath $src -Destination (Join-Path $pkg 'source-artifacts') -Recurse
foreach($name in @('E3-aggregate-primary-report.json','E3-stage-evidence-ledger.json','E3-immutable-artifact-register.json','E3-compiler-and-ancestry-reconciliation.json','E3-discrepancy-ledger.json')){Copy-Item (Join-Path $out $name) (Join-Path $pkg $name)}
NewManifest $pkg
$package=Join-Path $out 'REA6.1B.2-E3-Aggregate-Candidate.zip';[IO.Compression.ZipFile]::CreateFromDirectory($pkg,$package,[IO.Compression.CompressionLevel]::NoCompression,$false)
$pkgHash=HF $package;Check 'Primary candidate ZIP created' ((Get-Item $package).Length -gt 0-and $pkgHash-match '^[0-9a-f]{64}$') "sha256=$pkgHash"
Write-Host "E3_PRIMARY_PACKAGE_SHA256=$pkgHash"
Write-Host 'E3_AGGREGATE_PRIMARY_AUDIT_PASS_PENDING_INDEPENDENT_REVIEW'
-or [string]::IsNullOrWhiteSpace($v[2])){throw "Malformed manifest $label::$mn"};$rows.Add([pscustomobject]@{path=$v[2];sha256=$v[0];bytes=[int64]$v[1]})}}else{$o=[Text.Encoding]::UTF8.GetString($mb)|ConvertFrom-Json -AsHashtable;ManifestRows $o $rows;if($rows.Count-eq 0){throw "Unrecognized manifest schema $label::$mn"}}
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
    # Require exact file-set equality inside this manifest's directory. Exclude only this manifest;
    # sibling/nested manifests remain payloads and must be covered by the enclosing manifest.
    $actual=@($map.Keys|Where-Object{
      $inside=if($prefix){$_.StartsWith($prefix+'/',[StringComparison]::OrdinalIgnoreCase)}else{$true}
      $inside -and $_ -ine $mn
    })
    $actualRelative=@{}
    foreach($actualPath in $actual){
      $relativePath=if($prefix){$actualPath.Substring($prefix.Length+1)}else{$actualPath}
      $actualKey=$relativePath.ToLowerInvariant()
      if($actualRelative.ContainsKey($actualKey)){throw "Duplicate/case-colliding manifest payload $label::$relativePath"}
      $actualRelative[$actualKey]=$true
    }
    if($actualRelative.Count-ne $listed.Count){throw "Manifest file-set count mismatch $label::$mn expected=$($listed.Count) actual=$($actualRelative.Count)"}
    foreach($actualKey in $actualRelative.Keys){if(-not $listed.ContainsKey($actualKey)){throw "Unmanifested payload $label::$actualKey"}}
    foreach($listedKey in $listed.Keys){if(-not $actualRelative.ContainsKey($listedKey)){throw "Manifest-listed payload absent from closed set $label::$listedKey"}}
    $script:manifests.Add([pscustomobject]@{archive=$label;path=$mn;rows=$rows.Count;closed=$true;sha256=(HashBytes $mb)})
  }
}
function InspectZip([byte[]]$bytes,[string]$label,[int]$depth=0){
  if($depth-gt 5){throw "ZIP nesting depth exceeded $label"}
  $min=[Math]::Max(0,$bytes.Length-65557);$eocd=-1;for($i=$bytes.Length-22;$i-ge $min;$i--){if((U32 $bytes $i)-eq 0x06054b50){$eocd=$i;break}}
  if($eocd-lt 0-or (U16 $bytes ($eocd+4))-ne 0-or (U16 $bytes ($eocd+6))-ne 0){throw "Invalid/split ZIP $label"}
  $count=U16 $bytes ($eocd+10);$cdSize=U32 $bytes ($eocd+12);$pos=[int](U32 $bytes ($eocd+16));if($count-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw "ZIP64 excluded $label"}
  $central=@{}
  for($n=0;$n-lt $count;$n++){if((U32 $bytes $pos)-ne 0x02014b50){throw "Bad central record $label"};$flags=U16 $bytes ($pos+8);$method=U16 $bytes ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Encrypted/unsupported ZIP member $label"};$crc=U32 $bytes ($pos+16);$size=U32 $bytes ($pos+24);$nl=U16 $bytes ($pos+28);$el=U16 $bytes ($pos+30);$cl=U16 $bytes ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($bytes,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=SafePath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($central.ContainsKey($key)){throw "Duplicate/case-colliding ZIP path $label::$name"};$central[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[uint64]$size};$pos+=46+$nl+$el+$cl}
  if([uint64]$pos-ne ([uint64](U32 $bytes ($eocd+16))+[uint64]$cdSize)){throw "Central directory size mismatch $label"}
  $ms=[IO.MemoryStream]::new($bytes);$zip=[IO.Compression.ZipArchive]::new($ms,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try{if($zip.Entries.Count-ne $central.Count){throw "ZIP entry count mismatch $label"};foreach($entry in $zip.Entries){$name=SafePath $entry.FullName;$key=$name.TrimEnd('/').ToLowerInvariant();if(-not $central.ContainsKey($key)){throw "Missing central row $label::$name"};if([uint64]$entry.Length-ne $central[$key].size){throw "Declared length mismatch $label::$name"};if($entry.FullName.EndsWith('/')){if($entry.Length-ne 0-or $central[$key].crc-ne '00000000'){throw "Invalid directory ZIP row $label::$name"};continue};$s=$entry.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$data=$m.ToArray()}finally{$m.Dispose();$s.Dispose()};if((CRC $data)-ne $central[$key].crc-or [uint64]$data.Length-ne $central[$key].size){throw "CRC/inflated size failure $label::$name"};$map[$name]=$data;if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(HashBytes $data);text=[Text.Encoding]::UTF8.GetString($data)})};if($name.EndsWith('.zip')){$sha=HashBytes $data;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$sha;bytes=$data.Length});InspectZip $data "$label!/$name" ($depth+1)|Out-Null}}}finally{$zip.Dispose();$ms.Dispose()}
  VerifyManifests $label $map
  return [pscustomobject]@{entry_count=$count;file_count=$map.Count}
}
function CompareEdge([string]$repo,$edge){
  $c=Api "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  Check "$($edge.from) ahead count" ([int]$c.ahead_by-eq [int]$edge.ahead_by) "actual=$($c.ahead_by)"
  Check "$($edge.from) zero behind" ([int]$c.behind_by-eq 0) "actual=$($c.behind_by)"
  Check "$($edge.from) merge base" ($c.merge_base_commit.sha-eq $edge.merge_base) "actual=$($c.merge_base_commit.sha)"
  [pscustomobject]@{from=$edge.from;base=$edge.base;head=$edge.head;ahead_by=$c.ahead_by;behind_by=$c.behind_by;merge_base=$c.merge_base_commit.sha}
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
  $headPass=if($sn-eq 'E3.5'){$group.Contains($s.tested_head)-and $group.Contains($s.acceptance_record_head)}else{$group.Contains($s.accepted_head)}
  Check "$sn reports contain exact head(s)" $headPass "stage=$sn"
  Check "$sn reports contain exact Compiler pin" ($group.Contains($pin)) $pin
  Check "$sn reports preserve ACCEPT disposition" ($group-match '"state"\s*:\s*"ACCEPT"|ACCEPT_E3_|"disposition"\s*:\s*"ACCEPT') "stage=$sn"
  $n=$s.native_invocations;$pri=if($sn-eq 'E3.5'){$n.B_primary}else{$n.primary};$ind=if($sn-eq 'E3.5'){$n.C_independent}else{$n.independent}
  $stageRows.Add([pscustomobject]@{stage=$sn;accepted_head=$s.accepted_head;tested_head=$s.tested_head;acceptance_record_head=$s.acceptance_record_head;compiler=$pin;primary=[int]$pri;independent=[int]$ind;total=[int]$n.total})
}
$e34=($script:json|Where-Object{$_.archive -match '^artifact:(16186484094|16192011328|16212461451)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
Check 'E3.4-D 192/192 checks present' ($e34.Contains('192/192')) 'D aggregate report'
Check 'E3.4 324 native observations present' ($e34.Contains('324')) '162 primary + 162 independent'
$e35=($script:json|Where-Object{$_.archive -match '^artifact:(16292233294|16292026930)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
foreach($v in @('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW','"pairs": 221','"mismatches": 0','"duplicates": 0','"missing": 0','"projection_outputs_rechecked": 81')){Check "E3.5-D field $v" ($e35.Contains($v)) $v}
$inv=$matrix.invocation_ledger;$pc=0;$ic=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4')){$pc+=[int]$inv[$k].primary;$ic+=[int]$inv[$k].independent};$pc+=[int]$inv.E3_5.B_primary;$ic+=[int]$inv.E3_5.C_independent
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
$report=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-primary-report/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='PRIMARY_AUDIT_PASS_PENDING_SEPARATE_INDEPENDENT_REVIEW';exact_aggregate_head=$head;exact_starting_engine_head=$matrix.exact_starting_engine_head;primary_audit_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;primary_invocations=$pc;independent_invocations=$ic;total_invocations=($pc+$ic);new_native_invocations=0;production_rebuild_performed=$false;production_dll_modified=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;manifest_count=$script:manifests.Count;zip_count=$script:nested.Count}
WriteJson (Join-Path $out 'E3-aggregate-primary-report.json') $report
$pkg=Join-Path $out 'candidate-package';New-Item -ItemType Directory -Path $pkg -Force|Out-Null
Copy-Item -LiteralPath $src -Destination (Join-Path $pkg 'source-artifacts') -Recurse
foreach($name in @('E3-aggregate-primary-report.json','E3-stage-evidence-ledger.json','E3-immutable-artifact-register.json','E3-compiler-and-ancestry-reconciliation.json','E3-discrepancy-ledger.json')){Copy-Item (Join-Path $out $name) (Join-Path $pkg $name)}
NewManifest $pkg
$package=Join-Path $out 'REA6.1B.2-E3-Aggregate-Candidate.zip';[IO.Compression.ZipFile]::CreateFromDirectory($pkg,$package,[IO.Compression.CompressionLevel]::NoCompression,$false)
$pkgHash=HF $package;Check 'Primary candidate ZIP created' ((Get-Item $package).Length -gt 0-and $pkgHash-match '^[0-9a-f]{64}$') "sha256=$pkgHash"
Write-Host "E3_PRIMARY_PACKAGE_SHA256=$pkgHash"
Write-Host 'E3_AGGREGATE_PRIMARY_AUDIT_PASS_PENDING_INDEPENDENT_REVIEW'

    })
    if($actual.Count-ne $rows.Count){throw "Manifest not closed $label::$mn"}
    foreach($x in $actual){$relative=if($prefix){$x.Substring($prefix.Length+1)}else{$x};if(-not $listed.ContainsKey($relative.ToLowerInvariant())){throw "Unmanifested payload $label::$x"}}
    $script:manifests.Add([pscustomobject]@{archive=$label;path=$mn;rows=$rows.Count;closed=$true;sha256=(HashBytes $mb)})
  }
}
function InspectZip([byte[]]$bytes,[string]$label,[int]$depth=0){
  if($depth-gt 5){throw "ZIP nesting depth exceeded $label"}
  $min=[Math]::Max(0,$bytes.Length-65557);$eocd=-1;for($i=$bytes.Length-22;$i-ge $min;$i--){if((U32 $bytes $i)-eq 0x06054b50){$eocd=$i;break}}
  if($eocd-lt 0-or (U16 $bytes ($eocd+4))-ne 0-or (U16 $bytes ($eocd+6))-ne 0){throw "Invalid/split ZIP $label"}
  $count=U16 $bytes ($eocd+10);$cdSize=U32 $bytes ($eocd+12);$pos=[int](U32 $bytes ($eocd+16));if($count-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw "ZIP64 excluded $label"}
  $central=@{}
  for($n=0;$n-lt $count;$n++){if((U32 $bytes $pos)-ne 0x02014b50){throw "Bad central record $label"};$flags=U16 $bytes ($pos+8);$method=U16 $bytes ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Encrypted/unsupported ZIP member $label"};$crc=U32 $bytes ($pos+16);$size=U32 $bytes ($pos+24);$nl=U16 $bytes ($pos+28);$el=U16 $bytes ($pos+30);$cl=U16 $bytes ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($bytes,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=SafePath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($central.ContainsKey($key)){throw "Duplicate/case-colliding ZIP path $label::$name"};$central[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[uint64]$size};$pos+=46+$nl+$el+$cl}
  if([uint64]$pos-ne ([uint64](U32 $bytes ($eocd+16))+[uint64]$cdSize)){throw "Central directory size mismatch $label"}
  $ms=[IO.MemoryStream]::new($bytes);$zip=[IO.Compression.ZipArchive]::new($ms,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try{if($zip.Entries.Count-ne $central.Count){throw "ZIP entry count mismatch $label"};foreach($entry in $zip.Entries){$name=SafePath $entry.FullName;$key=$name.TrimEnd('/').ToLowerInvariant();if(-not $central.ContainsKey($key)){throw "Missing central row $label::$name"};if([uint64]$entry.Length-ne $central[$key].size){throw "Declared length mismatch $label::$name"};if($entry.FullName.EndsWith('/')){if($entry.Length-ne 0-or $central[$key].crc-ne '00000000'){throw "Invalid directory ZIP row $label::$name"};continue};$s=$entry.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$data=$m.ToArray()}finally{$m.Dispose();$s.Dispose()};if((CRC $data)-ne $central[$key].crc-or [uint64]$data.Length-ne $central[$key].size){throw "CRC/inflated size failure $label::$name"};$map[$name]=$data;if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(HashBytes $data);text=[Text.Encoding]::UTF8.GetString($data)})};if($name.EndsWith('.zip')){$sha=HashBytes $data;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$sha;bytes=$data.Length});InspectZip $data "$label!/$name" ($depth+1)|Out-Null}}}finally{$zip.Dispose();$ms.Dispose()}
  VerifyManifests $label $map
  return [pscustomobject]@{entry_count=$count;file_count=$map.Count}
}
function CompareEdge([string]$repo,$edge){
  $c=Api "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  Check "$($edge.from) ahead count" ([int]$c.ahead_by-eq [int]$edge.ahead_by) "actual=$($c.ahead_by)"
  Check "$($edge.from) zero behind" ([int]$c.behind_by-eq 0) "actual=$($c.behind_by)"
  Check "$($edge.from) merge base" ($c.merge_base_commit.sha-eq $edge.merge_base) "actual=$($c.merge_base_commit.sha)"
  [pscustomobject]@{from=$edge.from;base=$edge.base;head=$edge.head;ahead_by=$c.ahead_by;behind_by=$c.behind_by;merge_base=$c.merge_base_commit.sha}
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
  $headPass=if($sn-eq 'E3.5'){$group.Contains($s.tested_head)-and $group.Contains($s.acceptance_record_head)}else{$group.Contains($s.accepted_head)}
  Check "$sn reports contain exact head(s)" $headPass "stage=$sn"
  Check "$sn reports contain exact Compiler pin" ($group.Contains($pin)) $pin
  Check "$sn reports preserve ACCEPT disposition" ($group-match '"state"\s*:\s*"ACCEPT"|ACCEPT_E3_|"disposition"\s*:\s*"ACCEPT') "stage=$sn"
  $n=$s.native_invocations;$pri=if($sn-eq 'E3.5'){$n.B_primary}else{$n.primary};$ind=if($sn-eq 'E3.5'){$n.C_independent}else{$n.independent}
  $stageRows.Add([pscustomobject]@{stage=$sn;accepted_head=$s.accepted_head;tested_head=$s.tested_head;acceptance_record_head=$s.acceptance_record_head;compiler=$pin;primary=[int]$pri;independent=[int]$ind;total=[int]$n.total})
}
$e34=($script:json|Where-Object{$_.archive -match '^artifact:(16186484094|16192011328|16212461451)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
Check 'E3.4-D 192/192 checks present' ($e34.Contains('192/192')) 'D aggregate report'
Check 'E3.4 324 native observations present' ($e34.Contains('324')) '162 primary + 162 independent'
$e35=($script:json|Where-Object{$_.archive -match '^artifact:(16292233294|16292026930)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
foreach($v in @('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW','"pairs": 221','"mismatches": 0','"duplicates": 0','"missing": 0','"projection_outputs_rechecked": 81')){Check "E3.5-D field $v" ($e35.Contains($v)) $v}
$inv=$matrix.invocation_ledger;$pc=0;$ic=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4')){$pc+=[int]$inv[$k].primary;$ic+=[int]$inv[$k].independent};$pc+=[int]$inv.E3_5.B_primary;$ic+=[int]$inv.E3_5.C_independent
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
$report=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-primary-report/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='PRIMARY_AUDIT_PASS_PENDING_SEPARATE_INDEPENDENT_REVIEW';exact_aggregate_head=$head;exact_starting_engine_head=$matrix.exact_starting_engine_head;primary_audit_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;primary_invocations=$pc;independent_invocations=$ic;total_invocations=($pc+$ic);new_native_invocations=0;production_rebuild_performed=$false;production_dll_modified=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;manifest_count=$script:manifests.Count;zip_count=$script:nested.Count}
WriteJson (Join-Path $out 'E3-aggregate-primary-report.json') $report
$pkg=Join-Path $out 'candidate-package';New-Item -ItemType Directory -Path $pkg -Force|Out-Null
Copy-Item -LiteralPath $src -Destination (Join-Path $pkg 'source-artifacts') -Recurse
foreach($name in @('E3-aggregate-primary-report.json','E3-stage-evidence-ledger.json','E3-immutable-artifact-register.json','E3-compiler-and-ancestry-reconciliation.json','E3-discrepancy-ledger.json')){Copy-Item (Join-Path $out $name) (Join-Path $pkg $name)}
NewManifest $pkg
$package=Join-Path $out 'REA6.1B.2-E3-Aggregate-Candidate.zip';[IO.Compression.ZipFile]::CreateFromDirectory($pkg,$package,[IO.Compression.CompressionLevel]::NoCompression,$false)
$pkgHash=HF $package;Check 'Primary candidate ZIP created' ((Get-Item $package).Length -gt 0-and $pkgHash-match '^[0-9a-f]{64}$') "sha256=$pkgHash"
Write-Host "E3_PRIMARY_PACKAGE_SHA256=$pkgHash"
Write-Host 'E3_AGGREGATE_PRIMARY_AUDIT_PASS_PENDING_INDEPENDENT_REVIEW'
-or [int64]$row.bytes-lt 0){throw "Malformed manifest digest/size $label::$mn"}
      $pn=SafePath ([string]$row.path);$relative=$pn
      if($prefix -and $pn.StartsWith($prefix+'/',[StringComparison]::OrdinalIgnoreCase)){$relative=$pn.Substring($prefix.Length+1)}
      $key=$relative.ToLowerInvariant();if($listed.ContainsKey($key)-or $relative-eq (Split-Path -Leaf $mn)){throw "Duplicate/self manifest path $label::$pn"};$listed[$key]=$true
      $resolved=if($prefix -and -not $pn.StartsWith($prefix+'/',[StringComparison]::OrdinalIgnoreCase)){$prefix+'/'+$pn}else{$pn}
      $actualKey=@($map.Keys|Where-Object{$_.ToLowerInvariant()-eq $resolved.ToLowerInvariant()});if($actualKey.Count-ne 1){throw "Manifest payload missing/ambiguous $label::$pn"}
      $bytes=[byte[]]$map[$actualKey[0]];if((HashBytes $bytes)-ne ([string]$row.sha256).ToLowerInvariant()-or $bytes.Length-ne [int64]$row.bytes){throw "Manifest hash/size mismatch $label::$pn"}
    }
    # Require exact file-set equality inside this manifest's directory. Exclude only this manifest;
    # sibling/nested manifests remain payloads and must be covered by the enclosing manifest.
    $actual=@($map.Keys|Where-Object{
      $inside=if($prefix){$_.StartsWith($prefix+'/',[StringComparison]::OrdinalIgnoreCase)}else{$true}
      $inside -and $_ -ine $mn
    })
    $actualRelative=@{}
    foreach($actualPath in $actual){
      $relativePath=if($prefix){$actualPath.Substring($prefix.Length+1)}else{$actualPath}
      $actualKey=$relativePath.ToLowerInvariant()
      if($actualRelative.ContainsKey($actualKey)){throw "Duplicate/case-colliding manifest payload $label::$relativePath"}
      $actualRelative[$actualKey]=$true
    }
    if($actualRelative.Count-ne $listed.Count){throw "Manifest file-set count mismatch $label::$mn expected=$($listed.Count) actual=$($actualRelative.Count)"}
    foreach($actualKey in $actualRelative.Keys){if(-not $listed.ContainsKey($actualKey)){throw "Unmanifested payload $label::$actualKey"}}
    foreach($listedKey in $listed.Keys){if(-not $actualRelative.ContainsKey($listedKey)){throw "Manifest-listed payload absent from closed set $label::$listedKey"}}
    $script:manifests.Add([pscustomobject]@{archive=$label;path=$mn;rows=$rows.Count;closed=$true;sha256=(HashBytes $mb)})
  }
}
function InspectZip([byte[]]$bytes,[string]$label,[int]$depth=0){
  if($depth-gt 5){throw "ZIP nesting depth exceeded $label"}
  $min=[Math]::Max(0,$bytes.Length-65557);$eocd=-1;for($i=$bytes.Length-22;$i-ge $min;$i--){if((U32 $bytes $i)-eq 0x06054b50){$eocd=$i;break}}
  if($eocd-lt 0-or (U16 $bytes ($eocd+4))-ne 0-or (U16 $bytes ($eocd+6))-ne 0){throw "Invalid/split ZIP $label"}
  $count=U16 $bytes ($eocd+10);$cdSize=U32 $bytes ($eocd+12);$pos=[int](U32 $bytes ($eocd+16));if($count-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw "ZIP64 excluded $label"}
  $central=@{}
  for($n=0;$n-lt $count;$n++){if((U32 $bytes $pos)-ne 0x02014b50){throw "Bad central record $label"};$flags=U16 $bytes ($pos+8);$method=U16 $bytes ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Encrypted/unsupported ZIP member $label"};$crc=U32 $bytes ($pos+16);$size=U32 $bytes ($pos+24);$nl=U16 $bytes ($pos+28);$el=U16 $bytes ($pos+30);$cl=U16 $bytes ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($bytes,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=SafePath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($central.ContainsKey($key)){throw "Duplicate/case-colliding ZIP path $label::$name"};$central[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[uint64]$size};$pos+=46+$nl+$el+$cl}
  if([uint64]$pos-ne ([uint64](U32 $bytes ($eocd+16))+[uint64]$cdSize)){throw "Central directory size mismatch $label"}
  $ms=[IO.MemoryStream]::new($bytes);$zip=[IO.Compression.ZipArchive]::new($ms,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try{if($zip.Entries.Count-ne $central.Count){throw "ZIP entry count mismatch $label"};foreach($entry in $zip.Entries){$name=SafePath $entry.FullName;$key=$name.TrimEnd('/').ToLowerInvariant();if(-not $central.ContainsKey($key)){throw "Missing central row $label::$name"};if([uint64]$entry.Length-ne $central[$key].size){throw "Declared length mismatch $label::$name"};if($entry.FullName.EndsWith('/')){if($entry.Length-ne 0-or $central[$key].crc-ne '00000000'){throw "Invalid directory ZIP row $label::$name"};continue};$s=$entry.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$data=$m.ToArray()}finally{$m.Dispose();$s.Dispose()};if((CRC $data)-ne $central[$key].crc-or [uint64]$data.Length-ne $central[$key].size){throw "CRC/inflated size failure $label::$name"};$map[$name]=$data;if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(HashBytes $data);text=[Text.Encoding]::UTF8.GetString($data)})};if($name.EndsWith('.zip')){$sha=HashBytes $data;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$sha;bytes=$data.Length});InspectZip $data "$label!/$name" ($depth+1)|Out-Null}}}finally{$zip.Dispose();$ms.Dispose()}
  VerifyManifests $label $map
  return [pscustomobject]@{entry_count=$count;file_count=$map.Count}
}
function CompareEdge([string]$repo,$edge){
  $c=Api "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  Check "$($edge.from) ahead count" ([int]$c.ahead_by-eq [int]$edge.ahead_by) "actual=$($c.ahead_by)"
  Check "$($edge.from) zero behind" ([int]$c.behind_by-eq 0) "actual=$($c.behind_by)"
  Check "$($edge.from) merge base" ($c.merge_base_commit.sha-eq $edge.merge_base) "actual=$($c.merge_base_commit.sha)"
  [pscustomobject]@{from=$edge.from;base=$edge.base;head=$edge.head;ahead_by=$c.ahead_by;behind_by=$c.behind_by;merge_base=$c.merge_base_commit.sha}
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
  $headPass=if($sn-eq 'E3.5'){$group.Contains($s.tested_head)-and $group.Contains($s.acceptance_record_head)}else{$group.Contains($s.accepted_head)}
  Check "$sn reports contain exact head(s)" $headPass "stage=$sn"
  Check "$sn reports contain exact Compiler pin" ($group.Contains($pin)) $pin
  Check "$sn reports preserve ACCEPT disposition" ($group-match '"state"\s*:\s*"ACCEPT"|ACCEPT_E3_|"disposition"\s*:\s*"ACCEPT') "stage=$sn"
  $n=$s.native_invocations;$pri=if($sn-eq 'E3.5'){$n.B_primary}else{$n.primary};$ind=if($sn-eq 'E3.5'){$n.C_independent}else{$n.independent}
  $stageRows.Add([pscustomobject]@{stage=$sn;accepted_head=$s.accepted_head;tested_head=$s.tested_head;acceptance_record_head=$s.acceptance_record_head;compiler=$pin;primary=[int]$pri;independent=[int]$ind;total=[int]$n.total})
}
$e34=($script:json|Where-Object{$_.archive -match '^artifact:(16186484094|16192011328|16212461451)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
Check 'E3.4-D 192/192 checks present' ($e34.Contains('192/192')) 'D aggregate report'
Check 'E3.4 324 native observations present' ($e34.Contains('324')) '162 primary + 162 independent'
$e35=($script:json|Where-Object{$_.archive -match '^artifact:(16292233294|16292026930)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
foreach($v in @('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW','"pairs": 221','"mismatches": 0','"duplicates": 0','"missing": 0','"projection_outputs_rechecked": 81')){Check "E3.5-D field $v" ($e35.Contains($v)) $v}
$inv=$matrix.invocation_ledger;$pc=0;$ic=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4')){$pc+=[int]$inv[$k].primary;$ic+=[int]$inv[$k].independent};$pc+=[int]$inv.E3_5.B_primary;$ic+=[int]$inv.E3_5.C_independent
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
$report=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-primary-report/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='PRIMARY_AUDIT_PASS_PENDING_SEPARATE_INDEPENDENT_REVIEW';exact_aggregate_head=$head;exact_starting_engine_head=$matrix.exact_starting_engine_head;primary_audit_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;primary_invocations=$pc;independent_invocations=$ic;total_invocations=($pc+$ic);new_native_invocations=0;production_rebuild_performed=$false;production_dll_modified=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;manifest_count=$script:manifests.Count;zip_count=$script:nested.Count}
WriteJson (Join-Path $out 'E3-aggregate-primary-report.json') $report
$pkg=Join-Path $out 'candidate-package';New-Item -ItemType Directory -Path $pkg -Force|Out-Null
Copy-Item -LiteralPath $src -Destination (Join-Path $pkg 'source-artifacts') -Recurse
foreach($name in @('E3-aggregate-primary-report.json','E3-stage-evidence-ledger.json','E3-immutable-artifact-register.json','E3-compiler-and-ancestry-reconciliation.json','E3-discrepancy-ledger.json')){Copy-Item (Join-Path $out $name) (Join-Path $pkg $name)}
NewManifest $pkg
$package=Join-Path $out 'REA6.1B.2-E3-Aggregate-Candidate.zip';[IO.Compression.ZipFile]::CreateFromDirectory($pkg,$package,[IO.Compression.CompressionLevel]::NoCompression,$false)
$pkgHash=HF $package;Check 'Primary candidate ZIP created' ((Get-Item $package).Length -gt 0-and $pkgHash-match '^[0-9a-f]{64}$') "sha256=$pkgHash"
Write-Host "E3_PRIMARY_PACKAGE_SHA256=$pkgHash"
Write-Host 'E3_AGGREGATE_PRIMARY_AUDIT_PASS_PENDING_INDEPENDENT_REVIEW'

    })
    if($actual.Count-ne $rows.Count){throw "Manifest not closed $label::$mn"}
    foreach($x in $actual){$relative=if($prefix){$x.Substring($prefix.Length+1)}else{$x};if(-not $listed.ContainsKey($relative.ToLowerInvariant())){throw "Unmanifested payload $label::$x"}}
    $script:manifests.Add([pscustomobject]@{archive=$label;path=$mn;rows=$rows.Count;closed=$true;sha256=(HashBytes $mb)})
  }
}
function InspectZip([byte[]]$bytes,[string]$label,[int]$depth=0){
  if($depth-gt 5){throw "ZIP nesting depth exceeded $label"}
  $min=[Math]::Max(0,$bytes.Length-65557);$eocd=-1;for($i=$bytes.Length-22;$i-ge $min;$i--){if((U32 $bytes $i)-eq 0x06054b50){$eocd=$i;break}}
  if($eocd-lt 0-or (U16 $bytes ($eocd+4))-ne 0-or (U16 $bytes ($eocd+6))-ne 0){throw "Invalid/split ZIP $label"}
  $count=U16 $bytes ($eocd+10);$cdSize=U32 $bytes ($eocd+12);$pos=[int](U32 $bytes ($eocd+16));if($count-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw "ZIP64 excluded $label"}
  $central=@{}
  for($n=0;$n-lt $count;$n++){if((U32 $bytes $pos)-ne 0x02014b50){throw "Bad central record $label"};$flags=U16 $bytes ($pos+8);$method=U16 $bytes ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Encrypted/unsupported ZIP member $label"};$crc=U32 $bytes ($pos+16);$size=U32 $bytes ($pos+24);$nl=U16 $bytes ($pos+28);$el=U16 $bytes ($pos+30);$cl=U16 $bytes ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($bytes,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=SafePath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($central.ContainsKey($key)){throw "Duplicate/case-colliding ZIP path $label::$name"};$central[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[uint64]$size};$pos+=46+$nl+$el+$cl}
  if([uint64]$pos-ne ([uint64](U32 $bytes ($eocd+16))+[uint64]$cdSize)){throw "Central directory size mismatch $label"}
  $ms=[IO.MemoryStream]::new($bytes);$zip=[IO.Compression.ZipArchive]::new($ms,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try{if($zip.Entries.Count-ne $central.Count){throw "ZIP entry count mismatch $label"};foreach($entry in $zip.Entries){$name=SafePath $entry.FullName;$key=$name.TrimEnd('/').ToLowerInvariant();if(-not $central.ContainsKey($key)){throw "Missing central row $label::$name"};if([uint64]$entry.Length-ne $central[$key].size){throw "Declared length mismatch $label::$name"};if($entry.FullName.EndsWith('/')){if($entry.Length-ne 0-or $central[$key].crc-ne '00000000'){throw "Invalid directory ZIP row $label::$name"};continue};$s=$entry.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$data=$m.ToArray()}finally{$m.Dispose();$s.Dispose()};if((CRC $data)-ne $central[$key].crc-or [uint64]$data.Length-ne $central[$key].size){throw "CRC/inflated size failure $label::$name"};$map[$name]=$data;if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(HashBytes $data);text=[Text.Encoding]::UTF8.GetString($data)})};if($name.EndsWith('.zip')){$sha=HashBytes $data;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$sha;bytes=$data.Length});InspectZip $data "$label!/$name" ($depth+1)|Out-Null}}}finally{$zip.Dispose();$ms.Dispose()}
  VerifyManifests $label $map
  return [pscustomobject]@{entry_count=$count;file_count=$map.Count}
}
function CompareEdge([string]$repo,$edge){
  $c=Api "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  Check "$($edge.from) ahead count" ([int]$c.ahead_by-eq [int]$edge.ahead_by) "actual=$($c.ahead_by)"
  Check "$($edge.from) zero behind" ([int]$c.behind_by-eq 0) "actual=$($c.behind_by)"
  Check "$($edge.from) merge base" ($c.merge_base_commit.sha-eq $edge.merge_base) "actual=$($c.merge_base_commit.sha)"
  [pscustomobject]@{from=$edge.from;base=$edge.base;head=$edge.head;ahead_by=$c.ahead_by;behind_by=$c.behind_by;merge_base=$c.merge_base_commit.sha}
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
  $headPass=if($sn-eq 'E3.5'){$group.Contains($s.tested_head)-and $group.Contains($s.acceptance_record_head)}else{$group.Contains($s.accepted_head)}
  Check "$sn reports contain exact head(s)" $headPass "stage=$sn"
  Check "$sn reports contain exact Compiler pin" ($group.Contains($pin)) $pin
  Check "$sn reports preserve ACCEPT disposition" ($group-match '"state"\s*:\s*"ACCEPT"|ACCEPT_E3_|"disposition"\s*:\s*"ACCEPT') "stage=$sn"
  $n=$s.native_invocations;$pri=if($sn-eq 'E3.5'){$n.B_primary}else{$n.primary};$ind=if($sn-eq 'E3.5'){$n.C_independent}else{$n.independent}
  $stageRows.Add([pscustomobject]@{stage=$sn;accepted_head=$s.accepted_head;tested_head=$s.tested_head;acceptance_record_head=$s.acceptance_record_head;compiler=$pin;primary=[int]$pri;independent=[int]$ind;total=[int]$n.total})
}
$e34=($script:json|Where-Object{$_.archive -match '^artifact:(16186484094|16192011328|16212461451)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
Check 'E3.4-D 192/192 checks present' ($e34.Contains('192/192')) 'D aggregate report'
Check 'E3.4 324 native observations present' ($e34.Contains('324')) '162 primary + 162 independent'
$e35=($script:json|Where-Object{$_.archive -match '^artifact:(16292233294|16292026930)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
foreach($v in @('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW','"pairs": 221','"mismatches": 0','"duplicates": 0','"missing": 0','"projection_outputs_rechecked": 81')){Check "E3.5-D field $v" ($e35.Contains($v)) $v}
$inv=$matrix.invocation_ledger;$pc=0;$ic=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4')){$pc+=[int]$inv[$k].primary;$ic+=[int]$inv[$k].independent};$pc+=[int]$inv.E3_5.B_primary;$ic+=[int]$inv.E3_5.C_independent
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
$report=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-primary-report/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='PRIMARY_AUDIT_PASS_PENDING_SEPARATE_INDEPENDENT_REVIEW';exact_aggregate_head=$head;exact_starting_engine_head=$matrix.exact_starting_engine_head;primary_audit_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;primary_invocations=$pc;independent_invocations=$ic;total_invocations=($pc+$ic);new_native_invocations=0;production_rebuild_performed=$false;production_dll_modified=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;manifest_count=$script:manifests.Count;zip_count=$script:nested.Count}
WriteJson (Join-Path $out 'E3-aggregate-primary-report.json') $report
$pkg=Join-Path $out 'candidate-package';New-Item -ItemType Directory -Path $pkg -Force|Out-Null
Copy-Item -LiteralPath $src -Destination (Join-Path $pkg 'source-artifacts') -Recurse
foreach($name in @('E3-aggregate-primary-report.json','E3-stage-evidence-ledger.json','E3-immutable-artifact-register.json','E3-compiler-and-ancestry-reconciliation.json','E3-discrepancy-ledger.json')){Copy-Item (Join-Path $out $name) (Join-Path $pkg $name)}
NewManifest $pkg
$package=Join-Path $out 'REA6.1B.2-E3-Aggregate-Candidate.zip';[IO.Compression.ZipFile]::CreateFromDirectory($pkg,$package,[IO.Compression.CompressionLevel]::NoCompression,$false)
$pkgHash=HF $package;Check 'Primary candidate ZIP created' ((Get-Item $package).Length -gt 0-and $pkgHash-match '^[0-9a-f]{64}$') "sha256=$pkgHash"
Write-Host "E3_PRIMARY_PACKAGE_SHA256=$pkgHash"
Write-Host 'E3_AGGREGATE_PRIMARY_AUDIT_PASS_PENDING_INDEPENDENT_REVIEW'
-or $v[1]-notmatch '^(0|[1-9][0-9]*)$rows.Add([pscustomobject]@{path=$v[2];sha256=$v[0];bytes=[int64]$v[1]})}}else{$o=[Text.Encoding]::UTF8.GetString($mb)|ConvertFrom-Json -AsHashtable;ManifestRows $o $rows;if($rows.Count-eq 0){throw "Unrecognized manifest schema $label::$mn"}}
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
    # Require exact file-set equality inside this manifest's directory. Exclude only this manifest;
    # sibling/nested manifests remain payloads and must be covered by the enclosing manifest.
    $actual=@($map.Keys|Where-Object{
      $inside=if($prefix){$_.StartsWith($prefix+'/',[StringComparison]::OrdinalIgnoreCase)}else{$true}
      $inside -and $_ -ine $mn
    })
    $actualRelative=@{}
    foreach($actualPath in $actual){
      $relativePath=if($prefix){$actualPath.Substring($prefix.Length+1)}else{$actualPath}
      $actualKey=$relativePath.ToLowerInvariant()
      if($actualRelative.ContainsKey($actualKey)){throw "Duplicate/case-colliding manifest payload $label::$relativePath"}
      $actualRelative[$actualKey]=$true
    }
    if($actualRelative.Count-ne $listed.Count){throw "Manifest file-set count mismatch $label::$mn expected=$($listed.Count) actual=$($actualRelative.Count)"}
    foreach($actualKey in $actualRelative.Keys){if(-not $listed.ContainsKey($actualKey)){throw "Unmanifested payload $label::$actualKey"}}
    foreach($listedKey in $listed.Keys){if(-not $actualRelative.ContainsKey($listedKey)){throw "Manifest-listed payload absent from closed set $label::$listedKey"}}
    $script:manifests.Add([pscustomobject]@{archive=$label;path=$mn;rows=$rows.Count;closed=$true;sha256=(HashBytes $mb)})
  }
}
function InspectZip([byte[]]$bytes,[string]$label,[int]$depth=0){
  if($depth-gt 5){throw "ZIP nesting depth exceeded $label"}
  $min=[Math]::Max(0,$bytes.Length-65557);$eocd=-1;for($i=$bytes.Length-22;$i-ge $min;$i--){if((U32 $bytes $i)-eq 0x06054b50){$eocd=$i;break}}
  if($eocd-lt 0-or (U16 $bytes ($eocd+4))-ne 0-or (U16 $bytes ($eocd+6))-ne 0){throw "Invalid/split ZIP $label"}
  $count=U16 $bytes ($eocd+10);$cdSize=U32 $bytes ($eocd+12);$pos=[int](U32 $bytes ($eocd+16));if($count-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw "ZIP64 excluded $label"}
  $central=@{}
  for($n=0;$n-lt $count;$n++){if((U32 $bytes $pos)-ne 0x02014b50){throw "Bad central record $label"};$flags=U16 $bytes ($pos+8);$method=U16 $bytes ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Encrypted/unsupported ZIP member $label"};$crc=U32 $bytes ($pos+16);$size=U32 $bytes ($pos+24);$nl=U16 $bytes ($pos+28);$el=U16 $bytes ($pos+30);$cl=U16 $bytes ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($bytes,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=SafePath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($central.ContainsKey($key)){throw "Duplicate/case-colliding ZIP path $label::$name"};$central[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[uint64]$size};$pos+=46+$nl+$el+$cl}
  if([uint64]$pos-ne ([uint64](U32 $bytes ($eocd+16))+[uint64]$cdSize)){throw "Central directory size mismatch $label"}
  $ms=[IO.MemoryStream]::new($bytes);$zip=[IO.Compression.ZipArchive]::new($ms,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try{if($zip.Entries.Count-ne $central.Count){throw "ZIP entry count mismatch $label"};foreach($entry in $zip.Entries){$name=SafePath $entry.FullName;$key=$name.TrimEnd('/').ToLowerInvariant();if(-not $central.ContainsKey($key)){throw "Missing central row $label::$name"};if([uint64]$entry.Length-ne $central[$key].size){throw "Declared length mismatch $label::$name"};if($entry.FullName.EndsWith('/')){if($entry.Length-ne 0-or $central[$key].crc-ne '00000000'){throw "Invalid directory ZIP row $label::$name"};continue};$s=$entry.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$data=$m.ToArray()}finally{$m.Dispose();$s.Dispose()};if((CRC $data)-ne $central[$key].crc-or [uint64]$data.Length-ne $central[$key].size){throw "CRC/inflated size failure $label::$name"};$map[$name]=$data;if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(HashBytes $data);text=[Text.Encoding]::UTF8.GetString($data)})};if($name.EndsWith('.zip')){$sha=HashBytes $data;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$sha;bytes=$data.Length});InspectZip $data "$label!/$name" ($depth+1)|Out-Null}}}finally{$zip.Dispose();$ms.Dispose()}
  VerifyManifests $label $map
  return [pscustomobject]@{entry_count=$count;file_count=$map.Count}
}
function CompareEdge([string]$repo,$edge){
  $c=Api "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  Check "$($edge.from) ahead count" ([int]$c.ahead_by-eq [int]$edge.ahead_by) "actual=$($c.ahead_by)"
  Check "$($edge.from) zero behind" ([int]$c.behind_by-eq 0) "actual=$($c.behind_by)"
  Check "$($edge.from) merge base" ($c.merge_base_commit.sha-eq $edge.merge_base) "actual=$($c.merge_base_commit.sha)"
  [pscustomobject]@{from=$edge.from;base=$edge.base;head=$edge.head;ahead_by=$c.ahead_by;behind_by=$c.behind_by;merge_base=$c.merge_base_commit.sha}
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
  $headPass=if($sn-eq 'E3.5'){$group.Contains($s.tested_head)-and $group.Contains($s.acceptance_record_head)}else{$group.Contains($s.accepted_head)}
  Check "$sn reports contain exact head(s)" $headPass "stage=$sn"
  Check "$sn reports contain exact Compiler pin" ($group.Contains($pin)) $pin
  Check "$sn reports preserve ACCEPT disposition" ($group-match '"state"\s*:\s*"ACCEPT"|ACCEPT_E3_|"disposition"\s*:\s*"ACCEPT') "stage=$sn"
  $n=$s.native_invocations;$pri=if($sn-eq 'E3.5'){$n.B_primary}else{$n.primary};$ind=if($sn-eq 'E3.5'){$n.C_independent}else{$n.independent}
  $stageRows.Add([pscustomobject]@{stage=$sn;accepted_head=$s.accepted_head;tested_head=$s.tested_head;acceptance_record_head=$s.acceptance_record_head;compiler=$pin;primary=[int]$pri;independent=[int]$ind;total=[int]$n.total})
}
$e34=($script:json|Where-Object{$_.archive -match '^artifact:(16186484094|16192011328|16212461451)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
Check 'E3.4-D 192/192 checks present' ($e34.Contains('192/192')) 'D aggregate report'
Check 'E3.4 324 native observations present' ($e34.Contains('324')) '162 primary + 162 independent'
$e35=($script:json|Where-Object{$_.archive -match '^artifact:(16292233294|16292026930)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
foreach($v in @('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW','"pairs": 221','"mismatches": 0','"duplicates": 0','"missing": 0','"projection_outputs_rechecked": 81')){Check "E3.5-D field $v" ($e35.Contains($v)) $v}
$inv=$matrix.invocation_ledger;$pc=0;$ic=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4')){$pc+=[int]$inv[$k].primary;$ic+=[int]$inv[$k].independent};$pc+=[int]$inv.E3_5.B_primary;$ic+=[int]$inv.E3_5.C_independent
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
$report=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-primary-report/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='PRIMARY_AUDIT_PASS_PENDING_SEPARATE_INDEPENDENT_REVIEW';exact_aggregate_head=$head;exact_starting_engine_head=$matrix.exact_starting_engine_head;primary_audit_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;primary_invocations=$pc;independent_invocations=$ic;total_invocations=($pc+$ic);new_native_invocations=0;production_rebuild_performed=$false;production_dll_modified=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;manifest_count=$script:manifests.Count;zip_count=$script:nested.Count}
WriteJson (Join-Path $out 'E3-aggregate-primary-report.json') $report
$pkg=Join-Path $out 'candidate-package';New-Item -ItemType Directory -Path $pkg -Force|Out-Null
Copy-Item -LiteralPath $src -Destination (Join-Path $pkg 'source-artifacts') -Recurse
foreach($name in @('E3-aggregate-primary-report.json','E3-stage-evidence-ledger.json','E3-immutable-artifact-register.json','E3-compiler-and-ancestry-reconciliation.json','E3-discrepancy-ledger.json')){Copy-Item (Join-Path $out $name) (Join-Path $pkg $name)}
NewManifest $pkg
$package=Join-Path $out 'REA6.1B.2-E3-Aggregate-Candidate.zip';[IO.Compression.ZipFile]::CreateFromDirectory($pkg,$package,[IO.Compression.CompressionLevel]::NoCompression,$false)
$pkgHash=HF $package;Check 'Primary candidate ZIP created' ((Get-Item $package).Length -gt 0-and $pkgHash-match '^[0-9a-f]{64}$') "sha256=$pkgHash"
Write-Host "E3_PRIMARY_PACKAGE_SHA256=$pkgHash"
Write-Host 'E3_AGGREGATE_PRIMARY_AUDIT_PASS_PENDING_INDEPENDENT_REVIEW'

    })
    if($actual.Count-ne $rows.Count){throw "Manifest not closed $label::$mn"}
    foreach($x in $actual){$relative=if($prefix){$x.Substring($prefix.Length+1)}else{$x};if(-not $listed.ContainsKey($relative.ToLowerInvariant())){throw "Unmanifested payload $label::$x"}}
    $script:manifests.Add([pscustomobject]@{archive=$label;path=$mn;rows=$rows.Count;closed=$true;sha256=(HashBytes $mb)})
  }
}
function InspectZip([byte[]]$bytes,[string]$label,[int]$depth=0){
  if($depth-gt 5){throw "ZIP nesting depth exceeded $label"}
  $min=[Math]::Max(0,$bytes.Length-65557);$eocd=-1;for($i=$bytes.Length-22;$i-ge $min;$i--){if((U32 $bytes $i)-eq 0x06054b50){$eocd=$i;break}}
  if($eocd-lt 0-or (U16 $bytes ($eocd+4))-ne 0-or (U16 $bytes ($eocd+6))-ne 0){throw "Invalid/split ZIP $label"}
  $count=U16 $bytes ($eocd+10);$cdSize=U32 $bytes ($eocd+12);$pos=[int](U32 $bytes ($eocd+16));if($count-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw "ZIP64 excluded $label"}
  $central=@{}
  for($n=0;$n-lt $count;$n++){if((U32 $bytes $pos)-ne 0x02014b50){throw "Bad central record $label"};$flags=U16 $bytes ($pos+8);$method=U16 $bytes ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Encrypted/unsupported ZIP member $label"};$crc=U32 $bytes ($pos+16);$size=U32 $bytes ($pos+24);$nl=U16 $bytes ($pos+28);$el=U16 $bytes ($pos+30);$cl=U16 $bytes ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($bytes,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=SafePath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($central.ContainsKey($key)){throw "Duplicate/case-colliding ZIP path $label::$name"};$central[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[uint64]$size};$pos+=46+$nl+$el+$cl}
  if([uint64]$pos-ne ([uint64](U32 $bytes ($eocd+16))+[uint64]$cdSize)){throw "Central directory size mismatch $label"}
  $ms=[IO.MemoryStream]::new($bytes);$zip=[IO.Compression.ZipArchive]::new($ms,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try{if($zip.Entries.Count-ne $central.Count){throw "ZIP entry count mismatch $label"};foreach($entry in $zip.Entries){$name=SafePath $entry.FullName;$key=$name.TrimEnd('/').ToLowerInvariant();if(-not $central.ContainsKey($key)){throw "Missing central row $label::$name"};if([uint64]$entry.Length-ne $central[$key].size){throw "Declared length mismatch $label::$name"};if($entry.FullName.EndsWith('/')){if($entry.Length-ne 0-or $central[$key].crc-ne '00000000'){throw "Invalid directory ZIP row $label::$name"};continue};$s=$entry.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$data=$m.ToArray()}finally{$m.Dispose();$s.Dispose()};if((CRC $data)-ne $central[$key].crc-or [uint64]$data.Length-ne $central[$key].size){throw "CRC/inflated size failure $label::$name"};$map[$name]=$data;if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(HashBytes $data);text=[Text.Encoding]::UTF8.GetString($data)})};if($name.EndsWith('.zip')){$sha=HashBytes $data;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$sha;bytes=$data.Length});InspectZip $data "$label!/$name" ($depth+1)|Out-Null}}}finally{$zip.Dispose();$ms.Dispose()}
  VerifyManifests $label $map
  return [pscustomobject]@{entry_count=$count;file_count=$map.Count}
}
function CompareEdge([string]$repo,$edge){
  $c=Api "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  Check "$($edge.from) ahead count" ([int]$c.ahead_by-eq [int]$edge.ahead_by) "actual=$($c.ahead_by)"
  Check "$($edge.from) zero behind" ([int]$c.behind_by-eq 0) "actual=$($c.behind_by)"
  Check "$($edge.from) merge base" ($c.merge_base_commit.sha-eq $edge.merge_base) "actual=$($c.merge_base_commit.sha)"
  [pscustomobject]@{from=$edge.from;base=$edge.base;head=$edge.head;ahead_by=$c.ahead_by;behind_by=$c.behind_by;merge_base=$c.merge_base_commit.sha}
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
  $headPass=if($sn-eq 'E3.5'){$group.Contains($s.tested_head)-and $group.Contains($s.acceptance_record_head)}else{$group.Contains($s.accepted_head)}
  Check "$sn reports contain exact head(s)" $headPass "stage=$sn"
  Check "$sn reports contain exact Compiler pin" ($group.Contains($pin)) $pin
  Check "$sn reports preserve ACCEPT disposition" ($group-match '"state"\s*:\s*"ACCEPT"|ACCEPT_E3_|"disposition"\s*:\s*"ACCEPT') "stage=$sn"
  $n=$s.native_invocations;$pri=if($sn-eq 'E3.5'){$n.B_primary}else{$n.primary};$ind=if($sn-eq 'E3.5'){$n.C_independent}else{$n.independent}
  $stageRows.Add([pscustomobject]@{stage=$sn;accepted_head=$s.accepted_head;tested_head=$s.tested_head;acceptance_record_head=$s.acceptance_record_head;compiler=$pin;primary=[int]$pri;independent=[int]$ind;total=[int]$n.total})
}
$e34=($script:json|Where-Object{$_.archive -match '^artifact:(16186484094|16192011328|16212461451)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
Check 'E3.4-D 192/192 checks present' ($e34.Contains('192/192')) 'D aggregate report'
Check 'E3.4 324 native observations present' ($e34.Contains('324')) '162 primary + 162 independent'
$e35=($script:json|Where-Object{$_.archive -match '^artifact:(16292233294|16292026930)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
foreach($v in @('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW','"pairs": 221','"mismatches": 0','"duplicates": 0','"missing": 0','"projection_outputs_rechecked": 81')){Check "E3.5-D field $v" ($e35.Contains($v)) $v}
$inv=$matrix.invocation_ledger;$pc=0;$ic=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4')){$pc+=[int]$inv[$k].primary;$ic+=[int]$inv[$k].independent};$pc+=[int]$inv.E3_5.B_primary;$ic+=[int]$inv.E3_5.C_independent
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
$report=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-primary-report/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='PRIMARY_AUDIT_PASS_PENDING_SEPARATE_INDEPENDENT_REVIEW';exact_aggregate_head=$head;exact_starting_engine_head=$matrix.exact_starting_engine_head;primary_audit_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;primary_invocations=$pc;independent_invocations=$ic;total_invocations=($pc+$ic);new_native_invocations=0;production_rebuild_performed=$false;production_dll_modified=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;manifest_count=$script:manifests.Count;zip_count=$script:nested.Count}
WriteJson (Join-Path $out 'E3-aggregate-primary-report.json') $report
$pkg=Join-Path $out 'candidate-package';New-Item -ItemType Directory -Path $pkg -Force|Out-Null
Copy-Item -LiteralPath $src -Destination (Join-Path $pkg 'source-artifacts') -Recurse
foreach($name in @('E3-aggregate-primary-report.json','E3-stage-evidence-ledger.json','E3-immutable-artifact-register.json','E3-compiler-and-ancestry-reconciliation.json','E3-discrepancy-ledger.json')){Copy-Item (Join-Path $out $name) (Join-Path $pkg $name)}
NewManifest $pkg
$package=Join-Path $out 'REA6.1B.2-E3-Aggregate-Candidate.zip';[IO.Compression.ZipFile]::CreateFromDirectory($pkg,$package,[IO.Compression.CompressionLevel]::NoCompression,$false)
$pkgHash=HF $package;Check 'Primary candidate ZIP created' ((Get-Item $package).Length -gt 0-and $pkgHash-match '^[0-9a-f]{64}$') "sha256=$pkgHash"
Write-Host "E3_PRIMARY_PACKAGE_SHA256=$pkgHash"
Write-Host 'E3_AGGREGATE_PRIMARY_AUDIT_PASS_PENDING_INDEPENDENT_REVIEW'
-or [string]::IsNullOrWhiteSpace($v[2])){throw "Malformed manifest $label::$mn"};$rows.Add([pscustomobject]@{path=$v[2];sha256=$v[0];bytes=[int64]$v[1]})}}else{$o=[Text.Encoding]::UTF8.GetString($mb)|ConvertFrom-Json -AsHashtable;ManifestRows $o $rows;if($rows.Count-eq 0){throw "Unrecognized manifest schema $label::$mn"}}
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
    # Require exact file-set equality inside this manifest's directory. Exclude only this manifest;
    # sibling/nested manifests remain payloads and must be covered by the enclosing manifest.
    $actual=@($map.Keys|Where-Object{
      $inside=if($prefix){$_.StartsWith($prefix+'/',[StringComparison]::OrdinalIgnoreCase)}else{$true}
      $inside -and $_ -ine $mn
    })
    $actualRelative=@{}
    foreach($actualPath in $actual){
      $relativePath=if($prefix){$actualPath.Substring($prefix.Length+1)}else{$actualPath}
      $actualKey=$relativePath.ToLowerInvariant()
      if($actualRelative.ContainsKey($actualKey)){throw "Duplicate/case-colliding manifest payload $label::$relativePath"}
      $actualRelative[$actualKey]=$true
    }
    if($actualRelative.Count-ne $listed.Count){throw "Manifest file-set count mismatch $label::$mn expected=$($listed.Count) actual=$($actualRelative.Count)"}
    foreach($actualKey in $actualRelative.Keys){if(-not $listed.ContainsKey($actualKey)){throw "Unmanifested payload $label::$actualKey"}}
    foreach($listedKey in $listed.Keys){if(-not $actualRelative.ContainsKey($listedKey)){throw "Manifest-listed payload absent from closed set $label::$listedKey"}}
    $script:manifests.Add([pscustomobject]@{archive=$label;path=$mn;rows=$rows.Count;closed=$true;sha256=(HashBytes $mb)})
  }
}
function InspectZip([byte[]]$bytes,[string]$label,[int]$depth=0){
  if($depth-gt 5){throw "ZIP nesting depth exceeded $label"}
  $min=[Math]::Max(0,$bytes.Length-65557);$eocd=-1;for($i=$bytes.Length-22;$i-ge $min;$i--){if((U32 $bytes $i)-eq 0x06054b50){$eocd=$i;break}}
  if($eocd-lt 0-or (U16 $bytes ($eocd+4))-ne 0-or (U16 $bytes ($eocd+6))-ne 0){throw "Invalid/split ZIP $label"}
  $count=U16 $bytes ($eocd+10);$cdSize=U32 $bytes ($eocd+12);$pos=[int](U32 $bytes ($eocd+16));if($count-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw "ZIP64 excluded $label"}
  $central=@{}
  for($n=0;$n-lt $count;$n++){if((U32 $bytes $pos)-ne 0x02014b50){throw "Bad central record $label"};$flags=U16 $bytes ($pos+8);$method=U16 $bytes ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Encrypted/unsupported ZIP member $label"};$crc=U32 $bytes ($pos+16);$size=U32 $bytes ($pos+24);$nl=U16 $bytes ($pos+28);$el=U16 $bytes ($pos+30);$cl=U16 $bytes ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($bytes,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=SafePath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($central.ContainsKey($key)){throw "Duplicate/case-colliding ZIP path $label::$name"};$central[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[uint64]$size};$pos+=46+$nl+$el+$cl}
  if([uint64]$pos-ne ([uint64](U32 $bytes ($eocd+16))+[uint64]$cdSize)){throw "Central directory size mismatch $label"}
  $ms=[IO.MemoryStream]::new($bytes);$zip=[IO.Compression.ZipArchive]::new($ms,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try{if($zip.Entries.Count-ne $central.Count){throw "ZIP entry count mismatch $label"};foreach($entry in $zip.Entries){$name=SafePath $entry.FullName;$key=$name.TrimEnd('/').ToLowerInvariant();if(-not $central.ContainsKey($key)){throw "Missing central row $label::$name"};if([uint64]$entry.Length-ne $central[$key].size){throw "Declared length mismatch $label::$name"};if($entry.FullName.EndsWith('/')){if($entry.Length-ne 0-or $central[$key].crc-ne '00000000'){throw "Invalid directory ZIP row $label::$name"};continue};$s=$entry.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$data=$m.ToArray()}finally{$m.Dispose();$s.Dispose()};if((CRC $data)-ne $central[$key].crc-or [uint64]$data.Length-ne $central[$key].size){throw "CRC/inflated size failure $label::$name"};$map[$name]=$data;if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(HashBytes $data);text=[Text.Encoding]::UTF8.GetString($data)})};if($name.EndsWith('.zip')){$sha=HashBytes $data;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$sha;bytes=$data.Length});InspectZip $data "$label!/$name" ($depth+1)|Out-Null}}}finally{$zip.Dispose();$ms.Dispose()}
  VerifyManifests $label $map
  return [pscustomobject]@{entry_count=$count;file_count=$map.Count}
}
function CompareEdge([string]$repo,$edge){
  $c=Api "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  Check "$($edge.from) ahead count" ([int]$c.ahead_by-eq [int]$edge.ahead_by) "actual=$($c.ahead_by)"
  Check "$($edge.from) zero behind" ([int]$c.behind_by-eq 0) "actual=$($c.behind_by)"
  Check "$($edge.from) merge base" ($c.merge_base_commit.sha-eq $edge.merge_base) "actual=$($c.merge_base_commit.sha)"
  [pscustomobject]@{from=$edge.from;base=$edge.base;head=$edge.head;ahead_by=$c.ahead_by;behind_by=$c.behind_by;merge_base=$c.merge_base_commit.sha}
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
  $headPass=if($sn-eq 'E3.5'){$group.Contains($s.tested_head)-and $group.Contains($s.acceptance_record_head)}else{$group.Contains($s.accepted_head)}
  Check "$sn reports contain exact head(s)" $headPass "stage=$sn"
  Check "$sn reports contain exact Compiler pin" ($group.Contains($pin)) $pin
  Check "$sn reports preserve ACCEPT disposition" ($group-match '"state"\s*:\s*"ACCEPT"|ACCEPT_E3_|"disposition"\s*:\s*"ACCEPT') "stage=$sn"
  $n=$s.native_invocations;$pri=if($sn-eq 'E3.5'){$n.B_primary}else{$n.primary};$ind=if($sn-eq 'E3.5'){$n.C_independent}else{$n.independent}
  $stageRows.Add([pscustomobject]@{stage=$sn;accepted_head=$s.accepted_head;tested_head=$s.tested_head;acceptance_record_head=$s.acceptance_record_head;compiler=$pin;primary=[int]$pri;independent=[int]$ind;total=[int]$n.total})
}
$e34=($script:json|Where-Object{$_.archive -match '^artifact:(16186484094|16192011328|16212461451)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
Check 'E3.4-D 192/192 checks present' ($e34.Contains('192/192')) 'D aggregate report'
Check 'E3.4 324 native observations present' ($e34.Contains('324')) '162 primary + 162 independent'
$e35=($script:json|Where-Object{$_.archive -match '^artifact:(16292233294|16292026930)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
foreach($v in @('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW','"pairs": 221','"mismatches": 0','"duplicates": 0','"missing": 0','"projection_outputs_rechecked": 81')){Check "E3.5-D field $v" ($e35.Contains($v)) $v}
$inv=$matrix.invocation_ledger;$pc=0;$ic=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4')){$pc+=[int]$inv[$k].primary;$ic+=[int]$inv[$k].independent};$pc+=[int]$inv.E3_5.B_primary;$ic+=[int]$inv.E3_5.C_independent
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
$report=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-primary-report/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='PRIMARY_AUDIT_PASS_PENDING_SEPARATE_INDEPENDENT_REVIEW';exact_aggregate_head=$head;exact_starting_engine_head=$matrix.exact_starting_engine_head;primary_audit_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;primary_invocations=$pc;independent_invocations=$ic;total_invocations=($pc+$ic);new_native_invocations=0;production_rebuild_performed=$false;production_dll_modified=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;manifest_count=$script:manifests.Count;zip_count=$script:nested.Count}
WriteJson (Join-Path $out 'E3-aggregate-primary-report.json') $report
$pkg=Join-Path $out 'candidate-package';New-Item -ItemType Directory -Path $pkg -Force|Out-Null
Copy-Item -LiteralPath $src -Destination (Join-Path $pkg 'source-artifacts') -Recurse
foreach($name in @('E3-aggregate-primary-report.json','E3-stage-evidence-ledger.json','E3-immutable-artifact-register.json','E3-compiler-and-ancestry-reconciliation.json','E3-discrepancy-ledger.json')){Copy-Item (Join-Path $out $name) (Join-Path $pkg $name)}
NewManifest $pkg
$package=Join-Path $out 'REA6.1B.2-E3-Aggregate-Candidate.zip';[IO.Compression.ZipFile]::CreateFromDirectory($pkg,$package,[IO.Compression.CompressionLevel]::NoCompression,$false)
$pkgHash=HF $package;Check 'Primary candidate ZIP created' ((Get-Item $package).Length -gt 0-and $pkgHash-match '^[0-9a-f]{64}$') "sha256=$pkgHash"
Write-Host "E3_PRIMARY_PACKAGE_SHA256=$pkgHash"
Write-Host 'E3_AGGREGATE_PRIMARY_AUDIT_PASS_PENDING_INDEPENDENT_REVIEW'

    })
    if($actual.Count-ne $rows.Count){throw "Manifest not closed $label::$mn"}
    foreach($x in $actual){$relative=if($prefix){$x.Substring($prefix.Length+1)}else{$x};if(-not $listed.ContainsKey($relative.ToLowerInvariant())){throw "Unmanifested payload $label::$x"}}
    $script:manifests.Add([pscustomobject]@{archive=$label;path=$mn;rows=$rows.Count;closed=$true;sha256=(HashBytes $mb)})
  }
}
function InspectZip([byte[]]$bytes,[string]$label,[int]$depth=0){
  if($depth-gt 5){throw "ZIP nesting depth exceeded $label"}
  $min=[Math]::Max(0,$bytes.Length-65557);$eocd=-1;for($i=$bytes.Length-22;$i-ge $min;$i--){if((U32 $bytes $i)-eq 0x06054b50){$eocd=$i;break}}
  if($eocd-lt 0-or (U16 $bytes ($eocd+4))-ne 0-or (U16 $bytes ($eocd+6))-ne 0){throw "Invalid/split ZIP $label"}
  $count=U16 $bytes ($eocd+10);$cdSize=U32 $bytes ($eocd+12);$pos=[int](U32 $bytes ($eocd+16));if($count-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw "ZIP64 excluded $label"}
  $central=@{}
  for($n=0;$n-lt $count;$n++){if((U32 $bytes $pos)-ne 0x02014b50){throw "Bad central record $label"};$flags=U16 $bytes ($pos+8);$method=U16 $bytes ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Encrypted/unsupported ZIP member $label"};$crc=U32 $bytes ($pos+16);$size=U32 $bytes ($pos+24);$nl=U16 $bytes ($pos+28);$el=U16 $bytes ($pos+30);$cl=U16 $bytes ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($bytes,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=SafePath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($central.ContainsKey($key)){throw "Duplicate/case-colliding ZIP path $label::$name"};$central[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[uint64]$size};$pos+=46+$nl+$el+$cl}
  if([uint64]$pos-ne ([uint64](U32 $bytes ($eocd+16))+[uint64]$cdSize)){throw "Central directory size mismatch $label"}
  $ms=[IO.MemoryStream]::new($bytes);$zip=[IO.Compression.ZipArchive]::new($ms,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try{if($zip.Entries.Count-ne $central.Count){throw "ZIP entry count mismatch $label"};foreach($entry in $zip.Entries){$name=SafePath $entry.FullName;$key=$name.TrimEnd('/').ToLowerInvariant();if(-not $central.ContainsKey($key)){throw "Missing central row $label::$name"};if([uint64]$entry.Length-ne $central[$key].size){throw "Declared length mismatch $label::$name"};if($entry.FullName.EndsWith('/')){if($entry.Length-ne 0-or $central[$key].crc-ne '00000000'){throw "Invalid directory ZIP row $label::$name"};continue};$s=$entry.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$data=$m.ToArray()}finally{$m.Dispose();$s.Dispose()};if((CRC $data)-ne $central[$key].crc-or [uint64]$data.Length-ne $central[$key].size){throw "CRC/inflated size failure $label::$name"};$map[$name]=$data;if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(HashBytes $data);text=[Text.Encoding]::UTF8.GetString($data)})};if($name.EndsWith('.zip')){$sha=HashBytes $data;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$sha;bytes=$data.Length});InspectZip $data "$label!/$name" ($depth+1)|Out-Null}}}finally{$zip.Dispose();$ms.Dispose()}
  VerifyManifests $label $map
  return [pscustomobject]@{entry_count=$count;file_count=$map.Count}
}
function CompareEdge([string]$repo,$edge){
  $c=Api "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  Check "$($edge.from) ahead count" ([int]$c.ahead_by-eq [int]$edge.ahead_by) "actual=$($c.ahead_by)"
  Check "$($edge.from) zero behind" ([int]$c.behind_by-eq 0) "actual=$($c.behind_by)"
  Check "$($edge.from) merge base" ($c.merge_base_commit.sha-eq $edge.merge_base) "actual=$($c.merge_base_commit.sha)"
  [pscustomobject]@{from=$edge.from;base=$edge.base;head=$edge.head;ahead_by=$c.ahead_by;behind_by=$c.behind_by;merge_base=$c.merge_base_commit.sha}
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
  $headPass=if($sn-eq 'E3.5'){$group.Contains($s.tested_head)-and $group.Contains($s.acceptance_record_head)}else{$group.Contains($s.accepted_head)}
  Check "$sn reports contain exact head(s)" $headPass "stage=$sn"
  Check "$sn reports contain exact Compiler pin" ($group.Contains($pin)) $pin
  Check "$sn reports preserve ACCEPT disposition" ($group-match '"state"\s*:\s*"ACCEPT"|ACCEPT_E3_|"disposition"\s*:\s*"ACCEPT') "stage=$sn"
  $n=$s.native_invocations;$pri=if($sn-eq 'E3.5'){$n.B_primary}else{$n.primary};$ind=if($sn-eq 'E3.5'){$n.C_independent}else{$n.independent}
  $stageRows.Add([pscustomobject]@{stage=$sn;accepted_head=$s.accepted_head;tested_head=$s.tested_head;acceptance_record_head=$s.acceptance_record_head;compiler=$pin;primary=[int]$pri;independent=[int]$ind;total=[int]$n.total})
}
$e34=($script:json|Where-Object{$_.archive -match '^artifact:(16186484094|16192011328|16212461451)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
Check 'E3.4-D 192/192 checks present' ($e34.Contains('192/192')) 'D aggregate report'
Check 'E3.4 324 native observations present' ($e34.Contains('324')) '162 primary + 162 independent'
$e35=($script:json|Where-Object{$_.archive -match '^artifact:(16292233294|16292026930)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
foreach($v in @('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW','"pairs": 221','"mismatches": 0','"duplicates": 0','"missing": 0','"projection_outputs_rechecked": 81')){Check "E3.5-D field $v" ($e35.Contains($v)) $v}
$inv=$matrix.invocation_ledger;$pc=0;$ic=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4')){$pc+=[int]$inv[$k].primary;$ic+=[int]$inv[$k].independent};$pc+=[int]$inv.E3_5.B_primary;$ic+=[int]$inv.E3_5.C_independent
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
$report=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-primary-report/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='PRIMARY_AUDIT_PASS_PENDING_SEPARATE_INDEPENDENT_REVIEW';exact_aggregate_head=$head;exact_starting_engine_head=$matrix.exact_starting_engine_head;primary_audit_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;primary_invocations=$pc;independent_invocations=$ic;total_invocations=($pc+$ic);new_native_invocations=0;production_rebuild_performed=$false;production_dll_modified=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;manifest_count=$script:manifests.Count;zip_count=$script:nested.Count}
WriteJson (Join-Path $out 'E3-aggregate-primary-report.json') $report
$pkg=Join-Path $out 'candidate-package';New-Item -ItemType Directory -Path $pkg -Force|Out-Null
Copy-Item -LiteralPath $src -Destination (Join-Path $pkg 'source-artifacts') -Recurse
foreach($name in @('E3-aggregate-primary-report.json','E3-stage-evidence-ledger.json','E3-immutable-artifact-register.json','E3-compiler-and-ancestry-reconciliation.json','E3-discrepancy-ledger.json')){Copy-Item (Join-Path $out $name) (Join-Path $pkg $name)}
NewManifest $pkg
$package=Join-Path $out 'REA6.1B.2-E3-Aggregate-Candidate.zip';[IO.Compression.ZipFile]::CreateFromDirectory($pkg,$package,[IO.Compression.CompressionLevel]::NoCompression,$false)
$pkgHash=HF $package;Check 'Primary candidate ZIP created' ((Get-Item $package).Length -gt 0-and $pkgHash-match '^[0-9a-f]{64}$') "sha256=$pkgHash"
Write-Host "E3_PRIMARY_PACKAGE_SHA256=$pkgHash"
Write-Host 'E3_AGGREGATE_PRIMARY_AUDIT_PASS_PENDING_INDEPENDENT_REVIEW'
