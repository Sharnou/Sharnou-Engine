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
function RManifest([string]$label,[hashtable]$map) {
  $manifestNames = @($map.Keys | Where-Object { $_ -match '(^|/)(evidence-manifest\.tsv|manifest\.sha256\.json|review-manifest\.sha256\.json)$' })
  foreach ($manifestName in $manifestNames) {
    $rows = [Collections.Generic.List[object]]::new()
    $manifestBytes = [byte[]]$map[$manifestName]

    if ($manifestName.EndsWith('.tsv')) {
      foreach ($line in ([Text.Encoding]::UTF8.GetString($manifestBytes) -split '\r?\n')) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        $parts = $line.Split([char]9, 3)
        if ($parts.Count -ne 3) { throw "Reviewer malformed TSV manifest $manifestName" }
        if ($parts[0] -notmatch '^[0-9a-fA-F]{64}$') { throw "Reviewer malformed SHA-256 $manifestName" }
        if ($parts[1] -notmatch '^(0|[1-9][0-9]*)$') { throw "Reviewer malformed byte count $manifestName" }
        if ([string]::IsNullOrWhiteSpace($parts[2])) { throw "Reviewer empty manifest path $manifestName" }
        $rows.Add([pscustomobject]@{ path=$parts[2]; sha256=$parts[0]; bytes=[long]$parts[1] })
      }
    }
    else {
      $manifestObject = [Text.Encoding]::UTF8.GetString($manifestBytes) | ConvertFrom-Json -AsHashtable
      RRows $manifestObject $rows
      if ($rows.Count -eq 0) { throw "Reviewer unrecognized or empty JSON manifest $manifestName" }
      $declaredCount = $manifestObject['file_count']
      if ($null -ne $declaredCount -and [int]$declaredCount -ne $rows.Count) {
        throw "Reviewer declared file_count mismatch $manifestName"
      }
    }

    if ($rows.Count -eq 0) { throw "Reviewer empty manifest $manifestName" }
    $included = @{}
    $slash = $manifestName.LastIndexOf('/')
    $prefix = if ($slash -ge 0) { $manifestName.Substring(0, $slash) } else { '' }

    foreach ($row in $rows) {
      $expectedHash = [string]$row.sha256
      $expectedBytes = [long]$row.bytes
      if ($expectedHash -notmatch '^[0-9a-fA-F]{64}$' -or $expectedBytes -lt 0) {
        throw "Reviewer malformed manifest digest/size $manifestName"
      }

      $path = RPath ([string]$row.path)
      $relative = $path
      if ($prefix -and $path.StartsWith($prefix + '/', [StringComparison]::OrdinalIgnoreCase)) {
        $relative = $path.Substring($prefix.Length + 1)
      }

      $key = $relative.ToLowerInvariant()
      if ($included.ContainsKey($key)) { throw "Reviewer duplicate manifest path $path" }
      if ([string]::Equals($relative, (Split-Path -Leaf $manifestName), [StringComparison]::OrdinalIgnoreCase)) {
        throw "Reviewer manifest refers to itself $path"
      }
      $included[$key] = $true

      $resolved = if ($prefix -and -not $path.StartsWith($prefix + '/', [StringComparison]::OrdinalIgnoreCase)) {
        $prefix + '/' + $path
      } else {
        $path
      }
      $matches = @($map.Keys | Where-Object {
        [string]::Equals([string]$_, $resolved, [StringComparison]::OrdinalIgnoreCase)
      })
      if ($matches.Count -ne 1) { throw "Reviewer missing/ambiguous manifest payload $label::$path" }

      $payloadBytes = [byte[]]$map[$matches[0]]
      if ((RH $payloadBytes) -ne $expectedHash.ToLowerInvariant() -or $payloadBytes.Length -ne $expectedBytes) {
        throw "Reviewer manifest digest/size mismatch $path"
      }
    }

    # Independent exact closed-set comparison; only this manifest is excluded.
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
      if ($actualRelative.ContainsKey($actualKey)) { throw "Reviewer duplicate/case-colliding payload $label::$relativePath" }
      $actualRelative[$actualKey] = $true
    }
    if ($actualRelative.Count -ne $included.Count) {
      throw "Reviewer manifest file-set count mismatch $label::$manifestName expected=$($included.Count) actual=$($actualRelative.Count)"
    }
    foreach ($actualKey in $actualRelative.Keys) {
      if (-not $included.ContainsKey($actualKey)) { throw "Reviewer unmanifested payload $label::$actualKey" }
    }
    foreach ($listedKey in $included.Keys) {
      if (-not $actualRelative.ContainsKey($listedKey)) { throw "Reviewer listed payload absent from closed set $label::$listedKey" }
    }

    $script:manifests.Add([pscustomobject]@{
      archive=$label
      manifest=$manifestName
      rows=$rows.Count
      closed=$true
      sha256=(RH $manifestBytes)
    })
  }
}
function RInspect([byte[]]$data,[string]$label,[int]$depth=0){
  if($depth-gt 5){throw "Reviewer ZIP nesting limit $label"}
  $scan=[Math]::Max(0,$data.Length-65557);$end=-1;for($i=$data.Length-22;$i-ge $scan;$i--){if((RU32 $data $i)-eq 0x06054b50){$end=$i;break}}
  if($end-lt 0-or (RU16 $data ($end+4))-ne 0-or (RU16 $data ($end+6))-ne 0){throw "Reviewer invalid/split ZIP $label"}
  $total=RU16 $data ($end+10);$cdSize=RU32 $data ($end+12);$pos=[int](RU32 $data ($end+16));if($total-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw 'Reviewer ZIP64 excluded'}
  $index=@{}
  for($j=0;$j-lt $total;$j++){if((RU32 $data $pos)-ne 0x02014b50){throw "Reviewer malformed central directory $label"};$flags=RU16 $data ($pos+8);$method=RU16 $data ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Reviewer encrypted/unsupported member $label"};$crc=RU32 $data ($pos+16);$size=RU32 $data ($pos+24);$nl=RU16 $data ($pos+28);$el=RU16 $data ($pos+30);$cl=RU16 $data ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($data,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=RPath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($index.ContainsKey($key)){throw "Reviewer duplicate ZIP member $name"};$index[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[long]$size};$pos+=46+$nl+$el+$cl}
  if([long]$pos-ne ([long](RU32 $data ($end+16))+[long]$cdSize)){throw "Reviewer central-directory bounds mismatch $label"}
  $mem=[IO.MemoryStream]::new($data);$zip=[IO.Compression.ZipArchive]::new($mem,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try{if($zip.Entries.Count-ne $index.Count){throw "Reviewer ZIP member count mismatch $label"};foreach($entry in $zip.Entries){$name=RPath $entry.FullName;$key=$name.TrimEnd('/').ToLowerInvariant();if(-not $index.ContainsKey($key)){throw "Reviewer unindexed path $name"};if([long]$entry.Length-ne $index[$key].size){throw "Reviewer ZIP uncompressed size mismatch $name"};if($entry.FullName.EndsWith('/')){if($entry.Length-ne 0-or $index[$key].crc-ne '00000000'){throw "Reviewer directory CRC invalid $name"};continue};$s=$entry.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$content=$m.ToArray()}finally{$m.Dispose();$s.Dispose()};if((RCRC $content)-ne $index[$key].crc){throw "Reviewer CRC mismatch $name"};if($content.Length-ne [long]$index[$key].size){throw "Reviewer inflated length mismatch $name"};$map[$name]=$content;if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(RH $content);text=[Text.Encoding]::UTF8.GetString($content)})};if($name.EndsWith('.zip')){$nestedHash=RH $content;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$nestedHash;bytes=$content.Length});RInspect $content "$label!/$name" ($depth+1)|Out-Null}}}finally{$zip.Dispose();$mem.Dispose()}
  RManifest $label $map
  [pscustomobject]@{entries=$total;files=$map.Count}
}
function RCompare([string]$repo,$edge){
  $v=RApi "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  RCheck "Lineage $($edge.from) count" ([int]$v.ahead_by-eq [int]$edge.ahead_by-and [int]$v.behind_by-eq 0) "ahead=$($v.ahead_by) behind=$($v.behind_by)"
  RCheck "Lineage $($edge.from) merge base" ($v.merge_base_commit.sha-eq $edge.merge_base) $v.merge_base_commit.sha
  [pscustomobject]@{from=$edge.from;base=$edge.base;head=$edge.head;ahead_by=$v.ahead_by;behind_by=$v.behind_by;merge_base=$v.merge_base_commit.sha}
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
  $heads=if($stageName-eq 'E3.5'){$text.Contains($stage.tested_head)-and $text.Contains($stage.acceptance_record_head)}else{$text.Contains($stage.accepted_head)}
  RCheck "$stageName independent report-head reconciliation" $heads "stage=$stageName"
  RCheck "$stageName independent compiler pin" ($text.Contains($pin)) $pin
  RCheck "$stageName independent ACCEPT evidence" ($text-match '"state"\s*:\s*"ACCEPT"|ACCEPT_E3_|"disposition"\s*:\s*"ACCEPT') $stageName
}
$e34=($script:json|Where-Object{$_.archive -match '^artifact:(16186484094|16192011328|16212461451)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
RCheck 'E3.4-D independent 192/192 audit checks' ($e34.Contains('192/192')) '192/192'
$e35=($script:json|Where-Object{$_.archive -match '^artifact:(16292233294|16292026930)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
foreach($term in @('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW','"pairs": 221','"mismatches": 0','"duplicates": 0','"missing": 0','"projection_outputs_rechecked": 81')){RCheck "E3.5-D independently confirmed $term" ($e35.Contains($term)) $term}
$edges=[Collections.Generic.List[object]]::new();foreach($edge in $matrix.engine_ancestry){$edges.Add((RCompare $Repository $edge))}
$cp=$matrix.compiler_pins.ancestry;$compiler=RCompare 'Sharnou/Sharnou-Compiler' $cp
$inv=$matrix.invocation_ledger;$p=0;$i=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4')){$p+=[int]$inv[$k].primary;$i+=[int]$inv[$k].independent};$p+=[int]$inv.E3_5.B_primary;$i+=[int]$inv.E3_5.C_independent
RCheck 'Independent primary count equals 547' ($p-eq 547-and $inv.aggregate.primary-eq 547) "$p"
RCheck 'Independent reviewer count equals 547' ($i-eq 547-and $inv.aggregate.independent-eq 547) "$i"
RCheck 'Independent reconstructed total equals 1,094' ($p+$i-eq 1094-and $inv.aggregate.total-eq 1094) "$($p+$i)"
RCheck '13 smoke calls remain separately itemized; new calls remain zero' ($inv.E3_5_A_smoke.total-eq 13-and $inv.E3_5_A_smoke.separate_from_1094-eq $true-and $inv.E3_aggregate_new_native_calls-eq 0) '13 separate; 0 aggregate calls'
RCheck 'At least one original nested closed manifest was independently reopened' ($script:manifests.Count-gt 0) "manifests=$($script:manifests.Count)"

$reviewPackage=Join-Path $out 'review-package';New-Item -ItemType Directory -Path $reviewPackage -Force|Out-Null
Copy-Item -LiteralPath $sourceRoot -Destination (Join-Path $reviewPackage 'source-artifacts') -Recurse
Copy-Item -LiteralPath $primaryDownload -Destination (Join-Path $reviewPackage 'primary-workflow-artifact.zip')
$reviewReport=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-independent-review/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='INDEPENDENT_REVIEW_PASS_PENDING_FINAL_JOB_RECONCILIATION';exact_aggregate_head=$env:GITHUB_SHA;primary_artifact_id=$PrimaryArtifactId;primary_download_sha256=$primaryOuterHash;primary_outer_zip_entries=$outerInfo.entries;candidate_package_sha256=(RH $candidateBytes);candidate_manifest=$candidateManifest;independent_review_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;primary_invocations=$p;independent_invocations=$i;total_invocations=($p+$i);E3_5_A_smoke_calls_separate=13;new_native_calls=0;manifest_count=$script:manifests.Count}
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

    })
    if($payloads.Count-ne $rows.Count){throw "Reviewer manifest is not a closed file set: $label"}
    foreach($p in $payloads){$relative=if($prefix){$p.Substring($prefix.Length+1)}else{$p};if(-not $included.ContainsKey($relative.ToLowerInvariant())){throw "Reviewer found unmanifested path $label::$p"}}
    $script:manifests.Add([pscustomobject]@{archive=$label;manifest=$manifest;rows=$rows.Count;closed=$true;sha256=(RH $raw)})
  }
}
function RInspect([byte[]]$data,[string]$label,[int]$depth=0){
  if($depth-gt 5){throw "Reviewer ZIP nesting limit $label"}
  $scan=[Math]::Max(0,$data.Length-65557);$end=-1;for($i=$data.Length-22;$i-ge $scan;$i--){if((RU32 $data $i)-eq 0x06054b50){$end=$i;break}}
  if($end-lt 0-or (RU16 $data ($end+4))-ne 0-or (RU16 $data ($end+6))-ne 0){throw "Reviewer invalid/split ZIP $label"}
  $total=RU16 $data ($end+10);$cdSize=RU32 $data ($end+12);$pos=[int](RU32 $data ($end+16));if($total-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw 'Reviewer ZIP64 excluded'}
  $index=@{}
  for($j=0;$j-lt $total;$j++){if((RU32 $data $pos)-ne 0x02014b50){throw "Reviewer malformed central directory $label"};$flags=RU16 $data ($pos+8);$method=RU16 $data ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Reviewer encrypted/unsupported member $label"};$crc=RU32 $data ($pos+16);$size=RU32 $data ($pos+24);$nl=RU16 $data ($pos+28);$el=RU16 $data ($pos+30);$cl=RU16 $data ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($data,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=RPath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($index.ContainsKey($key)){throw "Reviewer duplicate ZIP member $name"};$index[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[long]$size};$pos+=46+$nl+$el+$cl}
  if([long]$pos-ne ([long](RU32 $data ($end+16))+[long]$cdSize)){throw "Reviewer central-directory bounds mismatch $label"}
  $mem=[IO.MemoryStream]::new($data);$zip=[IO.Compression.ZipArchive]::new($mem,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try{if($zip.Entries.Count-ne $index.Count){throw "Reviewer ZIP member count mismatch $label"};foreach($entry in $zip.Entries){$name=RPath $entry.FullName;$key=$name.TrimEnd('/').ToLowerInvariant();if(-not $index.ContainsKey($key)){throw "Reviewer unindexed path $name"};if([long]$entry.Length-ne $index[$key].size){throw "Reviewer ZIP uncompressed size mismatch $name"};if($entry.FullName.EndsWith('/')){if($entry.Length-ne 0-or $index[$key].crc-ne '00000000'){throw "Reviewer directory CRC invalid $name"};continue};$s=$entry.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$content=$m.ToArray()}finally{$m.Dispose();$s.Dispose()};if((RCRC $content)-ne $index[$key].crc){throw "Reviewer CRC mismatch $name"};if($content.Length-ne [long]$index[$key].size){throw "Reviewer inflated length mismatch $name"};$map[$name]=$content;if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(RH $content);text=[Text.Encoding]::UTF8.GetString($content)})};if($name.EndsWith('.zip')){$nestedHash=RH $content;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$nestedHash;bytes=$content.Length});RInspect $content "$label!/$name" ($depth+1)|Out-Null}}}finally{$zip.Dispose();$mem.Dispose()}
  RManifest $label $map
  [pscustomobject]@{entries=$total;files=$map.Count}
}
function RCompare([string]$repo,$edge){
  $v=RApi "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  RCheck "Lineage $($edge.from) count" ([int]$v.ahead_by-eq [int]$edge.ahead_by-and [int]$v.behind_by-eq 0) "ahead=$($v.ahead_by) behind=$($v.behind_by)"
  RCheck "Lineage $($edge.from) merge base" ($v.merge_base_commit.sha-eq $edge.merge_base) $v.merge_base_commit.sha
  [pscustomobject]@{from=$edge.from;base=$edge.base;head=$edge.head;ahead_by=$v.ahead_by;behind_by=$v.behind_by;merge_base=$v.merge_base_commit.sha}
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
  $heads=if($stageName-eq 'E3.5'){$text.Contains($stage.tested_head)-and $text.Contains($stage.acceptance_record_head)}else{$text.Contains($stage.accepted_head)}
  RCheck "$stageName independent report-head reconciliation" $heads "stage=$stageName"
  RCheck "$stageName independent compiler pin" ($text.Contains($pin)) $pin
  RCheck "$stageName independent ACCEPT evidence" ($text-match '"state"\s*:\s*"ACCEPT"|ACCEPT_E3_|"disposition"\s*:\s*"ACCEPT') $stageName
}
$e34=($script:json|Where-Object{$_.archive -match '^artifact:(16186484094|16192011328|16212461451)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
RCheck 'E3.4-D independent 192/192 audit checks' ($e34.Contains('192/192')) '192/192'
$e35=($script:json|Where-Object{$_.archive -match '^artifact:(16292233294|16292026930)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
foreach($term in @('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW','"pairs": 221','"mismatches": 0','"duplicates": 0','"missing": 0','"projection_outputs_rechecked": 81')){RCheck "E3.5-D independently confirmed $term" ($e35.Contains($term)) $term}
$edges=[Collections.Generic.List[object]]::new();foreach($edge in $matrix.engine_ancestry){$edges.Add((RCompare $Repository $edge))}
$cp=$matrix.compiler_pins.ancestry;$compiler=RCompare 'Sharnou/Sharnou-Compiler' $cp
$inv=$matrix.invocation_ledger;$p=0;$i=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4')){$p+=[int]$inv[$k].primary;$i+=[int]$inv[$k].independent};$p+=[int]$inv.E3_5.B_primary;$i+=[int]$inv.E3_5.C_independent
RCheck 'Independent primary count equals 547' ($p-eq 547-and $inv.aggregate.primary-eq 547) "$p"
RCheck 'Independent reviewer count equals 547' ($i-eq 547-and $inv.aggregate.independent-eq 547) "$i"
RCheck 'Independent reconstructed total equals 1,094' ($p+$i-eq 1094-and $inv.aggregate.total-eq 1094) "$($p+$i)"
RCheck '13 smoke calls remain separately itemized; new calls remain zero' ($inv.E3_5_A_smoke.total-eq 13-and $inv.E3_5_A_smoke.separate_from_1094-eq $true-and $inv.E3_aggregate_new_native_calls-eq 0) '13 separate; 0 aggregate calls'
RCheck 'At least one original nested closed manifest was independently reopened' ($script:manifests.Count-gt 0) "manifests=$($script:manifests.Count)"

$reviewPackage=Join-Path $out 'review-package';New-Item -ItemType Directory -Path $reviewPackage -Force|Out-Null
Copy-Item -LiteralPath $sourceRoot -Destination (Join-Path $reviewPackage 'source-artifacts') -Recurse
Copy-Item -LiteralPath $primaryDownload -Destination (Join-Path $reviewPackage 'primary-workflow-artifact.zip')
$reviewReport=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-independent-review/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='INDEPENDENT_REVIEW_PASS_PENDING_FINAL_JOB_RECONCILIATION';exact_aggregate_head=$env:GITHUB_SHA;primary_artifact_id=$PrimaryArtifactId;primary_download_sha256=$primaryOuterHash;primary_outer_zip_entries=$outerInfo.entries;candidate_package_sha256=(RH $candidateBytes);candidate_manifest=$candidateManifest;independent_review_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;primary_invocations=$p;independent_invocations=$i;total_invocations=($p+$i);E3_5_A_smoke_calls_separate=13;new_native_calls=0;manifest_count=$script:manifests.Count}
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
-or $parts[1]-notmatch '^(0|[1-9][0-9]*)$rows.Add([pscustomobject]@{path=$parts[2];sha256=$parts[0];bytes=[long]$parts[1]})}}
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
    # Independently require exact file-set equality. Exclude only the current manifest;
    # all sibling and nested manifest files remain covered by this manifest's payload rows.
    $payloads=@($map.Keys|Where-Object{
      $inside=if($prefix){$_.StartsWith($prefix+'/',[StringComparison]::OrdinalIgnoreCase)}else{$true}
      $inside -and $_ -ine $manifest
    })
    $actualRelative=@{}
    foreach($payloadPath in $payloads){
      $relativePath=if($prefix){$payloadPath.Substring($prefix.Length+1)}else{$payloadPath}
      $actualKey=$relativePath.ToLowerInvariant()
      if($actualRelative.ContainsKey($actualKey)){throw "Reviewer duplicate/case-colliding manifest payload $label::$relativePath"}
      $actualRelative[$actualKey]=$true
    }
    if($actualRelative.Count-ne $included.Count){throw "Reviewer manifest file-set count mismatch $label::$manifest expected=$($included.Count) actual=$($actualRelative.Count)"}
    foreach($actualKey in $actualRelative.Keys){if(-not $included.ContainsKey($actualKey)){throw "Reviewer unmanifested payload $label::$actualKey"}}
    foreach($listedKey in $included.Keys){if(-not $actualRelative.ContainsKey($listedKey)){throw "Reviewer manifest-listed payload absent from closed set $label::$listedKey"}}
    $script:manifests.Add([pscustomobject]@{archive=$label;manifest=$manifest;rows=$rows.Count;closed=$true;sha256=(RH $raw)})
  }
}
function RInspect([byte[]]$data,[string]$label,[int]$depth=0){
  if($depth-gt 5){throw "Reviewer ZIP nesting limit $label"}
  $scan=[Math]::Max(0,$data.Length-65557);$end=-1;for($i=$data.Length-22;$i-ge $scan;$i--){if((RU32 $data $i)-eq 0x06054b50){$end=$i;break}}
  if($end-lt 0-or (RU16 $data ($end+4))-ne 0-or (RU16 $data ($end+6))-ne 0){throw "Reviewer invalid/split ZIP $label"}
  $total=RU16 $data ($end+10);$cdSize=RU32 $data ($end+12);$pos=[int](RU32 $data ($end+16));if($total-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw 'Reviewer ZIP64 excluded'}
  $index=@{}
  for($j=0;$j-lt $total;$j++){if((RU32 $data $pos)-ne 0x02014b50){throw "Reviewer malformed central directory $label"};$flags=RU16 $data ($pos+8);$method=RU16 $data ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Reviewer encrypted/unsupported member $label"};$crc=RU32 $data ($pos+16);$size=RU32 $data ($pos+24);$nl=RU16 $data ($pos+28);$el=RU16 $data ($pos+30);$cl=RU16 $data ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($data,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=RPath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($index.ContainsKey($key)){throw "Reviewer duplicate ZIP member $name"};$index[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[long]$size};$pos+=46+$nl+$el+$cl}
  if([long]$pos-ne ([long](RU32 $data ($end+16))+[long]$cdSize)){throw "Reviewer central-directory bounds mismatch $label"}
  $mem=[IO.MemoryStream]::new($data);$zip=[IO.Compression.ZipArchive]::new($mem,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try{if($zip.Entries.Count-ne $index.Count){throw "Reviewer ZIP member count mismatch $label"};foreach($entry in $zip.Entries){$name=RPath $entry.FullName;$key=$name.TrimEnd('/').ToLowerInvariant();if(-not $index.ContainsKey($key)){throw "Reviewer unindexed path $name"};if([long]$entry.Length-ne $index[$key].size){throw "Reviewer ZIP uncompressed size mismatch $name"};if($entry.FullName.EndsWith('/')){if($entry.Length-ne 0-or $index[$key].crc-ne '00000000'){throw "Reviewer directory CRC invalid $name"};continue};$s=$entry.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$content=$m.ToArray()}finally{$m.Dispose();$s.Dispose()};if((RCRC $content)-ne $index[$key].crc){throw "Reviewer CRC mismatch $name"};if($content.Length-ne [long]$index[$key].size){throw "Reviewer inflated length mismatch $name"};$map[$name]=$content;if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(RH $content);text=[Text.Encoding]::UTF8.GetString($content)})};if($name.EndsWith('.zip')){$nestedHash=RH $content;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$nestedHash;bytes=$content.Length});RInspect $content "$label!/$name" ($depth+1)|Out-Null}}}finally{$zip.Dispose();$mem.Dispose()}
  RManifest $label $map
  [pscustomobject]@{entries=$total;files=$map.Count}
}
function RCompare([string]$repo,$edge){
  $v=RApi "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  RCheck "Lineage $($edge.from) count" ([int]$v.ahead_by-eq [int]$edge.ahead_by-and [int]$v.behind_by-eq 0) "ahead=$($v.ahead_by) behind=$($v.behind_by)"
  RCheck "Lineage $($edge.from) merge base" ($v.merge_base_commit.sha-eq $edge.merge_base) $v.merge_base_commit.sha
  [pscustomobject]@{from=$edge.from;base=$edge.base;head=$edge.head;ahead_by=$v.ahead_by;behind_by=$v.behind_by;merge_base=$v.merge_base_commit.sha}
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
  $heads=if($stageName-eq 'E3.5'){$text.Contains($stage.tested_head)-and $text.Contains($stage.acceptance_record_head)}else{$text.Contains($stage.accepted_head)}
  RCheck "$stageName independent report-head reconciliation" $heads "stage=$stageName"
  RCheck "$stageName independent compiler pin" ($text.Contains($pin)) $pin
  RCheck "$stageName independent ACCEPT evidence" ($text-match '"state"\s*:\s*"ACCEPT"|ACCEPT_E3_|"disposition"\s*:\s*"ACCEPT') $stageName
}
$e34=($script:json|Where-Object{$_.archive -match '^artifact:(16186484094|16192011328|16212461451)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
RCheck 'E3.4-D independent 192/192 audit checks' ($e34.Contains('192/192')) '192/192'
$e35=($script:json|Where-Object{$_.archive -match '^artifact:(16292233294|16292026930)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
foreach($term in @('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW','"pairs": 221','"mismatches": 0','"duplicates": 0','"missing": 0','"projection_outputs_rechecked": 81')){RCheck "E3.5-D independently confirmed $term" ($e35.Contains($term)) $term}
$edges=[Collections.Generic.List[object]]::new();foreach($edge in $matrix.engine_ancestry){$edges.Add((RCompare $Repository $edge))}
$cp=$matrix.compiler_pins.ancestry;$compiler=RCompare 'Sharnou/Sharnou-Compiler' $cp
$inv=$matrix.invocation_ledger;$p=0;$i=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4')){$p+=[int]$inv[$k].primary;$i+=[int]$inv[$k].independent};$p+=[int]$inv.E3_5.B_primary;$i+=[int]$inv.E3_5.C_independent
RCheck 'Independent primary count equals 547' ($p-eq 547-and $inv.aggregate.primary-eq 547) "$p"
RCheck 'Independent reviewer count equals 547' ($i-eq 547-and $inv.aggregate.independent-eq 547) "$i"
RCheck 'Independent reconstructed total equals 1,094' ($p+$i-eq 1094-and $inv.aggregate.total-eq 1094) "$($p+$i)"
RCheck '13 smoke calls remain separately itemized; new calls remain zero' ($inv.E3_5_A_smoke.total-eq 13-and $inv.E3_5_A_smoke.separate_from_1094-eq $true-and $inv.E3_aggregate_new_native_calls-eq 0) '13 separate; 0 aggregate calls'
RCheck 'At least one original nested closed manifest was independently reopened' ($script:manifests.Count-gt 0) "manifests=$($script:manifests.Count)"

$reviewPackage=Join-Path $out 'review-package';New-Item -ItemType Directory -Path $reviewPackage -Force|Out-Null
Copy-Item -LiteralPath $sourceRoot -Destination (Join-Path $reviewPackage 'source-artifacts') -Recurse
Copy-Item -LiteralPath $primaryDownload -Destination (Join-Path $reviewPackage 'primary-workflow-artifact.zip')
$reviewReport=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-independent-review/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='INDEPENDENT_REVIEW_PASS_PENDING_FINAL_JOB_RECONCILIATION';exact_aggregate_head=$env:GITHUB_SHA;primary_artifact_id=$PrimaryArtifactId;primary_download_sha256=$primaryOuterHash;primary_outer_zip_entries=$outerInfo.entries;candidate_package_sha256=(RH $candidateBytes);candidate_manifest=$candidateManifest;independent_review_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;primary_invocations=$p;independent_invocations=$i;total_invocations=($p+$i);E3_5_A_smoke_calls_separate=13;new_native_calls=0;manifest_count=$script:manifests.Count}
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

    })
    if($payloads.Count-ne $rows.Count){throw "Reviewer manifest is not a closed file set: $label"}
    foreach($p in $payloads){$relative=if($prefix){$p.Substring($prefix.Length+1)}else{$p};if(-not $included.ContainsKey($relative.ToLowerInvariant())){throw "Reviewer found unmanifested path $label::$p"}}
    $script:manifests.Add([pscustomobject]@{archive=$label;manifest=$manifest;rows=$rows.Count;closed=$true;sha256=(RH $raw)})
  }
}
function RInspect([byte[]]$data,[string]$label,[int]$depth=0){
  if($depth-gt 5){throw "Reviewer ZIP nesting limit $label"}
  $scan=[Math]::Max(0,$data.Length-65557);$end=-1;for($i=$data.Length-22;$i-ge $scan;$i--){if((RU32 $data $i)-eq 0x06054b50){$end=$i;break}}
  if($end-lt 0-or (RU16 $data ($end+4))-ne 0-or (RU16 $data ($end+6))-ne 0){throw "Reviewer invalid/split ZIP $label"}
  $total=RU16 $data ($end+10);$cdSize=RU32 $data ($end+12);$pos=[int](RU32 $data ($end+16));if($total-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw 'Reviewer ZIP64 excluded'}
  $index=@{}
  for($j=0;$j-lt $total;$j++){if((RU32 $data $pos)-ne 0x02014b50){throw "Reviewer malformed central directory $label"};$flags=RU16 $data ($pos+8);$method=RU16 $data ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Reviewer encrypted/unsupported member $label"};$crc=RU32 $data ($pos+16);$size=RU32 $data ($pos+24);$nl=RU16 $data ($pos+28);$el=RU16 $data ($pos+30);$cl=RU16 $data ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($data,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=RPath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($index.ContainsKey($key)){throw "Reviewer duplicate ZIP member $name"};$index[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[long]$size};$pos+=46+$nl+$el+$cl}
  if([long]$pos-ne ([long](RU32 $data ($end+16))+[long]$cdSize)){throw "Reviewer central-directory bounds mismatch $label"}
  $mem=[IO.MemoryStream]::new($data);$zip=[IO.Compression.ZipArchive]::new($mem,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try{if($zip.Entries.Count-ne $index.Count){throw "Reviewer ZIP member count mismatch $label"};foreach($entry in $zip.Entries){$name=RPath $entry.FullName;$key=$name.TrimEnd('/').ToLowerInvariant();if(-not $index.ContainsKey($key)){throw "Reviewer unindexed path $name"};if([long]$entry.Length-ne $index[$key].size){throw "Reviewer ZIP uncompressed size mismatch $name"};if($entry.FullName.EndsWith('/')){if($entry.Length-ne 0-or $index[$key].crc-ne '00000000'){throw "Reviewer directory CRC invalid $name"};continue};$s=$entry.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$content=$m.ToArray()}finally{$m.Dispose();$s.Dispose()};if((RCRC $content)-ne $index[$key].crc){throw "Reviewer CRC mismatch $name"};if($content.Length-ne [long]$index[$key].size){throw "Reviewer inflated length mismatch $name"};$map[$name]=$content;if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(RH $content);text=[Text.Encoding]::UTF8.GetString($content)})};if($name.EndsWith('.zip')){$nestedHash=RH $content;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$nestedHash;bytes=$content.Length});RInspect $content "$label!/$name" ($depth+1)|Out-Null}}}finally{$zip.Dispose();$mem.Dispose()}
  RManifest $label $map
  [pscustomobject]@{entries=$total;files=$map.Count}
}
function RCompare([string]$repo,$edge){
  $v=RApi "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  RCheck "Lineage $($edge.from) count" ([int]$v.ahead_by-eq [int]$edge.ahead_by-and [int]$v.behind_by-eq 0) "ahead=$($v.ahead_by) behind=$($v.behind_by)"
  RCheck "Lineage $($edge.from) merge base" ($v.merge_base_commit.sha-eq $edge.merge_base) $v.merge_base_commit.sha
  [pscustomobject]@{from=$edge.from;base=$edge.base;head=$edge.head;ahead_by=$v.ahead_by;behind_by=$v.behind_by;merge_base=$v.merge_base_commit.sha}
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
  $heads=if($stageName-eq 'E3.5'){$text.Contains($stage.tested_head)-and $text.Contains($stage.acceptance_record_head)}else{$text.Contains($stage.accepted_head)}
  RCheck "$stageName independent report-head reconciliation" $heads "stage=$stageName"
  RCheck "$stageName independent compiler pin" ($text.Contains($pin)) $pin
  RCheck "$stageName independent ACCEPT evidence" ($text-match '"state"\s*:\s*"ACCEPT"|ACCEPT_E3_|"disposition"\s*:\s*"ACCEPT') $stageName
}
$e34=($script:json|Where-Object{$_.archive -match '^artifact:(16186484094|16192011328|16212461451)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
RCheck 'E3.4-D independent 192/192 audit checks' ($e34.Contains('192/192')) '192/192'
$e35=($script:json|Where-Object{$_.archive -match '^artifact:(16292233294|16292026930)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
foreach($term in @('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW','"pairs": 221','"mismatches": 0','"duplicates": 0','"missing": 0','"projection_outputs_rechecked": 81')){RCheck "E3.5-D independently confirmed $term" ($e35.Contains($term)) $term}
$edges=[Collections.Generic.List[object]]::new();foreach($edge in $matrix.engine_ancestry){$edges.Add((RCompare $Repository $edge))}
$cp=$matrix.compiler_pins.ancestry;$compiler=RCompare 'Sharnou/Sharnou-Compiler' $cp
$inv=$matrix.invocation_ledger;$p=0;$i=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4')){$p+=[int]$inv[$k].primary;$i+=[int]$inv[$k].independent};$p+=[int]$inv.E3_5.B_primary;$i+=[int]$inv.E3_5.C_independent
RCheck 'Independent primary count equals 547' ($p-eq 547-and $inv.aggregate.primary-eq 547) "$p"
RCheck 'Independent reviewer count equals 547' ($i-eq 547-and $inv.aggregate.independent-eq 547) "$i"
RCheck 'Independent reconstructed total equals 1,094' ($p+$i-eq 1094-and $inv.aggregate.total-eq 1094) "$($p+$i)"
RCheck '13 smoke calls remain separately itemized; new calls remain zero' ($inv.E3_5_A_smoke.total-eq 13-and $inv.E3_5_A_smoke.separate_from_1094-eq $true-and $inv.E3_aggregate_new_native_calls-eq 0) '13 separate; 0 aggregate calls'
RCheck 'At least one original nested closed manifest was independently reopened' ($script:manifests.Count-gt 0) "manifests=$($script:manifests.Count)"

$reviewPackage=Join-Path $out 'review-package';New-Item -ItemType Directory -Path $reviewPackage -Force|Out-Null
Copy-Item -LiteralPath $sourceRoot -Destination (Join-Path $reviewPackage 'source-artifacts') -Recurse
Copy-Item -LiteralPath $primaryDownload -Destination (Join-Path $reviewPackage 'primary-workflow-artifact.zip')
$reviewReport=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-independent-review/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='INDEPENDENT_REVIEW_PASS_PENDING_FINAL_JOB_RECONCILIATION';exact_aggregate_head=$env:GITHUB_SHA;primary_artifact_id=$PrimaryArtifactId;primary_download_sha256=$primaryOuterHash;primary_outer_zip_entries=$outerInfo.entries;candidate_package_sha256=(RH $candidateBytes);candidate_manifest=$candidateManifest;independent_review_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;primary_invocations=$p;independent_invocations=$i;total_invocations=($p+$i);E3_5_A_smoke_calls_separate=13;new_native_calls=0;manifest_count=$script:manifests.Count}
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
-or [string]::IsNullOrWhiteSpace($parts[2])){throw "Reviewer malformed manifest $manifest"};$rows.Add([pscustomobject]@{path=$parts[2];sha256=$parts[0];bytes=[long]$parts[1]})}}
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
    # Independently require exact file-set equality. Exclude only the current manifest;
    # all sibling and nested manifest files remain covered by this manifest's payload rows.
    $payloads=@($map.Keys|Where-Object{
      $inside=if($prefix){$_.StartsWith($prefix+'/',[StringComparison]::OrdinalIgnoreCase)}else{$true}
      $inside -and $_ -ine $manifest
    })
    $actualRelative=@{}
    foreach($payloadPath in $payloads){
      $relativePath=if($prefix){$payloadPath.Substring($prefix.Length+1)}else{$payloadPath}
      $actualKey=$relativePath.ToLowerInvariant()
      if($actualRelative.ContainsKey($actualKey)){throw "Reviewer duplicate/case-colliding manifest payload $label::$relativePath"}
      $actualRelative[$actualKey]=$true
    }
    if($actualRelative.Count-ne $included.Count){throw "Reviewer manifest file-set count mismatch $label::$manifest expected=$($included.Count) actual=$($actualRelative.Count)"}
    foreach($actualKey in $actualRelative.Keys){if(-not $included.ContainsKey($actualKey)){throw "Reviewer unmanifested payload $label::$actualKey"}}
    foreach($listedKey in $included.Keys){if(-not $actualRelative.ContainsKey($listedKey)){throw "Reviewer manifest-listed payload absent from closed set $label::$listedKey"}}
    $script:manifests.Add([pscustomobject]@{archive=$label;manifest=$manifest;rows=$rows.Count;closed=$true;sha256=(RH $raw)})
  }
}
function RInspect([byte[]]$data,[string]$label,[int]$depth=0){
  if($depth-gt 5){throw "Reviewer ZIP nesting limit $label"}
  $scan=[Math]::Max(0,$data.Length-65557);$end=-1;for($i=$data.Length-22;$i-ge $scan;$i--){if((RU32 $data $i)-eq 0x06054b50){$end=$i;break}}
  if($end-lt 0-or (RU16 $data ($end+4))-ne 0-or (RU16 $data ($end+6))-ne 0){throw "Reviewer invalid/split ZIP $label"}
  $total=RU16 $data ($end+10);$cdSize=RU32 $data ($end+12);$pos=[int](RU32 $data ($end+16));if($total-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw 'Reviewer ZIP64 excluded'}
  $index=@{}
  for($j=0;$j-lt $total;$j++){if((RU32 $data $pos)-ne 0x02014b50){throw "Reviewer malformed central directory $label"};$flags=RU16 $data ($pos+8);$method=RU16 $data ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Reviewer encrypted/unsupported member $label"};$crc=RU32 $data ($pos+16);$size=RU32 $data ($pos+24);$nl=RU16 $data ($pos+28);$el=RU16 $data ($pos+30);$cl=RU16 $data ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($data,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=RPath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($index.ContainsKey($key)){throw "Reviewer duplicate ZIP member $name"};$index[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[long]$size};$pos+=46+$nl+$el+$cl}
  if([long]$pos-ne ([long](RU32 $data ($end+16))+[long]$cdSize)){throw "Reviewer central-directory bounds mismatch $label"}
  $mem=[IO.MemoryStream]::new($data);$zip=[IO.Compression.ZipArchive]::new($mem,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try{if($zip.Entries.Count-ne $index.Count){throw "Reviewer ZIP member count mismatch $label"};foreach($entry in $zip.Entries){$name=RPath $entry.FullName;$key=$name.TrimEnd('/').ToLowerInvariant();if(-not $index.ContainsKey($key)){throw "Reviewer unindexed path $name"};if([long]$entry.Length-ne $index[$key].size){throw "Reviewer ZIP uncompressed size mismatch $name"};if($entry.FullName.EndsWith('/')){if($entry.Length-ne 0-or $index[$key].crc-ne '00000000'){throw "Reviewer directory CRC invalid $name"};continue};$s=$entry.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$content=$m.ToArray()}finally{$m.Dispose();$s.Dispose()};if((RCRC $content)-ne $index[$key].crc){throw "Reviewer CRC mismatch $name"};if($content.Length-ne [long]$index[$key].size){throw "Reviewer inflated length mismatch $name"};$map[$name]=$content;if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(RH $content);text=[Text.Encoding]::UTF8.GetString($content)})};if($name.EndsWith('.zip')){$nestedHash=RH $content;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$nestedHash;bytes=$content.Length});RInspect $content "$label!/$name" ($depth+1)|Out-Null}}}finally{$zip.Dispose();$mem.Dispose()}
  RManifest $label $map
  [pscustomobject]@{entries=$total;files=$map.Count}
}
function RCompare([string]$repo,$edge){
  $v=RApi "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  RCheck "Lineage $($edge.from) count" ([int]$v.ahead_by-eq [int]$edge.ahead_by-and [int]$v.behind_by-eq 0) "ahead=$($v.ahead_by) behind=$($v.behind_by)"
  RCheck "Lineage $($edge.from) merge base" ($v.merge_base_commit.sha-eq $edge.merge_base) $v.merge_base_commit.sha
  [pscustomobject]@{from=$edge.from;base=$edge.base;head=$edge.head;ahead_by=$v.ahead_by;behind_by=$v.behind_by;merge_base=$v.merge_base_commit.sha}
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
  $heads=if($stageName-eq 'E3.5'){$text.Contains($stage.tested_head)-and $text.Contains($stage.acceptance_record_head)}else{$text.Contains($stage.accepted_head)}
  RCheck "$stageName independent report-head reconciliation" $heads "stage=$stageName"
  RCheck "$stageName independent compiler pin" ($text.Contains($pin)) $pin
  RCheck "$stageName independent ACCEPT evidence" ($text-match '"state"\s*:\s*"ACCEPT"|ACCEPT_E3_|"disposition"\s*:\s*"ACCEPT') $stageName
}
$e34=($script:json|Where-Object{$_.archive -match '^artifact:(16186484094|16192011328|16212461451)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
RCheck 'E3.4-D independent 192/192 audit checks' ($e34.Contains('192/192')) '192/192'
$e35=($script:json|Where-Object{$_.archive -match '^artifact:(16292233294|16292026930)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
foreach($term in @('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW','"pairs": 221','"mismatches": 0','"duplicates": 0','"missing": 0','"projection_outputs_rechecked": 81')){RCheck "E3.5-D independently confirmed $term" ($e35.Contains($term)) $term}
$edges=[Collections.Generic.List[object]]::new();foreach($edge in $matrix.engine_ancestry){$edges.Add((RCompare $Repository $edge))}
$cp=$matrix.compiler_pins.ancestry;$compiler=RCompare 'Sharnou/Sharnou-Compiler' $cp
$inv=$matrix.invocation_ledger;$p=0;$i=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4')){$p+=[int]$inv[$k].primary;$i+=[int]$inv[$k].independent};$p+=[int]$inv.E3_5.B_primary;$i+=[int]$inv.E3_5.C_independent
RCheck 'Independent primary count equals 547' ($p-eq 547-and $inv.aggregate.primary-eq 547) "$p"
RCheck 'Independent reviewer count equals 547' ($i-eq 547-and $inv.aggregate.independent-eq 547) "$i"
RCheck 'Independent reconstructed total equals 1,094' ($p+$i-eq 1094-and $inv.aggregate.total-eq 1094) "$($p+$i)"
RCheck '13 smoke calls remain separately itemized; new calls remain zero' ($inv.E3_5_A_smoke.total-eq 13-and $inv.E3_5_A_smoke.separate_from_1094-eq $true-and $inv.E3_aggregate_new_native_calls-eq 0) '13 separate; 0 aggregate calls'
RCheck 'At least one original nested closed manifest was independently reopened' ($script:manifests.Count-gt 0) "manifests=$($script:manifests.Count)"

$reviewPackage=Join-Path $out 'review-package';New-Item -ItemType Directory -Path $reviewPackage -Force|Out-Null
Copy-Item -LiteralPath $sourceRoot -Destination (Join-Path $reviewPackage 'source-artifacts') -Recurse
Copy-Item -LiteralPath $primaryDownload -Destination (Join-Path $reviewPackage 'primary-workflow-artifact.zip')
$reviewReport=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-independent-review/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='INDEPENDENT_REVIEW_PASS_PENDING_FINAL_JOB_RECONCILIATION';exact_aggregate_head=$env:GITHUB_SHA;primary_artifact_id=$PrimaryArtifactId;primary_download_sha256=$primaryOuterHash;primary_outer_zip_entries=$outerInfo.entries;candidate_package_sha256=(RH $candidateBytes);candidate_manifest=$candidateManifest;independent_review_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;primary_invocations=$p;independent_invocations=$i;total_invocations=($p+$i);E3_5_A_smoke_calls_separate=13;new_native_calls=0;manifest_count=$script:manifests.Count}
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

    })
    if($payloads.Count-ne $rows.Count){throw "Reviewer manifest is not a closed file set: $label"}
    foreach($p in $payloads){$relative=if($prefix){$p.Substring($prefix.Length+1)}else{$p};if(-not $included.ContainsKey($relative.ToLowerInvariant())){throw "Reviewer found unmanifested path $label::$p"}}
    $script:manifests.Add([pscustomobject]@{archive=$label;manifest=$manifest;rows=$rows.Count;closed=$true;sha256=(RH $raw)})
  }
}
function RInspect([byte[]]$data,[string]$label,[int]$depth=0){
  if($depth-gt 5){throw "Reviewer ZIP nesting limit $label"}
  $scan=[Math]::Max(0,$data.Length-65557);$end=-1;for($i=$data.Length-22;$i-ge $scan;$i--){if((RU32 $data $i)-eq 0x06054b50){$end=$i;break}}
  if($end-lt 0-or (RU16 $data ($end+4))-ne 0-or (RU16 $data ($end+6))-ne 0){throw "Reviewer invalid/split ZIP $label"}
  $total=RU16 $data ($end+10);$cdSize=RU32 $data ($end+12);$pos=[int](RU32 $data ($end+16));if($total-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw 'Reviewer ZIP64 excluded'}
  $index=@{}
  for($j=0;$j-lt $total;$j++){if((RU32 $data $pos)-ne 0x02014b50){throw "Reviewer malformed central directory $label"};$flags=RU16 $data ($pos+8);$method=RU16 $data ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Reviewer encrypted/unsupported member $label"};$crc=RU32 $data ($pos+16);$size=RU32 $data ($pos+24);$nl=RU16 $data ($pos+28);$el=RU16 $data ($pos+30);$cl=RU16 $data ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($data,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=RPath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($index.ContainsKey($key)){throw "Reviewer duplicate ZIP member $name"};$index[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[long]$size};$pos+=46+$nl+$el+$cl}
  if([long]$pos-ne ([long](RU32 $data ($end+16))+[long]$cdSize)){throw "Reviewer central-directory bounds mismatch $label"}
  $mem=[IO.MemoryStream]::new($data);$zip=[IO.Compression.ZipArchive]::new($mem,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try{if($zip.Entries.Count-ne $index.Count){throw "Reviewer ZIP member count mismatch $label"};foreach($entry in $zip.Entries){$name=RPath $entry.FullName;$key=$name.TrimEnd('/').ToLowerInvariant();if(-not $index.ContainsKey($key)){throw "Reviewer unindexed path $name"};if([long]$entry.Length-ne $index[$key].size){throw "Reviewer ZIP uncompressed size mismatch $name"};if($entry.FullName.EndsWith('/')){if($entry.Length-ne 0-or $index[$key].crc-ne '00000000'){throw "Reviewer directory CRC invalid $name"};continue};$s=$entry.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$content=$m.ToArray()}finally{$m.Dispose();$s.Dispose()};if((RCRC $content)-ne $index[$key].crc){throw "Reviewer CRC mismatch $name"};if($content.Length-ne [long]$index[$key].size){throw "Reviewer inflated length mismatch $name"};$map[$name]=$content;if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(RH $content);text=[Text.Encoding]::UTF8.GetString($content)})};if($name.EndsWith('.zip')){$nestedHash=RH $content;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$nestedHash;bytes=$content.Length});RInspect $content "$label!/$name" ($depth+1)|Out-Null}}}finally{$zip.Dispose();$mem.Dispose()}
  RManifest $label $map
  [pscustomobject]@{entries=$total;files=$map.Count}
}
function RCompare([string]$repo,$edge){
  $v=RApi "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  RCheck "Lineage $($edge.from) count" ([int]$v.ahead_by-eq [int]$edge.ahead_by-and [int]$v.behind_by-eq 0) "ahead=$($v.ahead_by) behind=$($v.behind_by)"
  RCheck "Lineage $($edge.from) merge base" ($v.merge_base_commit.sha-eq $edge.merge_base) $v.merge_base_commit.sha
  [pscustomobject]@{from=$edge.from;base=$edge.base;head=$edge.head;ahead_by=$v.ahead_by;behind_by=$v.behind_by;merge_base=$v.merge_base_commit.sha}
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
  $heads=if($stageName-eq 'E3.5'){$text.Contains($stage.tested_head)-and $text.Contains($stage.acceptance_record_head)}else{$text.Contains($stage.accepted_head)}
  RCheck "$stageName independent report-head reconciliation" $heads "stage=$stageName"
  RCheck "$stageName independent compiler pin" ($text.Contains($pin)) $pin
  RCheck "$stageName independent ACCEPT evidence" ($text-match '"state"\s*:\s*"ACCEPT"|ACCEPT_E3_|"disposition"\s*:\s*"ACCEPT') $stageName
}
$e34=($script:json|Where-Object{$_.archive -match '^artifact:(16186484094|16192011328|16212461451)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
RCheck 'E3.4-D independent 192/192 audit checks' ($e34.Contains('192/192')) '192/192'
$e35=($script:json|Where-Object{$_.archive -match '^artifact:(16292233294|16292026930)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
foreach($term in @('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW','"pairs": 221','"mismatches": 0','"duplicates": 0','"missing": 0','"projection_outputs_rechecked": 81')){RCheck "E3.5-D independently confirmed $term" ($e35.Contains($term)) $term}
$edges=[Collections.Generic.List[object]]::new();foreach($edge in $matrix.engine_ancestry){$edges.Add((RCompare $Repository $edge))}
$cp=$matrix.compiler_pins.ancestry;$compiler=RCompare 'Sharnou/Sharnou-Compiler' $cp
$inv=$matrix.invocation_ledger;$p=0;$i=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4')){$p+=[int]$inv[$k].primary;$i+=[int]$inv[$k].independent};$p+=[int]$inv.E3_5.B_primary;$i+=[int]$inv.E3_5.C_independent
RCheck 'Independent primary count equals 547' ($p-eq 547-and $inv.aggregate.primary-eq 547) "$p"
RCheck 'Independent reviewer count equals 547' ($i-eq 547-and $inv.aggregate.independent-eq 547) "$i"
RCheck 'Independent reconstructed total equals 1,094' ($p+$i-eq 1094-and $inv.aggregate.total-eq 1094) "$($p+$i)"
RCheck '13 smoke calls remain separately itemized; new calls remain zero' ($inv.E3_5_A_smoke.total-eq 13-and $inv.E3_5_A_smoke.separate_from_1094-eq $true-and $inv.E3_aggregate_new_native_calls-eq 0) '13 separate; 0 aggregate calls'
RCheck 'At least one original nested closed manifest was independently reopened' ($script:manifests.Count-gt 0) "manifests=$($script:manifests.Count)"

$reviewPackage=Join-Path $out 'review-package';New-Item -ItemType Directory -Path $reviewPackage -Force|Out-Null
Copy-Item -LiteralPath $sourceRoot -Destination (Join-Path $reviewPackage 'source-artifacts') -Recurse
Copy-Item -LiteralPath $primaryDownload -Destination (Join-Path $reviewPackage 'primary-workflow-artifact.zip')
$reviewReport=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-independent-review/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='INDEPENDENT_REVIEW_PASS_PENDING_FINAL_JOB_RECONCILIATION';exact_aggregate_head=$env:GITHUB_SHA;primary_artifact_id=$PrimaryArtifactId;primary_download_sha256=$primaryOuterHash;primary_outer_zip_entries=$outerInfo.entries;candidate_package_sha256=(RH $candidateBytes);candidate_manifest=$candidateManifest;independent_review_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;primary_invocations=$p;independent_invocations=$i;total_invocations=($p+$i);E3_5_A_smoke_calls_separate=13;new_native_calls=0;manifest_count=$script:manifests.Count}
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
-or [long]$row.bytes-lt 0){throw "Reviewer malformed manifest digest/size $manifest"}
      $p=RPath ([string]$row.path);$relative=$p
      if($prefix -and $p.StartsWith($prefix+'/',[StringComparison]::OrdinalIgnoreCase)){$relative=$p.Substring($prefix.Length+1)}
      $key=$relative.ToLowerInvariant();if($included.ContainsKey($key)-or $relative-eq (Split-Path -Leaf $manifest)){throw "Reviewer duplicate/self manifest path $p"};$included[$key]=$true
      $resolved=if($prefix -and -not $p.StartsWith($prefix+'/',[StringComparison]::OrdinalIgnoreCase)){$prefix+'/'+$p}else{$p}
      $matches=@($map.Keys|Where-Object{$_.ToLowerInvariant()-eq $resolved.ToLowerInvariant()});if($matches.Count-ne 1){throw "Reviewer manifest missing/ambiguous payload $label::$p"}
      $data=[byte[]]$map[$matches[0]];if((RH $data)-ne ([string]$row.sha256).ToLowerInvariant()-or $data.Length-ne [long]$row.bytes){throw "Reviewer manifest digest/size mismatch $p"}
    }
    # Independently require exact file-set equality. Exclude only the current manifest;
    # all sibling and nested manifest files remain covered by this manifest's payload rows.
    $payloads=@($map.Keys|Where-Object{
      $inside=if($prefix){$_.StartsWith($prefix+'/',[StringComparison]::OrdinalIgnoreCase)}else{$true}
      $inside -and $_ -ine $manifest
    })
    $actualRelative=@{}
    foreach($payloadPath in $payloads){
      $relativePath=if($prefix){$payloadPath.Substring($prefix.Length+1)}else{$payloadPath}
      $actualKey=$relativePath.ToLowerInvariant()
      if($actualRelative.ContainsKey($actualKey)){throw "Reviewer duplicate/case-colliding manifest payload $label::$relativePath"}
      $actualRelative[$actualKey]=$true
    }
    if($actualRelative.Count-ne $included.Count){throw "Reviewer manifest file-set count mismatch $label::$manifest expected=$($included.Count) actual=$($actualRelative.Count)"}
    foreach($actualKey in $actualRelative.Keys){if(-not $included.ContainsKey($actualKey)){throw "Reviewer unmanifested payload $label::$actualKey"}}
    foreach($listedKey in $included.Keys){if(-not $actualRelative.ContainsKey($listedKey)){throw "Reviewer manifest-listed payload absent from closed set $label::$listedKey"}}
    $script:manifests.Add([pscustomobject]@{archive=$label;manifest=$manifest;rows=$rows.Count;closed=$true;sha256=(RH $raw)})
  }
}
function RInspect([byte[]]$data,[string]$label,[int]$depth=0){
  if($depth-gt 5){throw "Reviewer ZIP nesting limit $label"}
  $scan=[Math]::Max(0,$data.Length-65557);$end=-1;for($i=$data.Length-22;$i-ge $scan;$i--){if((RU32 $data $i)-eq 0x06054b50){$end=$i;break}}
  if($end-lt 0-or (RU16 $data ($end+4))-ne 0-or (RU16 $data ($end+6))-ne 0){throw "Reviewer invalid/split ZIP $label"}
  $total=RU16 $data ($end+10);$cdSize=RU32 $data ($end+12);$pos=[int](RU32 $data ($end+16));if($total-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw 'Reviewer ZIP64 excluded'}
  $index=@{}
  for($j=0;$j-lt $total;$j++){if((RU32 $data $pos)-ne 0x02014b50){throw "Reviewer malformed central directory $label"};$flags=RU16 $data ($pos+8);$method=RU16 $data ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Reviewer encrypted/unsupported member $label"};$crc=RU32 $data ($pos+16);$size=RU32 $data ($pos+24);$nl=RU16 $data ($pos+28);$el=RU16 $data ($pos+30);$cl=RU16 $data ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($data,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=RPath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($index.ContainsKey($key)){throw "Reviewer duplicate ZIP member $name"};$index[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[long]$size};$pos+=46+$nl+$el+$cl}
  if([long]$pos-ne ([long](RU32 $data ($end+16))+[long]$cdSize)){throw "Reviewer central-directory bounds mismatch $label"}
  $mem=[IO.MemoryStream]::new($data);$zip=[IO.Compression.ZipArchive]::new($mem,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try{if($zip.Entries.Count-ne $index.Count){throw "Reviewer ZIP member count mismatch $label"};foreach($entry in $zip.Entries){$name=RPath $entry.FullName;$key=$name.TrimEnd('/').ToLowerInvariant();if(-not $index.ContainsKey($key)){throw "Reviewer unindexed path $name"};if([long]$entry.Length-ne $index[$key].size){throw "Reviewer ZIP uncompressed size mismatch $name"};if($entry.FullName.EndsWith('/')){if($entry.Length-ne 0-or $index[$key].crc-ne '00000000'){throw "Reviewer directory CRC invalid $name"};continue};$s=$entry.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$content=$m.ToArray()}finally{$m.Dispose();$s.Dispose()};if((RCRC $content)-ne $index[$key].crc){throw "Reviewer CRC mismatch $name"};if($content.Length-ne [long]$index[$key].size){throw "Reviewer inflated length mismatch $name"};$map[$name]=$content;if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(RH $content);text=[Text.Encoding]::UTF8.GetString($content)})};if($name.EndsWith('.zip')){$nestedHash=RH $content;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$nestedHash;bytes=$content.Length});RInspect $content "$label!/$name" ($depth+1)|Out-Null}}}finally{$zip.Dispose();$mem.Dispose()}
  RManifest $label $map
  [pscustomobject]@{entries=$total;files=$map.Count}
}
function RCompare([string]$repo,$edge){
  $v=RApi "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  RCheck "Lineage $($edge.from) count" ([int]$v.ahead_by-eq [int]$edge.ahead_by-and [int]$v.behind_by-eq 0) "ahead=$($v.ahead_by) behind=$($v.behind_by)"
  RCheck "Lineage $($edge.from) merge base" ($v.merge_base_commit.sha-eq $edge.merge_base) $v.merge_base_commit.sha
  [pscustomobject]@{from=$edge.from;base=$edge.base;head=$edge.head;ahead_by=$v.ahead_by;behind_by=$v.behind_by;merge_base=$v.merge_base_commit.sha}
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
  $heads=if($stageName-eq 'E3.5'){$text.Contains($stage.tested_head)-and $text.Contains($stage.acceptance_record_head)}else{$text.Contains($stage.accepted_head)}
  RCheck "$stageName independent report-head reconciliation" $heads "stage=$stageName"
  RCheck "$stageName independent compiler pin" ($text.Contains($pin)) $pin
  RCheck "$stageName independent ACCEPT evidence" ($text-match '"state"\s*:\s*"ACCEPT"|ACCEPT_E3_|"disposition"\s*:\s*"ACCEPT') $stageName
}
$e34=($script:json|Where-Object{$_.archive -match '^artifact:(16186484094|16192011328|16212461451)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
RCheck 'E3.4-D independent 192/192 audit checks' ($e34.Contains('192/192')) '192/192'
$e35=($script:json|Where-Object{$_.archive -match '^artifact:(16292233294|16292026930)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
foreach($term in @('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW','"pairs": 221','"mismatches": 0','"duplicates": 0','"missing": 0','"projection_outputs_rechecked": 81')){RCheck "E3.5-D independently confirmed $term" ($e35.Contains($term)) $term}
$edges=[Collections.Generic.List[object]]::new();foreach($edge in $matrix.engine_ancestry){$edges.Add((RCompare $Repository $edge))}
$cp=$matrix.compiler_pins.ancestry;$compiler=RCompare 'Sharnou/Sharnou-Compiler' $cp
$inv=$matrix.invocation_ledger;$p=0;$i=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4')){$p+=[int]$inv[$k].primary;$i+=[int]$inv[$k].independent};$p+=[int]$inv.E3_5.B_primary;$i+=[int]$inv.E3_5.C_independent
RCheck 'Independent primary count equals 547' ($p-eq 547-and $inv.aggregate.primary-eq 547) "$p"
RCheck 'Independent reviewer count equals 547' ($i-eq 547-and $inv.aggregate.independent-eq 547) "$i"
RCheck 'Independent reconstructed total equals 1,094' ($p+$i-eq 1094-and $inv.aggregate.total-eq 1094) "$($p+$i)"
RCheck '13 smoke calls remain separately itemized; new calls remain zero' ($inv.E3_5_A_smoke.total-eq 13-and $inv.E3_5_A_smoke.separate_from_1094-eq $true-and $inv.E3_aggregate_new_native_calls-eq 0) '13 separate; 0 aggregate calls'
RCheck 'At least one original nested closed manifest was independently reopened' ($script:manifests.Count-gt 0) "manifests=$($script:manifests.Count)"

$reviewPackage=Join-Path $out 'review-package';New-Item -ItemType Directory -Path $reviewPackage -Force|Out-Null
Copy-Item -LiteralPath $sourceRoot -Destination (Join-Path $reviewPackage 'source-artifacts') -Recurse
Copy-Item -LiteralPath $primaryDownload -Destination (Join-Path $reviewPackage 'primary-workflow-artifact.zip')
$reviewReport=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-independent-review/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='INDEPENDENT_REVIEW_PASS_PENDING_FINAL_JOB_RECONCILIATION';exact_aggregate_head=$env:GITHUB_SHA;primary_artifact_id=$PrimaryArtifactId;primary_download_sha256=$primaryOuterHash;primary_outer_zip_entries=$outerInfo.entries;candidate_package_sha256=(RH $candidateBytes);candidate_manifest=$candidateManifest;independent_review_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;primary_invocations=$p;independent_invocations=$i;total_invocations=($p+$i);E3_5_A_smoke_calls_separate=13;new_native_calls=0;manifest_count=$script:manifests.Count}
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

    })
    if($payloads.Count-ne $rows.Count){throw "Reviewer manifest is not a closed file set: $label"}
    foreach($p in $payloads){$relative=if($prefix){$p.Substring($prefix.Length+1)}else{$p};if(-not $included.ContainsKey($relative.ToLowerInvariant())){throw "Reviewer found unmanifested path $label::$p"}}
    $script:manifests.Add([pscustomobject]@{archive=$label;manifest=$manifest;rows=$rows.Count;closed=$true;sha256=(RH $raw)})
  }
}
function RInspect([byte[]]$data,[string]$label,[int]$depth=0){
  if($depth-gt 5){throw "Reviewer ZIP nesting limit $label"}
  $scan=[Math]::Max(0,$data.Length-65557);$end=-1;for($i=$data.Length-22;$i-ge $scan;$i--){if((RU32 $data $i)-eq 0x06054b50){$end=$i;break}}
  if($end-lt 0-or (RU16 $data ($end+4))-ne 0-or (RU16 $data ($end+6))-ne 0){throw "Reviewer invalid/split ZIP $label"}
  $total=RU16 $data ($end+10);$cdSize=RU32 $data ($end+12);$pos=[int](RU32 $data ($end+16));if($total-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw 'Reviewer ZIP64 excluded'}
  $index=@{}
  for($j=0;$j-lt $total;$j++){if((RU32 $data $pos)-ne 0x02014b50){throw "Reviewer malformed central directory $label"};$flags=RU16 $data ($pos+8);$method=RU16 $data ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Reviewer encrypted/unsupported member $label"};$crc=RU32 $data ($pos+16);$size=RU32 $data ($pos+24);$nl=RU16 $data ($pos+28);$el=RU16 $data ($pos+30);$cl=RU16 $data ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($data,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=RPath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($index.ContainsKey($key)){throw "Reviewer duplicate ZIP member $name"};$index[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[long]$size};$pos+=46+$nl+$el+$cl}
  if([long]$pos-ne ([long](RU32 $data ($end+16))+[long]$cdSize)){throw "Reviewer central-directory bounds mismatch $label"}
  $mem=[IO.MemoryStream]::new($data);$zip=[IO.Compression.ZipArchive]::new($mem,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try{if($zip.Entries.Count-ne $index.Count){throw "Reviewer ZIP member count mismatch $label"};foreach($entry in $zip.Entries){$name=RPath $entry.FullName;$key=$name.TrimEnd('/').ToLowerInvariant();if(-not $index.ContainsKey($key)){throw "Reviewer unindexed path $name"};if([long]$entry.Length-ne $index[$key].size){throw "Reviewer ZIP uncompressed size mismatch $name"};if($entry.FullName.EndsWith('/')){if($entry.Length-ne 0-or $index[$key].crc-ne '00000000'){throw "Reviewer directory CRC invalid $name"};continue};$s=$entry.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$content=$m.ToArray()}finally{$m.Dispose();$s.Dispose()};if((RCRC $content)-ne $index[$key].crc){throw "Reviewer CRC mismatch $name"};if($content.Length-ne [long]$index[$key].size){throw "Reviewer inflated length mismatch $name"};$map[$name]=$content;if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(RH $content);text=[Text.Encoding]::UTF8.GetString($content)})};if($name.EndsWith('.zip')){$nestedHash=RH $content;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$nestedHash;bytes=$content.Length});RInspect $content "$label!/$name" ($depth+1)|Out-Null}}}finally{$zip.Dispose();$mem.Dispose()}
  RManifest $label $map
  [pscustomobject]@{entries=$total;files=$map.Count}
}
function RCompare([string]$repo,$edge){
  $v=RApi "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  RCheck "Lineage $($edge.from) count" ([int]$v.ahead_by-eq [int]$edge.ahead_by-and [int]$v.behind_by-eq 0) "ahead=$($v.ahead_by) behind=$($v.behind_by)"
  RCheck "Lineage $($edge.from) merge base" ($v.merge_base_commit.sha-eq $edge.merge_base) $v.merge_base_commit.sha
  [pscustomobject]@{from=$edge.from;base=$edge.base;head=$edge.head;ahead_by=$v.ahead_by;behind_by=$v.behind_by;merge_base=$v.merge_base_commit.sha}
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
  $heads=if($stageName-eq 'E3.5'){$text.Contains($stage.tested_head)-and $text.Contains($stage.acceptance_record_head)}else{$text.Contains($stage.accepted_head)}
  RCheck "$stageName independent report-head reconciliation" $heads "stage=$stageName"
  RCheck "$stageName independent compiler pin" ($text.Contains($pin)) $pin
  RCheck "$stageName independent ACCEPT evidence" ($text-match '"state"\s*:\s*"ACCEPT"|ACCEPT_E3_|"disposition"\s*:\s*"ACCEPT') $stageName
}
$e34=($script:json|Where-Object{$_.archive -match '^artifact:(16186484094|16192011328|16212461451)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
RCheck 'E3.4-D independent 192/192 audit checks' ($e34.Contains('192/192')) '192/192'
$e35=($script:json|Where-Object{$_.archive -match '^artifact:(16292233294|16292026930)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
foreach($term in @('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW','"pairs": 221','"mismatches": 0','"duplicates": 0','"missing": 0','"projection_outputs_rechecked": 81')){RCheck "E3.5-D independently confirmed $term" ($e35.Contains($term)) $term}
$edges=[Collections.Generic.List[object]]::new();foreach($edge in $matrix.engine_ancestry){$edges.Add((RCompare $Repository $edge))}
$cp=$matrix.compiler_pins.ancestry;$compiler=RCompare 'Sharnou/Sharnou-Compiler' $cp
$inv=$matrix.invocation_ledger;$p=0;$i=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4')){$p+=[int]$inv[$k].primary;$i+=[int]$inv[$k].independent};$p+=[int]$inv.E3_5.B_primary;$i+=[int]$inv.E3_5.C_independent
RCheck 'Independent primary count equals 547' ($p-eq 547-and $inv.aggregate.primary-eq 547) "$p"
RCheck 'Independent reviewer count equals 547' ($i-eq 547-and $inv.aggregate.independent-eq 547) "$i"
RCheck 'Independent reconstructed total equals 1,094' ($p+$i-eq 1094-and $inv.aggregate.total-eq 1094) "$($p+$i)"
RCheck '13 smoke calls remain separately itemized; new calls remain zero' ($inv.E3_5_A_smoke.total-eq 13-and $inv.E3_5_A_smoke.separate_from_1094-eq $true-and $inv.E3_aggregate_new_native_calls-eq 0) '13 separate; 0 aggregate calls'
RCheck 'At least one original nested closed manifest was independently reopened' ($script:manifests.Count-gt 0) "manifests=$($script:manifests.Count)"

$reviewPackage=Join-Path $out 'review-package';New-Item -ItemType Directory -Path $reviewPackage -Force|Out-Null
Copy-Item -LiteralPath $sourceRoot -Destination (Join-Path $reviewPackage 'source-artifacts') -Recurse
Copy-Item -LiteralPath $primaryDownload -Destination (Join-Path $reviewPackage 'primary-workflow-artifact.zip')
$reviewReport=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-independent-review/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='INDEPENDENT_REVIEW_PASS_PENDING_FINAL_JOB_RECONCILIATION';exact_aggregate_head=$env:GITHUB_SHA;primary_artifact_id=$PrimaryArtifactId;primary_download_sha256=$primaryOuterHash;primary_outer_zip_entries=$outerInfo.entries;candidate_package_sha256=(RH $candidateBytes);candidate_manifest=$candidateManifest;independent_review_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;primary_invocations=$p;independent_invocations=$i;total_invocations=($p+$i);E3_5_A_smoke_calls_separate=13;new_native_calls=0;manifest_count=$script:manifests.Count}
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
-or $parts[1]-notmatch '^(0|[1-9][0-9]*)$rows.Add([pscustomobject]@{path=$parts[2];sha256=$parts[0];bytes=[long]$parts[1]})}}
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
    # Independently require exact file-set equality. Exclude only the current manifest;
    # all sibling and nested manifest files remain covered by this manifest's payload rows.
    $payloads=@($map.Keys|Where-Object{
      $inside=if($prefix){$_.StartsWith($prefix+'/',[StringComparison]::OrdinalIgnoreCase)}else{$true}
      $inside -and $_ -ine $manifest
    })
    $actualRelative=@{}
    foreach($payloadPath in $payloads){
      $relativePath=if($prefix){$payloadPath.Substring($prefix.Length+1)}else{$payloadPath}
      $actualKey=$relativePath.ToLowerInvariant()
      if($actualRelative.ContainsKey($actualKey)){throw "Reviewer duplicate/case-colliding manifest payload $label::$relativePath"}
      $actualRelative[$actualKey]=$true
    }
    if($actualRelative.Count-ne $included.Count){throw "Reviewer manifest file-set count mismatch $label::$manifest expected=$($included.Count) actual=$($actualRelative.Count)"}
    foreach($actualKey in $actualRelative.Keys){if(-not $included.ContainsKey($actualKey)){throw "Reviewer unmanifested payload $label::$actualKey"}}
    foreach($listedKey in $included.Keys){if(-not $actualRelative.ContainsKey($listedKey)){throw "Reviewer manifest-listed payload absent from closed set $label::$listedKey"}}
    $script:manifests.Add([pscustomobject]@{archive=$label;manifest=$manifest;rows=$rows.Count;closed=$true;sha256=(RH $raw)})
  }
}
function RInspect([byte[]]$data,[string]$label,[int]$depth=0){
  if($depth-gt 5){throw "Reviewer ZIP nesting limit $label"}
  $scan=[Math]::Max(0,$data.Length-65557);$end=-1;for($i=$data.Length-22;$i-ge $scan;$i--){if((RU32 $data $i)-eq 0x06054b50){$end=$i;break}}
  if($end-lt 0-or (RU16 $data ($end+4))-ne 0-or (RU16 $data ($end+6))-ne 0){throw "Reviewer invalid/split ZIP $label"}
  $total=RU16 $data ($end+10);$cdSize=RU32 $data ($end+12);$pos=[int](RU32 $data ($end+16));if($total-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw 'Reviewer ZIP64 excluded'}
  $index=@{}
  for($j=0;$j-lt $total;$j++){if((RU32 $data $pos)-ne 0x02014b50){throw "Reviewer malformed central directory $label"};$flags=RU16 $data ($pos+8);$method=RU16 $data ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Reviewer encrypted/unsupported member $label"};$crc=RU32 $data ($pos+16);$size=RU32 $data ($pos+24);$nl=RU16 $data ($pos+28);$el=RU16 $data ($pos+30);$cl=RU16 $data ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($data,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=RPath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($index.ContainsKey($key)){throw "Reviewer duplicate ZIP member $name"};$index[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[long]$size};$pos+=46+$nl+$el+$cl}
  if([long]$pos-ne ([long](RU32 $data ($end+16))+[long]$cdSize)){throw "Reviewer central-directory bounds mismatch $label"}
  $mem=[IO.MemoryStream]::new($data);$zip=[IO.Compression.ZipArchive]::new($mem,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try{if($zip.Entries.Count-ne $index.Count){throw "Reviewer ZIP member count mismatch $label"};foreach($entry in $zip.Entries){$name=RPath $entry.FullName;$key=$name.TrimEnd('/').ToLowerInvariant();if(-not $index.ContainsKey($key)){throw "Reviewer unindexed path $name"};if([long]$entry.Length-ne $index[$key].size){throw "Reviewer ZIP uncompressed size mismatch $name"};if($entry.FullName.EndsWith('/')){if($entry.Length-ne 0-or $index[$key].crc-ne '00000000'){throw "Reviewer directory CRC invalid $name"};continue};$s=$entry.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$content=$m.ToArray()}finally{$m.Dispose();$s.Dispose()};if((RCRC $content)-ne $index[$key].crc){throw "Reviewer CRC mismatch $name"};if($content.Length-ne [long]$index[$key].size){throw "Reviewer inflated length mismatch $name"};$map[$name]=$content;if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(RH $content);text=[Text.Encoding]::UTF8.GetString($content)})};if($name.EndsWith('.zip')){$nestedHash=RH $content;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$nestedHash;bytes=$content.Length});RInspect $content "$label!/$name" ($depth+1)|Out-Null}}}finally{$zip.Dispose();$mem.Dispose()}
  RManifest $label $map
  [pscustomobject]@{entries=$total;files=$map.Count}
}
function RCompare([string]$repo,$edge){
  $v=RApi "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  RCheck "Lineage $($edge.from) count" ([int]$v.ahead_by-eq [int]$edge.ahead_by-and [int]$v.behind_by-eq 0) "ahead=$($v.ahead_by) behind=$($v.behind_by)"
  RCheck "Lineage $($edge.from) merge base" ($v.merge_base_commit.sha-eq $edge.merge_base) $v.merge_base_commit.sha
  [pscustomobject]@{from=$edge.from;base=$edge.base;head=$edge.head;ahead_by=$v.ahead_by;behind_by=$v.behind_by;merge_base=$v.merge_base_commit.sha}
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
  $heads=if($stageName-eq 'E3.5'){$text.Contains($stage.tested_head)-and $text.Contains($stage.acceptance_record_head)}else{$text.Contains($stage.accepted_head)}
  RCheck "$stageName independent report-head reconciliation" $heads "stage=$stageName"
  RCheck "$stageName independent compiler pin" ($text.Contains($pin)) $pin
  RCheck "$stageName independent ACCEPT evidence" ($text-match '"state"\s*:\s*"ACCEPT"|ACCEPT_E3_|"disposition"\s*:\s*"ACCEPT') $stageName
}
$e34=($script:json|Where-Object{$_.archive -match '^artifact:(16186484094|16192011328|16212461451)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
RCheck 'E3.4-D independent 192/192 audit checks' ($e34.Contains('192/192')) '192/192'
$e35=($script:json|Where-Object{$_.archive -match '^artifact:(16292233294|16292026930)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
foreach($term in @('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW','"pairs": 221','"mismatches": 0','"duplicates": 0','"missing": 0','"projection_outputs_rechecked": 81')){RCheck "E3.5-D independently confirmed $term" ($e35.Contains($term)) $term}
$edges=[Collections.Generic.List[object]]::new();foreach($edge in $matrix.engine_ancestry){$edges.Add((RCompare $Repository $edge))}
$cp=$matrix.compiler_pins.ancestry;$compiler=RCompare 'Sharnou/Sharnou-Compiler' $cp
$inv=$matrix.invocation_ledger;$p=0;$i=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4')){$p+=[int]$inv[$k].primary;$i+=[int]$inv[$k].independent};$p+=[int]$inv.E3_5.B_primary;$i+=[int]$inv.E3_5.C_independent
RCheck 'Independent primary count equals 547' ($p-eq 547-and $inv.aggregate.primary-eq 547) "$p"
RCheck 'Independent reviewer count equals 547' ($i-eq 547-and $inv.aggregate.independent-eq 547) "$i"
RCheck 'Independent reconstructed total equals 1,094' ($p+$i-eq 1094-and $inv.aggregate.total-eq 1094) "$($p+$i)"
RCheck '13 smoke calls remain separately itemized; new calls remain zero' ($inv.E3_5_A_smoke.total-eq 13-and $inv.E3_5_A_smoke.separate_from_1094-eq $true-and $inv.E3_aggregate_new_native_calls-eq 0) '13 separate; 0 aggregate calls'
RCheck 'At least one original nested closed manifest was independently reopened' ($script:manifests.Count-gt 0) "manifests=$($script:manifests.Count)"

$reviewPackage=Join-Path $out 'review-package';New-Item -ItemType Directory -Path $reviewPackage -Force|Out-Null
Copy-Item -LiteralPath $sourceRoot -Destination (Join-Path $reviewPackage 'source-artifacts') -Recurse
Copy-Item -LiteralPath $primaryDownload -Destination (Join-Path $reviewPackage 'primary-workflow-artifact.zip')
$reviewReport=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-independent-review/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='INDEPENDENT_REVIEW_PASS_PENDING_FINAL_JOB_RECONCILIATION';exact_aggregate_head=$env:GITHUB_SHA;primary_artifact_id=$PrimaryArtifactId;primary_download_sha256=$primaryOuterHash;primary_outer_zip_entries=$outerInfo.entries;candidate_package_sha256=(RH $candidateBytes);candidate_manifest=$candidateManifest;independent_review_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;primary_invocations=$p;independent_invocations=$i;total_invocations=($p+$i);E3_5_A_smoke_calls_separate=13;new_native_calls=0;manifest_count=$script:manifests.Count}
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

    })
    if($payloads.Count-ne $rows.Count){throw "Reviewer manifest is not a closed file set: $label"}
    foreach($p in $payloads){$relative=if($prefix){$p.Substring($prefix.Length+1)}else{$p};if(-not $included.ContainsKey($relative.ToLowerInvariant())){throw "Reviewer found unmanifested path $label::$p"}}
    $script:manifests.Add([pscustomobject]@{archive=$label;manifest=$manifest;rows=$rows.Count;closed=$true;sha256=(RH $raw)})
  }
}
function RInspect([byte[]]$data,[string]$label,[int]$depth=0){
  if($depth-gt 5){throw "Reviewer ZIP nesting limit $label"}
  $scan=[Math]::Max(0,$data.Length-65557);$end=-1;for($i=$data.Length-22;$i-ge $scan;$i--){if((RU32 $data $i)-eq 0x06054b50){$end=$i;break}}
  if($end-lt 0-or (RU16 $data ($end+4))-ne 0-or (RU16 $data ($end+6))-ne 0){throw "Reviewer invalid/split ZIP $label"}
  $total=RU16 $data ($end+10);$cdSize=RU32 $data ($end+12);$pos=[int](RU32 $data ($end+16));if($total-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw 'Reviewer ZIP64 excluded'}
  $index=@{}
  for($j=0;$j-lt $total;$j++){if((RU32 $data $pos)-ne 0x02014b50){throw "Reviewer malformed central directory $label"};$flags=RU16 $data ($pos+8);$method=RU16 $data ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Reviewer encrypted/unsupported member $label"};$crc=RU32 $data ($pos+16);$size=RU32 $data ($pos+24);$nl=RU16 $data ($pos+28);$el=RU16 $data ($pos+30);$cl=RU16 $data ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($data,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=RPath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($index.ContainsKey($key)){throw "Reviewer duplicate ZIP member $name"};$index[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[long]$size};$pos+=46+$nl+$el+$cl}
  if([long]$pos-ne ([long](RU32 $data ($end+16))+[long]$cdSize)){throw "Reviewer central-directory bounds mismatch $label"}
  $mem=[IO.MemoryStream]::new($data);$zip=[IO.Compression.ZipArchive]::new($mem,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try{if($zip.Entries.Count-ne $index.Count){throw "Reviewer ZIP member count mismatch $label"};foreach($entry in $zip.Entries){$name=RPath $entry.FullName;$key=$name.TrimEnd('/').ToLowerInvariant();if(-not $index.ContainsKey($key)){throw "Reviewer unindexed path $name"};if([long]$entry.Length-ne $index[$key].size){throw "Reviewer ZIP uncompressed size mismatch $name"};if($entry.FullName.EndsWith('/')){if($entry.Length-ne 0-or $index[$key].crc-ne '00000000'){throw "Reviewer directory CRC invalid $name"};continue};$s=$entry.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$content=$m.ToArray()}finally{$m.Dispose();$s.Dispose()};if((RCRC $content)-ne $index[$key].crc){throw "Reviewer CRC mismatch $name"};if($content.Length-ne [long]$index[$key].size){throw "Reviewer inflated length mismatch $name"};$map[$name]=$content;if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(RH $content);text=[Text.Encoding]::UTF8.GetString($content)})};if($name.EndsWith('.zip')){$nestedHash=RH $content;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$nestedHash;bytes=$content.Length});RInspect $content "$label!/$name" ($depth+1)|Out-Null}}}finally{$zip.Dispose();$mem.Dispose()}
  RManifest $label $map
  [pscustomobject]@{entries=$total;files=$map.Count}
}
function RCompare([string]$repo,$edge){
  $v=RApi "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  RCheck "Lineage $($edge.from) count" ([int]$v.ahead_by-eq [int]$edge.ahead_by-and [int]$v.behind_by-eq 0) "ahead=$($v.ahead_by) behind=$($v.behind_by)"
  RCheck "Lineage $($edge.from) merge base" ($v.merge_base_commit.sha-eq $edge.merge_base) $v.merge_base_commit.sha
  [pscustomobject]@{from=$edge.from;base=$edge.base;head=$edge.head;ahead_by=$v.ahead_by;behind_by=$v.behind_by;merge_base=$v.merge_base_commit.sha}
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
  $heads=if($stageName-eq 'E3.5'){$text.Contains($stage.tested_head)-and $text.Contains($stage.acceptance_record_head)}else{$text.Contains($stage.accepted_head)}
  RCheck "$stageName independent report-head reconciliation" $heads "stage=$stageName"
  RCheck "$stageName independent compiler pin" ($text.Contains($pin)) $pin
  RCheck "$stageName independent ACCEPT evidence" ($text-match '"state"\s*:\s*"ACCEPT"|ACCEPT_E3_|"disposition"\s*:\s*"ACCEPT') $stageName
}
$e34=($script:json|Where-Object{$_.archive -match '^artifact:(16186484094|16192011328|16212461451)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
RCheck 'E3.4-D independent 192/192 audit checks' ($e34.Contains('192/192')) '192/192'
$e35=($script:json|Where-Object{$_.archive -match '^artifact:(16292233294|16292026930)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
foreach($term in @('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW','"pairs": 221','"mismatches": 0','"duplicates": 0','"missing": 0','"projection_outputs_rechecked": 81')){RCheck "E3.5-D independently confirmed $term" ($e35.Contains($term)) $term}
$edges=[Collections.Generic.List[object]]::new();foreach($edge in $matrix.engine_ancestry){$edges.Add((RCompare $Repository $edge))}
$cp=$matrix.compiler_pins.ancestry;$compiler=RCompare 'Sharnou/Sharnou-Compiler' $cp
$inv=$matrix.invocation_ledger;$p=0;$i=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4')){$p+=[int]$inv[$k].primary;$i+=[int]$inv[$k].independent};$p+=[int]$inv.E3_5.B_primary;$i+=[int]$inv.E3_5.C_independent
RCheck 'Independent primary count equals 547' ($p-eq 547-and $inv.aggregate.primary-eq 547) "$p"
RCheck 'Independent reviewer count equals 547' ($i-eq 547-and $inv.aggregate.independent-eq 547) "$i"
RCheck 'Independent reconstructed total equals 1,094' ($p+$i-eq 1094-and $inv.aggregate.total-eq 1094) "$($p+$i)"
RCheck '13 smoke calls remain separately itemized; new calls remain zero' ($inv.E3_5_A_smoke.total-eq 13-and $inv.E3_5_A_smoke.separate_from_1094-eq $true-and $inv.E3_aggregate_new_native_calls-eq 0) '13 separate; 0 aggregate calls'
RCheck 'At least one original nested closed manifest was independently reopened' ($script:manifests.Count-gt 0) "manifests=$($script:manifests.Count)"

$reviewPackage=Join-Path $out 'review-package';New-Item -ItemType Directory -Path $reviewPackage -Force|Out-Null
Copy-Item -LiteralPath $sourceRoot -Destination (Join-Path $reviewPackage 'source-artifacts') -Recurse
Copy-Item -LiteralPath $primaryDownload -Destination (Join-Path $reviewPackage 'primary-workflow-artifact.zip')
$reviewReport=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-independent-review/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='INDEPENDENT_REVIEW_PASS_PENDING_FINAL_JOB_RECONCILIATION';exact_aggregate_head=$env:GITHUB_SHA;primary_artifact_id=$PrimaryArtifactId;primary_download_sha256=$primaryOuterHash;primary_outer_zip_entries=$outerInfo.entries;candidate_package_sha256=(RH $candidateBytes);candidate_manifest=$candidateManifest;independent_review_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;primary_invocations=$p;independent_invocations=$i;total_invocations=($p+$i);E3_5_A_smoke_calls_separate=13;new_native_calls=0;manifest_count=$script:manifests.Count}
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
-or [string]::IsNullOrWhiteSpace($parts[2])){throw "Reviewer malformed manifest $manifest"};$rows.Add([pscustomobject]@{path=$parts[2];sha256=$parts[0];bytes=[long]$parts[1]})}}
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
    # Independently require exact file-set equality. Exclude only the current manifest;
    # all sibling and nested manifest files remain covered by this manifest's payload rows.
    $payloads=@($map.Keys|Where-Object{
      $inside=if($prefix){$_.StartsWith($prefix+'/',[StringComparison]::OrdinalIgnoreCase)}else{$true}
      $inside -and $_ -ine $manifest
    })
    $actualRelative=@{}
    foreach($payloadPath in $payloads){
      $relativePath=if($prefix){$payloadPath.Substring($prefix.Length+1)}else{$payloadPath}
      $actualKey=$relativePath.ToLowerInvariant()
      if($actualRelative.ContainsKey($actualKey)){throw "Reviewer duplicate/case-colliding manifest payload $label::$relativePath"}
      $actualRelative[$actualKey]=$true
    }
    if($actualRelative.Count-ne $included.Count){throw "Reviewer manifest file-set count mismatch $label::$manifest expected=$($included.Count) actual=$($actualRelative.Count)"}
    foreach($actualKey in $actualRelative.Keys){if(-not $included.ContainsKey($actualKey)){throw "Reviewer unmanifested payload $label::$actualKey"}}
    foreach($listedKey in $included.Keys){if(-not $actualRelative.ContainsKey($listedKey)){throw "Reviewer manifest-listed payload absent from closed set $label::$listedKey"}}
    $script:manifests.Add([pscustomobject]@{archive=$label;manifest=$manifest;rows=$rows.Count;closed=$true;sha256=(RH $raw)})
  }
}
function RInspect([byte[]]$data,[string]$label,[int]$depth=0){
  if($depth-gt 5){throw "Reviewer ZIP nesting limit $label"}
  $scan=[Math]::Max(0,$data.Length-65557);$end=-1;for($i=$data.Length-22;$i-ge $scan;$i--){if((RU32 $data $i)-eq 0x06054b50){$end=$i;break}}
  if($end-lt 0-or (RU16 $data ($end+4))-ne 0-or (RU16 $data ($end+6))-ne 0){throw "Reviewer invalid/split ZIP $label"}
  $total=RU16 $data ($end+10);$cdSize=RU32 $data ($end+12);$pos=[int](RU32 $data ($end+16));if($total-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw 'Reviewer ZIP64 excluded'}
  $index=@{}
  for($j=0;$j-lt $total;$j++){if((RU32 $data $pos)-ne 0x02014b50){throw "Reviewer malformed central directory $label"};$flags=RU16 $data ($pos+8);$method=RU16 $data ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Reviewer encrypted/unsupported member $label"};$crc=RU32 $data ($pos+16);$size=RU32 $data ($pos+24);$nl=RU16 $data ($pos+28);$el=RU16 $data ($pos+30);$cl=RU16 $data ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($data,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=RPath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($index.ContainsKey($key)){throw "Reviewer duplicate ZIP member $name"};$index[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[long]$size};$pos+=46+$nl+$el+$cl}
  if([long]$pos-ne ([long](RU32 $data ($end+16))+[long]$cdSize)){throw "Reviewer central-directory bounds mismatch $label"}
  $mem=[IO.MemoryStream]::new($data);$zip=[IO.Compression.ZipArchive]::new($mem,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try{if($zip.Entries.Count-ne $index.Count){throw "Reviewer ZIP member count mismatch $label"};foreach($entry in $zip.Entries){$name=RPath $entry.FullName;$key=$name.TrimEnd('/').ToLowerInvariant();if(-not $index.ContainsKey($key)){throw "Reviewer unindexed path $name"};if([long]$entry.Length-ne $index[$key].size){throw "Reviewer ZIP uncompressed size mismatch $name"};if($entry.FullName.EndsWith('/')){if($entry.Length-ne 0-or $index[$key].crc-ne '00000000'){throw "Reviewer directory CRC invalid $name"};continue};$s=$entry.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$content=$m.ToArray()}finally{$m.Dispose();$s.Dispose()};if((RCRC $content)-ne $index[$key].crc){throw "Reviewer CRC mismatch $name"};if($content.Length-ne [long]$index[$key].size){throw "Reviewer inflated length mismatch $name"};$map[$name]=$content;if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(RH $content);text=[Text.Encoding]::UTF8.GetString($content)})};if($name.EndsWith('.zip')){$nestedHash=RH $content;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$nestedHash;bytes=$content.Length});RInspect $content "$label!/$name" ($depth+1)|Out-Null}}}finally{$zip.Dispose();$mem.Dispose()}
  RManifest $label $map
  [pscustomobject]@{entries=$total;files=$map.Count}
}
function RCompare([string]$repo,$edge){
  $v=RApi "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  RCheck "Lineage $($edge.from) count" ([int]$v.ahead_by-eq [int]$edge.ahead_by-and [int]$v.behind_by-eq 0) "ahead=$($v.ahead_by) behind=$($v.behind_by)"
  RCheck "Lineage $($edge.from) merge base" ($v.merge_base_commit.sha-eq $edge.merge_base) $v.merge_base_commit.sha
  [pscustomobject]@{from=$edge.from;base=$edge.base;head=$edge.head;ahead_by=$v.ahead_by;behind_by=$v.behind_by;merge_base=$v.merge_base_commit.sha}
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
  $heads=if($stageName-eq 'E3.5'){$text.Contains($stage.tested_head)-and $text.Contains($stage.acceptance_record_head)}else{$text.Contains($stage.accepted_head)}
  RCheck "$stageName independent report-head reconciliation" $heads "stage=$stageName"
  RCheck "$stageName independent compiler pin" ($text.Contains($pin)) $pin
  RCheck "$stageName independent ACCEPT evidence" ($text-match '"state"\s*:\s*"ACCEPT"|ACCEPT_E3_|"disposition"\s*:\s*"ACCEPT') $stageName
}
$e34=($script:json|Where-Object{$_.archive -match '^artifact:(16186484094|16192011328|16212461451)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
RCheck 'E3.4-D independent 192/192 audit checks' ($e34.Contains('192/192')) '192/192'
$e35=($script:json|Where-Object{$_.archive -match '^artifact:(16292233294|16292026930)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
foreach($term in @('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW','"pairs": 221','"mismatches": 0','"duplicates": 0','"missing": 0','"projection_outputs_rechecked": 81')){RCheck "E3.5-D independently confirmed $term" ($e35.Contains($term)) $term}
$edges=[Collections.Generic.List[object]]::new();foreach($edge in $matrix.engine_ancestry){$edges.Add((RCompare $Repository $edge))}
$cp=$matrix.compiler_pins.ancestry;$compiler=RCompare 'Sharnou/Sharnou-Compiler' $cp
$inv=$matrix.invocation_ledger;$p=0;$i=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4')){$p+=[int]$inv[$k].primary;$i+=[int]$inv[$k].independent};$p+=[int]$inv.E3_5.B_primary;$i+=[int]$inv.E3_5.C_independent
RCheck 'Independent primary count equals 547' ($p-eq 547-and $inv.aggregate.primary-eq 547) "$p"
RCheck 'Independent reviewer count equals 547' ($i-eq 547-and $inv.aggregate.independent-eq 547) "$i"
RCheck 'Independent reconstructed total equals 1,094' ($p+$i-eq 1094-and $inv.aggregate.total-eq 1094) "$($p+$i)"
RCheck '13 smoke calls remain separately itemized; new calls remain zero' ($inv.E3_5_A_smoke.total-eq 13-and $inv.E3_5_A_smoke.separate_from_1094-eq $true-and $inv.E3_aggregate_new_native_calls-eq 0) '13 separate; 0 aggregate calls'
RCheck 'At least one original nested closed manifest was independently reopened' ($script:manifests.Count-gt 0) "manifests=$($script:manifests.Count)"

$reviewPackage=Join-Path $out 'review-package';New-Item -ItemType Directory -Path $reviewPackage -Force|Out-Null
Copy-Item -LiteralPath $sourceRoot -Destination (Join-Path $reviewPackage 'source-artifacts') -Recurse
Copy-Item -LiteralPath $primaryDownload -Destination (Join-Path $reviewPackage 'primary-workflow-artifact.zip')
$reviewReport=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-independent-review/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='INDEPENDENT_REVIEW_PASS_PENDING_FINAL_JOB_RECONCILIATION';exact_aggregate_head=$env:GITHUB_SHA;primary_artifact_id=$PrimaryArtifactId;primary_download_sha256=$primaryOuterHash;primary_outer_zip_entries=$outerInfo.entries;candidate_package_sha256=(RH $candidateBytes);candidate_manifest=$candidateManifest;independent_review_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;primary_invocations=$p;independent_invocations=$i;total_invocations=($p+$i);E3_5_A_smoke_calls_separate=13;new_native_calls=0;manifest_count=$script:manifests.Count}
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

    })
    if($payloads.Count-ne $rows.Count){throw "Reviewer manifest is not a closed file set: $label"}
    foreach($p in $payloads){$relative=if($prefix){$p.Substring($prefix.Length+1)}else{$p};if(-not $included.ContainsKey($relative.ToLowerInvariant())){throw "Reviewer found unmanifested path $label::$p"}}
    $script:manifests.Add([pscustomobject]@{archive=$label;manifest=$manifest;rows=$rows.Count;closed=$true;sha256=(RH $raw)})
  }
}
function RInspect([byte[]]$data,[string]$label,[int]$depth=0){
  if($depth-gt 5){throw "Reviewer ZIP nesting limit $label"}
  $scan=[Math]::Max(0,$data.Length-65557);$end=-1;for($i=$data.Length-22;$i-ge $scan;$i--){if((RU32 $data $i)-eq 0x06054b50){$end=$i;break}}
  if($end-lt 0-or (RU16 $data ($end+4))-ne 0-or (RU16 $data ($end+6))-ne 0){throw "Reviewer invalid/split ZIP $label"}
  $total=RU16 $data ($end+10);$cdSize=RU32 $data ($end+12);$pos=[int](RU32 $data ($end+16));if($total-eq 65535-or $cdSize-eq [uint32]::MaxValue){throw 'Reviewer ZIP64 excluded'}
  $index=@{}
  for($j=0;$j-lt $total;$j++){if((RU32 $data $pos)-ne 0x02014b50){throw "Reviewer malformed central directory $label"};$flags=RU16 $data ($pos+8);$method=RU16 $data ($pos+10);if(($flags-band 1)-or $method-notin @(0,8)){throw "Reviewer encrypted/unsupported member $label"};$crc=RU32 $data ($pos+16);$size=RU32 $data ($pos+24);$nl=RU16 $data ($pos+28);$el=RU16 $data ($pos+30);$cl=RU16 $data ($pos+32);$nb=[byte[]]::new($nl);if($nl){[Array]::Copy($data,$pos+46,$nb,0,$nl)};$name=if($flags-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)};$name=RPath $name;$key=$name.TrimEnd('/').ToLowerInvariant();if($index.ContainsKey($key)){throw "Reviewer duplicate ZIP member $name"};$index[$key]=[pscustomobject]@{crc=('{0:x8}'-f $crc);size=[long]$size};$pos+=46+$nl+$el+$cl}
  if([long]$pos-ne ([long](RU32 $data ($end+16))+[long]$cdSize)){throw "Reviewer central-directory bounds mismatch $label"}
  $mem=[IO.MemoryStream]::new($data);$zip=[IO.Compression.ZipArchive]::new($mem,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  try{if($zip.Entries.Count-ne $index.Count){throw "Reviewer ZIP member count mismatch $label"};foreach($entry in $zip.Entries){$name=RPath $entry.FullName;$key=$name.TrimEnd('/').ToLowerInvariant();if(-not $index.ContainsKey($key)){throw "Reviewer unindexed path $name"};if([long]$entry.Length-ne $index[$key].size){throw "Reviewer ZIP uncompressed size mismatch $name"};if($entry.FullName.EndsWith('/')){if($entry.Length-ne 0-or $index[$key].crc-ne '00000000'){throw "Reviewer directory CRC invalid $name"};continue};$s=$entry.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$content=$m.ToArray()}finally{$m.Dispose();$s.Dispose()};if((RCRC $content)-ne $index[$key].crc){throw "Reviewer CRC mismatch $name"};if($content.Length-ne [long]$index[$key].size){throw "Reviewer inflated length mismatch $name"};$map[$name]=$content;if($name.EndsWith('.json')){$script:json.Add([pscustomobject]@{archive=$label;path=$name;sha256=(RH $content);text=[Text.Encoding]::UTF8.GetString($content)})};if($name.EndsWith('.zip')){$nestedHash=RH $content;$script:nested.Add([pscustomobject]@{archive=$label;path=$name;sha256=$nestedHash;bytes=$content.Length});RInspect $content "$label!/$name" ($depth+1)|Out-Null}}}finally{$zip.Dispose();$mem.Dispose()}
  RManifest $label $map
  [pscustomobject]@{entries=$total;files=$map.Count}
}
function RCompare([string]$repo,$edge){
  $v=RApi "https://api.github.com/repos/$repo/compare/$($edge.base)...$($edge.head)"
  RCheck "Lineage $($edge.from) count" ([int]$v.ahead_by-eq [int]$edge.ahead_by-and [int]$v.behind_by-eq 0) "ahead=$($v.ahead_by) behind=$($v.behind_by)"
  RCheck "Lineage $($edge.from) merge base" ($v.merge_base_commit.sha-eq $edge.merge_base) $v.merge_base_commit.sha
  [pscustomobject]@{from=$edge.from;base=$edge.base;head=$edge.head;ahead_by=$v.ahead_by;behind_by=$v.behind_by;merge_base=$v.merge_base_commit.sha}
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
  $heads=if($stageName-eq 'E3.5'){$text.Contains($stage.tested_head)-and $text.Contains($stage.acceptance_record_head)}else{$text.Contains($stage.accepted_head)}
  RCheck "$stageName independent report-head reconciliation" $heads "stage=$stageName"
  RCheck "$stageName independent compiler pin" ($text.Contains($pin)) $pin
  RCheck "$stageName independent ACCEPT evidence" ($text-match '"state"\s*:\s*"ACCEPT"|ACCEPT_E3_|"disposition"\s*:\s*"ACCEPT') $stageName
}
$e34=($script:json|Where-Object{$_.archive -match '^artifact:(16186484094|16192011328|16212461451)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
RCheck 'E3.4-D independent 192/192 audit checks' ($e34.Contains('192/192')) '192/192'
$e35=($script:json|Where-Object{$_.archive -match '^artifact:(16292233294|16292026930)(!|$)'}|ForEach-Object{$_.text})-join [Environment]::NewLine
foreach($term in @('ACCEPT_E3_5D_AGGREGATE_AND_INDEPENDENT_REVIEW','"pairs": 221','"mismatches": 0','"duplicates": 0','"missing": 0','"projection_outputs_rechecked": 81')){RCheck "E3.5-D independently confirmed $term" ($e35.Contains($term)) $term}
$edges=[Collections.Generic.List[object]]::new();foreach($edge in $matrix.engine_ancestry){$edges.Add((RCompare $Repository $edge))}
$cp=$matrix.compiler_pins.ancestry;$compiler=RCompare 'Sharnou/Sharnou-Compiler' $cp
$inv=$matrix.invocation_ledger;$p=0;$i=0;foreach($k in @('E3_1','E3_2','E3_3','E3_4')){$p+=[int]$inv[$k].primary;$i+=[int]$inv[$k].independent};$p+=[int]$inv.E3_5.B_primary;$i+=[int]$inv.E3_5.C_independent
RCheck 'Independent primary count equals 547' ($p-eq 547-and $inv.aggregate.primary-eq 547) "$p"
RCheck 'Independent reviewer count equals 547' ($i-eq 547-and $inv.aggregate.independent-eq 547) "$i"
RCheck 'Independent reconstructed total equals 1,094' ($p+$i-eq 1094-and $inv.aggregate.total-eq 1094) "$($p+$i)"
RCheck '13 smoke calls remain separately itemized; new calls remain zero' ($inv.E3_5_A_smoke.total-eq 13-and $inv.E3_5_A_smoke.separate_from_1094-eq $true-and $inv.E3_aggregate_new_native_calls-eq 0) '13 separate; 0 aggregate calls'
RCheck 'At least one original nested closed manifest was independently reopened' ($script:manifests.Count-gt 0) "manifests=$($script:manifests.Count)"

$reviewPackage=Join-Path $out 'review-package';New-Item -ItemType Directory -Path $reviewPackage -Force|Out-Null
Copy-Item -LiteralPath $sourceRoot -Destination (Join-Path $reviewPackage 'source-artifacts') -Recurse
Copy-Item -LiteralPath $primaryDownload -Destination (Join-Path $reviewPackage 'primary-workflow-artifact.zip')
$reviewReport=[pscustomobject]@{schema='sharnou-rea61b2-e3-aggregate-independent-review/1';milestone='REA6.1B.2-E3-AGGREGATE';disposition='INDEPENDENT_REVIEW_PASS_PENDING_FINAL_JOB_RECONCILIATION';exact_aggregate_head=$env:GITHUB_SHA;primary_artifact_id=$PrimaryArtifactId;primary_download_sha256=$primaryOuterHash;primary_outer_zip_entries=$outerInfo.entries;candidate_package_sha256=(RH $candidateBytes);candidate_manifest=$candidateManifest;independent_review_passed=$true;e3_aggregate_accepted=$false;e4_authorized=$false;b2_aggregate_accepted=$false;artifact_count=$register.Count;checks_passed=$script:checks.Count;checks_failed=0;discrepancy_count=0;primary_invocations=$p;independent_invocations=$i;total_invocations=($p+$i);E3_5_A_smoke_calls_separate=13;new_native_calls=0;manifest_count=$script:manifests.Count}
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
