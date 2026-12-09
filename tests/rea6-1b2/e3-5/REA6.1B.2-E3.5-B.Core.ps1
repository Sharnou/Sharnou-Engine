$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$utf8=[Text.UTF8Encoding]::new($false)
$script:allocations=[Collections.Generic.List[object]]::new()
$script:checks=[Collections.Generic.List[object]]::new()
$script:ledger=[Collections.Generic.List[object]]::new()
$script:suites=[Collections.Generic.List[object]]::new()
$script:module=[IntPtr]::Zero
$script:interop=$null
$script:delegate=$null
$script:aHead='9fe95537d17169ea5e219f801ec3c72f3d55ac57'
$script:e34='5eed994db4438884a4b8e33f05e2f1f0539fc526'
$script:compiler='915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
$script:aRun=48193609051L
$script:aPrimary=16233160374L
$script:aReview=16232543309L
$script:aPrimaryOuter='f625ff2bc33b500d2fecf91716a0d9ac379dd7d3dd8d54ea2bdfd1f81c079550'
$script:aReviewOuter='f900528d308b030924bbfc32d5092071d5f157d5787413d1de3633f02f195aa9'
$script:aCandidate='ec6e2254ba4c63e6678f744a2f0edacc1be0744cef083afe4006ac922ed86b77'
$script:aReviewZip='ce0479b417102c3ce14028ba1749843bd19e4b3efb9c7d70258440e0773730c5'
$script:dllSha='6ca8d9195c5d8c562a9bc42a06c02ab70fb133cb5431b270d2f854009104cc34'
$script:dllBytes=73216
$script:export='SharnouRea61B2LexerResponseV1'
$script:srcBlob='e378cfb55afb80235c96c005eb5993a8992a658c'
$script:srcSha='7af321afac465b0813e9e51da450effc219209fa953afc2c13d18038cf622dbc'
$script:compilerSrcBlob='23d0dd2a99093f25abae5cc4bf1829f7f0e6a469'
function Check([string]$Name,[bool]$Pass,[string]$Detail=''){
 $script:checks.Add([pscustomobject]@{name=$Name;passed=$Pass;detail=$Detail})
 if(-not $Pass){throw "CHECK FAILED: $Name :: $Detail"}
}
function HashBytes([byte[]]$Bytes){
 $h=[Security.Cryptography.SHA256]::Create()
 try{return ([BitConverter]::ToString($h.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant()}finally{$h.Dispose()}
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
 $dir=Split-Path -Parent $Path;if($dir){New-Item -ItemType Directory -Path $dir -Force|Out-Null}
 [IO.File]::WriteAllBytes($Path,$Data)
}
function ReadJson([string]$Path){return (Get-Content -LiteralPath $Path -Raw|ConvertFrom-Json)}
function WriteJson([string]$Path,$Value){
 $dir=Split-Path -Parent $Path;if($dir){New-Item -ItemType Directory -Path $dir -Force|Out-Null}
 [IO.File]::WriteAllText($Path,($Value|ConvertTo-Json -Depth 40),$utf8)
}
function FromHex([string]$Hex){
 if(($Hex.Length%2)-ne 0 -or $Hex -notmatch '^[0-9a-fA-F]*$'){throw 'Invalid hex input.'}
 [byte[]]$b=[byte[]]::new([int]($Hex.Length/2))
 for($i=0;$i -lt $b.Length;$i++){$b[$i]=[Convert]::ToByte($Hex.Substring($i*2,2),16)}
 return ,$b
}
function U32([uint32[]]$Values){
 [byte[]]$b=[byte[]]::new($Values.Length*4)
 for($i=0;$i -lt $Values.Length;$i++){[Array]::Copy([BitConverter]::GetBytes([uint32]$Values[$i]),0,$b,$i*4,4)}
 return ,$b
}
function Header([uint32[]]$F){if($F.Length-ne 9){throw 'SHL1 requires nine u32 fields.'};return ,(U32 $F)}
function ReadHeader([byte[]]$B){
 if($B.Length-lt 36){throw 'SHL1 header truncated.'}
 [uint32[]]$v=[uint32[]]::new(9)
 for($i=0;$i -lt 9;$i++){$v[$i]=[BitConverter]::ToUInt32($B,$i*4)}
 return ,$v
}
function StatusResponse([int]$Status,[int]$Kind=0,[int]$Offset=0,[int]$Length=0,[int]$Line=0,[int]$Column=0){
 [uint32[]]$f=@(827082835,36,$Status,0,$Kind,$Offset,$Length,$Line,$Column)
 return [pscustomobject]@{bytes=(Header $f);header=$f;status=$Status;token_count=0;records=([byte[]]::new(0));token_sha256=(HashBytes ([byte[]]::new(0)))}
}
function Token([int]$Kind,[int]$Offset,[int]$Length,[int]$Line,[int]$Column){return ,(U32 ([uint32[]]@($Kind,0,$Offset,$Length,$Line,$Column)))}
function SuccessResponse([object[]]$Tokens){
 $m=[IO.MemoryStream]::new()
 try{
  foreach($t in $Tokens){$b=Token $t.kind $t.offset $t.length $t.line $t.column;$m.Write($b,0,$b.Length)}
  [byte[]]$records=$m.ToArray()
  [uint32[]]$h=@(827082835,36,0,$Tokens.Count,0,0,0,0,0)
  [byte[]]$head=Header $h
  [byte[]]$all=[byte[]]::new(36+$records.Length)
  [Array]::Copy($head,0,$all,0,36);[Array]::Copy($records,0,$all,36,$records.Length)
  return [pscustomobject]@{bytes=$all;header=$h;status=0;token_count=$Tokens.Count;records=$records;token_sha256=(HashBytes $records)}
 }finally{$m.Dispose()}
}
function ReadZip([byte[]]$ZipBytes){
 $m=[IO.MemoryStream]::new([byte[]]$ZipBytes);$z=$null
 try{
  $z=[IO.Compression.ZipArchive]::new($m,[IO.Compression.ZipArchiveMode]::Read,$false);$map=@{}
  foreach($e in $z.Entries){
   if(-not $e.FullName){continue};$n=$e.FullName.Replace('\','/')
   if($n.StartsWith('/') -or $n -match '^[A-Za-z]:' -or @($n.Split('/')|Where-Object{$_ -eq '..'}).Count){throw "Unsafe ZIP path $n"}
   if($map.ContainsKey($n)){throw "Duplicate ZIP path $n"}
   $s=$e.Open();$o=[IO.MemoryStream]::new()
   try{$s.CopyTo($o);[byte[]]$d=$o.ToArray()}finally{$s.Dispose();$o.Dispose()}
   if($d.Length-ne $e.Length){throw "ZIP size mismatch $n"};$map[$n]=$d
  }
  return $map
 }finally{if($z){$z.Dispose()};$m.Dispose()}
}
function CheckManifest([hashtable]$Map,[string]$Name,[int]$Rows=-1){
 if(-not $Map.ContainsKey($Name)){throw "Missing $Name"}
 $lines=@([Text.Encoding]::UTF8.GetString($Map[$Name]) -split '\r?\n'|Where-Object{$_})
 if($Rows -ge 0 -and $lines.Count -ne $Rows){throw "Wrong manifest rows $Name"}
 $seen=@{}
 foreach($line in $lines){
  $p=@($line -split ([string][char]9),3)
  if($p.Count-ne 3 -or $p[0]-notmatch '^[0-9a-f]{64}$' -or $p[1]-notmatch '^\d+$'){throw "Malformed manifest line: $line"}
  $n=$p[2].Replace('\','/')
  if($n.StartsWith('/') -or $n -match '^[A-Za-z]:' -or @($n.Split('/')|Where-Object{$_ -eq '..'}).Count){throw "Unsafe manifest path $n"}
  if($seen.ContainsKey($n) -or -not $Map.ContainsKey($n)){throw "Missing or duplicate manifest entry $n"}
  [byte[]]$d=$Map[$n]
  if($d.Length-ne [int64]$p[1] -or (HashBytes $d)-ne $p[0]){throw "Manifest hash/size mismatch $n"}
  $seen[$n]=$true
 }
 $payload=@($Map.Keys|Where-Object{$_ -ne $Name})
 if($payload.Count-ne $seen.Count){throw "Manifest closure failure $Name"}
 foreach($n in $payload){if(-not $seen.ContainsKey($n)){throw "Unmanifested entry $n"}}
 return $seen.Count
}
function WriteMap([hashtable]$Map,[string]$Root){foreach($n in $Map.Keys){WriteBytes (Join-Path $Root ($n.Replace('/',[IO.Path]::DirectorySeparatorChar))) $Map[$n]}}
function ReadJsonBytes([byte[]]$Bytes){return ([Text.Encoding]::UTF8.GetString($Bytes)|ConvertFrom-Json)}


function NewEvent([int]$Kind,[int]$Off,[int]$Len,[int]$Line,[int]$Col,[int]$Diag=0){
 return [pscustomobject]@{kind=$Kind;source_byte_offset=$Off;source_byte_length=$Len;line=$Line;column=$Col;diagnostic_id=$Diag}
}
function EventBytes([object[]]$Events){
 $m=[IO.MemoryStream]::new()
 try{foreach($e in $Events){$b=U32 ([uint32[]]@($e.kind,$e.source_byte_offset,$e.source_byte_length,$e.line,$e.column,$e.diagnostic_id));$m.Write($b,0,$b.Length)};return ,($m.ToArray())}finally{$m.Dispose()}
}
function BuildCorpus([string]$Path,[string]$Schema,[string]$Status,[int]$Count,[int]$Complete,[int]$Diagnostic,[int]$Oos){
 $doc=ReadJson $Path
 if($doc.schema-ne $Schema -or $doc.status-ne $Status -or $doc.cases.Count-ne $Count){throw "Frozen corpus identity mismatch: $Path"}
 $list=[Collections.Generic.List[object]]::new();$c=0;$d=0;$o=0
 foreach($row in $doc.cases){
  [byte[]]$src=FromHex ([string]$row.source_hex);[object[]]$events=@($row.events)
  [byte[]]$rawEvents=EventBytes $events
  switch([string]$row.status){
   'complete'{$c++;if([int]$events[-1].kind-ne 5){throw "Missing EOF in $($row.id)"}}
   'diagnostic'{$d++;if([int]$events[-1].kind-ne 7){throw "Missing diagnostic in $($row.id)"}}
   'out_of_scope_stop'{$o++;if([int]$events[-1].kind-ne 6){throw "Missing OutOfScopeStop in $($row.id)"}}
   default{throw "Unknown event status $($row.status)"}
  }
  $list.Add([pscustomobject]@{name=[string]$row.id;sourceHex=([string]$row.source_hex).ToLowerInvariant();bytes=$src;events=$events;originalBytes=$rawEvents;status=[string]$row.status})
 }
 if($c-ne $Complete -or $d-ne $Diagnostic -or $o-ne $Oos){throw "E3 corpus partition mismatch $Path"}
 return ,$list.ToArray()
}
function ApplyOverlay([object[]]$Set,[string]$Name,[string]$Hex,[object[]]$Before,[object[]]$After,[string]$Transition){
 $rows=@($Set|Where-Object{$_.name-eq $Name})
 if($rows.Count-ne 1){throw "Overlay row not unique: $Name"}
 $c=$rows[0]
 if($c.sourceHex-ne $Hex -or -not (EqBytes ([byte[]]$c.originalBytes) (EventBytes $Before))){throw "E3 original event/source mismatch before overlay: $Name"}
 $c.events=@($After);$c.status='complete_after_overlay'
 return [pscustomobject]@{case_id=$Name;transition=$Transition;source_hex=$Hex;original_event_sha256=(HashBytes $c.originalBytes);replacement_event_sha256=(HashBytes (EventBytes $After))}
}
function BuildProjection {
 $p='tests/rea6-1b2/'
 $e32=BuildCorpus (Join-Path $EngineRoot ($p+'e3-2/REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json')) 'sharnou-rea6-1b2-e3-2-ascii-identifiers-comments-cases/1' 'E3.2_INPUTS_AND_EXPECTED_EVENTS_ONLY' 24 10 9 5
 $e33=BuildCorpus (Join-Path $EngineRoot ($p+'e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Cases.json')) 'sharnou-rea6-1b2-e3-3-decimal-numbers-cases/1' 'E3.3_INPUTS_AND_EXPECTED_EVENTS_ONLY' 24 12 8 4
 $e34=BuildCorpus (Join-Path $EngineRoot ($p+'e3-4/REA6.1B.2-E3.4-Punctuation-Operators-Directives-Cases.json')) 'sharnou-rea6-1b2-e3-4-punctuation-operators-directives-cases/1' 'E3.4_INPUTS_AND_EXPECTED_EVENTS_ONLY' 33 23 10 0
 $ov=[Collections.Generic.List[object]]::new()
 $ov.Add((ApplyOverlay $e32 'out_of_scope_number' '6964656e746966696572203137' @((NewEvent 1 0 10 1 1),(NewEvent 2 10 1 1 11),(NewEvent 6 11 0 1 12)) @((NewEvent 1 0 10 1 1),(NewEvent 2 10 1 1 11),(NewEvent 8 11 2 1 12),(NewEvent 5 13 0 1 14)) 'accepted_E3.2_to_E3.3_numeric_ownership'))
 $ov.Add((ApplyOverlay $e32 'out_of_scope_punctuation' '6964656e7469666965723b' @((NewEvent 1 0 10 1 1),(NewEvent 6 10 0 1 11)) @((NewEvent 1 0 10 1 1),(NewEvent 18 10 1 1 11),(NewEvent 5 11 0 1 12)) 'new_E3.2_to_E3.4_semicolon'))
 $ov.Add((ApplyOverlay $e32 'out_of_scope_operator' '6964656e7469666965722b6f74686572' @((NewEvent 1 0 10 1 1),(NewEvent 6 10 0 1 11)) @((NewEvent 1 0 10 1 1),(NewEvent 25 10 1 1 11),(NewEvent 1 11 5 1 12),(NewEvent 5 16 0 1 17)) 'new_E3.2_to_E3.4_unsupported_plus'))
 $ov.Add((ApplyOverlay $e32 'out_of_scope_directive' '23696620464f4f' @((NewEvent 6 0 0 1 1)) @((NewEvent 26 0 1 1 1),(NewEvent 27 1 2 1 2),(NewEvent 28 3 4 1 4),(NewEvent 5 7 0 1 8)) 'new_E3.2_to_E3.4_directive'))
 $ov.Add((ApplyOverlay $e32 'unclassified_slash' '612f62' @((NewEvent 1 0 1 1 1),(NewEvent 6 1 0 1 2)) @((NewEvent 1 0 1 1 1),(NewEvent 25 1 1 1 2),(NewEvent 1 2 1 1 3),(NewEvent 5 3 0 1 4)) 'new_E3.2_to_E3.4_unclassified_slash'))
 $ov.Add((ApplyOverlay $e33 'out_of_scope_dot' '2e' @((NewEvent 6 0 0 1 1)) @((NewEvent 19 0 1 1 1),(NewEvent 5 1 0 1 2)) 'new_E3.3_to_E3.4_dot'))
 $ov.Add((ApplyOverlay $e33 'out_of_scope_unary_minus' '2d37' @((NewEvent 6 0 0 1 1)) @((NewEvent 24 0 1 1 1),(NewEvent 8 1 1 1 2),(NewEvent 5 2 0 1 3)) 'new_E3.3_to_E3.4_minus_then_integer'))
 $ov.Add((ApplyOverlay $e33 'out_of_scope_left_paren' '28' @((NewEvent 6 0 0 1 1)) @((NewEvent 10 0 1 1 1),(NewEvent 5 1 0 1 2)) 'new_E3.3_to_E3.4_left_paren'))
 $ov.Add((ApplyOverlay $e33 'out_of_scope_comma_after_integer' '312c' @((NewEvent 8 0 1 1 1),(NewEvent 6 1 0 1 2)) @((NewEvent 8 0 1 1 1),(NewEvent 16 1 1 1 2),(NewEvent 5 2 0 1 3)) 'new_E3.3_to_E3.4_integer_then_comma'))
 $all=@($e32)+@($e33)+@($e34)
 if($all.Count-ne 81 -or @($all|ForEach-Object{$_.name}|Sort-Object -Unique).Count-ne 81 -or @($all|ForEach-Object{$_.sourceHex}|Sort-Object -Unique).Count-ne 80){throw 'Projection named/raw population differs from 81/80.'}
 if(@($all|Where-Object{$_.sourceHex-eq '2e'}).Count-ne 2){throw 'Intended duplicate dot row missing.'}
 $derived=ReadJson (Join-Path $EngineRoot ($p+'e3-5/REA6.1B.2-E3.5-Production-Response-Cases.json'))
 if($derived.schema-ne 'sharnou-rea61b2-e35-production-response-corpus/1' -or $derived.case_count-ne 81){throw 'Derived response corpus identity mismatch.'}
 $gold=@{};foreach($g in $derived.cases){$gold[[string]$g.case_id]=$g}
 $success=0;$diagnostics=0;$records=0
 foreach($c in $all){
  $tokens=[Collections.Generic.List[object]]::new();$diagnostic=$null
  foreach($e in @($c.events)){
   $k=[int]$e.kind
   if($k-eq 1){$tokens.Add([pscustomobject]@{kind=1;offset=$e.source_byte_offset;length=$e.source_byte_length;line=$e.line;column=$e.column})}
   elseif($k-ge 2 -and $k-le 4){continue}
   elseif($k-eq 5){$tokens.Add([pscustomobject]@{kind=0;offset=$e.source_byte_offset;length=$e.source_byte_length;line=$e.line;column=$e.column})}
   elseif($k-eq 6){throw "Unresolved OutOfScopeStop: $($c.name)"}
   elseif($k-eq 7){$diagnostic=$e;break}
   elseif($k-eq 8){$tokens.Add([pscustomobject]@{kind=2;offset=$e.source_byte_offset;length=$e.source_byte_length;line=$e.line;column=$e.column})}
   elseif($k-eq 9){$tokens.Add([pscustomobject]@{kind=3;offset=$e.source_byte_offset;length=$e.source_byte_length;line=$e.line;column=$e.column})}
   elseif($k-ge 10 -and $k-le 28){$tokens.Add([pscustomobject]@{kind=($k-6);offset=$e.source_byte_offset;length=$e.source_byte_length;line=$e.line;column=$e.column})}
   else{throw "Unexpected event kind $k"}
  }
  if($null-ne $diagnostic){
   $map=@{1=1;2=4;3=3;4=2};$d=[int]$diagnostic.diagnostic_id
   if(-not $map.ContainsKey($d)){throw "Unmapped E3 diagnostic $d"}
   $response=StatusResponse 1 $map[$d] $diagnostic.source_byte_offset $diagnostic.source_byte_length $diagnostic.line $diagnostic.column
   $diagnostics++
  }else{
   if($tokens.Count-eq 0 -or $tokens[$tokens.Count-1].kind-ne 0){throw "Projection missing final EOF: $($c.name)"}
   $response=SuccessResponse $tokens.ToArray();$success++;$records+=$tokens.Count
  }
  if(-not $gold.ContainsKey($c.name)){throw "Missing derived cross-check row $($c.name)"}
  $g=$gold[$c.name]
  if($g.source_hex-ne $c.sourceHex -or (($response.header -join ',')-ne (([uint32[]]$g.expected_header_fields)-join ','))){throw "Derived header/source cross-check failed: $($c.name)"}
  if((HashBytes $response.bytes)-ne $g.expected_response_sha256 -or (HashBytes $response.records)-ne $g.expected_token_records_sha256 -or $response.bytes.Length-ne $g.expected_response_bytes){throw "Derived response digest/length cross-check failed: $($c.name)"}
  $c|Add-Member -NotePropertyName response -NotePropertyValue $response -Force
 }
 if($success-ne 54 -or $diagnostics-ne 27 -or $records-ne 267 -or $ov.Count-ne 9){throw "Projection partition invalid $success/$diagnostics/$records"}
 return [pscustomobject]@{cases=$all;overlays=$ov.ToArray();success=$success;diagnostics=$diagnostics;records=$records}
}
