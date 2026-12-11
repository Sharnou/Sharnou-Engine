[CmdletBinding()]
param([string]$CompilerRoot,[string]$ProbeSource,[string]$ProductionSource,[string]$BaselineSource,[string]$CoreFixture,[string]$CandidateFixture,[string]$EvidenceRoot)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$CompilerPin='915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
$CoreSha='73efa97980efb1ba20e4ef701e8bfdfac26a69b09c9c50aca84417213fdf5f4c'
$CandidateSha='e6ad1041d02da18ca213864d7fe37b49389b49f5e3b202e6ec2d494cc263f470'
$BaselineSourceSha='9e49c084fc5bf86362f1631ffa1db846b1463f0c6f83f793db55c2a7af14cbed'
$BaselineSourceBlob='4f7fa39c7ee53861134f3150905aad449a46acf5'
$ProductionSourceBlob='0436d5baab75e04d1bf82d064a273f155fae0f00'
$compiler=Join-Path $CompilerRoot 'Stage0\SharnouCompiler.ps1'
$verifier=Join-Path $CompilerRoot 'Tools\SharnouPEVerify.ps1'
if(-not [Environment]::Is64BitProcess -or $env:RUNNER_OS-ne 'Windows'){throw 'A1 requires 64-bit Windows.'}
if(-not [BitConverter]::IsLittleEndian){throw 'A1 requires little-endian.'}
foreach($p in @($ProductionSource,$BaselineSource)){if(-not(Test-Path -LiteralPath $p -PathType Leaf)){throw "Missing A1 production-source input: $p"}}
function Sha([byte[]]$b){$h=[Security.Cryptography.SHA256]::Create();try{return ([BitConverter]::ToString($h.ComputeHash($b))).Replace('-','').ToLowerInvariant()}finally{$h.Dispose()}}
function FileSha([string]$p){$s=[IO.File]::OpenRead($p);$h=[Security.Cryptography.SHA256]::Create();try{return ([BitConverter]::ToString($h.ComputeHash($s))).Replace('-','').ToLowerInvariant()}finally{$h.Dispose();$s.Dispose()}}
function GitValue([string]$root,[string[]]$Arguments){$old=Get-Location;try{Set-Location $root;$v=& git.exe @Arguments 2>&1;if($LASTEXITCODE-ne 0){throw "git.exe failed $($Arguments -join ' '): $($v -join ' ')" };return (($v|Out-String).Trim())}finally{Set-Location $old}}
function Hex([string]$s){if([string]::IsNullOrEmpty($s)){return ,([byte[]]@())};return ,([Convert]::FromHexString($s))}
function Gen([object]$r){$p=Hex ([string]$r.prefix_hex);$u=Hex ([string]$r.repeat_byte_hex);$n=[int]$r.repeat_count;$b=[byte[]]::new($p.Length+$n);if($p.Length){[Buffer]::BlockCopy($p,0,$b,0,$p.Length)};for($i=0;$i-lt$n;$i++){$b[$p.Length+$i]=$u[0]};return ,$b}
function Pack([byte[]]$src,[object[]]$macros){
 $n=$macros.Count;$so=64+$n*16;$cur=$so+$src.Length;$records=[Collections.Generic.List[object]]::new();$spans=[Collections.Generic.List[byte[]]]::new()
 foreach($m in $macros){$a=Hex ([string]$m.name_hex);$b=Hex ([string]$m.definition_hex);$records.Add([pscustomobject]@{no=$cur;nb=$a.Length;do=($cur+$a.Length);db=$b.Length});$spans.Add($a);$spans.Add($b);$cur+=$a.Length+$b.Length}
 $ms=[IO.MemoryStream]::new();$w=[IO.BinaryWriter]::new($ms)
 try{$w.Write([UInt32]1347307603);$w.Write([UInt32]64);$w.Write([UInt32]65536);$w.Write([UInt32]0);$w.Write([UInt32]$cur);$w.Write([UInt32]$so);$w.Write([UInt32]$src.Length);$w.Write([UInt32]$(if($n){64}else{0}));$w.Write([UInt32]$n);$w.Write([UInt32]$(if($n){16}else{0}));for($i=0;$i-lt 6;$i++){$w.Write([UInt32]0)};foreach($r in $records){$w.Write([UInt32]$r.no);$w.Write([UInt32]$r.nb);$w.Write([UInt32]$r.do);$w.Write([UInt32]$r.db)};$w.Write($src);foreach($s in $spans){$w.Write($s)};$w.Flush();$body=$ms.ToArray()}finally{$w.Dispose();$ms.Dispose()}
 $outer=[byte[]]::new($body.Length+1);$outer[0]=0;[Buffer]::BlockCopy($body,0,$outer,1,$body.Length);return ,$outer
}
function CoreRequest([object]$v){if($v.request.PSObject.Properties.Name -contains 'hex'){return (Hex ([string]$v.request.hex))};if($v.request.kind-eq 'generated_request'){return (Pack (Gen $v.request.source_recipe) @($v.request.macro_records))};if($v.source.kind-eq 'hex'){$src=Hex ([string]$v.source.hex)}else{$src=Gen $v.source.generator};return (Pack $src @($v.macro_records))}
function CandidateRequest([object]$c){$e=$c.request.encoding;if($e.kind-eq 'hex'){return (Hex ([string]$e.hex))};$l=[Collections.Generic.List[byte]]::new();foreach($s in $e.segments){if($s.kind-eq 'hex'){$l.AddRange((Hex ([string]$s.hex)))}else{$u=Hex ([string]$s.byte_hex);for($i=0;$i-lt[int]$s.count;$i++){$l.Add($u[0])}}};return ,$l.ToArray()}
function U32([byte[]]$b,[int]$o){return [UInt64][BitConverter]::ToUInt32($b,$o)}
function Classify([byte[]]$b){
 if($b.Length-lt 5 -or $b[0]-ne 0 -or $b[1]-ne 83 -or $b[2]-ne 72 -or $b[3]-ne 78 -or $b[4]-ne 80){return [pscustomobject]@{c='LEGACY_DISPATCH';reason='tag absent'}}
 $n=[UInt64]($b.Length-1);if($n-gt 1100000){return [pscustomobject]@{c='RESOURCE_LIMIT';reason='body ceiling'}};if($n-lt 64){return [pscustomobject]@{c='INVALID_REQUEST';reason='short header'}}
 $f=[UInt64[]]::new(16);for($i=0;$i-lt 16;$i++){$f[$i]=U32 $b (1+$i*4)}
 $magic,$hb,$ver,$flags,$rb,$so,$sb,$mo,$mc,$stride,$r0,$r1,$r2,$r3,$r4,$r5=$f
 if($magic-ne 1347307603 -or $hb-ne 64 -or $ver-ne 65536 -or $flags-ne 0 -or $rb-ne $n -or ($r0-bor$r1-bor$r2-bor$r3-bor$r4-bor$r5)-ne 0){return [pscustomobject]@{c='INVALID_REQUEST';reason='fixed header'}}
 if($so-gt $rb -or $sb-gt ($rb-$so)){return [pscustomobject]@{c='INVALID_REQUEST';reason='source range'}}
 $se=$so+$sb;$te=[UInt64]0
 if($mc-gt 0){if($mo-gt $rb -or $mc-gt [UInt64][Math]::Floor(($rb-$mo)/16)){return [pscustomobject]@{c='INVALID_REQUEST';reason='table range'}};$te=$mo+$mc*16}
 $rows=[Collections.Generic.List[object]]::new();$limit=($mc-gt 32)-or($sb-gt 1048576)
 for($i=0;$i-lt[int]$mc;$i++){$at=[int](1+$mo+$i*16);$no=U32 $b $at;$nb=U32 $b ($at+4);$do=U32 $b ($at+8);$db=U32 $b ($at+12);if($no-gt$rb -or $nb-gt($rb-$no) -or $do-gt$rb -or $db-gt($rb-$do)){return [pscustomobject]@{c='INVALID_REQUEST';reason='record span'}};$ne=$no+$nb;$de=$do+$db;if($sb-gt 0){if($no-lt$se -and $ne-gt$so){return [pscustomobject]@{c='INVALID_REQUEST';reason='name/source overlap'}};if($do-lt$se -and $de-gt$so){return [pscustomobject]@{c='INVALID_REQUEST';reason='definition/source overlap'}}};if($nb-gt 256 -or $db-gt 1024){$limit=$true};$rows.Add([pscustomobject]@{no=$no;nb=$nb;do=$do;db=$db})}
 if($mc-eq 0){if($mo-ne 0 -or $stride-ne 0 -or $so-ne 64){return [pscustomobject]@{c='INVALID_REQUEST';reason='empty geometry'}}}else{if($mo-ne 64 -or $stride-ne 16 -or $so-ne $te){return [pscustomobject]@{c='INVALID_REQUEST';reason='nonempty geometry'}}}
 $cur=$se;foreach($r in $rows){if($r.no-ne$cur){return [pscustomobject]@{c='INVALID_REQUEST';reason='name cursor'}};$ne=$r.no+$r.nb;if($r.do-ne$ne){return [pscustomobject]@{c='INVALID_REQUEST';reason='definition cursor'}};$cur=$r.do+$r.db}
 if($cur-ne$rb){return [pscustomobject]@{c='INVALID_REQUEST';reason='trailing bytes'}};if($limit){return [pscustomobject]@{c='RESOURCE_LIMIT';reason='hard count/size limit'}}
 return [pscustomobject]@{c='VALID_CANONICAL';reason='canonical';request_bytes=[int]$rb;source_offset=[int]$so;source_bytes=[int]$sb;table_offset=[int]$mo;macro_count=[int]$mc;entry_bytes=[int]$stride;table_end=[int](64+$mc*16)}
}

function AuditEnvelope([string]$id,[string]$population,[byte[]]$b){
 $fields=[Collections.Generic.List[object]]::new();$ranges=[Collections.Generic.List[object]]::new();$steps=[Collections.Generic.List[object]]::new()
 $oracle=Classify $b;$classification=[string]$oracle.c;$bodyLength=[UInt64]($b.Length-1)
 $tag=($b.Length-ge 5-and$b[0]-eq 0-and$b[1]-eq 83-and$b[2]-eq 72-and$b[3]-eq 78-and$b[4]-eq 80)
 $steps.Add([pscustomobject]@{stage='transport';check='exact_00_SHNP_tag';passed=$tag;detail=$(if($tag){'00 53 48 4E 50'}else{'not tagged'})})
 if(-not$tag){return [pscustomobject]@{id=$id;population=$population;classification=$classification;classification_match=$true;request_bytes=$b.Length;request_sha256=(Sha $b);fields=@();ranges=@();steps=$steps.ToArray();first_failure='tag absent'}}
 $steps.Add([pscustomobject]@{stage='transport';check='body_ceiling';passed=($bodyLength-le 1100000);detail="body_bytes=$bodyLength;limit=1100000"})
 if($bodyLength-gt 1100000){return [pscustomobject]@{id=$id;population=$population;classification=$classification;classification_match=$true;request_bytes=$b.Length;request_sha256=(Sha $b);fields=@();ranges=@();steps=$steps.ToArray();first_failure='body ceiling'}}
 $steps.Add([pscustomobject]@{stage='header';check='complete_64_byte_header';passed=($bodyLength-ge 64);detail="body_bytes=$bodyLength"})
 if($bodyLength-lt 64){return [pscustomobject]@{id=$id;population=$population;classification=$classification;classification_match=$true;request_bytes=$b.Length;request_sha256=(Sha $b);fields=@();ranges=@();steps=$steps.ToArray();first_failure='short header'}}
 $names=@('Magic','HeaderBytes','AbiVersion','Flags','RequestBytes','SourceOffset','SourceBytes','MacroTableOffset','MacroCount','MacroEntryBytes','Reserved0','Reserved1','Reserved2','Reserved3','Reserved4','Reserved5')
 $v=[UInt64[]]::new(16)
 for($i=0;$i-lt 16;$i++){
  $v[$i]=U32 $b (1+$i*4)
  $signed=if($v[$i]-gt [UInt64]2147483647){-1}else{[int]$v[$i]}
  $fields.Add([pscustomobject]@{name=$names[$i];body_offset=$i*4;outer_offset=1+$i*4;unsigned_u32=$v[$i];sharnou_int32_value=$signed})
 }
 $magic,$hb,$ver,$flags,$rb,$so,$sb,$mo,$mc,$stride,$r0,$r1,$r2,$r3,$r4,$r5=$v
 $fixed=@(
  [pscustomobject]@{name='Magic';passed=($magic-eq 1347307603);value=$magic;required=1347307603},
  [pscustomobject]@{name='HeaderBytes';passed=($hb-eq 64);value=$hb;required=64},
  [pscustomobject]@{name='AbiVersion';passed=($ver-eq 65536);value=$ver;required=65536},
  [pscustomobject]@{name='Flags';passed=($flags-eq 0);value=$flags;required=0},
  [pscustomobject]@{name='RequestBytes';passed=($rb-eq $bodyLength);value=$rb;required=$bodyLength},
  [pscustomobject]@{name='Reserved0-5';passed=(($r0-bor$r1-bor$r2-bor$r3-bor$r4-bor$r5)-eq 0);value=@($r0,$r1,$r2,$r3,$r4,$r5);required=0}
 )
 foreach($x in $fixed){$steps.Add([pscustomobject]@{stage='header';check=$x.name;passed=$x.passed;value=$x.value;required=$x.required})}
 if(@($fixed|Where-Object{-not $_.passed}).Count-gt 0){return [pscustomobject]@{id=$id;population=$population;classification=$classification;classification_match=($classification-eq 'INVALID_REQUEST');request_bytes=$b.Length;request_sha256=(Sha $b);fields=$fields.ToArray();ranges=$ranges.ToArray();steps=$steps.ToArray();first_failure='fixed header'}}
 $soOk=($so-le$rb);$sbOk=$false;$sourceEnd=$null
 if($soOk){$remaining=$rb-$so;$sbOk=($sb-le$remaining);if($sbOk){$sourceEnd=$so+$sb}}
 $ranges.Add([pscustomobject]@{kind='source';offset=$so;length=$sb;container_bytes=$rb;offset_within_container=$soOk;length_within_remaining=$sbOk;end_offset=$sourceEnd;status=$(if($soOk-and$sbOk){'IN_RANGE'}else{'OUT_OF_RANGE'})})
 $steps.Add([pscustomobject]@{stage='source_range';check='offset_le_request_bytes';passed=$soOk;offset=$so;request_bytes=$rb})
 $steps.Add([pscustomobject]@{stage='source_range';check='length_le_request_bytes_minus_offset';passed=$sbOk;length=$sb;remaining=$(if($soOk){$rb-$so}else{$null})})
 if(-not($soOk-and$sbOk)){return [pscustomobject]@{id=$id;population=$population;classification=$classification;classification_match=($classification-eq 'INVALID_REQUEST');request_bytes=$b.Length;request_sha256=(Sha $b);fields=$fields.ToArray();ranges=$ranges.ToArray();steps=$steps.ToArray();first_failure='source range'}}
 $tableEnd=[UInt64]0
 if($mc-gt 0){
  $moOk=($mo-le$rb);$countOk=$false;$available=$null
  if($moOk){$available=[UInt64][Math]::Floor(($rb-$mo)/16);$countOk=($mc-le$available)}
  if($moOk-and$countOk){$tableEnd=$mo+$mc*16}
  $ranges.Add([pscustomobject]@{kind='macro_table';offset=$mo;entry_count=$mc;entry_stride=16;container_bytes=$rb;offset_within_container=$moOk;available_records=$available;count_le_remaining_div_16=$countOk;end_offset=$(if($moOk-and$countOk){$tableEnd}else{$null});status=$(if($moOk-and$countOk){'IN_RANGE'}else{'OUT_OF_RANGE'})})
  $steps.Add([pscustomobject]@{stage='macro_table_range';check='table_offset_le_request_bytes';passed=$moOk;offset=$mo;request_bytes=$rb})
  $steps.Add([pscustomobject]@{stage='macro_table_range';check='macro_count_le_remaining_bytes_div_16_before_multiply';passed=$countOk;macro_count=$mc;available_records=$available})
  if(-not($moOk-and$countOk)){return [pscustomobject]@{id=$id;population=$population;classification=$classification;classification_match=($classification-eq 'INVALID_REQUEST');request_bytes=$b.Length;request_sha256=(Sha $b);fields=$fields.ToArray();ranges=$ranges.ToArray();steps=$steps.ToArray();first_failure='table range'}}
 }
 $rows=[Collections.Generic.List[object]]::new();$limit=($mc-gt 32)-or($sb-gt 1048576)
 for($i=0;$i-lt[int]$mc;$i++){
  $at=[int](1+$mo+$i*16);$no=U32 $b $at;$nb=U32 $b ($at+4);$do=U32 $b ($at+8);$db=U32 $b ($at+12)
  $fields.Add([pscustomobject]@{name="Macro[$i].NameOffset";body_offset=64+$i*16;outer_offset=$at;unsigned_u32=$no;sharnou_int32_value=$(if($no-gt [UInt64]2147483647){-1}else{[int]$no})})
  $fields.Add([pscustomobject]@{name="Macro[$i].NameBytes";body_offset=68+$i*16;outer_offset=$at+4;unsigned_u32=$nb;sharnou_int32_value=$(if($nb-gt [UInt64]2147483647){-1}else{[int]$nb})})
  $fields.Add([pscustomobject]@{name="Macro[$i].DefinitionOffset";body_offset=72+$i*16;outer_offset=$at+8;unsigned_u32=$do;sharnou_int32_value=$(if($do-gt [UInt64]2147483647){-1}else{[int]$do})})
  $fields.Add([pscustomobject]@{name="Macro[$i].DefinitionBytes";body_offset=76+$i*16;outer_offset=$at+12;unsigned_u32=$db;sharnou_int32_value=$(if($db-gt [UInt64]2147483647){-1}else{[int]$db})})
  $noOk=($no-le$rb);$nbOk=$false;$doOk=($do-le$rb);$dbOk=$false;$ne=$null;$de=$null
  if($noOk){$nbOk=($nb-le($rb-$no));if($nbOk){$ne=$no+$nb}}
  if($doOk){$dbOk=($db-le($rb-$do));if($dbOk){$de=$do+$db}}
  $ranges.Add([pscustomobject]@{kind="macro[$i].name";offset=$no;length=$nb;container_bytes=$rb;offset_within_container=$noOk;length_le_remaining=$nbOk;end_offset=$ne;status=$(if($noOk-and$nbOk){'IN_RANGE'}else{'OUT_OF_RANGE'})})
  $ranges.Add([pscustomobject]@{kind="macro[$i].definition";offset=$do;length=$db;container_bytes=$rb;offset_within_container=$doOk;length_le_remaining=$dbOk;end_offset=$de;status=$(if($doOk-and$dbOk){'IN_RANGE'}else{'OUT_OF_RANGE'})})
  $steps.Add([pscustomobject]@{stage="macro[$i]_ranges";check='name_offset_and_length_subtraction_guard';passed=($noOk-and$nbOk);offset=$no;length=$nb})
  $steps.Add([pscustomobject]@{stage="macro[$i]_ranges";check='definition_offset_and_length_subtraction_guard';passed=($doOk-and$dbOk);offset=$do;length=$db})
  if(-not($noOk-and$nbOk-and$doOk-and$dbOk)){return [pscustomobject]@{id=$id;population=$population;classification=$classification;classification_match=($classification-eq 'INVALID_REQUEST');request_bytes=$b.Length;request_sha256=(Sha $b);fields=$fields.ToArray();ranges=$ranges.ToArray();steps=$steps.ToArray();first_failure='record span'}}
  $nameOverlap=($sb-gt 0-and$no-lt$sourceEnd-and$ne-gt$so);$definitionOverlap=($sb-gt 0-and$do-lt$sourceEnd-and$de-gt$so)
  $steps.Add([pscustomobject]@{stage="macro[$i]_overlap";check='name_source_half_open_overlap';passed=(-not$nameOverlap);source_start=$so;source_end=$sourceEnd;name_start=$no;name_end=$ne})
  $steps.Add([pscustomobject]@{stage="macro[$i]_overlap";check='definition_source_half_open_overlap';passed=(-not$definitionOverlap);source_start=$so;source_end=$sourceEnd;definition_start=$do;definition_end=$de})
  if($nameOverlap-or$definitionOverlap){return [pscustomobject]@{id=$id;population=$population;classification=$classification;classification_match=($classification-eq 'INVALID_REQUEST');request_bytes=$b.Length;request_sha256=(Sha $b);fields=$fields.ToArray();ranges=$ranges.ToArray();steps=$steps.ToArray();first_failure='source overlap'}}
  if($nb-gt 256-or$db-gt 1024){$limit=$true}
  $rows.Add([pscustomobject]@{name_offset=$no;name_bytes=$nb;definition_offset=$do;definition_bytes=$db;name_end=$ne;definition_end=$de})
 }
 if($mc-eq 0){$geometry=($mo-eq 0-and$stride-eq 0-and$so-eq 64)}else{$geometry=($mo-eq 64-and$stride-eq 16-and$so-eq $tableEnd)}
 $steps.Add([pscustomobject]@{stage='canonical_geometry';check='empty_or_nonempty_table_geometry';passed=$geometry;macro_count=$mc;table_offset=$mo;entry_stride=$stride;source_offset=$so;table_end=$tableEnd})
 if(-not$geometry){return [pscustomobject]@{id=$id;population=$population;classification=$classification;classification_match=($classification-eq 'INVALID_REQUEST');request_bytes=$b.Length;request_sha256=(Sha $b);fields=$fields.ToArray();ranges=$ranges.ToArray();steps=$steps.ToArray();first_failure='empty/nonempty geometry'}}
 $cursor=$sourceEnd
 foreach($r in $rows){
  $nameOrder=($r.name_offset-eq$cursor);$nameEnd=$r.name_offset+$r.name_bytes;$definitionOrder=($r.definition_offset-eq$nameEnd)
  $steps.Add([pscustomobject]@{stage='canonical_cursor';check='name_starts_at_cursor';passed=$nameOrder;expected_cursor=$cursor;actual_offset=$r.name_offset})
  $steps.Add([pscustomobject]@{stage='canonical_cursor';check='definition_starts_after_name';passed=$definitionOrder;expected_offset=$nameEnd;actual_offset=$r.definition_offset})
  if(-not($nameOrder-and$definitionOrder)){return [pscustomobject]@{id=$id;population=$population;classification=$classification;classification_match=($classification-eq 'INVALID_REQUEST');request_bytes=$b.Length;request_sha256=(Sha $b);fields=$fields.ToArray();ranges=$ranges.ToArray();steps=$steps.ToArray();first_failure='canonical cursor'}}
  $cursor=$r.definition_offset+$r.definition_bytes
 }
 $exactEnd=($cursor-eq$rb);$steps.Add([pscustomobject]@{stage='canonical_cursor';check='final_cursor_equals_request_bytes';passed=$exactEnd;final_cursor=$cursor;request_bytes=$rb})
 if(-not$exactEnd){return [pscustomobject]@{id=$id;population=$population;classification=$classification;classification_match=($classification-eq 'INVALID_REQUEST');request_bytes=$b.Length;request_sha256=(Sha $b);fields=$fields.ToArray();ranges=$ranges.ToArray();steps=$steps.ToArray();first_failure='trailing bytes'}}
 $steps.Add([pscustomobject]@{stage='resource_limits';check='macro_count_le_32';passed=($mc-le 32);macro_count=$mc;limit=32})
 $steps.Add([pscustomobject]@{stage='resource_limits';check='source_bytes_le_1048576';passed=($sb-le 1048576);source_bytes=$sb;limit=1048576})
 foreach($r in $rows){$steps.Add([pscustomobject]@{stage='resource_limits';check='macro_name_bytes_le_256';passed=($r.name_bytes-le 256);value=$r.name_bytes;limit=256});$steps.Add([pscustomobject]@{stage='resource_limits';check='macro_definition_bytes_le_1024';passed=($r.definition_bytes-le 1024);value=$r.definition_bytes;limit=1024})}
 return [pscustomobject]@{id=$id;population=$population;classification=$classification;classification_match=$true;request_bytes=$b.Length;request_sha256=(Sha $b);fields=$fields.ToArray();ranges=$ranges.ToArray();steps=$steps.ToArray();first_failure=$(if($limit){'resource limit after canonical structure'}else{$null})}
}
function PatchBodyU32([byte[]]$raw,[int]$bodyOffset,[UInt64]$value){
 $copy=[byte[]]::new($raw.Length);[Buffer]::BlockCopy($raw,0,$copy,0,$raw.Length)
 $encoded=[BitConverter]::GetBytes([UInt32]$value);[Buffer]::BlockCopy($encoded,0,$copy,1+$bodyOffset,4);return ,$copy
}

function SHP1([int]$code,[int]$pb,[int]$required,[byte[]]$payload){$m=[IO.MemoryStream]::new();$w=[IO.BinaryWriter]::new($m);try{$w.Write([UInt32]827344979);$w.Write([UInt32]36);$w.Write([UInt32]$code);for($i=0;$i-lt 4;$i++){$w.Write([UInt32]0)};$w.Write([UInt32]$pb);$w.Write([UInt32]$required);if($pb){$w.Write($payload)};$w.Flush();return ,$m.ToArray()}finally{$w.Dispose();$m.Dispose()}}
function B3A1Record([object]$e){$m=[IO.MemoryStream]::new();$w=[IO.BinaryWriter]::new($m);try{$w.Write([UInt32]826356546);$w.Write([UInt32]1);$w.Write([UInt32]$e.request_bytes);$w.Write([UInt32]$e.source_offset);$w.Write([UInt32]$e.source_bytes);$w.Write([UInt32]$e.table_offset);$w.Write([UInt32]$e.macro_count);$w.Write([UInt32]$e.entry_bytes);$w.Write([UInt32]$e.table_end);$w.Flush();return ,$m.ToArray()}finally{$w.Dispose();$m.Dispose()}}
function Span([int]$n,[byte]$fill=0xA5){$p=[Runtime.InteropServices.Marshal]::AllocHGlobal([Math]::Max(2,$n+2));$script:allocations.Add($p);[Runtime.InteropServices.Marshal]::WriteByte($p,0,[byte]0xA5);for($i=0;$i-lt$n;$i++){[Runtime.InteropServices.Marshal]::WriteByte($p,$i+1,$fill)};[Runtime.InteropServices.Marshal]::WriteByte($p,$n+1,[byte]0x5A);return [pscustomobject]@{Raw=$p;Pointer=[IntPtr]::Add($p,1);Length=$n}}
function Put([object]$s,[byte[]]$b){for($i=0;$i-lt$b.Length;$i++){[Runtime.InteropServices.Marshal]::WriteByte($s.Pointer,$i,$b[$i])}}
function GetSpan([object]$s){$b=[byte[]]::new($s.Length);for($i=0;$i-lt$s.Length;$i++){$b[$i]=[Runtime.InteropServices.Marshal]::ReadByte($s.Pointer,$i)};return ,$b}
function Equal([byte[]]$a,[byte[]]$b){if($a.Length-ne$b.Length){return $false};for($i=0;$i-lt$a.Length;$i++){if($a[$i]-ne$b[$i]){return $false}};return $true}
function Check([string]$n,[bool]$ok,[string]$d=''){$script:checks.Add([pscustomobject]@{name=$n;result=$(if($ok){'PASS'}else{'FAIL'});detail=$d});if(-not$ok){$script:failures.Add($n+': '+$d)}}
function NewAssembly([string]$name){
 $an=[Reflection.AssemblyName]::new($name)
 $method=[Reflection.Emit.AssemblyBuilder].GetMethod('DefineDynamicAssembly',[Reflection.BindingFlags]::Public -bor [Reflection.BindingFlags]::Static,$null,[Type[]]@([Reflection.AssemblyName],[Reflection.Emit.AssemblyBuilderAccess]),$null)
 if($null-ne $method){return $method.Invoke($null,[object[]]@($an,[Reflection.Emit.AssemblyBuilderAccess]::Run))}
 return [AppDomain]::CurrentDomain.DefineDynamicAssembly($an,[Reflection.Emit.AssemblyBuilderAccess]::Run)
}
function DelegateType{$ab=NewAssembly 'B3A1Delegate';$mb=$ab.DefineDynamicModule('M');$tb=$mb.DefineType('B3A1Call',[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Class -bor [Reflection.TypeAttributes]::Sealed,[MulticastDelegate]);$ca=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::RTSpecialName;$c=$tb.DefineConstructor($ca,[Reflection.CallingConventions]::Standard,[Type[]]@([object],[IntPtr]));$c.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed);$ia=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::Virtual;$i=$tb.DefineMethod('Invoke',$ia,[int],[Type[]]@([IntPtr],[UInt32],[IntPtr],[UInt32]));$i.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed);$ci=[Runtime.InteropServices.UnmanagedFunctionPointerAttribute].GetConstructor([Type[]]@([Runtime.InteropServices.CallingConvention]));$tb.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($ci,[object[]]@([Runtime.InteropServices.CallingConvention]::Winapi)));return $tb.CreateType()}
function InvokePair([System.Delegate]$f,[object]$a,[object]$b){return [int]$f.Invoke($a.Pointer,[UInt32]$a.Length,$b.Pointer,[UInt32]$b.Length)}

$null=New-Item -ItemType Directory -Force -Path $EvidenceRoot
$build=Join-Path $EvidenceRoot 'native';$null=New-Item -ItemType Directory -Force -Path $build
$script:checks=[Collections.Generic.List[object]]::new();$script:failures=[Collections.Generic.List[string]]::new();$script:allocations=[Collections.Generic.List[IntPtr]]::new();$module=[IntPtr]::Zero;$script:fieldAudits=[Collections.Generic.List[object]]::new();$script:adversarialLedger=[Collections.Generic.List[object]]::new()
try{
 $head=GitValue $CompilerRoot @('rev-parse','HEAD');$stageBlob=GitValue $CompilerRoot @('rev-parse','HEAD:Stage0/SharnouCompiler.ps1')
 Check 'Pinned compiler exact commit' ($head-eq$CompilerPin) $head
 Check 'Pinned Stage0 source blob' ($stageBlob-eq '23d0dd2a99093f25abae5cc4bf1829f7f0e6a469') $stageBlob
 $cb=[IO.File]::ReadAllBytes($CoreFixture);$db=[IO.File]::ReadAllBytes($CandidateFixture)
 Check 'Exact core input SHA' ((Sha $cb)-eq$CoreSha) (Sha $cb);Check 'Exact B3RE input SHA' ((Sha $db)-eq$CandidateSha) (Sha $db)
 $baselineBytes=[IO.File]::ReadAllBytes($BaselineSource);$productionBytes=[IO.File]::ReadAllBytes($ProductionSource)
 Check 'Exact E4-C baseline source SHA-256' ((Sha $baselineBytes)-eq $BaselineSourceSha) (Sha $baselineBytes)
 Check 'E4-C baseline source Git blob identity' ((GitValue (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $BaselineSource))) @('rev-parse','HEAD:tests/rea6-1b2/e4/Sharnou-E4A-Lexer.sharnou'))-eq $BaselineSourceBlob) $BaselineSourceBlob
 Check 'A1 production candidate source exact Git blob' ((GitValue (Split-Path -Parent (Split-Path -Parent (Split-Path -Parent $ProductionSource))) @('rev-parse','HEAD:tests/rea6-1b2/b3/a1/production/B3A1-Production-Candidate.sharnou'))-eq $ProductionSourceBlob) $ProductionSourceBlob
 if(-not([Text.Encoding]::UTF8.GetString($productionBytes).Contains('fn B3A1Classify('))){throw 'Production candidate source does not contain the private B3A1 envelope classifier.'}
 if([Text.Encoding]::UTF8.GetString($productionBytes).Contains('export fn B3A1Validate(')){throw 'Production candidate source must not export the A1 test wrapper.'}

 $dll=Join-Path $build 'B3A1-EnvelopeProbe.dll';$compileLog=Join-Path $build 'compile.log';$old=Get-Location
 try{Set-Location $CompilerRoot;$o=& $compiler -Source $ProbeSource -Output $dll -OutputKind DynamicLibrary *>&1;$o|Out-File -LiteralPath $compileLog -Encoding utf8;if(-not(Test-Path -LiteralPath $dll -PathType Leaf)){throw "Compiler emitted no DLL: $($o -join ' ') "}}finally{Set-Location $old}

 $productionDll=Join-Path $build 'Sharnou-A1-Candidate.dll'
 $productionCompileLog=Join-Path $build 'production-candidate-compile.log'
 $old=Get-Location
 try{
  Set-Location $CompilerRoot
  $prodOut=& $compiler -Source $ProductionSource -Output $productionDll -OutputKind DynamicLibrary *>&1
  $prodOut|Out-File -LiteralPath $productionCompileLog -Encoding utf8
  if(-not(Test-Path -LiteralPath $productionDll -PathType Leaf)){throw "Compiler emitted no A1 production candidate: $($prodOut -join ' ')"}
 }finally{Set-Location $old}
 $productionPeLog=Join-Path $build 'production-candidate-pe.log'
 try{
  Set-Location $CompilerRoot
  $prodVerify=& $verifier -Path $productionDll -ImageKind DynamicLibrary *>&1
  $prodVerify|Out-File -LiteralPath $productionPeLog -Encoding utf8
  if(($prodVerify-join [Environment]::NewLine)-notmatch 'PE verifier: PASS'){throw 'A1 production candidate PE verifier failed.'}
 }finally{Set-Location $old}
 $peLog=Join-Path $build 'pe.log';try{Set-Location $CompilerRoot;$o=& $verifier -Path $dll -ImageKind DynamicLibrary *>&1;$o|Out-File -LiteralPath $peLog -Encoding utf8;if(($o-join [Environment]::NewLine)-notmatch 'PE verifier: PASS'){throw 'A1 PE verifier failure'}}finally{Set-Location $old}
 $dllBytes=[IO.File]::ReadAllBytes($dll);$pe=[BitConverter]::ToInt32($dllBytes,0x3C);$machine=[BitConverter]::ToUInt16($dllBytes,$pe+4);$optSize=[BitConverter]::ToUInt16($dllBytes,$pe+20);$opt=$pe+24;$magic=[BitConverter]::ToUInt16($dllBytes,$opt);$dirs=[BitConverter]::ToUInt32($dllBytes,$opt+108)
 $impRva=[BitConverter]::ToUInt32($dllBytes,$opt+120);$impSize=[BitConverter]::ToUInt32($dllBytes,$opt+124);$iatRva=[BitConverter]::ToUInt32($dllBytes,$opt+208);$iatSize=[BitConverter]::ToUInt32($dllBytes,$opt+212);$excRva=[BitConverter]::ToUInt32($dllBytes,$opt+136);$excSize=[BitConverter]::ToUInt32($dllBytes,$opt+140);$tlsRva=[BitConverter]::ToUInt32($dllBytes,$opt+184);$tlsSize=[BitConverter]::ToUInt32($dllBytes,$opt+188);$boundRva=[BitConverter]::ToUInt32($dllBytes,$opt+200);$boundSize=[BitConverter]::ToUInt32($dllBytes,$opt+204);$delayRva=[BitConverter]::ToUInt32($dllBytes,$opt+216);$delaySize=[BitConverter]::ToUInt32($dllBytes,$opt+220);$clrRva=[BitConverter]::ToUInt32($dllBytes,$opt+224);$clrSize=[BitConverter]::ToUInt32($dllBytes,$opt+228)
 Check 'A1 DLL AMD64 PE32+' ($machine-eq 0x8664 -and $magic-eq 0x20B) "machine=$machine magic=$magic"
 Check 'A1 DLL import/IAT/TLS/bound/delay/CLR directories are all zero' (($impRva-bor$impSize-bor$iatRva-bor$iatSize-bor$tlsRva-bor$tlsSize-bor$boundRva-bor$boundSize-bor$delayRva-bor$delaySize-bor$clrRva-bor$clrSize)-eq 0) "import=$impRva/$impSize IAT=$iatRva/$iatSize TLS=$tlsRva/$tlsSize bound=$boundRva/$boundSize delay=$delayRva/$delaySize CLR=$clrRva/$clrSize"
 Check 'A1 DLL exception directory has complete runtime-function rows' ($excRva-gt 0 -and $excSize-gt 0 -and $excSize%12-eq 0 -and $excSize/12-eq 7) "exceptionRva=$excRva exceptionSize=$excSize runtimeFunctions=$($excSize/12)"
 $sidecar=$dll+'.unwindinfo.bin';if(-not(Test-Path -LiteralPath $sidecar)){throw 'Missing unwind sidecar'};$side=[IO.File]::ReadAllBytes($sidecar)
 $sectionCount=[BitConverter]::ToUInt16($dllBytes,$pe+6);$sectionsStart=$opt+$optSize;$xdata=$null;$idata=$null;$exportName=''
 for($i=0;$i-lt$sectionCount;$i++){$x=$sectionsStart+$i*40;$name=[Text.Encoding]::ASCII.GetString($dllBytes,$x,8).Trim([char]0);$vs=[BitConverter]::ToUInt32($dllBytes,$x+8);$raw=[BitConverter]::ToUInt32($dllBytes,$x+20);$rs=[BitConverter]::ToUInt32($dllBytes,$x+16);if($name-eq '.xdata'){$xdata=[byte[]]::new([int]$vs);[Buffer]::BlockCopy($dllBytes,[int]$raw,$xdata,0,[int]$vs)};if($name-eq '.idata'){$idata=$dllBytes[[int]$raw..([int]($raw+$rs-1))]}}
 Check 'Embedded xdata exactly matches emitted unwind sidecar' ($null-ne$xdata -and (Equal $xdata $side)) "xdata=$($xdata.Length) sidecar=$($side.Length)"
 Check 'Probe idata is zero-filled' ($null-ne$idata -and $idata.Length-eq 512 -and (@($idata|Where-Object{$_-ne 0}).Count-eq 0)) 'The probe DLL must not have sidecar imports.'
 $expRva=[BitConverter]::ToUInt32($dllBytes,$opt+112);$expSize=[BitConverter]::ToUInt32($dllBytes,$opt+116)
 if($expRva-gt 0){$secRows=@();for($i=0;$i-lt$sectionCount;$i++){$x=$sectionsStart+$i*40;$secRows+= [pscustomobject]@{va=[BitConverter]::ToUInt32($dllBytes,$x+12);vs=[BitConverter]::ToUInt32($dllBytes,$x+8);rs=[BitConverter]::ToUInt32($dllBytes,$x+16);raw=[BitConverter]::ToUInt32($dllBytes,$x+20)}};$ep=$null;foreach($s in $secRows){if($expRva-ge$s.va -and $expRva-lt($s.va+[Math]::Max($s.vs,$s.rs))){$ep=[int]($s.raw+($expRva-$s.va))}};if($null-ne$ep){$nameCount=[BitConverter]::ToUInt32($dllBytes,$ep+24);$nameArray=[BitConverter]::ToUInt32($dllBytes,$ep+32);$nameAt=$null;foreach($s in $secRows){if($nameArray-ge$s.va -and $nameArray-lt($s.va+[Math]::Max($s.vs,$s.rs))){$nameAt=[int]($s.raw+($nameArray-$s.va))}};if($null-ne$nameAt -and $nameCount-eq 1){$rva=[BitConverter]::ToUInt32($dllBytes,$nameAt);foreach($s in $secRows){if($rva-ge$s.va -and $rva-lt($s.va+[Math]::Max($s.vs,$s.rs))){$at=[int]($s.raw+($rva-$s.va));$end=$at;while($end-lt$dllBytes.Length -and $dllBytes[$end]-ne 0){$end++};$exportName=[Text.Encoding]::ASCII.GetString($dllBytes,$at,$end-$at)}}}}}
 Check 'Only the test-only B3A1Validate export exists' ($nameCount-eq 1 -and $exportName-eq 'B3A1Validate') $exportName

 # The actual E4-C-descendant candidate contains the A1 helper code but retains
 # the sole established public Lexer export. It is not loaded or called here.
 $prodBytes=[IO.File]::ReadAllBytes($productionDll)
 $prodPe=[BitConverter]::ToInt32($prodBytes,0x3C)
 $prodMachine=[BitConverter]::ToUInt16($prodBytes,$prodPe+4)
 $prodSections=[BitConverter]::ToUInt16($prodBytes,$prodPe+6)
 $prodChars=[BitConverter]::ToUInt16($prodBytes,$prodPe+22)
 $prodOptSize=[BitConverter]::ToUInt16($prodBytes,$prodPe+20)
 $prodOpt=$prodPe+24
 $prodMagic=[BitConverter]::ToUInt16($prodBytes,$prodOpt)
 $prodDirs=[BitConverter]::ToUInt32($prodBytes,$prodOpt+108)
 $prodImpRva=[BitConverter]::ToUInt32($prodBytes,$prodOpt+120);$prodImpSize=[BitConverter]::ToUInt32($prodBytes,$prodOpt+124)
 $prodExcRva=[BitConverter]::ToUInt32($prodBytes,$prodOpt+136);$prodExcSize=[BitConverter]::ToUInt32($prodBytes,$prodOpt+140)
 $prodTlsRva=[BitConverter]::ToUInt32($prodBytes,$prodOpt+184);$prodTlsSize=[BitConverter]::ToUInt32($prodBytes,$prodOpt+188)
 $prodBoundRva=[BitConverter]::ToUInt32($prodBytes,$prodOpt+200);$prodBoundSize=[BitConverter]::ToUInt32($prodBytes,$prodOpt+204)
 $prodIatRva=[BitConverter]::ToUInt32($prodBytes,$prodOpt+208);$prodIatSize=[BitConverter]::ToUInt32($prodBytes,$prodOpt+212)
 $prodDelayRva=[BitConverter]::ToUInt32($prodBytes,$prodOpt+216);$prodDelaySize=[BitConverter]::ToUInt32($prodBytes,$prodOpt+220)
 $prodClrRva=[BitConverter]::ToUInt32($prodBytes,$prodOpt+224);$prodClrSize=[BitConverter]::ToUInt32($prodBytes,$prodOpt+228)
 $prodSectionsStart=$prodOpt+$prodOptSize;$prodSectionRows=@()
 for($i=0;$i-lt$prodSections;$i++){
  $x=$prodSectionsStart+$i*40
  $prodName=[Text.Encoding]::ASCII.GetString($prodBytes,$x,8).Trim([char]0)
  $prodVs=[BitConverter]::ToUInt32($prodBytes,$x+8);$prodVa=[BitConverter]::ToUInt32($prodBytes,$x+12)
  $prodRs=[BitConverter]::ToUInt32($prodBytes,$x+16);$prodRaw=[BitConverter]::ToUInt32($prodBytes,$x+20)
  $prodSectionRows += [pscustomobject]@{name=$prodName;vs=$prodVs;va=$prodVa;rs=$prodRs;raw=$prodRaw}
 }
 function Production-RvaOffset([byte[]]$image,[object[]]$sections,[UInt32]$rva){
  foreach($s in $sections){
   if($rva -ge $s.va -and $rva -lt ($s.va+[Math]::Max($s.vs,$s.rs))){
    $delta=[UInt64]$rva-[UInt64]$s.va
    if($delta -ge $s.rs){throw 'Production candidate RVA points to virtual-only data.'}
    $offset=[UInt64]$s.raw+$delta
    if($offset -ge $image.Length){throw 'Production candidate RVA lies outside image.'}
    return [int]$offset
   }
  }
  throw 'Production candidate RVA is unmapped.'
 }
 $prodExports=@();$prodExportCount=0
 $prodExportRva=[BitConverter]::ToUInt32($prodBytes,$prodOpt+112)
 $prodExportSize=[BitConverter]::ToUInt32($prodBytes,$prodOpt+116)
 if($prodExportRva -gt 0 -and $prodExportSize -ge 40){
  $eo=Production-RvaOffset $prodBytes $prodSectionRows $prodExportRva
  $prodFunctionCount=[BitConverter]::ToUInt32($prodBytes,$eo+20)
  $prodExportCount=[BitConverter]::ToUInt32($prodBytes,$eo+24)
  $fnRva=[BitConverter]::ToUInt32($prodBytes,$eo+28)
  $nmRva=[BitConverter]::ToUInt32($prodBytes,$eo+32)
  $ordRva=[BitConverter]::ToUInt32($prodBytes,$eo+36)
  for($i=0;$i-lt$prodExportCount;$i++){
   $nameRva=[BitConverter]::ToUInt32($prodBytes,(Production-RvaOffset $prodBytes $prodSectionRows $nmRva)+$i*4)
   $nameAt=Production-RvaOffset $prodBytes $prodSectionRows $nameRva
   $nameEnd=$nameAt;while($nameEnd -lt $prodBytes.Length -and $prodBytes[$nameEnd] -ne 0){$nameEnd++}
   if($nameEnd -ge $prodBytes.Length){throw 'Unterminated production export name.'}
   $name=[Text.Encoding]::ASCII.GetString($prodBytes,$nameAt,$nameEnd-$nameAt)
   $ordinal=[BitConverter]::ToUInt16($prodBytes,(Production-RvaOffset $prodBytes $prodSectionRows $ordRva)+$i*2)
   if($ordinal -ge $prodFunctionCount){throw 'Production export ordinal index is invalid.'}
   $target=[BitConverter]::ToUInt32($prodBytes,(Production-RvaOffset $prodBytes $prodSectionRows $fnRva)+$ordinal*4)
   $prodExports += [pscustomobject]@{name=$name;rva=$target}
  }
 }
 $prodPdata=$prodSectionRows|Where-Object name -eq '.pdata'|Select-Object -First 1
 $prodXdata=$prodSectionRows|Where-Object name -eq '.xdata'|Select-Object -First 1
 $prodIdata=$prodSectionRows|Where-Object name -eq '.idata'|Select-Object -First 1
 $prodIdataBytes=$null;$prodIdataZero=$false
 if($null -ne $prodIdata){$prodIdataBytes=$prodBytes[[int]$prodIdata.raw..([int]($prodIdata.raw+$prodIdata.rs-1))];$prodIdataZero=(@($prodIdataBytes|Where-Object{$_ -ne 0}).Count -eq 0)}
 $prodSidecar=$productionDll+'.unwindinfo.bin'
 if(-not(Test-Path -LiteralPath $prodSidecar)){throw 'Production candidate unwind sidecar missing.'}
 $prodSidecarBytes=[IO.File]::ReadAllBytes($prodSidecar)
 $prodEmbeddedXdata=$null
 if($null -ne $prodXdata){$prodEmbeddedXdata=[byte[]]::new([int]$prodXdata.vs);[Buffer]::BlockCopy($prodBytes,[int]$prodXdata.raw,$prodEmbeddedXdata,0,[int]$prodXdata.vs)}
 Check 'Production candidate is AMD64 PE32+ DLL' ($prodMachine -eq 0x8664 -and $prodMagic -eq 0x20B -and ($prodChars -band 0x2000) -ne 0) "machine=$prodMachine magic=$prodMagic characteristics=$prodChars"
 Check 'Production candidate retains exactly the original Lexer public export' ($prodExportCount -eq 1 -and $prodExports.Count -eq 1 -and $prodExports[0].name -eq 'Lexer') (($prodExports|ConvertTo-Json -Compress))
 Check 'Production candidate has no import/IAT/TLS/bound/delay/CLR dependencies' (($prodImpRva-bor$prodImpSize-bor$prodIatRva-bor$prodIatSize-bor$prodTlsRva-bor$prodTlsSize-bor$prodBoundRva-bor$prodBoundSize-bor$prodDelayRva-bor$prodDelaySize-bor$prodClrRva-bor$prodClrSize)-eq 0) ''
 Check 'Production candidate retains zero-filled 512-byte .idata' ($null -ne $prodIdata -and $prodIdataBytes.Length -eq 512 -and $prodIdataZero) ''
 Check 'Production candidate exception table maps exactly to .pdata' ($null -ne $prodPdata -and $prodExcRva -eq $prodPdata.va -and $prodExcSize -eq $prodPdata.vs -and $prodExcSize -gt 0 -and $prodExcSize%12 -eq 0) "exception=$prodExcRva/$prodExcSize pdata=$($prodPdata.va)/$($prodPdata.vs)"
 Check 'Production candidate embedded .xdata exactly matches unwind sidecar' ($null -ne $prodEmbeddedXdata -and (Equal $prodEmbeddedXdata $prodSidecarBytes)) "embedded=$($prodEmbeddedXdata.Length) sidecar=$($prodSidecarBytes.Length)"
 Check 'Production candidate contains native A1 parser code beyond E4-C function table' ($prodExcSize/12 -gt 13) "runtimeFunctions=$($prodExcSize/12)"
 $productionAudit=[ordered]@{
  bytes=$prodBytes.Length;sha256=(FileSha $productionDll)
  source_bytes=$productionBytes.Length;source_sha256=(Sha $productionBytes)
  source_git_blob=$ProductionSourceBlob;baseline_source_sha256=(Sha $baselineBytes)
  baseline_source_git_blob=$BaselineSourceBlob
  machine=$prodMachine;pe32_plus=($prodMagic -eq 0x20B);sections=@($prodSectionRows|ForEach-Object name)
  exports=@($prodExports|ForEach-Object name)
  directories=[ordered]@{
   import=@($prodImpRva,$prodImpSize);iat=@($prodIatRva,$prodIatSize)
   tls=@($prodTlsRva,$prodTlsSize);bound_import=@($prodBoundRva,$prodBoundSize)
   delay_import=@($prodDelayRva,$prodDelaySize);clr=@($prodClrRva,$prodClrSize)
   exception=@($prodExcRva,$prodExcSize)
  }
  idata_bytes=if($null -ne $prodIdata){$prodIdataBytes.Length}else{0}
  idata_zero=$prodIdataZero;runtime_function_count=[int]($prodExcSize/12)
  xdata_bytes=$prodEmbeddedXdata.Length;xdata_sha256=(Sha $prodEmbeddedXdata)
  unwind_sidecar_bytes=$prodSidecarBytes.Length;unwind_sidecar_sha256=(Sha $prodSidecarBytes)
 }


 $isolated=Join-Path $build 'isolated';$null=New-Item -ItemType Directory -Force -Path $isolated;$isolatedDll=Join-Path $isolated 'B3A1-EnvelopeProbe.dll';Copy-Item -LiteralPath $dll -Destination $isolatedDll
 $files=@(Get-ChildItem -LiteralPath $isolated -Force);Check 'Isolated runtime directory contains only the test DLL' ($files.Count-eq 1 -and $files[0].Name-eq 'B3A1-EnvelopeProbe.dll') ($files.Name-join ',')
 $dt=DelegateType;$module=[IntPtr][Runtime.InteropServices.NativeLibrary]::Load([string]$isolatedDll);$addr=[IntPtr][Runtime.InteropServices.NativeLibrary]::GetExport($module,'B3A1Validate');$fn=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($addr,$dt)

 $core=Get-Content -LiteralPath $CoreFixture -Raw|ConvertFrom-Json -Depth 100;$delta=Get-Content -LiteralPath $CandidateFixture -Raw|ConvertFrom-Json -Depth 100
 $ledger=[Collections.Generic.List[object]]::new();$classCounts=@{INVALID_REQUEST=0;VALID_CANONICAL=0;RESOURCE_LIMIT=0;LEGACY_DISPATCH=0}
 foreach($v in $core.vectors){
  $raw=[byte[]](CoreRequest $v);$problems=[Collections.Generic.List[string]]::new()
  if($raw.Length-ne [int]$v.request.outer_bytes){$problems.Add('request length mismatch')};if((Sha $raw)-ne [string]$v.request.sha256){$problems.Add('request hash mismatch')}
  $expect=Classify $raw;$audit=AuditEnvelope $v.id 'B3O_CORE' $raw;$script:fieldAudits.Add($audit);if(-not$audit.classification_match){$problems.Add('field/range audit classification mismatch')};$classCounts[$expect.c]++
  $a=Span $raw.Length 0;Put $a $raw;$b=Span 4096 0xA5;$before=GetSpan $a;$ret=InvokePair $fn $a $b;$out=GetSpan $b
  if($expect.c-eq 'INVALID_REQUEST'){$want=SHP1 2 21 57 ([Text.Encoding]::ASCII.GetBytes('SHNP1 invalid request'))}elseif($expect.c-eq 'RESOURCE_LIMIT'){$want=SHP1 1 0 0 ([byte[]]@())}else{$want=B3A1Record $expect}
  $actual=[byte[]]::new($want.Length);[Buffer]::BlockCopy($out,0,$actual,0,$want.Length)
  if($ret-ne 0){$problems.Add("transport=$ret")};if(-not(Equal $actual $want)){$problems.Add('native bytes differ from independent host oracle')};$tailClean=$true;for($k=$want.Length;$k-lt$out.Length;$k++){if($out[$k]-ne 0xA5){$tailClean=$false;break}};if(-not$tailClean){$problems.Add('native output modified bytes beyond declared response')};if(-not(Equal (GetSpan $a) $before)){$problems.Add('input mutated')}
  if([Runtime.InteropServices.Marshal]::ReadByte($a.Raw,0)-ne 0xA5 -or [Runtime.InteropServices.Marshal]::ReadByte($a.Raw,$a.Length+1)-ne 0x5A){$problems.Add('input guard changed')}
  if([Runtime.InteropServices.Marshal]::ReadByte($b.Raw,0)-ne 0xA5 -or [Runtime.InteropServices.Marshal]::ReadByte($b.Raw,$b.Length+1)-ne 0x5A){$problems.Add('output guard changed')}
  $d=if($problems.Count-eq 0){'ACCEPT'}else{'REVISE'};$ledger.Add([pscustomobject]@{id=$v.id;population='B3O_CORE';classification=$expect.c;disposition=$d;transport=$ret;request_bytes=$raw.Length;request_sha256=(Sha $raw);output_bytes=$want.Length;output_sha256=(Sha $want);discrepancies=$problems.ToArray()})
  foreach($p in $problems){$script:failures.Add($v.id+': '+$p)};$script:checks.Add([pscustomobject]@{name=$v.id;result=$d;detail=$expect.c})
 }
 foreach($c in $delta.cases){
  $raw=[byte[]](CandidateRequest $c);$problems=[Collections.Generic.List[string]]::new()
  if($raw.Length-ne [int]$c.request.outer_bytes){$problems.Add('request length mismatch')};if((Sha $raw)-ne [string]$c.request.sha256){$problems.Add('request hash mismatch')}
  $expect=Classify $raw;$audit=AuditEnvelope $c.id 'B3RE_CANDIDATE' $raw;$script:fieldAudits.Add($audit);if(-not$audit.classification_match){$problems.Add('field/range audit classification mismatch')};$classCounts[$expect.c]++
  if($c.request.structure.classification -and $c.request.structure.classification-ne $expect.c){$problems.Add('frozen B3RE class mismatch')}
  $a=Span $raw.Length 0;Put $a $raw;$b=Span 4096 0xA5;$before=GetSpan $a;$ret=InvokePair $fn $a $b;$out=GetSpan $b
  if($expect.c-eq 'INVALID_REQUEST'){$want=SHP1 2 21 57 ([Text.Encoding]::ASCII.GetBytes('SHNP1 invalid request'))}elseif($expect.c-eq 'RESOURCE_LIMIT'){$want=SHP1 1 0 0 ([byte[]]@())}else{$want=B3A1Record $expect}
  $actual=[byte[]]::new($want.Length);[Buffer]::BlockCopy($out,0,$actual,0,$want.Length)
  if($ret-ne 0){$problems.Add("transport=$ret")};if(-not(Equal $actual $want)){$problems.Add('native output differs from independent oracle')};$tailClean=$true;for($k=$want.Length;$k-lt$out.Length;$k++){if($out[$k]-ne 0xA5){$tailClean=$false;break}};if(-not$tailClean){$problems.Add('native output modified bytes beyond declared response')};if(-not(Equal (GetSpan $a) $before)){$problems.Add('input mutated')}
  if([Runtime.InteropServices.Marshal]::ReadByte($a.Raw,0)-ne 0xA5 -or [Runtime.InteropServices.Marshal]::ReadByte($a.Raw,$a.Length+1)-ne 0x5A){$problems.Add('input canary changed')}
  if([Runtime.InteropServices.Marshal]::ReadByte($b.Raw,0)-ne 0xA5 -or [Runtime.InteropServices.Marshal]::ReadByte($b.Raw,$b.Length+1)-ne 0x5A){$problems.Add('output canary changed')}
  $d=if($problems.Count-eq 0){'ACCEPT'}else{'REVISE'};$ledger.Add([pscustomobject]@{id=$c.id;population='B3RE_CANDIDATE';classification=$expect.c;disposition=$d;transport=$ret;request_bytes=$raw.Length;request_sha256=(Sha $raw);output_bytes=$want.Length;output_sha256=(Sha $want);discrepancies=$problems.ToArray()})
  foreach($p in $problems){$script:failures.Add($c.id+': '+$p)};$script:checks.Add([pscustomobject]@{name=$c.id;result=$d;detail=$expect.c})
 }

 
 $emptyRequest=Pack ([byte[]]@()) ([object[]]@())
 $oneMacro=Pack ([byte[]]@()) ([object[]]@([pscustomobject]@{name_hex='4E';definition_hex='44'}))
 $emptyMacro=Pack ([byte[]]@()) ([object[]]@([pscustomobject]@{name_hex='';definition_hex=''}))
 $sourceAndMacro=Pack ([byte[]]@(83)) ([object[]]@([pscustomobject]@{name_hex='4E';definition_hex='44'}))
 $exactSourceEnd=Pack ([byte[]]@(83)) ([object[]]@())
 $advVectors=[Collections.Generic.List[object]]::new()
 $advVectors.Add([pscustomobject]@{id='A1X_SOURCE_OFFSET_U32_MAX';raw=(PatchBodyU32 (PatchBodyU32 $emptyRequest 20 ([UInt32]::MaxValue)) 24 1)})
 $advVectors.Add([pscustomobject]@{id='A1X_SOURCE_LENGTH_U32_MAX';raw=(PatchBodyU32 $emptyRequest 24 ([UInt32]::MaxValue))})
 $advVectors.Add([pscustomobject]@{id='A1X_TABLE_OFFSET_U32_MAX';raw=(PatchBodyU32 (PatchBodyU32 $emptyRequest 28 ([UInt32]::MaxValue)) 32 1)})
 $advVectors.Add([pscustomobject]@{id='A1X_TABLE_COUNT_MULTIPLY_GUARD';raw=(PatchBodyU32 (PatchBodyU32 (PatchBodyU32 $emptyRequest 28 64) 32 ([UInt32]::MaxValue)) 36 16)})
 $advVectors.Add([pscustomobject]@{id='A1X_TABLE_COUNT_ONE_PAST_AVAILABLE';raw=(PatchBodyU32 $oneMacro 32 2)})
 $advVectors.Add([pscustomobject]@{id='A1X_NAME_OFFSET_U32_MAX';raw=(PatchBodyU32 $oneMacro 64 ([UInt32]::MaxValue))})
 $advVectors.Add([pscustomobject]@{id='A1X_NAME_LENGTH_U32_MAX';raw=(PatchBodyU32 $oneMacro 68 ([UInt32]::MaxValue))})
 $advVectors.Add([pscustomobject]@{id='A1X_DEFINITION_OFFSET_U32_MAX';raw=(PatchBodyU32 $oneMacro 72 ([UInt32]::MaxValue))})
 $advVectors.Add([pscustomobject]@{id='A1X_DEFINITION_LENGTH_U32_MAX';raw=(PatchBodyU32 $oneMacro 76 ([UInt32]::MaxValue))})
 $advVectors.Add([pscustomobject]@{id='A1X_NAME_SOURCE_OVERLAP';raw=(PatchBodyU32 $sourceAndMacro 64 80)})
 $advVectors.Add([pscustomobject]@{id='A1X_DEFINITION_SOURCE_OVERLAP';raw=(PatchBodyU32 $sourceAndMacro 72 80)})
 $advVectors.Add([pscustomobject]@{id='A1X_EMPTY_NAME_AND_DEFINITION';raw=$emptyMacro})
 $advVectors.Add([pscustomobject]@{id='A1X_SOURCE_END_EXACT_REQUEST_END';raw=$exactSourceEnd})
 $advVectors.Add([pscustomobject]@{id='A1X_VALID_MACRO_SPANS_END_AT_REQUEST_END';raw=$oneMacro})
 foreach($v in $advVectors){
  $raw=[byte[]]$v.raw;$expect=Classify $raw;$audit=AuditEnvelope $v.id 'A1_ADVERSARIAL' $raw;$script:fieldAudits.Add($audit)
  $problems=[Collections.Generic.List[string]]::new()
  if(-not$audit.classification_match){$problems.Add('field/range audit classification mismatch')}
  if($expect.c-eq 'INVALID_REQUEST'){$want=SHP1 2 21 57 ([Text.Encoding]::ASCII.GetBytes('SHNP1 invalid request'))}elseif($expect.c-eq 'RESOURCE_LIMIT'){$want=SHP1 1 0 0 ([byte[]]@())}else{$want=B3A1Record $expect}
  $a=Span $raw.Length 0;Put $a $raw;$b=Span 4096 0xA5;$before=GetSpan $a;$ret=InvokePair $fn $a $b;$out=GetSpan $b
  $actual=[byte[]]::new($want.Length);[Buffer]::BlockCopy($out,0,$actual,0,$want.Length)
  if($ret-ne 0){$problems.Add("transport=$ret")}
  if(-not(Equal $actual $want)){$problems.Add('native output differs from independent oracle')}
  $tailClean=$true;for($k=$want.Length;$k-lt$out.Length;$k++){if($out[$k]-ne 0xA5){$tailClean=$false;break}}
  if(-not$tailClean){$problems.Add('native output modified bytes beyond declared response')}
  if(-not(Equal (GetSpan $a) $before)){$problems.Add('input mutated')}
  if([Runtime.InteropServices.Marshal]::ReadByte($a.Raw,0)-ne 0xA5-or[Runtime.InteropServices.Marshal]::ReadByte($a.Raw,$a.Length+1)-ne 0x5A){$problems.Add('input canary changed')}
  if([Runtime.InteropServices.Marshal]::ReadByte($b.Raw,0)-ne 0xA5-or[Runtime.InteropServices.Marshal]::ReadByte($b.Raw,$b.Length+1)-ne 0x5A){$problems.Add('output canary changed')}
  $d=if($problems.Count-eq 0){'ACCEPT'}else{'REVISE'}
  $script:adversarialLedger.Add([pscustomobject]@{id=$v.id;classification=$expect.c;disposition=$d;request_bytes=$raw.Length;request_sha256=(Sha $raw);output_bytes=$want.Length;output_sha256=(Sha $want);discrepancies=$problems.ToArray()})
  $script:checks.Add([pscustomobject]@{name=$v.id;result=$(if($d-eq 'ACCEPT'){'PASS'}else{'FAIL'});detail=$expect.c})
  foreach($p in $problems){$script:failures.Add($v.id+': '+$p)}
 }
 $frozenAudit=@($script:fieldAudits|Where-Object{$_.population-eq'B3O_CORE'-or$_.population-eq'B3RE_CANDIDATE'})
 $auditMismatch=@($frozenAudit|Where-Object{-not$_.classification_match}).Count
 Check 'Per-field/per-range ledger covers all 97 frozen requests' ($frozenAudit.Count-eq 97-and$auditMismatch-eq 0) "rows=$($frozenAudit.Count) classification_mismatches=$auditMismatch"
 $advPass=@($script:adversarialLedger|Where-Object disposition -eq 'ACCEPT').Count
 Check 'Native high-u32, subtraction-guard, overlap and end-boundary probes' ($advPass-eq$advVectors.Count) "accepted=$advPass/$($advVectors.Count)"

 $invalid=[byte[]]@(0,83,72,78,80);$inp=Span $invalid.Length 0;Put $inp $invalid
 $out35=Span 35 0xA5;$old35=GetSpan $out35;$r35=InvokePair $fn $inp $out35
 Check 'Output capacity 35 returns -2 without writes' ($r35-eq -2 -and (Equal $old35 (GetSpan $out35))) "return=$r35"
 $out36=Span 36 0xA5;$r36=InvokePair $fn $inp $out36;$exp36=SHP1 1 0 57 ([byte[]]@())
 Check 'Invalid request at capacity 36 returns RequiredBytes 57' ($r36-eq 0 -and (Equal (GetSpan $out36) $exp36)) "return=$r36"
 $out57=Span 57 0xA5;$r57=InvokePair $fn $inp $out57;$exp57=SHP1 2 21 57 ([Text.Encoding]::ASCII.GetBytes('SHNP1 invalid request'))
 Check 'Invalid request at capacity 57 returns exact SHP1 bytes' ($r57-eq 0 -and (Equal (GetSpan $out57) $exp57)) "return=$r57"
 $legacyBytes=[Text.Encoding]::ASCII.GetBytes('ACTIVE'+[Environment]::NewLine);$legacy=Span $legacyBytes.Length 0;Put $legacy $legacyBytes;$legacyOut=Span 36 0xA5;$legacyBefore=GetSpan $legacyOut;$lr=InvokePair $fn $legacy $legacyOut
 Check 'Non-tagged input selects legacy sentinel without writes' ($lr-eq -3 -and (Equal $legacyBefore (GetSpan $legacyOut))) "return=$lr"
 $nullOut=Span 36 0xA5;$nullBefore=GetSpan $nullOut;$nr=[int]$fn.Invoke([IntPtr]::Zero,[UInt32]0,$nullOut.Pointer,[UInt32]$nullOut.Length)
 Check 'Null input pointer returns -1 and does not write' ($nr-eq -1 -and (Equal $nullBefore (GetSpan $nullOut))) "return=$nr"
 $input2=Span $invalid.Length 0;Put $input2 $invalid;$input2Before=GetSpan $input2;$nor=[int]$fn.Invoke($input2.Pointer,[UInt32]$input2.Length,[IntPtr]::Zero,[UInt32]0)
 Check 'Null output pointer returns -1 before input mutation' ($nor-eq -1 -and (Equal $input2Before (GetSpan $input2))) "return=$nor"
 $tooBig=[byte[]]::new(1100002);$tooBig[0]=0;$tooBig[1]=83;$tooBig[2]=72;$tooBig[3]=78;$tooBig[4]=80;$bi=Span $tooBig.Length 0;Put $bi $tooBig;$bo=Span 36 0xA5;$br=InvokePair $fn $bi $bo;$bw=SHP1 1 0 0 ([byte[]]@())
 Check 'Body above 1,100,000 bytes returns hard resource response' ($br-eq 0 -and (Equal (GetSpan $bo) $bw)) "return=$br"

 $casePass=@($ledger|Where-Object disposition -eq 'ACCEPT').Count
 
 $fieldLedgerPath=Join-Path $EvidenceRoot 'B3A1-Field-Range-Ledger.json'
 $script:fieldAudits.ToArray()|ConvertTo-Json -Depth 14|Set-Content -LiteralPath $fieldLedgerPath -Encoding utf8
 $adversarialLedgerPath=Join-Path $EvidenceRoot 'B3A1-Adversarial-Ledger.json'
 $script:adversarialLedger.ToArray()|ConvertTo-Json -Depth 8|Set-Content -LiteralPath $adversarialLedgerPath -Encoding utf8

 $report=[ordered]@{
  schema='sharnou-rea61b3-b3-a1-envelope-qualification/1'
  disposition=$(if($script:failures.Count-eq 0){'PASS'}else{'REVISE'})
  ancestry=[ordered]@{e4c_engine_base='2d96f2525d7d57cb4ba0a141af34af666472c701';engine_commit=$env:GITHUB_SHA;compiler_commit=$head;stage0_blob=$stageBlob}
  runner=[ordered]@{os=$env:RUNNER_OS;arch=$env:RUNNER_ARCH;name=$env:RUNNER_NAME;run_id=$env:GITHUB_RUN_ID;attempt=$env:GITHUB_RUN_ATTEMPT}
  fixtures=[ordered]@{core_count=$core.vectors.Count;candidate_count=$delta.cases.Count;core_sha256=(Sha $cb);candidate_sha256=(Sha $db)}
  case_accounting=[ordered]@{total=$ledger.Count;accepted=$casePass;revised=($ledger.Count-$casePass);core=@($ledger|Where-Object population -eq 'B3O_CORE').Count;candidate=@($ledger|Where-Object population -eq 'B3RE_CANDIDATE').Count}
  classifications=$classCounts
  test_dll=[ordered]@{bytes=(Get-Item -LiteralPath $dll).Length;sha256=(FileSha $dll);isolated_folder_only_dll=$true}
  production_candidate=$productionAudit
  field_range_ledger=[ordered]@{cases=$script:fieldAudits.Count;frozen_cases=$frozenAudit.Count;sha256=(FileSha $fieldLedgerPath)}
  adversarial=[ordered]@{total=$script:adversarialLedger.Count;accepted=$advPass;revised=($script:adversarialLedger.Count-$advPass);sha256=(FileSha $adversarialLedgerPath)}
  checks=$script:checks.ToArray();check_count=$script:checks.Count;pass_count=@($script:checks|Where-Object result -eq 'PASS').Count;fail_count=@($script:checks|Where-Object result -eq 'FAIL').Count;discrepancies=$script:failures.ToArray()
  boundary='Only the isolated A1 test DLL was loaded. E4-C product DLL was not loaded, modified or called.'
  limitations=@('B3A1 valid record is test-only; it is not a SHP1 production success response.','No macro semantics, directives, source projection or Lexer integration is included.')
 }
 $report|ConvertTo-Json -Depth 14|Set-Content -LiteralPath (Join-Path $EvidenceRoot 'B3A1-Envelope-Report.json') -Encoding utf8
 $ledger.ToArray()|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $EvidenceRoot 'B3A1-Case-Ledger.json') -Encoding utf8
 Copy-Item -LiteralPath $ProbeSource -Destination (Join-Path $EvidenceRoot 'B3A1-EnvelopeProbe.sharnou') -Force
 Copy-Item -LiteralPath $dll -Destination (Join-Path $EvidenceRoot 'B3A1-EnvelopeProbe.dll') -Force
 Copy-Item -LiteralPath $productionDll -Destination (Join-Path $EvidenceRoot 'Sharnou-A1-Candidate.dll') -Force
 Copy-Item -LiteralPath $ProductionSource -Destination (Join-Path $EvidenceRoot 'B3A1-Production-Candidate.sharnou') -Force
 Copy-Item -LiteralPath $BaselineSource -Destination (Join-Path $EvidenceRoot 'Sharnou-E4A-Lexer-Baseline.sharnou') -Force
 $manifest=@();foreach($f in (Get-ChildItem -LiteralPath $EvidenceRoot -File -Recurse|Sort-Object FullName)){$rel=$f.FullName.Substring($EvidenceRoot.Length).TrimStart('\','/');$manifest+=('{0}  {1}  {2}' -f $f.Length,(FileSha $f.FullName),$rel)}
 $manifest|Set-Content -LiteralPath (Join-Path $EvidenceRoot 'B3A1-SHA256SUMS.txt') -Encoding utf8
 if($script:failures.Count-ne 0){throw "A1 discrepancies=$($script:failures.Count)"}
 $zip=Join-Path (Split-Path $EvidenceRoot -Parent) 'REA6.1B.3-B3-A1-Envelope-Evidence.zip';if(Test-Path -LiteralPath $zip){Remove-Item -LiteralPath $zip -Force}
 [IO.Compression.ZipFile]::CreateFromDirectory($EvidenceRoot,$zip,[IO.Compression.CompressionLevel]::Optimal,$false)
 Write-Host ("B3-A1 PASS {0} checks; {1}/97 cases; {2}" -f $script:checks.Count,$casePass,$zip) -ForegroundColor Green
}finally{
 if($module-ne [IntPtr]::Zero){try{[Runtime.InteropServices.NativeLibrary]::Free($module)}catch{}}
 foreach($p in $script:allocations){if($p-ne [IntPtr]::Zero){try{[Runtime.InteropServices.Marshal]::FreeHGlobal($p)}catch{}}}
}
