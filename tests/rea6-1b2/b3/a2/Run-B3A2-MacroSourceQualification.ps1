[CmdletBinding()]
param(
 [string]$CompilerRoot,[string]$A1Source,[string]$A2Source,[string]$ProbeSource,
 [string]$ProductionSource,[string]$BaselineSource,[string]$CoreFixture,
 [string]$CandidateFixture,[string]$EvidenceRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$CompilerPin='915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
$CoreSha='73efa97980efb1ba20e4ef701e8bfdfac26a69b09c9c50aca84417213fdf5f4c'
$CandidateSha='e6ad1041d02da18ca213864d7fe37b49389b49f5e3b202e6ec2d494cc263f470'
$A1SourceBlob='450791a6932b6ddfbee0ef39f0013f04fc882c31'
$A2SourceBlob='190411da865fb3eaea250ec7de26b5027f352999'
$ProbeSourceBlob='877f16c8b40349a81e430f0f16f2a1c0297537e3'
$ProductionSourceBlob='19a4d12821316961cf43a00d505e8ef7be133a60'
$BaselineSourceBlob='4f7fa39c7ee53861134f3150905aad449a46acf5'
$BaselineSourceSha='9e49c084fc5bf86362f1631ffa1db846b1463f0c6f83f793db55c2a7af14cbed'
$compiler=Join-Path $CompilerRoot 'Stage0\SharnouCompiler.ps1'
$verifier=Join-Path $CompilerRoot 'Tools\SharnouPEVerify.ps1'
if(-not [Environment]::Is64BitProcess -or $env:RUNNER_OS-ne 'Windows'){throw 'B3-A2 requires 64-bit Windows.'}
if(-not [BitConverter]::IsLittleEndian){throw 'B3-A2 requires little-endian.'}
foreach($p in @($A1Source,$A2Source,$ProbeSource,$ProductionSource,$BaselineSource,$CoreFixture,$CandidateFixture)){if(-not(Test-Path -LiteralPath $p -PathType Leaf)){throw "Missing B3-A2 input: $p"}}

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



function SHP1Diagnostic([int]$code,[int]$offset,[int]$length,[int]$line,[int]$column,[string]$message){
 $payload=[Text.Encoding]::ASCII.GetBytes($message)
 $m=[IO.MemoryStream]::new();$w=[IO.BinaryWriter]::new($m)
 try{
  $w.Write([UInt32]827344979);$w.Write([UInt32]36);$w.Write([UInt32]$code)
  $w.Write([UInt32]$offset);$w.Write([UInt32]$length);$w.Write([UInt32]$line);$w.Write([UInt32]$column)
  $w.Write([UInt32]$payload.Length);$w.Write([UInt32](36+$payload.Length));$w.Write($payload);$w.Flush()
  return ,$m.ToArray()
 }finally{$w.Dispose();$m.Dispose()}
}
function B3A2Marker([int]$macroCount,[int]$macroValue,[int]$sourceBytes){
 $m=[IO.MemoryStream]::new();$w=[IO.BinaryWriter]::new($m)
 try{
  $w.Write([UInt32]843130690);$w.Write([UInt32]1);$w.Write([UInt32]0)
  $w.Write([UInt32]$macroCount);$w.Write([UInt32]$macroValue);$w.Write([UInt32]$sourceBytes)
  $w.Write([UInt32]0);$w.Write([UInt32]0);$w.Write([UInt32]0);$w.Flush()
  return ,$m.ToArray()
 }finally{$w.Dispose();$m.Dispose()}
}
function A2Expected([byte[]]$raw){
 $envClass=Classify $raw
 if($envClass.c-ne 'VALID_CANONICAL'){
  return [pscustomobject]@{eligible=$false;classification=$envClass.c;result_code=$null;bytes=$null;diagnostic=$null;macro_defined=$false;macro_value=0;source_bytes=0}
 }
 $sourceOffset=[int](U32 $raw 21);$sourceBytes=[int](U32 $raw 25)
 $tableOffset=[int](U32 $raw 29);$macroCount=[int](U32 $raw 33)
 $macroValue=0;$message='';$code=0;$diagOffset=0;$diagLength=0;$diagLine=0;$diagColumn=0;$defined=($macroCount-eq 1)
 if($macroCount-gt 1){
  $code=4099;$diagOffset=$tableOffset+16;$diagLength=16;$message='invalid macro table'
 }elseif($macroCount-eq 1){
  $recordOffset=$tableOffset;$recordBase=1+$recordOffset
  $nameOffset=[int](U32 $raw $recordBase);$nameBytes=[int](U32 $raw ($recordBase+4))
  $definitionOffset=[int](U32 $raw ($recordBase+8));$definitionBytes=[int](U32 $raw ($recordBase+12))
  if($nameBytes-eq 0 -or $definitionBytes-eq 0){
   $code=4099;$diagOffset=$recordOffset;$diagLength=16;$message='invalid macro table'
  }else{
   $allowed=[byte[]](Hex '524541345f54494e545f4d4f4445');$nameValid=($nameBytes-eq $allowed.Length)
   if($nameValid){
    for($i=0;$i-lt$allowed.Length;$i++){if([int]$raw[1+$nameOffset+$i]-ne [int]$allowed[$i]){$nameValid=$false;break}}
   }
   if(-not$nameValid){
    $code=4099;$diagOffset=$nameOffset;$diagLength=$nameBytes;$message='invalid macro table'
   }else{
    $definitionValid=$true;$macroValue=0
    for($i=0;$i-lt$definitionBytes;$i++){
     $b=[int]$raw[1+$definitionOffset+$i]
     if($b-lt48 -or $b-gt57){$definitionValid=$false;break}
     $digit=$b-48
     if($macroValue-gt 214748364 -or ($macroValue-eq 214748364 -and $digit-gt 7)){$definitionValid=$false;break}
     $macroValue=$macroValue*10+$digit
    }
    if(-not$definitionValid){
     $code=4099;$diagOffset=$definitionOffset;$diagLength=$definitionBytes;$message='invalid macro table'
    }
   }
  }
 }
 if($code-eq 0){
  $line=1;$column=1
  for($i=0;$i-lt$sourceBytes;$i++){
   $b=[int]$raw[1+$sourceOffset+$i]
   if($b-eq 0){$code=8193;$diagOffset=$i;$diagLength=1;$diagLine=$line;$diagColumn=$column;$message='invalid source byte';break}
   if($b-gt127){$code=8196;$diagOffset=$i;$diagLength=1;$diagLine=$line;$diagColumn=$column;$message='non-ASCII source byte';break}
   if($b-eq 10){$line++;$column=1}else{$column++}
  }
 }
 if($code-ne 0){
  $bytes=SHP1Diagnostic $code $diagOffset $diagLength $diagLine $diagColumn $message
  return [pscustomobject]@{eligible=$true;classification=$envClass.c;result_code=$code;bytes=$bytes;diagnostic=[pscustomobject]@{code=$code;offset=$diagOffset;length=$diagLength;line=$diagLine;column=$diagColumn;message=$message};macro_defined=$defined;macro_value=$macroValue;source_bytes=$sourceBytes}
 }
 return [pscustomobject]@{eligible=$true;classification=$envClass.c;result_code=0;bytes=(B3A2Marker $macroCount $macroValue $sourceBytes);diagnostic=$null;macro_defined=$defined;macro_value=$macroValue;source_bytes=$sourceBytes}
}
function HexOf([byte[]]$bytes){return ([BitConverter]::ToString($bytes)).Replace('-','').ToLowerInvariant()}
function MacroHex([string]$name,[string]$definition){
 $n=[Text.Encoding]::ASCII.GetBytes($name);$d=[Text.Encoding]::ASCII.GetBytes($definition)
 return [pscustomobject]@{name_hex=(HexOf $n);definition_hex=(HexOf $d)}
}
function RunA2Case([string]$id,[string]$population,[byte[]]$raw,[string]$expectedA1Class=''){
 $problems=[Collections.Generic.List[string]]::new()
 $want=A2Expected $raw
 if(-not$want.eligible){
  $script:upstreamCount++
  if($population-eq'A2_ADVERSARIAL'){$script:advUpstreamCount++}else{$script:frozenUpstreamCount++}
  $entry=[pscustomobject]@{id=$id;population=$population;classification=$want.classification;disposition='A1_UPSTREAM_NOT_APPLICABLE';transport=$null;request_bytes=$raw.Length;request_sha256=(Sha $raw);expected_result_code=$null;diagnostic=$null;expected_bytes=$null;expected_sha256=$null;actual_sha256=$null;discrepancies=@()}
  $script:ledger.Add($entry)
 }else{
  $a=Span $raw.Length 0;Put $a $raw;$b=Span 4096 0xA5;$before=GetSpan $a
  $ret=InvokePair $fn $a $b;$out=GetSpan $b
  $actual=[byte[]]::new($want.bytes.Length);[Buffer]::BlockCopy($out,0,$actual,0,$actual.Length)
  if($ret-ne 0){$problems.Add("transport return $ret, expected 0")}
  if(-not(Equal $actual $want.bytes)){$problems.Add('Native bytes differ from independent A2 host oracle')}
  $tailClean=$true;for($k=$want.bytes.Length;$k-lt$out.Length;$k++){if($out[$k]-ne 0xA5){$tailClean=$false;break}}
  if(-not$tailClean){$problems.Add('Output bytes beyond the declared response were modified')}
  if(-not(Equal (GetSpan $a) $before)){$problems.Add('Caller-owned request bytes were modified')}
  if([Runtime.InteropServices.Marshal]::ReadByte($a.Raw,0)-ne 0xA5-or[Runtime.InteropServices.Marshal]::ReadByte($a.Raw,$a.Length+1)-ne 0x5A){$problems.Add('Input guard bytes changed')}
  if([Runtime.InteropServices.Marshal]::ReadByte($b.Raw,0)-ne 0xA5-or[Runtime.InteropServices.Marshal]::ReadByte($b.Raw,$b.Length+1)-ne 0x5A){$problems.Add('Output guard bytes changed')}
  $disposition=if($problems.Count-eq 0){'ACCEPT'}else{'REVISE'}
  $script:eligibleCount++
  if($population-eq'A2_ADVERSARIAL'){$script:advEligibleCount++}else{$script:frozenEligibleCount++}
  if($disposition-eq 'ACCEPT'){
   $script:acceptedCount++
   if($population-eq'A2_ADVERSARIAL'){$script:advAcceptedCount++}else{$script:frozenAcceptedCount++}
  }
  $entry=[pscustomobject]@{id=$id;population=$population;classification=$want.classification;disposition=$disposition;transport=$ret;request_bytes=$raw.Length;request_sha256=(Sha $raw);expected_result_code=$want.result_code;diagnostic=$want.diagnostic;expected_bytes=$want.bytes.Length;expected_sha256=(Sha $want.bytes);actual_sha256=(Sha $actual);macro_defined=$want.macro_defined;macro_value=$want.macro_value;source_bytes_scanned=$want.source_bytes;discrepancies=$problems.ToArray()}
  $script:ledger.Add($entry)
  $script:checks.Add([pscustomobject]@{name=$id;result=$(if($disposition-eq'ACCEPT'){'PASS'}else{'FAIL'});detail="code=$($want.result_code);bytes=$($want.bytes.Length)"})
 }
 if($expectedA1Class-and$expectedA1Class-ne$want.classification){$problems.Add("Frozen upstream classification mismatch: fixture=$expectedA1Class host=$($want.classification)")}
 foreach($p in $problems){$detail=$id+': '+$p;$script:failures.Add($detail);$script:caseDiscrepancies.Add($detail)}
 if($problems.Count-gt 0-and$want.eligible){$script:ledger[$script:ledger.Count-1].disposition='REVISE'}
}
$null=New-Item -ItemType Directory -Force -Path $EvidenceRoot
$build=Join-Path $EvidenceRoot 'native';$null=New-Item -ItemType Directory -Force -Path $build
$script:checks=[Collections.Generic.List[object]]::new();$script:failures=[Collections.Generic.List[string]]::new()
$script:reconstructionFailures=[Collections.Generic.List[string]]::new()
$script:caseDiscrepancies=[Collections.Generic.List[string]]::new()
$script:allocations=[Collections.Generic.List[IntPtr]]::new();$module=[IntPtr]::Zero
$script:ledger=[Collections.Generic.List[object]]::new();$script:a2Cases=[Collections.Generic.List[object]]::new()
$script:eligibleCount=0;$script:acceptedCount=0;$script:upstreamCount=0
$script:frozenEligibleCount=0;$script:frozenAcceptedCount=0;$script:frozenUpstreamCount=0
$script:advEligibleCount=0;$script:advAcceptedCount=0;$script:advUpstreamCount=0

try{
 $repoRoot=$env:GITHUB_WORKSPACE
 $engineHead=GitValue $repoRoot @('rev-parse','HEAD')
 $compilerHead=GitValue $CompilerRoot @('rev-parse','HEAD')
 $stageBlob=GitValue $CompilerRoot @('rev-parse','HEAD:Stage0/SharnouCompiler.ps1')
 Check 'Engine checkout exactly matches workflow commit' ($engineHead -eq $env:GITHUB_SHA) $engineHead
 Check 'Pinned Sharnou Compiler commit' ($compilerHead -eq $CompilerPin) $compilerHead
 Check 'Pinned Stage0 source blob' ($stageBlob -eq '23d0dd2a99093f25abae5cc4bf1829f7f0e6a469') $stageBlob
 Check 'E4-C source is an exact ancestor of this branch' ((GitValue $repoRoot @('merge-base','HEAD','2d96f2525d7d57cb4ba0a141af34af666472c701')) -eq '2d96f2525d7d57cb4ba0a141af34af666472c701') ''

 $a1Bytes=[IO.File]::ReadAllBytes($A1Source);$a2Bytes=[IO.File]::ReadAllBytes($A2Source)
 $probeBytes=[IO.File]::ReadAllBytes($ProbeSource);$productionBytes=[IO.File]::ReadAllBytes($ProductionSource);$baselineBytes=[IO.File]::ReadAllBytes($BaselineSource)
 $a1Text=[IO.File]::ReadAllText($A1Source);$a2Text=[IO.File]::ReadAllText($A2Source)
 $probeText=[IO.File]::ReadAllText($ProbeSource);$productionText=[IO.File]::ReadAllText($ProductionSource);$baselineText=[IO.File]::ReadAllText($BaselineSource)
 Check 'Frozen core fixture SHA-256' ((FileSha $CoreFixture) -eq $CoreSha) (FileSha $CoreFixture)
 Check 'Frozen B3RE fixture SHA-256' ((FileSha $CandidateFixture) -eq $CandidateSha) (FileSha $CandidateFixture)
 Check 'A1 helper source Git blob pin' ((GitValue $repoRoot @('rev-parse','HEAD:tests/rea6-1b2/b3/a1/B3A1-EnvelopeProbe.sharnou')) -eq $A1SourceBlob) $A1SourceBlob
 Check 'A2 private source Git blob pin' ((GitValue $repoRoot @('rev-parse','HEAD:tests/rea6-1b2/b3/a2/B3A2-MacroSource.sharnou')) -eq $A2SourceBlob) $A2SourceBlob
 Check 'A2 native probe Git blob pin' ((GitValue $repoRoot @('rev-parse','HEAD:tests/rea6-1b2/b3/a2/B3A2-MacroSourceProbe.sharnou')) -eq $ProbeSourceBlob) $ProbeSourceBlob
 Check 'A2 production candidate Git blob pin' ((GitValue $repoRoot @('rev-parse','HEAD:tests/rea6-1b2/b3/a2/production/B3A2-Production-Candidate.sharnou')) -eq $ProductionSourceBlob) $ProductionSourceBlob
 Check 'E4-A Lexer baseline Git blob pin' ((GitValue $repoRoot @('rev-parse','HEAD:tests/rea6-1b2/e4/Sharnou-E4A-Lexer.sharnou')) -eq $BaselineSourceBlob) $BaselineSourceBlob
 Check 'E4-A Lexer baseline SHA-256' ((Sha $baselineBytes) -eq $BaselineSourceSha) (Sha $baselineBytes)
 $prefixEnd=$a1Text.IndexOf('export fn B3A1Validate(')
 $lexerStart=$baselineText.IndexOf('export fn Lexer(')
 if($prefixEnd-lt 0-or$lexerStart-lt 0){throw 'A1 helper boundary or original Lexer export was not found.'}
 $a1Prefix=$a1Text.Substring(0,$prefixEnd)
 $nl=[string][char]10
 $expectedProbe=$a1Prefix+$a2Text+$nl+$nl+'export fn B3A2Validate(string input, string output) {'+$nl+'    return B3A2Analyze(input, output);'+$nl+'}'+$nl
 $expectedCandidate=$a1Prefix+$baselineText.Substring(0,$lexerStart)+$a2Text+$nl+$nl+$baselineText.Substring($lexerStart)
 Check 'A2 probe source is exact A1-private-prefix + A2 helpers + one test wrapper' ($probeText -ceq $expectedProbe) ''
 Check 'A2 candidate is exact E4-C descendant with A2 helpers immediately before original Lexer export' ($productionText -ceq $expectedCandidate) ''
 $a2FunctionMatches=[regex]::Matches($a2Text,'(?m)^\s*fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)')
 $a2AbiRows=@()
 foreach($fm in $a2FunctionMatches){
  $slots=0
  if(-not [string]::IsNullOrWhiteSpace($fm.Groups[2].Value)){
   foreach($parameter in $fm.Groups[2].Value.Split(',')){
    $pt=$parameter.Trim()
    if($pt -match '^string\s+'){$slots+=2}
    elseif($pt -match '^int\s+'){$slots+=1}
    else{$slots=99}
   }
  }
  $a2AbiRows+= [pscustomobject]@{function=$fm.Groups[1].Value;win64_argument_slots=$slots}
 }
 $a2AbiOverflow=@($a2AbiRows|Where-Object win64_argument_slots -gt 4).Count
 Check 'Every private A2 helper stays within four Win64 argument slots' ($a2FunctionMatches.Count-eq 3-and$a2AbiOverflow-eq 0) ($a2AbiRows|ConvertTo-Json -Compress)
 $probeFunctionMatches=[regex]::Matches($probeText,'(?m)^\s*export\s+fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)')
 $probeAbiSlots=0
 if($probeFunctionMatches.Count-eq 1){
  foreach($parameter in $probeFunctionMatches[0].Groups[2].Value.Split(',')){
   $pt=$parameter.Trim()
   if($pt -match '^string\s+'){$probeAbiSlots+=2}elseif($pt -match '^int\s+'){$probeAbiSlots+=1}else{$probeAbiSlots=99}
  }
 }
 Check 'A2 test-only export stays within four Win64 argument slots' ($probeFunctionMatches.Count-eq 1-and$probeFunctionMatches[0].Groups[1].Value -eq 'B3A2Validate'-and$probeAbiSlots-le 4) "slots=$probeAbiSlots"
 Check 'A2 candidate declares exactly the original Lexer public export' (([regex]::Matches($productionText,'(?m)^\s*export\s+fn\s+')).Count-eq 1-and$productionText.Contains('export fn Lexer(')) ''
 Check 'A2 helpers remain private and A2 probe wrapper is absent from candidate' (-not$productionText.Contains('export fn B3A2Validate(')-and$productionText.Contains('fn B3A2Analyze(')) ''

 $cb=[IO.File]::ReadAllBytes($CoreFixture);$db=[IO.File]::ReadAllBytes($CandidateFixture)
 $dll=Join-Path $build 'B3A2-MacroSourceProbe.dll';$productionDll=Join-Path $build 'Sharnou-A2-Candidate.dll'
 $compileLog=Join-Path $build 'probe-compile.log';$old=Get-Location
 try{Set-Location $CompilerRoot;$o=& $compiler -Source $ProbeSource -Output $dll -OutputKind DynamicLibrary *>&1;$o|Out-File -LiteralPath $compileLog -Encoding utf8;if(-not(Test-Path -LiteralPath $dll -PathType Leaf)){throw "Compiler emitted no B3-A2 test DLL: $($o -join ' ') "}}finally{Set-Location $old}
 $productionCompileLog=Join-Path $build 'production-candidate-compile.log';$old=Get-Location
 try{Set-Location $CompilerRoot;$o=& $compiler -Source $ProductionSource -Output $productionDll -OutputKind DynamicLibrary *>&1;$o|Out-File -LiteralPath $productionCompileLog -Encoding utf8;if(-not(Test-Path -LiteralPath $productionDll -PathType Leaf)){throw "Compiler emitted no B3-A2 production candidate: $($o -join ' ') "}}finally{Set-Location $old}
 $peLog=Join-Path $build 'probe-pe.log';$old=Get-Location
 try{Set-Location $CompilerRoot;$o=& $verifier -Path $dll -ImageKind DynamicLibrary *>&1;$o|Out-File -LiteralPath $peLog -Encoding utf8;if(($o-join [Environment]::NewLine)-notmatch 'PE verifier: PASS'){throw 'B3-A2 test DLL PE verification failed.'}}finally{Set-Location $old}
 $productionPeLog=Join-Path $build 'production-candidate-pe.log';$old=Get-Location
 try{Set-Location $CompilerRoot;$o=& $verifier -Path $productionDll -ImageKind DynamicLibrary *>&1;$o|Out-File -LiteralPath $productionPeLog -Encoding utf8;if(($o-join [Environment]::NewLine)-notmatch 'PE verifier: PASS'){throw 'B3-A2 production candidate PE verification failed.'}}finally{Set-Location $old}

$dllBytes=[IO.File]::ReadAllBytes($dll);$pe=[BitConverter]::ToInt32($dllBytes,0x3C);$machine=[BitConverter]::ToUInt16($dllBytes,$pe+4);$optSize=[BitConverter]::ToUInt16($dllBytes,$pe+20);$opt=$pe+24;$magic=[BitConverter]::ToUInt16($dllBytes,$opt);$dirs=[BitConverter]::ToUInt32($dllBytes,$opt+108)
 $impRva=[BitConverter]::ToUInt32($dllBytes,$opt+120);$impSize=[BitConverter]::ToUInt32($dllBytes,$opt+124);$iatRva=[BitConverter]::ToUInt32($dllBytes,$opt+208);$iatSize=[BitConverter]::ToUInt32($dllBytes,$opt+212);$excRva=[BitConverter]::ToUInt32($dllBytes,$opt+136);$excSize=[BitConverter]::ToUInt32($dllBytes,$opt+140);$tlsRva=[BitConverter]::ToUInt32($dllBytes,$opt+184);$tlsSize=[BitConverter]::ToUInt32($dllBytes,$opt+188);$boundRva=[BitConverter]::ToUInt32($dllBytes,$opt+200);$boundSize=[BitConverter]::ToUInt32($dllBytes,$opt+204);$delayRva=[BitConverter]::ToUInt32($dllBytes,$opt+216);$delaySize=[BitConverter]::ToUInt32($dllBytes,$opt+220);$clrRva=[BitConverter]::ToUInt32($dllBytes,$opt+224);$clrSize=[BitConverter]::ToUInt32($dllBytes,$opt+228)
 Check 'A2 probe DLL AMD64 PE32+' ($machine-eq 0x8664 -and $magic-eq 0x20B) "machine=$machine magic=$magic"
 Check 'A2 probe DLL import/IAT/TLS/bound/delay/CLR directories are all zero' (($impRva-bor$impSize-bor$iatRva-bor$iatSize-bor$tlsRva-bor$tlsSize-bor$boundRva-bor$boundSize-bor$delayRva-bor$delaySize-bor$clrRva-bor$clrSize)-eq 0) "import=$impRva/$impSize IAT=$iatRva/$iatSize TLS=$tlsRva/$tlsSize bound=$boundRva/$boundSize delay=$delayRva/$delaySize CLR=$clrRva/$clrSize"
 Check 'A2 probe DLL exception directory contains complete runtime-function rows' ($excRva-gt 0 -and $excSize-gt 0 -and $excSize%12-eq 0) "exceptionRva=$excRva exceptionSize=$excSize runtimeFunctions=$($excSize/12)"
 $sidecar=$dll+'.unwindinfo.bin';if(-not(Test-Path -LiteralPath $sidecar)){throw 'Missing unwind sidecar'};$side=[IO.File]::ReadAllBytes($sidecar)
 $sectionCount=[BitConverter]::ToUInt16($dllBytes,$pe+6);$sectionsStart=$opt+$optSize;$xdata=$null;$idata=$null;$exportName='';$probePdata=$null
 for($i=0;$i-lt$sectionCount;$i++){$x=$sectionsStart+$i*40;$name=[Text.Encoding]::ASCII.GetString($dllBytes,$x,8).Trim([char]0);$vs=[BitConverter]::ToUInt32($dllBytes,$x+8);$va=[BitConverter]::ToUInt32($dllBytes,$x+12);$raw=[BitConverter]::ToUInt32($dllBytes,$x+20);$rs=[BitConverter]::ToUInt32($dllBytes,$x+16);if($name-eq '.xdata'){$xdata=[byte[]]::new([int]$vs);[Buffer]::BlockCopy($dllBytes,[int]$raw,$xdata,0,[int]$vs)};if($name-eq '.idata'){$idata=$dllBytes[[int]$raw..([int]($raw+$rs-1))]};if($name-eq '.pdata'){$probePdata=[pscustomobject]@{va=$va;vs=$vs;rs=$rs}}}
 Check 'A2 probe exception directory maps exactly to .pdata with complete 12-byte rows' ($null-ne$probePdata -and $excRva-eq$probePdata.va -and $excSize-eq$probePdata.vs -and $excSize-gt 0 -and $excSize%12-eq 0) "exception=$excRva/$excSize pdata=$($probePdata.va)/$($probePdata.vs) runtimeFunctions=$($excSize/12)"
 Check 'Embedded xdata exactly matches emitted unwind sidecar' ($null-ne$xdata -and (Equal $xdata $side)) "xdata=$($xdata.Length) sidecar=$($side.Length)"
 Check 'Probe idata is zero-filled' ($null-ne$idata -and $idata.Length-eq 512 -and (@($idata|Where-Object{$_-ne 0}).Count-eq 0)) 'The probe DLL must not have sidecar imports.'
 $expRva=[BitConverter]::ToUInt32($dllBytes,$opt+112);$expSize=[BitConverter]::ToUInt32($dllBytes,$opt+116)
 if($expRva-gt 0){$secRows=@();for($i=0;$i-lt$sectionCount;$i++){$x=$sectionsStart+$i*40;$secRows+= [pscustomobject]@{va=[BitConverter]::ToUInt32($dllBytes,$x+12);vs=[BitConverter]::ToUInt32($dllBytes,$x+8);rs=[BitConverter]::ToUInt32($dllBytes,$x+16);raw=[BitConverter]::ToUInt32($dllBytes,$x+20)}};$ep=$null;foreach($s in $secRows){if($expRva-ge$s.va -and $expRva-lt($s.va+[Math]::Max($s.vs,$s.rs))){$ep=[int]($s.raw+($expRva-$s.va))}};if($null-ne$ep){$nameCount=[BitConverter]::ToUInt32($dllBytes,$ep+24);$nameArray=[BitConverter]::ToUInt32($dllBytes,$ep+32);$nameAt=$null;foreach($s in $secRows){if($nameArray-ge$s.va -and $nameArray-lt($s.va+[Math]::Max($s.vs,$s.rs))){$nameAt=[int]($s.raw+($nameArray-$s.va))}};if($null-ne$nameAt -and $nameCount-eq 1){$rva=[BitConverter]::ToUInt32($dllBytes,$nameAt);foreach($s in $secRows){if($rva-ge$s.va -and $rva-lt($s.va+[Math]::Max($s.vs,$s.rs))){$at=[int]($s.raw+($rva-$s.va));$end=$at;while($end-lt$dllBytes.Length -and $dllBytes[$end]-ne 0){$end++};$exportName=[Text.Encoding]::ASCII.GetString($dllBytes,$at,$end-$at)}}}}}
 Check 'Only the test-only B3A2Validate export exists' ($nameCount-eq 1 -and $exportName-eq 'B3A2Validate') $exportName

 # The E4-C-descendant candidate contains the A1 and A2 private helpers but retains
 # only the original Lexer export. It is compiled and inspected, never loaded or called.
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
 Check 'Production candidate contains native A2 macro/source code beyond E4-C function table' ($prodExcSize/12 -gt 13) "runtimeFunctions=$($prodExcSize/12)"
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

 $isolated=Join-Path $build 'isolated';$null=New-Item -ItemType Directory -Force -Path $isolated
 $isolatedDll=Join-Path $isolated 'B3A2-MacroSourceProbe.dll';Copy-Item -LiteralPath $dll -Destination $isolatedDll
 $isolatedFiles=@(Get-ChildItem -LiteralPath $isolated -Force)
 Check 'Only the test DLL is present in the isolated runtime directory' ($isolatedFiles.Count-eq 1-and$isolatedFiles[0].Name-eq 'B3A2-MacroSourceProbe.dll') ($isolatedFiles.Name-join ',')
 $dt=DelegateType;$module=[IntPtr][Runtime.InteropServices.NativeLibrary]::Load([string]$isolatedDll)
 $addr=[IntPtr][Runtime.InteropServices.NativeLibrary]::GetExport($module,'B3A2Validate')
 $fn=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($addr,$dt)

 $core=Get-Content -LiteralPath $CoreFixture -Raw|ConvertFrom-Json -Depth 100
 $delta=Get-Content -LiteralPath $CandidateFixture -Raw|ConvertFrom-Json -Depth 100
 foreach($v in $core.vectors){
  $raw=[byte[]](CoreRequest $v)
  if($raw.Length-ne [int]$v.request.outer_bytes){$msg=$v.id+": core length actual=$($raw.Length) fixture=$($v.request.outer_bytes)";$script:failures.Add($msg);$script:reconstructionFailures.Add($msg)}
  if((Sha $raw)-ne [string]$v.request.sha256){$msg=$v.id+": core SHA actual=$(Sha $raw) fixture=$($v.request.sha256)";$script:failures.Add($msg);$script:reconstructionFailures.Add($msg)}
  $RunClass=Classify $raw
  RunA2Case $v.id 'B3O_CORE' $raw $RunClass.c
 }
 foreach($c in $delta.cases){
  $raw=[byte[]](CandidateRequest $c)
  if($raw.Length-ne [int]$c.request.outer_bytes){$msg=$c.id+": B3RE length actual=$($raw.Length) fixture=$($c.request.outer_bytes)";$script:failures.Add($msg);$script:reconstructionFailures.Add($msg)}
  if((Sha $raw)-ne [string]$c.request.sha256){$msg=$c.id+": B3RE SHA actual=$(Sha $raw) fixture=$($c.request.sha256)";$script:failures.Add($msg);$script:reconstructionFailures.Add($msg)}
  $RunClass=Classify $raw
  if($c.request.structure.classification -and $c.request.structure.classification -ne $RunClass.c){$msg=$c.id+": B3RE classification actual=$($RunClass.c) fixture=$($c.request.structure.classification)";$script:failures.Add($msg);$script:reconstructionFailures.Add($msg)}
  RunA2Case $c.id 'B3RE_CANDIDATE' $raw $RunClass.c
 }

 $script:a2Cases=[Collections.Generic.List[object]]::new()
 $empty=[byte[]]@();$ascii=[Text.Encoding]::ASCII.GetBytes('A')
 $a2Cases.Add([pscustomobject]@{id='A2X_ABSENT_IS_NOT_DEFINED_ZERO';raw=(Pack $ascii ([object[]]@()))})
 $a2Cases.Add([pscustomobject]@{id='A2X_DEFINED_ZERO';raw=(Pack $ascii ([object[]]@((MacroHex 'REA4_TINT_MODE' '0'))))})
 $a2Cases.Add([pscustomobject]@{id='A2X_LEADING_ZERO_DECIMAL';raw=(Pack $ascii ([object[]]@((MacroHex 'REA4_TINT_MODE' '0000000007'))))})
 $a2Cases.Add([pscustomobject]@{id='A2X_INT32_MAX';raw=(Pack $ascii ([object[]]@((MacroHex 'REA4_TINT_MODE' '2147483647'))))})
 $a2Cases.Add([pscustomobject]@{id='A2X_INT32_OVERFLOW';raw=(Pack $ascii ([object[]]@((MacroHex 'REA4_TINT_MODE' '2147483648'))))})
 foreach($pair in @(@('PLUS_SIGN','+7'),@('MINUS_SIGN','-1'),@('LEADING_SPACE',' 7'),@('BASE_PREFIX','0x7'),@('TRAILING_SPACE','7 '),@('EMPTY_TEXT',''))){
  $a2Cases.Add([pscustomobject]@{id=('A2X_NONDECIMAL_'+$pair[0]);raw=(Pack $ascii ([object[]]@((MacroHex 'REA4_TINT_MODE' $pair[1]))))})
 }
 $a2Cases.Add([pscustomobject]@{id='A2X_NAME_256_BYTES';raw=(Pack $ascii ([object[]]@([pscustomobject]@{name_hex=(('41'*256));definition_hex='30'})))})
 $a2Cases.Add([pscustomobject]@{id='A2X_NAME_257_BYTES_A1_RESOURCE';raw=(Pack $ascii ([object[]]@([pscustomobject]@{name_hex=(('41'*257));definition_hex='30'})))})
 $a2Cases.Add([pscustomobject]@{id='A2X_DEFINITION_1024_ZEROES';raw=(Pack $ascii ([object[]]@([pscustomobject]@{name_hex='524541345f54494e545f4d4f4445';definition_hex=(('30'*1024))})))})
 $a2Cases.Add([pscustomobject]@{id='A2X_DEFINITION_1024_OVERFLOW';raw=(Pack $ascii ([object[]]@([pscustomobject]@{name_hex='524541345f54494e545f4d4f4445';definition_hex=(('31'*1024))})))})
 $a2Cases.Add([pscustomobject]@{id='A2X_DEFINITION_1025_A1_RESOURCE';raw=(Pack $ascii ([object[]]@([pscustomobject]@{name_hex='524541345f54494e545f4d4f4445';definition_hex=(('30'*1025))})))})
 $a2Cases.Add([pscustomobject]@{id='A2X_DUPLICATE_RECORDS';raw=(Pack $ascii ([object[]]@((MacroHex 'REA4_TINT_MODE' '7'),(MacroHex 'REA4_TINT_MODE' '8'))))})
 $a2Cases.Add([pscustomobject]@{id='A2X_ADDITIONAL_MACRO_NAME';raw=(Pack $ascii ([object[]]@((MacroHex 'REA4_TINT_MODE' '7'),(MacroHex 'OTHER' '1'))))})
 $maxMacroRecords=[Collections.Generic.List[object]]::new()
 for($i=0;$i-lt32;$i++){$maxMacroRecords.Add((MacroHex 'REA4_TINT_MODE' '0'))}
 $a2Cases.Add([pscustomobject]@{id='A2X_MACRO_COUNT_32_MAXIMUM';raw=(Pack $ascii $maxMacroRecords.ToArray())})
 $overMacroRecords=[Collections.Generic.List[object]]::new()
 for($i=0;$i-lt33;$i++){$overMacroRecords.Add((MacroHex 'REA4_TINT_MODE' '0'))}
 $a2Cases.Add([pscustomobject]@{id='A2X_MACRO_COUNT_33_A1_RESOURCE';raw=(Pack $ascii $overMacroRecords.ToArray())})
 $a2Cases.Add([pscustomobject]@{id='A2X_EMPTY_NAME';raw=(Pack $ascii ([object[]]@([pscustomobject]@{name_hex='';definition_hex='30'})))})
 $a2Cases.Add([pscustomobject]@{id='A2X_EMPTY_DEFINITION';raw=(Pack $ascii ([object[]]@([pscustomobject]@{name_hex='524541345f54494e545f4d4f4445';definition_hex=''})))})
 $a2Cases.Add([pscustomobject]@{id='A2X_FUNCTION_LIKE_MACRO';raw=(Pack $ascii ([object[]]@((MacroHex 'REA4_TINT_MODE()' '7'))))})
 $a2Cases.Add([pscustomobject]@{id='A2X_NONASCII_NAME';raw=(Pack $ascii ([object[]]@([pscustomobject]@{name_hex='524541345f54494e545f4d4f44ff';definition_hex='37'})))})
 $a2Cases.Add([pscustomobject]@{id='A2X_NONASCII_DEFINITION';raw=(Pack $ascii ([object[]]@([pscustomobject]@{name_hex='524541345f54494e545f4d4f4445';definition_hex='37ff'})))})
 $a2Cases.Add([pscustomobject]@{id='A2X_SOURCE_NUL_IN_INACTIVE_BLOCK';raw=(Pack (Hex '23696620300a48494444454e000a23656e6469660a') ([object[]]@()))})
 $a2Cases.Add([pscustomobject]@{id='A2X_SOURCE_NONASCII_AFTER_DIRECTIVE';raw=(Pack (Hex '23696e636c756465202278220a80') ([object[]]@()))})
 $a2Cases.Add([pscustomobject]@{id='A2X_UTF8_BOM';raw=(Pack (Hex 'efbbbf41') ([object[]]@()))})
 $a2Cases.Add([pscustomobject]@{id='A2X_CRLF_TAB_BYTE_COLUMN';raw=(Pack (Hex '410d0a09ff') ([object[]]@()))})
 $a2Cases.Add([pscustomobject]@{id='A2X_MACRO_ERROR_PRECEDES_SOURCE_NUL';raw=(Pack (Hex '4100') ([object[]]@((MacroHex 'OTHER' '7'))))})
 $a2Cases.Add([pscustomobject]@{id='A2X_FIRST_NONASCII_PRECEDES_LATER_NUL';raw=(Pack (Hex '410d0a09ff00') ([object[]]@()))})
 $maxSource=[byte[]]::new(1048576);for($i=0;$i-lt$maxSource.Length;$i++){$maxSource[$i]=65}
 $a2Cases.Add([pscustomobject]@{id='A2X_MAX_SOURCE_1048576_ASCII';raw=(Pack $maxSource ([object[]]@()))})
 $overSource=[byte[]]::new(1048577);for($i=0;$i-lt$overSource.Length;$i++){$overSource[$i]=65}
 $a2Cases.Add([pscustomobject]@{id='A2X_SOURCE_1048577_A1_RESOURCE';raw=(Pack $overSource ([object[]]@()))})
 $a2Cases.Add([pscustomobject]@{id='A2X_EMPTY_SOURCE_NO_MACRO';raw=(Pack $empty ([object[]]@()))})
 foreach($case in $a2Cases){RunA2Case $case.id 'A2_ADVERSARIAL' ([byte[]]$case.raw)}

 Check 'Reconstructed frozen request bytes/lengths and A1 classifications match the corpus' ($script:reconstructionFailures.Count-eq 0) ($script:reconstructionFailures -join '; ')
 Check 'Frozen B3-0 corpus has exactly 97 vectors' ($core.vectors.Count+$delta.cases.Count-eq 97) "core=$($core.vectors.Count) B3RE=$($delta.cases.Count)"
 Check 'All 97 frozen vectors are represented in the A2 ledger' (@($script:ledger|Where-Object{$_.population-eq'B3O_CORE'-or$_.population-eq'B3RE_CANDIDATE'}).Count-eq 97) "rows=$($script:ledger.Count)"
 Check 'Frozen A2 eligibility is exactly 71 canonical and 26 A1-upstream cases' ($script:frozenEligibleCount-eq 71-and$script:frozenUpstreamCount-eq 26) "frozen_eligible=$($script:frozenEligibleCount);frozen_upstream=$($script:frozenUpstreamCount)"
 Check 'All eligible frozen and adversarial cases match exact native output' ($script:failures.Count-eq 0-and$script:eligibleCount-eq$script:acceptedCount) "accepted=$($script:acceptedCount)/$($script:eligibleCount); failures=$($script:failures.Count)"

 $validZero=Pack $ascii ([object[]]@((MacroHex 'REA4_TINT_MODE' '0')))
 $macroBad=Pack $ascii ([object[]]@((MacroHex 'OTHER' '7')))
 $sourceBad=Pack (Hex '80') ([object[]]@())
 $input=Span $validZero.Length 0;Put $input $validZero
 $out35=Span 35 0xA5;$out35Before=GetSpan $out35;$ret35=InvokePair $fn $input $out35
 Check 'Output capacity 35 returns -2 without writes' ($ret35-eq -2-and(Equal $out35Before (GetSpan $out35))) "return=$ret35"
 $o36=Span 36 0xA5;$r36=InvokePair $fn $input $o36;$w36=B3A2Marker 1 0 1
 Check '36-byte capacity returns exact success marker' ($r36-eq 0-and(Equal (GetSpan $o36) $w36)) "return=$r36"
 $mbadExpected=A2Expected $macroBad;$mbadInput=Span $macroBad.Length 0;Put $mbadInput $macroBad
 foreach($cap in @(36,54,55)){
  $o=Span $cap 0xA5;$r=InvokePair $fn $mbadInput $o
  $want=if($cap-lt55){SHP1 1 0 55 ([byte[]]@())}else{$mbadExpected.bytes}
  $actual=GetSpan $o;$prefix=[byte[]]::new($want.Length);[Buffer]::BlockCopy($actual,0,$prefix,0,$want.Length)
  $tailClean=$true;for($k=$want.Length;$k-lt$actual.Length;$k++){if($actual[$k]-ne 0xA5){$tailClean=$false;break}}
  $guards=([Runtime.InteropServices.Marshal]::ReadByte($o.Raw,0)-eq 0xA5-and[Runtime.InteropServices.Marshal]::ReadByte($o.Raw,$o.Length+1)-eq 0x5A)
  Check "Macro diagnostic output capacity $cap" ($r-eq 0-and(Equal $prefix $want)-and$tailClean-and$guards) "return=$r; expectedPrefix=$($want.Length) bytes; tailClean=$tailClean; guards=$guards"
 }
 $sbadInput=Span $sourceBad.Length 0;Put $sbadInput $sourceBad;$sbadExpected=A2Expected $sourceBad
 foreach($cap in @(56,57)){
  $o=Span $cap 0xA5;$r=InvokePair $fn $sbadInput $o
  $want=if($cap-lt57){SHP1 1 0 57 ([byte[]]@())}else{$sbadExpected.bytes}
  $actual=GetSpan $o;$prefix=[byte[]]::new($want.Length);[Buffer]::BlockCopy($actual,0,$prefix,0,$want.Length)
  $tailClean=$true;for($k=$want.Length;$k-lt$actual.Length;$k++){if($actual[$k]-ne 0xA5){$tailClean=$false;break}}
  $guards=([Runtime.InteropServices.Marshal]::ReadByte($o.Raw,0)-eq 0xA5-and[Runtime.InteropServices.Marshal]::ReadByte($o.Raw,$o.Length+1)-eq 0x5A)
  Check "Non-ASCII diagnostic output capacity $cap" ($r-eq 0-and(Equal $prefix $want)-and$tailClean-and$guards) "return=$r; expectedPrefix=$($want.Length) bytes; tailClean=$tailClean; guards=$guards"
 }
 $nullInputOut=Span 36 0xA5;$nullInputBefore=GetSpan $nullInputOut
 $nullInputResult=[int]$fn.Invoke([IntPtr]::Zero,[UInt32]0,$nullInputOut.Pointer,[UInt32]36)
 Check 'Null input pointer returns -1 and leaves output untouched' ($nullInputResult-eq -1-and(Equal $nullInputBefore (GetSpan $nullInputOut))) "return=$nullInputResult"
 $nullOutputInput=Span $validZero.Length 0;Put $nullOutputInput $validZero;$nullOutputBefore=GetSpan $nullOutputInput
 $nullOutputResult=[int]$fn.Invoke($nullOutputInput.Pointer,[UInt32]$nullOutputInput.Length,[IntPtr]::Zero,[UInt32]0)
 Check 'Null output pointer returns -1 and leaves input untouched' ($nullOutputResult-eq -1-and(Equal $nullOutputBefore (GetSpan $nullOutputInput))) "return=$nullOutputResult"
 $legacy=[Text.Encoding]::ASCII.GetBytes('ACTIVE');$legacyInput=Span $legacy.Length 0;Put $legacyInput $legacy;$legacyOut=Span 36 0xA5;$legacyBefore=GetSpan $legacyOut
 $legacyResult=InvokePair $fn $legacyInput $legacyOut
 Check 'Non-tagged input returns legacy-dispatch sentinel without writes' ($legacyResult-eq -3-and(Equal $legacyBefore (GetSpan $legacyOut))) "return=$legacyResult"

 Copy-Item -LiteralPath $A1Source -Destination (Join-Path $EvidenceRoot 'B3A1-Helper-Source.sharnou') -Force
 Copy-Item -LiteralPath $A2Source -Destination (Join-Path $EvidenceRoot 'B3A2-MacroSource.sharnou') -Force
 Copy-Item -LiteralPath $CoreFixture -Destination (Join-Path $EvidenceRoot 'B3-Core-Oracle.json') -Force
 Copy-Item -LiteralPath $CandidateFixture -Destination (Join-Path $EvidenceRoot 'B3RE-Candidate-Corpus.json') -Force
 Copy-Item -LiteralPath $PSCommandPath -Destination (Join-Path $EvidenceRoot 'Run-B3A2-MacroSourceQualification.ps1') -Force
 $workflowSource=Join-Path $repoRoot '.github\workflows\rea6-1b3-b3-a2-macro-source.yml'
 if(-not(Test-Path -LiteralPath $workflowSource -PathType Leaf)){throw 'B3-A2 workflow source missing before evidence packaging.'}
 Copy-Item -LiteralPath $workflowSource -Destination (Join-Path $EvidenceRoot 'rea6-1b3-b3-a2-macro-source.yml') -Force
 Copy-Item -LiteralPath $ProbeSource -Destination (Join-Path $EvidenceRoot 'B3A2-MacroSourceProbe.sharnou') -Force
 Copy-Item -LiteralPath $ProductionSource -Destination (Join-Path $EvidenceRoot 'B3A2-Production-Candidate.sharnou') -Force
 Copy-Item -LiteralPath $BaselineSource -Destination (Join-Path $EvidenceRoot 'Sharnou-E4A-Lexer-Baseline.sharnou') -Force
 Copy-Item -LiteralPath $dll -Destination (Join-Path $EvidenceRoot 'B3A2-MacroSourceProbe.dll') -Force
 Copy-Item -LiteralPath $productionDll -Destination (Join-Path $EvidenceRoot 'Sharnou-A2-Candidate.dll') -Force
 $report=[ordered]@{
  schema='sharnou-rea61b3-b3-a2-macro-source-qualification/1'
  disposition=$(if($script:failures.Count-eq 0-and$script:acceptedCount-eq$script:eligibleCount){'PASS'}else{'REVISE'})
  ancestry=[ordered]@{e4c_source_ancestor='2d96f2525d7d57cb4ba0a141af34af666472c701';engine_commit=$engineHead;compiler_commit=$compilerHead;stage0_blob=$stageBlob;engine_workflow_sha256=(FileSha (Join-Path $repoRoot '.github\workflows\rea6-1b3-b3-a2-macro-source.yml'));runner_sha256=(FileSha $PSCommandPath)}
  runner=[ordered]@{os=$env:RUNNER_OS;arch=$env:RUNNER_ARCH;name=$env:RUNNER_NAME;run_id=$env:GITHUB_RUN_ID;attempt=$env:GITHUB_RUN_ATTEMPT}
  sources=[ordered]@{
   a1_helper=[ordered]@{bytes=$a1Bytes.Length;sha256=(Sha $a1Bytes);git_blob=$A1SourceBlob}
   a2_private=[ordered]@{bytes=$a2Bytes.Length;sha256=(Sha $a2Bytes);git_blob=$A2SourceBlob}
   probe=[ordered]@{bytes=$probeBytes.Length;sha256=(Sha $probeBytes);git_blob=$ProbeSourceBlob}
   candidate=[ordered]@{bytes=$productionBytes.Length;sha256=(Sha $productionBytes);git_blob=$ProductionSourceBlob}
   baseline=[ordered]@{bytes=$baselineBytes.Length;sha256=(Sha $baselineBytes);git_blob=$BaselineSourceBlob}
  }
  fixtures=[ordered]@{core_count=$core.vectors.Count;b3re_count=$delta.cases.Count;core_sha256=(FileSha $CoreFixture);b3re_sha256=(FileSha $CandidateFixture)}
  case_accounting=[ordered]@{frozen_total=97;frozen_eligible=$script:frozenEligibleCount;frozen_accepted=$script:frozenAcceptedCount;frozen_upstream_not_applicable=$script:frozenUpstreamCount;eligible_total=$script:eligibleCount;accepted_total=$script:acceptedCount;upstream_not_applicable_total=$script:upstreamCount}
  adversarial=[ordered]@{total=$a2Cases.Count;eligible=$script:advEligibleCount;accepted=$script:advAcceptedCount;upstream_not_applicable=$script:advUpstreamCount}
  native_probe=[ordered]@{bytes=(Get-Item -LiteralPath $dll).Length;sha256=(FileSha $dll);export='B3A2Validate';isolated_runtime_load=$true}
  production_candidate=$productionAudit
  checks=$script:checks.ToArray();check_count=$script:checks.Count;pass_count=@($script:checks|Where-Object result -eq 'PASS').Count;fail_count=@($script:checks|Where-Object result -eq 'FAIL').Count
  reconstruction_discrepancies=$script:reconstructionFailures.ToArray()
  case_discrepancies=$script:caseDiscrepancies.ToArray()
  discrepancies=$script:failures.ToArray()
  boundary='Only the isolated B3A2 test DLL was loaded. The E4-C product DLL and E4-C-descendant candidate were not loaded, modified, or called. The candidate retains only the original Lexer export.'
  limitations=@('B3-A2 validates macro admission and source bytes only.','No directive parser, conditional evaluator, source projection, public Lexer integration, or product DLL modification is included.','A1-invalid and resource-limit inputs are classified upstream and not passed to the A2 native function.')
 }
 $report|ConvertTo-Json -Depth 14|Set-Content -LiteralPath (Join-Path $EvidenceRoot 'B3A2-MacroSource-Report.json') -Encoding utf8
 $script:ledger.ToArray()|ConvertTo-Json -Depth 12|Set-Content -LiteralPath (Join-Path $EvidenceRoot 'B3A2-Case-Ledger.json') -Encoding utf8
 $script:checks.ToArray()|ConvertTo-Json -Depth 8|Set-Content -LiteralPath (Join-Path $EvidenceRoot 'B3A2-Check-Ledger.json') -Encoding utf8
 $manifest=@();foreach($f in (Get-ChildItem -LiteralPath $EvidenceRoot -File -Recurse|Sort-Object FullName)){$rel=$f.FullName.Substring($EvidenceRoot.Length).TrimStart('\','/');$manifest+=('{0}  {1}  {2}' -f $f.Length,(FileSha $f.FullName),$rel)}
 $manifest|Set-Content -LiteralPath (Join-Path $EvidenceRoot 'B3A2-SHA256SUMS.txt') -Encoding utf8
 if($script:failures.Count-ne 0-or$script:acceptedCount-ne$script:eligibleCount){throw "B3-A2 discrepancies=$($script:failures.Count); accepted=$($script:acceptedCount)/$($script:eligibleCount)"}
 $zip=Join-Path (Split-Path $EvidenceRoot -Parent) 'REA6.1B.3-B3-A2-MacroSource-Evidence.zip'
 if(Test-Path -LiteralPath $zip){Remove-Item -LiteralPath $zip -Force}
 [IO.Compression.ZipFile]::CreateFromDirectory($EvidenceRoot,$zip,[IO.Compression.CompressionLevel]::Optimal,$false)
 Write-Host ("B3-A2 PASS {0} checks; {1}/{2} eligible native cases; {3} upstream cases; {4}" -f $script:checks.Count,$script:acceptedCount,$script:eligibleCount,$script:upstreamCount,$zip) -ForegroundColor Green
}finally{
 if($module-ne [IntPtr]::Zero){try{[Runtime.InteropServices.NativeLibrary]::Free($module)}catch{}}
 foreach($p in $script:allocations){if($p-ne [IntPtr]::Zero){try{[Runtime.InteropServices.Marshal]::FreeHGlobal($p)}catch{}}}
}
