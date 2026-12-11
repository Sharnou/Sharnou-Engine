[CmdletBinding()]
param(
 [Parameter(Mandatory)][string]$PrimaryArtifactZip,
 [Parameter(Mandatory)][string]$EngineSourceRoot,
 [Parameter(Mandatory)][string]$FrozenCorpusRoot,
 [Parameter(Mandatory)][string]$EvidenceRoot,
 [Parameter(Mandatory)][string]$ReviewerWorkflowSha,
 [Parameter(Mandatory)][string]$EngineSourceSha,
 [Parameter(Mandatory)][string]$ReviewerWorkflowBlobSha,
 [Parameter(Mandatory)][string]$ReviewerScriptBlobSha
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$E=[ordered]@{
 ArtifactBytes=983377; ArtifactSha='21d9a994b0dd3b97de0d698ddd77437248a9628fed5c3c7dc875b549e3a8251a'
 Inner='REA6.1B.3-B3-A5-Exact-Head-Package.zip'; InnerBytes=1802788
 InnerSha='5f02ea0bf4d7ca248d77882be547574910cba7aca2b9e7f16c940dde82766cc9'
 ManifestSha='28352ecdc49b86267b5c77fd74cccdf5686b74313fdcaac3e0982ffaa32cac24'
 Engine='4b570a462543dcee3f16287219236727e4b2c5ff'; E4Base='2d96f2525d7d57cb4ba0a141af34af666472c701'
 Compiler='915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
 Corpus='78491fab6b9c1173d665ef03c4691e6d009c23638867e026299b2cb238f87bad'
 Candidate='e0be96eb3cdd1347b6564eb2b9582d9b3a6cbf64275948f69e493e97e97754b7'
 Control='00d27b7e3f1719bafff28c3b8c8a1598595aa0aa90f4b53d5216704448598d7f'
 BuildZip='a683dc5e08be726069a81068fe50d7542d371ea3516deb702bc8467aec5a11f1'
 NativeZip='1df3a19e697127599449420308e9a6d47f63303d048af3170cad0edf3c1c80fd'
}
$script:checks=[Collections.Generic.List[object]]::new()
$script:b3=[Collections.Generic.List[object]]::new()
$script:b2=[Collections.Generic.List[object]]::new()
$script:diff=[Collections.Generic.List[object]]::new()
function Check([string]$n,[bool]$ok,[string]$detail=''){
 $script:checks.Add([pscustomobject]@{name=$n;passed=$ok;detail=$detail})
 if(-not $ok){$script:diff.Add([pscustomobject]@{check=$n;detail=$detail});throw "B3B_REVIEW:$($n):$detail"}
}
function HashBytes([byte[]]$b){$a=[Security.Cryptography.SHA256]::Create();try{return ([BitConverter]::ToString($a.ComputeHash($b))).Replace('-','').ToLowerInvariant()}finally{$a.Dispose()}}
function HF([string]$p){$s=[IO.File]::OpenRead($p);$a=[Security.Cryptography.SHA256]::Create();try{return ([BitConverter]::ToString($a.ComputeHash($s))).Replace('-','').ToLowerInvariant()}finally{$s.Dispose();$a.Dispose()}}
function U16([byte[]]$b,[int]$o){if($o-lt 0-or $o-gt $b.Length-2){throw "U16_RANGE:$o"};[BitConverter]::ToUInt16($b,$o)}
function U32([byte[]]$b,[int]$o){if($o-lt 0-or $o-gt $b.Length-4){throw "U32_RANGE:$o"};[BitConverter]::ToUInt32($b,$o)}
function Eq([byte[]]$a,[byte[]]$b){if($a.Length-ne $b.Length){return $false};for($i=0;$i-lt $a.Length;$i++){if($a[$i]-ne $b[$i]){return $false}};return $true}
function Safe([string]$n){
 if([string]::IsNullOrWhiteSpace($n)-or $n.StartsWith('/')-or $n.StartsWith('\')-or $n.Contains(':')-or $n-match '(^|[/\\])\.\.([/\\]|$)'-or $n.Contains([char]0)){throw "UNSAFE_ZIP_PATH:$n"}
 $n.Replace('\','/')
}
function ExpandZip([string]$zip,[string]$dest,[int]$count){
 if(Test-Path $dest){Remove-Item $dest -Recurse -Force};[IO.Directory]::CreateDirectory($dest)|Out-Null
 $z=[IO.Compression.ZipFile]::OpenRead($zip)
 try{
  if($z.Entries.Count-ne $count){throw "ZIP_COUNT:$($z.Entries.Count)/$count"}
  $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
  foreach($e in $z.Entries){
   $rel=Safe $e.FullName;if(-not $seen.Add($rel)){throw "ZIP_DUP:$rel"}
   if((($e.ExternalAttributes-shr 16)-band 0xf000)-eq 0xa000){throw "ZIP_SYMLINK:$rel"}
   $destPath=[IO.Path]::GetFullPath((Join-Path $dest $rel.Replace('/',[IO.Path]::DirectorySeparatorChar)))
   $prefix=[IO.Path]::GetFullPath($dest).TrimEnd([IO.Path]::DirectorySeparatorChar)+[IO.Path]::DirectorySeparatorChar
   if(-not $destPath.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)){throw "ZIP_ESCAPE:$rel"}
   if($e.FullName.EndsWith('/')){[IO.Directory]::CreateDirectory($destPath)|Out-Null;continue}
   [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($destPath))|Out-Null
   $i=$e.Open();$o=[IO.File]::Create($destPath);try{$i.CopyTo($o)}finally{$o.Dispose();$i.Dispose()}
  }
 }finally{$z.Dispose()}
}
function ZipCheck([string]$p){$z=[IO.Compression.ZipFile]::OpenRead($p);try{foreach($e in $z.Entries){$s=$e.Open();$h=[Security.Cryptography.SHA256]::Create();try{$null=$h.ComputeHash($s)}finally{$h.Dispose();$s.Dispose()}};return $z.Entries.Count}finally{$z.Dispose()}}
function VerifyManifest([string]$root,[string]$manifestPath){
 $m=Get-Content $manifestPath -Raw|ConvertFrom-Json -Depth 100
 $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 foreach($r in $m.entries){
  $rel=Safe ([string]$r.path);if(-not $seen.Add($rel)){throw "MANIFEST_DUP:$rel"}
  $p=Join-Path $root $rel.Replace('/',[IO.Path]::DirectorySeparatorChar)
  if(-not(Test-Path $p -PathType Leaf)){throw "MANIFEST_MISSING:$rel"}
  if((Get-Item $p).Length-ne [long]$r.bytes-or (HF $p)-ne [string]$r.sha256){throw "MANIFEST_HASH:$rel"}
 }
 $actual=@(Get-ChildItem $root -File -Recurse|Where-Object {$_.FullName-ne [IO.Path]::GetFullPath($manifestPath)}|ForEach-Object {$_.FullName.Substring([IO.Path]::GetFullPath($root).TrimEnd([IO.Path]::DirectorySeparatorChar).Length+1).Replace('\','/')})
 if($actual.Count-ne $m.entries.Count-or @($actual|Where-Object {-not $seen.Contains($_)}).Count-ne 0){throw 'MANIFEST_NOT_CLOSED'}
 return $m.entries.Count
}
function VerifyTextManifest([string]$root,[string]$name,[int]$expected){
 $p=Join-Path $root $name;$rows=@(Get-Content $p|Where-Object {-not [string]::IsNullOrWhiteSpace($_)})
 if($rows.Count-ne $expected){throw "SUM_COUNT:$name"}
 $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 foreach($line in $rows){
  if($line-notmatch '^\s*(\d+)\s+([0-9a-fA-F]{64})\s+(.+?)\s*$'){throw "SUM_ROW:$line"}
  $bytes=[long]$Matches[1];$sha=$Matches[2].ToLowerInvariant();$rel=Safe $Matches[3]
  if(-not $seen.Add($rel)){throw "SUM_DUP:$rel"}
  $f=Join-Path $root $rel.Replace('/',[IO.Path]::DirectorySeparatorChar)
  if(-not(Test-Path $f -PathType Leaf)-or (Get-Item $f).Length-ne $bytes-or (HF $f)-ne $sha){throw "SUM_HASH:$rel"}
 }
 $actual=@(Get-ChildItem $root -File -Recurse|Where-Object {$_.FullName-ne [IO.Path]::GetFullPath($p)}|ForEach-Object {$_.FullName.Substring([IO.Path]::GetFullPath($root).TrimEnd([IO.Path]::DirectorySeparatorChar).Length+1).Replace('\','/')})
 if($actual.Count-ne $rows.Count-or @($actual|Where-Object {-not $seen.Contains($_)}).Count-ne 0){throw "SUM_CLOSURE:$name"}
 return $rows.Count
}
function AuditPe([string]$path,[string]$sidecar,[string]$sha,[int]$bytes,[int]$expectedFunctions){
 $b=[IO.File]::ReadAllBytes($path);if($b.Length-ne $bytes-or (HashBytes $b)-ne $sha){throw "PE_ID:$path"}
 if($b.Length-lt 512-or $b[0]-ne 0x4d-or $b[1]-ne 0x5a){throw 'PE_DOS'}
 $pe=[int](U32 $b 0x3c);if((U32 $b $pe)-ne 0x4550){throw 'PE_SIGNATURE'}
 $machine=U16 $b ($pe+4);$ns=U16 $b ($pe+6);$os=U16 $b ($pe+20);$chars=U16 $b ($pe+22);$opt=$pe+24
 $magic=U16 $b $opt;$entry=U32 $b ($opt+16);$nd=U32 $b ($opt+108)
 if($machine-ne 0x8664-or $magic-ne 0x20b-or ($chars-band 0x2000)-eq 0-or $nd-lt 16){throw 'PE_AMD64_DLL_PROFILE'}
 $d=@{};for($i=0;$i-lt 16;$i++){$d[$i]=@((U32 $b ($opt+112+$i*8)),(U32 $b ($opt+116+$i*8)))}
 foreach($i in @(1,9,11,12,13,14)){if($d[$i][0]-ne 0-or $d[$i][1]-ne 0){throw "PE_FORBIDDEN_DIR:$i"}}
 $secOff=$opt+$os;$secs=@()
 for($i=0;$i-lt $ns;$i++){$o=$secOff+$i*40;$s=[pscustomobject]@{name=[Text.Encoding]::ASCII.GetString($b,$o,8).Trim([char]0);vs=(U32 $b ($o+8));va=(U32 $b ($o+12));rs=(U32 $b ($o+16));ro=(U32 $b ($o+20));flags=(U32 $b ($o+36))};if([uint64]$s.ro+$s.rs-gt [uint64]$b.Length){throw 'PE_SECTION_RANGE'};$secs+=$s}
 $map={param([uint32]$r,[uint32]$n) foreach($s in $secs){$span=[Math]::Max([uint64]$s.vs,[uint64]$s.rs);if([uint64]$r-ge $s.va-and ([uint64]$r+$n)-le ([uint64]$s.va+$span)){if(([uint64]$r-$s.va+$n)-gt $s.rs){throw "PE_RVA_NOT_RAW:$r"};return [int]([uint64]$s.ro+$r-$s.va)}};throw "PE_RVA_UNMAPPED:$r"}
 $text=$secs|Where-Object name -eq '.text'|Select-Object -First 1
 if($null-eq $text-or $entry-lt $text.va-or $entry-ge ([uint64]$text.va+$text.vs)-or ($text.flags-band 0x20000000)-eq 0){throw 'PE_ENTRY_NOT_TEXT'}
 $exp=& $map $d[0][0] 40;$nfn=U32 $b ($exp+20);$nn=U32 $b ($exp+24);$fr=U32 $b ($exp+28);$nr=U32 $b ($exp+32);$or=U32 $b ($exp+36)
 $na=& $map $nr ([uint32]($nn*4));$oa=& $map $or ([uint32]($nn*2));$fa=& $map $fr ([uint32]($nfn*4))
 $names=@();for($i=0;$i-lt $nn;$i++){$r=U32 $b ($na+$i*4);$o=& $map $r 1;$e=$o;while($e-lt $b.Length-and $b[$e]-ne 0){$e++};if($e-ge $b.Length){throw 'PE_EXPORT_NUL'};$names+=,[Text.Encoding]::ASCII.GetString($b,$o,$e-$o)}
 if($names.Count-ne 1-or $names[0]-ne 'Lexer'){throw "PE_EXPORT_SET:$($names-join ',')"}
 $ord=U16 $b $oa;if($ord-ge $nfn){throw 'PE_EXPORT_ORDINAL'};$fRva=U32 $b ($fa+$ord*4);$null=& $map $fRva 1
 $idata=$secs|Where-Object name -eq '.idata'|Select-Object -First 1
 if($null-eq $idata-or $idata.rs-ne 512){throw 'PE_IDATA_SIZE'}
 for($i=0;$i-lt 512;$i++){if($b[[int]$idata.ro+$i]-ne 0){throw 'PE_IDATA_NONZERO'}}
 $pd=$secs|Where-Object name -eq '.pdata'|Select-Object -First 1;$xd=$secs|Where-Object name -eq '.xdata'|Select-Object -First 1
 if($null-eq $pd-or $null-eq $xd-or $d[3][0]-ne $pd.va-or $d[3][1]-ne $pd.vs-or $d[3][1]%12-ne 0){throw 'PE_EXCEPTION_TABLE'}
 $count=[int]($d[3][1]/12);if($count-ne $expectedFunctions){throw "PE_FUNCTION_COUNT:$count"}
 $side=[IO.File]::ReadAllBytes($sidecar);if($side.Length-ne $xd.vs){throw 'PE_SIDECAR_LENGTH'}
 $embedded=[byte[]]::new($side.Length);[Buffer]::BlockCopy($b,[int]$xd.ro,$embedded,0,$side.Length);if((HashBytes $embedded)-ne (HashBytes $side)){throw 'PE_SIDECAR_HASH'}
 $prior=[uint32]0;$records=@()
 for($i=0;$i-lt $count;$i++){
  $o=[int]$pd.ro+$i*12;$begin=U32 $b $o;$end=U32 $b ($o+4);$uw=U32 $b ($o+8)
  if($begin-ge $end-or $begin-lt $text.va-or $end-gt ([uint64]$text.va+$text.vs)-or $begin-lt $prior){throw "PE_RUNTIME_RANGE:$i"}
  $u=& $map $uw 4;$vf=$b[$u];$ver=$vf-band 7;$flags=$vf-shr 3;$ncode=$b[$u+2]
  if($ver-ne 1-or $flags-ne 0){throw "PE_UNWIND_FLAGS:$i"}
  $need=4+(([int](($ncode+1)-band 0xfe))*2);$null=& $map $uw ([uint32]$need)
  $ci=0
  while($ci-lt $ncode){$opb=$b[$u+5+$ci*2];$op=$opb-band 15;$info=$opb-shr 4;$extra=switch($op){0{0}1{if($info-eq 0){1}else{2}}2{0}3{0}4{1}5{2}6{0}8{1}9{2}10{0}default{-1}};if($extra-lt 0-or $ci+$extra-ge $ncode){throw "PE_UNWIND_OPCODE:$i/$op"};$ci+=1+$extra}
  $records+=,[pscustomobject]@{index=$i;begin=$begin;end=$end;unwind_rva=$uw;version=$ver;flags=$flags;codes=$ncode;record_bytes=$need};$prior=$end
 }
 [pscustomobject]@{bytes=$b.Length;sha256=(HashBytes $b);machine=$machine;pe32plus=$true;entrypoint_rva=$entry;sections=@($secs|ForEach-Object name);exports=$names;function_rva=$fRva;imports=0;iat=0;tls=0;bound_imports=0;delay_imports=0;clr=0;zero_idata=512;runtime_functions=$count;unwind_sidecar_sha256=(HashBytes $side);unwind_records=$records}
}
function NewSpan([int]$cap,[byte]$fill){
 if($cap-lt 0-or $cap-gt 16777216){throw "SPAN_SIZE:$cap"};$total=[Math]::Max(64,$cap+64);$p=[Runtime.InteropServices.Marshal]::AllocHGlobal($total)
 for($i=0;$i-lt $total;$i++){[Runtime.InteropServices.Marshal]::WriteByte($p,$i,$fill)}
 for($i=0;$i-lt 32;$i++){[Runtime.InteropServices.Marshal]::WriteByte($p,$i,0xd3);[Runtime.InteropServices.Marshal]::WriteByte($p,32+$cap+$i,0x7c)}
 [pscustomobject]@{base=$p;ptr=[IntPtr]::Add($p,32);cap=$cap}
}
function Put($s,[byte[]]$b){if($b.Length-gt $s.cap){throw 'SPAN_INPUT_TOO_LARGE'};for($i=0;$i-lt $b.Length;$i++){[Runtime.InteropServices.Marshal]::WriteByte($s.ptr,$i,$b[$i])}}
function GetBytes($s){$b=[byte[]]::new($s.cap);for($i=0;$i-lt $s.cap;$i++){$b[$i]=[Runtime.InteropServices.Marshal]::ReadByte($s.ptr,$i)};return ,$b}
function Guards($s){for($i=0;$i-lt 32;$i++){if([Runtime.InteropServices.Marshal]::ReadByte($s.base,$i)-ne 0xd3-or [Runtime.InteropServices.Marshal]::ReadByte($s.base,32+$s.cap+$i)-ne 0x7c){return $false}};return $true}
function FreeSpan($s){if($null-ne $s-and $s.base-ne [IntPtr]::Zero){[Runtime.InteropServices.Marshal]::FreeHGlobal($s.base);$s.base=[IntPtr]::Zero}}

Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
[UnmanagedFunctionPointer(CallingConvention.Cdecl)]
public delegate int B3BLexer(IntPtr input, UInt32 inputLength, IntPtr output, UInt32 outputCapacity);
'@

$work=Join-Path $EvidenceRoot 'work';$outer=Join-Path $work 'outer';$inner=Join-Path $work 'inner'
[IO.Directory]::CreateDirectory($work)|Out-Null
Check 'Windows AMD64 independent reviewer process' ([Environment]::Is64BitProcess-and $env:RUNNER_OS-eq 'Windows') "$env:RUNNER_OS/$([Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture)"
Check 'Immutable Engine source identity supplied separately from reviewer provenance' ($EngineSourceSha-eq $E.Engine-and $ReviewerWorkflowSha-match '^[0-9a-f]{40}$'-and $ReviewerWorkflowBlobSha-match '^[0-9a-f]{40}$'-and $ReviewerScriptBlobSha-match '^[0-9a-f]{40}$') "engine=$EngineSourceSha reviewer=$ReviewerWorkflowSha"
$head=(& git -C $EngineSourceRoot rev-parse HEAD).Trim();if($LASTEXITCODE-ne 0){throw 'ENGINE_HEAD'}
Check 'Engine checkout exactly matches B3-A accepted source SHA' ($head-eq $E.Engine) $head
$base=(& git -C $EngineSourceRoot merge-base $E.E4Base HEAD).Trim();if($LASTEXITCODE-ne 0){throw 'ENGINE_ANCESTRY'}
Check 'Engine source descends from accepted E4-C' ($base-eq $E.E4Base) $base
Check 'Immutable B3-A5 outer artifact bytes and SHA-256' ((Get-Item $PrimaryArtifactZip).Length-eq $E.ArtifactBytes-and (HF $PrimaryArtifactZip)-eq $E.ArtifactSha) "bytes=$((Get-Item $PrimaryArtifactZip).Length) sha=$(HF $PrimaryArtifactZip)"
ExpandZip $PrimaryArtifactZip $outer 2
$cl=Join-Path $outer 'B3A5-Artifact-Closure.json';$ip=Join-Path $outer $E.Inner
if(-not(Test-Path $cl)-or -not(Test-Path $ip)){throw 'OUTER_MEMBERS'}
$closure=Get-Content $cl -Raw|ConvertFrom-Json -Depth 40
Check 'Outer closure binds exact run, Engine, Compiler and corpus' ($closure.workflow_run_id-eq '48777526209'-and $closure.engine_commit-eq $E.Engine-and $closure.compiler_commit-eq $E.Compiler-and $closure.frozen_corpus_sha256-eq $E.Corpus) ''
Check 'Nested package size and SHA-256' ((Get-Item $ip).Length-eq $E.InnerBytes-and (HF $ip)-eq $E.InnerSha) ''
ZipCheck $ip|Out-Null;ExpandZip $ip $inner 360
$mp=Join-Path $inner 'B3A5-Package-Manifest.json'
Check 'Package manifest hash is exact' ((HF $mp)-eq $E.ManifestSha) (HF $mp)
$m=Get-Content $mp -Raw|ConvertFrom-Json -Depth 100
Check 'Package manifest fixes the exact Engine/compiler/run and 359 entries' ($m.engine_commit-eq $E.Engine-and $m.compiler_commit-eq $E.Compiler-and [string]$m.workflow_run_id-eq '48777526209'-and $m.entries.Count-eq 359-and $m.file_count-eq 359) ''
$manifestEntryCount=VerifyManifest $inner $mp;Check 'Every manifest path,size,SHA and closed package membership verifies' ($manifestEntryCount-eq 359) "verified=$manifestEntryCount"
$build=Join-Path $inner 'archives/B3A5-Build-Evidence.zip';$native=Join-Path $inner 'archives/B3A5-Native-Evidence.zip'
Check 'Nested build/native archive hashes match closure' ((HF $build)-eq $E.BuildZip-and (HF $native)-eq $E.NativeZip) ''
Check 'Nested archives fully decompress and CRC-check' ((ZipCheck $build)-eq 29-and (ZipCheck $native)-eq 356) ''
$be=Join-Path $work 'build-archive';$ne=Join-Path $work 'native-archive';ExpandZip $build $be 29;ExpandZip $native $ne 356
Check 'Nested build/native SHA256SUMS manifests close every archive member' ((VerifyTextManifest $be 'B3A4-SHA256SUMS.txt' 28)-eq 28-and (VerifyTextManifest $ne 'B3A4-Native-SHA256SUMS.txt' 355)-eq 355) ''

$corpusPath=Join-Path $FrozenCorpusRoot 'tests/rea6-1b2/b3/REA6.1B.3-B3-0-Canonical-Exact-Byte-Corpus.json'
$corpusBytes=[IO.File]::ReadAllBytes($corpusPath)
Check 'Frozen 97-case corpus SHA-256' ((HashBytes $corpusBytes)-eq $E.Corpus) (HashBytes $corpusBytes)
$corpus=Get-Content $corpusPath -Raw|ConvertFrom-Json -Depth 100
$core=@($corpus.cases|Where-Object population -eq 'B3O_CORE');$re=@($corpus.cases|Where-Object population -eq 'B3RE_CANDIDATE')
Check 'B3-0 ACCEPT corpus has exact 69 core plus 28 B3RE population' ($corpus.schema-eq 'sharnou-rea61b3-b3-0-canonical-exact-byte-corpus/1'-and $corpus.disposition-eq 'ACCEPT'-and $corpus.cases.Count-eq 97-and $core.Count-eq 69-and $re.Count-eq 28) ''
$ids=@($corpus.cases|ForEach-Object case_id)
Check 'All 97 frozen IDs unique and C2-adjudicated ACCEPT' ((@($ids|Sort-Object -Unique).Count-eq 97)-and @($corpus.cases|Where-Object { $_.c2_disposition -ne 'ACCEPT' }).Count-eq 0) ''

$ev=Join-Path $inner 'evidence'
$ca=AuditPe (Join-Path $ev 'Sharnou-A4-Lexer-Candidate.dll') (Join-Path $ev 'Sharnou-A4-Lexer-Candidate.dll.unwindinfo.bin') $E.Candidate 179712 35
$co=AuditPe (Join-Path $ev 'Sharnou-E4C-Control.dll') (Join-Path $ev 'Sharnou-E4C-Control.dll.unwindinfo.bin') $E.Control 73216 13
Check 'Downloaded integrated DLL PE/export/import/IAT/TLS/bound/delay/CLR/.idata and 35 unwind records qualify' ($ca.exports.Count-eq 1-and $ca.exports[0]-eq 'Lexer'-and $ca.runtime_functions-eq 35-and $ca.imports-eq 0-and $ca.iat-eq 0-and $ca.tls-eq 0-and $ca.bound_imports-eq 0-and $ca.delay_imports-eq 0-and $ca.clr-eq 0-and $ca.zero_idata-eq 512) ''
Check 'E4-C control image PE boundary and 13 unwind records qualify' ($co.exports.Count-eq 1-and $co.exports[0]-eq 'Lexer'-and $co.runtime_functions-eq 13-and $co.imports-eq 0-and $co.iat-eq 0-and $co.tls-eq 0-and $co.bound_imports-eq 0-and $co.delay_imports-eq 0-and $co.clr-eq 0) ''

$isolated=Join-Path $work 'isolated';$cd=Join-Path $isolated 'candidate';$bd=Join-Path $isolated 'control'
[IO.Directory]::CreateDirectory($cd)|Out-Null;[IO.Directory]::CreateDirectory($bd)|Out-Null
$cp=Join-Path $cd 'Sharnou.dll';$bp=Join-Path $bd 'Sharnou.dll'
[IO.File]::Copy((Join-Path $ev 'Sharnou-A4-Lexer-Candidate.dll'),$cp,$true);[IO.File]::Copy((Join-Path $ev 'Sharnou-E4C-Control.dll'),$bp,$true)
Check 'Isolated candidate/control directories each contain only the downloaded DLL' (@(Get-ChildItem $cd -Force).Count-eq 1-and @(Get-ChildItem $bd -Force).Count-eq 1)
$mods=[Collections.Generic.List[IntPtr]]::new()
try{
 $cm=[Runtime.InteropServices.NativeLibrary]::Load($cp);$bm=[Runtime.InteropServices.NativeLibrary]::Load($bp);$mods.Add($cm);$mods.Add($bm)
 $ce=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer([Runtime.InteropServices.NativeLibrary]::GetExport($cm,'Lexer'),[B3BLexer])
 $be=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer([Runtime.InteropServices.NativeLibrary]::GetExport($bm,'Lexer'),[B3BLexer])
 Check 'Only the downloaded isolated Lexer exports are callable' ($null-ne $ce-and $null-ne $be)

 $idx=0
 foreach($c in $corpus.cases){
  $idx++;[byte[]]$req=[Convert]::FromBase64String([string]$c.request.base64);[byte[]]$expected=[Convert]::FromBase64String([string]$c.response.base64);[byte[]]$payloadExpected=[Convert]::FromBase64String([string]$c.response.payload.base64)
  if($req.Length-ne $c.request.bytes-or (HashBytes $req)-ne $c.request.sha256-or $expected.Length-ne $c.response.bytes-or (HashBytes $expected)-ne $c.response.sha256){throw "B3_CORPUS_HASH:$($c.case_id)"}
  $cap=$expected.Length;if($null-ne $c.request.capacity){$cap=[int]$c.request.capacity};if($cap-lt $expected.Length){throw "B3_CAPACITY:$($c.case_id)"}
  $ins=NewSpan $req.Length 0;$outs=NewSpan $cap 0xa5
  try{
   Put $ins $req;$before=GetBytes $ins
   $ret=[int]$ce.Invoke($ins.ptr,[uint32]$req.Length,$outs.ptr,[uint32]$cap);$all=GetBytes $outs
   $actual=[byte[]]::new($expected.Length);[Buffer]::BlockCopy($all,0,$actual,0,$expected.Length)
   $tail=$true;for($t=$expected.Length;$t-lt $all.Length;$t++){if($all[$t]-ne 0xa5){$tail=$false;break}}
   $stable=Eq (GetBytes $ins) $before;$guard=(Guards $ins)-and (Guards $outs)
   if($ret-ne [int]$c.response.transport_return-or -not(Eq $actual $expected)-or -not $tail-or -not $stable-or -not $guard){throw "B3_NATIVE_REPLAY:$($c.case_id)"}
   if($expected.Length-eq 0){
    if($ret-ne [int]$c.response.transport_return-or $null-ne $c.response.fields-or $payloadExpected.Length-ne 0){throw "B3_NO_WRITE_EXPECTATION:$($c.case_id)"}
    $script:b3.Add([pscustomobject]@{index=$idx;case_id=$c.case_id;population=$c.population;request_bytes=$req.Length;request_sha256=(HashBytes $req);response_bytes=0;response_sha256=(HashBytes $actual);transport_return=$ret;result_code=$null;diagnostic_offset=$null;diagnostic_length=$null;diagnostic_line=$null;diagnostic_column=$null;payload_bytes=0;payload_sha256=(HashBytes ([byte[]]@()));source_immutable=$stable;tail_untouched=$tail;guards_preserved=$guard;disposition='PASS_NO_WRITE'})
    Check "B3 no-write $($c.case_id)" $true 'Zero-byte response; full output remained sentinel-filled.'
    continue
   }
   if($actual.Length-lt 36-or [Text.Encoding]::ASCII.GetString($actual,0,4)-ne 'SHP1'){throw "B3_HEADER:$($c.case_id)"}
   $fields=[ordered]@{magic='SHP1';header_bytes=(U32 $actual 4);result_code=(U32 $actual 8);diagnostic_offset=(U32 $actual 12);diagnostic_length=(U32 $actual 16);diagnostic_line=(U32 $actual 20);diagnostic_column=(U32 $actual 24);payload_bytes=(U32 $actual 28);required_bytes=(U32 $actual 32)}
   foreach($k in $fields.Keys){if([string]$fields[$k]-ne [string]$c.response.fields.$k){throw "B3_HEADER_FIELD:$($c.case_id):$k"}}
   if($fields.payload_bytes-ne $payloadExpected.Length){throw "B3_PAYLOAD_SIZE:$($c.case_id)"}
   [byte[]]$payload=[byte[]]::new([int]$fields.payload_bytes);if($payload.Length){[Buffer]::BlockCopy($actual,36,$payload,0,$payload.Length)}
   if(-not(Eq $payload $payloadExpected)-or (HashBytes $payload)-ne $c.response.payload.sha256){throw "B3_PAYLOAD_HASH:$($c.case_id)"}
   if($null-ne $c.response.diagnostic){$d=$c.response.diagnostic;if($fields.diagnostic_offset-ne $d.offset-or $fields.diagnostic_length-ne $d.length-or $fields.diagnostic_line-ne $d.line-or $fields.diagnostic_column-ne $d.column-or $d.payload_bytes-ne $payload.Length-or $d.payload_sha256-ne (HashBytes $payload)){throw "B3_DIAGNOSTIC_TUPLE:$($c.case_id)"}}
   $script:b3.Add([pscustomobject]@{index=$idx;case_id=$c.case_id;population=$c.population;request_bytes=$req.Length;request_sha256=(HashBytes $req);response_bytes=$actual.Length;response_sha256=(HashBytes $actual);transport_return=$ret;result_code=$fields.result_code;diagnostic_offset=$fields.diagnostic_offset;diagnostic_length=$fields.diagnostic_length;diagnostic_line=$fields.diagnostic_line;diagnostic_column=$fields.diagnostic_column;payload_bytes=$payload.Length;payload_sha256=(HashBytes $payload);source_immutable=$stable;tail_untouched=$tail;guards_preserved=$guard;disposition='PASS'})
   Check "B3 replay $($c.case_id)" $true (HashBytes $actual)
  }finally{FreeSpan $ins;FreeSpan $outs}
 }
 Check 'All 97 frozen B3 cases replay exactly once and in corpus order' ($script:b3.Count-eq 97)

 $matrix=Get-Content (Join-Path $ev 'b2-matrix/prepared-48-call-matrix.json') -Raw|ConvertFrom-Json -Depth 80
 $a4=Get-Content (Join-Path $ev 'b2-a4-candidate/B2-A4-48-Call-Ledger.json') -Raw|ConvertFrom-Json -Depth 80
 $e4=Get-Content (Join-Path $ev 'b2-e4c-control/B2-E4C-48-Call-Ledger.json') -Raw|ConvertFrom-Json -Depth 80
 Check 'B2 prepared matrix and both historical ledgers contain 48 ordered records' ($matrix.Count-eq 48-and $a4.Count-eq 48-and $e4.Count-eq 48-and @($matrix|ForEach-Object {"$($_.lane)|$($_.case_id)|$($_.mode)"}|Sort-Object -Unique).Count-eq 48)
 for($i=0;$i-lt 48;$i++){
  $m=$matrix[$i];if($m.case_id-ne $a4[$i].case_id-or $m.case_id-ne $e4[$i].case_id-or $m.mode-ne $a4[$i].mode-or $m.mode-ne $e4[$i].mode){throw "B2_ORDER:$i"}
  $data=[byte[]]@();if(-not [bool]$m.null_input){$p=Join-Path $ev ('b2-matrix/'+[string]$m.input_path);$data=[IO.File]::ReadAllBytes($p)}
  if($data.Length-ne [int]$m.input_bytes-or (HashBytes $data)-ne [string]$m.input_sha256){throw "B2_INPUT_HASH:$($m.case_id)"}
  $cap=[int]$m.capacity;$ci=$null;$coi=$null;$outc=$null;$outb=$null
  try{
   if(-not [bool]$m.null_input){$ci=NewSpan $data.Length 0;Put $ci $data;$coi=NewSpan $data.Length 0;Put $coi $data}
   if(-not [bool]$m.null_output){$outc=NewSpan $cap 0xa5;$outb=NewSpan $cap 0xa5}
   $cip=if($null-eq $ci){[IntPtr]::Zero}else{$ci.ptr};$bip=if($null-eq $coi){[IntPtr]::Zero}else{$coi.ptr}
   $cop=if($null-eq $outc){[IntPtr]::Zero}else{$outc.ptr};$bop=if($null-eq $outb){[IntPtr]::Zero}else{$outb.ptr}
   $cr=[int]$ce.Invoke($cip,[uint32]$data.Length,$cop,[uint32]$cap);$br=[int]$be.Invoke($bip,[uint32]$data.Length,$bop,[uint32]$cap)
   if($cr-ne [int]$m.expected_return-or $br-ne [int]$m.expected_return){throw "B2_RETURN:$($m.case_id)"}
   [byte[]]$cb=@();[byte[]]$bb=@();if($null-ne $outc){$cb=GetBytes $outc;$bb=GetBytes $outb}
   if(-not(Eq $cb $bb)){throw "B2_BYTE_PARITY:$($m.case_id)"}
   $src1=$true;$src2=$true;if($null-ne $ci){$src1=Eq (GetBytes $ci) $data;$src2=Eq (GetBytes $coi) $data}
   $guard=$true;foreach($s in @($ci,$coi,$outc,$outb)){if($null-ne $s-and -not(Guards $s)){$guard=$false}}
   if(-not $src1-or -not $src2-or -not $guard){throw "B2_GUARD_INPUT:$($m.case_id)"}
   $written=[int]$m.expected_written_length;$header=@();$tc=0;$th=HashBytes ([byte[]]@())
   if($null-ne $outc){if($written-gt $cap){throw 'B2_WRITTEN_GT_CAPACITY'};for($t=$written;$t-lt $cap;$t++){if($cb[$t]-ne 0xa5-or $bb[$t]-ne 0xa5){throw "B2_TAIL:$($m.case_id)"}}
    if($written-ge 36){$header=@(for($d=0;$d-lt 9;$d++){U32 $cb ($d*4)});if(($header-join '|')-ne ($m.expected_header_fields-join '|')){throw "B2_HEADER:$($m.case_id)"};$tc=[int]$header[3];$tokenBytes=$written-36;if($tokenBytes-ne $tc*24){throw "B2_TOKEN_LENGTH:$($m.case_id)"};$tokens=[byte[]]::new($tokenBytes);if($tokenBytes){[Buffer]::BlockCopy($cb,36,$tokens,0,$tokenBytes)};$th=HashBytes $tokens;if($tc-ne [int]$m.expected_token_count-or $(if($tc -eq 0){''}else{$th}) -ne [string]$m.expected_token_sha256){throw "B2_TOKEN_HASH:$($m.case_id)"}}
   }elseif($written-ne 0){throw "B2_NULL_OUTPUT_WRITE:$($m.case_id)"}
   if($m.lane-like 'HIGH_*'){if($null-eq $ci-or $null-eq $outc-or $ci.ptr.ToInt64()-le 0xffffffff-or $outc.ptr.ToInt64()-le 0xffffffff){throw "B2_HIGH_ADDRESS:$($m.case_id)"}}
   $script:b2.Add([pscustomobject]@{index=$i+1;lane=$m.lane;case_id=$m.case_id;mode=$m.mode;input_sha256=(HashBytes $data);input_bytes=$data.Length;capacity=$cap;candidate_return=$cr;control_return=$br;expected_return=$m.expected_return;candidate_output_sha256=$(if($cb.Length){HashBytes $cb}else{''});control_output_sha256=$(if($bb.Length){HashBytes $bb}else{''});byte_identical=$true;input_immutable=($src1-and $src2);guards_preserved=$guard;header_fields=$header;token_count=$tc;token_sha256=$th;disposition='PASS'})
   Check "B2 parity $($m.case_id)" $true "return=$cr"
  }finally{FreeSpan $ci;FreeSpan $coi;FreeSpan $outc;FreeSpan $outb}
 }
 Check 'All 48 B2 calls independently replayed with exact candidate/control byte parity' ($script:b2.Count-eq 48-and @($script:b2|Where-Object {-not $_.byte_identical}).Count-eq 0)
}finally{foreach($x in $mods){if($x-ne [IntPtr]::Zero){[Runtime.InteropServices.NativeLibrary]::Free($x)}}}

[IO.Directory]::CreateDirectory($EvidenceRoot)|Out-Null
$script:b3|ConvertTo-Json -Depth 50|Set-Content (Join-Path $EvidenceRoot 'B3B-97-Independent-Replay-Ledger.json') -Encoding UTF8
$script:b2|ConvertTo-Json -Depth 50|Set-Content (Join-Path $EvidenceRoot 'B3B-48-B2-Parity-Ledger.json') -Encoding UTF8
$ca|ConvertTo-Json -Depth 40|Set-Content (Join-Path $EvidenceRoot 'B3B-Candidate-PE-Audit.json') -Encoding UTF8
$co|ConvertTo-Json -Depth 40|Set-Content (Join-Path $EvidenceRoot 'B3B-Control-PE-Audit.json') -Encoding UTF8
$script:checks|ConvertTo-Json -Depth 30|Set-Content (Join-Path $EvidenceRoot 'B3B-Independent-Checks.json') -Encoding UTF8
$script:diff|ConvertTo-Json -Depth 30|Set-Content (Join-Path $EvidenceRoot 'B3B-Discrepancy-Ledger.json') -Encoding UTF8
$report=[ordered]@{
 schema='sharnou-rea61b3-b3-b-independent-downloaded-package-review/1'
 disposition='PASS_INDEPENDENT_B3_B_REVIEW_PENDING_B3_C_EXACT_HEAD_RECONCILIATION'
 artifact=[ordered]@{artifact_id='16519522584';primary_run_id='48777526209';outer_sha256=$E.ArtifactSha;inner_sha256=$E.InnerSha;manifest_entries=$manifestEntryCount}
 source=[ordered]@{engine_source_sha=$EngineSourceSha;e4c_ancestor=$E.E4Base;compiler_pin=$E.Compiler;corpus_sha256=$E.Corpus}
 reviewer=[ordered]@{workflow_commit_sha=$ReviewerWorkflowSha;workflow_blob_sha=$ReviewerWorkflowBlobSha;script_blob_sha=$ReviewerScriptBlobSha;run_id=$env:GITHUB_RUN_ID;job=$env:GITHUB_JOB;os=$env:RUNNER_OS;process_architecture=[Runtime.InteropServices.RuntimeInformation]::ProcessArchitecture.ToString();primary_test_driver_imported=$false;primary_in_memory_dll_used=$false}
 replay=[ordered]@{b3_cases=$script:b3.Count;b3_core=$core.Count;b3re=$re.Count;b2_calls=$script:b2.Count;b2_byte_parity=@($script:b2|Where-Object {-not $_.byte_identical}).Count;checks=$script:checks.Count;failed_checks=@($script:checks|Where-Object {-not $_.passed}).Count;discrepancies=$script:diff.Count}
 limitations=@('B3-C exact-head reconciliation remains mandatory.','This review does not authorize B.4 or promote product source.','Only the exact DLLs extracted from immutable B3-A5 artifact 16519522584 were loaded.')
 hashes_are_integrity_evidence_not_signatures=$true
}
$rp=Join-Path $EvidenceRoot 'B3B-Independent-Review-Report.json';$report|ConvertTo-Json -Depth 80|Set-Content $rp -Encoding UTF8
$sum=[Collections.Generic.List[string]]::new()
Get-ChildItem $EvidenceRoot -File -Recurse|Where-Object {$_.FullName-ne [IO.Path]::GetFullPath($rp)-and $_.Name-ne 'B3B-Independent-Review-SHA256SUMS.txt'}|Sort-Object FullName|ForEach-Object {$rel=$_.FullName.Substring([IO.Path]::GetFullPath($EvidenceRoot).TrimEnd([IO.Path]::DirectorySeparatorChar).Length+1).Replace('\','/');$sum.Add((HF $_.FullName)+[char]9+$_.Length+[char]9+$rel)}
[IO.File]::WriteAllLines((Join-Path $EvidenceRoot 'B3B-Independent-Review-SHA256SUMS.txt'),$sum,[Text.UTF8Encoding]::new($false))
Write-Host "B3-B INDEPENDENT REVIEW PASS: B3=$($script:b3.Count)/97; B2=$($script:b2.Count)/48; checks=$($script:checks.Count); discrepancies=$($script:diff.Count)"
