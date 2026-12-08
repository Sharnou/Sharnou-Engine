[CmdletBinding()]
param([string]$Repository='Sharnou/Sharnou-Engine',[string]$GitHubToken=$env:GITHUB_TOKEN,[string]$OutputRoot='Build/Evidence/REA6.1B.2-E3.4-D-Aggregate',[string]$VerifyPackageZip='')
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$script:checks=[Collections.Generic.List[object]]::new()
$script:log=[Collections.Generic.List[string]]::new()
$script:crcTable=[uint32[]]::new(256)
for($n=0;$n-lt 256;$n++){$v=[uint32]$n;for($j=0;$j-lt 8;$j++){if($v-band 1){$v=[uint32](([uint64]$v-shr 1)-bxor [uint64]3988292384)}else{$v=[uint32]($v-shr 1)}};$script:crcTable[$n]=$v}
$P=[ordered]@{
 branch='implementation/dg-0.2c1-rea6-1b2-byte-lexer-20261208'
 bRun='48102383616';bArt='16186484094';bHead='5ba0f32242ccb951b0c63be7417f06cf3675d156';bStart='b30542c00bb6e99b0fbaa4968b69ec352d47837b'
 bOuter='b2fb098776e9e7074bc736a59db661c12b494403ab751bf018f1cb43b3ed1e74';bInner='5fdb3a8f8884b9a72080a62c0860f8b997a3b5cc4926100a19fbc6e3d2adee2a'
 cRun='48112587511';cArt='16192011328';cHead='25659ccc33ae1e6cf0995d492cff140726318117'
 cOuter='001220efc13a99cdb5e9bc877cff9ec284b630fb40c7c17118d9f87d326f78d8';cInner='d7496add5f4fca0cb0f59f01b45649328c20932d214c05aeb26733a378e0de00'
 cManifest='9faf4b81a33f2a3c8999df3afd688ad2238bd643584701d16f80a3e88eb27d1d';cReport='75c0c17f0283c1b0d1b270e8558657f3b3422edece3014c31aa2e39246cd4158'
 cReplay='49e872442d385f37da7dee365416d76e51fe930c052a0e8772248f45b5da04d6';cOverlay='71256329b8f7b1614cdbe7a98f3bb5fe9f337b6ecc8317e3d9524408a62f5e3c';cPe='3cb7a578f227abfd55058fa2d9193263e60234afe9809219deac7e85e97dde23'
 compiler='2ab1ff8b90d4329e3b784ea023d3b3f8179e4794';dll='d8c619f3701dfea795f3929cd6b18446bca2bb9211376da7669deb6792ad0739';dllBytes=27136
 export='SharnouRea61B2E34PunctuationOperatorsDirectives'
}
$engineBlobs=@{
 'docs/Implementation/REA6.1B.2-E3.4-Punctuation-Operators-Directives.md'='8fe56c4e2d6577b58f8236b21608ba28cc56ffa6'
 'docs/Implementation/REA6.1B.2-E3.4-B-Primary-Native-Qualification.md'='89cfb9abb2c9c4bc1497f1c0a4a99e2372780653'
 'docs/Implementation/REA6.1B.2-Lexer-Implementation-Plan.md'='27dbe3980bc6e5b2091f6f59f58ae5ed1bd9e0bf'
 'tests/rea6-1b2/e3-4/REA6.1B.2-E3.4-Punctuation-Operators-Directives-Cases.json'='859f15d7aa1a51db3616dd627e903e334f0439ee'
 'tests/rea6-1b2/e3-4/REA6.1B.2-E3.4-Punctuation-Operators-Directives-Probe.sharnou'='cc94978942cbfafafb12200e66ca13df3c3e8283'
 'tests/rea6-1b2/e3-2/REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json'='cc3582e27c454570530cf370e472b001343bc017'
 'tests/rea6-1b2/e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Cases.json'='8d6351773aeee31c3b46d8fecc97785fce149d46'
}
$compilerBlobs=@{
 'Stage0/SharnouCompiler.ps1'='5faa1078ac9aa03b8bbea416b766ca667a7b2bed'
 'Tools/SharnouPEVerify.ps1'='42e547b1059e53e4b0ea0887bba7bfe9cddbbbec'
 'Tests/Test-PeDllExports.ps1'='a70e34cba094497484c706a4df9dd3f3e9baa7ff'
 'Tests/Test-PeDllHostInvocation.ps1'='edf838ad48246b7468e1469bea575866e8c56198'
 'Tests/Test-StringPointerLengthAbi.ps1'='2493ace307478e5bdbef105caf002d1b021253ae'
 'Test.ps1'='699eb04aefdf1149aa5807107ce351f8c2aae676'
}
$transitions=[ordered]@{
 out_of_scope_number='accepted_E3.2_to_E3.3_numeric_ownership'
 out_of_scope_punctuation='new_E3.2_to_E3.4_semicolon'
 out_of_scope_operator='new_E3.2_to_E3.4_unsupported_plus'
 out_of_scope_directive='new_E3.2_to_E3.4_directive'
 unclassified_slash='new_E3.2_to_E3.4_unclassified_slash'
 out_of_scope_dot='new_E3.3_to_E3.4_dot'
 out_of_scope_unary_minus='new_E3.3_to_E3.4_minus_then_integer'
 out_of_scope_left_paren='new_E3.3_to_E3.4_left_paren'
 out_of_scope_comma_after_integer='new_E3.3_to_E3.4_integer_then_comma'
}
$suites=[ordered]@{'pe-dll-exports'=26;'pe-dll-host-invocation'=33;'string-pointer-length-abi'=11;'stage7a'=23}

function Log([string]$s){$line='[{0}] {1}'-f [DateTime]::UtcNow.ToString('o'),$s;$script:log.Add($line);Write-Host $line}
function Check([string]$name,[bool]$ok,[string]$detail=''){ $script:checks.Add([pscustomobject]@{name=$name;passed=$ok;detail=$detail});Log "CHECK $name : $(if($ok){'PASS'}else{'FAIL'}) $detail";if(-not $ok){throw "D qualification check failed: $name"} }
function HashBytes([byte[]]$b){$h=[Security.Cryptography.SHA256]::Create();try{return ([BitConverter]::ToString($h.ComputeHash($b))).Replace('-','').ToLowerInvariant()}finally{$h.Dispose()}}
function HashFile([string]$p){$h=[Security.Cryptography.SHA256]::Create();$s=[IO.File]::OpenRead($p);try{return ([BitConverter]::ToString($h.ComputeHash($s))).Replace('-','').ToLowerInvariant()}finally{$s.Dispose();$h.Dispose()}}
function ReadJson([string]$p){if(-not(Test-Path -LiteralPath $p -PathType Leaf)){throw "Missing evidence: $p"};return (Get-Content -LiteralPath $p -Raw -Encoding UTF8|ConvertFrom-Json)}
function SaveJson([string]$p,$v){[IO.File]::WriteAllText($p,($v|ConvertTo-Json -Depth 80),[Text.UTF8Encoding]::new($false))}
function U16([byte[]]$b,[int]$o){if($o-lt 0 -or $o+2-gt $b.Length){throw 'U16 bounds'};return [BitConverter]::ToUInt16($b,$o)}
function U32([byte[]]$b,[int]$o){if($o-lt 0 -or $o+4-gt $b.Length){throw 'U32 bounds'};return [BitConverter]::ToUInt32($b,$o)}
function CRC([byte[]]$b){$c=[uint32]::MaxValue;foreach($x in $b){$i=[int](($c-bxor [uint32]$x)-band 255);$c=[uint32](($c-shr 8)-bxor $script:crcTable[$i])};return ('{0:x8}'-f [uint32]($c-bxor [uint32]::MaxValue))}
function Norm([string]$p){$p=$p.Replace('\','/');if($p.StartsWith('/') -or $p -match '^[A-Za-z]:' -or $p.Contains([char]0)){throw "Unsafe ZIP path $p"};foreach($part in $p.Split('/')){if($part -eq '.' -or $part -eq '..'){throw "ZIP traversal $p"}};return $p}
function ZipEntries([string]$path){
 $b=[IO.File]::ReadAllBytes($path);$e=-1;$min=[Math]::Max(0,$b.Length-65557)
 for($i=$b.Length-22;$i-ge $min;$i--){if((U32 $b $i)-eq 0x06054b50){$e=$i;break}}
 if($e-lt 0 -or (U16 $b ($e+4))-ne 0 -or (U16 $b ($e+6))-ne 0){throw 'ZIP EOCD absent or split ZIP'}
 $count=U16 $b ($e+10);$disk=U16 $b ($e+8);$size=U32 $b ($e+12);$start=U32 $b ($e+16)
 if($count-ne $disk -or $count-eq 65535 -or $size-eq [uint32]::MaxValue -or $start-eq [uint32]::MaxValue){throw 'ZIP64/split ZIP excluded'}
 $pos=[int]$start;$list=[Collections.Generic.List[object]]::new()
 for($n=0;$n-lt $count;$n++){
  if((U32 $b $pos)-ne 0x02014b50){throw 'Invalid ZIP central record'}
  $flag=U16 $b ($pos+8);$method=U16 $b ($pos+10);$crc=U32 $b ($pos+16);$bytes=U32 $b ($pos+24)
  $nl=U16 $b ($pos+28);$el=U16 $b ($pos+30);$cl=U16 $b ($pos+32);$off=$pos+46
  $nb=[byte[]]::new($nl);if($nl){[Array]::Copy($b,$off,$nb,0,$nl)}
  $name=if($flag-band 0x0800){[Text.Encoding]::UTF8.GetString($nb)}else{[Text.Encoding]::ASCII.GetString($nb)}
  $name=Norm $name;if($method-ne 0 -and $method-ne 8){throw "ZIP compression $method unsupported"}
  $list.Add([pscustomobject]@{name=$name;crc=('{0:x8}'-f $crc);bytes=[uint64]$bytes})
  $pos=$off+$nl+$el+$cl
 }
 if($pos-ne ([int]$start+[int]$size)){throw 'ZIP central directory size mismatch'}
 return $list.ToArray()
}
function ExpandZip([string]$zipPath,[string]$root){
 if(Test-Path $root){Remove-Item $root -Recurse -Force};New-Item -ItemType Directory -Path $root -Force|Out-Null
 $cd=@(ZipEntries $zipPath);$central=@{};foreach($r in $cd){$k=$r.name.ToLowerInvariant();if($central.ContainsKey($k)){throw "ZIP duplicate path $($r.name)"};$central[$k]=$r}
 $z=[IO.Compression.ZipFile]::OpenRead($zipPath);$seen=@{};$obs=[Collections.Generic.List[object]]::new()
 try{
  if($z.Entries.Count-ne $cd.Count){throw "ZIP entry-count mismatch path=$zipPath managed=$($z.Entries.Count) central=$($cd.Count)"}
  $base=[IO.Path]::GetFullPath($root).TrimEnd('\')+'\'
  foreach($en in $z.Entries){
   $name=Norm $en.FullName;$dir=$name.EndsWith('/');$key=$name.TrimEnd('/').ToLowerInvariant()
   if($seen.ContainsKey($key)){throw "ZIP duplicate/case collision $name"};$seen[$key]=$true
   if(-not $central.ContainsKey($key)){throw "ZIP entry missing central record $name"}
   if([uint64]$en.Length-ne $central[$key].bytes){throw "ZIP declared size mismatch $name"}
   if($dir){if($en.Length-ne 0 -or $central[$key].crc-ne '00000000'){throw "Bad ZIP directory $name"};continue}
   $target=[IO.Path]::GetFullPath((Join-Path $root $name.Replace('/',[IO.Path]::DirectorySeparatorChar)))
   if(-not $target.StartsWith($base,[StringComparison]::OrdinalIgnoreCase)){throw "ZIP path escapes extraction root $name"}
   New-Item -ItemType Directory -Path (Split-Path -Parent $target) -Force|Out-Null
   $s=$en.Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);$data=$m.ToArray()}finally{$m.Dispose();$s.Dispose()}
   $crc=CRC $data;if($crc-ne $central[$key].crc){throw "ZIP CRC mismatch $name"};if([uint64]$data.Length-ne $central[$key].bytes){throw "ZIP inflated length mismatch $name"}
   [IO.File]::WriteAllBytes($target,$data);$obs.Add([pscustomobject]@{path=$name;bytes=$data.Length;crc32=$crc;sha256=(HashBytes $data)})
  }
 }finally{$z.Dispose()}
 return $obs.ToArray()
}
function Rel([string]$root,[string]$file){$r=[IO.Path]::GetFullPath($root).TrimEnd('\')+'\';$f=[IO.Path]::GetFullPath($file);if(-not $f.StartsWith($r,[StringComparison]::OrdinalIgnoreCase)){throw 'Manifest file outside root'};return $f.Substring($r.Length).Replace('\','/')}
function Manifest([string]$root,[int]$expected=-1){
 $mp=Join-Path $root 'evidence-manifest.tsv';if(-not(Test-Path $mp -PathType Leaf)){throw 'Manifest absent'}
 $rows=[Collections.Generic.List[object]]::new();$map=@{}
 foreach($line in [IO.File]::ReadAllLines($mp,[Text.Encoding]::UTF8)){
  if([string]::IsNullOrWhiteSpace($line)){continue};$p=$line.Split([char]9,3)
  if($p.Count-ne 3 -or $p[0]-notmatch '^[0-9a-f]{64}$' -or $p[1]-notmatch '^[0-9]+$'){throw "Bad manifest row $line"}
  $path=Norm $p[2];$key=$path.ToLowerInvariant();if($key-eq 'evidence-manifest.tsv' -or $map.ContainsKey($key)){throw "Duplicate or self manifest path $path"};$map[$key]=$true
  $file=Join-Path $root $path.Replace('/',[IO.Path]::DirectorySeparatorChar);if(-not(Test-Path $file -PathType Leaf)){throw "Manifest file absent $path"}
  $item=Get-Item $file;$sha=HashFile $file;if([int64]$item.Length-ne [int64]$p[1] -or $sha-ne $p[0]){throw "Manifest mismatch $path"}
  $rows.Add([pscustomobject]@{path=$path;sha256=$sha;bytes=[int64]$item.Length})
 }
 $files=@(Get-ChildItem $root -Recurse -File|Where-Object {$_.FullName-ne $mp})
 if($files.Count-ne $rows.Count){throw 'Manifest is not closed'}
 foreach($f in $files){if(-not $map.ContainsKey((Rel $root $f.FullName).ToLowerInvariant())){throw "Unmanifested payload $($f.Name)"}}
 if($expected-ge 0 -and $rows.Count-ne $expected){throw "Manifest rows expected $expected got $($rows.Count)"}
 return [pscustomobject]@{manifest_sha256=(HashFile $mp);manifest_rows=$rows.Count;payload_files=$files.Count;closed=$true;rows=$rows.ToArray()}
}
function RunInfo([string]$id,[string]$artifact,[string]$head,[string]$workflow){
 $headers=@{Authorization="Bearer $GitHubToken";Accept='application/vnd.github+json';'X-GitHub-Api-Version'='2022-11-28'};$base="https://api.github.com/repos/$Repository"
 $run=Invoke-RestMethod -Uri "$base/actions/runs/$id" -Headers $headers
 Check "Run $id completed and success" ($run.status-eq 'completed' -and $run.conclusion-eq 'success' -and $run.id.ToString()-eq $id) "$($run.status)/$($run.conclusion)"
 Check "Run $id exact head and branch" ($run.head_sha-eq $head -and $run.head_branch-eq $P.branch) $run.head_sha
 Check "Run $id exact workflow file" ($run.path-eq $workflow) $run.path
 $a=Invoke-RestMethod -Uri "$base/actions/runs/$id/artifacts?per_page=100" -Headers $headers
 $matches=@($a.artifacts|Where-Object {$_.id.ToString()-eq $artifact})
 Check "Artifact $artifact exists and unexpired" ($matches.Count-eq 1 -and -not $matches[0].expired) "found=$($matches.Count)"
 return [pscustomobject]@{run_id=$id;artifact_id=$artifact;head_sha=$run.head_sha;branch=$run.head_branch;workflow=$run.path;conclusion=$run.conclusion;artifact_name=$matches[0].name;size=$matches[0].size_in_bytes}
}
function Download([string]$id,[string]$path){
 $url="https://api.github.com/repos/$Repository/actions/artifacts/$id/zip"
 & curl.exe --fail --location --silent --show-error -H 'Accept: application/vnd.github+json' -H "Authorization: Bearer $GitHubToken" $url --output $path
 if($LASTEXITCODE-ne 0 -or -not(Test-Path $path -PathType Leaf)){throw "Download failed for artifact $id"}
}
function Ptr([string]$p){if($p-notmatch '^0x[0-9a-fA-F]{8,16}$'){throw "Bad native pointer $p"};return [Convert]::ToUInt64($p.Substring(2),16)}
function Slice([byte[]]$b,[int]$o,[int]$n){if($o-lt 0 -or $n-lt 0 -or [int64]$o+$n-gt $b.Length){throw 'PE slice out of range'};$r=[byte[]]::new($n);if($n){[Array]::Copy($b,$o,$r,0,$n)};return ,$r}
function Rva([uint64]$r,[uint64]$n,$sections,[int]$length){foreach($s in $sections){if($r-ge $s.rva -and $r+$n-le $s.rva+$s.raw){$o=$s.ptr+($r-$s.rva);if($o+$n-gt $length){throw 'RVA maps beyond file'};return [int]$o}};throw ('Unbacked RVA 0x{0:X}' -f $r)}
function ReadZ([byte[]]$b,[int]$o,[int]$limit){$e=$o;while($e-lt $limit -and $b[$e]-ne 0){$e++};if($e-eq $limit){throw 'Unterminated PE export name'};return [Text.Encoding]::ASCII.GetString($b,$o,$e-$o)}
function DecodeUnwind([byte[]]$b,[uint64]$r,$sections){
 $o=Rva $r 12 $sections $b.Length;$x=Slice $b $o 12;$v=$x[0]-band 7;$f=$x[0]-shr 3;$slots=[int]$x[2];$fr=$x[3]
 if($v-ne 1 -or $f-ne 0 -or $slots-ne 4){throw 'Invalid UNWIND_INFO header'}
 $alloc=[uint64]0;$push=[uint64]0;$ops=[Collections.Generic.List[object]]::new();$i=0
 while($i-lt $slots){
  $off=[int]$x[4+2*$i];$ob=[int]$x[5+2*$i];$op=$ob-band 15;$info=($ob-shr 4)-band 15
  switch($op){
   0 {$push+=8;$ops.Add([pscustomobject]@{opcode='PUSH_NONVOL';code_offset=$off;info=$info;bytes=8});$i++}
   1 {if($info-eq 0){if($i+1-ge $slots){throw 'Truncated ALLOC_LARGE'};$n=[uint64](U16 $x (4+2*($i+1)))*8;$used=2}elseif($info-eq 1){if($i+2-ge $slots){throw 'Truncated ALLOC_LARGE_FAR'};$lo=[uint64](U16 $x (4+2*($i+1)));$hi=[uint64](U16 $x (4+2*($i+2)));$n=$lo+($hi-shl 16);$used=3}else{throw 'Reserved ALLOC_LARGE'};$alloc+=$n;$ops.Add([pscustomobject]@{opcode='ALLOC_LARGE';code_offset=$off;info=$info;bytes=$n});$i+=$used}
   2 {$n=[uint64](8*$info+8);$alloc+=$n;$ops.Add([pscustomobject]@{opcode='ALLOC_SMALL';code_offset=$off;info=$info;bytes=$n});$i++}
   3 {$ops.Add([pscustomobject]@{opcode='SET_FPREG';code_offset=$off;info=$info;bytes=0});$i++}
   4 {if($i+1-ge $slots){throw 'Truncated SAVE_NONVOL'};$ops.Add([pscustomobject]@{opcode='SAVE_NONVOL';code_offset=$off;info=$info;bytes=0});$i+=2}
   5 {if($i+2-ge $slots){throw 'Truncated SAVE_NONVOL_FAR'};$ops.Add([pscustomobject]@{opcode='SAVE_NONVOL_FAR';code_offset=$off;info=$info;bytes=0});$i+=3}
   8 {if($i+1-ge $slots){throw 'Truncated SAVE_XMM128'};$ops.Add([pscustomobject]@{opcode='SAVE_XMM128';code_offset=$off;info=$info;bytes=0});$i+=2}
   9 {if($i+2-ge $slots){throw 'Truncated SAVE_XMM128_FAR'};$ops.Add([pscustomobject]@{opcode='SAVE_XMM128_FAR';code_offset=$off;info=$info;bytes=0});$i+=3}
   default {throw "Unsupported UNWIND_CODE opcode $op"}
  }
 }
 return [pscustomobject]@{version=$v;flags=$f;prologue_size=[int]$x[1];slots=$slots;frame_register=($fr-band 15);frame_offset=(($fr-shr 4));frame_offset_bytes=(($fr-shr 4)*16);hex=([BitConverter]::ToString($x)).Replace('-','').ToLowerInvariant();sha256=(HashBytes $x);allocation=$alloc;push_bytes=$push;total=($alloc+$push);operations=$ops.ToArray()}
}
function AuditPe([string]$dll,$bp,$bu,$bl,$buj,[byte[]]$ubin,$cp){
 $b=[IO.File]::ReadAllBytes($dll);$sha=HashBytes $b
 Check 'Candidate DLL SHA-256 and size' ($sha-eq $P.dll -and $b.Length-eq $P.dllBytes) "$sha / $($b.Length)"
 if((U16 $b 0)-ne 0x5a4d){throw 'MZ signature invalid'};$pe=[int](U32 $b 0x3c);if((U32 $b $pe)-ne 0x4550){throw 'PE signature invalid'}
 $machine=U16 $b ($pe+4);$n=U16 $b ($pe+6);$os=U16 $b ($pe+20);$ch=U16 $b ($pe+22);$o=$pe+24;$magic=U16 $b $o
 $secs=[Collections.Generic.List[object]]::new();$tab=$o+$os
 for($i=0;$i-lt $n;$i++){$h=$tab+40*$i;$name=[Text.Encoding]::ASCII.GetString($b,$h,8).Trim([char[]]@(0));$raw=[uint64](U32 $b ($h+16));$ptr=[uint64](U32 $b ($h+20));if($ptr+$raw-gt $b.Length){throw "Bad PE section $name"};$secs.Add([pscustomobject]@{name=$name;rva=[uint64](U32 $b ($h+12));virtual=[uint64](U32 $b ($h+8));raw=$raw;ptr=$ptr;flags=[uint32](U32 $b ($h+36))})}
 Check 'AMD64 PE32+ DLL / section geometry' ($machine-eq 0x8664 -and $magic-eq 0x20b -and ($ch-band 0x2000)-ne 0 -and $n-eq 7 -and $os-ge 240) "machine=$machine magic=$magic sections=$n"
 Check 'B PE header sidecar matches binary' ($bp.machine-eq '0x8664' -and $bp.optionalHeader-eq '0x020B' -and $bp.isDll -and $bp.sectionCount-eq $n) 'B PE metadata'
 $dirs=[ordered]@{export=[pscustomobject]@{rva=[uint64](U32 $b ($o+112));size=[uint64](U32 $b ($o+116))};import=[pscustomobject]@{rva=[uint64](U32 $b ($o+120));size=[uint64](U32 $b ($o+124))};exception=[pscustomobject]@{rva=[uint64](U32 $b ($o+136));size=[uint64](U32 $b ($o+140))};delay_import=[pscustomobject]@{rva=[uint64](U32 $b ($o+216));size=[uint64](U32 $b ($o+220))};clr=[pscustomobject]@{rva=[uint64](U32 $b ($o+224));size=[uint64](U32 $b ($o+228))}}
 foreach($d in @('import','delay_import','clr')){$bd=if($d-eq 'import'){'normal_import'}else{$d};$bDirectory=$bp.directories.$bd;$cDirectory=$cp.directories.$d;Check "No $d directory" ($dirs[$d].rva-eq 0 -and $dirs[$d].size-eq 0 -and $bDirectory.rva-eq 0 -and $bDirectory.size-eq 0 -and $cDirectory.rva-eq 0 -and $cDirectory.size-eq 0) 'B/C/actual values'}
 $ed=$dirs.export;$eo=Rva $ed.rva 40 $secs $b.Length;$nf=U32 $b ($eo+20);$nn=U32 $b ($eo+24);$base=U32 $b ($eo+16)
 $ft=Rva ([uint64](U32 $b ($eo+28))) ([uint64](4*$nf)) $secs $b.Length;$nt=Rva ([uint64](U32 $b ($eo+32))) ([uint64](4*$nn)) $secs $b.Length;$ot=Rva ([uint64](U32 $b ($eo+36))) ([uint64](2*$nn)) $secs $b.Length
 $exps=[Collections.Generic.List[object]]::new()
 for($i=0;$i-lt $nn;$i++){$nr=[uint64](U32 $b ($nt+4*$i));$no=Rva $nr 1 $secs $b.Length;$lim=$b.Length;foreach($s in $secs){if($nr-ge $s.rva -and $nr-lt $s.rva+$s.raw){$lim=[int]($s.ptr+$s.raw);break}};$name=ReadZ $b $no $lim;$idx=U16 $b ($ot+2*$i);if($idx-ge $nf){throw 'Export ordinal out of range'};$fr=[uint64](U32 $b ($ft+4*$idx));if($fr-ge $ed.rva -and $fr-lt $ed.rva+$ed.size){throw 'Forwarded export'};$section='';foreach($s in $secs){if($fr-ge $s.rva -and $fr-lt $s.rva+$s.raw -and ($s.flags-band 0x20000000)){$section=$s.name;break}};if(-not $section){throw 'Export not executable-backed'};$exps.Add([pscustomobject]@{name=$name;ordinal=([uint64]$base+$idx);rva=$fr;section=$section})}
 Check 'Exact named executable-backed export' ($nf-eq 1 -and $nn-eq 1 -and $exps.Count-eq 1 -and $exps[0].name-eq $P.export -and $exps[0].section-eq '.text' -and (@($bp.exports)[0].rva)-eq $exps[0].rva -and (@($cp.exports)[0].rva)-eq $exps[0].rva) $exps[0].name
 $ex=$dirs.exception;Check 'Exception table is 10 ordered RUNTIME_FUNCTION rows' ($ex.rva-gt 0 -and $ex.size-eq 120 -and $bp.runtimeFunctionCount-eq 10 -and $bu.function_records-eq 10 -and $cp.directories.exception.rva-eq $ex.rva -and $cp.directories.exception.size-eq 120) '10 x 12-byte rows'
 $po=Rva $ex.rva 120 $secs $b.Length;$pdata=Slice $b $po 120;$ph=HashBytes $pdata
 $text=@($secs|Where-Object {$_.name-eq '.text'});$ps=@($secs|Where-Object {$_.name-eq '.pdata'});$xs=@($secs|Where-Object {$_.name-eq '.xdata'})
 Check 'Unique .text/.pdata/.xdata sections' ($text.Count-eq 1 -and $ps.Count-eq 1 -and $xs.Count-eq 1) 'all required sections'
 $tb=Slice $b ([int]$text[0].ptr) ([int]$text[0].virtual);$th=HashBytes $tb;$xb=Slice $b ([int]$xs[0].ptr) 120;$xh=HashBytes $xb
 Check 'Actual .pdata hash equals B, C and linkmap' ($ph-eq $bu.pdata_sha256 -and $ph-eq $bl.runtime_function_table_sha256 -and $ph-eq $cp.pdata_sha256) $ph
 Check 'Actual .xdata hash equals B, C and linkmap' ($xh-eq $bu.xdata_sha256 -and $xh-eq $bu.unwind_binary_sha256 -and $xh-eq $bl.unwind_payload_sha256 -and $xh-eq $cp.xdata_sha256) $xh
 Check 'Actual executable .text payload hash equals B/C' ($th-eq $buj.text_sha256 -and $th-eq $cp.text_sha256 -and $tb.Length-eq 22546) $th
 Check '120-byte unwind binary is identical to PE .xdata' ($ubin.Length-eq 120 -and (HashBytes $ubin)-eq $xh -and [Convert]::ToBase64String($ubin)-eq [Convert]::ToBase64String($xb)) 'actual binary bytes'
 $rows=[Collections.Generic.List[object]]::new()
 for($i=0;$i-lt 10;$i++){
  $o=$po+12*$i;$begin=[uint64](U32 $b $o);$end=[uint64](U32 $b ($o+4));$ur=[uint64](U32 $b ($o+8))
  if($begin-ge $end -or ($i-gt 0 -and $begin-lt $rows[$i-1].end_rva)){throw 'Runtime-function ordering/extent failure'}
  $d=DecodeUnwind $b $ur $secs;$lb=$bl.functions[$i];$ub=$buj.records[$i];$cb=$cp.functions[$i]
  Check "Unwind $i exact RUNTIME_FUNCTION record" ($lb.runtime_function_index-eq $i -and $lb.begin_rva-eq $begin -and $lb.end_rva-eq $end -and $lb.unwind_rva-eq $ur -and $cb.index-eq $i -and $cb.begin_rva-eq $begin -and $cb.end_rva-eq $end -and $cb.unwind_rva-eq $ur -and $cb.symbol-eq $lb.symbol) $lb.symbol
  Check "Unwind $i binary record SHA matches B linkmap" ($d.sha256-eq $lb.unwind_sha256) "actual=$($d.sha256) linkmap=$($lb.unwind_sha256)"
  Check "Unwind $i binary record SHA matches B unwind JSON" ($d.sha256-eq $ub.unwind_info_sha256) "actual=$($d.sha256) sidecar=$($ub.unwind_info_sha256)"
  Check "Unwind $i binary record SHA matches C independent JSON" ($d.sha256-eq $cb.sha256) "actual=$($d.sha256) independent=$($cb.sha256)"
  Check "Unwind $i exact raw bytes match B hex" ($d.hex-eq ([string]$ub.unwind_info_hex).ToLowerInvariant()) "actual=$($d.hex) sidecar=$($ub.unwind_info_hex)"
  Check "Unwind $i header/version/slots match C decoder" ($d.version-eq $cb.version -and $d.flags-eq $cb.flags -and $d.prologue_size-eq $cb.prologue_size -and $d.slots-eq $cb.code_slots -and $d.frame_register-eq $cb.frame_register -and $d.frame_offset-eq $cb.frame_offset) "actual version=$($d.version) flags=$($d.flags) prologue=$($d.prologue_size) slots=$($d.slots) frame=$($d.frame_register)/$($d.frame_offset); C version=$($cb.version) flags=$($cb.flags) prologue=$($cb.prologue_size) slots=$($cb.code_slots) frame=$($cb.frame_register)/$($cb.frame_offset)"
  Check "Unwind $i stack operation totals match C" ($d.allocation-eq $cb.stack_allocation_excluding_pushes -and $d.push_bytes-eq $cb.saved_nonvolatile_push_bytes -and $d.total-eq $cb.stack_allocation_bytes_including_pushes) "allocation=$($d.allocation) savedPush=$($d.push_bytes)"
  $rows.Add([pscustomobject]@{index=$i;symbol=$lb.symbol;begin_rva=$begin;end_rva=$end;unwind_rva=$ur;sha256=$d.sha256;version=$d.version;flags=$d.flags;prologue_size=$d.prologue_size;code_slots=$d.slots;frame_register=$d.frame_register;frame_offset=$d.frame_offset;frame_offset_bytes=$d.frame_offset_bytes;allocation_excluding_pushes=$d.allocation;saved_nonvolatile_push_bytes=$d.push_bytes;allocation_including_pushes=$d.total;operations=$d.operations})
 }
 $frame=@($rows|Where-Object {$_.begin_rva-eq $exps[0].rva})
 Check 'Export frame stack accounting = 21872 + 8 = 21880' ($frame.Count-eq 1 -and $frame[0].allocation_excluding_pushes-eq 21872 -and $frame[0].saved_nonvolatile_push_bytes-eq 8 -and $frame[0].allocation_including_pushes-eq 21880 -and $bu.exported_frame_stack_allocation_bytes-eq 21872 -and $cp.functions[9].stack_allocation_excluding_pushes-eq 21872 -and $cp.functions[9].stack_allocation_bytes_including_pushes-eq 21880) 'saved push excluded from 21872 allocation'
 return [pscustomobject]@{dll_sha256=$sha;dll_bytes=$b.Length;machine='0x8664';optional_header='0x020B';is_dll=$true;exports=$exps.ToArray();directories=$dirs;pdata_sha256=$ph;pdata_bytes=120;xdata_sha256=$xh;xdata_bytes=120;text_sha256=$th;text_bytes=$tb.Length;runtime_function_count=10;unwind_functions=$rows.ToArray();export_frame=$frame[0]}
}
function MakePackage([string]$root,[string]$zipPath){
 $mf=Join-Path $root 'evidence-manifest.tsv';$lines=[Collections.Generic.List[string]]::new()
 $files=@(Get-ChildItem $root -Recurse -File|Where-Object {$_.FullName-ne $mf}|Sort-Object {Rel $root $_.FullName})
 foreach($f in $files){$row=(HashFile $f.FullName)+[char]9+[string]$f.Length+[char]9+(Rel $root $f.FullName);$lines.Add($row)}
 [IO.File]::WriteAllLines($mf,$lines.ToArray(),[Text.UTF8Encoding]::new($false))
 if(Test-Path $zipPath){Remove-Item $zipPath -Force}
 [IO.Compression.ZipFile]::CreateFromDirectory($root,$zipPath,[IO.Compression.CompressionLevel]::Optimal,$false)
 $verify=Join-Path ([IO.Path]::GetTempPath()) ('e34d-verify-'+[guid]::NewGuid().ToString('N'))
 try{$z=@(ExpandZip $zipPath $verify);$m=Manifest $verify;return [pscustomobject]@{sha256=(HashFile $zipPath);bytes=(Get-Item $zipPath).Length;zip_members=$z.Count;manifest_rows=$m.manifest_rows;manifest_sha256=$m.manifest_sha256;closed=$m.closed}}
 finally{if(Test-Path $verify){Remove-Item $verify -Recurse -Force -ErrorAction SilentlyContinue}}
}

if($VerifyPackageZip){
 $tmp=Join-Path ([IO.Path]::GetTempPath()) ('e34d-upload-'+[guid]::NewGuid().ToString('N'))
 try{$entries=@(ExpandZip ([IO.Path]::GetFullPath($VerifyPackageZip)) $tmp);$m=Manifest $tmp;Write-Host "PASS_E3_4D_UPLOADED_PACKAGE_MANIFEST_REVALIDATED rows=$($m.manifest_rows) members=$($entries.Count)";exit 0}
 finally{if(Test-Path $tmp){Remove-Item $tmp -Recurse -Force -ErrorAction SilentlyContinue}}
}

$OutputRoot=[IO.Path]::GetFullPath($OutputRoot);$parent=Split-Path -Parent $OutputRoot;New-Item -ItemType Directory -Path $parent -Force|Out-Null
if(Test-Path $OutputRoot){Remove-Item $OutputRoot -Recurse -Force};New-Item -ItemType Directory -Path $OutputRoot -Force|Out-Null
$tmpRoot=Join-Path ([IO.Path]::GetTempPath()) ('e34d-run-'+[guid]::NewGuid().ToString('N'));New-Item -ItemType Directory -Path $tmpRoot -Force|Out-Null
$disposition='REVISE_E3_4D_AGGREGATE_AUDIT_FAILED';$failure=''
try{
 if([string]::IsNullOrWhiteSpace($GitHubToken)){throw 'GITHUB_TOKEN required for artifact download'}
 $build=[Environment]::OSVersion.Version.Build;$arch=[string]$env:PROCESSOR_ARCHITECTURE;$bits=[Environment]::Is64BitProcess
 Check 'Windows Server 2022 AMD64 64-bit runner' ($env:OS-eq 'Windows_NT' -and $build-eq 20348 -and $arch-eq 'AMD64' -and $bits) "build=$build architecture=$arch"
 $headers=@{Authorization="Bearer $GitHubToken";Accept='application/vnd.github+json';'X-GitHub-Api-Version'='2022-11-28'};$base="https://api.github.com/repos/$Repository"
 $dRun=Invoke-RestMethod -Uri "$base/actions/runs/$env:GITHUB_RUN_ID" -Headers $headers
 Check 'D workflow source head and branch are exact current run' ($dRun.head_sha-eq $env:GITHUB_SHA -and $dRun.head_branch-eq $P.branch -and $dRun.path-eq '.github/workflows/dg-0-2c1-rea6-1b2-e3-4d-aggregate.yml') $dRun.head_sha
 $bInfo=RunInfo $P.bRun $P.bArt $P.bHead '.github/workflows/dg-0-2c1-rea6-1b2-e3-4b-primary.yml'
 $cInfo=RunInfo $P.cRun $P.cArt $P.cHead '.github/workflows/dg-0-2c1-rea6-1b2-e3-4c-independent.yml'
 $bz=Join-Path $tmpRoot 'B.zip';$cz=Join-Path $tmpRoot 'C.zip';Download $P.bArt $bz;Download $P.cArt $cz
 $bh=HashFile $bz;$ch=HashFile $cz
 Check 'B immutable outer archive SHA256' ($bh-eq $P.bOuter) $bh;Check 'C immutable outer archive SHA256' ($ch-eq $P.cOuter) $ch
 $bo=Join-Path $tmpRoot 'bo';$co=Join-Path $tmpRoot 'co';$be=@(ExpandZip $bz $bo);$ce=@(ExpandZip $cz $co)
 Check 'B outer archive exact nested ZIP' ($be.Count-eq 1 -and $be[0].path-eq 'REA6.1B.2-E3.4-B-Candidate.zip') 'B outer single member'
 Check 'C outer archive exact nested ZIP' ($ce.Count-eq 1 -and $ce[0].path-eq 'REA6.1B.2-E3.4-C-Independent-Review.zip') 'C outer single member'
 $bi=Join-Path $bo 'REA6.1B.2-E3.4-B-Candidate.zip';$ci=Join-Path $co 'REA6.1B.2-E3.4-C-Independent-Review.zip'
 $bih=HashFile $bi;$cih=HashFile $ci;Check 'B inner candidate SHA256' ($bih-eq $P.bInner) $bih;Check 'C inner reviewer SHA256' ($cih-eq $P.cInner) $cih
 $bd=Join-Path $tmpRoot 'B';$cd=Join-Path $tmpRoot 'C';$bmembers=@(ExpandZip $bi $bd);$cmembers=@(ExpandZip $ci $cd)
 Check 'B nested archive is 26 members' ($bmembers.Count-eq 26) "$($bmembers.Count)";Check 'C nested archive is 12 members' ($cmembers.Count-eq 12) "$($cmembers.Count)"
 $bm=Manifest $bd 25;$cm=Manifest $cd 11
 Check 'B candidate closed manifest 25/25' ($bm.closed -and $bm.payload_files-eq 25) 'all hashes/sizes/paths'
 Check 'C reviewer closed manifest 11/11 and expected hash' ($cm.closed -and $cm.payload_files-eq 11 -and $cm.manifest_sha256-eq $P.cManifest) $cm.manifest_sha256

 $bp=ReadJson (Join-Path $bd 'PrimaryReport.json');$source=ReadJson (Join-Path $bd 'source-identities.json');$ov=ReadJson (Join-Path $bd 'expected-event-overlay-report.json')
 $bn=@(ReadJson (Join-Path $bd 'native-replay.json'));$bpe=ReadJson (Join-Path $bd 'pe-audit.json');$bu=ReadJson (Join-Path $bd 'unwind-audit.json')
 $bl=ReadJson (Join-Path $bd 'SharnouRea61B2E34PunctuationOperatorsDirectives.dll.unwind-linkmap.json');$buj=ReadJson (Join-Path $bd 'SharnouRea61B2E34PunctuationOperatorsDirectives.dll.unwindinfo.json')
 $ubin=[IO.File]::ReadAllBytes((Join-Path $bd 'SharnouRea61B2E34PunctuationOperatorsDirectives.dll.unwindinfo.bin'))
 $cp=ReadJson (Join-Path $cd 'IndependentReport.json');$cmr=ReadJson (Join-Path $cd 'manifest-review.json');$cov=ReadJson (Join-Path $cd 'overlay-rebuild.json')
 $cn=@(ReadJson (Join-Path $cd 'reviewer-native-replay.json'));$cpe=ReadJson (Join-Path $cd 'pe-unwind-review.json')
 Check 'B PrimaryReport exact candidate and Compiler pins with 49/49' ($bp.engine_head-eq $P.bHead -and $bp.engine_start_head-eq $P.bStart -and $bp.compiler_head-eq $P.compiler -and $bp.check_count-eq 49 -and $bp.passed-eq 49 -and $bp.failed-eq 0 -and $bp.disposition-eq 'PASS_PRIMARY_NATIVE_E3_4B_CANDIDATE') 'B primary result'
 Check 'B primary host metadata is Win2022/20348 AMD64' ($bp.runner_os-eq 'Windows Server 2022' -and $bp.runner_build-eq 20348 -and $bp.architecture-eq 'AMD64' -and $bp.is_64bit_process) 'B execution host'
 Check 'C report exact pinned SHA and source/head identities' ((HashFile (Join-Path $cd 'IndependentReport.json'))-eq $P.cReport -and $cp.candidate_engine_head-eq $P.bHead -and $cp.review_head-eq $P.cHead -and $cp.compiler_head-eq $P.compiler -and $cp.outer_artifact_id.ToString()-eq $P.bArt -and $cp.outer_artifact_sha256-eq $P.bOuter -and $cp.inner_candidate_sha256-eq $P.bInner) 'C report'
 Check 'C independent report has 43/43 and zero mismatches' ($cp.disposition-eq 'PASS_INDEPENDENT_DOWNLOADED_E3_4B_REVIEW' -and $cp.check_count-eq 43 -and $cp.passed-eq 43 -and $cp.failed-eq 0 -and $cp.primary_independent_mismatches-eq 0) 'C independent execution'
 Check 'C retains D-only E3.4 acceptance boundary' ($cp.e3_4_b_accepted -and $cp.e3_4_c_accepted -and $cp.e3_4_d_authorized -and -not $cp.e3_4_accepted -and -not $cp.e3_5_authorized -and -not $cp.integrated_b2_22_vectors_executed -and -not $cp.b2_aggregate_accepted) 'C cannot self-accept parent'
 Check 'C replay/overlay/PE evidence exact SHA256' ((HashFile (Join-Path $cd 'reviewer-native-replay.json'))-eq $P.cReplay -and (HashFile (Join-Path $cd 'overlay-rebuild.json'))-eq $P.cOverlay -and (HashFile (Join-Path $cd 'pe-unwind-review.json'))-eq $P.cPe) 'C payload pins'
 Check 'C manifest review is pinned to B outer/inner and 25/25' ($cmr.outer_sha256-eq $P.bOuter -and $cmr.inner_sha256-eq $P.bInner -and $cmr.manifest_rows-eq 25 -and $cmr.members-eq 26 -and $cmr.rows.Count-eq 25) 'C primary-candidate reviewer manifest'
 $bManifestMap=@{};foreach($r in $bm.rows){$bManifestMap[$r.path.ToLowerInvariant()]=$r}
 $reviewed=[Collections.Generic.List[object]]::new()
 foreach($r in $cmr.rows){$path=Norm $r.path;$key=$path.ToLowerInvariant();if(-not $bManifestMap.ContainsKey($key)){throw "C review row not in B manifest $path"};$br=$bManifestMap[$key];Check "C reviewer rehashed $path" ($r.passed -and $r.sha256-eq $br.sha256 -and [int64]$r.bytes-eq [int64]$br.bytes) 'matches D primary rehash';$reviewed.Add([pscustomobject]@{path=$path;sha256=$r.sha256;bytes=$r.bytes;passed=$r.passed})}
 Check 'C reviewed every B candidate manifest member once' ($reviewed.Count-eq 25 -and @($reviewed.path|Select-Object -Unique).Count-eq 25) '25 rows'
 Check 'B source identity head pins' ($source.engine_head-eq $P.bHead -and $source.engine_start_head-eq $P.bStart -and $source.compiler_head-eq $P.compiler) 'source-identities.json'
 foreach($path in $engineBlobs.Keys){$rec=@($source.engine_files|Where-Object {$_.path-eq $path});Check "Engine blob $path" ($rec.Count-eq 1 -and $rec[0].blob-eq $engineBlobs[$path]) $engineBlobs[$path]}
 foreach($path in $compilerBlobs.Keys){$rec=@($source.compiler_files|Where-Object {$_.path-eq $path});Check "Compiler blob $path" ($rec.Count-eq 1 -and $rec[0].blob-eq $compilerBlobs[$path]) $compilerBlobs[$path]}
 Check 'Fixture blob and SHA256 exact' ($bp.fixture_blob-eq 'cc94978942cbfafafb12200e66ca13df3c3e8283' -and $bp.fixture_sha256-eq '8e73579501a828b58cf277698435374b659e98d5b99c7ff0c53df8c91f396ede') 'frozen fixture'
 $e32=ReadJson (Join-Path $bd 'REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json');$e33=ReadJson (Join-Path $bd 'REA6.1B.2-E3.3-Decimal-Numbers-Cases.json');$e34=ReadJson (Join-Path $bd 'REA6.1B.2-E3.4-Punctuation-Operators-Directives-Cases.json')
 Check 'Frozen corpus partitions are 24/24/33' ($e32.cases.Count-eq 24 -and $e33.cases.Count-eq 24 -and $e34.cases.Count-eq 33) 'case counts'
 $all=@($e32.cases)+@($e33.cases)+@($e34.cases);$cases=@{};$raw=@{}
 foreach($x in $all){$id=([string]$x.id).ToLowerInvariant();if($cases.ContainsKey($id)){throw "Duplicate named row $id"};$cases[$id]=$x;$raw[([string]$x.source_hex).ToLowerInvariant()]=$true}
 Check '81 named rows and 80 unique raw byte inputs' ($cases.Count-eq 81 -and $raw.Count-eq 80) "rows=$($cases.Count) unique=$($raw.Count)"
 $dots=@($all|Where-Object {$_.source_hex-eq '2e'}|ForEach-Object {[string]$_.id})
 Check 'Duplicate raw 2e retained as two named cases' ($dots.Count-eq 2 -and $dots -contains 'out_of_scope_dot' -and $dots -contains 'bare_dot_punctuation') ($dots -join ',')
 Check 'B overlay summary is exactly 81/80/9 and 19/20/33' ($ov.case_count-eq 81 -and $ov.unique_raw_input_count-eq 80 -and $ov.transitions.Count-eq 9 -and $ov.unchanged_E3_2_golden_streams-eq 19 -and $ov.unchanged_E3_3_golden_streams-eq 20 -and $ov.unmodified_E3_4_expected_event_rows-eq 33 -and $ov.original_corpora_are_immutable) 'B overlay counts'
 Check 'C independent overlay summary is exactly 9 and 19/20/33' ($cov.transitions.Count-eq 9 -and $cov.unchanged_E3_2-eq 19 -and $cov.unchanged_E3_3-eq 20 -and $cov.unmodified_E3_4-eq 33 -and $cp.case_count-eq 81 -and $cp.unique_raw_inputs-eq 80 -and $cp.event_transitions-eq 9) 'C overlay counts'
 $bm=@{};$cm=@{};foreach($x in $ov.transitions){$k=([string]$x.case_name).ToLowerInvariant();if($bm.ContainsKey($k)){throw 'Duplicate B transition'};$bm[$k]=$x};foreach($x in $cov.transitions){$k=([string]$x.case_name).ToLowerInvariant();if($cm.ContainsKey($k)){throw 'Duplicate C transition'};$cm[$k]=$x}
 Check 'B/C transition identities are exactly the nine frozen names' ($bm.Count-eq 9 -and $cm.Count-eq 9 -and @($transitions.Keys|Where-Object {-not $bm.ContainsKey($_) -or -not $cm.ContainsKey($_)}).Count-eq 0) 'nine exact names'
 $overlayRows=[Collections.Generic.List[object]]::new()
 foreach($id in $transitions.Keys){$x=$bm[$id];$y=$cm[$id];$case=$cases[$id];Check "Overlay $id source and registered identity" ($x.transition-eq $transitions[$id] -and $y.transition-eq $transitions[$id] -and $x.source_hex-eq $case.source_hex -and $y.source_hex-eq $case.source_hex -and $x.raw_source_unchanged -and $y.raw_source_unchanged -and $x.registered_transition_only) $x.transition;Check "Overlay $id original and replacement hashes/counts" ($x.original_event_count-eq $y.original_event_count -and $x.replacement_event_count-eq $y.replacement_event_count -and $x.original_expected_sha256-eq $y.original_sha256 -and $x.replacement_expected_sha256-eq $y.replacement_sha256) 'B/C original_expected -> original and replacement mapping';$overlayRows.Add([pscustomobject]@{case_name=$id;transition=$x.transition;source_hex=$x.source_hex;original_event_count=$x.original_event_count;original_sha256=$x.original_expected_sha256;replacement_event_count=$x.replacement_event_count;replacement_sha256=$x.replacement_expected_sha256})}
 Check 'Both native ledgers contain 162 calls' ($bn.Count-eq 162 -and $cn.Count-eq 162) "B=$($bn.Count) C=$($cn.Count)"
 Check 'B/C reports record 81 exact and 81 short calls' ($bp.native_execution_performed -and $bp.native_invocations-eq 162 -and $bp.exact_capacity_calls-eq 81 -and $bp.one_byte_short_calls-eq 81 -and $cp.independent_native_invocations-eq 162 -and $cp.exact_capacity_calls-eq 81 -and $cp.one_byte_short_calls-eq 81) 'native call totals'
 $bMap=@{};$cMap=@{};$bo=[Collections.Generic.List[string]]::new();$co=[Collections.Generic.List[string]]::new()
 foreach($x in $bn){$m=[string]$x.mode;$k="$(([string]$x.case_name).ToLowerInvariant())|$m";if($bMap.ContainsKey($k)){throw "Duplicate B case/mode $k"};$bMap[$k]=$x;$bo.Add($k)}
 foreach($x in $cn){$m=if($x.mode-eq 'exact'){'exact-capacity'}else{[string]$x.mode};$k="$(([string]$x.caseName).ToLowerInvariant())|$m";if($cMap.ContainsKey($k)){throw "Duplicate C case/mode $k"};$cMap[$k]=$x;$co.Add($k)}
 Check 'B/C contain every case in each of two modes' ($bMap.Count-eq 162 -and $cMap.Count-eq 162 -and @($cases.Keys|Where-Object {-not $bMap.ContainsKey("$_|exact-capacity") -or -not $bMap.ContainsKey("$_|one-byte-short") -or -not $cMap.ContainsKey("$_|exact-capacity") -or -not $cMap.ContainsKey("$_|one-byte-short")}).Count-eq 0) 'complete case/mode grid'
 Check 'Primary and independent case/mode order matches' (($bo -join [char]10)-eq ($co -join [char]10)) '162 row ordering'
 $pairs=[Collections.Generic.List[object]]::new();$mis=[Collections.Generic.List[object]]::new();$bpi=@{};$bpo=@{};$bpa=@{};$cpi=@{};$cpo=@{};$cpa=@{};$mb=@{'exact-capacity'=0;'one-byte-short'=0};$mc=@{'exact-capacity'=0;'one-byte-short'=0}
 foreach($k in $bo){
  $x=$bMap[$k];$y=$cMap[$k];$id=([string]$x.case_name).ToLowerInvariant();$mode=[string]$x.mode;$case=$cases[$id];$diff=[Collections.Generic.List[string]]::new();$src=([string]$case.source_hex).ToLowerInvariant();$inputBytes=[int]($src.Length/2);$trace=[int]$x.expected_trace_bytes
  if(([string]$x.source_hex).ToLowerInvariant()-ne $src){$diff.Add('source hex')};if([int]$x.input_bytes-ne $inputBytes -or [int]$y.inputBytes-ne $inputBytes){$diff.Add('input bytes')}
  if([string]$x.case_status-ne [string]$y.status){$diff.Add('case status')};if([int]$x.event_count-ne [int]$y.eventCount -or $trace-ne [int]$y.expectedTraceBytes -or $trace-ne 24*[int]$x.event_count){$diff.Add('event/trace bytes')}
  $cap=if($mode-eq 'exact-capacity'){$trace}else{$trace-1};$ret=if($mode-eq 'exact-capacity'){$trace}else{-2}
  if([int]$x.output_capacity-ne $cap -or [int]$y.capacity-ne $cap){$diff.Add('capacity')};if([int]$x.actual_return-ne $ret -or [int]$x.expected_return-ne $ret -or [int]$y.actualReturn-ne $ret -or [int]$y.expectedReturn-ne $ret){$diff.Add('return')}
  if([string]$x.actual_output_sha256-ne [string]$y.outputSha256 -or [string]$x.expected_trace_sha256-ne [string]$y.expectedTraceSha256){$diff.Add('hashes')};if($mode-eq 'exact-capacity' -and $x.actual_output_sha256-ne $x.expected_trace_sha256){$diff.Add('exact output bytes')}
  if(-not $x.passed -or -not $y.passed -or -not $x.source_preserved -or -not $y.sourcePreserved){$diff.Add('pass/source immutability')}
  if($x.external_sentinel-ne 165 -or -not $x.sentinel_is_a5 -or $y.sentinel-ne 165){$diff.Add('A5 sentinel')}
  if(-not $x.final_record_unwritten_completely -or -not $x.unused_output_bytes_untouched -or -not $y.tailUntouched){$diff.Add('complete-record/tail guard')}
  $pi=Ptr ([string]$x.input_pointer);$po=Ptr ([string]$x.output_pointer);$qi=Ptr ([string]$y.inputPointer);$qo=Ptr ([string]$y.outputPointer)
  if($pi-le 0xffffffff -or $po-le 0xffffffff -or $qi-le 0xffffffff -or $qo-le 0xffffffff){$diff.Add('pointer below 4GiB')}
  if(-not $x.input_pointer_above_4gib -or -not $x.output_pointer_above_4gib -or -not $y.inputPointerAbove4GiB -or -not $y.outputPointerAbove4GiB){$diff.Add('pointer range flag')}
  foreach($t in @(@{m=$bpi;a=$bpa;p=([string]$x.input_pointer).ToLowerInvariant()},@{m=$bpo;a=$bpa;p=([string]$x.output_pointer).ToLowerInvariant()},@{m=$cpi;a=$cpa;p=([string]$y.inputPointer).ToLowerInvariant()},@{m=$cpo;a=$cpa;p=([string]$y.outputPointer).ToLowerInvariant()})){if($t.m.ContainsKey($t.p) -or $t.a.ContainsKey($t.p)){$diff.Add('pointer duplicate/overlap')};$t.m[$t.p]=$true;$t.a[$t.p]=$true}
  $mb[$mode]++;$mc[$mode]++;foreach($d in $diff){$mis.Add([pscustomobject]@{case_name=$id;mode=$mode;mismatch=$d})}
  $pairs.Add([pscustomobject]@{case_name=$id;mode=$mode;status=$x.case_status;source_hex=$src;input_bytes=$x.input_bytes;event_count=$x.event_count;expected_trace_bytes=$x.expected_trace_bytes;primary_capacity=$x.output_capacity;independent_capacity=$y.capacity;primary_input_pointer=$x.input_pointer;primary_output_pointer=$x.output_pointer;independent_input_pointer=$y.inputPointer;independent_output_pointer=$y.outputPointer;primary_return=$x.actual_return;independent_return=$y.actualReturn;primary_expected_return=$x.expected_return;independent_expected_return=$y.expectedReturn;primary_output_sha256=$x.actual_output_sha256;independent_output_sha256=$y.outputSha256;primary_expected_sha256=$x.expected_trace_sha256;independent_expected_sha256=$y.expectedTraceSha256;primary_source_preserved=$x.source_preserved;independent_source_preserved=$y.sourcePreserved;primary_record_guard=$x.final_record_unwritten_completely;primary_tail_guard=$x.unused_output_bytes_untouched;independent_tail_guard=$y.tailUntouched;primary_sentinel=$x.external_sentinel;independent_sentinel=$y.sentinel;primary_passed=$x.passed;independent_passed=$y.passed;pairwise_match=($diff.Count-eq 0)})
 }
 Check '162 pairwise comparisons have zero mismatches' ($pairs.Count-eq 162 -and $mis.Count-eq 0) "pairs=$($pairs.Count) mismatches=$($mis.Count)"
 Check 'Each lane has 81 exact and 81 one-byte-short' ($mb['exact-capacity']-eq 81 -and $mb['one-byte-short']-eq 81 -and $mc['exact-capacity']-eq 81 -and $mc['one-byte-short']-eq 81) 'mode matrix'
 Check 'Each lane has 162 unique inputs, 162 unique outputs and 324 unique addresses' ($bpi.Count-eq 162 -and $bpo.Count-eq 162 -and $bpa.Count-eq 324 -and $cpi.Count-eq 162 -and $cpo.Count-eq 162 -and $cpa.Count-eq 324) 'pointer disjointness'
 $bs=@(ReadJson (Join-Path $bd 'suite-results.json'));$cs=@(ReadJson (Join-Path $cd 'compiler-suite-results.json'));$suiteRows=[Collections.Generic.List[object]]::new();$sb=0;$sc=0
 foreach($name in $suites.Keys){$x=@($bs|Where-Object {$_.name-eq $name});$y=@($cs|Where-Object {$_.name-eq $name});$n=[int]$suites[$name];Check "Compiler suite $name exists in B and C" ($x.Count-eq 1 -and $y.Count-eq 1) 'suite record';Check "Compiler suite $name count and exit status" ($x[0].expected-eq $n -and $x[0].passed-eq $n -and $x[0].failed-eq 0 -and $x[0].exitCode-eq 0 -and $x[0].passedAll -and $y[0].expected-eq $n -and $y[0].passed-eq $n -and $y[0].failed-eq 0 -and $y[0].exitCode-eq 0 -and $y[0].passedAll) "B=$($x[0].passed)/$n C=$($y[0].passed)/$n";$sb+=$x[0].passed;$sc+=$y[0].passed;$suiteRows.Add([pscustomobject]@{name=$name;expected=$n;primary_passed=$x[0].passed;independent_passed=$y[0].passed;primary_failed=$x[0].failed;independent_failed=$y[0].failed})}
 Check 'Compiler regressions are 93/93 in both runs' ($sb-eq 93 -and $sc-eq 93 -and $bp.inherited_compiler_regressions-eq '93/93' -and $cp.compiler_regressions-eq '93/93') "B=$sb C=$sc"
 $dll=Join-Path $bd 'SharnouRea61B2E34PunctuationOperatorsDirectives.dll';$peAudit=AuditPe $dll $bpe $bu $bl $buj $ubin $cpe
 $Report=[ordered]@{
 schema='rea61b2-e34d-aggregate-acceptance/1';disposition='PASS_E3_4D_EXACT_HEAD_AGGREGATE_ACCEPTANCE'
 exact_primary_engine_head=$P.bHead;exact_primary_engine_start_head=$P.bStart;exact_compiler_head=$P.compiler
 d_engine_head=$env:GITHUB_SHA;d_workflow_run_id=$env:GITHUB_RUN_ID;d_workflow_path='.github/workflows/dg-0-2c1-rea6-1b2-e3-4d-aggregate.yml'
 primary_workflow_run_id=$P.bRun;primary_artifact_id=$P.bArt;primary_outer_artifact_sha256=$bh;primary_inner_candidate_sha256=$bih
 independent_workflow_run_id=$P.cRun;independent_artifact_id=$P.cArt;independent_reviewer_head=$P.cHead;independent_outer_artifact_sha256=$ch;independent_inner_review_sha256=$cih
 case_rows=81;unique_raw_inputs=80;event_transitions=9;unchanged_E3_2=19;unchanged_E3_3=20;unmodified_E3_4=33
 primary_manifest_payload_rows=25;independent_manifest_payload_rows=11;manifest_mismatches=0
 primary_compiler_passed=93;independent_compiler_passed=93;primary_native_invocations=162;independent_native_invocations=162;total_reconciled_native_invocations=324;pairwise_case_mode_mismatches=$mis.Count
 dll_sha256=$peAudit.dll_sha256;dll_bytes=$peAudit.dll_bytes;pe_machine=$peAudit.machine;pe_optional_header=$peAudit.optional_header;pe_is_dll=$peAudit.is_dll;export_name=$P.export
 normal_imports_absent=$true;delay_imports_absent=$true;clr_directory_absent=$true;pdata_bytes=120;pdata_sha256=$peAudit.pdata_sha256;xdata_payload_bytes=120;xdata_sha256=$peAudit.xdata_sha256;text_sha256=$peAudit.text_sha256
 runtime_function_count=10;unwind_function_records=$peAudit.unwind_functions;export_frame_allocation_excluding_pushes=$peAudit.export_frame.allocation_excluding_pushes;export_frame_saved_nonvolatile_push_bytes=$peAudit.export_frame.saved_nonvolatile_push_bytes;export_frame_allocation_including_pushes=$peAudit.export_frame.allocation_including_pushes
 primary_check_count=$bp.check_count;primary_check_passed=$bp.passed;independent_check_count=$cp.check_count;independent_check_passed=$cp.passed
 checks=$script:checks.ToArray();check_count=$script:checks.Count;passed=$script:checks.Count;failed=0;e3_4_b_accepted=$true;e3_4_c_accepted=$true;e3_4_d_accepted=$true;e3_4_accepted=$true;e3_5_authorized=$true;integrated_b2_22_vectors_executed=$false;b2_aggregate_accepted=$false;e3_aggregate_accepted=$false;e4_authorized=$false
 }
 $identity=[pscustomobject]@{primary=$bInfo;independent=$cInfo;aggregate=[pscustomobject]@{run_id=$env:GITHUB_RUN_ID;head_sha=$env:GITHUB_SHA;workflow_path=$Report.d_workflow_path;branch=$env:GITHUB_REF_NAME}}
 $archive=[pscustomobject]@{primary_outer=[pscustomobject]@{artifact_id=$P.bArt;sha256=$bh;members=$be};primary_inner=[pscustomobject]@{sha256=$bih;members=$bmembers};independent_outer=[pscustomobject]@{artifact_id=$P.cArt;sha256=$ch;members=$ce};independent_inner=[pscustomobject]@{sha256=$cih;members=$cmembers}}
 $manifestReport=[pscustomobject]@{primary_candidate=$bm;independent_review=$cm;independent_candidate_rows=$reviewed.ToArray();manifest_payload_rows=36;mismatches=0}
 $overlayReport=[pscustomobject]@{case_rows=81;unique_raw_inputs=80;e3_2_rows=24;e3_3_rows=24;e3_4_rows=33;transitions=$overlayRows.ToArray();e3_2_to_e3_3=1;e3_2_to_e3_4=4;e3_3_to_e3_4=4;unchanged_E3_2=19;unchanged_E3_3=20;unmodified_E3_4=33}
 $nativeReport=[pscustomobject]@{primary_calls=162;independent_calls=162;total_reconciled_native_invocations=324;primary_mode_counts=$mb;independent_mode_counts=$mc;primary_unique_input_addresses=$bpi.Count;primary_unique_output_addresses=$bpo.Count;primary_unique_addresses=$bpa.Count;independent_unique_input_addresses=$cpi.Count;independent_unique_output_addresses=$cpo.Count;independent_unique_addresses=$cpa.Count;pairwise_case_mode_mismatches=$mis.Count;pairs=$pairs.ToArray();mismatches=$mis.ToArray()}
 $compilerReport=[pscustomobject]@{primary_passed=$sb;independent_passed=$sc;expected=93;suites=$suiteRows.ToArray()}
 SaveJson (Join-Path $OutputRoot 'AggregateReport.json') $Report;SaveJson (Join-Path $OutputRoot 'workflow-identities.json') $identity;SaveJson (Join-Path $OutputRoot 'archive-identities.json') $archive
 SaveJson (Join-Path $OutputRoot 'manifest-validation.json') $manifestReport;SaveJson (Join-Path $OutputRoot 'overlay-reconciliation.json') $overlayReport;SaveJson (Join-Path $OutputRoot 'native-pairwise-reconciliation.json') $nativeReport
 SaveJson (Join-Path $OutputRoot 'compiler-reconciliation.json') $compilerReport;SaveJson (Join-Path $OutputRoot 'pe-unwind-reconciliation.json') $peAudit
 [IO.File]::WriteAllLines((Join-Path $OutputRoot 'D-audit.log'),$script:log.ToArray(),[Text.UTF8Encoding]::new($false))
 $disposition='PASS_E3_4D_EXACT_HEAD_AGGREGATE_ACCEPTANCE'
}catch{
 $failure=[string]$_.Exception.Message;$failureDetail=[pscustomobject]@{message=$failure;position=$_.InvocationInfo.PositionMessage;script_stack=$_.ScriptStackTrace;category=[string]$_.CategoryInfo};Log "D REVISE: $failure; $($_.InvocationInfo.PositionMessage)"
 $Report=[ordered]@{schema='rea61b2-e34d-aggregate-acceptance/1';disposition=$disposition;failure=$failure;exact_primary_engine_head=$P.bHead;exact_primary_engine_start_head=$P.bStart;exact_compiler_head=$P.compiler;checks=$script:checks.ToArray();check_count=$script:checks.Count;passed=@($script:checks|Where-Object {$_.passed}).Count;failed=1;e3_4_b_accepted=$true;e3_4_c_accepted=$true;e3_4_d_accepted=$false;e3_4_accepted=$false;e3_5_authorized=$false;integrated_b2_22_vectors_executed=$false;b2_aggregate_accepted=$false;e3_aggregate_accepted=$false;e4_authorized=$false}
 try{SaveJson (Join-Path $OutputRoot 'AggregateReport.json') $Report;SaveJson (Join-Path $OutputRoot 'failure-context.json') ([pscustomobject]@{diagnostic=$failureDetail;checks=$script:checks.ToArray()});[IO.File]::WriteAllLines((Join-Path $OutputRoot 'D-audit.log'),$script:log.ToArray(),[Text.UTF8Encoding]::new($false))}catch{}
}finally{if(Test-Path $tmpRoot){Remove-Item $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue}}
$zip=Join-Path (Split-Path -Parent $OutputRoot) 'REA6.1B.2-E3.4-D-Aggregate-Review.zip'
try{$pkg=MakePackage $OutputRoot $zip;Log "D package SHA256=$($pkg.sha256) payloads=$($pkg.manifest_rows)";Write-Host "D_PACKAGE_SHA256=$($pkg.sha256) D_PACKAGE_BYTES=$($pkg.bytes) D_PACKAGE_ROWS=$($pkg.manifest_rows)"}catch{Write-Error "D package verification failure: $($_.Exception.Message)";exit 1}
if($disposition-ne 'PASS_E3_4D_EXACT_HEAD_AGGREGATE_ACCEPTANCE'){Write-Error "D REVISE: $failure";exit 1}
Write-Host 'PASS_E3_4D_EXACT_HEAD_AGGREGATE_ACCEPTANCE total_reconciled_native_invocations=324 pairwise_case_mode_mismatches=0'
exit 0
