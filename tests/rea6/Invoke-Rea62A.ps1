[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$ArchivePath,
    [Parameter(Mandatory=$true)][string]$EvidenceRoot,
    [Parameter(Mandatory=$true)][string]$EngineHead
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ExpectedArchiveSha256='52fdefeb533268d85efde000eca3d64e8deeecd76466b41c0984e1a03be875f5'
$ExpectedArchiveBytes=44111
$ExpectedSourceCommit='3e7c2fc11ee843fad0f6191250d4fcb23b4fa4c4'
$ManifestPath='Build/Evidence/DG-0.2C.1/REA.4/evidence-manifest.tsv'
$CaseDirectory='Build/Evidence/DG-0.2C.1/REA.4/child/cases'
$OutputDirectory='Build/Evidence/DG-0.2C.1/REA.4/child/outputs'
$ExpectedCaseIds=@('baseline-vs-001','baseline-vs-002','baseline-vs-003','baseline-ps-001','baseline-ps-002','baseline-ps-003','macro-ps-001','negative-missing-entrypoint-001')
$ExpectedUniqueFixtures=[ordered]@{
 'baseline-vs-001'=@{bytes=1152;sha256='7a2e3dcf057fc0f01142b63b97500e9500d7e9dc2286400ca69cd21d5de72de0';checksum='3bc77587f48360bf1d3fa1b53ed81e99'}
 'baseline-ps-001'=@{bytes=1336;sha256='7482265bfb7af6eafb97ea0b0df7fffbc08a23782aad1b17659211dfc191a7a2';checksum='0095c8a58d69a079f571e27915cb5ac6'}
 'macro-ps-001'=@{bytes=488;sha256='e2333ade4948b08b89f13a7594fb5973972ddc6f9b501142b210cee1e969c6fa';checksum='b3959bf49c3db0b289a423c1b77a4b94'}
}

function Get-Sha256Bytes([byte[]]$Bytes) {
 $sha=[Security.Cryptography.SHA256]::Create()
 try{return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
}
function Get-Sha256File([string]$Path) {
 $sha=[Security.Cryptography.SHA256]::Create();$stream=[IO.File]::OpenRead($Path)
 try{return ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-','').ToLowerInvariant()}finally{$stream.Dispose();$sha.Dispose()}
}
function Read-U32([byte[]]$Bytes,[int]$Offset) {
 if($Offset -lt 0 -or $Offset -gt ($Bytes.Length-4)){throw "BOUNDS_U32_OFFSET:$Offset"}
 return [BitConverter]::ToUInt32($Bytes,$Offset)
}
function Write-U32([byte[]]$Bytes,[int]$Offset,[uint32]$Value) {
 if($Offset -lt 0 -or $Offset -gt ($Bytes.Length-4)){throw "BOUNDS_U32_WRITE:$Offset"}
 [Array]::Copy([BitConverter]::GetBytes($Value),0,$Bytes,$Offset,4)
}
function Get-CRC32([byte[]]$Bytes) {
 [uint32]$crc=[uint32]::MaxValue
 foreach($b in $Bytes){
  $crc=[uint32]($crc -bxor [uint32]$b)
  for($i=0;$i -lt 8;$i++){
   if(($crc -band 1)-ne 0){$crc=[uint32](($crc -shr 1)-bxor [Convert]::ToUInt32('EDB88320',16))}
   else{$crc=[uint32]($crc -shr 1)}
  }
 }
 return [uint32]([uint64]$crc -bxor [uint64]4294967295)
}
function Get-ZipCentralCrcMap([byte[]]$ZipBytes) {
 if($ZipBytes.Length -lt 22){throw 'ZIP_EOCD_MISSING'}
 $min=[Math]::Max(0,$ZipBytes.Length-65557);$eocd=-1
 for($i=$ZipBytes.Length-22;$i -ge $min;$i--){if((Read-U32 $ZipBytes $i)-eq 0x06054b50){$eocd=$i;break}}
 if($eocd -lt 0){throw 'ZIP_EOCD_MISSING'}
 $disk=[BitConverter]::ToUInt16($ZipBytes,$eocd+4);$centralDisk=[BitConverter]::ToUInt16($ZipBytes,$eocd+6)
 $diskCount=[BitConverter]::ToUInt16($ZipBytes,$eocd+8);$totalCount=[BitConverter]::ToUInt16($ZipBytes,$eocd+10)
 $centralSize=[BitConverter]::ToUInt32($ZipBytes,$eocd+12);$centralOffset=[BitConverter]::ToUInt32($ZipBytes,$eocd+16)
 if($disk-ne 0 -or $centralDisk-ne 0 -or $diskCount-ne $totalCount){throw 'ZIP_MULTIDISK_NOT_SUPPORTED'}
 if($totalCount-eq 0xffff -or $centralOffset -eq [uint32]::MaxValue -or $centralSize -eq [uint32]::MaxValue){throw 'ZIP64_NOT_SUPPORTED_FOR_FROZEN_ARTIFACT'}
 if([uint64]$centralOffset+[uint64]$centralSize-gt [uint64]$ZipBytes.Length){throw 'ZIP_CENTRAL_DIRECTORY_OUT_OF_RANGE'}
 $map=@{};$p=[int]$centralOffset
 for($n=0;$n-lt $totalCount;$n++){
  if((Read-U32 $ZipBytes $p)-ne 0x02014b50){throw "ZIP_CENTRAL_ENTRY_SIGNATURE:$n"}
  $flags=[BitConverter]::ToUInt16($ZipBytes,$p+8);$crc=[BitConverter]::ToUInt32($ZipBytes,$p+16)
  $nl=[BitConverter]::ToUInt16($ZipBytes,$p+28);$el=[BitConverter]::ToUInt16($ZipBytes,$p+30);$cl=[BitConverter]::ToUInt16($ZipBytes,$p+32)
  $record=46+[int]$nl+[int]$el+[int]$cl
  if($p+$record-gt ($centralOffset+$centralSize)){throw "ZIP_CENTRAL_ENTRY_BOUNDS:$n"}
  $enc=if(($flags-band 0x0800)-ne 0){[Text.Encoding]::UTF8}else{[Text.Encoding]::ASCII}
  $name=$enc.GetString($ZipBytes,$p+46,$nl)
  if($map.ContainsKey($name)){throw "ZIP_DUPLICATE_NAME:$name"}
  $map[$name]=[uint32]$crc;$p+=$record
 }
 if($p-ne ($centralOffset+$centralSize)){throw 'ZIP_CENTRAL_DIRECTORY_SIZE_MISMATCH'}
 return $map
}
function Read-ZipAndVerify([string]$ZipPath,[string]$Destination) {
 Add-Type -AssemblyName System.IO.Compression
 Add-Type -AssemblyName System.IO.Compression.FileSystem
 [byte[]]$zipBytes=[IO.File]::ReadAllBytes($ZipPath);$central=Get-ZipCentralCrcMap $zipBytes
 $archive=[IO.Compression.ZipFile]::OpenRead($ZipPath);$entries=New-Object 'System.Collections.Generic.List[object]'
 $root=[IO.Path]::GetFullPath($Destination);[IO.Directory]::CreateDirectory($root)|Out-Null
 $prefix=$root.TrimEnd([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar)+[IO.Path]::DirectorySeparatorChar
 try{
  if($central.Count-ne $archive.Entries.Count){throw 'ZIP_CENTRAL_ENTRY_COUNT_MISMATCH'}
  foreach($entry in $archive.Entries){
   if($entry.FullName.EndsWith('/')){throw "ZIP_DIRECTORY_ENTRY_NOT_ALLOWED:$($entry.FullName)"}
   if(-not $central.ContainsKey($entry.FullName)){throw "ZIP_CENTRAL_NAME_MISSING:$($entry.FullName)"}
   $memory=New-Object IO.MemoryStream;$input=$entry.Open()
   try{$input.CopyTo($memory);[byte[]]$bytes=$memory.ToArray()}finally{$input.Dispose();$memory.Dispose()}
   $crc=Get-CRC32 $bytes
   if($crc-ne [uint32]$central[$entry.FullName]){throw "ZIP_CRC_MISMATCH:$($entry.FullName)"}
   if($bytes.LongLength-ne $entry.Length){throw "ZIP_UNCOMPRESSED_SIZE_MISMATCH:$($entry.FullName)"}
   $full=[IO.Path]::GetFullPath((Join-Path $root ($entry.FullName.Replace('/',[IO.Path]::DirectorySeparatorChar))))
   if(-not $full.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase)){throw "ZIP_PATH_TRAVERSAL:$($entry.FullName)"}
   [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($full))|Out-Null;[IO.File]::WriteAllBytes($full,$bytes)
   $entries.Add([pscustomobject]@{path=$entry.FullName;bytes=[int64]$bytes.LongLength;crc32=('{0:x8}' -f $crc);sha256=(Get-Sha256Bytes $bytes)})
  }
 }finally{$archive.Dispose()}
 return ,$entries.ToArray()
}

function Add-U32([uint64]$Left,[uint64]$Right){return [uint32](($Left+$Right)%4294967296)}
function Rotate-U32([uint32]$Value,[int]$Bits){
 [uint64]$left=([uint64]$Value-shl $Bits);[uint64]$right=([uint64]$Value-shr (32-$Bits))
 return [uint32](($left-bor $right)%4294967296)
}
function Get-Md5Shift([int]$Index){
 $s1=@(7,12,17,22);$s2=@(5,9,14,20);$s3=@(4,11,16,23);$s4=@(6,10,15,21)
 if($Index-lt 16){return $s1[$Index%4]};if($Index-lt 32){return $s2[$Index%4]}
 if($Index-lt 48){return $s3[$Index%4]};return $s4[$Index%4]
}
function Invoke-Md5Block([uint32[]]$State,[byte[]]$Block){
 if($Block.Length-ne 64){throw 'DXBC_MD5_BLOCK_SIZE'}
 [uint32[]]$w=New-Object 'System.UInt32[]' 16
 for($i=0;$i-lt 16;$i++){$w[$i]=[BitConverter]::ToUInt32($Block,$i*4)}
 [uint32]$a=$State[0];[uint32]$b=$State[1];[uint32]$c=$State[2];[uint32]$d=$State[3]
 [uint32]$aa=$a;[uint32]$bb=$b;[uint32]$cc=$c;[uint32]$dd=$d
 for($i=0;$i-lt 64;$i++){
  if($i-lt 16){[uint32]$f=[uint32](($b -band $c) -bor (($b -bxor [uint32]::MaxValue) -band $d));$g=$i}
  elseif($i-lt 32){[uint32]$f=[uint32](($d -band $b) -bor (($d -bxor [uint32]::MaxValue) -band $c));$g=(5*$i+1)%16}
  elseif($i-lt 48){[uint32]$f=[uint32]($b-bxor $c-bxor $d);$g=(3*$i+5)%16}
  else{[uint32]$f=[uint32]($c -bxor ($b -bor ($d -bxor [uint32]::MaxValue)));$g=(7*$i)%16}
  [uint64]$k=[uint64][Math]::Floor([Math]::Abs([Math]::Sin($i+1))*4294967296.0)
  [uint64]$sum=([uint64]$a+[uint64]$f+[uint64]$w[$g]+$k)%4294967296
  [uint32]$rot=Rotate-U32 ([uint32]$sum) (Get-Md5Shift $i)
  [uint32]$next=Add-U32 $b $rot;$a=$d;$d=$c;$c=$b;$b=$next
 }
 $State[0]=Add-U32 $aa $a;$State[1]=Add-U32 $bb $b;$State[2]=Add-U32 $cc $c;$State[3]=Add-U32 $dd $d
 return ,$State
}
function Get-DxbcChecksum([byte[]]$Bytes){
 if($Bytes.Length-le 20){throw 'DXBC_CHECKSUM_INPUT_TOO_SHORT'}
 $length=$Bytes.Length-20
 if([uint64]$length*8-gt 4294967295){throw 'DXBC_CHECKSUM_BIT_LENGTH_OVERFLOW'}
 [uint32]$bits=[uint32]($length*8);[uint32]$last=[uint32](($bits-shr 2)-bor 1)
 [uint32[]]$state=@([Convert]::ToUInt32('67452301',16),[Convert]::ToUInt32('EFCDAB89',16),[Convert]::ToUInt32('98BADCFE',16),[Convert]::ToUInt32('10325476',16))
 $full=$length-($length%64)
 for($offset=0;$offset-lt $full;$offset+=64){
  [byte[]]$block=New-Object 'System.Byte[]' 64;[Array]::Copy($Bytes,20+$offset,$block,0,64);$state=Invoke-Md5Block $state $block
 }
 $rem=$length-$full;[byte[]]$block=New-Object 'System.Byte[]' 64
 if($rem-ge 56){
  if($rem-gt 0){[Array]::Copy($Bytes,20+$full,$block,0,$rem)}
  $block[$rem]=0x80;$state=Invoke-Md5Block $state $block
  [Array]::Clear($block,0,64);[Array]::Copy([BitConverter]::GetBytes($bits),0,$block,0,4)
  [Array]::Copy([BitConverter]::GetBytes($last),0,$block,60,4);$state=Invoke-Md5Block $state $block
 }else{
  [Array]::Copy([BitConverter]::GetBytes($bits),0,$block,0,4)
  if($rem-gt 0){[Array]::Copy($Bytes,20+$full,$block,4,$rem)}
  $block[4+$rem]=0x80;[Array]::Copy([BitConverter]::GetBytes($last),0,$block,60,4);$state=Invoke-Md5Block $state $block
 }
 [byte[]]$digest=New-Object 'System.Byte[]' 16
 for($i=0;$i-lt 4;$i++){[Array]::Copy([BitConverter]::GetBytes($state[$i]),0,$digest,$i*4,4)}
 return ([BitConverter]::ToString($digest)).Replace('-','').ToLowerInvariant()
}
function Parse-DxbcContainer([byte[]]$Bytes){
 if($Bytes.Length-lt 32){throw 'DXBC_TRUNCATED_FIXED_HEADER'}
 if([Text.Encoding]::ASCII.GetString($Bytes,0,4)-ne 'DXBC'){throw 'DXBC_BAD_MAGIC'}
 [uint32]$version=Read-U32 $Bytes 20;[uint32]$total=Read-U32 $Bytes 24;[uint32]$count=Read-U32 $Bytes 28
 if($version-ne 1){throw "DXBC_UNSUPPORTED_VERSION:$version"}
 if($total-ne $Bytes.Length){throw 'DXBC_TOTAL_SIZE_MISMATCH'}
 if($count-lt 1-or $count-gt 64){throw 'DXBC_CHUNK_COUNT_OUT_OF_RANGE'}
 [uint64]$tableEnd64=32+([uint64]$count*4)
 if($tableEnd64-gt [uint64]$Bytes.Length){throw 'DXBC_TRUNCATED_OFFSET_TABLE'}
 [int]$tableEnd=[int]$tableEnd64;$offsets=New-Object 'System.Collections.Generic.List[uint32]';$seen=@{}
 for($i=0;$i-lt $count;$i++){
  [uint32]$off=Read-U32 $Bytes (32+($i*4))
  if($off-lt $tableEnd){throw "DXBC_CHUNK_OFFSET_BEFORE_TABLE:$i"}
  if(($off%4)-ne 0){throw "DXBC_CHUNK_OFFSET_UNALIGNED:$i"}
  if($off-gt ($Bytes.Length-8)){throw "DXBC_CHUNK_HEADER_OUT_OF_RANGE:$i"}
  if($seen.ContainsKey([string]$off)){throw "DXBC_DUPLICATE_CHUNK_OFFSET:$i"}
  $seen[[string]$off]=$true;$offsets.Add($off)
 }
 $chunks=New-Object 'System.Collections.Generic.List[object]'
 foreach($off in $offsets){
  $fourcc=[Text.Encoding]::ASCII.GetString($Bytes,[int]$off,4);[uint32]$payloadSize=Read-U32 $Bytes ([int]$off+4)
  [uint64]$end=[uint64]$off+8+[uint64]$payloadSize
  if($end-gt [uint64]$Bytes.Length){throw "DXBC_CHUNK_OUT_OF_RANGE:$fourcc"}
  [byte[]]$payload=New-Object 'System.Byte[]' ([int]$payloadSize)
  if($payloadSize-gt 0){[Array]::Copy($Bytes,[int]$off+8,$payload,0,[int]$payloadSize)}
  $chunks.Add([pscustomobject]@{fourcc=$fourcc;offset=[uint32]$off;payload_bytes=[uint32]$payloadSize;end_offset=[uint64]$end;payload_sha256=(Get-Sha256Bytes $payload)})
 }
 $physical=@($chunks|Sort-Object offset);[uint64]$cursor=$tableEnd
 foreach($chunk in $physical){if([uint64]$chunk.offset-ne $cursor){throw "DXBC_CHUNK_GAP_OR_OVERLAP:$($chunk.fourcc)"};$cursor=[uint64]$chunk.end_offset}
 if($cursor-ne [uint64]$Bytes.Length){throw 'DXBC_TRAILING_OR_UNACCOUNTED_BYTES'}
 $stored=([BitConverter]::ToString($Bytes[4..19])).Replace('-','').ToLowerInvariant();$computed=Get-DxbcChecksum $Bytes
 if($stored-ne $computed){throw 'DXBC_CHECKSUM_MISMATCH'}
 $expected=@('RDEF','ISGN','OSGN','SHEX','STAT');$actual=@($chunks|ForEach-Object{$_.fourcc})
 $profile=($count-eq 5-and ($actual-join '|')-eq ($expected-join '|')-and (($offsets.ToArray()|ForEach-Object{[string]$_})-join '|')-eq ((@($physical|ForEach-Object{[string]$_.offset}))-join '|'))
 return [pscustomobject]@{magic='DXBC';version=$version;total_size=$total;chunk_count=$count;checksum_stored=$stored;checksum_computed=$computed;checksum_valid=$true;offset_table=@($offsets);chunks=$chunks.ToArray();exact_observed_fixture_profile=[bool]$profile}
}
function Write-Checksum([byte[]]$Bytes){
 $hex=Get-DxbcChecksum $Bytes
 for($i=0;$i-lt 16;$i++){$Bytes[4+$i]=[Convert]::ToByte($hex.Substring($i*2,2),16)}
}
function New-DxbcFromChunks($Chunks,[uint32]$Version=1){
 [uint32]$count=$Chunks.Count;[int]$header=32+(4*$count);[uint64]$total=$header
 foreach($ch in $Chunks){$total += 8 + $ch.data.Length}
 if($total-gt 16777216){throw 'DXBC_MUTATION_SIZE_LIMIT'}
 [byte[]]$out=New-Object 'System.Byte[]' ([int]$total);[Array]::Copy([Text.Encoding]::ASCII.GetBytes('DXBC'),0,$out,0,4)
 Write-U32 $out 20 $Version;Write-U32 $out 24 ([uint32]$total);Write-U32 $out 28 $count
 [int]$cursor=$header
 for($i=0;$i-lt $Chunks.Count;$i++){
  Write-U32 $out (32+($i*4)) ([uint32]$cursor);$tag=[Text.Encoding]::ASCII.GetBytes([string]$Chunks[$i].fourcc)
  if($tag.Length-ne 4){throw 'DXBC_MUTATION_BAD_FOURCC'}
  [Array]::Copy($tag,0,$out,$cursor,4);[byte[]]$payload=$Chunks[$i].data;Write-U32 $out ($cursor+4) ([uint32]$payload.Length)
  if($payload.Length-gt 0){[Array]::Copy($payload,0,$out,$cursor+8,$payload.Length)}
  $cursor+=8+$payload.Length
 }
 Write-Checksum $out;return ,$out
}
function Test-DxbcMutation([string]$Name,[byte[]]$Bytes,[string]$Expected){
 $actual='ACCEPT_GENERIC';$reason=''
 try{$parsed=Parse-DxbcContainer $Bytes;if(-not $parsed.exact_observed_fixture_profile){$actual='ACCEPT_GENERIC_REJECT_FIXTURE_PROFILE';$reason='Structurally valid container outside the frozen fixture chunk profile.'}else{$actual='ACCEPT_FIXTURE_PROFILE'}}
 catch{$actual='REJECT';$reason=$_.Exception.Message}
 return [pscustomobject]@{name=$Name;expected=$Expected;actual=$actual;passed=($actual-eq $Expected);reason=$reason;input_bytes=$Bytes.Length}
}
function Invoke-MutationCorpus([byte[]]$Baseline){
 $base=Parse-DxbcContainer $Baseline;$chunks=New-Object 'System.Collections.Generic.List[object]'
 foreach($ch in $base.chunks){
  [byte[]]$payload=New-Object 'System.Byte[]' ([int]$ch.payload_bytes)
  if($payload.Length-gt 0){[Array]::Copy($Baseline,[int]$ch.offset+8,$payload,0,$payload.Length)}
  $chunks.Add([pscustomobject]@{fourcc=$ch.fourcc;data=$payload})
 }
 $r=New-Object 'System.Collections.Generic.List[object]'
 $m=[byte[]]$Baseline.Clone();$m=$m[0..30];$r.Add((Test-DxbcMutation 'truncated-fixed-header' $m 'REJECT'))
 $m=[byte[]]$Baseline.Clone();Write-U32 $m 28 ([uint32]::MaxValue);$m=$m[0..39];$r.Add((Test-DxbcMutation 'truncated-offset-table-count-overflow' $m 'REJECT'))
 $m=[byte[]]$Baseline.Clone();Write-U32 $m 32 0x20;$r.Add((Test-DxbcMutation 'chunk-offset-into-header' $m 'REJECT'))
 $m=[byte[]]$Baseline.Clone();Write-U32 $m 36 (Read-U32 $m 32);$r.Add((Test-DxbcMutation 'duplicate-chunk-offset' $m 'REJECT'))
 $m=[byte[]]$Baseline.Clone();Write-U32 $m 56 ([uint32]::MaxValue);$r.Add((Test-DxbcMutation 'chunk-length-out-of-range' $m 'REJECT'))
 $m=[byte[]]$Baseline.Clone();[uint32]$a=Read-U32 $m 32;[uint32]$b=Read-U32 $m 36;Write-U32 $m ($a+4) ([uint32]($b-$a-8+1));$r.Add((Test-DxbcMutation 'overlapping-chunk-ranges' $m 'REJECT'))
 $m=[byte[]]$Baseline.Clone();Write-U32 $m 24 ([uint32]($m.Length-1));$r.Add((Test-DxbcMutation 'declared-total-size-mismatch' $m 'REJECT'))
 $m=New-Object 'System.Byte[]' ($Baseline.Length+1);[Array]::Copy($Baseline,$m,$Baseline.Length);Write-U32 $m 24 ([uint32]$m.Length);Write-Checksum $m;$r.Add((Test-DxbcMutation 'trailing-byte-with-recomputed-total-checksum' $m 'REJECT'))
 $m=[byte[]]$Baseline.Clone();$m[4]=$m[4]-bxor 1;$r.Add((Test-DxbcMutation 'invalid-stored-checksum' $m 'REJECT'))
 $extra=New-Object 'System.Collections.Generic.List[object]';foreach($ch in $chunks){$extra.Add($ch)};$extra.Add([pscustomobject]@{fourcc='XTRA';data=[byte[]]@(1,2,3,4)})
 $m=New-DxbcFromChunks $extra.ToArray();$r.Add((Test-DxbcMutation 'unknown-extra-chunk-preserved-opaque' $m 'ACCEPT_GENERIC_REJECT_FIXTURE_PROFILE'))
 $dup=New-Object 'System.Collections.Generic.List[object]';foreach($ch in $chunks){$dup.Add($ch)};$dup.Add([pscustomobject]@{fourcc='RDEF';data=[byte[]]@(1,2,3,4)})
 $m=New-DxbcFromChunks $dup.ToArray();$r.Add((Test-DxbcMutation 'duplicate-required-fourcc-is-structural-only' $m 'ACCEPT_GENERIC_REJECT_FIXTURE_PROFILE'))
 $m=[byte[]]$Baseline.Clone();$a=Read-U32 $m 32;$b=Read-U32 $m 36;Write-U32 $m 32 $b;Write-U32 $m 36 $a;Write-Checksum $m;$r.Add((Test-DxbcMutation 'offset-table-order-differs-from-physical-order' $m 'ACCEPT_GENERIC_REJECT_FIXTURE_PROFILE'))
 $m=[byte[]]$Baseline.Clone();Write-U32 $m 20 2;Write-Checksum $m;$r.Add((Test-DxbcMutation 'unsupported-container-version' $m 'REJECT'))
 return ,$r.ToArray()
}

$archive=[IO.Path]::GetFullPath($ArchivePath)
if(-not(Test-Path -LiteralPath $archive -PathType Leaf)){throw "REA4_ARCHIVE_NOT_FOUND:$archive"}
$archiveBytes=(Get-Item $archive).Length;$archiveSha=Get-Sha256File $archive
if($archiveBytes-ne $ExpectedArchiveBytes-or $archiveSha-ne $ExpectedArchiveSha256){throw "REA4_ARCHIVE_IDENTITY_MISMATCH:$archiveBytes/$archiveSha"}
$root=[IO.Path]::GetFullPath($EvidenceRoot);if(Test-Path $root){Remove-Item $root -Recurse -Force};[IO.Directory]::CreateDirectory($root)|Out-Null
[IO.Directory]::CreateDirectory((Join-Path $root 'input'))|Out-Null
[IO.File]::Copy($archive,(Join-Path $root 'input/REA4-runtime-evidence.zip'),$true)
$extract=Join-Path $root 'extracted';$zipEntries=Read-ZipAndVerify $archive $extract
$manifestFile=Join-Path $extract ($ManifestPath.Replace('/',[IO.Path]::DirectorySeparatorChar))
if(-not(Test-Path $manifestFile -PathType Leaf)){throw 'REA4_MANIFEST_MISSING'}
$rows=New-Object 'System.Collections.Generic.List[object]';$manifestPaths=@{}
foreach($line in [IO.File]::ReadAllLines($manifestFile,[Text.Encoding]::UTF8)){
 if([string]::IsNullOrWhiteSpace($line)){continue};$parts=$line.Split([char]9)
 if($parts.Length-ne 3){throw 'REA4_MANIFEST_ROW_SHAPE'};$sha=$parts[0].ToLowerInvariant();[long]$size=0
 if($sha-notmatch '^[0-9a-f]{64}$'-or -not[long]::TryParse($parts[1],[ref]$size)-or $size-lt 0){throw 'REA4_MANIFEST_ROW_VALUE'}
 $p=$parts[2].Replace('\','/');if($manifestPaths.ContainsKey($p)){throw "REA4_MANIFEST_DUPLICATE:$p"}
 $manifestPaths[$p]=$true;$rows.Add([pscustomobject]@{path=$p;sha256=$sha;bytes=$size})
}
if($rows.Count-ne 33){throw "REA4_MANIFEST_ROW_COUNT:$($rows.Count)"}
$zipPayload=@($zipEntries|Where-Object{$_.path-ne $ManifestPath}|ForEach-Object{$_.path}|Sort-Object)
$manifestSorted=@($rows|ForEach-Object{$_.path}|Sort-Object)
if(($zipPayload-join '|')-ne($manifestSorted-join '|')){throw 'REA4_MANIFEST_FILE_CLOSURE_MISMATCH'}
foreach($row in $rows){
 $p=Join-Path $extract ($row.path.Replace('/',[IO.Path]::DirectorySeparatorChar))
 if(-not(Test-Path $p -PathType Leaf)){throw "REA4_MANIFEST_FILE_MISSING:$($row.path)"}
 if((Get-Item $p).Length-ne $row.bytes-or (Get-Sha256File $p)-ne $row.sha256){throw "REA4_MANIFEST_CONTENT_MISMATCH:$($row.path)"}
}
if($zipEntries.Count-ne 34){throw "REA4_ZIP_ENTRY_COUNT:$($zipEntries.Count)"}
$summaryPath=Join-Path $extract 'Build/Evidence/DG-0.2C.1/REA.4/child/runtime-summary.json'
$summary=Get-Content $summaryPath -Raw|ConvertFrom-Json
if($summary.status-ne 'PASS_RUNTIME_CORPUS'-or $summary.source_commit-ne $ExpectedSourceCommit-or $summary.case_count-ne 8){throw 'REA4_RUNTIME_SUMMARY_IDENTITY'}
if(@($summary.expectation_failures).Count-ne 0-or @($summary.release_balance_violations).Count-ne 0-or @($summary.unstable_repeatability_stages).Count-ne 0){throw 'REA4_RUNTIME_SUMMARY_FAILURE_LEDGER'}
if((@($summary.expected_case_ids|Sort-Object)-join '|')-ne (@($ExpectedCaseIds|Sort-Object)-join '|')){throw 'REA4_EXPECTED_CASE_SET_MISMATCH'}
if((@($summary.observed_case_ids|Sort-Object)-join '|')-ne (@($ExpectedCaseIds|Sort-Object)-join '|')){throw 'REA4_OBSERVED_CASE_SET_MISMATCH'}
if(@($summary.output_files).Count-ne 8){throw 'REA4_SUMMARY_OUTPUT_FILE_COUNT'}
foreach($summaryOutput in $summary.output_files){
 $summaryOutputPath=Join-Path $extract ('Build/Evidence/DG-0.2C.1/REA.4/child/'+[string]$summaryOutput.path)
 if(-not(Test-Path $summaryOutputPath -PathType Leaf)){throw "REA4_SUMMARY_OUTPUT_MISSING:$($summaryOutput.path)"}
 if((Get-Item $summaryOutputPath).Length-ne $summaryOutput.size_bytes-or (Get-Sha256File $summaryOutputPath)-ne $summaryOutput.sha256){throw "REA4_SUMMARY_OUTPUT_IDENTITY:$($summaryOutput.path)"}
}
$caseFiles=Get-ChildItem (Join-Path $extract $CaseDirectory) -Filter '*.json' -File|Sort-Object Name
if($caseFiles.Count-ne 8){throw "REA4_CASE_COUNT:$($caseFiles.Count)"}
$cases=New-Object 'System.Collections.Generic.List[object]';$caseSeen=@{}
foreach($cf in $caseFiles){
 $case=Get-Content $cf.FullName -Raw|ConvertFrom-Json
 if($caseSeen.ContainsKey($case.case_id)){throw "REA4_DUPLICATE_CASE:$($case.case_id)"};$caseSeen[$case.case_id]=$true
 $source=Join-Path $extract ('tests/rea4/'+[IO.Path]::GetFileName([string]$case.source_repository_path))
 if(-not(Test-Path $source -PathType Leaf)){throw "REA4_SOURCE_MISSING:$($case.case_id)"}
 if((Get-Item $source).Length-ne $case.source_size_bytes-or (Get-Sha256File $source)-ne $case.source_sha256){throw "REA4_SOURCE_MISMATCH:$($case.case_id)"}
 $output=$null
 if($case.ppCode.pointer_present){
  if(-not $case.ppCode.read_ok-or -not $case.ppCode.release_called-or $case.ppCode.release_remaining_count-ne 0){throw "REA4_OUTPUT_OWNERSHIP:$($case.case_id)"}
  $out=Join-Path $extract ('Build/Evidence/DG-0.2C.1/REA.4/child/'+[string]$case.ppCode.output_path)
  if(-not(Test-Path $out -PathType Leaf)){throw "REA4_OUTPUT_MISSING:$($case.case_id)"}
  if((Get-Item $out).Length-ne $case.ppCode.size_bytes-or (Get-Sha256File $out)-ne $case.ppCode.sha256){throw "REA4_OUTPUT_MISMATCH:$($case.case_id)"}
  $output=[pscustomobject]@{path=$case.ppCode.output_path;bytes=$case.ppCode.size_bytes;sha256=$case.ppCode.sha256}
 }
 if($case.ppErrorMsgs.pointer_present){
  if(-not $case.ppErrorMsgs.read_ok-or -not $case.ppErrorMsgs.release_called-or $case.ppErrorMsgs.release_remaining_count-ne 0){throw "REA4_DIAGNOSTIC_OWNERSHIP:$($case.case_id)"}
  $diag=Join-Path $extract ('Build/Evidence/DG-0.2C.1/REA.4/child/'+[string]$case.ppErrorMsgs.output_path)
  if(-not(Test-Path $diag -PathType Leaf)){throw "REA4_DIAGNOSTIC_MISSING:$($case.case_id)"}
  if((Get-Item $diag).Length-ne $case.ppErrorMsgs.size_bytes-or (Get-Sha256File $diag)-ne $case.ppErrorMsgs.sha256){throw "REA4_DIAGNOSTIC_MISMATCH:$($case.case_id)"}
 }
 $cases.Add([pscustomobject]@{case_id=$case.case_id;source_path=$case.source_repository_path;source_size=$case.source_size_bytes;source_sha256=$case.source_sha256;output=$output;hresult=$case.hresult_hex;succeeded=$case.succeeded})
}
foreach($id in $ExpectedCaseIds){if(-not $caseSeen.ContainsKey($id)){throw "REA4_CASE_ID_MISSING:$id"}}
if(@($cases|Where-Object{$null-ne $_.output}).Count-ne 7){throw 'REA4_POSITIVE_OUTPUT_COUNT'}
foreach($case in $cases){
 if($case.case_id-like 'baseline-vs-*'-and($case.output.sha256-ne $ExpectedUniqueFixtures['baseline-vs-001'].sha256-or $case.output.bytes-ne 1152)){throw "REA4_VS_REPEATABILITY:$($case.case_id)"}
 if($case.case_id-like 'baseline-ps-*'-and($case.output.sha256-ne $ExpectedUniqueFixtures['baseline-ps-001'].sha256-or $case.output.bytes-ne 1336)){throw "REA4_PS_REPEATABILITY:$($case.case_id)"}
}
$fixtureRecords=New-Object 'System.Collections.Generic.List[object]';$firstBytes=$null
foreach($caseId in @('baseline-vs-001','baseline-ps-001','macro-ps-001')){
 $case=$cases|Where-Object{$_.case_id-eq $caseId}|Select-Object -First 1
 $pathToOutput=Join-Path $extract ('Build/Evidence/DG-0.2C.1/REA.4/child/'+$case.output.path);[byte[]]$bytes=[IO.File]::ReadAllBytes($pathToOutput)
 $parsed=Parse-DxbcContainer $bytes;$expected=$ExpectedUniqueFixtures[$caseId];$sha=Get-Sha256Bytes $bytes
 if($bytes.Length-ne $expected.bytes-or $sha-ne $expected.sha256-or $parsed.checksum_stored-ne $expected.checksum){throw "DXBC_FIXTURE_IDENTITY:$caseId"}
 if(-not $parsed.exact_observed_fixture_profile){throw "DXBC_FIXTURE_PROFILE:$caseId"}
 $fixtureRecords.Add([pscustomobject]@{case_id=$caseId;bytes=$bytes.Length;sha256=$sha;version=$parsed.version;total_size=$parsed.total_size;chunk_count=$parsed.chunk_count;checksum=$parsed.checksum_stored;chunks=$parsed.chunks})
 if($null-eq $firstBytes){$firstBytes=$bytes}
}
$goldens=@(
 @{total=76;sha='29eed87dcaafc567b381c884d1e0bc7b'},
 @{total=77;sha='db50b93324dbf7fc650677441e65d29b'},
 @{total=83;sha='eb47b4261226724f957360fb6e949d2d'},
 @{total=140;sha='92439e0eeb54bf59a64e69d4c86d786a'},
 @{total=204;sha='e081662cf2a7b9d8e36cc6dede97d958'}
)
$goldenResults=New-Object 'System.Collections.Generic.List[object]'
foreach($v in $goldens){
 [byte[]]$probe=New-Object 'System.Byte[]' $v.total
 for($i=0;$i-lt $probe.Length;$i++){$probe[$i]=[byte](($i*131+17)-band 0xff)}
 $actual=Get-DxbcChecksum $probe;$pass=$actual-eq $v.sha
 $goldenResults.Add([pscustomobject]@{total_bytes=$v.total;hashed_bytes=($v.total-20);remainder=(($v.total-20)%64);expected=$v.sha;actual=$actual;passed=$pass})
 if(-not $pass){throw "DXBC_CHECKSUM_GOLDEN:$($v.total)"}
}
$mutations=Invoke-MutationCorpus $firstBytes;$mutationFails=@($mutations|Where-Object{-not $_.passed})
if($mutationFails.Count-gt 0){throw ("DXBC_MUTATION_FAIL:"+(($mutationFails|ForEach-Object{$_.name+'='+$_.actual})-join ';'))}
$report=[ordered]@{
 schema='sharnou-rea6-2-0a-primary-report/1';status='PASS_REA6_2_0A_PRIMARY';disposition='PENDING_INDEPENDENT_DOWNLOADED_PACKAGE_REVIEW'
 engine_repository='Sharnou/Sharnou-Engine';engine_gate_head=$EngineHead;accepted_engine_product_base='2d96f2525d7d57cb4ba0a141af34af666472c701'
 compiler_repository='Sharnou/Sharnou-Compiler';compiler_head='915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
 input_archive=[ordered]@{artifact_id=16123193446;bytes=$archiveBytes;sha256=$archiveSha;zip_entries=$zipEntries.Count;zip_crc='PASS';manifest_rows=$rows.Count;manifest_closed=$true}
 source_provenance=[ordered]@{source_commit=$summary.source_commit;case_count=$cases.Count;case_ids=@($cases|ForEach-Object{$_.case_id});positive_outputs=7;negative_cases=1;case_to_source_output='PASS'}
 checksum_algorithm=[ordered]@{name='DXBC-specific MD5 transform/finalization';start_offset=20;standard_RFC_MD5_finalization=$false;frozen_distinct_fixtures=3;golden_vectors=$goldenResults.ToArray()}
 fixtures=$fixtureRecords.ToArray();mutation_corpus=$mutations;mutation_cases=$mutations.Count;mutation_passed=@($mutations|Where-Object{$_.passed}).Count;mutation_failed=0;discrepancies=0
 explicit_limits=@('Exact observed container profile only: version 1 and the five observed FourCCs.','Unknown FourCC payloads are structurally preserved by generic parsing but fail the exact fixture profile.','No RDEF/signature/STAT semantic decoding; deferred to #52.','No SHEX instruction/operand decoding; deferred to #53.','No HLSL parsing, typed IR, code generation, D3DCompiler, D3D11 shader creation or rendering.')
}
$report|ConvertTo-Json -Depth 40|Set-Content (Join-Path $root 'PrimaryReport.json') -Encoding UTF8
$mutations|ConvertTo-Json -Depth 20|Set-Content (Join-Path $root 'MutationResults.json') -Encoding UTF8
$readme="REA6.2-0A primary evidence. Input REA4 artifact 16123193446: $archiveBytes bytes, SHA-256 $archiveSha. 33 manifest rows closed over 34 ZIP entries. Three distinct DXBC binaries parsed and checksummed. $($mutations.Count)/$($mutations.Count) mutations passed. RDEF/signature/STAT and SHEX decoding are deferred."
[IO.File]::WriteAllText((Join-Path $root 'README.txt'),$readme,[Text.Encoding]::UTF8)
[IO.File]::Copy($PSCommandPath,(Join-Path $root 'Invoke-Rea62A.ps1'),$true)
$independentInspector=Join-Path $PSScriptRoot 'Inspect-Rea62APackage.ps1'
if(-not(Test-Path -LiteralPath $independentInspector -PathType Leaf)){throw 'REA62A_INDEPENDENT_INSPECTOR_MISSING'}
[IO.File]::Copy($independentInspector,(Join-Path $root 'Inspect-Rea62APackage.ps1'),$true)
$packageRows=New-Object 'System.Collections.Generic.List[string]'
Get-ChildItem $root -File -Recurse|Where-Object{$_.Name-ne 'evidence-manifest.tsv'}|Sort-Object FullName|ForEach-Object{
 $rel=$_.FullName.Substring($root.Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\','/')
 $packageRows.Add((Get-Sha256File $_.FullName)+[string][char]9+$_.Length+[string][char]9+$rel)
}
[IO.File]::WriteAllLines((Join-Path $root 'evidence-manifest.tsv'),$packageRows,[Text.Encoding]::UTF8)
Write-Host ("REA6.2-0A primary replay PASS; fixtures={0}; mutations={1}; failures=0" -f $fixtureRecords.Count,$mutations.Count)
