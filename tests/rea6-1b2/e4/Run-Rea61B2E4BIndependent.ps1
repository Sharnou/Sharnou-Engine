[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][long]$PrimaryArtifactId,
    [Parameter(Mandatory=$true)][string]$PrimaryArtifactName,
    [Parameter(Mandatory=$true)][string]$PrimaryArtifactDigest,
    [Parameter(Mandatory=$true)][long]$PrimaryArtifactBytes,
    [Parameter(Mandatory=$true)][string]$PrimaryPackageSha256,
    [Parameter(Mandatory=$true)][long]$PrimaryPackageBytes,
    [Parameter(Mandatory=$true)][string]$EngineRoot,
    [Parameter(Mandatory=$true)][string]$CompilerRoot,
    [Parameter(Mandatory=$true)][string]$EvidenceRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$EngineRoot=[IO.Path]::GetFullPath($EngineRoot)
$CompilerRoot=[IO.Path]::GetFullPath($CompilerRoot)
$EvidenceRoot=[IO.Path]::GetFullPath($EvidenceRoot)
$script:head=[string]$env:GITHUB_SHA
$script:base='8913099892c2e88aeb18813b726f5a2a7f5990b6'
$script:compiler='915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
$script:export='Lexer'
$script:dllSha=''
$script:dllBytes=0
$script:allocations=[Collections.Generic.List[object]]::new()
$script:ledger=[Collections.Generic.List[object]]::new()
$script:progress=[Collections.Generic.List[string]]::new()
$script:checks=[Collections.Generic.List[object]]::new()
$script:suites=[Collections.Generic.List[object]]::new()
$script:module=[IntPtr]::Zero
$script:delegate=$null
$script:utf8=[Text.UTF8Encoding]::new($false)

function HashBytes([byte[]]$Bytes){
 $s=[Security.Cryptography.SHA256]::Create()
 try{return ([BitConverter]::ToString($s.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant()}finally{$s.Dispose()}
}
function HashFile([string]$Path){return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
function EqualBytes([byte[]]$A,[byte[]]$B){if($null-eq $A -or $null-eq $B){return ($null-eq $A -and $null-eq $B)};if($A.Length-ne $B.Length){return $false};for($i=0;$i-lt $A.Length;$i++){if($A[$i]-ne $B[$i]){return $false}};return $true}
function ReadBytes([string]$Path){return ,([IO.File]::ReadAllBytes($Path))}
function WriteBytes([string]$Path,[byte[]]$Bytes){
 $d=Split-Path -Parent $Path;if($d){New-Item -ItemType Directory -Path $d -Force|Out-Null}
 [IO.File]::WriteAllBytes($Path,$Bytes)
}
function ReadJson([string]$Path){return (Get-Content -LiteralPath $Path -Raw|ConvertFrom-Json)}
function WriteJson([string]$Path,$Object){
 $d=Split-Path -Parent $Path;if($d){New-Item -ItemType Directory -Path $d -Force|Out-Null}
 [IO.File]::WriteAllText($Path,($Object|ConvertTo-Json -Depth 50),$script:utf8)
}
function FromHex([string]$Hex){
 if(($Hex.Length%2)-ne 0 -or $Hex -notmatch '^[0-9a-fA-F]*$'){throw 'Invalid source hex.'}
 [byte[]]$b=[byte[]]::new($Hex.Length/2)
 for($i=0;$i -lt $b.Length;$i++){$b[$i]=[Convert]::ToByte($Hex.Substring($i*2,2),16)}
 return ,$b
}
function ReadU16([byte[]]$B,[int]$O){if($O-lt 0 -or $O+2-gt $B.Length){throw 'U16 outside image.'};return [BitConverter]::ToUInt16($B,$O)}
function ReadU32([byte[]]$B,[int]$O){if($O-lt 0 -or $O+4-gt $B.Length){throw 'U32 outside image.'};return [BitConverter]::ToUInt32($B,$O)}
function ReadU64([byte[]]$B,[int]$O){if($O-lt 0 -or $O+8-gt $B.Length){throw 'U64 outside image.'};return [BitConverter]::ToUInt64($B,$O)}
function U32Bytes([uint32[]]$Fields){
 [byte[]]$b=[byte[]]::new($Fields.Length*4)
 for($i=0;$i -lt $Fields.Length;$i++){[Array]::Copy([BitConverter]::GetBytes($Fields[$i]),0,$b,$i*4,4)}
 return ,$b
}
function MakeHeader([uint32[]]$Fields){if($Fields.Length-ne 9){throw 'SHL1 header must have nine u32 fields.'};return ,(U32Bytes $Fields)}
function MakeToken([int]$Kind,[int]$Offset,[int]$Length,[int]$Line,[int]$Column){
 return ,(U32Bytes ([uint32[]]@($Kind,0,$Offset,$Length,$Line,$Column)))
}
function MakeSuccess([object[]]$Tokens){
 $m=[IO.MemoryStream]::new()
 try{
  foreach($t in $Tokens){[byte[]]$r=MakeToken $t.kind $t.offset $t.length $t.line $t.column;$m.Write($r,0,$r.Length)}
  [byte[]]$records=$m.ToArray();[uint32[]]$h=@(827082835,36,0,$Tokens.Count,0,0,0,0,0)
  [byte[]]$head=MakeHeader $h;[byte[]]$all=[byte[]]::new(36+$records.Length)
  [Array]::Copy($head,0,$all,0,36);if($records.Length){[Array]::Copy($records,0,$all,36,$records.Length)}
  return [pscustomobject]@{bytes=$all;header=$h;records=$records;token_count=$Tokens.Count;token_sha256=(HashBytes $records);status=0}
 }finally{$m.Dispose()}
}
function MakeStatus([int]$Status,[int]$Kind=0,[int]$Offset=0,[int]$Length=0,[int]$Line=0,[int]$Column=0){
 [uint32[]]$h=@(827082835,36,$Status,0,$Kind,$Offset,$Length,$Line,$Column)
 [byte[]]$b=MakeHeader $h
 return [pscustomobject]@{bytes=$b;header=$h;records=[byte[]]::new(0);token_count=0;token_sha256=(HashBytes ([byte[]]::new(0)));status=$Status}
}
function ReadZip([byte[]]$Bytes){
 $m=[IO.MemoryStream]::new([byte[]]$Bytes);$z=$null
 try{
  $z=[IO.Compression.ZipArchive]::new($m,[IO.Compression.ZipArchiveMode]::Read,$false)
  $map=@{}
  foreach($e in $z.Entries){
   if(-not $e.FullName){continue}
   $n=$e.FullName.Replace('\','/')
   if($n.StartsWith('/') -or $n-match '^[A-Za-z]:' -or @($n.Split('/')|Where-Object{$_-eq '..'}).Count){throw "Unsafe ZIP path: $n"}
   if($map.ContainsKey($n)){throw "Duplicate ZIP path: $n"}
   $s=$e.Open();$o=[IO.MemoryStream]::new()
   try{$s.CopyTo($o);[byte[]]$d=$o.ToArray()}finally{$s.Dispose();$o.Dispose()}
   if($d.Length-ne $e.Length){throw "ZIP length mismatch: $n"}
   $map[$n]=$d
  }
  return $map
 }finally{if($z){$z.Dispose()};$m.Dispose()}
}

function Crc32([byte[]]$Bytes){
    [uint32]$crc=4294967295
    foreach($v in $Bytes){
        $crc=$crc -bxor [uint32]$v
        for($bit=0;$bit-lt 8;$bit++){
            if(($crc-band 1)-ne 0){$crc=($crc-shr 1)-bxor [uint32]3988292384}
            else{$crc=$crc-shr 1}
        }
    }
    return [uint32]($crc -bxor [uint32]4294967295)
}
function VerifyZipCrc([byte[]]$Bytes,[hashtable]$Map){
    $start=[Math]::Max(0,$Bytes.Length-65557);$eocd=-1
    for($i=$Bytes.Length-22;$i-ge $start;$i--){
        if((ReadU32 $Bytes $i)-eq 0x06054b50){$eocd=$i;break}
    }
    if($eocd-lt 0){throw 'ZIP end-of-central-directory record not found.'}
    $count=[int](ReadU16 $Bytes ($eocd+10));$central=[int](ReadU32 $Bytes ($eocd+16))
    if($count-eq 65535 -or $central-eq -1){throw 'Zip64 archive is not accepted by this bounded reviewer.'}
    $cursor=$central;$seen=@{}
    for($i=0;$i-lt $count;$i++){
        if($cursor+46-gt $Bytes.Length -or (ReadU32 $Bytes $cursor)-ne 0x02014b50){throw 'Malformed ZIP central-directory record.'}
        $crc=[uint32](ReadU32 $Bytes ($cursor+16))
        $compressed=[uint32](ReadU32 $Bytes ($cursor+20))
        $uncompressed=[uint32](ReadU32 $Bytes ($cursor+24))
        $nameLength=[int](ReadU16 $Bytes ($cursor+28))
        $extraLength=[int](ReadU16 $Bytes ($cursor+30))
        $commentLength=[int](ReadU16 $Bytes ($cursor+32))
        if($compressed-eq [uint32]::MaxValue -or $uncompressed-eq [uint32]::MaxValue){throw 'Zip64 entry size not accepted.'}
        if($cursor+46+$nameLength+$extraLength+$commentLength-gt $Bytes.Length){throw 'ZIP central-directory entry exceeds input bytes.'}
        $name=[Text.Encoding]::UTF8.GetString($Bytes,$cursor+46,$nameLength).Replace('\','/')
        if($name.EndsWith('/')){$cursor+=46+$nameLength+$extraLength+$commentLength;continue}
        if($seen.ContainsKey($name) -or -not $Map.ContainsKey($name)){throw "ZIP duplicate or missing decompressed member: $name"}
        [byte[]]$member=$Map[$name]
        if($member.Length-ne $uncompressed -or (Crc32 $member)-ne $crc){throw "ZIP CRC32/size mismatch: $name"}
        $seen[$name]=$true
        $cursor+=46+$nameLength+$extraLength+$commentLength
    }
    if($seen.Count-ne $Map.Count){throw 'ZIP central-directory membership differs from decompressed package members.'}
    return $seen.Count
}

function CheckManifest([hashtable]$Map,[string]$Name,[int]$RequiredRows=-1){
 if(-not $Map.ContainsKey($Name)){throw "Missing manifest $Name"}
 $lines=@([Text.Encoding]::UTF8.GetString($Map[$Name]) -split '\r?\n'|Where-Object{$_})
 if($RequiredRows-ge 0 -and $lines.Count-ne $RequiredRows){throw "Manifest row count mismatch $Name : $($lines.Count)"}
 $seen=@{}
 foreach($line in $lines){
  $p=@($line -split ([string][char]9),3)
  if($p.Count-ne 3 -or $p[0]-notmatch '^[0-9a-f]{64}$' -or $p[1]-notmatch '^\d+$'){throw "Malformed manifest row: $line"}
  $n=$p[2].Replace('\','/')
  if($n.StartsWith('/') -or $n-match '^[A-Za-z]:' -or @($n.Split('/')|Where-Object{$_-eq '..'}).Count){throw "Unsafe manifest payload: $n"}
  if($seen.ContainsKey($n) -or -not $Map.ContainsKey($n)){throw "Missing/duplicate manifest payload: $n"}
  [byte[]]$d=$Map[$n]
  if($d.Length-ne [int64]$p[1] -or (HashBytes $d)-ne $p[0]){throw "Payload digest/size mismatch: $n"}
  $seen[$n]=$true
 }
 $payload=@($Map.Keys|Where-Object{$_-ne $Name})
 if($payload.Count-ne $seen.Count){throw "Manifest closure failure: $Name"}
 foreach($n in $payload){if(-not $seen.ContainsKey($n)){throw "Unmanifested file: $n"}}
 return $seen.Count
}
function WriteJsonFile([string]$Root,[string]$Relative,$Object){WriteJson (Join-Path $Root ($Relative.Replace('/',[IO.Path]::DirectorySeparatorChar))) $Object}
function CreateClosedZip([string]$Root,[string]$ZipPath,[string]$ManifestName){
 $manifest=Join-Path $Root $ManifestName
 if(Test-Path $manifest){Remove-Item $manifest -Force}
 $prefix=$Root.TrimEnd([char[]]@('\','/'))+[IO.Path]::DirectorySeparatorChar
 $rows=[Collections.Generic.List[string]]::new()
 foreach($f in (Get-ChildItem -LiteralPath $Root -File -Recurse|Sort-Object FullName)){
  if($f.FullName-eq $manifest){continue}
  $rel=$f.FullName.Substring($prefix.Length).Replace('\','/')
  if($rel.StartsWith('/') -or @($rel.Split('/')|Where-Object{$_-eq '..'}).Count){throw "Unsafe evidence path $rel"}
  $rows.Add(('{0}{1}{2}{1}{3}' -f (HashFile $f.FullName),[char]9,$f.Length,$rel))
 }
 [IO.File]::WriteAllLines($manifest,[string[]]$rows.ToArray(),$script:utf8)
 if(Test-Path $ZipPath){Remove-Item $ZipPath -Force}
 [IO.Compression.ZipFile]::CreateFromDirectory($Root,$ZipPath,[IO.Compression.CompressionLevel]::Optimal,$false)
 $map=ReadZip (ReadBytes $ZipPath);$n=CheckManifest $map $ManifestName $rows.Count
 return [pscustomobject]@{path=$ZipPath;bytes=(Get-Item $ZipPath).Length;sha256=(HashFile $ZipPath);manifest_rows=$n}
}
function CopyMap([hashtable]$Map,[string]$Root){
 foreach($n in $Map.Keys){WriteBytes (Join-Path $Root ($n.Replace('/',[IO.Path]::DirectorySeparatorChar))) $Map[$n]}
}
function Check([string]$Name,[bool]$Pass,[string]$Detail=''){
 $script:checks.Add([pscustomobject]@{name=$Name;passed=$Pass;detail=$Detail})
 if(-not $Pass){throw "CHECK FAILED: $Name :: $Detail"}
}
function GetArtifact([long]$Id,[string]$ExpectedName,[string]$ExpectedSha,[long]$ExpectedBytes,[string]$OutputPath){
 if(-not $env:GITHUB_TOKEN){throw 'GITHUB_TOKEN required for exact immutable Actions artifact retrieval.'}
 $headers=@{Authorization="Bearer $env:GITHUB_TOKEN";Accept='application/vnd.github+json';'X-GitHub-Api-Version'='2022-11-28'}
 $base='https://api.github.com/repos/Sharnou/Sharnou-Engine'
 $meta=Invoke-RestMethod -Uri "$base/actions/artifacts/$Id" -Headers $headers
 if($meta.id-ne $Id -or $meta.name-ne $ExpectedName -or $meta.expired -or $meta.size_in_bytes-ne $ExpectedBytes -or (($meta.digest -replace '^sha256:','')-ne $ExpectedSha)){throw "Immutable artifact metadata mismatch for $Id"}
 Invoke-WebRequest -Uri $meta.archive_download_url -Headers $headers -OutFile $OutputPath -UseBasicParsing
 [byte[]]$b=ReadBytes $OutputPath
 if($b.Length-ne $ExpectedBytes -or (HashBytes $b)-ne $ExpectedSha){throw "Downloaded artifact bytes mismatch for $Id"}
 return [pscustomobject]@{id=$Id;name=$ExpectedName;bytes=$b.Length;sha256=(HashBytes $b);path=$OutputPath}
}
function ReadU32Header([byte[]]$B){if($B.Length-lt 36){throw 'Expected SHL1 header shorter than 36 bytes.'};[uint32[]]$h=[uint32[]]::new(9);for($i=0;$i-lt 9;$i++){$h[$i]=[BitConverter]::ToUInt32($B,$i*4)};return ,$h}
function RvaToOffset([uint32]$Rva,[object[]]$Sections,[int]$Headers){
 if($Rva-lt $Headers){return [int]$Rva}
 foreach($s in $Sections){
  $span=[Math]::Max([uint64]$s.virtual_size,[uint64]$s.raw_size)
  if([uint64]$Rva-ge [uint64]$s.virtual_address -and [uint64]$Rva-lt ([uint64]$s.virtual_address+$span)){
   $delta=[uint64]$Rva-[uint64]$s.virtual_address
   if($delta-ge $s.raw_size){throw 'RVA points into non-file-backed section tail.'}
   return [int]([uint64]$s.raw_pointer+$delta)
  }
 }
 throw ("Unmapped PE RVA: 0x{0:X8}" -f $Rva)
}
function AuditPe([byte[]]$Image){
    $script:dllBytes=$Image.Length
    $script:dllSha=HashBytes $Image
    if($Image.Length-lt 0x400 -or $Image[0]-ne 0x4d -or $Image[1]-ne 0x5a){throw 'Downloaded candidate is not an MZ PE image.'}
    $pe=[int](ReadU32 $Image 0x3c)
    if($pe-lt 0 -or $pe+24-gt $Image.Length -or $Image[$pe]-ne 0x50 -or $Image[$pe+1]-ne 0x45 -or $Image[$pe+2]-ne 0 -or $Image[$pe+3]-ne 0){throw 'Downloaded PE signature invalid.'}
    $coff=$pe+4;$machine=ReadU16 $Image $coff;$sectionCount=ReadU16 $Image ($coff+2)
    $optionalSize=ReadU16 $Image ($coff+16);$characteristics=ReadU16 $Image ($coff+18);$optional=$coff+20
    if($machine-ne 0x8664 -or ($characteristics-band 0x2000)-eq 0 -or (ReadU16 $Image $optional)-ne 0x20b -or $optionalSize-lt 240){
        throw 'Downloaded image is not an AMD64 PE32+ DLL.'
    }
    if((ReadU32 $Image ($optional+108))-lt 16){throw 'Downloaded PE optional header has insufficient directories.'}
    $directories=@{}
    foreach($idx in 0..15){$directories[$idx]=[pscustomobject]@{rva=(ReadU32 $Image ($optional+112+8*$idx));size=(ReadU32 $Image ($optional+116+8*$idx))}}
    foreach($idx in @(1,9,11,12,13,14)){
        if($directories[$idx].rva-ne 0 -or $directories[$idx].size-ne 0){throw "Forbidden import/TLS/CLR PE directory $idx is nonzero."}
    }
    $sectionTable=$optional+$optionalSize;$sections=[Collections.Generic.List[object]]::new()
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    for($i=0;$i-lt $sectionCount;$i++){
        $o=$sectionTable+40*$i
        if($o+40-gt $Image.Length){throw 'Downloaded section header is truncated.'}
        $name=[Text.Encoding]::ASCII.GetString($Image,$o,8).Trim([char[]]@(0))
        if(-not $seen.Add($name)){throw "Duplicate PE section name $name"}
        $s=[pscustomobject]@{name=$name;virtual_size=(ReadU32 $Image ($o+8));virtual_address=(ReadU32 $Image ($o+12));raw_size=(ReadU32 $Image ($o+16));raw_pointer=(ReadU32 $Image ($o+20));characteristics=(ReadU32 $Image ($o+36))}
        if([uint64]$s.raw_pointer+$s.raw_size-gt $Image.Length){throw "Section raw bounds exceed file: $name"}
        $sections.Add($s)
    }
    foreach($required in @('.text','.idata','.reloc','.edata','.pdata','.xdata')){if(-not $seen.Contains($required)){throw "Missing PE section $required"}}
    $text=@($sections|Where-Object{$_.name-eq '.text'});$idata=@($sections|Where-Object{$_.name-eq '.idata'});$edata=@($sections|Where-Object{$_.name-eq '.edata'})
    $pdata=@($sections|Where-Object{$_.name-eq '.pdata'});$xdata=@($sections|Where-Object{$_.name-eq '.xdata'})
    if($text.Count-ne 1 -or $idata.Count-ne 1 -or $edata.Count-ne 1 -or $pdata.Count-ne 1 -or $xdata.Count-ne 1){throw 'Expected exactly one text/idata/edata/pdata/xdata section.'}
    $io=[int]$idata[0].raw_pointer
    for($i=0;$i-lt [int]$idata[0].raw_size;$i++){if($Image[$io+$i]-ne 0){throw 'Downloaded .idata section is not entirely zero.'}}
    $exportRva=$directories[0].rva;$exportSize=$directories[0].size
    if($exportRva-eq 0 -or $exportSize-lt 40){throw 'Downloaded export directory is missing or truncated.'}
    $eo=RvaToOffset $exportRva $sections.ToArray() ([int](ReadU32 $Image ($optional+60)))
    $moduleRva=ReadU32 $Image ($eo+12);$ordinalBase=ReadU32 $Image ($eo+16)
    $functionCount=ReadU32 $Image ($eo+20);$nameCount=ReadU32 $Image ($eo+24)
    $functionsRva=ReadU32 $Image ($eo+28);$namesRva=ReadU32 $Image ($eo+32);$ordinalsRva=ReadU32 $Image ($eo+36)
    if($ordinalBase-ne 1 -or $functionCount-ne 1 -or $nameCount-ne 1){throw 'DLL must expose exactly one named function at ordinal base one.'}
    function ReadExportString([uint32]$rva,[object[]]$secs,[byte[]]$img,[int]$headers){
        $o=RvaToOffset $rva $secs $headers;$b=[Text.StringBuilder]::new()
        for($j=$o;$j-lt $img.Length;$j++){if($img[$j]-eq 0){return $b.ToString()};if($img[$j]-gt 127){throw 'Export string contains non-ASCII bytes.'};$null=$b.Append([char]$img[$j])}
        throw 'Unterminated export string.'
    }
    $headers=[int](ReadU32 $Image ($optional+60))
    $moduleName=ReadExportString $moduleRva $sections.ToArray() $Image $headers
    $no=RvaToOffset $namesRva $sections.ToArray() $headers
    $oo=RvaToOffset $ordinalsRva $sections.ToArray() $headers
    $fo=RvaToOffset $functionsRva $sections.ToArray() $headers
    $exportName=ReadExportString (ReadU32 $Image $no) $sections.ToArray() $Image $headers
    $ordinal=ReadU16 $Image $oo;$functionRva=ReadU32 $Image ($fo+4*$ordinal)
    if($moduleName-cne 'Sharnou.dll' -or $exportName-cne 'Lexer' -or $ordinal-ne 0){throw 'Downloaded DLL export identity is not Sharnou.dll!Lexer.'}
    if($functionRva-lt $text[0].virtual_address -or $functionRva-ge ($text[0].virtual_address+$text[0].virtual_size)){throw 'Lexer export is forwarded or not executable-backed.'}
    $entryRva=ReadU32 $Image ($optional+16);$entry=RvaToOffset $entryRva $sections.ToArray() $headers
    [byte[]]$entryExpected=@(0xb8,1,0,0,0,0xc3)
    for($i=0;$i-lt 6;$i++){if($Image[$entry+$i]-ne $entryExpected[$i]){throw 'DLL entrypoint is not the inert loader-safe return-TRUE stub.'}}
    $exceptionRva=$directories[3].rva;$exceptionSize=$directories[3].size
    if($exceptionRva-ne $pdata[0].virtual_address -or $exceptionSize-ne $pdata[0].virtual_size -or $exceptionSize%12-ne 0 -or $exceptionSize-eq 0){throw 'Exception directory does not exactly identify the .pdata runtime-function table.'}
    $pdataOffset=RvaToOffset $exceptionRva $sections.ToArray() $headers
    $xdataBytes=[byte[]]::new([int]$xdata[0].raw_size);[Array]::Copy($Image,[int]$xdata[0].raw_pointer,$xdataBytes,0,$xdataBytes.Length)
    $functions=[Collections.Generic.List[object]]::new();$lastEnd=[uint32]0
    for($i=0;$i-lt [int]($exceptionSize/12);$i++){
        $o=$pdataOffset+12*$i;$begin=ReadU32 $Image $o;$end=ReadU32 $Image ($o+4);$unwind=ReadU32 $Image ($o+8)
        if($begin-ge $end -or $begin-lt $text[0].virtual_address -or $end-gt ($text[0].virtual_address+$text[0].virtual_size) -or ($i-gt 0 -and $begin-lt $lastEnd)){throw "Invalid/overlapping RUNTIME_FUNCTION $i"}
        if($unwind-lt $xdata[0].virtual_address -or $unwind-ge ($xdata[0].virtual_address+$xdata[0].virtual_size) -or ($unwind-band 3)-ne 0){throw "Invalid UNWIND_INFO RVA $i"}
        $uo=RvaToOffset $unwind $sections.ToArray() $headers
        $verFlags=$Image[$uo];$version=$verFlags-band 7;$flags=$verFlags-shr 3
        $prolog=$Image[$uo+1];$codeCount=$Image[$uo+2];$frame=$Image[$uo+3]
        $slotCount=([int]$codeCount+1)-band 0xfffffffe
        $recordBytes=4+$slotCount*2
        if($version-ne 1 -or $flags-ne 0 -or $prolog-gt ($end-$begin) -or ($unwind+$recordBytes)-gt ($xdata[0].virtual_address+$xdata[0].virtual_size)){throw "Malformed UNWIND_INFO header/extent $i"}
        $codes=[Collections.Generic.List[object]]::new();$cursor=0;$previousCodeOffset=256
        while($cursor-lt $codeCount){
            $codeOffset=$Image[$uo+4+2*$cursor];$opInfoByte=$Image[$uo+5+2*$cursor]
            $opcode=$opInfoByte-band 15;$opInfo=$opInfoByte-shr 4;$slots=1;$extra=0
            if($codeOffset-gt $prolog -or $codeOffset-gt $previousCodeOffset){throw "Unwind code offsets are malformed $i"}
            if($opcode-eq 0){
                if($opInfo-notin @(3,5,6,7,12,13,14,15)){throw "UWOP_PUSH_NONVOL uses volatile register in function $i"}
                $name='UWOP_PUSH_NONVOL'
            }elseif($opcode-eq 1){
                if($opInfo-ne 0 -or $cursor+1-ge $codeCount){throw "UWOP_ALLOC_LARGE form/operand malformed $i"}
                $slots=2;$extra=([int](ReadU16 $Image ($uo+4+2*($cursor+1)))*8)
                if($extra-eq 0){throw "UWOP_ALLOC_LARGE has zero stack allocation $i"}
                $name='UWOP_ALLOC_LARGE'
            }elseif($opcode-eq 3){
                if($opInfo-ne 0 -or (($frame-band 15)-eq 0)){throw "UWOP_SET_FPREG has invalid frame register $i"}
                $name='UWOP_SET_FPREG'
            }else{throw "Unexpected/unsupported unwind opcode $opcode in function $i"}
            $codes.Add([pscustomobject]@{code_offset=$codeOffset;operation=$name;opinfo=$opInfo;slots=$slots;operand=$extra})
            $previousCodeOffset=$codeOffset;$cursor+=$slots
        }
        $functions.Add([pscustomobject]@{
            index=$i;begin_rva=$begin;end_rva=$end;unwind_rva=$unwind
            unwind_version=$version;unwind_flags=$flags;prolog_size=$prolog;code_slots=$codeCount;frame=$frame
            unwind_record_bytes=$recordBytes;unwind_record_sha256=(HashBytes ( [byte[]]::new($recordBytes) ))
            decoded_codes=$codes.ToArray()
        })
        [byte[]]$record=[byte[]]::new($recordBytes);[Array]::Copy($Image,$uo,$record,0,$recordBytes)
        $functions[$i].unwind_record_sha256=HashBytes $record
        $lastEnd=$end
    }
    if($functions.Count-ne 13){throw "Expected 13 runtime-function/unwind records, observed $($functions.Count)"}
    [byte[]]$pdataBytes=[byte[]]::new([int]$exceptionSize);[Array]::Copy($Image,$pdataOffset,$pdataBytes,0,$pdataBytes.Length)
    return [ordered]@{
        dll_sha256=(HashBytes $Image);dll_bytes=$Image.Length;architecture='AMD64';pe32_plus=$true
        import_directory_zero=$true;tls_directory_zero=$true;bound_import_directory_zero=$true
        iat_directory_zero=$true;delay_import_directory_zero=$true;clr_directory_zero=$true
        imported_modules=@();normal_imports=0;delay_imports=0;bound_imports=0;idata_all_zero=$true
        export_module=$moduleName;export_count=$functionCount;export_name=$exportName;export_rva=$functionRva
        tls_callbacks_absent=$true;inert_entrypoint=$true
        pdata_rva=$exceptionRva;pdata_bytes=$exceptionSize;pdata_sha256=(HashBytes $pdataBytes)
        xdata_rva=$xdata[0].virtual_address;xdata_bytes=$xdataBytes.Length;xdata_sha256=(HashBytes $xdataBytes)
        runtime_function_count=$functions.Count;runtime_functions=$functions.ToArray()
    }
}

function NewDelegate{
 $an=[Reflection.AssemblyName]::new('E35CNativeDelegate')
 $ab=[Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly($an,[Reflection.Emit.AssemblyBuilderAccess]::Run)
 $m=$ab.DefineDynamicModule('E35CDelegateModule')
 $t=$m.DefineType('E35CFourCountedSlots',[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Class -bor [Reflection.TypeAttributes]::Sealed,[MulticastDelegate])
 $ca=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::RTSpecialName
 $ctor=$t.DefineConstructor($ca,[Reflection.CallingConventions]::Standard,[Type[]]@([object],[IntPtr]));$ctor.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
 $ia=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::Virtual
 $inv=$t.DefineMethod('Invoke',$ia,[int],[Type[]]@([IntPtr],[UInt32],[IntPtr],[UInt32]));$inv.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
 $ac=[Runtime.InteropServices.UnmanagedFunctionPointerAttribute].GetConstructor([Type[]]@([Runtime.InteropServices.CallingConvention]))
 $t.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($ac,[object[]]@([Runtime.InteropServices.CallingConvention]::Winapi)))
 return $t.CreateType()
}
function NewSpan([byte[]]$Initial,[int]$Logical,[bool]$CopySource){
 $pre=64;$post=65536;$total=$pre+[Math]::Max(1,$Logical)+$post
 $base=[Runtime.InteropServices.Marshal]::AllocHGlobal($total)
 if($base-eq [IntPtr]::Zero){throw 'AllocHGlobal returned null.'}
 for($i=0;$i-lt $total;$i++){[Runtime.InteropServices.Marshal]::WriteByte($base,$i,[byte]0xA5)}
 $data=[IntPtr]::Add($base,$pre)
 if($CopySource -and $Initial.Length-gt 0){[Runtime.InteropServices.Marshal]::Copy($Initial,0,$data,$Initial.Length)}
 $span=[pscustomobject]@{base=$base;data=$data;total=$total;logical=[Math]::Max(1,$Logical);prefix=$pre;suffix=$post;copy_source=$CopySource}
 $script:allocations.Add($span)
 return $span
}
function ReadPointer([IntPtr]$Pointer,[int]$Length){
 [byte[]]$b=[byte[]]::new([Math]::Max(0,$Length))
 if($Length-gt 0){[Runtime.InteropServices.Marshal]::Copy($Pointer,$b,0,$Length)}
 return ,$b
}
function RegionSentinel([IntPtr]$Pointer,[int]$Offset,[int]$Length){
 for($i=0;$i-lt $Length;$i++){if([Runtime.InteropServices.Marshal]::ReadByte($Pointer,$Offset+$i)-ne 0xA5){return $false}}
 return $true
}
function CaptureRegion([string]$Root,[string]$Relative,[IntPtr]$Pointer,[int]$Length){
 [byte[]]$b=ReadPointer $Pointer $Length
 WriteBytes (Join-Path $Root $Relative) $b
 $clean=$true;foreach($v in $b){if($v-ne 0xA5){$clean=$false;break}}
 return [pscustomobject]@{path=$Relative;bytes=$b.Length;sha256=(HashBytes $b);sentinel_untouched=$clean}
}
function InvokeC([object]$Case,[int]$Index,[string]$Root){
 $inSpan=$null;$outSpan=$null;$ip=[IntPtr]::Zero;$op=[IntPtr]::Zero;$ipText='NULL';$opText='NULL'
 try{
  if(-not $Case.null_input){
   $inSpan=NewSpan -Initial ([byte[]]$Case.source) -Logical ([Math]::Max(1,$Case.source_length)) -CopySource $true
   $ip=$inSpan.data;$ipText='0x{0:X16}' -f [uint64]$ip.ToInt64()
  }
  if(-not $Case.null_output){
   $outSpan=NewSpan -Initial ([byte[]]::new(0)) -Logical ([Math]::Max(1,$Case.capacity)) -CopySource $false
   $op=$outSpan.data;$opText='0x{0:X16}' -f [uint64]$op.ToInt64()
  }
  $ia=[uint64]0;$oa=[uint64]0
  if($ip-ne [IntPtr]::Zero){$ia=[uint64]$ip.ToInt64();if($ia-le 4294967295){throw "Input pointer below 4 GiB call $Index"}}
  if($op-ne [IntPtr]::Zero){$oa=[uint64]$op.ToInt64();if($oa-le 4294967295){throw "Output pointer below 4 GiB call $Index"}}
  $disjoint=$true
  if($null-ne $inSpan -and $null-ne $outSpan){
   $inEnd=[uint64]$inSpan.base.ToInt64()+[uint64]$inSpan.total
   $outEnd=[uint64]$outSpan.base.ToInt64()+[uint64]$outSpan.total
   $disjoint=($inEnd-le [uint64]$outSpan.base.ToInt64() -or $outEnd-le [uint64]$inSpan.base.ToInt64())
   if(-not $disjoint){throw "Input/output allocation overlap at call $Index"}
  }
  $script:progress.Add((ConvertTo-Json -Compress ([ordered]@{event='before';index=$Index;lane=$Case.lane;case_id=$Case.case_id;mode=$Case.mode;input_pointer=$ipText;output_pointer=$opText;input_bytes=$Case.source_length;output_capacity=$Case.capacity})))
  [int]$ret=$script:delegate.Invoke($ip,[uint32]$Case.source_length,$op,[uint32]$Case.capacity)
  $script:progress.Add((ConvertTo-Json -Compress ([ordered]@{event='returned';index=$Index;return=$ret})))
  [byte[]]$actual=[byte[]]::new(0)
  if($null-ne $outSpan){$actual=ReadPointer $op $Case.capacity}
  $srcAfter=[byte[]]::new(0)
  if($null-ne $inSpan){$srcAfter=ReadPointer $ip $Case.source_length}
  $sourceOk=($null-eq $inSpan -or (HashBytes $srcAfter)-eq $Case.source_sha256)
  $zeroLengthInputSentinel=($null-eq $inSpan -or $Case.source_length-ne 0 -or [Runtime.InteropServices.Marshal]::ReadByte($ip,0)-eq 0xA5)
  $zeroCapacityOutputSentinel=($null-eq $outSpan -or $Case.capacity-ne 0 -or [Runtime.InteropServices.Marshal]::ReadByte($op,0)-eq 0xA5)
  $inputGuard=$true;$outputGuard=$true;$tail=$true
  $inputPrefixEvidence=$null;$inputSuffixEvidence=$null;$outputPrefixEvidence=$null;$outputSuffixEvidence=$null
  $inputZeroProbePath='';$outputZeroProbePath=''
  if($null-ne $inSpan){
   $inputGuard=(RegionSentinel $inSpan.base 0 $inSpan.prefix) -and (RegionSentinel $inSpan.base ($inSpan.prefix+$inSpan.logical) $inSpan.suffix)
   $inputPrefixEvidence=CaptureRegion $Root ('memory/call-{0:D3}-input-prefix.bin' -f $Index) $inSpan.base $inSpan.prefix
   $inputSuffixEvidence=CaptureRegion $Root ('memory/call-{0:D3}-input-suffix.bin' -f $Index) ([IntPtr]::Add($inSpan.data,$inSpan.logical)) $inSpan.suffix
   if($Case.source_length-eq 0){$inputZeroProbePath=('memory/call-{0:D3}-input-zero-probe.bin' -f $Index);$null=CaptureRegion $Root $inputZeroProbePath $ip 1}
  }
  if($null-ne $outSpan){
   $outputGuard=(RegionSentinel $outSpan.base 0 $outSpan.prefix) -and (RegionSentinel $outSpan.base ($outSpan.prefix+$outSpan.logical) $outSpan.suffix)
   $outputPrefixEvidence=CaptureRegion $Root ('memory/call-{0:D3}-output-prefix.bin' -f $Index) $outSpan.base $outSpan.prefix
   $outputSuffixEvidence=CaptureRegion $Root ('memory/call-{0:D3}-output-suffix.bin' -f $Index) ([IntPtr]::Add($outSpan.data,$outSpan.logical)) $outSpan.suffix
   if($Case.capacity-eq 0){$outputZeroProbePath=('memory/call-{0:D3}-output-zero-probe.bin' -f $Index);$null=CaptureRegion $Root $outputZeroProbePath $op 1}
   for($i=$Case.expected_written_length;$i-lt $Case.capacity;$i++){if($actual[$i]-ne 0xA5){$tail=$false;break}}
  }
  if($ret-ne $Case.expected_return -or -not $sourceOk -or -not $zeroLengthInputSentinel -or -not $zeroCapacityOutputSentinel -or -not $inputGuard -or -not $outputGuard -or -not $tail){throw "C memory/return invariant failure at $Index ($($Case.case_id))"}
  $ok=$true
  if($Case.expected_class-eq 'no-write'){
   if(@($actual|Where-Object{$_-ne 0xA5}).Count-gt 0){$ok=$false}
  }elseif($Case.expected_class-eq 'b2_success'){
   if($actual.Length-ne $Case.capacity -or $actual.Length-lt 36){$ok=$false}else{
    [uint32[]]$h=ReadU32Header $actual
    if(($h-join ',')-ne ($Case.expected_header-join ',') -or $h[3]-ne $Case.expected_token_count){$ok=$false}
    $rlen=[int]$h[3]*24
    [byte[]]$records=[byte[]]::new($rlen);[Array]::Copy($actual,36,$records,0,$rlen)
    if((HashBytes $records)-ne $Case.expected_token_sha256){$ok=$false}
    $eofCount=0
    for($i=0;$i-lt $h[3];$i++){
     $o=36+$i*24;$kind=ReadU32 $actual $o;$flags=ReadU32 $actual ($o+4);$off=ReadU32 $actual ($o+8);$len=ReadU32 $actual ($o+12);$line=ReadU32 $actual ($o+16);$col=ReadU32 $actual ($o+20)
     if($flags-ne 0 -or $off-gt $Case.source_length -or $len-gt ($Case.source_length-$off) -or $line-eq 0 -or $col-eq 0 -or $kind-gt 28){$ok=$false}
     if($kind-eq 0){$eofCount++;if($i-ne ($h[3]-1) -or $len-ne 0){$ok=$false}}
    }
    if($eofCount-ne 1){$ok=$false}
   }
  }elseif($Case.expected_written_length-gt 0){
   if($actual.Length-lt $Case.expected_written_length){$ok=$false}else{
    [byte[]]$prefix=[byte[]]::new($Case.expected_written_length);[Array]::Copy($actual,0,$prefix,0,$prefix.Length)
    if($null-eq $Case.expected_bytes -or $Case.expected_bytes.Length-ne $prefix.Length){$ok=$false}
    elseif(-not (EqualBytes $prefix ([byte[]]$Case.expected_bytes))){$ok=$false}
    if($prefix.Length-ge 36 -and $null-ne $Case.expected_header){
     [uint32[]]$h=ReadU32Header $prefix;if(($h-join ',')-ne ($Case.expected_header-join ',')){$ok=$false}
    }
   }
  }
  $rel='responses/call-{0:D3}.bin' -f $Index
  WriteBytes (Join-Path $Root $rel) $actual
  $row=[pscustomobject]@{
   index=$Index;lane=$Case.lane;case_id=$Case.case_id;mode=$Case.mode;source_path=$Case.source_path
   source_bytes=$Case.source_length;source_sha256=$Case.source_sha256;capacity=$Case.capacity
   input_pointer=$ipText;output_pointer=$opText;non_null_pointers_above_4gib=(($ip-eq [IntPtr]::Zero -or $ia-gt 4294967295)-and($op-eq [IntPtr]::Zero -or $oa-gt 4294967295))
   input_allocation_base=$(if($null-ne $inSpan){'0x{0:X16}' -f [uint64]$inSpan.base.ToInt64()}else{'NULL'})
   output_allocation_base=$(if($null-ne $outSpan){'0x{0:X16}' -f [uint64]$outSpan.base.ToInt64()}else{'NULL'})
   input_allocation_bytes=$(if($null-ne $inSpan){$inSpan.total}else{0});output_allocation_bytes=$(if($null-ne $outSpan){$outSpan.total}else{0})
   input_prefix_bytes=$(if($null-ne $inSpan){$inSpan.prefix}else{0});input_suffix_bytes=$(if($null-ne $inSpan){$inSpan.suffix}else{0})
   output_prefix_bytes=$(if($null-ne $outSpan){$outSpan.prefix}else{0});output_suffix_bytes=$(if($null-ne $outSpan){$outSpan.suffix}else{0})
   input_prefix_guard_path=$(if($null-ne $inputPrefixEvidence){$inputPrefixEvidence.path}else{''});input_prefix_guard_sha256=$(if($null-ne $inputPrefixEvidence){$inputPrefixEvidence.sha256}else{''})
   input_suffix_guard_path=$(if($null-ne $inputSuffixEvidence){$inputSuffixEvidence.path}else{''});input_suffix_guard_sha256=$(if($null-ne $inputSuffixEvidence){$inputSuffixEvidence.sha256}else{''})
   output_prefix_guard_path=$(if($null-ne $outputPrefixEvidence){$outputPrefixEvidence.path}else{''});output_prefix_guard_sha256=$(if($null-ne $outputPrefixEvidence){$outputPrefixEvidence.sha256}else{''})
   output_suffix_guard_path=$(if($null-ne $outputSuffixEvidence){$outputSuffixEvidence.path}else{''});output_suffix_guard_sha256=$(if($null-ne $outputSuffixEvidence){$outputSuffixEvidence.sha256}else{''})
   input_zero_probe_path=$inputZeroProbePath;output_zero_probe_path=$outputZeroProbePath
   disjoint=$disjoint;native_return=$ret;expected_return=$Case.expected_return;output_bytes=$actual.Length
   output_path=$rel;output_sha256=(HashBytes $actual);expected_class=$Case.expected_class
   expected_written_length=$Case.expected_written_length;expected_token_count=$Case.expected_token_count
   expected_token_sha256=$Case.expected_token_sha256;source_immutable=$sourceOk;source_after_bytes=$srcAfter.Length;source_after_sha256=(HashBytes $srcAfter);zero_length_input_sentinel_untouched=$zeroLengthInputSentinel;zero_capacity_output_sentinel_untouched=$zeroCapacityOutputSentinel;input_guard_untouched=$inputGuard
   output_guard_untouched=$outputGuard;unused_tail_untouched=$tail;passed=$ok
  }
  if(-not $ok){throw "Response mismatch at call $Index ($($Case.lane)/$($Case.case_id)/$($Case.mode))"}
  $script:progress.Add((ConvertTo-Json -Compress ([ordered]@{event='passed';index=$Index})))
  return $row
 }finally{
  # Keep every allocation live through the complete 221-call lane. This prevents
  # allocator address reuse and makes the global 438-pointer uniqueness assertion meaningful.
 }
}
function RunSuites{
 $tests=@(
  [pscustomobject]@{name='pe-dll-exports';path='Tests/Test-PeDllExports.ps1';expected=26},
  [pscustomobject]@{name='pe-dll-host-invocation';path='Tests/Test-PeDllHostInvocation.ps1';expected=33},
  [pscustomobject]@{name='string-pointer-length-abi';path='Tests/Test-StringPointerLengthAbi.ps1';expected=11},
  [pscustomobject]@{name='stage7a';path='Test.ps1';expected=23}
 )
 $total=0
 foreach($test in $tests){
  $path=Join-Path $CompilerRoot $test.path;$log=Join-Path $EvidenceRoot ("compiler-"+$test.name+".log")
  if(-not(Test-Path $path -PathType Leaf)){throw "Missing pinned Compiler regression $($test.path)"}
  try{$out=& $path *>&1 | Out-String}catch{throw "Compiler suite $($test.name) failed: $($_.Exception.Message)"}
  [IO.File]::WriteAllText($log,$out,$script:utf8)
  $passed=([regex]::Matches($out,'(?m)^PASS:')).Count
  $failed=([regex]::Matches($out,'(?m)^FAIL:')).Count
  if($passed-ne $test.expected -or $failed-ne 0){throw "Compiler suite $($test.name) $passed/$($test.expected), failures=$failed"}
  $total+=$passed;$script:suites.Add([pscustomobject]@{suite=$test.name;passed=$passed;required=$test.expected;failed=$failed;log=(Split-Path $log -Leaf)})
 }
 if($total-ne 93 -or $script:suites.Count-ne 4){throw "Compiler regressions not 93/93: $total"}
 return $total
}
function RunE4B{
    if($env:RUNNER_OS-ne 'Windows' -or $env:RUNNER_ARCH-ne 'X64' -or -not [Environment]::Is64BitProcess -or [Environment]::OSVersion.Version.Build-ne 20348){throw 'E4-B must run in a separate Windows Server 2022 AMD64 process.'}
    if(-not $env:GITHUB_TOKEN){throw 'E4-B requires repository-scoped GITHUB_TOKEN actions:read for immutable artifact retrieval.'}
    New-Item -ItemType Directory -Path $EvidenceRoot -Force|Out-Null
    $identity=VerifyE4BFrozenInputs
    $runtime=[ordered]@{
        runner_os=$env:RUNNER_OS;runner_arch=$env:RUNNER_ARCH;windows_build=[Environment]::OSVersion.Version.Build
        powershell_version=$PSVersionTable.PSVersion.ToString();powershell_edition=$PSVersionTable.PSEdition
        runtime_description=[Runtime.InteropServices.RuntimeInformation]::FrameworkDescription
        dotnet_environment_version=[Environment]::Version.ToString()
        preinstalled_only=$true;runtime_downloads_or_installs=0;external_toolchain_used=$false
        independent_process=$true;workflow_run_id=[long]$env:GITHUB_RUN_ID
    }
    WriteJson (Join-Path $EvidenceRoot 'review-runtime.json') $runtime

    $outerPath=Join-Path $EvidenceRoot 'primary-artifact-outer.zip'
    $outer=GetArtifact $PrimaryArtifactId $PrimaryArtifactName ($PrimaryArtifactDigest -replace '^sha256:','') $PrimaryArtifactBytes $outerPath
    $outerMap=ReadZip (ReadBytes $outerPath)
    $null=VerifyZipCrc (ReadBytes $outerPath) $outerMap
    if($outerMap.Count-ne 1 -or -not $outerMap.ContainsKey('E4A-Primary-Candidate.zip')){throw 'E4-A artifact outer ZIP must contain exactly one candidate package.'}
    [byte[]]$candidateBytes=$outerMap['E4A-Primary-Candidate.zip']
    if($candidateBytes.Length-ne $PrimaryPackageBytes -or (HashBytes $candidateBytes)-ne $PrimaryPackageSha256){throw 'Inner E4-A candidate package size/SHA does not match primary job output.'}
    $candidateMap=ReadZip $candidateBytes
    $null=VerifyZipCrc $candidateBytes $candidateMap
    $manifestRows=CheckManifest $candidateMap 'evidence-manifest.tsv' 109
    if($manifestRows-ne 109){throw 'Candidate package manifest does not contain exactly 109 rows.'}
    $primary=ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($candidateMap['PrimaryReport.json']))
    if($primary.schema-ne 'sharnou-rea61b2-e4a-primary-report/1' -or
       $primary.accepted_e3_base-ne $script:base -or $primary.compiler_head-ne $script:compiler -or
       $primary.primary_calls_required-ne 48 -or $primary.primary_calls_completed-ne 48 -or $primary.primary_calls_passed-ne 48 -or
       $primary.compiler_regressions-ne '93/93' -or $primary.failed_checks-ne 0 -or $primary.discrepancy_count-ne 0 -or
       $primary.dll.sha256-ne (HashBytes $candidateMap['Sharnou.dll']) -or $primary.dll.filename-ne 'Sharnou.dll'){
        throw 'Primary report/source/compiler/DLL identity does not match the exact downloaded candidate.'
    }
    $candidateHead=[string]$primary.engine_head
    if($candidateHead-notmatch '^[a-f0-9]{40}    $dllPath=Join-Path $EvidenceRoot 'Sharnou.dll'
    WriteBytes $dllPath ([byte[]]$candidateMap['Sharnou.dll'])
    $pe=AuditPe ([byte[]]$candidateMap['Sharnou.dll'])
    if($pe.dll_sha256-ne '00d27b7e3f1719bafff28c3b8c8a1598595aa0aa90f4b53d5216704448598d7f'){
        throw 'Downloaded product DLL SHA-256 differs from the E4-A ACCEPTed candidate identity.'
    }
    $sourceAudit=AuditE4BSource ([byte[]]$candidateMap['source/Sharnou-E4A-Lexer.sharnou'])
    $savedSourceAudit=ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($candidateMap['source-audit.json']))
    if($savedSourceAudit.source_sha256-ne $sourceAudit.source_sha256 -or
       $savedSourceAudit.canonical_seed_sha256-ne $sourceAudit.canonical_seed_sha256 -or
       $sourceAudit.canonical_seed_sha256-ne '7af321afac465b0813e9e51da450effc219209fa953afc2c13d18038cf622dbc'){
        throw 'Independent downloaded source/canonical-seed audit does not reconcile with primary source provenance.'
    }
    Check 'Downloaded source independently canonicalizes to the immutable E3.5 scanner seed' $true $sourceAudit.canonical_seed_sha256

    $matrixPath='tests/rea6-1b2/e4/REA6.1B.2-E4-Qualification-Matrix.json'
    [byte[]]$candidateMatrixBytes=[byte[]]$candidateMap['E4-Qualification-Matrix.json']
    [byte[]]$gitMatrixBytes=ReadGitBlobBytes $candidateHead $matrixPath
    if((HashBytes $gitMatrixBytes)-ne (HashBytes $candidateMatrixBytes)){
        throw 'Downloaded E4-A matrix bytes do not match the matrix blob at the exact candidate Engine SHA.'
    }
    $matrix=[Text.Encoding]::UTF8.GetString($candidateMatrixBytes)|ConvertFrom-Json
    $matrixBlob=(& git -C $EngineRoot rev-parse ($candidateHead + ':' + $matrixPath)).Trim()
    if($matrix.authority.e4_authorized-ne $true -or $matrix.base.engine_commit-ne $script:base -or
       $matrix.schema-ne 'sharnou-rea61b2-e4-qualification-matrix/1' -or
       $matrix.planned_native_observations.primary_calls-ne 48 -or
       $matrix.planned_native_observations.independent_downloaded_dll_replays-ne 48){
        throw 'Candidate E4 matrix authority/base/schema/48+48 arithmetic is inconsistent.'
    }
    Check 'Exact candidate-commit E4 matrix matches the matrix packaged by E4-A' $true $matrixBlob

    $root=Join-Path $EvidenceRoot 'independent-review'
    if(Test-Path $root){Remove-Item $root -Recurse -Force}
    New-Item -ItemType Directory -Path $root -Force|Out-Null
    foreach($dir in @('responses','memory','inputs','compiler-logs')){New-Item -ItemType Directory -Path (Join-Path $root $dir) -Force|Out-Null}
    WriteBytes (Join-Path $root 'primary-candidate.zip') $candidateBytes
    WriteJson (Join-Path $root 'frozen-input-identities.json') $identity
    WriteJson (Join-Path $root 'downloaded-primary-provenance.json') ([ordered]@{
        artifact_id=$outer.id;artifact_name=$outer.name;outer_bytes=$outer.bytes;outer_sha256=$outer.sha256
        inner_package_bytes=$candidateBytes.Length;inner_package_sha256=(HashBytes $candidateBytes)
        manifest_rows=$manifestRows;dll_sha256=$pe.dll_sha256;dll_bytes=$pe.dll_bytes
        candidate_engine_head=$candidateHead;reviewer_harness_head=$script:head;compiler_pin=$script:compiler;workflow_run_id=[long]$env:GITHUB_RUN_ID
    })
    WriteJson (Join-Path $root 'independent-pe-unwind-audit.json') $pe
    WriteJson (Join-Path $root 'independent-source-callgraph-audit.json') $sourceAudit

    $suiteTotal=RunSuites
    Check 'Independent review pinned Compiler regression suite total is 93/93' ($suiteTotal-eq 93 -and $script:suites.Count-eq 4) "$suiteTotal/93"
    WriteJson (Join-Path $root 'compiler-suite-results.json') $script:suites.ToArray()

    $caseMatrix=BuildE4BMatrix $root $matrix
    Check 'Independent reviewer reconstructed exactly 48 cases from the frozen corpus and matrix' ($caseMatrix.Count-eq 48)
    $script:module=[Runtime.InteropServices.NativeLibrary]::Load([IO.Path]::GetFullPath($dllPath))
    if($script:module-eq [IntPtr]::Zero){throw 'Separate review process could not load downloaded Sharnou.dll.'}
    $addr=[Runtime.InteropServices.NativeLibrary]::GetExport($script:module,'Lexer')
    if($addr-eq [IntPtr]::Zero){throw 'Separate review process could not resolve the sole Lexer export.'}
    $script:delegate=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($addr,(NewDelegate))
    $index=0
    foreach($case in $caseMatrix){$index++;$row=InvokeC $case $index $root;$script:ledger.Add($row)}
    if($index-ne 48 -or $script:ledger.Count-ne 48 -or @($script:ledger|Where-Object{-not $_.passed}).Count-ne 0){throw 'Independent downloaded-DLL replay is not 48/48.'}
    $uniquePointers=@(@($script:ledger|ForEach-Object{$_.input_pointer,$_.output_pointer}|Where-Object{$_-ne 'NULL'})|Sort-Object -Unique)
    $expectedPointers=@($script:ledger|Where-Object{$_.input_pointer-ne 'NULL'}).Count+@($script:ledger|Where-Object{$_.output_pointer-ne 'NULL'}).Count
    if($uniquePointers.Count-ne $expectedPointers){throw 'Independent reviewer reused a non-null input/output pointer allocation.'}
    $laneCounts=[ordered]@{
        B2_CORPUS=@($script:ledger|Where-Object{$_.lane-eq 'B2_CORPUS'}).Count
        B2_SHORT_CAPACITY=@($script:ledger|Where-Object{$_.lane-eq 'B2_SHORT_CAPACITY'}).Count
        EXTENSION=@($script:ledger|Where-Object{$_.lane-eq 'EXTENSION'}).Count
        TRANSPORT=@($script:ledger|Where-Object{$_.lane-eq 'TRANSPORT'}).Count
        HIGH_ADDRESS=@($script:ledger|Where-Object{$_.lane-eq 'HIGH_ADDRESS'}).Count
        MAX_TOKEN_SHORT_CAPACITY=@($script:ledger|Where-Object{$_.lane-eq 'MAX_TOKEN_SHORT_CAPACITY'}).Count
    }
    if($laneCounts.B2_CORPUS-ne 22 -or $laneCounts.B2_SHORT_CAPACITY-ne 10 -or $laneCounts.EXTENSION-ne 8 -or
       $laneCounts.TRANSPORT-ne 5 -or $laneCounts.HIGH_ADDRESS-ne 2 -or $laneCounts.MAX_TOKEN_SHORT_CAPACITY-ne 1){
        throw "Independent review lane-count mismatch: $($laneCounts|ConvertTo-Json -Compress)"
    }
    WriteJson (Join-Path $root 'independent-expected-cases.json') @($caseMatrix|ForEach-Object{[pscustomobject]@{
        lane=$_.lane;case_id=$_.case_id;mode=$_.mode;source_path=$_.source_path;source_length=$_.source_length
        source_sha256=$_.source_sha256;capacity=$_.capacity;expected_return=$_.expected_return
        expected_written_length=$_.expected_written_length;expected_class=$_.expected_class
        expected_token_count=$_.expected_token_count;expected_token_sha256=$_.expected_token_sha256
        expected_header=$_.expected_header;null_input=$_.null_input;null_output=$_.null_output
    }})
    WriteJson (Join-Path $root 'independent-replay-ledger.json') $script:ledger.ToArray()
    WriteJson (Join-Path $root 'independent-progress.json') $script:progress.ToArray()

    $report=[ordered]@{
        schema='sharnou-rea61b2-e4b-independent-report/1'
        disposition='ACCEPT_E4_B_INDEPENDENT_REPLAY'
        engine_head=$candidateHead;reviewer_harness_head=$script:head;accepted_e3_base=$script:base;compiler_head=$script:compiler
        workflow_run_id=[long]$env:GITHUB_RUN_ID;workflow_run_attempt=[int]$env:GITHUB_RUN_ATTEMPT
        primary_artifact_id=$outer.id;primary_artifact_name=$outer.name
        primary_artifact_outer_sha256=$outer.sha256;primary_package_sha256=(HashBytes $candidateBytes)
        dll_sha256=$pe.dll_sha256;dll_bytes=$pe.dll_bytes;export='Lexer'
        native_calls_required=48;native_calls_completed=48;native_calls_passed=48;native_calls_failed=0
        compiler_regressions='93/93';lane_counts=$laneCounts;unique_nonnull_pointers=$uniquePointers.Count
        product_import_count=0;runtime_independence='PASS';pe_unwind_audit='PASS';tls_directory_zero=$true;all_zero_idata=$true;inert_entrypoint=$true
        check_count=$script:checks.Count;passed_checks=@($script:checks|Where-Object{$_.passed}).Count;failed_checks=0
        discrepancy_count=0;b2_aggregate_accepted=$false;b3_authorized=$false
        external_toolchain_used=$false;runtime_downloads_or_installs=0
    }
    WriteJson (Join-Path $root 'IndependentReviewReport.json') $report
    $package=CreateClosedZip $root (Join-Path $EvidenceRoot 'E4B-Independent-Review.zip') 'e4b-review-manifest.tsv'
    $summary=[ordered]@{
        disposition=$report.disposition;engine_head=$candidateHead;reviewer_harness_head=$script:head;workflow_run_id=[long]$env:GITHUB_RUN_ID
        primary_artifact_id=$outer.id;dll_sha256=$pe.dll_sha256
        review_package_bytes=$package.bytes;review_package_sha256=$package.sha256
        review_manifest_rows=$package.manifest_rows
    }
    WriteJson (Join-Path $EvidenceRoot 'E4B-Execution-Summary.json') $summary
    Write-Host "E4-B independent review PASS: 48/48; Compiler 93/93; review SHA $($package.sha256)"
}

function ReadGitBlobBytes([string]$Commit,[string]$Path){
    $spec=$Commit + ':' + $Path
    $blob=(& git -C $EngineRoot rev-parse $spec).Trim()
    if($LASTEXITCODE-ne 0 -or $blob-notmatch '^[0-9a-f]{40}$'){throw "Unable to resolve Git blob $spec"}
    $psi=[Diagnostics.ProcessStartInfo]::new()
    $psi.FileName=(Get-Command git -ErrorAction Stop).Source
    $psi.UseShellExecute=$false;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true;$psi.CreateNoWindow=$true
    foreach($arg in @('-C',$EngineRoot,'cat-file','blob',$blob)){[void]$psi.ArgumentList.Add($arg)}
    $process=[Diagnostics.Process]::new();$process.StartInfo=$psi
    if(-not $process.Start()){throw 'Git cat-file process failed to start.'}
    $memory=[IO.MemoryStream]::new()
    try{
        $process.StandardOutput.BaseStream.CopyTo($memory);$stderr=$process.StandardError.ReadToEnd();$process.WaitForExit()
        if($process.ExitCode-ne 0){throw "git cat-file failed for $Path : $stderr"}
        return ,($memory.ToArray())
    }finally{$memory.Dispose();$process.Dispose()}
}
function VerifyE4BFrozenInputs{
    if($env:RUNNER_OS-ne 'Windows' -or $env:RUNNER_ARCH-ne 'X64' -or -not [Environment]::Is64BitProcess -or [Environment]::OSVersion.Version.Build-ne 20348){
        throw 'E4-B requires Windows Server 2022 AMD64.'
    }
    $actual=(git -C $EngineRoot rev-parse HEAD).Trim()
    if($LASTEXITCODE-ne 0 -or $actual-ne $script:head){throw 'E4-B checkout does not match exact GITHUB_SHA.'}
    & git -C $EngineRoot merge-base --is-ancestor $script:base $actual
    if($LASTEXITCODE-ne 0){throw 'E4-B source is not a descendant of accepted E3 Aggregate.'}
    $pins=[ordered]@{
        'docs/Implementation/REA6.1B.2-Byte-Lexer-Specification.md'='9dda2201278926827ca2eb70adc452b47baa0b13'
        'tests/rea6-1b2/REA6.1B.2-Lexer-Contract.json'='f337576204d06726cddb3a6cef5f7a3b48c770b2'
        'tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json'='02a0ee8daa291e560890ebfb3e25865205bb5bec'
        'tests/rea6-1b2/REA6.1B.2-Response-Envelope-v1.json'='757bcec391ad4409bad00b2b11bb3bd1aec3bc92'
        'docs/Implementation/REA6.1-HLSL-Subset-Specification.md'='fee60c7f72d451c6480a6faa586cd744534c8882'
        'tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Lexer-Response-Probe.sharnou'='e378cfb55afb80235c96c005eb5993a8992a658c'
        'tests/rea4/engine_shader.hlsl'='33bd48b65d01a6c2755c857b1afd29d98df137de'
        'tests/rea4/macro_probe.hlsl'='778cbdb5e91ea18b4f92c50c772e7059941b3508'
    }
    foreach($p in $pins.Keys){
        $blob=(git -C $EngineRoot rev-parse ("HEAD:"+$p)).Trim()
        if($LASTEXITCODE-ne 0 -or $blob-ne $pins[$p]){throw "E4-B frozen input identity mismatch: $p"}
    }
    if((git -C $CompilerRoot rev-parse HEAD).Trim()-ne $script:compiler){throw 'E4-B pinned Compiler commit mismatch.'}
    $compilerPins=[ordered]@{
        'Stage0/SharnouCompiler.ps1'='23d0dd2a99093f25abae5cc4bf1829f7f0e6a469'
        'Tools/SharnouPEVerify.ps1'='42e547b1059e53e4b0ea0887bba7bfe9cddbbbec'
        'Tests/Test-PeDllExports.ps1'='a70e34cba094497484c706a4df9dd3f3e9baa7ff'
        'Tests/Test-PeDllHostInvocation.ps1'='edf838ad48246b7468e1469bea575866e8c56198'
        'Tests/Test-StringPointerLengthAbi.ps1'='2493ace307478e5bdbef105caf002d1b021253ae'
        'Test.ps1'='699eb04aefdf1149aa5807107ce351f8c2aae676'
    }
    foreach($p in $compilerPins.Keys){
        $blob=(git -C $CompilerRoot rev-parse ("HEAD:"+$p)).Trim()
        if($LASTEXITCODE-ne 0 -or $blob-ne $compilerPins[$p]){throw "E4-B compiler file pin mismatch: $p"}
    }
    return [pscustomobject]@{engine_head=$actual;accepted_e3_base=$script:base;compiler_head=$script:compiler;engine_input_count=$pins.Count;compiler_input_count=$compilerPins.Count}
}
function AuditE4BSource([byte[]]$SourceBytes){
    $text=[Text.Encoding]::UTF8.GetString($SourceBytes)
    $canonical=$text.Replace('export fn Lexer(string input_source, string output_response)','export fn SharnouRea61B2LexerResponseV1(string input_source, string output_response)').Replace([string][char]13+[string][char]10,[string][char]10)
    $canonicalHash=HashBytes ([Text.UTF8Encoding]::new($false).GetBytes($canonical))
    if($canonicalHash-ne '7af321afac465b0813e9e51da450effc219209fa953afc2c13d18038cf622dbc'){throw 'Downloaded candidate source differs from accepted E3.5 seed except the public export rename.'}
    if(([regex]::Matches($text,'(?m)^\s*export\s+fn\s+')).Count-ne 1 -or -not $text.Contains('export fn Lexer(string input_source, string output_response)')){throw 'Downloaded product source has no exact one-export Lexer signature.'}
    if(([regex]::Matches($text,'sh_string_is_null\(')).Count-ne 2){throw 'Source does not contain both counted String null checks.'}
    $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($x in [regex]::Matches($text,'(?m)^\s*(?:export\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(')){[void]$names.Add($x.Groups[1].Value)}
    $allowed=@('if','while','sh_span_read_u8_at','sh_span_write_u8','sh_string_is_null','sh_string_length')
    $calls=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($x in [regex]::Matches($text,'\b([A-Za-z_][A-Za-z0-9_]*)\s*\(')){[void]$calls.Add($x.Groups[1].Value)}
    $external=@($calls|Where-Object{(-not $names.Contains($_)) -and ($allowed -cnotcontains $_)})
    if($external.Count-ne 0){throw "Downloaded source has unresolved external calls: $($external -join ',')"}
    if($text-match '(?i)\b(LoadLibraryW|GetProcAddress|LdrLoadDll|syscall|sysenter|CreateFile|CreateProcess|VirtualAlloc|kernel32\.dll|ntdll\.dll|D3DCompiler_47)\b'){throw 'Downloaded product source references an external OS/module service.'}
    if($text-match 'sh_span_write_u8\s*\(\s*input_source'){throw 'Downloaded product source writes to source span.'}
    return [pscustomobject]@{source_sha256=(HashBytes $SourceBytes);canonical_seed_sha256=$canonicalHash;export_count=1;export='Lexer';exact_signature=$true;unresolved_calls=@();caller_source_write_absent=$true;dynamic_loading_absent=$true;direct_syscalls_absent=$true}
}


try{
    RunE4B
}catch{
    $failure=[ordered]@{
        schema='sharnou-rea61b2-e4b-failure/1';disposition='REVISE_OR_DEFER';phase='E4-B'
        error=[string]$_.Exception.Message;exception_type=$_.Exception.GetType().FullName
        script_line=[int]$_.InvocationInfo.ScriptLineNumber;position_message=[string]$_.InvocationInfo.PositionMessage
        script_stack_trace=[string]$_.ScriptStackTrace;reviewer_harness_head=$script:head
        native_calls=$script:ledger.Count;checks=$script:checks.ToArray()
    }
    try{WriteJson (Join-Path $EvidenceRoot 'E4B-Failure.json') $failure}catch{}
    Write-Error ("E4-B independent review failed: "+$_.Exception.Message)
    exit 1
}finally{
    if($script:module-ne [IntPtr]::Zero){try{[Runtime.InteropServices.NativeLibrary]::Free($script:module)}catch{}}
    foreach($a in $script:allocations){try{[Runtime.InteropServices.Marshal]::FreeHGlobal($a.base)}catch{}}
}
){throw 'Primary report does not contain a full immutable Engine source SHA.'}
    & git -C $EngineRoot merge-base --is-ancestor $script:base $candidateHead
    if($LASTEXITCODE-ne 0){throw 'Primary candidate source is not a descendant of accepted E3 Aggregate.'}
    & git -C $EngineRoot merge-base --is-ancestor $candidateHead $script:head
    if($LASTEXITCODE-ne 0){throw 'Independent reviewer checkout does not contain the accepted candidate commit as an ancestor.'}
    Check 'Downloaded candidate has exact source SHA; reviewer harness is a descendant checkout' $true ($candidateHead + ' / ' + $script:head)
    if($primary.source_audit.source_sha256-ne (HashBytes $candidateMap['source/Sharnou-E4A-Lexer.sharnou'])){
        throw 'Primary report source SHA does not match the downloaded Sharnou source.'
    }
    $dllPath=Join-Path $EvidenceRoot 'Sharnou.dll'
    WriteBytes $dllPath ([byte[]]$candidateMap['Sharnou.dll'])
    $pe=AuditPe ([byte[]]$candidateMap['Sharnou.dll'])
    if($pe.dll_sha256-ne '00d27b7e3f1719bafff28c3b8c8a1598595aa0aa90f4b53d5216704448598d7f'){
        throw 'Downloaded product DLL SHA-256 differs from the E4-A ACCEPTed candidate identity.'
    }
    $sourceAudit=AuditE4BSource ([byte[]]$candidateMap['source/Sharnou-E4A-Lexer.sharnou'])
    $savedSourceAudit=ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($candidateMap['source-audit.json']))
    if($savedSourceAudit.source_sha256-ne $sourceAudit.source_sha256 -or
       $savedSourceAudit.canonical_seed_sha256-ne $sourceAudit.canonical_seed_sha256 -or
       $sourceAudit.canonical_seed_sha256-ne '7af321afac465b0813e9e51da450effc219209fa953afc2c13d18038cf622dbc'){
        throw 'Independent downloaded source/canonical-seed audit does not reconcile with primary source provenance.'
    }
    Check 'Downloaded source independently canonicalizes to the immutable E3.5 scanner seed' $true $sourceAudit.canonical_seed_sha256

    $matrixPath='tests/rea6-1b2/e4/REA6.1B.2-E4-Qualification-Matrix.json'
    [byte[]]$candidateMatrixBytes=[byte[]]$candidateMap['E4-Qualification-Matrix.json']
    [byte[]]$gitMatrixBytes=ReadGitBlobBytes $candidateHead $matrixPath
    if((HashBytes $gitMatrixBytes)-ne (HashBytes $candidateMatrixBytes)){
        throw 'Downloaded E4-A matrix bytes do not match the matrix blob at the exact candidate Engine SHA.'
    }
    $matrix=[Text.Encoding]::UTF8.GetString($candidateMatrixBytes)|ConvertFrom-Json
    $matrixBlob=(& git -C $EngineRoot rev-parse ($candidateHead + ':' + $matrixPath)).Trim()
    if($matrix.authority.e4_authorized-ne $true -or $matrix.base.engine_commit-ne $script:base -or
       $matrix.schema-ne 'sharnou-rea61b2-e4-qualification-matrix/1' -or
       $matrix.planned_native_observations.primary_calls-ne 48 -or
       $matrix.planned_native_observations.independent_downloaded_dll_replays-ne 48){
        throw 'Candidate E4 matrix authority/base/schema/48+48 arithmetic is inconsistent.'
    }
    Check 'Exact candidate-commit E4 matrix matches the matrix packaged by E4-A' $true $matrixBlob

    $root=Join-Path $EvidenceRoot 'independent-review'
    if(Test-Path $root){Remove-Item $root -Recurse -Force}
    New-Item -ItemType Directory -Path $root -Force|Out-Null
    foreach($dir in @('responses','memory','inputs','compiler-logs')){New-Item -ItemType Directory -Path (Join-Path $root $dir) -Force|Out-Null}
    WriteBytes (Join-Path $root 'primary-candidate.zip') $candidateBytes
    WriteJson (Join-Path $root 'frozen-input-identities.json') $identity
    WriteJson (Join-Path $root 'downloaded-primary-provenance.json') ([ordered]@{
        artifact_id=$outer.id;artifact_name=$outer.name;outer_bytes=$outer.bytes;outer_sha256=$outer.sha256
        inner_package_bytes=$candidateBytes.Length;inner_package_sha256=(HashBytes $candidateBytes)
        manifest_rows=$manifestRows;dll_sha256=$pe.dll_sha256;dll_bytes=$pe.dll_bytes
        candidate_engine_head=$candidateHead;reviewer_harness_head=$script:head;compiler_pin=$script:compiler;workflow_run_id=[long]$env:GITHUB_RUN_ID
    })
    WriteJson (Join-Path $root 'independent-pe-unwind-audit.json') $pe
    WriteJson (Join-Path $root 'independent-source-callgraph-audit.json') $sourceAudit

    $suiteTotal=RunSuites
    Check 'Independent review pinned Compiler regression suite total is 93/93' ($suiteTotal-eq 93 -and $script:suites.Count-eq 4) "$suiteTotal/93"
    WriteJson (Join-Path $root 'compiler-suite-results.json') $script:suites.ToArray()

    $caseMatrix=BuildE4BMatrix $root $matrix
    Check 'Independent reviewer reconstructed exactly 48 cases from the frozen corpus and matrix' ($caseMatrix.Count-eq 48)
    $script:module=[Runtime.InteropServices.NativeLibrary]::Load([IO.Path]::GetFullPath($dllPath))
    if($script:module-eq [IntPtr]::Zero){throw 'Separate review process could not load downloaded Sharnou.dll.'}
    $addr=[Runtime.InteropServices.NativeLibrary]::GetExport($script:module,'Lexer')
    if($addr-eq [IntPtr]::Zero){throw 'Separate review process could not resolve the sole Lexer export.'}
    $script:delegate=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($addr,(NewDelegate))
    $index=0
    foreach($case in $caseMatrix){$index++;$row=InvokeC $case $index $root;$script:ledger.Add($row)}
    if($index-ne 48 -or $script:ledger.Count-ne 48 -or @($script:ledger|Where-Object{-not $_.passed}).Count-ne 0){throw 'Independent downloaded-DLL replay is not 48/48.'}
    $uniquePointers=@(@($script:ledger|ForEach-Object{$_.input_pointer,$_.output_pointer}|Where-Object{$_-ne 'NULL'})|Sort-Object -Unique)
    $expectedPointers=@($script:ledger|Where-Object{$_.input_pointer-ne 'NULL'}).Count+@($script:ledger|Where-Object{$_.output_pointer-ne 'NULL'}).Count
    if($uniquePointers.Count-ne $expectedPointers){throw 'Independent reviewer reused a non-null input/output pointer allocation.'}
    $laneCounts=[ordered]@{
        B2_CORPUS=@($script:ledger|Where-Object{$_.lane-eq 'B2_CORPUS'}).Count
        B2_SHORT_CAPACITY=@($script:ledger|Where-Object{$_.lane-eq 'B2_SHORT_CAPACITY'}).Count
        EXTENSION=@($script:ledger|Where-Object{$_.lane-eq 'EXTENSION'}).Count
        TRANSPORT=@($script:ledger|Where-Object{$_.lane-eq 'TRANSPORT'}).Count
        HIGH_ADDRESS=@($script:ledger|Where-Object{$_.lane-eq 'HIGH_ADDRESS'}).Count
        MAX_TOKEN_SHORT_CAPACITY=@($script:ledger|Where-Object{$_.lane-eq 'MAX_TOKEN_SHORT_CAPACITY'}).Count
    }
    if($laneCounts.B2_CORPUS-ne 22 -or $laneCounts.B2_SHORT_CAPACITY-ne 10 -or $laneCounts.EXTENSION-ne 8 -or
       $laneCounts.TRANSPORT-ne 5 -or $laneCounts.HIGH_ADDRESS-ne 2 -or $laneCounts.MAX_TOKEN_SHORT_CAPACITY-ne 1){
        throw "Independent review lane-count mismatch: $($laneCounts|ConvertTo-Json -Compress)"
    }
    WriteJson (Join-Path $root 'independent-expected-cases.json') @($caseMatrix|ForEach-Object{[pscustomobject]@{
        lane=$_.lane;case_id=$_.case_id;mode=$_.mode;source_path=$_.source_path;source_length=$_.source_length
        source_sha256=$_.source_sha256;capacity=$_.capacity;expected_return=$_.expected_return
        expected_written_length=$_.expected_written_length;expected_class=$_.expected_class
        expected_token_count=$_.expected_token_count;expected_token_sha256=$_.expected_token_sha256
        expected_header=$_.expected_header;null_input=$_.null_input;null_output=$_.null_output
    }})
    WriteJson (Join-Path $root 'independent-replay-ledger.json') $script:ledger.ToArray()
    WriteJson (Join-Path $root 'independent-progress.json') $script:progress.ToArray()

    $report=[ordered]@{
        schema='sharnou-rea61b2-e4b-independent-report/1'
        disposition='ACCEPT_E4_B_INDEPENDENT_REPLAY'
        engine_head=$candidateHead;reviewer_harness_head=$script:head;accepted_e3_base=$script:base;compiler_head=$script:compiler
        workflow_run_id=[long]$env:GITHUB_RUN_ID;workflow_run_attempt=[int]$env:GITHUB_RUN_ATTEMPT
        primary_artifact_id=$outer.id;primary_artifact_name=$outer.name
        primary_artifact_outer_sha256=$outer.sha256;primary_package_sha256=(HashBytes $candidateBytes)
        dll_sha256=$pe.dll_sha256;dll_bytes=$pe.dll_bytes;export='Lexer'
        native_calls_required=48;native_calls_completed=48;native_calls_passed=48;native_calls_failed=0
        compiler_regressions='93/93';lane_counts=$laneCounts;unique_nonnull_pointers=$uniquePointers.Count
        product_import_count=0;runtime_independence='PASS';pe_unwind_audit='PASS';tls_directory_zero=$true;all_zero_idata=$true;inert_entrypoint=$true
        check_count=$script:checks.Count;passed_checks=@($script:checks|Where-Object{$_.passed}).Count;failed_checks=0
        discrepancy_count=0;b2_aggregate_accepted=$false;b3_authorized=$false
        external_toolchain_used=$false;runtime_downloads_or_installs=0
    }
    WriteJson (Join-Path $root 'IndependentReviewReport.json') $report
    $package=CreateClosedZip $root (Join-Path $EvidenceRoot 'E4B-Independent-Review.zip') 'e4b-review-manifest.tsv'
    $summary=[ordered]@{
        disposition=$report.disposition;engine_head=$candidateHead;reviewer_harness_head=$script:head;workflow_run_id=[long]$env:GITHUB_RUN_ID
        primary_artifact_id=$outer.id;dll_sha256=$pe.dll_sha256
        review_package_bytes=$package.bytes;review_package_sha256=$package.sha256
        review_manifest_rows=$package.manifest_rows
    }
    WriteJson (Join-Path $EvidenceRoot 'E4B-Execution-Summary.json') $summary
    Write-Host "E4-B independent review PASS: 48/48; Compiler 93/93; review SHA $($package.sha256)"
}

function ReadGitBlobBytes([string]$Commit,[string]$Path){
    $spec=$Commit + ':' + $Path
    $blob=(& git -C $EngineRoot rev-parse $spec).Trim()
    if($LASTEXITCODE-ne 0 -or $blob-notmatch '^[0-9a-f]{40}$'){throw "Unable to resolve Git blob $spec"}
    $psi=[Diagnostics.ProcessStartInfo]::new()
    $psi.FileName=(Get-Command git -ErrorAction Stop).Source
    $psi.UseShellExecute=$false;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true;$psi.CreateNoWindow=$true
    foreach($arg in @('-C',$EngineRoot,'cat-file','blob',$blob)){[void]$psi.ArgumentList.Add($arg)}
    $process=[Diagnostics.Process]::new();$process.StartInfo=$psi
    if(-not $process.Start()){throw 'Git cat-file process failed to start.'}
    $memory=[IO.MemoryStream]::new()
    try{
        $process.StandardOutput.BaseStream.CopyTo($memory);$stderr=$process.StandardError.ReadToEnd();$process.WaitForExit()
        if($process.ExitCode-ne 0){throw "git cat-file failed for $Path : $stderr"}
        return ,($memory.ToArray())
    }finally{$memory.Dispose();$process.Dispose()}
}
function VerifyE4BFrozenInputs{
    if($env:RUNNER_OS-ne 'Windows' -or $env:RUNNER_ARCH-ne 'X64' -or -not [Environment]::Is64BitProcess -or [Environment]::OSVersion.Version.Build-ne 20348){
        throw 'E4-B requires Windows Server 2022 AMD64.'
    }
    $actual=(git -C $EngineRoot rev-parse HEAD).Trim()
    if($LASTEXITCODE-ne 0 -or $actual-ne $script:head){throw 'E4-B checkout does not match exact GITHUB_SHA.'}
    & git -C $EngineRoot merge-base --is-ancestor $script:base $actual
    if($LASTEXITCODE-ne 0){throw 'E4-B source is not a descendant of accepted E3 Aggregate.'}
    $pins=[ordered]@{
        'docs/Implementation/REA6.1B.2-Byte-Lexer-Specification.md'='9dda2201278926827ca2eb70adc452b47baa0b13'
        'tests/rea6-1b2/REA6.1B.2-Lexer-Contract.json'='f337576204d06726cddb3a6cef5f7a3b48c770b2'
        'tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json'='02a0ee8daa291e560890ebfb3e25865205bb5bec'
        'tests/rea6-1b2/REA6.1B.2-Response-Envelope-v1.json'='757bcec391ad4409bad00b2b11bb3bd1aec3bc92'
        'docs/Implementation/REA6.1-HLSL-Subset-Specification.md'='fee60c7f72d451c6480a6faa586cd744534c8882'
        'tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Lexer-Response-Probe.sharnou'='e378cfb55afb80235c96c005eb5993a8992a658c'
        'tests/rea4/engine_shader.hlsl'='33bd48b65d01a6c2755c857b1afd29d98df137de'
        'tests/rea4/macro_probe.hlsl'='778cbdb5e91ea18b4f92c50c772e7059941b3508'
    }
    foreach($p in $pins.Keys){
        $blob=(git -C $EngineRoot rev-parse ("HEAD:"+$p)).Trim()
        if($LASTEXITCODE-ne 0 -or $blob-ne $pins[$p]){throw "E4-B frozen input identity mismatch: $p"}
    }
    if((git -C $CompilerRoot rev-parse HEAD).Trim()-ne $script:compiler){throw 'E4-B pinned Compiler commit mismatch.'}
    $compilerPins=[ordered]@{
        'Stage0/SharnouCompiler.ps1'='23d0dd2a99093f25abae5cc4bf1829f7f0e6a469'
        'Tools/SharnouPEVerify.ps1'='42e547b1059e53e4b0ea0887bba7bfe9cddbbbec'
        'Tests/Test-PeDllExports.ps1'='a70e34cba094497484c706a4df9dd3f3e9baa7ff'
        'Tests/Test-PeDllHostInvocation.ps1'='edf838ad48246b7468e1469bea575866e8c56198'
        'Tests/Test-StringPointerLengthAbi.ps1'='2493ace307478e5bdbef105caf002d1b021253ae'
        'Test.ps1'='699eb04aefdf1149aa5807107ce351f8c2aae676'
    }
    foreach($p in $compilerPins.Keys){
        $blob=(git -C $CompilerRoot rev-parse ("HEAD:"+$p)).Trim()
        if($LASTEXITCODE-ne 0 -or $blob-ne $compilerPins[$p]){throw "E4-B compiler file pin mismatch: $p"}
    }
    return [pscustomobject]@{engine_head=$actual;accepted_e3_base=$script:base;compiler_head=$script:compiler;engine_input_count=$pins.Count;compiler_input_count=$compilerPins.Count}
}
function AuditE4BSource([byte[]]$SourceBytes){
    $text=[Text.Encoding]::UTF8.GetString($SourceBytes)
    $canonical=$text.Replace('export fn Lexer(string input_source, string output_response)','export fn SharnouRea61B2LexerResponseV1(string input_source, string output_response)').Replace([string][char]13+[string][char]10,[string][char]10)
    $canonicalHash=HashBytes ([Text.UTF8Encoding]::new($false).GetBytes($canonical))
    if($canonicalHash-ne '7af321afac465b0813e9e51da450effc219209fa953afc2c13d18038cf622dbc'){throw 'Downloaded candidate source differs from accepted E3.5 seed except the public export rename.'}
    if(([regex]::Matches($text,'(?m)^\s*export\s+fn\s+')).Count-ne 1 -or -not $text.Contains('export fn Lexer(string input_source, string output_response)')){throw 'Downloaded product source has no exact one-export Lexer signature.'}
    if(([regex]::Matches($text,'sh_string_is_null\(')).Count-ne 2){throw 'Source does not contain both counted String null checks.'}
    $names=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($x in [regex]::Matches($text,'(?m)^\s*(?:export\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(')){[void]$names.Add($x.Groups[1].Value)}
    $allowed=@('if','while','sh_span_read_u8_at','sh_span_write_u8','sh_string_is_null','sh_string_length')
    $calls=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($x in [regex]::Matches($text,'\b([A-Za-z_][A-Za-z0-9_]*)\s*\(')){[void]$calls.Add($x.Groups[1].Value)}
    $external=@($calls|Where-Object{(-not $names.Contains($_)) -and ($allowed -cnotcontains $_)})
    if($external.Count-ne 0){throw "Downloaded source has unresolved external calls: $($external -join ',')"}
    if($text-match '(?i)\b(LoadLibraryW|GetProcAddress|LdrLoadDll|syscall|sysenter|CreateFile|CreateProcess|VirtualAlloc|kernel32\.dll|ntdll\.dll|D3DCompiler_47)\b'){throw 'Downloaded product source references an external OS/module service.'}
    if($text-match 'sh_span_write_u8\s*\(\s*input_source'){throw 'Downloaded product source writes to source span.'}
    return [pscustomobject]@{source_sha256=(HashBytes $SourceBytes);canonical_seed_sha256=$canonicalHash;export_count=1;export='Lexer';exact_signature=$true;unresolved_calls=@();caller_source_write_absent=$true;dynamic_loading_absent=$true;direct_syscalls_absent=$true}
}


try{
    RunE4B
}catch{
    $failure=[ordered]@{
        schema='sharnou-rea61b2-e4b-failure/1';disposition='REVISE_OR_DEFER';phase='E4-B'
        error=[string]$_.Exception.Message;exception_type=$_.Exception.GetType().FullName
        script_line=[int]$_.InvocationInfo.ScriptLineNumber;position_message=[string]$_.InvocationInfo.PositionMessage
        script_stack_trace=[string]$_.ScriptStackTrace;reviewer_harness_head=$script:head
        native_calls=$script:ledger.Count;checks=$script:checks.ToArray()
    }
    try{WriteJson (Join-Path $EvidenceRoot 'E4B-Failure.json') $failure}catch{}
    Write-Error ("E4-B independent review failed: "+$_.Exception.Message)
    exit 1
}finally{
    if($script:module-ne [IntPtr]::Zero){try{[Runtime.InteropServices.NativeLibrary]::Free($script:module)}catch{}}
    foreach($a in $script:allocations){try{[Runtime.InteropServices.Marshal]::FreeHGlobal($a.base)}catch{}}
}
