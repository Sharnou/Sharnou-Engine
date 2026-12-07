[CmdletBinding()]
param([int]$ProcessId=0,[string]$EnginePath='',[string]$EvidenceRoot='',[switch]$SelfTest)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

function Fail-Dg([string]$Code,[string]$Message){throw "DG01:${Code}:$Message"}
function Check-Range([byte[]]$B,[UInt64]$O,[UInt64]$N,[string]$C){
  $t=[UInt64]$B.LongLength
  if($O -gt $t -or $N -gt ($t-$O)){Fail-Dg 'BOUNDS' "$C offset=$O length=$N file=$t"}
}
function Read16([byte[]]$B,[UInt64]$O){Check-Range $B $O 2 'u16';[BitConverter]::ToUInt16($B,[int]$O)}
function Read32([byte[]]$B,[UInt64]$O){Check-Range $B $O 4 'u32';[BitConverter]::ToUInt32($B,[int]$O)}
function Read64([byte[]]$B,[UInt64]$O){Check-Range $B $O 8 'u64';[BitConverter]::ToUInt64($B,[int]$O)}
function Map-Rva([byte[]]$B,[UInt64]$R,[UInt64]$N,[object[]]$S,[UInt64]$H,[string]$C){
  if($R -lt $H){
    if($N -gt ($H-$R)){Fail-Dg 'RVA_HEADER_BOUNDARY' "$C crosses SizeOfHeaders"}
    Check-Range $B $R $N $C
    return $R
  }
  $hits=@()
  foreach($section in $S){
    $v=[UInt64]$section.va;$z=[UInt64]$section.raw
    if($R -ge $v -and ($R-$v) -le $z -and $N -le ($z-($R-$v))){$hits+=,$section}
  }
  if($hits.Count -ne 1){Fail-Dg 'RVA_MAP' "$C matches=$($hits.Count) RVA=$R"}
  $o=[UInt64]$hits[0].ptr+($R-[UInt64]$hits[0].va)
  Check-Range $B $o $N $C
  return $o
}
function Find-ExportRvaSection([UInt64]$R,[object[]]$S,[UInt64]$ImageSize,[string]$C){
  if($R -eq 0 -or $R -ge $ImageSize){Fail-Dg 'EXPORT_RVA_IMAGE_RANGE' "$C RVA=$R imageSize=$ImageSize"}
  $hits=@()
  foreach($s in $S){
    $v=[UInt64]$s.va
    $span=[Math]::Max([UInt64]$s.virtualSize,[UInt64]$s.raw)
    if($span -gt 0 -and $R -ge $v -and ($R-$v) -lt $span){$hits+=,$s}
  }
  if($hits.Count -ne 1){Fail-Dg 'EXPORT_RVA_SECTION' "$C matches=$($hits.Count) RVA=$R"}
  return [string]$hits[0].name
}
function Read-RvaString([byte[]]$B,[UInt64]$R,[object[]]$S,[UInt64]$H,[string]$C,[UInt64]$Max=4096){
  $o=Map-Rva $B $R 1 $S $H $C;$limit=[UInt64]$B.LongLength
  foreach($s in $S){$v=[UInt64]$s.va;$z=[UInt64]$s.raw;if($R -ge $v -and $R -lt ($v+$z)){$limit=[UInt64]$s.ptr+$z;break}}
  $limit=[Math]::Min($limit,($o+$Max));$sb=[Text.StringBuilder]::new()
  for($i=$o;$i -lt $limit;$i++){$byteValue=$B[[int]$i];if($byteValue -eq 0){return $sb.ToString()};if($byteValue -gt 127){Fail-Dg 'NON_ASCII' $C};[void]$sb.Append([char]$byteValue)}
  Fail-Dg 'STRING_UNTERMINATED' $C
}
function Read-Thunks([byte[]]$B,[UInt64]$R,[object[]]$S,[UInt64]$H,[string]$C){
  $out=[Collections.ArrayList]::new();$flag=[UInt64]::Parse('8000000000000000',[Globalization.NumberStyles]::HexNumber);$done=$false
  for($i=0;$i -lt 65536;$i++){$o=Map-Rva $B ($R+([UInt64]$i*8)) 8 $S $H "$C thunk";$v=Read64 $B $o;if($v -eq 0){$done=$true;break}
    if(($v -band $flag)-ne 0){[void]$out.Add(@{kind='ordinal';ordinal=[int]($v-band 0xffff)})}
    else{if($v -gt [UInt32]::MaxValue){Fail-Dg 'THUNK_RVA' $C};$io=Map-Rva $B $v 3 $S $H 'import-by-name';$hint=Read16 $B $io;$name=Read-RvaString $B ($v+2) $S $H 'import symbol';[void]$out.Add(@{kind='name';name=$name;hint=[int]$hint})}
  }
  if(-not $done){Fail-Dg 'THUNK_TERMINATOR' $C};return ,$out.ToArray()
}
function Read-ResourceInventory([byte[]]$B,[UInt64]$R,[UInt64]$Size,[object[]]$S,[UInt64]$H){
  if($R -eq 0 -and $Size -eq 0){return @{directoryCount=0;dataEntryCount=0;entries=@()}}
  if($R -eq 0 -or $Size -lt 16){Fail-Dg 'RESOURCE_DIRECTORY' 'resource directory is missing or shorter than IMAGE_RESOURCE_DIRECTORY'}
  $resourceMap={
    param([byte[]]$Bytes,[UInt64]$RootRva,[UInt64]$DirectorySize,[object[]]$Sections,[UInt64]$Headers,[UInt64]$Relative,[UInt64]$Length,[string]$Label)
    if($Relative -gt $DirectorySize -or $Length -gt ($DirectorySize-$Relative)){Fail-Dg 'RESOURCE_RELATIVE_RANGE' "$Label relative=$Relative length=$Length size=$DirectorySize"}
    if($RootRva -gt ([UInt64]::MaxValue-$Relative)){Fail-Dg 'RESOURCE_RVA_OVERFLOW' $Label}
    return (Map-Rva $Bytes ($RootRva+$Relative) $Length $Sections $Headers $Label)
  }
  $queue=[Collections.Queue]::new()
  $queue.Enqueue([pscustomobject]@{relative=[UInt64]0;depth=0;path=[string[]]@()})
  $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
  $records=[Collections.ArrayList]::new()
  $directoryCount=0
  while($queue.Count -gt 0){
    $item=$queue.Dequeue()
    if($item.depth -gt 8){Fail-Dg 'RESOURCE_DEPTH' "depth=$($item.depth)"}
    $dirKey=[string]$item.relative
    if(-not $seen.Add($dirKey)){Fail-Dg 'RESOURCE_DIRECTORY_CYCLE' $dirKey}
    if($directoryCount -ge 4096){Fail-Dg 'RESOURCE_DIRECTORY_LIMIT' 'more than 4096 resource directories'}
    $directoryCount++
    $dirOffset=&$resourceMap $B $R $Size $S $H $item.relative 16 'resource directory header'
    $named=[UInt64](Read16 $B ($dirOffset+12))
    $ids=[UInt64](Read16 $B ($dirOffset+14))
    $count=$named+$ids
    if($count -gt 4096){Fail-Dg 'RESOURCE_ENTRY_LIMIT' "entries=$count"}
    $entriesRelative=$item.relative+16
    $entriesBytes=$count*8
    $entriesOffset=&$resourceMap $B $R $Size $S $H $entriesRelative $entriesBytes 'resource directory entries'
    for($i=0;$i -lt $count;$i++){
      $e=$entriesOffset+([UInt64]$i*8)
      $nameField=[UInt64](Read32 $B $e)
      $targetField=[UInt64](Read32 $B ($e+4))
      $isNamed=(($nameField -band [UInt64]2147483648) -ne 0)
      if($i -lt $named -and -not $isNamed){Fail-Dg 'RESOURCE_NAME_ORDER' "named entry $i lacks string flag"}
      if($i -ge $named -and $isNamed){Fail-Dg 'RESOURCE_ID_ORDER' "ID entry $i has name string flag"}
      if($isNamed){
        $nameRelative=$nameField -band [UInt64]2147483647
        $nameOffset=&$resourceMap $B $R $Size $S $H $nameRelative 2 'resource name length'
        $chars=[UInt64](Read16 $B $nameOffset)
        if($chars -gt 512){Fail-Dg 'RESOURCE_NAME_LENGTH' "UTF-16 chars=$chars"}
        $nameBytes=$chars*2
        $stringOffset=&$resourceMap $B $R $Size $S $H ($nameRelative+2) $nameBytes 'resource name string'
        $name=[Text.Encoding]::Unicode.GetString($B,[int]$stringOffset,[int]$nameBytes)
        $component='NAME:'+ $name
      }else{
        $resourceId=$nameField -band [UInt64]2147483647
        $component='ID:'+ [string]$resourceId
      }
      $nextPath=@($item.path)+@($component)
      $isDirectory=(($targetField -band [UInt64]2147483648) -ne 0)
      $targetRelative=$targetField -band [UInt64]0x7fffffff
      if($isDirectory){
        if($item.depth -ge 8){Fail-Dg 'RESOURCE_DEPTH' ($nextPath -join '/')}
        $queue.Enqueue([pscustomobject]@{relative=$targetRelative;depth=($item.depth+1);path=[string[]]$nextPath})
      }else{
        $dataOffset=&$resourceMap $B $R $Size $S $H $targetRelative 16 'resource data entry'
        $dataRva=[UInt64](Read32 $B $dataOffset)
        $dataSize=[UInt64](Read32 $B ($dataOffset+4))
        $codePage=[UInt64](Read32 $B ($dataOffset+8))
        $reserved=[UInt64](Read32 $B ($dataOffset+12))
        if($reserved -ne 0){Fail-Dg 'RESOURCE_RESERVED' "reserved=$reserved at $($nextPath -join '/')"}
        if($dataSize -gt 0){[void](Map-Rva $B $dataRva $dataSize $S $H 'resource data bytes')}
        elseif($dataRva -ne 0){[void](Map-Rva $B $dataRva 1 $S $H 'zero-sized resource data RVA')}
        [void]$records.Add([ordered]@{
          path=$nextPath
          pathText=($nextPath -join '/')
          dataEntryRelativeOffset=$targetRelative
          dataRva=$dataRva
          dataSize=$dataSize
          codePage=$codePage
        })
      }
    }
  }
  return @{directoryCount=$directoryCount;dataEntryCount=$records.Count;entries=@($records.ToArray())}
}

function Parse-Pe([byte[]]$B){
  if($B.Length -lt 64 -or $B[0] -ne 0x4d -or $B[1] -ne 0x5a){Fail-Dg 'DOS_SIGNATURE' 'invalid/truncated DOS header'}
  $p=[UInt64](Read32 $B 0x3c);Check-Range $B $p 24 'PE header'
  if($B[[int]$p] -ne 0x50 -or $B[[int]($p+1)] -ne 0x45 -or $B[[int]($p+2)] -ne 0 -or $B[[int]($p+3)] -ne 0){Fail-Dg 'PE_SIGNATURE' 'invalid PE signature'}
  $c=$p+4;$machine=Read16 $B $c;$nsec=Read16 $B ($c+2);$stamp=Read32 $B ($c+4);$os=Read16 $B ($c+16);$chars=Read16 $B ($c+18)
  if($nsec -lt 1 -or $nsec -gt 96){Fail-Dg 'SECTION_COUNT' "$nsec"}
  $o=$c+20;Check-Range $B $o $os 'optional header';if($os -lt 112 -or (Read16 $B $o) -ne 0x20b){Fail-Dg 'PE32_PLUS' 'expected PE32+'}
  $base=Read64 $B ($o+24);$imageSize=[UInt64](Read32 $B ($o+56));$headers=[UInt64](Read32 $B ($o+60));$sectionAlignment=[UInt64](Read32 $B ($o+32));$fileAlignment=[UInt64](Read32 $B ($o+36));$nd=Read32 $B ($o+108)
  if($nd -gt 16 -or $os -lt (112+$nd*8)){Fail-Dg 'DIRECTORY_COUNT' "$nd"}
  if($headers -eq 0 -or $headers -gt [UInt64]$B.LongLength -or $imageSize -lt $headers){Fail-Dg 'HEADER_SIZE' "headers=$headers image=$imageSize"}
  if($sectionAlignment -eq 0 -or $fileAlignment -eq 0){Fail-Dg 'PE_ALIGNMENT' 'zero section/file alignment'}
  $ss=[Collections.ArrayList]::new();$st=$o+$os;Check-Range $B $st ([UInt64]$nsec*40) 'section table'
  if(($st+([UInt64]$nsec*40)) -gt $headers){Fail-Dg 'SECTION_TABLE_HEADERS' 'section table exceeds SizeOfHeaders'}
  for($i=0;$i -lt $nsec;$i++){
    $h=$st+($i*40);$nm=[Text.Encoding]::ASCII.GetString($B,[int]$h,8).Trim([char[]]@(0))
    $virtualSize=[UInt64](Read32 $B ($h+8));$va=[UInt64](Read32 $B ($h+12));$raw=[UInt64](Read32 $B ($h+16));$ptr=[UInt64](Read32 $B ($h+20));$span=[Math]::Max($virtualSize,$raw)
    if($span -gt 0){
      if($va -lt $headers -or $va -gt $imageSize -or $span -gt ($imageSize-$va)){Fail-Dg 'SECTION_VIRTUAL_RANGE' "$nm RVA=$va span=$span image=$imageSize"}
      if(($va % $sectionAlignment) -ne 0){Fail-Dg 'SECTION_VIRTUAL_ALIGNMENT' "$nm RVA=$va alignment=$sectionAlignment"}
    }
    if($raw -gt 0){
      if($ptr -lt $headers){Fail-Dg 'SECTION_RAW_OVERLAPS_HEADERS' "$nm rawPointer=$ptr headers=$headers"}
      if(($ptr % $fileAlignment) -ne 0){Fail-Dg 'SECTION_RAW_ALIGNMENT' "$nm rawPointer=$ptr alignment=$fileAlignment"}
      Check-Range $B $ptr $raw "$nm raw"
    }
    [void]$ss.Add(@{name=$nm;va=$va;raw=$raw;ptr=$ptr;virtualSize=$virtualSize;virtualSpan=$span;flags=('0x{0:X8}' -f (Read32 $B ($h+36)))})
  }
  $byVirtual=@($ss.ToArray()|Sort-Object { [UInt64]$_.va })
  for($i=1;$i -lt $byVirtual.Count;$i++){
    $previous=$byVirtual[$i-1];$current=$byVirtual[$i]
    if(([UInt64]$current.va) -lt ([UInt64]$previous.va+[UInt64]$previous.virtualSpan)){Fail-Dg 'SECTION_VIRTUAL_OVERLAP' "$($previous.name)/$($current.name)"}
  }
  $byRaw=@($ss.ToArray()|Where-Object{[UInt64]$_.raw -gt 0}|Sort-Object { [UInt64]$_.ptr })
  for($i=1;$i -lt $byRaw.Count;$i++){
    $previous=$byRaw[$i-1];$current=$byRaw[$i]
    if(([UInt64]$current.ptr) -lt ([UInt64]$previous.ptr+[UInt64]$previous.raw)){Fail-Dg 'SECTION_RAW_OVERLAP' "$($previous.name)/$($current.name)"}
  }
  $dn=@('EXPORT','IMPORT','RESOURCE','EXCEPTION','SECURITY','BASERELOC','DEBUG','ARCHITECTURE','GLOBALPTR','TLS','LOAD_CONFIG','BOUND_IMPORT','IAT','DELAY_IMPORT','CLR','RESERVED');$dirs=[Collections.ArrayList]::new();$dm=@{}
  for($i=0;$i -lt $nd;$i++){$r=[UInt64](Read32 $B ($o+112+8*$i));$z=[UInt64](Read32 $B ($o+116+8*$i));if(($r -eq 0)-xor($z -eq 0)){Fail-Dg 'DIRECTORY_HALF_SET' $dn[$i]};if($r){if($i -eq 4){Check-Range $B $r $z 'certificate table'}else{[void](Map-Rva $B $r $z $ss.ToArray() $headers ($dn[$i]+' directory'))}};$d=@{name=$dn[$i];address=$r;size=$z};$dm[$dn[$i]]=$d;[void]$dirs.Add($d)}
  $func=[Collections.ArrayList]::new();$named=[Collections.ArrayList]::new();$dll=$null;$ordinalBase=[UInt64]0;$ed=$dm['EXPORT']
  if($ed.address){if($ed.size -lt 40){Fail-Dg 'EXPORT_SIZE' 'short export directory'};$x=Map-Rva $B $ed.address 40 $ss.ToArray() $headers 'export header';$dnr=Read32 $B ($x+12);$ordinalBase=[UInt64](Read32 $B ($x+16));$nf=[UInt64](Read32 $B ($x+20));$nn=[UInt64](Read32 $B ($x+24));$eat=[UInt64](Read32 $B ($x+28));$npt=[UInt64](Read32 $B ($x+32));$not=[UInt64](Read32 $B ($x+36));if($nf -gt 65536 -or $nn -gt 65536){Fail-Dg 'EXPORT_COUNT' 'export count bound'};if($dnr){$dll=Read-RvaString $B $dnr $ss.ToArray() $headers 'export DLL name'}
    $eo=if($nf){Map-Rva $B $eat ($nf*4) $ss.ToArray() $headers 'EAT'}else{0};$no=if($nn){Map-Rva $B $npt ($nn*4) $ss.ToArray() $headers 'export name table'}else{0};$oo=if($nn){Map-Rva $B $not ($nn*2) $ss.ToArray() $headers 'export ordinal table'}else{0};$byIndex=@{};$unique=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    for($i=0;$i -lt $nn;$i++){$nr=Read32 $B ($no+4*$i);$name=Read-RvaString $B $nr $ss.ToArray() $headers "export name $i";if(-not $unique.Add($name)){Fail-Dg 'DUPLICATE_EXPORT_NAME' $name};$idx=Read16 $B ($oo+2*$i);if($idx -ge $nf){Fail-Dg 'NAME_ORDINAL_RANGE' $name};if(-not $byIndex.ContainsKey([int]$idx)){$byIndex[[int]$idx]=[Collections.ArrayList]::new()};[void]$byIndex[[int]$idx].Add($name);[void]$named.Add(@{name=$name;ordinal=($ordinalBase+$idx)})}
    $end=[UInt64]$ed.address+[UInt64]$ed.size;for($i=0;$i -lt $nf;$i++){$r=[UInt64](Read32 $B ($eo+4*$i));$kind='unassigned';$fwd=$null;if($r){if($r -ge $ed.address -and $r -lt $end){$kind='forwarder';$fwd=Read-RvaString $B $r $ss.ToArray() $headers 'export forwarder' ($end-$r)}else{$kind='address';$sectionName=Find-ExportRvaSection $r $ss.ToArray() $imageSize 'export RVA'}};$names=@();if($byIndex.ContainsKey($i)){$names=@($byIndex[$i].ToArray())};[void]$func.Add(@{ordinal=($ordinalBase+$i);rva=$r;kind=$kind;section=$(if($kind -eq 'address'){$sectionName}else{$null});forwarder=$fwd;names=$names})}
  }
  $imports=[Collections.ArrayList]::new();$id=$dm['IMPORT'];if($id.address){$done=$false;$max=[Math]::Min(4096,[int][Math]::Floor($id.size/20));for($i=0;$i -lt $max;$i++){$d=Map-Rva $B ([UInt64]$id.address+20*$i) 20 $ss.ToArray() $headers 'import desc';$oft=[UInt64](Read32 $B $d);$ts=[UInt64](Read32 $B ($d+4));$ch=[UInt64](Read32 $B ($d+8));$nr=[UInt64](Read32 $B ($d+12));$ft=[UInt64](Read32 $B ($d+16));if(($oft -bor $ts -bor $ch -bor $nr -bor $ft)-eq 0){$done=$true;break};if(-not $nr -or -not $ft){Fail-Dg 'IMPORT_FIELDS' 'missing DLL name or IAT'};$name=Read-RvaString $B $nr $ss.ToArray() $headers 'import DLL';$lk=if($oft){$oft}else{$ft};$th=Read-Thunks $B $lk $ss.ToArray() $headers $name;[void]$imports.Add(@{dll=$name;thunks=@($th);originalFirstThunk=$oft;timeDateStamp=$ts;forwarderChain=$ch;firstThunk=$ft})};if(-not $done){Fail-Dg 'IMPORT_TERMINATOR' 'no null descriptor'}}
  $delays=[Collections.ArrayList]::new();$dd=$dm['DELAY_IMPORT'];if($dd.address){$done=$false;$max=[Math]::Min(4096,[int][Math]::Floor($dd.size/32));for($i=0;$i -lt $max;$i++){$d=Map-Rva $B ([UInt64]$dd.address+32*$i) 32 $ss.ToArray() $headers 'delay descriptor';$attr=[UInt32](Read32 $B $d);$f=@();for($k=1;$k -lt 8;$k++){$f += [UInt64](Read32 $B ($d+4*$k))};if($attr -eq 0 -and (($f|Measure-Object -Sum).Sum -eq 0)){$done=$true;break};if(($attr -band 0xfffffffe)-ne 0){Fail-Dg 'DELAY_ATTRIBUTES' "$attr"};$conv={param([UInt64]$v) if($v -eq 0){return [UInt64]0};if(($attr -band 1)-ne 0){return $v};if($v -lt $base){Fail-Dg 'DELAY_VA' 'delay VA underflow'};return ($v-$base)};$nr=&$conv $f[0];$hm=&$conv $f[1];$iat=&$conv $f[2];$int=&$conv $f[3];$boundIat=&$conv $f[4];$unloadIat=&$conv $f[5];if(-not $nr -or -not $iat -or -not $int){Fail-Dg 'DELAY_FIELDS' "$i"};$name=Read-RvaString $B $nr $ss.ToArray() $headers 'delay DLL';$th=Read-Thunks $B $int $ss.ToArray() $headers $name;[void]$delays.Add(@{dll=$name;attributes=$attr;nameField=$f[0];moduleHandleField=$f[1];iatField=$f[2];intField=$f[3];boundIatField=$f[4];unloadIatField=$f[5];timeDateStamp=$f[6];nameRva=$nr;moduleHandleRva=$hm;iatRva=$iat;intRva=$int;boundIatRva=$boundIat;unloadIatRva=$unloadIat;thunks=@($th)})};if(-not $done){Fail-Dg 'DELAY_TERMINATOR' 'no null delay descriptor'}}
  $security=$dm['SECURITY'];$cert=@{fileOffset=0;size=0;embeddedCertificateDirectoryPresent=$false};if($security){$cert.fileOffset=$security.address;$cert.size=$security.size;$cert.embeddedCertificateDirectoryPresent=[bool]($security.address -and $security.size)}
  $resourceDirectory=$dm['RESOURCE'];if($null -eq $resourceDirectory){$resourceDirectory=@{address=[UInt64]0;size=[UInt64]0}};$resourceInventory=Read-ResourceInventory $B $resourceDirectory.address $resourceDirectory.size $ss.ToArray() $headers
  return [ordered]@{fileSize=[UInt64]$B.LongLength;coff=@{machine=('0x{0:X4}' -f $machine);sections=[int]$nsec;timestamp=[UInt64]$stamp;optionalHeaderSize=[int]$os;characteristics=('0x{0:X4}' -f $chars)};optional=@{magic='0x020B';imageBase=$base;entryPointRva=[UInt64](Read32 $B ($o+16));sectionAlignment=[UInt64](Read32 $B ($o+32));fileAlignment=[UInt64](Read32 $B ($o+36));sizeOfImage=$imageSize;sizeOfHeaders=$headers;checksum=[UInt64](Read32 $B ($o+64));subsystem=[int](Read16 $B ($o+68));dllCharacteristics=('0x{0:X4}' -f (Read16 $B ($o+70)));directoryCount=[UInt64]$nd};sections=@($ss.ToArray());sectionAlignment=$sectionAlignment;fileAlignment=$fileAlignment;directories=@($dirs.ToArray());securityDirectory=$cert;resourceInventory=$resourceInventory;exports=@{dllName=$dll;ordinalBase=$ordinalBase;functionCount=$func.Count;nameCount=$named.Count;functions=@($func.ToArray());namedExports=@($named.ToArray())};imports=@($imports.ToArray());delayImports=@($delays.ToArray())}
}
function Independent-Core([byte[]]$B){
  if($B[0]-ne 0x4d -or $B[1]-ne 0x5a){throw 'Independent MZ failure'};$p=[BitConverter]::ToUInt32($B,0x3c);$c=[int]$p+4;$o=$c+20;$ns=[BitConverter]::ToUInt16($B,$c+2);$os=[BitConverter]::ToUInt16($B,$c+16);$hs=[BitConverter]::ToUInt32($B,$o+60);$er=[BitConverter]::ToUInt32($B,$o+112);$ez=[BitConverter]::ToUInt32($B,$o+116);$ir=[BitConverter]::ToUInt32($B,$o+120);$iz=[BitConverter]::ToUInt32($B,$o+124);$ss=@();$st=$o+$os
  for($i=0;$i -lt $ns;$i++){$h=$st+40*$i;$ss+=,[pscustomobject]@{va=[BitConverter]::ToUInt32($B,$h+12);raw=[BitConverter]::ToUInt32($B,$h+16);ptr=[BitConverter]::ToUInt32($B,$h+20)}}
  $map={param([UInt64]$r,[UInt64]$n)if($r -lt $hs){return [int]$r};foreach($x in $ss){if($r -ge $x.va -and ($r-$x.va) -le $x.raw -and $n -le ($x.raw-($r-$x.va))){return [int]($x.ptr+($r-$x.va))}};throw 'Independent RVA map failure'}
  $names=@();$pairs=@();$ords=@();$fwd=@();$fc=0
  if($er){$x=&$map $er 40;$base=[BitConverter]::ToUInt32($B,$x+16);$fc=[BitConverter]::ToUInt32($B,$x+20);$nc=[BitConverter]::ToUInt32($B,$x+24);$eat=[BitConverter]::ToUInt32($B,$x+28);$npt=[BitConverter]::ToUInt32($B,$x+32);$not=[BitConverter]::ToUInt32($B,$x+36);$eo=&$map $eat ([UInt64]$fc*4);$end=[UInt64]$er+$ez
    for($i=0;$i -lt $fc;$i++){$r=[UInt64][BitConverter]::ToUInt32($B,$eo+4*$i);if($r){$ords+=,[UInt64]($base+$i);if($r -ge $er -and $r -lt $end){$q=&$map $r 1;$z=$q;while($z -lt [Math]::Min($B.Length,($q+($end-$r))) -and $B[$z] -ne 0){$z++};if($B[$z]-ne 0){throw 'Independent forwarder error'};$fwd+=,(([UInt64]($base+$i)).ToString()+'=>'+[Text.Encoding]::ASCII.GetString($B,$q,$z-$q))}}}
    $np=&$map $npt ([UInt64]$nc*4);$op=&$map $not ([UInt64]$nc*2);for($i=0;$i -lt $nc;$i++){$r=[BitConverter]::ToUInt32($B,$np+4*$i);$q=&$map $r 1;$z=$q;while($z -lt $B.Length -and $B[$z]-ne 0 -and ($z-$q)-lt 4096){$z++};if($B[$z]-ne 0){throw 'Independent export name error'};$n=[Text.Encoding]::ASCII.GetString($B,$q,$z-$q);$idx=[BitConverter]::ToUInt16($B,$op+2*$i);if($idx -ge $fc){throw 'Independent export ordinal error'};$names+=,$n;$pairs+=,($n+'#'+([UInt64]($base+$idx)).ToString())}
  }
  $im=@();$sy=@();if($ir){$done=$false;for($i=0;$i -lt [Math]::Min(4096,[int][Math]::Floor($iz/20));$i++){$d=&$map ([UInt64]$ir+20*$i) 20;$oft=[BitConverter]::ToUInt32($B,$d);$ts=[BitConverter]::ToUInt32($B,$d+4);$ch=[BitConverter]::ToUInt32($B,$d+8);$nr=[BitConverter]::ToUInt32($B,$d+12);$ft=[BitConverter]::ToUInt32($B,$d+16);if(($oft -bor $ts -bor $ch -bor $nr -bor $ft)-eq 0){$done=$true;break};$q=&$map $nr 1;$z=$q;while($z -lt $B.Length -and $B[$z]-ne 0 -and ($z-$q)-lt 4096){$z++};$im+=,[Text.Encoding]::ASCII.GetString($B,$q,$z-$q);$lk=if($oft){$oft}else{$ft};for($k=0;$k -lt 65536;$k++){$t=&$map ([UInt64]$lk+8*$k) 8;$v=[BitConverter]::ToUInt64($B,$t);if(-not $v){break};if(($v -band [UInt64]::Parse('8000000000000000',[Globalization.NumberStyles]::HexNumber))-eq 0){$q2=&$map $v 3;$q2+=2;$z2=$q2;while($z2 -lt $B.Length -and $B[$z2]-ne 0 -and ($z2-$q2)-lt 4096){$z2++};$sy+=,[Text.Encoding]::ASCII.GetString($B,$q2,$z2-$q2)}}};if(-not $done){throw 'Independent import descriptors not terminated'}}
  $delay=@();$dr=[BitConverter]::ToUInt32($B,$o+112+(13*8));$dz=[BitConverter]::ToUInt32($B,$o+116+(13*8));if($dr){$done=$false;for($i=0;$i -lt [Math]::Min(4096,[int][Math]::Floor($dz/32));$i++){$d=&$map ([UInt64]$dr+32*$i) 32;$attr=[BitConverter]::ToUInt32($B,$d);$allZero=$true;for($j=0;$j -lt 8;$j++){if([BitConverter]::ToUInt32($B,$d+4*$j)-ne 0){$allZero=$false;break}};if($allZero){$done=$true;break};if(($attr -band 0xfffffffe)-ne 0){throw 'Independent delay descriptor attributes'};$nr=[UInt64][BitConverter]::ToUInt32($B,$d+4);if(($attr -band 1)-eq 0){$ib=[BitConverter]::ToUInt64($B,$o+24);if($nr -lt $ib){throw 'Independent delay VA underflow'};$nr-=$ib};$q=&$map $nr 1;$z=$q;while($z -lt $B.Length -and $B[$z]-ne 0 -and ($z-$q)-lt 4096){$z++};$delay+=,[Text.Encoding]::ASCII.GetString($B,$q,$z-$q)};if(-not $done){throw 'Independent delay descriptors not terminated'}}
  return @{machine=('0x{0:X4}' -f [BitConverter]::ToUInt16($B,$c));functionCount=$fc;names=@($names|Sort-Object -CaseSensitive);pairs=@($pairs|Sort-Object -CaseSensitive);ordinals=@($ords|Sort-Object -Unique);forwarders=@($fwd|Sort-Object -CaseSensitive);imports=@($im|Sort-Object -Unique);symbols=@($sy|Sort-Object -Unique);delayImports=@($delay|Sort-Object -Unique)}
}
function New-Fixture{
  $b=New-Object byte[] 0x800;$b[0]=0x4d;$b[1]=0x5a;[BitConverter]::GetBytes([UInt32]0x80).CopyTo($b,0x3c);$b[0x80]=0x50;$b[0x81]=0x45;$c=0x84
  [BitConverter]::GetBytes([UInt16]0x8664).CopyTo($b,$c);[BitConverter]::GetBytes([UInt16]1).CopyTo($b,$c+2);[BitConverter]::GetBytes([UInt16]240).CopyTo($b,$c+16);$o=$c+20
  [BitConverter]::GetBytes([UInt16]0x20b).CopyTo($b,$o);[BitConverter]::GetBytes([UInt64]0x140000000).CopyTo($b,$o+24);[BitConverter]::GetBytes([UInt32]0x1000).CopyTo($b,$o+32);[BitConverter]::GetBytes([UInt32]0x200).CopyTo($b,$o+36);[BitConverter]::GetBytes([UInt32]0x2000).CopyTo($b,$o+56);[BitConverter]::GetBytes([UInt32]0x200).CopyTo($b,$o+60);[BitConverter]::GetBytes([UInt16]3).CopyTo($b,$o+68);[BitConverter]::GetBytes([UInt32]16).CopyTo($b,$o+108)
  [BitConverter]::GetBytes([UInt32]0x1000).CopyTo($b,$o+112);[BitConverter]::GetBytes([UInt32]0x100).CopyTo($b,$o+116);[BitConverter]::GetBytes([UInt32]0x1200).CopyTo($b,$o+120);[BitConverter]::GetBytes([UInt32]0x28).CopyTo($b,$o+124);[BitConverter]::GetBytes([UInt32]0x1340).CopyTo($b,$o+128);[BitConverter]::GetBytes([UInt32]0x58).CopyTo($b,$o+132);[BitConverter]::GetBytes([UInt32]0x12a0).CopyTo($b,$o+112+104);[BitConverter]::GetBytes([UInt32]0x40).CopyTo($b,$o+116+104)
  $s=$o+240;[Text.Encoding]::ASCII.GetBytes('.rdata').CopyTo($b,$s);[BitConverter]::GetBytes([UInt32]0x600).CopyTo($b,$s+8);[BitConverter]::GetBytes([UInt32]0x1000).CopyTo($b,$s+12);[BitConverter]::GetBytes([UInt32]0x600).CopyTo($b,$s+16);[BitConverter]::GetBytes([UInt32]0x200).CopyTo($b,$s+20)
  $e=0x200;[BitConverter]::GetBytes([UInt32]0x1040).CopyTo($b,$e+12);[BitConverter]::GetBytes([UInt32]5).CopyTo($b,$e+16);[BitConverter]::GetBytes([UInt32]3).CopyTo($b,$e+20);[BitConverter]::GetBytes([UInt32]2).CopyTo($b,$e+24);[BitConverter]::GetBytes([UInt32]0x1050).CopyTo($b,$e+28);[BitConverter]::GetBytes([UInt32]0x1060).CopyTo($b,$e+32);[BitConverter]::GetBytes([UInt32]0x1070).CopyTo($b,$e+36)
  [Text.Encoding]::ASCII.GetBytes('fixture.dll').CopyTo($b,0x240);[BitConverter]::GetBytes([UInt32]0x1120).CopyTo($b,0x250);[BitConverter]::GetBytes([UInt32]0x1140).CopyTo($b,0x254);[BitConverter]::GetBytes([UInt32]0x1080).CopyTo($b,0x258);[BitConverter]::GetBytes([UInt32]0x10a0).CopyTo($b,0x260);[BitConverter]::GetBytes([UInt32]0x10a8).CopyTo($b,0x264);[BitConverter]::GetBytes([UInt16]0).CopyTo($b,0x270);[BitConverter]::GetBytes([UInt16]2).CopyTo($b,0x272);[Text.Encoding]::ASCII.GetBytes('KERNEL32.CloseHandle').CopyTo($b,0x280);[Text.Encoding]::ASCII.GetBytes('Alpha').CopyTo($b,0x2a0);[Text.Encoding]::ASCII.GetBytes('Forwarded').CopyTo($b,0x2a8)
  [BitConverter]::GetBytes([UInt32]0x1240).CopyTo($b,0x400);[BitConverter]::GetBytes([UInt32]0x1230).CopyTo($b,0x40c);[BitConverter]::GetBytes([UInt32]0x1260).CopyTo($b,0x410);[Text.Encoding]::ASCII.GetBytes('KERNEL32.dll').CopyTo($b,0x430);[BitConverter]::GetBytes([UInt64]0x1280).CopyTo($b,0x440);[BitConverter]::GetBytes([UInt64]::Parse('8000000000000007',[Globalization.NumberStyles]::HexNumber)).CopyTo($b,0x448);[BitConverter]::GetBytes([UInt16]0).CopyTo($b,0x480);[Text.Encoding]::ASCII.GetBytes('CloseHandle').CopyTo($b,0x482)
  [BitConverter]::GetBytes([UInt32]1).CopyTo($b,0x4a0);[BitConverter]::GetBytes([UInt32]0x12e0).CopyTo($b,0x4a4);[BitConverter]::GetBytes([UInt32]0x12e8).CopyTo($b,0x4ac);[BitConverter]::GetBytes([UInt32]0x12f0).CopyTo($b,0x4b0);[Text.Encoding]::ASCII.GetBytes('USER32.dll').CopyTo($b,0x4e0);[BitConverter]::GetBytes([UInt64]0x1300).CopyTo($b,0x4f0);[BitConverter]::GetBytes([UInt16]0).CopyTo($b,0x500);[Text.Encoding]::ASCII.GetBytes('MessageBeep').CopyTo($b,0x502)
  # Resource tree: RT_VERSION (16) / resource ID 1 / language 0x0409.
  [BitConverter]::GetBytes([UInt16]0).CopyTo($b,0x54c);[BitConverter]::GetBytes([UInt16]1).CopyTo($b,0x54e)
  [BitConverter]::GetBytes([UInt32]16).CopyTo($b,0x550);[BitConverter]::GetBytes([UInt32]2147483672).CopyTo($b,0x554)
  [BitConverter]::GetBytes([UInt16]0).CopyTo($b,0x564);[BitConverter]::GetBytes([UInt16]1).CopyTo($b,0x566)
  [BitConverter]::GetBytes([UInt32]1).CopyTo($b,0x568);[BitConverter]::GetBytes([UInt32]2147483696).CopyTo($b,0x56c)
  [BitConverter]::GetBytes([UInt16]0).CopyTo($b,0x57c);[BitConverter]::GetBytes([UInt16]1).CopyTo($b,0x57e)
  [BitConverter]::GetBytes([UInt32]0x409).CopyTo($b,0x580);[BitConverter]::GetBytes([UInt32]0x48).CopyTo($b,0x584)
  [BitConverter]::GetBytes([UInt32]0x13a0).CopyTo($b,0x588);[BitConverter]::GetBytes([UInt32]4).CopyTo($b,0x58c);[BitConverter]::GetBytes([UInt32]1200).CopyTo($b,0x590)
  [Text.Encoding]::ASCII.GetBytes('VRSN').CopyTo($b,0x5a0)
  return ,$b
}
function Run-Tests{
  $b=New-Fixture;$p=Parse-Pe $b
  if($p.coff.machine -ne '0x8664' -or $p.exports.ordinalBase -ne 5 -or $p.exports.functionCount -ne 3 -or $p.exports.nameCount -ne 2 -or $p.exports.functions[1].names.Count -ne 0 -or $p.exports.functions[2].kind -ne 'forwarder' -or $p.imports.Count -ne 1 -or $p.imports[0].thunks.Count -ne 2 -or $p.imports[0].thunks[1].kind -ne 'ordinal' -or $p.delayImports.Count -ne 1){throw 'Positive synthetic PE fixture failed'}
  $r=[Collections.ArrayList]::new();[void]$r.Add(@{name='positive-nondefault-ordinal-base-ordinal-only-export-named-ordinal-import-forwarder-delay';outcome='PASS'})
  if($p.resourceInventory.directoryCount -ne 3 -or $p.resourceInventory.dataEntryCount -ne 1 -or $p.resourceInventory.entries[0].pathText -ne 'ID:16/ID:1/ID:1033' -or $p.resourceInventory.entries[0].dataRva -ne 0x13a0){throw 'Positive PE resource tree fixture failed.'}
  [void]$r.Add(@{name='positive-resource-type-name-language-and-data-entry';outcome='PASS'})
  $certificateFixture=[byte[]]$b.Clone()
  [BitConverter]::GetBytes([UInt32]0x7e0).CopyTo($certificateFixture,0x98+112+(4*8))
  [BitConverter]::GetBytes([UInt32]0x20).CopyTo($certificateFixture,0x98+112+(4*8)+4)
  $certificateParsed=Parse-Pe $certificateFixture
  if(-not $certificateParsed.securityDirectory.embeddedCertificateDirectoryPresent -or $certificateParsed.securityDirectory.fileOffset -ne 0x7e0 -or $certificateParsed.securityDirectory.size -ne 0x20){throw 'PE security directory file-offset semantics fixture failed.'}
  [void]$r.Add(@{name='positive-security-directory-file-offset-semantics';outcome='PASS'})
  $virtualOnly=[byte[]]$b.Clone()
  [BitConverter]::GetBytes([UInt32]0x800).CopyTo($virtualOnly,0x190)
  [BitConverter]::GetBytes([UInt32]0x1700).CopyTo($virtualOnly,0x250)
  $vp=Parse-Pe $virtualOnly
  if($vp.exports.functions[0].kind -ne 'address' -or $vp.exports.functions[0].section -ne '.rdata'){throw 'Virtual-only export RVA fixture failed.'}
  [void]$r.Add(@{name='positive-export-rva-virtual-only-section';outcome='PASS'})
  $cases=@(
    @{name='bad-dos';off=0;data=[byte[]]@(0,0);expect='DOS_SIGNATURE'},
    @{name='bad-pe';off=0x80;data=[byte[]]@(0,0,0,0);expect='PE_SIGNATURE'},
    @{name='bad-pe-offset';off=0x3c;data=[BitConverter]::GetBytes([UInt32]::MaxValue - [UInt32]15);expect='BOUNDS'},
    @{name='pe32';off=0x98;data=[BitConverter]::GetBytes([UInt16]0x10b);expect='PE32_PLUS'},
    @{name='section-count-zero';off=0x86;data=[BitConverter]::GetBytes([UInt16]0);expect='SECTION_COUNT'},
    @{name='section-raw-pointer-unaligned';off=0x19c;data=[BitConverter]::GetBytes([UInt32]::MaxValue - [UInt32]15);expect='SECTION_RAW_ALIGNMENT'},
    @{name='section-raw-out-of-file';off=0x19c;data=[BitConverter]::GetBytes([UInt32]::MaxValue - [UInt32]511);expect='BOUNDS'},
    @{name='bad-eat';off=0x21c;data=[BitConverter]::GetBytes([UInt32]::MaxValue - [UInt32]15);expect='RVA_MAP'},
    @{name='duplicate-export-name';off=0x264;data=[BitConverter]::GetBytes([UInt32]0x10a0);expect='DUPLICATE_EXPORT_NAME'},
    @{name='bad-name-ordinal';off=0x272;data=[BitConverter]::GetBytes([UInt16]9);expect='NAME_ORDINAL_RANGE'},
    @{name='bad-import-name-rva';off=0x440;data=[BitConverter]::GetBytes([UInt64]4294967280);expect='RVA_MAP'},
    @{name='import-descriptors-no-terminator';off=0x420;data=[byte[]]@();expect='IMPORT_TERMINATOR'},
    @{name='delay-import-attributes';off=0x4a0;data=[BitConverter]::GetBytes([UInt32]2);expect='DELAY_ATTRIBUTES'},
    @{name='resource-child-outside-directory';off=0x554;data=[BitConverter]::GetBytes([UInt32]2147483736);expect='RESOURCE_RELATIVE_RANGE'},
    @{name='resource-data-rva-outside-image';off=0x588;data=[BitConverter]::GetBytes([UInt32]4294967280);expect='RVA_MAP'},
    @{name='unterminated-export-name';off=0x2a0;data=[byte[]]@();expect='STRING_UNTERMINATED'},
    @{name='section-virtual-overlap';off=0x86;data=[BitConverter]::GetBytes([UInt16]2);expect='SECTION_VIRTUAL_OVERLAP'},
    @{name='section-raw-overlap';off=0x86;data=[BitConverter]::GetBytes([UInt16]2);expect='SECTION_RAW_OVERLAP'},
    @{name='certificate-directory-file-range';off=0;data=[byte[]]@();expect='BOUNDS'},
    @{name='unterminated-export-forwarder';off=0;data=[byte[]]@();expect='STRING_UNTERMINATED'},
    @{name='delay-descriptors-no-terminator';off=0;data=[byte[]]@();expect='DELAY_TERMINATOR'},
    @{name='resource-directory-cycle';off=0x554;data=[BitConverter]::GetBytes([UInt32]2147483648);expect='RESOURCE_DIRECTORY_CYCLE'}
  )
  foreach($x in $cases){
    $z=[byte[]]$b.Clone()
    if($x.name -eq 'unterminated-export-name'){for($fillIndex=0x2a0;$fillIndex -lt $z.Length;$fillIndex++){$z[$fillIndex]=0x41}}
    elseif($x.name -eq 'import-descriptors-no-terminator'){[BitConverter]::GetBytes([UInt32]0x1230).CopyTo($z,0x420);[BitConverter]::GetBytes([UInt32]0x1260).CopyTo($z,0x424)}
    elseif($x.name -eq 'section-virtual-overlap'){
      [BitConverter]::GetBytes([UInt16]2).CopyTo($z,0x86)
      $h=0x188+40;[Text.Encoding]::ASCII.GetBytes('.data').CopyTo($z,$h);[BitConverter]::GetBytes([UInt32]0x100).CopyTo($z,$h+8);[BitConverter]::GetBytes([UInt32]0x1000).CopyTo($z,$h+12)
    }
    elseif($x.name -eq 'section-raw-overlap'){
      [BitConverter]::GetBytes([UInt16]2).CopyTo($z,0x86)
      [BitConverter]::GetBytes([UInt32]0x3000).CopyTo($z,0x98+56)
      $h=0x188+40;[Text.Encoding]::ASCII.GetBytes('.data').CopyTo($z,$h);[BitConverter]::GetBytes([UInt32]0x100).CopyTo($z,$h+8);[BitConverter]::GetBytes([UInt32]0x2000).CopyTo($z,$h+12);[BitConverter]::GetBytes([UInt32]0x200).CopyTo($z,$h+16);[BitConverter]::GetBytes([UInt32]0x400).CopyTo($z,$h+20)
    }
    elseif($x.name -eq 'certificate-directory-file-range'){
      [BitConverter]::GetBytes([UInt32]4294967280).CopyTo($z,0x98+112+(4*8));[BitConverter]::GetBytes([UInt32]32).CopyTo($z,0x98+112+(4*8)+4)
    }
    elseif($x.name -eq 'unterminated-export-forwarder'){
      for($fillIndex=0x280;$fillIndex -lt 0x300;$fillIndex++){$z[$fillIndex]=0x41}
    }
    elseif($x.name -eq 'delay-descriptors-no-terminator'){
      [BitConverter]::GetBytes([UInt32]1).CopyTo($z,0x4c0);[BitConverter]::GetBytes([UInt32]0x12e0).CopyTo($z,0x4c4);[BitConverter]::GetBytes([UInt32]0x12e8).CopyTo($z,0x4cc);[BitConverter]::GetBytes([UInt32]0x12f0).CopyTo($z,0x4d0)
    }
    else{[Array]::Copy($x.data,0,$z,$x.off,$x.data.Length)}
    $err='';try{[void](Parse-Pe $z)}catch{$err=$_.Exception.Message}
    if($err -notmatch [regex]::Escape($x.expect)){throw "Test $($x.name) expected $($x.expect), got $err"}
    [void]$r.Add(@{name=$x.name;outcome='PASS';expected=$x.expect})
  }
  return ,$r.ToArray()
}
if($SelfTest){$t=Run-Tests;[ordered]@{schema='sharnou-dg-0.1-parser-tests/1';outcome='PASS';passed=$t.Count;failed=0;tests=$t}|ConvertTo-Json -Depth 12;exit 0}
if($ProcessId -le 0 -or -not $EnginePath -or -not $EvidenceRoot){throw 'Supply ProcessId, EnginePath, EvidenceRoot or use SelfTest'}
if(-not [Environment]::Is64BitProcess -or -not [Environment]::Is64BitOperatingSystem){Fail-Dg 'PROCESS_ARCH' '64-bit PowerShell required'}
New-Item -ItemType Directory -Path $EvidenceRoot -Force|Out-Null
$proc=Get-Process -Id $ProcessId -ErrorAction Stop;$proc.Refresh();$procPath=[IO.Path]::GetFullPath($proc.MainModule.FileName);$modules=@($proc.Modules|Where-Object{$_.ModuleName -ieq 'D3DCompiler_47.dll'})
if($modules.Count -ne 1){Fail-Dg 'MODULE_COUNT' "D3DCompiler_47.dll loaded module count=$($modules.Count)"}
$m=$modules[0];$target=[IO.Path]::GetFullPath($m.FileName);if(-not(Test-Path -LiteralPath $target -PathType Leaf)){Fail-Dg 'MODULE_PATH' $target}
$h1=(Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant();$bytes=[IO.File]::ReadAllBytes($target);$pe=Parse-Pe $bytes;$ind=Independent-Core $bytes;$sig=Get-AuthenticodeSignature -LiteralPath $target;$h2=(Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant()
if($h1 -cne $h2){Fail-Dg 'HASH_RACE' $target};if($pe.coff.machine -ne '0x8664'){Fail-Dg 'MACHINE' $pe.coff.machine}
$engine=[IO.Path]::GetFullPath($EnginePath);$exe=Parse-Pe ([IO.File]::ReadAllBytes($engine));$d3d=@($exe.imports|Where-Object{$_.dll -ieq 'D3DCOMPILER_47.dll'});$d3dCompile=@();if($d3d.Count -eq 1){$d3dCompile=@($d3d[0].thunks|Where-Object{$_.kind -eq 'name' -and $_.name -ceq 'D3DCompile'})}
$apis=@();foreach($name in @('D3DPreprocess','D3DCompile','D3DReflect','D3DGetBlobPart','D3DStripShader','D3DDisassemble')){$x=@($pe.exports.namedExports|Where-Object{$_.name -ceq $name});$detail=@();foreach($e in $x){$f=@($pe.exports.functions|Where-Object{$_.ordinal -eq $e.ordinal}|Select-Object -First 1);$detail+=@{ordinal=$e.ordinal;kind=$f[0].kind;rva=$f[0].rva;forwarder=$f[0].forwarder}};$apis+=@{name=$name;present=($x.Count -gt 0);matches=$detail}}
$checks=@(
 @{field='machine';equal=($pe.coff.machine -ceq $ind.machine)},
 @{field='export-count';equal=($pe.exports.functionCount -eq $ind.functionCount)},
 @{field='export-names';equal=((@($pe.exports.namedExports|% name|Sort-Object -CaseSensitive)-join '|') -ceq (@($ind.names)-join '|'))},
 @{field='name-to-ordinal';equal=((@($pe.exports.namedExports|%{ $_.name+'#'+$_.ordinal }|Sort-Object -CaseSensitive)-join '|') -ceq (@($ind.pairs)-join '|'))},
 @{field='ordinals';equal=((@($pe.exports.functions|? kind -ne 'unassigned'|% ordinal|Sort-Object -Unique)-join ',') -ceq (@($ind.ordinals)-join ','))},
 @{field='forwarders';equal=((@($pe.exports.functions|? kind -eq 'forwarder'|%{ $_.ordinal.ToString()+'=>'+$_.forwarder }|Sort-Object -CaseSensitive)-join '|') -ceq (@($ind.forwarders)-join '|'))},
 @{field='imports';equal=((@($pe.imports|% dll|Sort-Object -Unique)-join '|') -ceq (@($ind.imports)-join '|'))},
 @{field='import-symbols';equal=((@($pe.imports|% thunks|%{$_}|? kind -eq 'name'|% name|Sort-Object -Unique)-join '|') -ceq (@($ind.symbols)-join '|'))},
 @{field='delay-import-modules';equal=((@($pe.delayImports|% dll|Sort-Object -Unique)-join '|') -ceq (@($ind.delayImports)-join '|'))}
)
$verdict=if(@($checks|?{-not $_.equal}).Count -eq 0){'PASS'}else{'FAIL'};$tests=Run-Tests
$sp=$sig.PSObject.Properties['SignatureType'];$sigType=if($sp){[string]$sp.Value}elseif($sig.Status.ToString() -eq 'Valid' -and -not $pe.securityDirectory.embeddedCertificateDirectoryPresent){'CatalogSignatureValidatedNoEmbeddedCertificate'}elseif($sig.Status.ToString() -eq 'Valid'){'EmbeddedOrCatalogAmbiguous'}else{'ProviderTypeNotExposed'}
$signer=$sig.SignerCertificate;$os=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion';$vi=[Diagnostics.FileVersionInfo]::GetVersionInfo($target);$sys=[IO.Path]::GetFullPath([Environment]::SystemDirectory).TrimEnd('\')+'\';$app=[IO.Path]::GetDirectoryName($procPath).TrimEnd('\')+'\';$loc=if($target.StartsWith($sys,[StringComparison]::OrdinalIgnoreCase)){'WindowsSystemDirectory'}elseif($target.StartsWith($app,[StringComparison]::OrdinalIgnoreCase)){'ApplicationDirectory'}else{'Other'}
if(-not ('SharnouApiSetResolver' -as [type])) {
  Add-Type -TypeDefinition @'
using System;
using System.Text;
using System.Runtime.InteropServices;
public static class SharnouApiSetResolver {
    public static string LastResolutionMethod = "NotSet";
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true, EntryPoint="LoadLibraryExW")]
    private static extern IntPtr LoadLibraryExW(string fileName, IntPtr file, uint flags);
    [DllImport("kernel32.dll", CharSet=CharSet.Ansi, SetLastError=true, EntryPoint="GetProcAddress")]
    private static extern IntPtr GetProcAddress(IntPtr module, string name);
    [DllImport("kernel32.dll", SetLastError=true, EntryPoint="FreeLibrary")]
    private static extern bool FreeLibrary(IntPtr module);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true, EntryPoint="GetModuleFileNameW")]
    private static extern UInt32 GetModuleFileNameW(IntPtr module, StringBuilder fileName, UInt32 size);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate bool IsApiSetImplementedDelegate([MarshalAs(UnmanagedType.LPStr)] string contract);
    [UnmanagedFunctionPointer(CallingConvention.Winapi)]
    private delegate int GetApiSetModuleBaseNameDelegate(
        [MarshalAs(UnmanagedType.LPStr)] string contract,
        UInt32 bufferLength,
        [MarshalAs(UnmanagedType.LPWStr)] StringBuilder moduleBaseName,
        out UInt32 actualNameLength);

    private static string ResolveThroughSystemLoader(string contract) {
        IntPtr host = LoadLibraryExW(contract, IntPtr.Zero, 0x00000800);
        if (host == IntPtr.Zero)
            throw new InvalidOperationException("API_SET_LOAD_LIBRARY_EX_FAILED:" + Marshal.GetLastWin32Error());
        try {
            StringBuilder path = new StringBuilder(32768);
            UInt32 length = GetModuleFileNameW(host, path, (UInt32)path.Capacity);
            if (length == 0 || length >= path.Capacity)
                throw new InvalidOperationException("API_SET_GET_MODULE_FILE_NAME_FAILED:" + Marshal.GetLastWin32Error());
            string fullPath = path.ToString();
            string baseName = System.IO.Path.GetFileName(fullPath);
            if (String.IsNullOrWhiteSpace(baseName))
                throw new InvalidOperationException("API_SET_HOST_PATH_EMPTY");
            return baseName;
        }
        finally {
            FreeLibrary(host);
        }
    }

    public static string ResolveHost(string contract) {
        IntPtr query10 = IntPtr.Zero;
        IntPtr query11 = IntPtr.Zero;
        Exception apiQueryFailure = null;
        try {
            query10 = LoadLibraryExW("api-ms-win-core-apiquery-l2-1-0.dll", IntPtr.Zero, 0x00000800);
            if (query10 == IntPtr.Zero)
                throw new InvalidOperationException("APIQUERY_1_0_LOAD_FAILED:" + Marshal.GetLastWin32Error());
            IntPtr isPresentAddress = GetProcAddress(query10, "IsApiSetImplemented");
            if (isPresentAddress == IntPtr.Zero)
                throw new InvalidOperationException("IS_API_SET_IMPLEMENTED_EXPORT_MISSING:" + Marshal.GetLastWin32Error());
            var isPresent = (IsApiSetImplementedDelegate)Marshal.GetDelegateForFunctionPointer(
                isPresentAddress, typeof(IsApiSetImplementedDelegate));
            if (isPresent("api-ms-win-core-apiquery-l2-1-1")) {
                query11 = LoadLibraryExW("api-ms-win-core-apiquery-l2-1-1.dll", IntPtr.Zero, 0x00000800);
                if (query11 == IntPtr.Zero)
                    throw new InvalidOperationException("APIQUERY_1_1_LOAD_FAILED:" + Marshal.GetLastWin32Error());
                IntPtr resolverAddress = GetProcAddress(query11, "GetApiSetModuleBaseName");
                if (resolverAddress == IntPtr.Zero)
                    throw new InvalidOperationException("GET_API_SET_MODULE_BASE_NAME_EXPORT_MISSING:" + Marshal.GetLastWin32Error());
                var resolver = (GetApiSetModuleBaseNameDelegate)Marshal.GetDelegateForFunctionPointer(
                    resolverAddress, typeof(GetApiSetModuleBaseNameDelegate));
                StringBuilder output = new StringBuilder(260);
                UInt32 actualLength = 0;
                int hr = resolver(contract, 260, output, out actualLength);
                if (hr < 0)
                    throw new InvalidOperationException("GET_API_SET_MODULE_BASE_NAME_HRESULT:0x" + hr.ToString("X8"));
                string resolved = output.ToString();
                if (!String.IsNullOrWhiteSpace(resolved)) {
                    LastResolutionMethod = "GetApiSetModuleBaseName";
                    return resolved;
                }
                throw new InvalidOperationException("API_SET_HOST_NAME_EMPTY");
            }
            throw new PlatformNotSupportedException("GET_API_SET_MODULE_BASE_NAME_CONTRACT_UNAVAILABLE");
        }
        catch (Exception ex) {
            apiQueryFailure = ex;
        }
        finally {
            if (query11 != IntPtr.Zero) FreeLibrary(query11);
            if (query10 != IntPtr.Zero) FreeLibrary(query10);
        }
        try {
            // Fallback uses the documented Windows loader API-set path and restricts
            // its search to System32. GetModuleFileName returns the actual host name.
            string host = ResolveThroughSystemLoader(contract);
            LastResolutionMethod = "LoadLibraryExW-LOAD_LIBRARY_SEARCH_SYSTEM32";
            return host;
        }
        catch (Exception loaderFailure) {
            throw new InvalidOperationException(
                "API_SET_RESOLUTION_FAILED; APIQUERY=" + apiQueryFailure.Message +
                "; SYSTEM32_LOADER=" + loaderFailure.Message);
        }
    }
}
'@
}
$loaded=@{}
foreach($x in $proc.Modules){
  $key=$x.ModuleName.ToLowerInvariant()
  if(-not $loaded.ContainsKey($key)){$loaded[$key]=[Collections.ArrayList]::new()}
  [void]$loaded[$key].Add([pscustomobject]@{name=$x.ModuleName;path=[IO.Path]::GetFullPath($x.FileName);base=('0x{0:X}' -f $x.BaseAddress.ToInt64());size=[UInt64]$x.ModuleMemorySize})
}
$apiSetCache=@{};$apiSetRecords=[Collections.ArrayList]::new();$graphNodes=[Collections.ArrayList]::new();$graphEdges=[Collections.ArrayList]::new();$graphBlockers=[Collections.ArrayList]::new()
$queue=[Collections.Queue]::new();$queue.Enqueue([pscustomobject]@{path=$target;depth=0;role='Target'})
$visitedStates=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$expandedModules=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$nodePaths=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$moduleCache=@{}
while($queue.Count -gt 0){
  $current=$queue.Dequeue();$currentPath=[IO.Path]::GetFullPath($current.path)
  $requiredKey='ROOT'
  if($current.PSObject.Properties['requiredThunks']){$requiredKey=(@($current.requiredThunks|ForEach-Object{if($_.kind -eq 'ordinal'){'#'+[string]$_.ordinal}else{[string]$_.name}}|Sort-Object -CaseSensitive)-join ',')}
  $stateKey=$currentPath+'|'+$requiredKey
  if(-not $visitedStates.Add($stateKey)){continue}
  if($nodePaths.Count -ge 256 -and -not $nodePaths.Contains($currentPath)){[void]$graphBlockers.Add('Dependency closure exceeded the 256-module audit bound.');break}
  try{
    if($moduleCache.ContainsKey($currentPath)){
      $cached=$moduleCache[$currentPath]
      $currentPe=$cached.pe;$currentHash=$cached.sha256;$currentSize=$cached.sizeBytes
      $fvDep=$cached.fileVersion;$sigDep=$cached.signature
      $currentExportByName=$cached.exportByName;$currentExportByOrdinal=$cached.exportByOrdinal
    }else{
      if($currentPath.Equals($target,[StringComparison]::OrdinalIgnoreCase)){
        $currentBytes=$bytes;$currentPe=$pe;$currentHash=$h2
      }else{
        $beforeDep=(Get-FileHash -LiteralPath $currentPath -Algorithm SHA256).Hash.ToLowerInvariant()
        $currentBytes=[IO.File]::ReadAllBytes($currentPath);$currentPe=Parse-Pe $currentBytes
        $currentHash=(Get-FileHash -LiteralPath $currentPath -Algorithm SHA256).Hash.ToLowerInvariant()
        if($beforeDep -cne $currentHash){throw "Dependency file changed while being parsed: $currentPath"}
      }
      $currentSize=[UInt64]$currentBytes.LongLength
      $fvDep=[Diagnostics.FileVersionInfo]::GetVersionInfo($currentPath)
      $sigDep=Get-AuthenticodeSignature -LiteralPath $currentPath
      $exportByName=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
      $exportByOrdinal=@{}
      foreach($exportRecord in $currentPe.exports.functions){
        $exportByOrdinal[[string]$exportRecord.ordinal]=$exportRecord
        foreach($exportName in @($exportRecord.names)){$exportByName[[string]$exportName]=$exportRecord}
      }
      $moduleCache[$currentPath]=@{pe=$currentPe;sha256=$currentHash;sizeBytes=$currentSize;fileVersion=$fvDep.FileVersion;signature=$sigDep;exportByName=$exportByName;exportByOrdinal=$exportByOrdinal}
    }
    $cached=$moduleCache[$currentPath]
    $currentExportByName=$cached.exportByName
    $currentExportByOrdinal=$cached.exportByOrdinal
    if(-not $moduleCache.ContainsKey($currentPath)){
      # Defensive invariant: every graph node must have one completed parse cache.
      throw "DG-0.1 internal error: module cache missing after parse for $currentPath"
    }
    if($nodePaths.Add($currentPath)){[void]$graphNodes.Add(@{path=$currentPath;sha256=$currentHash;sizeBytes=$currentSize;machine=$currentPe.coff.machine;fileVersion=$fvDep.FileVersion;signatureStatus=[string]$sigDep.Status;signatureType=$(if($sigDep.PSObject.Properties['SignatureType']){[string]$sigDep.SignatureType}else{'NotExposed'});depth=[int]$current.depth;role=[string]$current.role})}
  }catch{
    [void]$graphBlockers.Add("Dependency parse/identity failure for $currentPath : $($_.Exception.Message)")
    continue
  }
  if($current.depth -ge 32){
    if($currentPe.imports.Count -gt 0 -or $currentPe.delayImports.Count -gt 0){[void]$graphBlockers.Add("Dependency depth limit 32 reached at $currentPath")}
    continue
  }
  # Resolve only exports that this parent actually imports. Enumerating every
  # forwarder in a DLL's export table creates false dependency edges.
  $next=@()
  if($current.PSObject.Properties['requiredThunks']){
    foreach($required in @($current.requiredThunks)){
      $matchedFn=$null
      if($required.kind -eq 'ordinal'){
        $ordinalKey=[string]$required.ordinal
        if($currentExportByOrdinal.ContainsKey($ordinalKey)){$matchedFn=$currentExportByOrdinal[$ordinalKey]}
      }elseif($required.kind -eq 'name'){
        $symbolKey=[string]$required.name
        if($currentExportByName.ContainsKey($symbolKey)){$matchedFn=$currentExportByName[$symbolKey]}
      }
      if($null -eq $matchedFn){
        $symbolLabel=if($required.kind -eq 'ordinal'){'#'+[string]$required.ordinal}else{[string]$required.name}
        [void]$graphBlockers.Add("Imported symbol $symbolLabel was not exported by $currentPath")
        continue
      }
      if($matchedFn.kind -eq 'forwarder'){
        $forwardText=[string]$matchedFn.forwarder
        $split=$forwardText.LastIndexOf('.')
        if($split -le 0 -or $split -ge ($forwardText.Length-1)){
          [void]$graphBlockers.Add("Malformed forwarder string '$forwardText' in $currentPath")
          continue
        }
        $forwardModule=$forwardText.Substring(0,$split)
        if(-not [IO.Path]::GetExtension($forwardModule)){$forwardModule+='.dll'}
        $forwardSymbol=$forwardText.Substring($split+1)
        if($forwardSymbol.StartsWith('#')){
          [UInt64]$forwardOrdinal=0
          if(-not [UInt64]::TryParse($forwardSymbol.Substring(1),[ref]$forwardOrdinal)){
            [void]$graphBlockers.Add("Invalid forwarder ordinal '$forwardText' in $currentPath")
            continue
          }
          $forwardThunk=@{kind='ordinal';ordinal=$forwardOrdinal}
        }else{$forwardThunk=@{kind='name';name=$forwardSymbol}}
        $next+=,@{name=$forwardModule;kind='ExportForwarder';thunks=@($forwardThunk);forwardedFrom=$currentPath;forwardedSymbol=$forwardSymbol}
      }
    }
  }
  if($expandedModules.Add($currentPath)){
    foreach($imp in $currentPe.imports){$next+=,@{name=[string]$imp.dll;kind='StaticImport';thunks=@($imp.thunks)}}
    foreach($imp in $currentPe.delayImports){$next+=,@{name=[string]$imp.dll;kind='DelayImport';thunks=@($imp.thunks)}}
  }
  foreach($dep in $next){
    $depName=$dep.name;$hostName=$depName;$resolution='PhysicalModule';$apiHost=$null;$lookupKey=$null
    if($depName -match '^(?i:api-|ext-)'){
      $resolution='ApiSetSchema'
      if(-not $apiSetCache.ContainsKey($depName.ToLowerInvariant())){
        try{$apiHost=[SharnouApiSetResolver]::ResolveHost($depName);$apiSetCache[$depName.ToLowerInvariant()]=$apiHost}
        catch{$apiSetCache[$depName.ToLowerInvariant()]=$null;[void]$apiSetRecords.Add(@{contract=$depName;outcome='UNRESOLVED';reason=$_.Exception.Message})}
      }else{$apiHost=$apiSetCache[$depName.ToLowerInvariant()]}
      if($apiHost){
        $hostName=$apiHost
        if(-not [IO.Path]::GetExtension($hostName)){$hostName+='.dll'}
        if(-not (@($apiSetRecords|Where-Object{$_.contract -ceq $depName}).Count)){
          [void]$apiSetRecords.Add(@{contract=$depName;outcome='RESOLVED';hostModule=$hostName;source=[SharnouApiSetResolver]::LastResolutionMethod})
        }
      }
    }
    $lookupKey=$hostName.ToLowerInvariant();$loadedMatches=@()
    if($loaded.ContainsKey($lookupKey)){$loadedMatches=@($loaded[$lookupKey].ToArray())}
    $resolvedPath=$null;$resolvedHash=$null;$edgeStatus='UNRESOLVED'
    if($apiHost -or $resolution -eq 'PhysicalModule'){
      if($loadedMatches.Count -eq 1){
        $resolvedPath=$loadedMatches[0].path
        try{$resolvedHash=(Get-FileHash -LiteralPath $resolvedPath -Algorithm SHA256).Hash.ToLowerInvariant();$edgeStatus='RESOLVED_LOADED_MODULE'}
        catch{$resolvedPath=$null;$resolvedHash=$null;$edgeStatus='MODULE_HASH_FAILED'}
      }elseif($loadedMatches.Count -gt 1){
        $edgeStatus='AMBIGUOUS_LOADED_MODULE'
      }elseif($dep.kind -eq 'DelayImport'){
        $edgeStatus='DELAY_NOT_LOADED'
      }else{
        $edgeStatus='HOST_NOT_LOADED_IN_TARGET_PROCESS'
      }
    }else{$edgeStatus='API_SET_HOST_UNRESOLVED'}
    $forwardedFrom=$null;$forwardedSymbol=$null;if($dep.ContainsKey('forwardedFrom')){$forwardedFrom=$dep['forwardedFrom']};if($dep.ContainsKey('forwardedSymbol')){$forwardedSymbol=$dep['forwardedSymbol']};$edge=@{from=$currentPath;importName=$depName;edgeKind=$dep.kind;requestedThunks=@($dep.thunks);forwardedFrom=$forwardedFrom;forwardedSymbol=$forwardedSymbol;resolution=$resolution;hostModule=$apiHost;targetPath=$resolvedPath;targetSha256=$resolvedHash;status=$edgeStatus}
    [void]$graphEdges.Add($edge)
    if($dep.kind -ne 'DelayImport' -and $edgeStatus -ne 'RESOLVED_LOADED_MODULE'){
      [void]$graphBlockers.Add("Unresolved dependency edge [$($dep.kind)] $depName from $currentPath : $edgeStatus")
    }
    if($resolvedPath){
      $queue.Enqueue([pscustomobject]@{path=$resolvedPath;depth=([int]$current.depth+1);role=$dep.kind;requiredThunks=@($dep.thunks);importedAs=$depName;importer=$currentPath})
    }
  }
}
$deps=@($graphEdges|Where-Object{$_.from -ceq $target})
$staticUnresolved=@($graphEdges|Where-Object{$_.edgeKind -ne 'DelayImport' -and $_.status -ne 'RESOLVED_LOADED_MODULE'})
$delayUnresolved=@($graphEdges|Where-Object{$_.edgeKind -eq 'DelayImport' -and $_.status -ne 'RESOLVED_LOADED_MODULE'})
$delayApiSetUnresolved=@($delayUnresolved|Where-Object{$_.status -eq 'API_SET_HOST_UNRESOLVED'})
$resolvedDependencyEdges=@($graphEdges|Where-Object{$_.status -eq 'RESOLVED_LOADED_MODULE'})
$closure=[ordered]@{
  complete=($graphBlockers.Count -eq 0)
  inventoryComplete=($graphBlockers.Count -eq 0)
  activeStaticAndForwarderResolutionComplete=($staticUnresolved.Count -eq 0)
  delayImportInventoryComplete=$true
  delayImportTargetResolutionComplete=($delayUnresolved.Count -eq 0)
  allDependencyTargetsResolved=($staticUnresolved.Count -eq 0 -and $delayUnresolved.Count -eq 0)
  nodeCount=$graphNodes.Count
  edgeCount=$graphEdges.Count
  resolvedEdgeCount=$resolvedDependencyEdges.Count
  staticOrForwarderUnresolvedEdgeCount=$staticUnresolved.Count
  delayImportEdgeCount=@($graphEdges|Where-Object{$_.edgeKind -eq 'DelayImport'}).Count
  delayImportUnresolvedEdgeCount=$delayUnresolved.Count
  unresolvedDelayApiSetEdgeCount=$delayApiSetUnresolved.Count
  unresolvedDelayApiSetContracts=@($apiSetRecords|Where-Object{$_.outcome -eq 'UNRESOLVED'}|ForEach-Object{$_.contract}|Sort-Object -Unique)
  maximumDepth=32
  maximumNodes=256
  nodes=@($graphNodes.ToArray())
  edges=@($graphEdges.ToArray())
  apiSetResolutions=@($apiSetRecords.ToArray())
  blockers=@($graphBlockers.ToArray())
}
$block=[Collections.ArrayList]::new()
if($sig.Status.ToString() -ne 'Valid'){[void]$block.Add("Signature $($sig.Status): $($sig.StatusMessage)")}
if($sigType -match 'Ambiguous|Unknown'){[void]$block.Add('Embedded/catalog signature source unresolved')}
if(-not $signer){[void]$block.Add('Signer certificate unavailable')}
if($verdict -ne 'PASS'){[void]$block.Add('Independent parser disagreement')}
if($d3d.Count -ne 1 -or $d3dCompile.Count -ne 1 -or @($pe.exports.namedExports|? name -ceq 'D3DCompile').Count -ne 1){[void]$block.Add('Engine D3DCompile import does not map exactly to target export')}
foreach($x in $graphBlockers){[void]$block.Add($x)}
if($closure.complete -eq $false){[void]$block.Add('Recursive dependency closure is incomplete')}
if($tests.Count -lt 19){[void]$block.Add('Parser fixture set did not reach the current 19-case resource-aware initial qualification threshold.')}
$facts=[ordered]@{
 schema='sharnou-dg-0.1-evidence/1';outcome=if($block.Count){'DEFER'}else{'CANDIDATE_FOR_INDEPENDENT_REVIEW'};blockers=@($block.ToArray())
 stableBinaryFacts=[ordered]@{
  canonicalPath=$target;locationClass=$loc;fileSizeBytes=[UInt64]$bytes.LongLength;sha256=$h2
  version=[ordered]@{originalFilename=$vi.OriginalFilename;internalName=$vi.InternalName;description=$vi.FileDescription;company=$vi.CompanyName;product=$vi.ProductName;fileVersion=$vi.FileVersion;productVersion=$vi.ProductVersion;language=$vi.Language}
  pe=$pe;requestedApiExports=$apis;directDependencyInventory=@($deps);dependencyClosure=$closure
  signature=[ordered]@{status=[string]$sig.Status;statusMessage=[string]$sig.StatusMessage;signatureType=$sigType;signer=$(if($signer){@{subject=$signer.Subject;issuer=$signer.Issuer;thumbprint=$signer.Thumbprint;notBeforeUtc=$signer.NotBefore.ToUniversalTime().ToString('o');notAfterUtc=$signer.NotAfter.ToUniversalTime().ToString('o')}}else{$null});timestampSigner=$(if($sig.TimeStamperCertificate){$sig.TimeStamperCertificate.Subject}else{$null});embeddedCertificateDirectoryPresent=$pe.securityDirectory.embeddedCertificateDirectoryPresent}
 }
 runFacts=[ordered]@{utc=[DateTime]::UtcNow.ToString('o');windows=@{product=$os.ProductName;edition=$os.EditionID;displayVersion=$os.DisplayVersion;build=$os.CurrentBuildNumber;ubr=$os.UBR;architecture=$env:PROCESSOR_ARCHITECTURE};workflowRunId=$env:GITHUB_RUN_ID;workflowAttempt=$env:GITHUB_RUN_ATTEMPT;sourceCommit=$env:GITHUB_SHA;process=@{id=$ProcessId;image=$procPath;is64Bit=[Environment]::Is64BitProcess;module=$m.ModuleName;modulePath=$target;moduleBase=('0x{0:X}' -f $m.BaseAddress.ToInt64());moduleMemorySize=$m.ModuleMemorySize};engine=@{path=$engine;sha256=(Get-FileHash -LiteralPath $engine -Algorithm SHA256).Hash.ToLowerInvariant();importsCompilerDll=($d3d.Count -eq 1);importsD3DCompile=($d3dCompile.Count -eq 1)};hashBefore=$h1;hashAfter=$h2;parserScriptSha256=(Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant()}
 independentVerification=@{schema='sharnou-dg-0.1-verification/1';outcome=$verdict;checks=$checks;summary=$ind}
 parserTests=@{schema='sharnou-dg-0.1-parser-tests/1';outcome='PASS';passed=$tests.Count;failed=0;tests=$tests}
}
$root=[IO.Path]::GetFullPath($EvidenceRoot);$json=Join-Path $root 'DG-0.1-Evidence.json';$ver=Join-Path $root 'DG-0.1-Verification.json';$testFile=Join-Path $root 'DG-0.1-ParserTests.json';$md=Join-Path $root 'DG-0.1-Report.md';$log=Join-Path $root 'DG-0.1-Run.log';$hashFile=Join-Path $root 'DG-0.1-Hashes.txt'
[IO.File]::WriteAllText($json,($facts|ConvertTo-Json -Depth 60),[Text.UTF8Encoding]::new($false));[IO.File]::WriteAllText($ver,($facts.independentVerification|ConvertTo-Json -Depth 30),[Text.UTF8Encoding]::new($false));[IO.File]::WriteAllText($testFile,($facts.parserTests|ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))
$lines=[Collections.Generic.List[string]]::new()
$lines.Add('# DG-0.1 Exact D3DCompiler Binary Inventory')
$lines.Add('')
$lines.Add(('- Outcome: **{0}**' -f $facts.outcome))
$lines.Add(('- Path: {0}' -f $target))
$lines.Add(('- SHA-256: {0}' -f $h2))
$lines.Add(('- File version: {0}' -f $vi.FileVersion))
$lines.Add(('- PE: {0} / {1} / subsystem {2}' -f $pe.coff.machine,$pe.optional.magic,$pe.optional.subsystem))
$lines.Add(('- Signature: {0} / {1}' -f $sig.Status,$sigType))
$lines.Add(('- Export slots: {0}; named exports: {1}' -f $pe.exports.functionCount,$pe.exports.nameCount))
$lines.Add(('- Import descriptors: {0}' -f $pe.imports.Count))
$lines.Add(('- Delay-import descriptors: {0}' -f $pe.delayImports.Count))
$lines.Add(('- Dependency inventory: {0} nodes / {1} edges / enumeration complete={2}' -f $closure.nodeCount,$closure.edgeCount,$closure.inventoryComplete))
$lines.Add(('- Active static-import and forwarder resolution complete: {0} ({1} unresolved)' -f $closure.activeStaticAndForwarderResolutionComplete,$closure.staticOrForwarderUnresolvedEdgeCount))
$lines.Add(('- Delay-import resolution complete: {0} ({1}/{2} unresolved/not loaded)' -f $closure.delayImportTargetResolutionComplete,$closure.delayImportUnresolvedEdgeCount,$closure.delayImportEdgeCount))
$lines.Add(('- Unresolved delay API-set edges: {0} across {1} unique contracts' -f $closure.unresolvedDelayApiSetEdgeCount,$closure.unresolvedDelayApiSetContracts.Count))
$lines.Add(('- PE resource entries: {0} across {1} resource directories' -f $pe.resourceInventory.dataEntryCount,$pe.resourceInventory.directoryCount))
$lines.Add('')
$lines.Add('## Requested exports')
foreach($a in $apis){$lines.Add(('- {0}: {1} ({2})' -f $a.name,$a.present,($a.matches|ConvertTo-Json -Compress)))}
$lines.Add('')
$lines.Add('## API-set mappings')
foreach($a in $apiSetRecords){$hostText=if($a.ContainsKey('hostModule')){[string]$a['hostModule']}elseif($a.ContainsKey('reason')){[string]$a['reason']}else{'No host value recorded'};$lines.Add(('- {0}: {1} {2}' -f $a.contract,$a.outcome,$hostText))}
$lines.Add('')
$lines.Add('## Blockers')
if($block.Count -eq 0){$lines.Add('- None reported by automated inventory; independent evidence review is still required.')}
else{foreach($x in $block){$lines.Add(('- '+$x))}}
[IO.File]::WriteAllLines($md,$lines.ToArray(),[Text.UTF8Encoding]::new($false))
$logLines=@("AUDIT_UTC=$([DateTime]::UtcNow.ToString('o'))","PROCESS_ID=$ProcessId","ENGINE_PATH=$engine","MODULE_PATH=$target","SHA256_BEFORE=$h1","SHA256_AFTER=$h2","SIGNATURE_STATUS=$($sig.Status)","INDEPENDENT_VERIFICATION=$verdict","OUTCOME=$($facts.outcome)");[IO.File]::WriteAllLines($log,[string[]]$logLines,[Text.UTF8Encoding]::new($false))
$hashes=@();foreach($f in @($json,$ver,$testFile,$md,$log,$PSCommandPath)){$hashes+=( (Get-FileHash -LiteralPath $f -Algorithm SHA256).Hash.ToLowerInvariant()+'  '+[IO.Path]::GetFileName($f) )};[IO.File]::WriteAllLines($hashFile,[string[]]$hashes,[Text.UTF8Encoding]::new($false))
$facts|ConvertTo-Json -Depth 60;Write-Host ("DG01_RESULT={0}" -f $facts.outcome)
