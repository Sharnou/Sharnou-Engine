[CmdletBinding()]
param(
    [int]$ProcessId = 0,
    [string]$EnginePath = '',
    [string]$EvidenceRoot = '',
    [switch]$SelfTest
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function V-Fail([string]$Code,[string]$Message) { throw "DG01_VERIFY:${Code}:$Message" }
function V-Check([byte[]]$B,[UInt64]$O,[UInt64]$N,[string]$Label) {
    $length=[UInt64]$B.LongLength
    if($O -gt $length -or $N -gt ($length-$O)) { V-Fail 'BOUNDS' "$Label offset=$O length=$N file=$length" }
}
function V-U16([byte[]]$B,[UInt64]$O) { V-Check $B $O 2 'u16'; return [BitConverter]::ToUInt16($B,[int]$O) }
function V-U32([byte[]]$B,[UInt64]$O) { V-Check $B $O 4 'u32'; return [BitConverter]::ToUInt32($B,[int]$O) }
function V-U64([byte[]]$B,[UInt64]$O) { V-Check $B $O 8 'u64'; return [BitConverter]::ToUInt64($B,[int]$O) }

function V-RvaToOffset([byte[]]$B,[UInt64]$R,[UInt64]$N,[object[]]$Sections,[UInt64]$Headers,[string]$Label) {
    if($R -lt $Headers) {
        if($N -gt ($Headers-$R)) { V-Fail 'HEADER_RVA_RANGE' $Label }
        V-Check $B $R $N $Label
        return [UInt64]$R
    }
    $matches=[Collections.ArrayList]::new()
    foreach($section in $Sections) {
        $va=[UInt64]$section.virtualAddress
        $raw=[UInt64]$section.rawSize
        if($R -ge $va -and ($R-$va) -le $raw -and $N -le ($raw-($R-$va))) {
            [void]$matches.Add($section)
        }
    }
    if($matches.Count -ne 1) { V-Fail 'RVA_MAP' "$Label RVA=$R matchingSections=$($matches.Count)" }
    $offset=[UInt64]$matches[0].rawPointer+($R-[UInt64]$matches[0].virtualAddress)
    V-Check $B $offset $N $Label
    return $offset
}
function V-AsciiAtRva([byte[]]$B,[UInt64]$R,[object[]]$Sections,[UInt64]$Headers,[string]$Label,[UInt64]$Max=4096) {
    $offset=V-RvaToOffset $B $R 1 $Sections $Headers $Label
    $limit=[UInt64]$B.LongLength
    foreach($section in $Sections) {
        $va=[UInt64]$section.virtualAddress;$raw=[UInt64]$section.rawSize
        if($R -ge $va -and $R -lt ($va+$raw)) { $limit=[UInt64]$section.rawPointer+$raw; break }
    }
    $limit=[Math]::Min($limit,($offset+$Max))
    $builder=[Text.StringBuilder]::new()
    for($i=$offset;$i -lt $limit;$i++) {
        $v=$B[[int]$i]
        if($v -eq 0) { return $builder.ToString() }
        if($v -gt 127) { V-Fail 'NON_ASCII' $Label }
        [void]$builder.Append([char]$v)
    }
    V-Fail 'UNTERMINATED_STRING' $Label
}
function V-Thunks([byte[]]$B,[UInt64]$Start,[object[]]$Sections,[UInt64]$Headers,[string]$Label) {
    $rows=[Collections.ArrayList]::new()
    $ordinalFlag=[UInt64]::Parse('8000000000000000',[Globalization.NumberStyles]::HexNumber)
    $terminated=$false
    for($i=0;$i -lt 65536;$i++) {
        $entry=V-RvaToOffset $B ($Start+([UInt64]$i*8)) 8 $Sections $Headers "$Label thunk"
        $value=V-U64 $B $entry
        if($value -eq 0) { $terminated=$true; break }
        if(($value -band $ordinalFlag) -ne 0) {
            [void]$rows.Add([ordered]@{kind='ordinal';ordinal=[int]($value -band 0xffff)})
        } else {
            if($value -gt [UInt32]::MaxValue) { V-Fail 'THUNK_NAME_RVA' $Label }
            $nameOffset=V-RvaToOffset $B $value 3 $Sections $Headers "$Label import-by-name"
            $hint=V-U16 $B $nameOffset
            $name=V-AsciiAtRva $B ($value+2) $Sections $Headers "$Label import name"
            [void]$rows.Add([ordered]@{kind='name';name=$name;hint=[int]$hint})
        }
    }
    if(-not $terminated) { V-Fail 'THUNK_TERMINATOR' $Label }
    return ,@($rows.ToArray())
}
function V-Resources([byte[]]$B,[UInt64]$Root,[UInt64]$DirectorySize,[object[]]$Sections,[UInt64]$Headers) {
    if($Root -eq 0 -and $DirectorySize -eq 0) { return [ordered]@{directoryCount=0;dataEntryCount=0;entries=@()} }
    if($Root -eq 0 -or $DirectorySize -lt 16) { V-Fail 'RESOURCE_DIRECTORY' 'missing/short resource directory' }
    $mapRelative = {
        param([UInt64]$Relative,[UInt64]$Length,[string]$Label)
        if($Relative -gt $DirectorySize -or $Length -gt ($DirectorySize-$Relative)) { V-Fail 'RESOURCE_RELATIVE_RANGE' $Label }
        if($Root -gt ([UInt64]::MaxValue-$Relative)) { V-Fail 'RESOURCE_OVERFLOW' $Label }
        return (V-RvaToOffset $B ($Root+$Relative) $Length $Sections $Headers $Label)
    }
    $queue=[Collections.Queue]::new()
    $queue.Enqueue([pscustomobject]@{rel=[UInt64]0;depth=0;path=[string[]]@()})
    $visited=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $entries=[Collections.ArrayList]::new()
    $dirCount=0
    while($queue.Count -gt 0) {
        $node=$queue.Dequeue()
        if($node.depth -gt 8) { V-Fail 'RESOURCE_DEPTH' "$($node.depth)" }
        if(-not $visited.Add([string]$node.rel)) { V-Fail 'RESOURCE_CYCLE' "$($node.rel)" }
        if($dirCount -ge 4096) { V-Fail 'RESOURCE_LIMIT' 'directory count' }
        $dirCount++
        $header=&$mapRelative $node.rel 16 'resource header'
        $named=[UInt64](V-U16 $B ($header+12))
        $ids=[UInt64](V-U16 $B ($header+14))
        $count=$named+$ids
        if($count -gt 4096) { V-Fail 'RESOURCE_LIMIT' 'entries per directory' }
        $table=&$mapRelative ($node.rel+16) ($count*8) 'resource entries'
        for($j=0;$j -lt $count;$j++) {
            $entry=$table+([UInt64]$j*8)
            $nameField=[UInt64](V-U32 $B $entry)
            $targetField=[UInt64](V-U32 $B ($entry+4))
            $hasName=(($nameField -band [UInt64]2147483648) -ne 0)
            if($j -lt $named -and -not $hasName) { V-Fail 'RESOURCE_NAME_ORDER' "$j" }
            if($j -ge $named -and $hasName) { V-Fail 'RESOURCE_ID_ORDER' "$j" }
            if($hasName) {
                $nameRel=$nameField -band [UInt64]2147483647
                $lenOffset=&$mapRelative $nameRel 2 'resource name length'
                $charCount=[UInt64](V-U16 $B $lenOffset)
                if($charCount -gt 512) { V-Fail 'RESOURCE_NAME_LENGTH' "$charCount" }
                $strOffset=&$mapRelative ($nameRel+2) ($charCount*2) 'resource name'
                $part='NAME:'+([Text.Encoding]::Unicode.GetString($B,[int]$strOffset,[int]($charCount*2)))
            } else {
                $part='ID:'+([string]($nameField -band [UInt64]2147483647))
            }
            $nextPath=@($node.path)+@($part)
            $isDirectory=(($targetField -band [UInt64]2147483648) -ne 0)
            $targetRel=$targetField -band [UInt64]2147483647
            if($isDirectory) {
                if($node.depth -ge 8) { V-Fail 'RESOURCE_DEPTH' ($nextPath -join '/') }
                $queue.Enqueue([pscustomobject]@{rel=$targetRel;depth=($node.depth+1);path=[string[]]$nextPath})
            } else {
                $data=&$mapRelative $targetRel 16 'resource data record'
                $dataRva=[UInt64](V-U32 $B $data)
                $dataSize=[UInt64](V-U32 $B ($data+4))
                $codePage=[UInt64](V-U32 $B ($data+8))
                $reserved=[UInt64](V-U32 $B ($data+12))
                if($reserved -ne 0) { V-Fail 'RESOURCE_RESERVED' "$reserved" }
                if($dataSize -gt 0) { [void](V-RvaToOffset $B $dataRva $dataSize $Sections $Headers 'resource payload') }
                [void]$entries.Add([ordered]@{path=@($nextPath);pathText=($nextPath -join '/');dataEntryRelativeOffset=$targetRel;dataRva=$dataRva;dataSize=$dataSize;codePage=$codePage})
            }
        }
    }
    return [ordered]@{directoryCount=$dirCount;dataEntryCount=$entries.Count;entries=@($entries.ToArray())}
}
function V-ParsePe([byte[]]$B) {
    if($B.Length -lt 64 -or $B[0] -ne 0x4d -or $B[1] -ne 0x5a) { V-Fail 'DOS_SIGNATURE' 'MZ header missing' }
    $peOffset=[UInt64](V-U32 $B 0x3c)
    V-Check $B $peOffset 24 'PE header'
    if($B[[int]$peOffset] -ne 0x50 -or $B[[int]($peOffset+1)] -ne 0x45 -or $B[[int]($peOffset+2)] -ne 0 -or $B[[int]($peOffset+3)] -ne 0) { V-Fail 'PE_SIGNATURE' 'PE signature missing' }
    $coff=$peOffset+4
    $machine=V-U16 $B $coff
    $sectionCount=V-U16 $B ($coff+2)
    $timestamp=V-U32 $B ($coff+4)
    $optionalSize=V-U16 $B ($coff+16)
    $characteristics=V-U16 $B ($coff+18)
    if($sectionCount -lt 1 -or $sectionCount -gt 96) { V-Fail 'SECTION_COUNT' "$sectionCount" }
    $optional=$coff+20
    V-Check $B $optional $optionalSize 'optional header'
    if($optionalSize -lt 112 -or (V-U16 $B $optional) -ne 0x20b) { V-Fail 'PE32_PLUS' 'AMD64 PE32+ optional header required' }
    $imageBase=V-U64 $B ($optional+24)
    $sectionAlignment=[UInt64](V-U32 $B ($optional+32))
    $fileAlignment=[UInt64](V-U32 $B ($optional+36))
    $imageSize=[UInt64](V-U32 $B ($optional+56))
    $headerSize=[UInt64](V-U32 $B ($optional+60))
    $dirCount=[UInt64](V-U32 $B ($optional+108))
    if($dirCount -gt 16 -or $optionalSize -lt (112+($dirCount*8))) { V-Fail 'DIRECTORY_COUNT' "$dirCount" }
    if($headerSize -eq 0 -or $headerSize -gt [UInt64]$B.LongLength -or $imageSize -lt $headerSize) { V-Fail 'HEADER_SIZE' 'SizeOfHeaders/SizeOfImage invalid' }
    if($sectionAlignment -eq 0 -or $fileAlignment -eq 0) { V-Fail 'ALIGNMENT' 'zero alignment' }
    $sectionTable=$optional+$optionalSize
    V-Check $B $sectionTable ([UInt64]$sectionCount*40) 'section table'
    if(($sectionTable+([UInt64]$sectionCount*40)) -gt $headerSize) { V-Fail 'SECTION_TABLE_HEADER' 'section table outside headers' }
    $sections=[Collections.ArrayList]::new()
    for($i=0;$i -lt $sectionCount;$i++) {
        $h=$sectionTable+([UInt64]$i*40)
        $name=[Text.Encoding]::ASCII.GetString($B,[int]$h,8).Trim([char[]]@(0))
        $virtualSize=[UInt64](V-U32 $B ($h+8))
        $virtualAddress=[UInt64](V-U32 $B ($h+12))
        $rawSize=[UInt64](V-U32 $B ($h+16))
        $rawPointer=[UInt64](V-U32 $B ($h+20))
        $flags=V-U32 $B ($h+36)
        $span=[Math]::Max($virtualSize,$rawSize)
        if($span -gt 0 -and ($virtualAddress -gt $imageSize -or $span -gt ($imageSize-$virtualAddress))) { V-Fail 'SECTION_VIRTUAL_RANGE' $name }
        if($rawSize -gt 0) {
            if($rawPointer -lt $headerSize) { V-Fail 'SECTION_HEADER_OVERLAP' $name }
            V-Check $B $rawPointer $rawSize "$name raw data"
        }
        [void]$sections.Add([ordered]@{name=$name;virtualSize=$virtualSize;virtualAddress=$virtualAddress;rawSize=$rawSize;rawPointer=$rawPointer;virtualSpan=$span;flags=('0x{0:X8}' -f $flags)})
    }
    $dirs=[Collections.ArrayList]::new()
    $dirNames=@('EXPORT','IMPORT','RESOURCE','EXCEPTION','SECURITY','BASERELOC','DEBUG','ARCHITECTURE','GLOBALPTR','TLS','LOAD_CONFIG','BOUND_IMPORT','IAT','DELAY_IMPORT','CLR','RESERVED')
    for($i=0;$i -lt $dirCount;$i++) {
        $address=[UInt64](V-U32 $B ($optional+112+($i*8)))
        $size=[UInt64](V-U32 $B ($optional+116+($i*8)))
        if(($address -eq 0) -xor ($size -eq 0)) { V-Fail 'DIRECTORY_HALF_SET' $dirNames[$i] }
        if($address -ne 0) {
            if($i -eq 4) { V-Check $B $address $size 'certificate table file offset' }
            else { [void](V-RvaToOffset $B $address $size @($sections.ToArray()) $headerSize ($dirNames[$i]+' directory')) }
        }
        [void]$dirs.Add([ordered]@{name=$dirNames[$i];address=$address;size=$size})
    }
    $directoryMap=@{}
    foreach($d in $dirs) { $directoryMap[$d.name]=$d }
    $exportSlots=[Collections.ArrayList]::new()
    $namedExports=[Collections.ArrayList]::new()
    $exp=$directoryMap['EXPORT']
    if($exp -and $exp.address -ne 0) {
        if($exp.size -lt 40) { V-Fail 'EXPORT_SIZE' 'short export directory' }
        $x=V-RvaToOffset $B $exp.address 40 @($sections.ToArray()) $headerSize 'export directory'
        $ordinalBase=[UInt64](V-U32 $B ($x+16))
        $functionCount=[UInt64](V-U32 $B ($x+20))
        $nameCount=[UInt64](V-U32 $B ($x+24))
        $eatRva=[UInt64](V-U32 $B ($x+28))
        $nameRva=[UInt64](V-U32 $B ($x+32))
        $ordRva=[UInt64](V-U32 $B ($x+36))
        if($functionCount -gt 65536 -or $nameCount -gt 65536) { V-Fail 'EXPORT_COUNT' 'unreasonable export count' }
        $eat=if($functionCount){V-RvaToOffset $B $eatRva ($functionCount*4) @($sections.ToArray()) $headerSize 'export address table'}else{0}
        $nameTable=if($nameCount){V-RvaToOffset $B $nameRva ($nameCount*4) @($sections.ToArray()) $headerSize 'export name pointers'}else{0}
        $ordinalTable=if($nameCount){V-RvaToOffset $B $ordRva ($nameCount*2) @($sections.ToArray()) $headerSize 'export name ordinals'}else{0}
        $namesByIndex=@{}
        for($i=0;$i -lt $nameCount;$i++) {
            $namePointer=[UInt64](V-U32 $B ($nameTable+([UInt64]$i*4)))
            $name=V-AsciiAtRva $B $namePointer @($sections.ToArray()) $headerSize 'export name'
            $index=V-U16 $B ($ordinalTable+([UInt64]$i*2))
            if($index -ge $functionCount) { V-Fail 'EXPORT_ORDINAL_RANGE' $name }
            if(-not $namesByIndex.ContainsKey([int]$index)) { $namesByIndex[[int]$index]=[Collections.ArrayList]::new() }
            [void]$namesByIndex[[int]$index].Add($name)
            [void]$namedExports.Add([ordered]@{name=$name;ordinal=($ordinalBase+$index)})
        }
        $exportEnd=[UInt64]$exp.address+[UInt64]$exp.size
        for($i=0;$i -lt $functionCount;$i++) {
            $rva=[UInt64](V-U32 $B ($eat+([UInt64]$i*4)))
            $kind='unassigned';$forwarder=$null
            if($rva -ne 0) {
                if($rva -ge $exp.address -and $rva -lt $exportEnd) {
                    $kind='forwarder';$forwarder=V-AsciiAtRva $B $rva @($sections.ToArray()) $headerSize 'export forwarder' ($exportEnd-$rva)
                } else {
                    if($rva -ge $imageSize) { V-Fail 'EXPORT_RVA' "$rva" }
                    $kind='address'
                }
            }
            $sectionName=$null
            if($kind -eq 'address') {
                foreach($section in $sections) {
                    $start=[UInt64]$section.virtualAddress
                    $span=[Math]::Max([UInt64]$section.virtualSize,[UInt64]$section.rawSize)
                    if($rva -ge $start -and $span -gt 0 -and ($rva-$start) -lt $span) { $sectionName=[string]$section.name; break }
                }
                if($null -eq $sectionName) { V-Fail 'EXPORT_SECTION' "$rva" }
            }
            $names=@()
            if($namesByIndex.ContainsKey($i)) { $names=@($namesByIndex[$i].ToArray()) }
            [void]$exportSlots.Add([ordered]@{ordinal=($ordinalBase+$i);rva=$rva;kind=$kind;section=$sectionName;forwarder=$forwarder;names=$names})
        }
    } else { $ordinalBase=[UInt64]0;$functionCount=[UInt64]0;$nameCount=[UInt64]0 }
    $imports=[Collections.ArrayList]::new()
    $imp=$directoryMap['IMPORT']
    if($imp -and $imp.address -ne 0) {
        $terminated=$false
        $max=[Math]::Min(4096,[int][Math]::Floor($imp.size/20))
        for($i=0;$i -lt $max;$i++) {
            $d=V-RvaToOffset $B ([UInt64]$imp.address+([UInt64]$i*20)) 20 @($sections.ToArray()) $headerSize 'import descriptor'
            $oft=[UInt64](V-U32 $B $d);$stamp=[UInt64](V-U32 $B ($d+4));$chain=[UInt64](V-U32 $B ($d+8));$nameRva=[UInt64](V-U32 $B ($d+12));$iat=[UInt64](V-U32 $B ($d+16))
            if(($oft -bor $stamp -bor $chain -bor $nameRva -bor $iat) -eq 0) { $terminated=$true;break }
            if($nameRva -eq 0 -or $iat -eq 0) { V-Fail 'IMPORT_DESCRIPTOR' "$i" }
            $dll=V-AsciiAtRva $B $nameRva @($sections.ToArray()) $headerSize 'import DLL'
            $lookup=if($oft){$oft}else{$iat}
            $thunks=V-Thunks $B $lookup @($sections.ToArray()) $headerSize $dll
            [void]$imports.Add([ordered]@{dll=$dll;originalFirstThunk=$oft;timeDateStamp=$stamp;forwarderChain=$chain;firstThunk=$iat;thunks=@($thunks)})
        }
        if(-not $terminated) { V-Fail 'IMPORT_TERMINATOR' 'null descriptor absent' }
    }
    $delays=[Collections.ArrayList]::new()
    $delay=$directoryMap['DELAY_IMPORT']
    if($delay -and $delay.address -ne 0) {
        $terminated=$false
        $max=[Math]::Min(4096,[int][Math]::Floor($delay.size/32))
        for($i=0;$i -lt $max;$i++) {
            $d=V-RvaToOffset $B ([UInt64]$delay.address+([UInt64]$i*32)) 32 @($sections.ToArray()) $headerSize 'delay import descriptor'
            $attrs=[UInt32](V-U32 $B $d)
            $values=@()
            for($k=1;$k -lt 8;$k++) { $values += [UInt64](V-U32 $B ($d+([UInt64]$k*4))) }
            $allZero=($attrs -eq 0)
            foreach($v in $values) { if($v -ne 0) { $allZero=$false } }
            if($allZero) { $terminated=$true;break }
            if(($attrs -band 0xfffffffe) -ne 0) { V-Fail 'DELAY_ATTRIBUTES' "$attrs" }
            $convert = {
                param([UInt64]$Value)
                if($Value -eq 0) { return [UInt64]0 }
                if(($attrs -band 1) -ne 0) { return $Value }
                if($Value -lt $imageBase) { V-Fail 'DELAY_VA_UNDERFLOW' "$Value" }
                return ($Value-$imageBase)
            }
            $nameValue=&$convert $values[0]
            $moduleValue=&$convert $values[1]
            $iatValue=&$convert $values[2]
            $intValue=&$convert $values[3]
            $boundValue=&$convert $values[4]
            $unloadValue=&$convert $values[5]
            if($nameValue -eq 0 -or $iatValue -eq 0 -or $intValue -eq 0) { V-Fail 'DELAY_DESCRIPTOR' "$i" }
            $dll=V-AsciiAtRva $B $nameValue @($sections.ToArray()) $headerSize 'delay import DLL'
            $thunks=V-Thunks $B $intValue @($sections.ToArray()) $headerSize $dll
            [void]$delays.Add([ordered]@{dll=$dll;attributes=$attrs;nameField=$values[0];moduleHandleField=$values[1];iatField=$values[2];intField=$values[3];boundIatField=$values[4];unloadIatField=$values[5];timeDateStamp=$values[6];nameRva=$nameValue;moduleHandleRva=$moduleValue;iatRva=$iatValue;intRva=$intValue;boundIatRva=$boundValue;unloadIatRva=$unloadValue;thunks=@($thunks)})
        }
        if(-not $terminated) { V-Fail 'DELAY_TERMINATOR' 'null descriptor absent' }
    }
    $resource=$directoryMap['RESOURCE']
    $resourceInventory=if($resource -and $resource.address -ne 0) { V-Resources $B $resource.address $resource.size @($sections.ToArray()) $headerSize } else { [ordered]@{directoryCount=0;dataEntryCount=0;entries=@()} }
    return [ordered]@{
        machine=('0x{0:X4}' -f $machine);magic=('0x{0:X4}' -f (V-U16 $B $optional));timestamp=[UInt64]$timestamp;characteristics=('0x{0:X4}' -f $characteristics)
        optionalHeaderSize=$optionalSize;imageBase=$imageBase;entryPointRva=[UInt64](V-U32 $B ($optional+16));sectionAlignment=$sectionAlignment;fileAlignment=$fileAlignment
        sizeOfImage=$imageSize;sizeOfHeaders=$headerSize;checksum=[UInt64](V-U32 $B ($optional+64));subsystem=[int](V-U16 $B ($optional+68))
        sections=@($sections.ToArray());directories=@($dirs.ToArray());exports=[ordered]@{ordinalBase=$ordinalBase;functionCount=$functionCount;nameCount=$nameCount;slots=@($exportSlots.ToArray());named=@($namedExports.ToArray())}
        imports=@($imports.ToArray());delayImports=@($delays.ToArray());resources=$resourceInventory
    }
}

function V-Fixture {
    $b=New-Object byte[] 1024
    $b[0]=0x4d;$b[1]=0x5a
    [BitConverter]::GetBytes([UInt32]0x80).CopyTo($b,0x3c)
    $b[0x80]=0x50;$b[0x81]=0x45
    $c=0x84
    [BitConverter]::GetBytes([UInt16]0x8664).CopyTo($b,$c)
    [BitConverter]::GetBytes([UInt16]1).CopyTo($b,$c+2)
    [BitConverter]::GetBytes([UInt16]240).CopyTo($b,$c+16)
    $o=$c+20
    [BitConverter]::GetBytes([UInt16]0x20b).CopyTo($b,$o)
    [BitConverter]::GetBytes([UInt64]0x140000000).CopyTo($b,$o+24)
    [BitConverter]::GetBytes([UInt32]0x1000).CopyTo($b,$o+32)
    [BitConverter]::GetBytes([UInt32]0x200).CopyTo($b,$o+36)
    [BitConverter]::GetBytes([UInt32]0x2000).CopyTo($b,$o+56)
    [BitConverter]::GetBytes([UInt32]0x200).CopyTo($b,$o+60)
    [BitConverter]::GetBytes([UInt16]3).CopyTo($b,$o+68)
    [BitConverter]::GetBytes([UInt32]16).CopyTo($b,$o+108)
    $s=$o+240
    [Text.Encoding]::ASCII.GetBytes('.rdata').CopyTo($b,$s)
    [BitConverter]::GetBytes([UInt32]0x400).CopyTo($b,$s+8)
    [BitConverter]::GetBytes([UInt32]0x1000).CopyTo($b,$s+12)
    [BitConverter]::GetBytes([UInt32]0x200).CopyTo($b,$s+16)
    [BitConverter]::GetBytes([UInt32]0x200).CopyTo($b,$s+20)
    return ,$b
}
function V-SelfTest {
    $tests=[Collections.ArrayList]::new()
    $fixture=V-Fixture
    $parsed=V-ParsePe $fixture
    if($parsed.machine -ne '0x8664' -or $parsed.sections.Count -ne 1) { throw 'positive AMD64 PE fixture mismatch' }
    [void]$tests.Add(@{name='valid-amd64-pe32plus';outcome='PASS'})
    $bad=[byte[]]$fixture.Clone();$bad[0]=0
    $failed=$false;try{[void](V-ParsePe $bad)}catch{$failed=$_.Exception.Message -match 'DOS_SIGNATURE'}
    if(-not $failed) { throw 'invalid DOS fixture was not rejected' }
    [void]$tests.Add(@{name='reject-invalid-dos';outcome='PASS'})
    $bad=[byte[]]$fixture.Clone();[BitConverter]::GetBytes([UInt16]0x10b).CopyTo($bad,0x98)
    $failed=$false;try{[void](V-ParsePe $bad)}catch{$failed=$_.Exception.Message -match 'PE32_PLUS'}
    if(-not $failed) { throw 'PE32 fixture was not rejected' }
    [void]$tests.Add(@{name='reject-pe32';outcome='PASS'})
    $bad=[byte[]]$fixture.Clone();[BitConverter]::GetBytes([UInt32]4095).CopyTo($bad,0x98+60)
    $failed=$false;try{[void](V-ParsePe $bad)}catch{$failed=$_.Exception.Message -match 'HEADER_SIZE'}
    if(-not $failed) { throw 'invalid SizeOfHeaders fixture was not rejected' }
    [void]$tests.Add(@{name='reject-invalid-header-size';outcome='PASS'})
    $bad=[byte[]]$fixture.Clone();[BitConverter]::GetBytes([UInt32]4294967280).CopyTo($bad,0x84+20+240+20)
    $failed=$false;try{[void](V-ParsePe $bad)}catch{$failed=$_.Exception.Message -match 'BOUNDS'}
    if(-not $failed) { throw 'out-of-bounds raw section fixture was not rejected' }
    [void]$tests.Add(@{name='reject-out-of-file-section';outcome='PASS'})
    return [ordered]@{schema='sharnou-dg-0.1-independent-parser-tests/1';outcome='PASS';passed=$tests.Count;failed=0;tests=@($tests.ToArray())}
}
if($SelfTest) { V-SelfTest | ConvertTo-Json -Depth 12; exit 0 }
if($ProcessId -le 0 -or [string]::IsNullOrWhiteSpace($EnginePath) -or [string]::IsNullOrWhiteSpace($EvidenceRoot)) { throw 'ProcessId, EnginePath, and EvidenceRoot are required.' }
if(-not [Environment]::Is64BitProcess -or -not [Environment]::Is64BitOperatingSystem) { V-Fail 'PROCESS_ARCH' '64-bit PowerShell is required.' }

$root=[IO.Path]::GetFullPath($EvidenceRoot)
$manifestPath=Join-Path $root 'DG-0.1-Evidence.json'
$hashManifest=Join-Path $root 'DG-0.1-Hashes.txt'
if(-not(Test-Path -LiteralPath $manifestPath -PathType Leaf)) { V-Fail 'EVIDENCE_MISSING' $manifestPath }
if(-not(Test-Path -LiteralPath $hashManifest -PathType Leaf)) { V-Fail 'HASH_MANIFEST_MISSING' $hashManifest }
$primary=Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if($primary.schema -ne 'sharnou-dg-0.1-evidence/1') { V-Fail 'EVIDENCE_SCHEMA' ([string]$primary.schema) }
if($primary.runFacts.process.id -ne $ProcessId) { V-Fail 'PROCESS_ID' 'primary evidence PID differs' }
if($env:GITHUB_SHA -and $primary.runFacts.sourceCommit -cne $env:GITHUB_SHA) { V-Fail 'SOURCE_HEAD' 'primary evidence source SHA differs from workflow head' }
if($env:GITHUB_RUN_ID -and [string]$primary.runFacts.workflowRunId -cne [string]$env:GITHUB_RUN_ID) { V-Fail 'WORKFLOW_RUN' 'primary evidence run ID differs' }

$engine=[IO.Path]::GetFullPath($EnginePath)
$engineHash=(Get-FileHash -LiteralPath $engine -Algorithm SHA256).Hash.ToLowerInvariant()
if($engineHash -cne ([string]$primary.runFacts.engine.sha256).ToLowerInvariant()) { V-Fail 'ENGINE_HASH' 'Engine SHA-256 mismatch' }
$proc=Get-Process -Id $ProcessId -ErrorAction Stop
$proc.Refresh()
$processImage=[IO.Path]::GetFullPath($proc.MainModule.FileName)
if(-not $processImage.Equals($engine,[StringComparison]::OrdinalIgnoreCase)) { V-Fail 'PROCESS_IMAGE' "$processImage <> $engine" }
$matches=@($proc.Modules | Where-Object { $_.ModuleName -ieq 'D3DCompiler_47.dll' })
if($matches.Count -ne 1) { V-Fail 'MODULE_COUNT' "$($matches.Count)" }
$target=[IO.Path]::GetFullPath($matches[0].FileName)
if(-not $target.Equals([string]$primary.stableBinaryFacts.canonicalPath,[StringComparison]::OrdinalIgnoreCase)) { V-Fail 'MODULE_PATH' $target }

$before=(Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant()
$bytes=[IO.File]::ReadAllBytes($target)
$parsed=V-ParsePe $bytes
$after=(Get-FileHash -LiteralPath $target -Algorithm SHA256).Hash.ToLowerInvariant()
if($before -cne $after -or $after -cne ([string]$primary.stableBinaryFacts.sha256).ToLowerInvariant()) { V-Fail 'DLL_HASH' 'target DLL changed or does not match primary manifest' }
if($parsed.machine -ne '0x8664' -or $parsed.magic -ne '0x020B') { V-Fail 'TARGET_ARCH' "$($parsed.machine)/$($parsed.magic)" }

$version=[Diagnostics.FileVersionInfo]::GetVersionInfo($target)
$signature=Get-AuthenticodeSignature -LiteralPath $target
$signerThumb=$null
if($signature.SignerCertificate) { $signerThumb=$signature.SignerCertificate.Thumbprint }
if([string]$signature.Status -cne [string]$primary.stableBinaryFacts.signature.status) { V-Fail 'SIGNATURE_STATUS' "$($signature.Status) <> $($primary.stableBinaryFacts.signature.status)" }
if($signerThumb -cne [string]$primary.stableBinaryFacts.signature.signer.thumbprint) { V-Fail 'SIGNER_THUMBPRINT' 'signer thumbprint mismatch' }
if($version.FileVersion -cne [string]$primary.stableBinaryFacts.version.fileVersion) { V-Fail 'FILE_VERSION' 'file version mismatch' }

$enginePe=V-ParsePe ([IO.File]::ReadAllBytes($engine))
$compilerImports=@($enginePe.imports | Where-Object { $_.dll -ieq 'D3DCOMPILER_47.dll' })
if($compilerImports.Count -ne 1) { V-Fail 'ENGINE_IMPORT_DLL' 'expected exactly one D3DCompiler_47.dll import descriptor' }
$d3dCompile=@($compilerImports[0].thunks | Where-Object { $_.kind -eq 'name' -and $_.name -ceq 'D3DCompile' })
if($d3dCompile.Count -ne 1) { V-Fail 'ENGINE_IMPORT_SYMBOL' 'expected exactly one named D3DCompile import' }

$primaryPe=$primary.stableBinaryFacts.pe
$primarySections=@($primaryPe.sections | ForEach-Object {
    [ordered]@{
        name=[string]$_.name;virtualSize=[UInt64]$_.virtualSize;virtualAddress=[UInt64]$_.va
        rawSize=[UInt64]$_.raw;rawPointer=[UInt64]$_.ptr;virtualSpan=[UInt64]$_.virtualSpan;flags=[string]$_.flags
    }
})
$checks=[Collections.ArrayList]::new()
function V-Normalize($Value) {
    if($null -eq $Value) { return $null }
    if($Value -is [string] -or $Value.GetType().IsValueType) { return $Value }
    if($Value -is [System.Collections.IDictionary]) {
        $normalized=[ordered]@{}
        foreach($key in @($Value.Keys | Sort-Object -CaseSensitive)) { $normalized[[string]$key]=V-Normalize $Value[$key] }
        return $normalized
    }
    if($Value -is [System.Collections.IEnumerable]) {
        $items=[Collections.ArrayList]::new()
        foreach($item in $Value) { [void]$items.Add((V-Normalize $item)) }
        return ,@($items.ToArray())
    }
    $object=[ordered]@{}
    foreach($property in @($Value.PSObject.Properties | Sort-Object Name -CaseSensitive)) { $object[$property.Name]=V-Normalize $property.Value }
    return $object
}
function V-CheckEqual([string]$Name,$A,$B) {
    $left=ConvertTo-Json -InputObject (V-Normalize $A) -Depth 60 -Compress
    $right=ConvertTo-Json -InputObject (V-Normalize $B) -Depth 60 -Compress
    $equal=$left -ceq $right
    [void]$script:checks.Add([ordered]@{field=$Name;equal=$equal})
    if(-not $equal) { V-Fail 'FIELD_MISMATCH' $Name }
}
V-CheckEqual 'PE machine' $parsed.machine $primaryPe.coff.machine
V-CheckEqual 'PE optional-header magic' $parsed.magic $primaryPe.optional.magic
V-CheckEqual 'PE timestamp' $parsed.timestamp $primaryPe.coff.timestamp
V-CheckEqual 'PE characteristics' $parsed.characteristics $primaryPe.coff.characteristics
V-CheckEqual 'PE optional header size' $parsed.optionalHeaderSize $primaryPe.coff.optionalHeaderSize
V-CheckEqual 'PE section records' @($parsed.sections) $primarySections
V-CheckEqual 'PE data directories' @($parsed.directories) @($primaryPe.directories)
V-CheckEqual 'PE export slots' @($parsed.exports.slots) @($primaryPe.exports.functions)
V-CheckEqual 'PE named export map' @($parsed.exports.named) @($primaryPe.exports.namedExports)
V-CheckEqual 'PE static import descriptors' @($parsed.imports) @($primaryPe.imports)
V-CheckEqual 'PE delay-import descriptors' @($parsed.delayImports) @($primaryPe.delayImports)
V-CheckEqual 'PE resource inventory' $parsed.resources $primaryPe.resourceInventory

$apiNames=@('D3DPreprocess','D3DCompile','D3DReflect','D3DGetBlobPart','D3DStripShader','D3DDisassemble')
$apiChecks=[Collections.ArrayList]::new()
foreach($api in $apiNames) {
    $own=@($parsed.exports.named | Where-Object { $_.name -ceq $api })
    $other=@($primary.stableBinaryFacts.requestedApiExports | Where-Object { $_.name -ceq $api })
    if($own.Count -ne 1 -or $other.Count -ne 1 -or -not [bool]$other[0].present -or [UInt64]$own[0].ordinal -ne [UInt64]$other[0].matches[0].ordinal) { V-Fail 'REQUESTED_EXPORT' $api }
    [void]$apiChecks.Add([ordered]@{name=$api;ordinal=[UInt64]$own[0].ordinal;present=$true})
}

$closure=$primary.stableBinaryFacts.dependencyClosure
if([int]$closure.staticOrForwarderUnresolvedEdgeCount -ne 0) { V-Fail 'STATIC_CLOSURE' 'unresolved static/forwarder edges exist' }
if($parsed.delayImports.Count -ne 0) { V-Fail 'TARGET_DELAY_IMPORTS' 'the target D3DCompiler DLL has delay imports; disposition required' }
$nodes=@($closure.nodes)
if($nodes.Count -lt 1 -or @($nodes | Where-Object { $_.path -ieq $target -and $_.sha256 -ceq $after }).Count -ne 1) { V-Fail 'DEPENDENCY_TARGET_NODE' 'target path/hash missing from dependency node inventory' }
$nodeByPath=@{}
foreach($node in $nodes) {
    $path=[string]$node.path
    if(-not(Test-Path -LiteralPath $path -PathType Leaf)) { V-Fail 'DEPENDENCY_NODE_MISSING' $path }
    $actual=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    if($actual -cne ([string]$node.sha256).ToLowerInvariant()) { V-Fail 'DEPENDENCY_NODE_HASH' $path }
    $key=$path.ToLowerInvariant()
    if(-not $nodeByPath.ContainsKey($key)) { $nodeByPath[$key]=$node }
}
$staticUnresolved=@($closure.edges | Where-Object { $_.edgeKind -ne 'DelayImport' -and $_.status -ne 'RESOLVED_LOADED_MODULE' })
if($staticUnresolved.Count -ne 0) { V-Fail 'STATIC_EDGE' "unresolved static/forwarder edges=$($staticUnresolved.Count)" }
$delayUnresolved=@($closure.edges | Where-Object { $_.edgeKind -eq 'DelayImport' -and $_.status -ne 'RESOLVED_LOADED_MODULE' })
foreach($edge in @($closure.edges | Where-Object { $_.status -eq 'RESOLVED_LOADED_MODULE' })) {
    if([string]::IsNullOrWhiteSpace([string]$edge.targetPath) -or [string]::IsNullOrWhiteSpace([string]$edge.targetSha256)) { V-Fail 'RESOLVED_EDGE_FIELDS' 'resolved edge is missing path/hash' }
    $key=([string]$edge.targetPath).ToLowerInvariant()
    if(-not $nodeByPath.ContainsKey($key)) { V-Fail 'RESOLVED_EDGE_NODE' $key }
    if(([string]$nodeByPath[$key].sha256) -cne ([string]$edge.targetSha256)) { V-Fail 'RESOLVED_EDGE_HASH' $key }
}
$unresolvedBad=@($delayUnresolved | Where-Object { $_.status -notin @('DELAY_NOT_LOADED','API_SET_HOST_UNRESOLVED') })
if($unresolvedBad.Count -ne 0) { V-Fail 'UNCLASSIFIED_DELAY_EDGE' "$($unresolvedBad.Count)" }
$targetDelayEdges=@($closure.edges | Where-Object { $_.from -ieq $target -and $_.edgeKind -eq 'DelayImport' })
if($targetDelayEdges.Count -ne 0) { V-Fail 'TARGET_DELAY_EDGE' 'target dependency node unexpectedly has delay edges' }

$hashChecks=[Collections.ArrayList]::new()
$hashLines=Get-Content -LiteralPath $hashManifest
foreach($line in $hashLines) {
    if($line -notmatch '^([0-9a-fA-F]{64})\s+(.+)$') { V-Fail 'HASH_LINE' $line }
    $expected=$Matches[1].ToLowerInvariant()
    $name=$Matches[2].Trim()
    $repoRoot=Split-Path -Parent $PSScriptRoot
    $sourceMap=@{
        'audit-dg-0.1.ps1' = (Join-Path $PSScriptRoot 'audit-dg-0.1.ps1')
        'verify-dg-0.1-independent.ps1' = $PSCommandPath
        'build-sharnou-engine.ps1' = (Join-Path $PSScriptRoot 'build-sharnou-engine.ps1')
        'verify-sharnou-engine-build.ps1' = (Join-Path $PSScriptRoot 'verify-sharnou-engine-build.ps1')
        'windows-build.yml' = (Join-Path $repoRoot '.github\workflows\windows-build.yml')
        'compiler.lock.json' = (Join-Path $PSScriptRoot 'compiler.lock.json')
        'sharnou-toolchain.contract.json' = (Join-Path $PSScriptRoot 'sharnou-toolchain.contract.json')
        'SharnouEngine.sharnou' = (Join-Path $repoRoot 'src\native\SharnouEngine.sharnou')
        'SharnouEngineInteractive.sharnou' = (Join-Path $repoRoot 'src\native\SharnouEngineInteractive.sharnou')
    }
    $candidates=if($sourceMap.ContainsKey($name)){@($sourceMap[$name])}else{@((Join-Path $root $name))}
    $existing=@($candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf })
    if($existing.Count -ne 1) { V-Fail 'HASH_FILE_MISSING' $name }
    $actual=(Get-FileHash -LiteralPath $existing[0] -Algorithm SHA256).Hash.ToLowerInvariant()
    if($actual -cne $expected) { V-Fail 'HASH_FILE_MISMATCH' $name }
    [void]$hashChecks.Add([ordered]@{file=$name;sha256=$actual;verified=$true})
}
foreach($required in @('DG-0.1-Evidence.json','DG-0.1-Verification.json','DG-0.1-ParserTests.json','DG-0.1-Report.md','DG-0.1-Run.log','DG-0.1-Console.log')) {
    if(@($hashChecks | Where-Object { $_.file -ceq $required }).Count -ne 1) { V-Fail 'HASH_REQUIRED' $required }
}

$report=[ordered]@{
    schema='sharnou-dg-0.1-independent-verification/1'
    outcome='PASS'
    sourceCommit=[string]$primary.runFacts.sourceCommit
    workflowRunId=[string]$primary.runFacts.workflowRunId
    engine=[ordered]@{path=$engine;sha256=$engineHash;importsD3DCompiler=$true;importsD3DCompile=$true}
    target=[ordered]@{path=$target;sha256=$after;sizeBytes=[UInt64]$bytes.LongLength;machine=$parsed.machine;magic=$parsed.magic;fileVersion=$version.FileVersion;signatureStatus=[string]$signature.Status;signerThumbprint=$signerThumb;exportSlots=$parsed.exports.functionCount;namedExports=$parsed.exports.nameCount}
    requestedExports=@($apiChecks.ToArray())
    peChecks=@($checks.ToArray())
    dependency=[ordered]@{
        nodeCount=$nodes.Count
        edgeCount=@($closure.edges).Count
        allNodeFilesRehashed=$true
        staticAndForwarderUnresolvedEdges=$staticUnresolved.Count
        targetDelayImportDescriptors=$parsed.delayImports.Count
        targetDelayEdges=$targetDelayEdges.Count
        transitiveDelayImportEdges=@($closure.edges | Where-Object { $_.edgeKind -eq 'DelayImport' }).Count
        transitiveDelayEdgesResolved=@($closure.edges | Where-Object { $_.edgeKind -eq 'DelayImport' -and $_.status -eq 'RESOLVED_LOADED_MODULE' }).Count
        transitiveDelayEdgesNotLoaded=@($closure.edges | Where-Object { $_.edgeKind -eq 'DelayImport' -and $_.status -eq 'DELAY_NOT_LOADED' }).Count
        transitiveDelayApiSetHostUnresolved=@($closure.edges | Where-Object { $_.edgeKind -eq 'DelayImport' -and $_.status -eq 'API_SET_HOST_UNRESOLVED' }).Count
        noUnresolvedStaticOrForwarderEdges=($staticUnresolved.Count -eq 0)
        delayOnlyUnresolvedEdgesExplicitlyClassified=($unresolvedBad.Count -eq 0)
    }
    hashManifest=[ordered]@{entries=@($hashChecks.ToArray());verifiedCount=$hashChecks.Count}
    verifierSourceSha256=(Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash.ToLowerInvariant()
}
$outPath=Join-Path $root 'DG-0.1-IndependentVerification.json'
$logPath=Join-Path $root 'DG-0.1-IndependentVerification.log'
[IO.File]::WriteAllText($outPath,($report | ConvertTo-Json -Depth 40),[Text.UTF8Encoding]::new($false))
$log=@(
    'OUTCOME=PASS',
    ('SOURCE_SHA='+$report.sourceCommit),
    ('ENGINE_SHA256='+$engineHash),
    ('DLL_SHA256='+$after),
    ('INDEPENDENT_PARSER_CHECKS='+$checks.Count),
    ('DEPENDENCY_NODES_REHASHED='+$nodes.Count),
    ('STATIC_UNRESOLVED='+$staticUnresolved.Count),
    ('TRANSITIVE_DELAY_NOT_LOADED='+$report.dependency.transitiveDelayEdgesNotLoaded),
    ('TRANSITIVE_DELAY_APISET_UNRESOLVED='+$report.dependency.transitiveDelayApiSetHostUnresolved),
    ('HASH_MANIFEST_ENTRIES_VERIFIED='+$hashChecks.Count)
)
[IO.File]::WriteAllLines($logPath,[string[]]$log,[Text.UTF8Encoding]::new($false))
Write-Output ($report | ConvertTo-Json -Depth 40 -Compress)
Write-Host 'DG01_INDEPENDENT_VERIFY=PASS'
exit 0
