[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$PackageZip,
    [Parameter(Mandatory=$true)][string]$CompilerRoot,
    [Parameter(Mandatory=$true)][string]$EngineRoot,
    [Parameter(Mandatory=$true)][string]$ReviewRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$PackageZip=[IO.Path]::GetFullPath($PackageZip)
$CompilerRoot=[IO.Path]::GetFullPath($CompilerRoot)
$EngineRoot=[IO.Path]::GetFullPath($EngineRoot)
$ReviewRoot=[IO.Path]::GetFullPath($ReviewRoot)
$temp=Join-Path ([IO.Path]::GetTempPath()) ('REA61B2E35AReview-'+[guid]::NewGuid().ToString('N'))
$reviewCandidate=Join-Path $ReviewRoot 'review'
$reviewZip=Join-Path $ReviewRoot 'REA6.1B.2-E3.5-A-independent-review.zip'
$checks=[Collections.Generic.List[object]]::new()
$compilerPin='915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
$compilerSourceBlob='23d0dd2a99093f25abae5cc4bf1829f7f0e6a469'
$engineBase='5eed994db4438884a4b8e33f05e2f1f0539fc526'
$sourceRel='tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Lexer-Response-Probe.sharnou'
$sourceBlob='e378cfb55afb80235c96c005eb5993a8992a658c'
$smokeRunnerRel='tests/rea6-1b2/e3-5/Invoke-Rea61B2E35NativeSmoke.ps1'
$smokeRunnerBlob='05416d23974a188d99e17a8dd95d01f133ebedc7'
$smokeAttempted=$false
$dllName='SharnouRea61B2LexerResponseV1.dll'
$exportName='SharnouRea61B2LexerResponseV1'
$utf8=[Text.UTF8Encoding]::new($false)
New-Item -ItemType Directory -Path $temp,$reviewCandidate -Force|Out-Null
function Check([string]$Name,[bool]$Passed,[string]$Detail=''){
    $checks.Add([pscustomobject]@{name=$Name;passed=$Passed;detail=$Detail})
    if(-not $Passed){throw "Independent E3.5-A review failed: $Name $Detail"}
}
function ShaBytes([byte[]]$b){
    $h=[Security.Cryptography.SHA256]::Create()
    try{return ([BitConverter]::ToString($h.ComputeHash($b))).Replace('-','').ToLowerInvariant()}
    finally{$h.Dispose()}
}
function ShaFile([string]$p){return (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()}
function GitValue([string]$Root,[string[]]$GitArguments){
    $v=& git -C $Root @GitArguments
    if($LASTEXITCODE-ne 0){throw "git failed: $($GitArguments -join ' ')"}
    return ([string]$v).Trim()
}
function U16([byte[]]$b,[int]$o){if($o-lt 0 -or ($o+2)-gt $b.Length){throw 'Review U16 bounds.'};return [BitConverter]::ToUInt16($b,$o)}
function U32([byte[]]$b,[int]$o){if($o-lt 0 -or ($o+4)-gt $b.Length){throw 'Review U32 bounds.'};return [BitConverter]::ToUInt32($b,$o)}
function MapRva([uint64]$r,[uint64]$n,$Sections,[int]$length){
    foreach($s in $Sections){
        if($r-ge $s.rva -and ($r+$n)-le ($s.rva+$s.rawSize)){
            $offset=[uint64]$s.rawPointer+($r-$s.rva)
            if(($offset+$n)-gt [uint64]$length){throw 'Reviewer RVA exceeds actual file.'}
            return [int]$offset
        }
    }
    throw ('Reviewer RVA 0x{0:X8} is not backed by a section.' -f $r)
}
function Crc32([byte[]]$Bytes){
    [uint64]$crc=4294967295
    [uint64]$mask=4294967295
    [uint64]$poly=3988292384
    foreach($v in $Bytes){
        $crc=$crc-bxor [uint64]$v
        for($k=0;$k-lt 8;$k++){
            if(($crc-band 1)-ne 0){$crc=($crc-shr 1)-bxor $poly}
            else{$crc=$crc-shr 1}
            $crc=$crc-band $mask
        }
    }
    return [uint64](($crc-bxor $mask)-band $mask)
}
function VerifyZipCrc([string]$ZipPath){
    [byte[]]$raw=[IO.File]::ReadAllBytes($ZipPath)
    $min=[Math]::Max(0,$raw.Length-65557);$eocd=-1
    for($i=$raw.Length-22;$i-ge $min;$i--){if((U32 $raw $i)-eq 0x06054B50){$eocd=$i;break}}
    if($eocd-lt 0){throw 'Downloaded candidate ZIP end-of-central-directory not found.'}
    $count=[int](U16 $raw ($eocd+10));$centralBytes=[int](U32 $raw ($eocd+12));$centralOffset=[int](U32 $raw ($eocd+16))
    if($count-eq 0 -or ($centralOffset+$centralBytes)-gt $eocd){throw 'Downloaded ZIP central-directory bounds invalid.'}
    $zip=[IO.Compression.ZipFile]::OpenRead($ZipPath)
    try{
        $directory=[Collections.Generic.Dictionary[string,uint32]]::new([StringComparer]::Ordinal)
        $cursor=$centralOffset
        for($i=0;$i-lt $count;$i++){
            if((U32 $raw $cursor)-ne 0x02014B50){throw "Central directory record $i signature invalid."}
            $crc=U32 $raw ($cursor+16);$nameLen=U16 $raw ($cursor+28);$extraLen=U16 $raw ($cursor+30);$commentLen=U16 $raw ($cursor+32)
            $name=[Text.Encoding]::UTF8.GetString($raw,$cursor+46,$nameLen)
            if($directory.ContainsKey($name)){throw "ZIP contains duplicate entry $name"}
            $directory.Add($name,$crc)
            $cursor+=46+$nameLen+$extraLen+$commentLen
        }
        if($cursor-ne($centralOffset+$centralBytes) -or $directory.Count-ne $zip.Entries.Count){throw 'ZIP central directory entry count/length mismatch.'}
        $verified=0
        foreach($entry in $zip.Entries){
            if(-not $directory.ContainsKey($entry.FullName)){throw "ZIP entry missing from central directory: $($entry.FullName)"}
            if($entry.FullName.EndsWith('/')){throw 'Candidate package must contain files only; directory records are not permitted.'}
            $normalizedEntryName=$entry.FullName.Replace([char]92,[char]47)
            if($normalizedEntryName.StartsWith('/') -or $normalizedEntryName.Contains(':') -or ($normalizedEntryName.Split('/') -contains '..') -or ($normalizedEntryName.Split('/') -contains '.')){throw 'Downloaded ZIP contains an unsafe or traversal path.'}
            $stream=$entry.Open();$ms=[IO.MemoryStream]::new()
            try{$stream.CopyTo($ms);[byte[]]$bytes=$ms.ToArray()}
            finally{$stream.Dispose();$ms.Dispose()}
            $actual=Crc32 $bytes
            if($actual-ne $directory[$entry.FullName]){throw "ZIP CRC-32 mismatch: $($entry.FullName)"}
            $verified++
        }
        return [pscustomobject]@{entries=$verified;central_directory_bytes=$centralBytes;zip_bytes=$raw.Length}
    }finally{$zip.Dispose()}
}
function AuditPe([byte[]]$b){
    if($b.Length-lt 512 -or $b[0]-ne 0x4D -or $b[1]-ne 0x5A){throw 'Downloaded DLL MZ header invalid.'}
    $pe=[int](U32 $b 0x3C)
    if($pe-lt 0 -or ($pe+24)-gt $b.Length -or (U32 $b $pe)-ne 0x00004550){throw 'Downloaded PE signature invalid.'}
    $machine=U16 $b ($pe+4);$sectionCount=U16 $b ($pe+6);$optSize=U16 $b ($pe+20);$chars=U16 $b ($pe+22);$opt=$pe+24
    if($machine-ne 0x8664 -or $optSize-lt 240 -or (U16 $b $opt)-ne 0x20B -or (U32 $b ($opt+108))-lt 16 -or -not($chars-band 0x2000)){throw 'Downloaded DLL is not AMD64 PE32+ DLL.'}
    $secAt=$opt+$optSize
    if(($secAt+40*$sectionCount)-gt $b.Length){throw 'Downloaded PE section table truncated.'}
    $sections=@()
    for($i=0;$i-lt $sectionCount;$i++){
        $h=$secAt+40*$i;$ptr=[uint64](U32 $b ($h+20));$raw=[uint64](U32 $b ($h+16))
        if(($ptr+$raw)-gt [uint64]$b.Length){throw 'Downloaded PE raw section out of bounds.'}
        $sections+=@([pscustomobject]@{name=[Text.Encoding]::ASCII.GetString($b,$h,8).Trim([char[]]@(0));rva=[uint64](U32 $b ($h+12));rawSize=$raw;rawPointer=$ptr;flags=[uint32](U32 $b ($h+36))})
    }
    $dirs=[ordered]@{
        export=@{rva=[uint64](U32 $b ($opt+112));size=[uint64](U32 $b ($opt+116))}
        normal_import=@{rva=[uint64](U32 $b ($opt+120));size=[uint64](U32 $b ($opt+124))}
        exception=@{rva=[uint64](U32 $b ($opt+136));size=[uint64](U32 $b ($opt+140))}
        delay_import=@{rva=[uint64](U32 $b ($opt+216));size=[uint64](U32 $b ($opt+220))}
        clr=@{rva=[uint64](U32 $b ($opt+224));size=[uint64](U32 $b ($opt+228))}
    }
    foreach($n in @('normal_import','delay_import','clr')){
        if($dirs[$n].rva-ne 0 -or $dirs[$n].size-ne 0){throw "Downloaded PE has prohibited $n directory."}
    }
    if($dirs.export.rva-eq 0 -or $dirs.export.size-lt 40){throw 'Downloaded PE export directory missing.'}
    $eo=MapRva $dirs.export.rva 40 $sections $b.Length
    $fc=[int](U32 $b ($eo+20));$nc=[int](U32 $b ($eo+24))
    if($fc-ne 1 -or $nc-ne 1){throw 'Downloaded export table is not a single-entry table.'}
    $fo=MapRva ([uint64](U32 $b ($eo+28))) ([uint64](4*$fc)) $sections $b.Length
    $no=MapRva ([uint64](U32 $b ($eo+32))) ([uint64](4*$nc)) $sections $b.Length
    $oo=MapRva ([uint64](U32 $b ($eo+36))) ([uint64](2*$nc)) $sections $b.Length
    $nr=[uint64](U32 $b $no);$np=MapRva $nr 1 $sections $b.Length
    $end=$np;while($end-lt $b.Length -and $b[$end]-ne 0){$end++}
    if($end-eq $b.Length){throw 'Downloaded export name has no terminator.'}
    $name=[Text.Encoding]::ASCII.GetString($b,$np,$end-$np);$ordinal=U16 $b $oo
    if($ordinal-ne 0){throw 'Single export ordinal index is not zero.'}
    $fr=[uint64](U32 $b $fo)
    if($fr-ge $dirs.export.rva -and $fr-lt($dirs.export.rva+$dirs.export.size)){throw 'Downloaded export is forwarded.'}
    $exec=$false;foreach($sec in $sections){if($fr-ge $sec.rva -and $fr-lt($sec.rva+$sec.rawSize) -and ($sec.flags-band 0x20000000)){$exec=$true}}
    if(-not $exec -or $name-ne $exportName){throw 'Downloaded PE export is not the exact executable-backed production export.'}
    if($dirs.exception.rva-eq 0 -or $dirs.exception.size-lt 12 -or ($dirs.exception.size%12)-ne 0){throw 'Downloaded PE exception directory malformed.'}
    $pd=MapRva $dirs.exception.rva $dirs.exception.size $sections $b.Length
    $nRuntime=[int]($dirs.exception.size/12);$runtime=@();$last=[uint64]0
    for($i=0;$i-lt $nRuntime;$i++){
        $o=$pd+12*$i;$begin=[uint64](U32 $b $o);$finish=[uint64](U32 $b ($o+4));$unwind=[uint64](U32 $b ($o+8))
        if($begin-ge $finish -or $unwind-eq 0 -or ($i-gt 0 -and $begin-lt $last)){throw "Downloaded RUNTIME_FUNCTION $i invalid or overlapping."}
        $backed=$false;foreach($sec in $sections){if($begin-ge $sec.rva -and $finish-le($sec.rva+$sec.rawSize) -and ($sec.flags-band 0x20000000)){$backed=$true}}
        if(-not $backed){throw "Downloaded RUNTIME_FUNCTION $i has no executable backing."}
        $null=MapRva $unwind 4 $sections $b.Length
        $runtime+=@([pscustomobject]@{index=$i;begin_rva=$begin;end_rva=$finish;unwind_rva=$unwind})
        $last=$finish
    }
    return [pscustomobject]@{bytes=$b.Length;sha256=(ShaBytes $b);machine=('0x{0:X4}' -f $machine);optionalHeader=('0x{0:X4}' -f (U16 $b $opt));dll_characteristics=('0x{0:X4}' -f $chars);sections=$sections;directories=$dirs;export_name=$name;export_rva=$fr;runtime_function_count=$nRuntime;runtime_functions=$runtime}
}
function DecodeUnwind([byte[]]$x,[int]$off,[int]$rva){
    if($off-lt 0 -or ($off+4)-gt $x.Length){throw 'Downloaded .xdata UNWIND_INFO header truncated.'}
    $v=[int]($x[$off]-band 7);$flags=[int]($x[$off]-shr 3);$pro=[int]$x[$off+1];$count=[int]$x[$off+2]
    $frame=[int]($x[$off+3]-band 15);$frameOff=[int](($x[$off+3]-shr 4)-band 15)
    if($v-ne 1 -or $flags-ne 0){throw "Unsupported downloaded UNWIND_INFO v=$v flags=$flags."}
    if(($off+4+2*$count)-gt $x.Length){throw 'Downloaded .xdata code slots truncated.'}
    $ops=[Collections.Generic.List[object]]::new();$slot=0;$stack=[int64]0;$nonvol=@(3,5,6,7,12,13,14,15);$sawFrame=$false;$previousCodeOffset=$pro+1
    while($slot-lt $count){
        $codeOffset=[int]$x[$off+4+2*$slot];$opbyte=[int]$x[$off+5+2*$slot];$op=$opbyte-band 15;$info=($opbyte-shr 4)-band 15
        if($codeOffset-gt $pro){throw "Downloaded unwind code offset invalid at slot $slot."};if($ops.Count-gt 0 -and $codeOffset-gt $previousCodeOffset){throw 'Downloaded UNWIND_CODE slots are not in descending prologue-offset order.'};$previousCodeOffset=$codeOffset
        $extra=0;$name=''
        switch($op){
            0 {$name='UWOP_PUSH_NONVOL';if($info-notin $nonvol){throw 'Downloaded PUSH_NONVOL volatile register.'};$stack+=8}
            1 {$name='UWOP_ALLOC_LARGE';if($info-eq 0){$extra=1;if(($slot+1)-ge $count){throw 'Downloaded ALLOC_LARGE operand missing.'};$amount=[int64](U16 $x ($off+4+2*($slot+1)))*8}elseif($info-eq 1){$extra=2;if(($slot+2)-ge $count){throw 'Downloaded ALLOC_LARGE far operand missing.'};$amount=[int64](U32 $x ($off+4+2*($slot+1)))}else{throw 'Downloaded ALLOC_LARGE OpInfo invalid.'};if($amount-le 0 -or ($amount%8)-ne 0){throw 'Downloaded ALLOC_LARGE size invalid.'};$stack+=$amount}
            2 {$name='UWOP_ALLOC_SMALL';$stack+=[int64]($info*8+8)}
            3 {$name='UWOP_SET_FPREG';if($info-ne 0 -or $frame-notin $nonvol -or $sawFrame){throw 'Downloaded SET_FPREG frame metadata invalid or duplicated.'};$sawFrame=$true}
            4 {$name='UWOP_SAVE_NONVOL';$extra=1;if($info-notin $nonvol -or ($slot+1)-ge $count){throw 'Downloaded SAVE_NONVOL invalid.'}}
            5 {$name='UWOP_SAVE_NONVOL_FAR';$extra=2;if($info-notin $nonvol -or ($slot+2)-ge $count){throw 'Downloaded SAVE_NONVOL_FAR invalid.'}}
            8 {$name='UWOP_SAVE_XMM128';$extra=1;if($info-lt 6 -or ($slot+1)-ge $count){throw 'Downloaded SAVE_XMM128 invalid.'}}
            9 {$name='UWOP_SAVE_XMM128_FAR';$extra=2;if($info-lt 6 -or ($slot+2)-ge $count){throw 'Downloaded SAVE_XMM128_FAR invalid.'}}
            10 {$name='UWOP_PUSH_MACHFRAME';if($info-gt 1){throw 'Downloaded PUSH_MACHFRAME OpInfo invalid.'};if($info-eq 0){$stack+=40}else{$stack+=48}}
            default {throw "Downloaded AMD64 unwind opcode $op unsupported/reserved."}
        }
        $ops.Add([pscustomobject]@{opcode=$name;op_info=$info;code_offset=$codeOffset;extra_slots=$extra})
        $slot+=1+$extra
    }
    if(($frame-eq 0 -and $frameOff-ne 0) -or ($frame-ne 0 -and -not $sawFrame)){throw 'Downloaded UNWIND_INFO frame metadata is inconsistent with opcode stream.'}
    $recordSize=[int]([Math]::Ceiling((4+2*$count)/4.0)*4)
    if(($off+$recordSize)-gt $x.Length){throw 'Downloaded UNWIND_INFO padded record exceeds xdata.'}
    [byte[]]$record=[byte[]]::new($recordSize);[Array]::Copy($x,$off,$record,0,$recordSize)
    return [pscustomobject]@{rva=$rva;version=$v;flags=$flags;prologue_size=$pro;count_of_codes=$count;frame_register=$frame;frame_offset=$frameOff;operations=$ops.ToArray();stack_effect_bytes=$stack;record_size_bytes=$recordSize;hex=([BitConverter]::ToString($record)).Replace('-','').ToLowerInvariant();sha256=(ShaBytes $record)}
}
function VerifyUnwind([byte[]]$image,$Pe,[string]$Root){
    $stem=$dllName
    $link=Get-Content -LiteralPath (Join-Path $Root ($stem+'.unwind-linkmap.json')) -Raw|ConvertFrom-Json
    $info=Get-Content -LiteralPath (Join-Path $Root ($stem+'.unwindinfo.json')) -Raw|ConvertFrom-Json
    [byte[]]$bin=[IO.File]::ReadAllBytes((Join-Path $Root ($stem+'.unwindinfo.bin')))
    if($info.binary_size_bytes-ne $bin.Length -or $info.binary_sha256-ne(ShaBytes $bin) -or -not $info.records_dword_aligned){throw 'Downloaded unwind binary sidecar hash/profile invalid.'}
    if($link.pe_sha256-ne $Pe.sha256 -or $link.machine-ne 'AMD64' -or $link.exception_directory.rva-ne $Pe.directories.exception.rva -or $link.exception_directory.size-ne $Pe.directories.exception.size -or $link.exception_directory.record_count-ne $Pe.runtime_function_count){throw 'Downloaded unwind linkmap not bound to independently parsed PE.'}
    $pd=$link.pdata_section;$xd=$link.xdata_section
    if($pd.rva-ne $Pe.directories.exception.rva -or $pd.virtual_size-ne $Pe.directories.exception.size){throw 'Downloaded linked .pdata range differs from PE.'}
    $pOff=MapRva $pd.rva $pd.virtual_size $Pe.sections $image.Length
    $xOff=MapRva $xd.rva $xd.virtual_size $Pe.sections $image.Length
    [byte[]]$pdata=[byte[]]::new([int]$pd.virtual_size);[byte[]]$xdata=[byte[]]::new([int]$xd.virtual_size)
    [Array]::Copy($image,$pOff,$pdata,0,$pdata.Length);[Array]::Copy($image,$xOff,$xdata,0,$xdata.Length)
    if((ShaBytes $pdata)-ne $link.pdata_section.sha256 -or (ShaBytes $pdata)-ne $link.runtime_function_table_sha256){throw 'Downloaded PE .pdata bytes mismatch linkmap.'}
    if((ShaBytes $xdata)-ne $link.xdata_section.sha256 -or (ShaBytes $xdata)-ne $link.unwind_payload_sha256 -or (ShaBytes $xdata)-ne(ShaBytes $bin)){throw 'Downloaded PE .xdata bytes mismatch sidecars.'}
    $fn=@($link.functions);$rec=@($info.records)
    if($fn.Count-ne $Pe.runtime_function_count -or $rec.Count-ne $Pe.runtime_function_count -or $info.record_count-ne $Pe.runtime_function_count){throw 'Downloaded .pdata, linkmap and decoded record counts differ.'}
    $out=[Collections.Generic.List[object]]::new();$covered=[Collections.Generic.HashSet[int]]::new()
    for($i=0;$i-lt $Pe.runtime_function_count;$i++){
        $p=$Pe.runtime_functions[$i];$f=$fn[$i];$u=$rec[$i]
        if($f.runtime_function_index-ne $i -or $f.begin_rva-ne $p.begin_rva -or $f.end_rva-ne $p.end_rva -or $f.unwind_rva-ne $p.unwind_rva -or $f.symbol-ne $u.symbol){throw "Downloaded linkmap row $i does not match raw .pdata."}
        if($f.unwind_size_bytes-ne $u.record_size_bytes -or $u.record_size_bytes-lt 4){throw "Downloaded unwind row $i record size mismatch."}
        if($p.unwind_rva-lt $xd.rva -or ($p.unwind_rva+$u.record_size_bytes)-gt($xd.rva+$xd.virtual_size)){throw "Downloaded UNWIND_INFO row $i outside .xdata."}
        $offset=[int]($p.unwind_rva-$xd.rva)
        $actual=DecodeUnwind $xdata $offset ([int]$p.unwind_rva)
        if($actual.record_size_bytes-ne $u.record_size_bytes -or $actual.hex-ne $u.unwind_info_hex -or $actual.sha256-ne $u.unwind_info_sha256 -or $actual.prologue_size-ne $u.prologue_size -or $actual.count_of_codes-ne $u.count_of_codes -or $actual.frame_register-ne $u.frame_register -or $actual.frame_offset-ne $u.frame_offset){throw "Downloaded unwind bytes fail independent sidecar comparison at row $i."}
        $expectedOps=@($u.operation_records|ForEach-Object{$_.opcode});$actualOps=@($actual.operations|ForEach-Object{$_.opcode})
        if(($expectedOps -join '|')-ne($actualOps -join '|')){throw "Downloaded unwind opcode list mismatch at row $i."}
        for($j=$offset;$j-lt($offset+$actual.record_size_bytes);$j++){if(-not $covered.Add($j)){throw 'Downloaded UNWIND_INFO ranges overlap.'}}
        $out.Add($actual)
    }
    for($byteIndex=0;$byteIndex-lt $xdata.Length;$byteIndex++){if(-not $covered.Contains($byteIndex) -and $xdata[$byteIndex]-ne 0){throw "Downloaded .xdata contains non-zero unaccounted byte at offset $byteIndex."}}
    return [pscustomobject]@{runtime_function_records=$out.Count;decoded_unwind_records=$out.ToArray();pdata_sha256=(ShaBytes $pdata);xdata_sha256=(ShaBytes $xdata);unwind_binary_sha256=(ShaBytes $bin);covered_xdata_bytes=$covered.Count;xdata_bytes=$xdata.Length}
}
function MakeReviewPackage([string]$Root){
    $manifest=Join-Path $Root 'review-manifest.tsv'
    if(Test-Path -LiteralPath $manifest){Remove-Item -LiteralPath $manifest -Force}
    $prefix=$Root.TrimEnd([char[]]@([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar))+[IO.Path]::DirectorySeparatorChar
    $rows=[Collections.Generic.List[string]]::new()
    foreach($file in (Get-ChildItem -LiteralPath $Root -File -Recurse|Sort-Object FullName)){
        if($file.FullName-eq $manifest){continue}
        $rel=$file.FullName.Substring($prefix.Length).Replace('\','/')
        $rows.Add(('{0}{1}{2}{1}{3}' -f (ShaFile $file.FullName),[char]9,$file.Length,$rel))
    }
    [IO.File]::WriteAllLines($manifest,$rows,$utf8)
    if(Test-Path -LiteralPath $reviewZip){Remove-Item -LiteralPath $reviewZip -Force}
    [IO.Compression.ZipFile]::CreateFromDirectory($Root,$reviewZip,[IO.Compression.CompressionLevel]::Optimal,$false)
    return [pscustomobject]@{path=$reviewZip;sha256=(ShaFile $reviewZip);bytes=(Get-Item -LiteralPath $reviewZip).Length;manifest_rows=$rows.Count}
}
try{
    if(-not(Test-Path -LiteralPath $PackageZip -PathType Leaf)){throw 'Downloaded primary candidate package not found.'}
    $crc=VerifyZipCrc $PackageZip
    Check 'Downloaded candidate ZIP CRC-32 independently verified for every entry' ($crc.entries-gt 0) ("entries="+$crc.entries)
    [IO.Compression.ZipFile]::ExtractToDirectory($PackageZip,$temp)
    $manifestPath=Join-Path $temp 'evidence-manifest.tsv'
    if(-not(Test-Path -LiteralPath $manifestPath -PathType Leaf)){throw 'Downloaded candidate evidence manifest missing.'}
    $manifestPaths=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $rows=[Collections.Generic.List[object]]::new()
    foreach($line in [IO.File]::ReadAllLines($manifestPath)){
        $p=$line.Split([char]9)
        if($p.Count-ne 3 -or $p[0]-notmatch '^[0-9a-fA-F]{64}$' -or $p[1]-notmatch '^\d+$'){throw 'Downloaded candidate manifest row malformed.'}
        $rel=$p[2].Replace('/',[IO.Path]::DirectorySeparatorChar)
        if([IO.Path]::IsPathRooted($rel) -or ($rel.Split([IO.Path]::DirectorySeparatorChar)-contains '..') -or $rel.Contains(':')){throw 'Downloaded candidate manifest unsafe path.'}
        if(-not $manifestPaths.Add($rel)){throw "Downloaded candidate manifest duplicate path $rel"}
        $path=Join-Path $temp $rel
        if(-not(Test-Path -LiteralPath $path -PathType Leaf)){throw "Downloaded manifest payload absent: $($p[2])"}
        $item=Get-Item -LiteralPath $path;$sha=ShaFile $path
        if($item.Length-ne [int64]$p[1] -or $sha-ne $p[0].ToLowerInvariant()){throw "Downloaded candidate manifest size/hash mismatch: $($p[2])"}
        $rows.Add([pscustomobject]@{path=$p[2];bytes=$item.Length;sha256=$sha})
    }
    $prefix=$temp.TrimEnd([char[]]@([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar))+[IO.Path]::DirectorySeparatorChar
    $actualFiles=@(Get-ChildItem -LiteralPath $temp -File -Recurse|Where-Object{$_.FullName-ne $manifestPath})
    if($actualFiles.Count-ne $rows.Count){throw 'Downloaded evidence manifest is not a closed file set.'}
    foreach($file in $actualFiles){$rel=$file.FullName.Substring($prefix.Length);if(-not $manifestPaths.Contains($rel)){throw "Downloaded package contains unmanifested member $rel"}}
    Check 'Downloaded candidate manifest is closed, safe, and every payload size/hash matches' ($rows.Count-eq $actualFiles.Count) ("payloads="+$rows.Count)

    $reportPath=Join-Path $temp 'PrimaryReport.json';$suitePath=Join-Path $temp 'suite-results.json'
    if(-not(Test-Path -LiteralPath $reportPath -PathType Leaf) -or -not(Test-Path -LiteralPath $suitePath -PathType Leaf)){throw 'Primary report or suite results missing.'}
    $primary=Get-Content -LiteralPath $reportPath -Raw|ConvertFrom-Json
    if($primary.disposition-ne 'PASS_E3_5A_COMPILE_PE_AND_NATIVE_SMOKE' -or $primary.native_execution_performed-ne $true -or $primary.native_smoke_invocations-ne 13 -or $primary.full_221_matrix_performed-ne $false -or $primary.e3_5_a_compile_pe_qualified-ne $true -or $primary.e3_5_a_native_smoke_qualified-ne $true -or $primary.e3_5_b_primary_qualified-ne $false -or $primary.e3_5_accepted-ne $false -or $primary.e3_aggregate_accepted-ne $false -or $primary.e4_authorized-ne $false){throw 'Primary report does not state the exact 13-call smoke-only boundary.'}
    $primaryChecks=@($primary.checks)
    $primaryFailed=@($primaryChecks|Where-Object{-not $_.passed}).Count
    if($primary.check_count-ne $primaryChecks.Count -or $primary.passed-ne $primaryChecks.Count -or $primary.failed-ne 0 -or $primaryFailed-ne 0){throw 'Primary report check accounting is inconsistent or contains failed checks.'}
    Check 'Primary report accounts for every check as passed with zero failures' $true ("checks="+$primaryChecks.Count)
    Check 'Primary report confirms 13 bounded native smoke calls but denies full 221-call/E3.5/E3/E4 acceptance' $true $primary.disposition
    $suitePayload=Get-Content -LiteralPath $suitePath -Raw|ConvertFrom-Json
    $suiteList=[Collections.Generic.List[object]]::new()
    $pendingSuiteItems=[Collections.Stack]::new()
    $pendingSuiteItems.Push($suitePayload)
    while($pendingSuiteItems.Count-gt 0){
        $suiteItem=$pendingSuiteItems.Pop()
        if($suiteItem -is [Array]){
            for($suiteIndex=$suiteItem.Length-1;$suiteIndex-ge 0;$suiteIndex--){$pendingSuiteItems.Push($suiteItem[$suiteIndex])}
        }else{
            if($null-eq $suiteItem){throw 'Primary suite-results contains a null item.'}
            $suiteList.Add($suiteItem)
        }
    }
    $suites=$suiteList.ToArray();$total=0
    foreach($suite in $suites){
        $passedValue=$suite.passed
        if($null-eq $passedValue -or $passedValue -is [Array]){throw "Primary suite passed count is not a scalar: $($suite.name)"}
        $passedCount=[int]::Parse([string]$passedValue,[Globalization.CultureInfo]::InvariantCulture)
        $failedCount=[int]::Parse([string]$suite.failed,[Globalization.CultureInfo]::InvariantCulture)
        $total+=$passedCount
        if(-not [bool]$suite.passedAll -or $failedCount-ne 0){throw "Primary suite did not pass: $($suite.name)"}
    }
    if($suites.Count-ne 4 -or $total-ne 93 -or $primary.inherited_compiler_regressions-ne '93/93'){throw "Compiler suite total is not exactly 93/93: $total"}
    Check 'All four pinned inherited Compiler regression suites total exactly 93/93' $true '93/93'

    $engineHead=GitValue $EngineRoot @('rev-parse','HEAD');$compilerHead=GitValue $CompilerRoot @('rev-parse','HEAD')
    if($engineHead-ne $env:GITHUB_SHA -or $engineHead-ne $primary.engine_head -or $compilerHead-ne $compilerPin -or $primary.compiler_head-ne $compilerPin -or $primary.compiler_source_blob-ne $compilerSourceBlob){throw 'Reviewer exact Engine/Compiler pin differs from primary report.'}
    & git -C $EngineRoot merge-base --is-ancestor $engineBase $engineHead
    if($LASTEXITCODE-ne 0){throw 'Reviewer exact Engine head is not descended from accepted E3.4 anchor.'}
    Check 'Reviewer checked out the exact Engine workflow SHA and accepted E3.4 ancestry' $true $engineHead
    $sourcePath=Join-Path $EngineRoot $sourceRel;$sourceCopy=Join-Path $temp 'REA6.1B.2-E3.5-Lexer-Response-Probe.sharnou'
    $sourceGitBlob=GitValue $EngineRoot @('rev-parse',('HEAD:'+$sourceRel))
    if($sourceGitBlob-ne $sourceBlob -or (ShaFile $sourcePath)-ne $primary.source_sha256 -or (ShaFile $sourceCopy)-ne $primary.source_sha256){throw 'Production source identity does not agree across exact checkout, downloaded copy and PrimaryReport.'}
    Check 'Downloaded production source bytes and git blob match exact source pin' $true $sourceGitBlob
    if((GitValue $EngineRoot @('rev-parse',('HEAD:'+$smokeRunnerRel)))-ne $smokeRunnerBlob){throw 'Frozen native smoke runner blob changed.'}
    $smokeRunner=Join-Path $EngineRoot $smokeRunnerRel
    $smokeRunnerCopy=Join-Path $temp 'Invoke-Rea61B2E35NativeSmoke.ps1'
    if(-not(Test-Path -LiteralPath $smokeRunner -PathType Leaf) -or -not(Test-Path -LiteralPath $smokeRunnerCopy -PathType Leaf) -or (ShaFile $smokeRunnerCopy)-ne (ShaFile $smokeRunner)){throw 'Downloaded native smoke runner copy does not match exact source checkout.'}
    Check 'Downloaded package contains the exact pinned native smoke runner' $true $smokeRunnerBlob
    foreach($pair in @(
        @('REA6.1B.2-E3.5-A-Specification.md','docs/Implementation/REA6.1B.2-E3.5-A-Production-Response-Compile-PE-Qualification.md'),
        @('REA6.1B.2-E3.5-A-Matrix.json','tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-A-Compile-PE-Qualification.json')
    )){
        if((ShaFile (Join-Path $temp $pair[0]))-ne (ShaFile (Join-Path $EngineRoot $pair[1]))){throw "Downloaded candidate copy does not match exact checkout: $($pair[1])"}
    }
    Check 'Downloaded A specification and matrix copies match exact pinned Engine checkout' $true '2/2'
    $enginePins=[ordered]@{
        'docs/Implementation/REA6.1B.2-E3.5-Production-Token-Serialization-and-Response-Envelope-Integration.md'='f0280c70910cfb200bf0f26d72c9c7a2690e8e92'
        'tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Production-Token-Response-Qualification.json'='f38f6fc01d3cbc13f6ed3bd76cb4d3e86abdca33'
        'docs/Implementation/REA6.1B.2-E3.5-A-Production-Response-Compile-PE-Qualification.md'='747ab3ce5737e49a0fbd60d624b8f57515cf7555'
        'tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-A-Compile-PE-Qualification.json'='86e5f35d7a8cee321806ba9e6c34332bc46801c3'
        'tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Production-Response-Cases.json'='df8936c9ac6c9cff0d479753247c07bc4154202c'
        'docs/Implementation/REA6.1B.2-Byte-Lexer-Specification.md'='9dda2201278926827ca2eb70adc452b47baa0b13'
        'docs/Implementation/REA6.1B.2-Native-Response-Envelope-v1.md'='4ade25b5eb85c73da2054852eb9e110bdb67b305'
        'tests/rea6-1b2/REA6.1B.2-Response-Envelope-v1.json'='757bcec391ad4409bad00b2b11bb3bd1aec3bc92'
        'tests/rea6-1b2/REA6.1B.2-Lexer-Contract.json'='f337576204d06726cddb3a6cef5f7a3b48c770b2'
        'tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json'='02a0ee8daa291e560890ebfb3e25865205bb5bec'
        'tests/rea6-1b2/e3-2/REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json'='cc3582e27c454570530cf370e472b001343bc017'
        'tests/rea6-1b2/e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Cases.json'='8d6351773aeee31c3b46d8fecc97785fce149d46'
        'tests/rea6-1b2/e3-4/REA6.1B.2-E3.4-Punctuation-Operators-Directives-Cases.json'='859f15d7aa1a51db3616dd627e903e334f0439ee'
        'tests/rea6-1b2/e3-4/REA6.1B.2-E3.4-Punctuation-Operators-Directives-Probe.sharnou'='cc94978942cbfafafb12200e66ca13df3c3e8283'
        'docs/Implementation/REA6.1B.2-E3.4-Punctuation-Operators-Directives.md'='8fe56c4e2d6577b58f8236b21608ba28cc56ffa6'
        $sourceRel=$sourceBlob
        $smokeRunnerRel=$smokeRunnerBlob
    }
    foreach($path in $enginePins.Keys){if((GitValue $EngineRoot @('rev-parse',('HEAD:'+$path)))-ne $enginePins[$path]){throw "Reviewer pinned Engine blob changed: $path"}}
    Check 'All immutable E1/B.2/E3.2-E3.5 contract and corpus blob pins verified' $true ("pins="+$enginePins.Count)
    $cpins=[ordered]@{'Stage0/SharnouCompiler.ps1'=$compilerSourceBlob;'Tools/SharnouPEVerify.ps1'='42e547b1059e53e4b0ea0887bba7bfe9cddbbbec';'Tests/Test-PeDllExports.ps1'='a70e34cba094497484c706a4df9dd3f3e9baa7ff';'Tests/Test-PeDllHostInvocation.ps1'='edf838ad48246b7468e1469bea575866e8c56198';'Tests/Test-StringPointerLengthAbi.ps1'='2493ace307478e5bdbef105caf002d1b021253ae';'Test.ps1'='699eb04aefdf1149aa5807107ce351f8c2aae676'}
    foreach($path in $cpins.Keys){if((GitValue $CompilerRoot @('rev-parse',('HEAD:'+$path)))-ne $cpins[$path]){throw "Pinned Compiler source/test blob mismatch: $path"}}
    Check 'Pinned Compiler implementation and four regression sources verified' $true ("pins="+$cpins.Count)

    $dll=Join-Path $temp $dllName
    if(-not(Test-Path -LiteralPath $dll -PathType Leaf)){throw 'Downloaded production DLL missing from candidate package.'}
    $dllHash=ShaFile $dll;$dllBytes=(Get-Item -LiteralPath $dll).Length
    if($dllHash-ne $primary.dll_sha256 -or $dllBytes-ne [int64]$primary.dll_bytes){throw 'Downloaded DLL byte identity differs from PrimaryReport.'}
    [byte[]]$image=[IO.File]::ReadAllBytes($dll)
    $pe=AuditPe $image
    if($primary.pe_audit.sha256-ne $pe.sha256 -or $primary.pe_audit.machine-ne $pe.machine -or $primary.pe_audit.optionalHeader-ne $pe.optionalHeader -or $primary.pe_audit.exportFunctionCount-ne 1 -or $primary.pe_audit.runtimeFunctionCount-ne $pe.runtime_function_count -or @($primary.pe_audit.exports).Count-ne 1 -or $primary.pe_audit.exports[0].name-ne $pe.export_name){throw 'Primary PE audit fields differ from independent downloaded-byte PE parse.'}
    Check 'Independent PE parse reconciles the primary PE audit without using it as parser input' $true $pe.sha256
    Check 'Independently parsed downloaded DLL is exact AMD64 PE32+ and single-export image' ($pe.machine-eq '0x8664' -and $pe.optionalHeader-eq '0x020B' -and $pe.export_name-eq $exportName)
    Check 'Downloaded PE has no normal/delay/CLR imports' ($pe.directories.normal_import.rva-eq 0 -and $pe.directories.normal_import.size-eq 0 -and $pe.directories.delay_import.rva-eq 0 -and $pe.directories.delay_import.size-eq 0 -and $pe.directories.clr.rva-eq 0 -and $pe.directories.clr.size-eq 0)
    Check 'Downloaded PE exception directory and .pdata rows independently enumerated' ($pe.runtime_function_count-eq $pe.runtime_functions.Count) ("records="+$pe.runtime_function_count)
    $unwind=VerifyUnwind $image $pe $temp
    if($primary.unwind_audit.pdata_sha256-ne $unwind.pdata_sha256 -or $primary.unwind_audit.xdata_sha256-ne $unwind.xdata_sha256 -or $primary.unwind_audit.runtime_function_records-ne $unwind.runtime_function_records){throw 'Primary unwind audit differs from independently decoded downloaded PE unwind bytes.'}
    Check 'Independent unwind parse reconciles primary .pdata/.xdata audit on exact DLL bytes' $true ("records="+$unwind.runtime_function_records)
    Check 'Every actual downloaded .pdata/.xdata unwind record decoded and reconciled' ($unwind.runtime_function_records-eq $pe.runtime_function_count -and $unwind.decoded_unwind_records.Count-eq $pe.runtime_function_count) ("records="+$unwind.runtime_function_records)
    & (Join-Path $CompilerRoot 'Tools/SharnouPEVerify.ps1') -Path $dll -ImageKind DynamicLibrary *> (Join-Path $reviewCandidate 'downloaded-pe-verifier.log')
    if($LASTEXITCODE-ne 0){throw 'Pinned SharnouPEVerify independently rejected downloaded DLL.'}
    Check 'Pinned SharnouPEVerify accepts actual downloaded DLL bytes' $true 'PASS'
    $smokePath=Join-Path $reviewCandidate 'independent-native-smoke-replay.json'
    $smokeAttempted=$true
    & $smokeRunner -DllPath $dll -OutputJson $smokePath -ExpectedDllSha256 $dllHash
    $smokeReport=Get-Content -LiteralPath $smokePath -Raw|ConvertFrom-Json
    if($smokeReport.disposition-ne 'PASS_NATIVE_SMOKE' -or $smokeReport.call_count-ne 13 -or $smokeReport.passed-ne 13 -or $smokeReport.failed-ne 0 -or $smokeReport.full_221_matrix_performed-ne $false){throw 'Independent downloaded-DLL smoke replay did not pass exactly 13 calls.'}
    Check 'Independent downloaded DLL native smoke replay passes all 13 calls' ($smokeReport.call_count-eq 13 -and $smokeReport.passed-eq 13 -and $smokeReport.failed-eq 0) '13/13'

    $review=[ordered]@{
        schema='rea61b2-e35a-independent-review/1';disposition='PASS_E3_5A_DOWNLOADED_ARTIFACT_REVIEW'
        workflow_run_id=$env:GITHUB_RUN_ID;engine_head=$engineHead;compiler_head=$compilerHead
        primary_candidate_zip_sha256=(ShaFile $PackageZip);primary_candidate_zip_bytes=(Get-Item -LiteralPath $PackageZip).Length
        zip_crc=$crc;manifest_rows=$rows.Count;downloaded_dll_sha256=$dllHash;downloaded_dll_bytes=$dllBytes
        independently_parsed_pe=$pe;independently_decoded_unwind=$unwind
        checks=$checks.ToArray();check_count=$checks.Count;passed=$checks.Count;failed=0
        native_execution_performed=$true;native_smoke_invocations=13;independent_native_smoke_replay='13/13';full_221_matrix_performed=$false;e3_5_a_compile_pe_qualified=$true;e3_5_a_native_smoke_qualified=$true;e3_5_b_primary_qualified=$false;e3_5_accepted=$false;e3_aggregate_accepted=$false;e4_authorized=$false
    }
    [IO.File]::WriteAllText((Join-Path $reviewCandidate 'IndependentReview.json'),($review|ConvertTo-Json -Depth 30),$utf8)
    $pack=MakeReviewPackage $reviewCandidate
    Write-Host ("E3.5-A INDEPENDENT DOWNLOAD REVIEW PASS {0}/{0}; DLL_SHA256={1}; manifest={2}" -f $checks.Count,$dllHash,$rows.Count)
    Write-Host ("REVIEW_ZIP={0}" -f $pack.path)
}catch{
    $fail=[ordered]@{
        schema='rea61b2-e35a-independent-review/1';disposition='REVISE_E3_5A_INDEPENDENT_REVIEW_FAILED'
        error=[string]$_.Exception.Message;script_line=[int]$_.InvocationInfo.ScriptLineNumber
        checks=$checks.ToArray();check_count=$checks.Count;passed=@($checks|Where-Object{$_.passed}).Count;failed=1
        native_execution_performed=$smokeAttempted;native_smoke_invocations=0;full_221_matrix_performed=$false;e3_5_a_compile_pe_qualified=$false;e3_5_a_native_smoke_qualified=$false;e3_5_b_primary_qualified=$false;e3_5_accepted=$false;e3_aggregate_accepted=$false;e4_authorized=$false
    }
    try{
        [IO.File]::WriteAllText((Join-Path $reviewCandidate 'IndependentReview.json'),($fail|ConvertTo-Json -Depth 20),$utf8)
        $null=MakeReviewPackage $reviewCandidate
    }catch{Write-Warning ("Could not package review failure record: "+$_.Exception.Message)}
    Write-Error ("E3.5-A independent downloaded review failed: "+$_.Exception.Message)
    exit 1
}finally{
    if(Test-Path -LiteralPath $temp){Remove-Item -LiteralPath $temp -Recurse -Force}
}
