[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$CompilerRoot,
    [Parameter(Mandatory=$true)][string]$EngineRoot,
    [Parameter(Mandatory=$true)][string]$EvidenceRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$CompilerRoot=[IO.Path]::GetFullPath($CompilerRoot)
$EngineRoot=[IO.Path]::GetFullPath($EngineRoot)
$EvidenceRoot=[IO.Path]::GetFullPath($EvidenceRoot)
$candidate=Join-Path $EvidenceRoot 'candidate'
$logs=Join-Path $candidate 'logs'
$sourceRelative='tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Lexer-Response-Probe.sharnou'
$fixture=Join-Path $EngineRoot $sourceRelative
$smokeRunnerRelative='tests/rea6-1b2/e3-5/Invoke-Rea61B2E35NativeSmoke.ps1'
$smokeRunner=Join-Path $EngineRoot $smokeRunnerRelative
$nativeSmokeAttempted=$false
$dllName='SharnouRea61B2LexerResponseV1.dll'
$exportName='SharnouRea61B2LexerResponseV1'
$dllPath=Join-Path $candidate $dllName
$package=Join-Path $EvidenceRoot 'REA6.1B.2-E3.5-A-Candidate.zip'
$utf8=[Text.UTF8Encoding]::new($false)
$checks=[Collections.Generic.List[object]]::new()
$suites=[Collections.Generic.List[object]]::new()
$engineBase='5eed994db4438884a4b8e33f05e2f1f0539fc526'
$compilerPin='915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
$compilerSourceBlob='23d0dd2a99093f25abae5cc4bf1829f7f0e6a469'
$fixtureBlobExpected='e378cfb55afb80235c96c005eb5993a8992a658c'
New-Item -ItemType Directory -Path $candidate,$logs -Force|Out-Null

function Check([string]$Name,[bool]$Passed,[string]$Detail=''){
    $checks.Add([pscustomobject]@{name=$Name;passed=$Passed;detail=$Detail})
    if(-not $Passed){throw "E3.5-A check failed: $Name $Detail"}
}
function ShaBytes([byte[]]$Bytes){
    $h=[Security.Cryptography.SHA256]::Create()
    try{return ([BitConverter]::ToString($h.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant()}
    finally{$h.Dispose()}
}
function ShaFile([string]$Path){return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
function GitValue([string]$Root,[string[]]$GitArguments){
    $v=& git -C $Root @GitArguments
    if($LASTEXITCODE-ne 0){throw "git failed: $($GitArguments -join ' ')"}
    return ([string]$v).Trim()
}
function U16([byte[]]$b,[int]$o){
    if($o-lt 0 -or ($o+2)-gt $b.Length){throw 'PE U16 bounds.'}
    return [BitConverter]::ToUInt16($b,$o)
}
function U32([byte[]]$b,[int]$o){
    if($o-lt 0 -or ($o+4)-gt $b.Length){throw 'PE U32 bounds.'}
    return [BitConverter]::ToUInt32($b,$o)
}
function RvaOffset([uint64]$r,[uint64]$n,$sections,[int]$length){
    foreach($s in $sections){
        if($r-ge $s.rva -and ($r+$n)-le ($s.rva+$s.rawSize)){
            $p=[uint64]$s.rawPointer+($r-$s.rva)
            if(($p+$n)-gt [uint64]$length){throw 'PE RVA exceeds file.'}
            return [int]$p
        }
    }
    throw ('PE RVA has no raw backing: 0x{0:X8}' -f $r)
}
function PeAudit([byte[]]$b){
    if($b.Length-lt 512 -or $b[0]-ne 0x4D -or $b[1]-ne 0x5A){throw 'MZ header invalid.'}
    $pe=[int](U32 $b 0x3C)
    if($pe-lt 0 -or ($pe+24)-gt $b.Length -or $b[$pe]-ne 0x50 -or $b[$pe+1]-ne 0x45){throw 'PE signature invalid.'}
    $machine=U16 $b ($pe+4);$count=U16 $b ($pe+6);$optsize=U16 $b ($pe+20);$characteristics=U16 $b ($pe+22);$opt=$pe+24
    if($machine-ne 0x8664 -or $optsize-lt 240 -or ($opt+$optsize)-gt $b.Length -or (U16 $b $opt)-ne 0x20B -or (U32 $b ($opt+108))-lt 16){throw 'Expected AMD64 PE32+ with at least 16 data directories.'}
    if(-not($characteristics-band 0x2000)){throw 'PE image is not marked DLL.'}
    $sectionAt=$opt+$optsize
    if(($sectionAt+$count*40)-gt $b.Length){throw 'PE section table truncated.'}
    $sections=[Collections.Generic.List[object]]::new()
    for($i=0;$i-lt $count;$i++){
        $h=$sectionAt+$i*40;$raw=[uint64](U32 $b ($h+16));$ptr=[uint64](U32 $b ($h+20))
        if(($ptr+$raw)-gt [uint64]$b.Length){throw 'PE raw section exceeds file.'}
        $sections.Add([pscustomobject]@{name=[Text.Encoding]::ASCII.GetString($b,$h,8).Trim([char[]]@(0));rva=[uint64](U32 $b ($h+12));rawSize=$raw;rawPointer=$ptr;virtualSize=[uint64](U32 $b ($h+8));flags=[uint32](U32 $b ($h+36))})
    }
    $dirs=[ordered]@{
        export=@{rva=[uint64](U32 $b ($opt+112));size=[uint64](U32 $b ($opt+116))}
        normal_import=@{rva=[uint64](U32 $b ($opt+120));size=[uint64](U32 $b ($opt+124))}
        exception=@{rva=[uint64](U32 $b ($opt+136));size=[uint64](U32 $b ($opt+140))}
        delay_import=@{rva=[uint64](U32 $b ($opt+216));size=[uint64](U32 $b ($opt+220))}
        clr=@{rva=[uint64](U32 $b ($opt+224));size=[uint64](U32 $b ($opt+228))}
    }
    if($dirs.export.rva-eq 0 -or $dirs.export.size-lt 40){throw 'PE export directory missing.'}
    foreach($n in @('normal_import','delay_import','clr')){
        if(($dirs[$n].rva-eq 0)-ne($dirs[$n].size-eq 0)){throw "$n directory RVA/size mismatch."}
        if($dirs[$n].rva-ne 0){throw "PE contains prohibited $n directory."}
    }
    $eo=RvaOffset $dirs.export.rva 40 $sections $b.Length
    $fc=[int](U32 $b ($eo+20));$nc=[int](U32 $b ($eo+24))
    if($fc-lt 1 -or $fc-gt 4096 -or $nc-lt 1 -or $nc-gt 4096){throw 'Export table count outside audit bound.'}
    $fo=RvaOffset ([uint64](U32 $b ($eo+28))) ([uint64](4*$fc)) $sections $b.Length
    $no=RvaOffset ([uint64](U32 $b ($eo+32))) ([uint64](4*$nc)) $sections $b.Length
    $oo=RvaOffset ([uint64](U32 $b ($eo+36))) ([uint64](2*$nc)) $sections $b.Length
    $exports=[Collections.Generic.List[object]]::new()
    for($i=0;$i-lt $nc;$i++){
        $nr=[uint64](U32 $b ($no+4*$i));$np=RvaOffset $nr 1 $sections $b.Length;$limit=$b.Length
        foreach($sec in $sections){if($nr-ge $sec.rva -and $nr-lt ($sec.rva+$sec.rawSize)){$limit=[int]($sec.rawPointer+$sec.rawSize);break}}
        $end=$np;while($end-lt $limit -and $b[$end]-ne 0){$end++}
        if($end-eq $limit){throw 'Export name unterminated.'}
        $name=[Text.Encoding]::ASCII.GetString($b,$np,$end-$np);$ord=U16 $b ($oo+2*$i)
        if($ord-ge $fc){throw 'Export ordinal outside function table.'}
        $fr=[uint64](U32 $b ($fo+4*$ord))
        if($fr-ge $dirs.export.rva -and $fr-lt ($dirs.export.rva+$dirs.export.size)){throw 'Forwarded exports prohibited.'}
        $backed=$false;$exec=$false;$secName=''
        foreach($sec in $sections){
            if($fr-ge $sec.rva -and $fr-lt ($sec.rva+$sec.rawSize)){
                $backed=$true
                if($sec.flags-band 0x20000000){$exec=$true;$secName=$sec.name}
            }
        }
        if(-not $backed -or -not $exec){throw "Export $name is not backed by executable image bytes."}
        $exports.Add([pscustomobject]@{name=$name;rva=$fr;section=$secName})
    }
    if($fc-ne 1 -or $nc-ne 1 -or $exports.Count-ne 1 -or $exports[0].name-ne $exportName){throw "Expected exactly one export named $exportName."}
    if($dirs.exception.rva-eq 0 -or $dirs.exception.size-lt 12 -or ($dirs.exception.size%12)-ne 0){throw 'AMD64 exception directory missing or malformed.'}
    $pdata=RvaOffset $dirs.exception.rva $dirs.exception.size $sections $b.Length
    $runtimeCount=[int]($dirs.exception.size/12);$priorEnd=[uint64]0
    $runtime=[Collections.Generic.List[object]]::new()
    for($i=0;$i-lt $runtimeCount;$i++){
        $o=$pdata+12*$i;$begin=[uint64](U32 $b $o);$finish=[uint64](U32 $b ($o+4));$unwind=[uint64](U32 $b ($o+8))
        if($begin-ge $finish -or ($i-gt 0 -and $begin-lt $priorEnd) -or $unwind-eq 0){throw "Invalid/overlapping RUNTIME_FUNCTION row $i."}
        $covered=$false
        foreach($sec in $sections){if($begin-ge $sec.rva -and $finish-le ($sec.rva+$sec.rawSize) -and ($sec.flags-band 0x20000000)){$covered=$true}}
        if(-not $covered){throw "RUNTIME_FUNCTION row $i is not wholly executable-backed."}
        $null=RvaOffset $unwind 4 $sections $b.Length
        $runtime.Add([pscustomobject]@{index=$i;begin_rva=$begin;end_rva=$finish;unwind_rva=$unwind})
        $priorEnd=$finish
    }
    return [pscustomobject]@{
        bytes=$b.Length;sha256=(ShaBytes $b);machine=('0x{0:X4}' -f $machine);optionalHeader=('0x{0:X4}' -f (U16 $b $opt))
        imageCharacteristics=('0x{0:X4}' -f $characteristics);isDll=$true;sections=$sections.ToArray()
        directories=$dirs;exports=$exports.ToArray();exportFunctionCount=$fc;exportNameCount=$nc
        runtimeFunctionCount=$runtimeCount;runtimeFunctions=$runtime.ToArray()
    }
}
function DecodeUnwindRecord([byte[]]$Image,[int]$Offset,[int]$Rva,[int]$ImageLength){
    if($Offset-lt 0 -or ($Offset+4)-gt $ImageLength){throw 'UNWIND_INFO header out of bounds.'}
    $version=[int]($Image[$Offset]-band 7);$flags=[int]($Image[$Offset]-shr 3)
    $prolog=[int]$Image[$Offset+1];$slots=[int]$Image[$Offset+2]
    $frameReg=[int]($Image[$Offset+3]-band 15);$frameOff=[int](($Image[$Offset+3]-shr 4)-band 15)
    if($version-ne 1 -or $flags-ne 0){throw "Unsupported UNWIND_INFO version/flags v=$version flags=$flags."}
    if(($Offset+4+2*$slots)-gt $ImageLength){throw 'UNWIND_INFO code array truncated.'}
    $codes=[Collections.Generic.List[object]]::new();$operations=[Collections.Generic.List[object]]::new()
    $idx=0;$stackBytes=[int64]0;$nonvol=@(3,5,6,7,12,13,14,15);$sawFrame=$false;$previousCodeOffset=$prolog+1
    while($idx-lt $slots){
        $co=[int]$Image[$Offset+4+2*$idx];$opbyte=[int]$Image[$Offset+5+2*$idx]
        $op=$opbyte-band 15;$info=($opbyte-shr 4)-band 15
        if($co-gt $prolog){throw "UNWIND_CODE offset exceeds prologue at slot $idx."};if($codes.Count-gt 0 -and $co-gt $previousCodeOffset){throw 'UNWIND_CODE slots are not in descending prologue-offset order.'};$previousCodeOffset=$co
        $extra=0;$operation=''
        switch($op){
            0 { $operation='UWOP_PUSH_NONVOL';if($info-notin $nonvol){throw 'UWOP_PUSH_NONVOL uses volatile/invalid register.'};$stackBytes+=8 }
            1 {
                $operation='UWOP_ALLOC_LARGE'
                if($info-eq 0){$extra=1;if(($idx+1)-ge $slots){throw 'UWOP_ALLOC_LARGE short form missing operand.'};$amount=[int64](U16 $Image ($Offset+4+2*($idx+1)))*8}
                elseif($info-eq 1){$extra=2;if(($idx+2)-ge $slots){throw 'UWOP_ALLOC_LARGE far form missing operands.'};$amount=[int64](U32 $Image ($Offset+4+2*($idx+1)))/1}
                else{throw 'UWOP_ALLOC_LARGE OpInfo invalid.'}
                if($amount-le 0 -or ($amount%8)-ne 0){throw 'UWOP_ALLOC_LARGE size invalid.'};$stackBytes+=$amount
            }
            2 { $operation='UWOP_ALLOC_SMALL';$amount=[int64]($info*8+8);$stackBytes+=$amount }
            3 { $operation='UWOP_SET_FPREG';if($info-ne 0 -or $frameReg-notin $nonvol -or $sawFrame){throw 'UWOP_SET_FPREG frame register metadata invalid or duplicated.'};$sawFrame=$true }
            4 { $operation='UWOP_SAVE_NONVOL';$extra=1;if($info-notin $nonvol -or ($idx+1)-ge $slots){throw 'UWOP_SAVE_NONVOL invalid.'} }
            5 { $operation='UWOP_SAVE_NONVOL_FAR';$extra=2;if($info-notin $nonvol -or ($idx+2)-ge $slots){throw 'UWOP_SAVE_NONVOL_FAR invalid.'} }
            8 { $operation='UWOP_SAVE_XMM128';$extra=1;if($info-lt 6 -or ($idx+1)-ge $slots){throw 'UWOP_SAVE_XMM128 invalid.'} }
            9 { $operation='UWOP_SAVE_XMM128_FAR';$extra=2;if($info-lt 6 -or ($idx+2)-ge $slots){throw 'UWOP_SAVE_XMM128_FAR invalid.'} }
            10 { $operation='UWOP_PUSH_MACHFRAME';if($info-gt 1){throw 'UWOP_PUSH_MACHFRAME OpInfo invalid.'};$stackBytes+=($(if($info-eq 0){40}else{48})) }
            default { throw "Reserved/unsupported AMD64 unwind opcode $op." }
        }
        $codes.Add([pscustomobject]@{slot=$idx;codeOffset=$co;opcode=$op;opInfo=$info;operation=$operation;extraSlots=$extra})
        $operations.Add([pscustomobject]@{opcode=$operation;op_info=$info;code_offset=$co})
        $idx+=1+$extra
    }
    if(($frameReg-eq 0 -and $frameOff-ne 0) -or ($frameReg-ne 0 -and -not $sawFrame)){throw 'UNWIND_INFO frame-register/offset metadata is inconsistent with its opcode stream.'}
    $unpadded=4+2*$slots;$size=([int]([Math]::Ceiling($unpadded/4.0)))*4
    if(($Offset+$size)-gt $ImageLength){throw 'Padded UNWIND_INFO exceeds .xdata.'}
    $record=[byte[]]::new($size);[Array]::Copy($Image,$Offset,$record,0,$size)
    return [pscustomobject]@{rva=$Rva;offset=$Offset;version=$version;flags=$flags;prologue_size=$prolog;count_of_codes=$slots;frame_register=$frameReg;frame_offset=$frameOff;operations=$operations.ToArray();slots=$codes.ToArray();stack_effect_bytes=$stackBytes;record_size_bytes=$size;bytes_hex=([BitConverter]::ToString($record)).Replace('-','').ToLowerInvariant();sha256=(ShaBytes $record)}
}
function Verify-Unwind([byte[]]$Image,$Pe,[string]$Root,[string]$EngineHead){
    $stem=$dllName
    $linkPath=Join-Path $Root ($stem+'.unwind-linkmap.json')
    $infoPath=Join-Path $Root ($stem+'.unwindinfo.json')
    $binPath=Join-Path $Root ($stem+'.unwindinfo.bin')
    foreach($p in @($linkPath,$infoPath,$binPath)){if(-not(Test-Path -LiteralPath $p -PathType Leaf)){throw "Unwind sidecar missing: $p"}}
    $link=Get-Content -LiteralPath $linkPath -Raw|ConvertFrom-Json
    $info=Get-Content -LiteralPath $infoPath -Raw|ConvertFrom-Json
    [byte[]]$bin=[IO.File]::ReadAllBytes($binPath)
    $dllHash=ShaBytes $Image
    Check 'Unwind linkmap binds exact DLL bytes and source commit' ($link.pe_sha256-eq $dllHash -and $link.source_commit-eq $EngineHead)
    Check 'Unwind binary metadata hash/size/profile are bound' ($info.encoder_profile-eq 'AMD64_UNWIND_INFO_V1_FLAGS_ZERO' -and $info.binary_size_bytes-eq $bin.Length -and $info.binary_sha256-eq (ShaBytes $bin) -and $info.records_dword_aligned)
    Check 'Unwind linkmap exception directory equals actual PE directory' ($link.machine-eq 'AMD64' -and $link.exception_directory.rva-eq $Pe.directories.exception.rva -and $link.exception_directory.size-eq $Pe.directories.exception.size -and $link.exception_directory.record_count-eq $Pe.runtimeFunctionCount)
    $pd=$link.pdata_section;$xd=$link.xdata_section
    if($pd.rva-ne $Pe.directories.exception.rva -or $pd.virtual_size-ne $Pe.directories.exception.size){throw 'Unwind .pdata section range differs from exception directory.'}
    $po=RvaOffset ([uint64]$pd.rva) ([uint64]$pd.virtual_size) $Pe.sections $Image.Length
    $xo=RvaOffset ([uint64]$xd.rva) ([uint64]$xd.virtual_size) $Pe.sections $Image.Length
    [byte[]]$pdata=[byte[]]::new([int]$pd.virtual_size);[byte[]]$xdata=[byte[]]::new([int]$xd.virtual_size)
    [Array]::Copy($Image,$po,$pdata,0,$pdata.Length);[Array]::Copy($Image,$xo,$xdata,0,$xdata.Length)
    Check 'Actual .pdata section hash matches linkmap and runtime table' ((ShaBytes $pdata)-eq $pd.sha256 -and (ShaBytes $pdata)-eq $link.runtime_function_table_sha256)
    Check 'Actual .xdata section hash matches PE linkmap and unwind sidecar bytes' ((ShaBytes $xdata)-eq $xd.sha256 -and (ShaBytes $xdata)-eq $link.unwind_payload_sha256 -and (ShaBytes $xdata)-eq (ShaBytes $bin))
    $functions=@($link.functions);$records=@($info.records)
    if($functions.Count-ne $Pe.runtimeFunctionCount -or $records.Count-ne $Pe.runtimeFunctionCount -or $info.record_count-ne $Pe.runtimeFunctionCount){throw 'PE runtime records, linkmap functions and decoded sidecar count differ.'}
    $decoded=[Collections.Generic.List[object]]::new()
    $coveredXdata=[Collections.Generic.HashSet[int]]::new()
    for($i=0;$i-lt $Pe.runtimeFunctionCount;$i++){
        $fr=$Pe.runtimeFunctions[$i];$f=$functions[$i];$u=$records[$i]
        if($f.runtime_function_index-ne $i -or $f.begin_rva-ne $fr.begin_rva -or $f.end_rva-ne $fr.end_rva -or $f.unwind_rva-ne $fr.unwind_rva){throw "Linkmap row $i does not match actual .pdata."}
        if($u.record_size_bytes-lt 4 -or $f.unwind_size_bytes-ne $u.record_size_bytes -or $f.symbol-ne $u.symbol){throw "UNWIND_INFO record size/symbol mismatch at row $i."}
        if($fr.unwind_rva-lt $xd.rva -or ($fr.unwind_rva+$u.record_size_bytes)-gt ($xd.rva+$xd.virtual_size)){throw "UNWIND_INFO RVA lies outside .xdata for row $i."}
        $sideOffset=[int]($fr.unwind_rva-$xd.rva)
        $actual=DecodeUnwindRecord $xdata $sideOffset ([int]$fr.unwind_rva) $xdata.Length
        if($actual.record_size_bytes-ne $u.record_size_bytes -or $actual.bytes_hex-ne $u.unwind_info_hex -or $actual.sha256-ne $u.unwind_info_sha256 -or $actual.count_of_codes-ne $u.count_of_codes -or $actual.prologue_size-ne $u.prologue_size -or $actual.frame_register-ne $u.frame_register -or $actual.frame_offset-ne $u.frame_offset){throw "Decoded PE UNWIND_INFO bytes conflict with compiler sidecar at row $i."}
        $ops=@($u.operation_records|ForEach-Object{$_.opcode})
        $decodedOps=@($actual.operations|ForEach-Object{$_.opcode})
        if(($ops -join '|')-ne($decodedOps -join '|')){throw "Decoded unwind opcodes conflict with sidecar at row $i."}
        for($j=$sideOffset;$j-lt($sideOffset+$actual.record_size_bytes);$j++){if(-not $coveredXdata.Add($j)){throw 'Overlapping .xdata unwind records.'}}
        $decoded.Add($actual)
    }
    for($byteIndex=0;$byteIndex-lt $xdata.Length;$byteIndex++){if(-not $coveredXdata.Contains($byteIndex) -and $xdata[$byteIndex]-ne 0){throw "Non-zero unaccounted .xdata byte at offset $byteIndex."}}
    foreach($f in $functions){if($f.unwind_size_bytes-lt 4){throw 'Unwind record unexpectedly small.'}}
    Check 'Every actual .pdata function record has independently decoded .xdata UNWIND_INFO' ($decoded.Count-eq $Pe.runtimeFunctionCount) ("records="+$decoded.Count)
    Check 'Decoded UNWIND_INFO ranges do not overlap and every linked record is represented' ($coveredXdata.Count-gt 0 -and $functions.Count-eq $decoded.Count)
    return [pscustomobject]@{
        runtime_function_records=$decoded.Count
        decoded_unwind_records=$decoded.ToArray()
        pdata_sha256=(ShaBytes $pdata);xdata_sha256=(ShaBytes $xdata);unwind_binary_sha256=(ShaBytes $bin)
        xdata_bytes=$xdata.Length;covered_xdata_bytes=$coveredXdata.Count
    }
}
function Run-Suite([string]$Name,[string]$Relative,[int]$Expected){
    $path=Join-Path $CompilerRoot ($Relative.Replace('/',[IO.Path]::DirectorySeparatorChar));$log=Join-Path $logs ($Name+'.log')
    if(-not(Test-Path -LiteralPath $path -PathType Leaf)){throw "Missing Compiler suite $Relative"}
    $global:LASTEXITCODE=0;$output=@(& $path *>&1);$exit=[int]$global:LASTEXITCODE
    $txt=(($output|ForEach-Object{[string]$_})-join [Environment]::NewLine)
    [IO.File]::WriteAllText($log,$txt+[Environment]::NewLine,$utf8)
    $passed=@($output|Where-Object{([string]$_)-match '^\s*PASS:'}).Count;$failed=@($output|Where-Object{([string]$_)-match '^\s*FAIL:'}).Count
    if($Name-eq 'stage7a'){
        $m=[regex]::Match($txt,'Stage 7A tests:\s+(\d+) passed,\s+(\d+) failed,\s+(\d+) total\.')
        if($m.Success){$passed=[int]$m.Groups[1].Value;$failed=[int]$m.Groups[2].Value}
    }
    $ok=($exit-eq 0 -and $passed-eq $Expected -and $failed-eq 0)
    $suites.Add([pscustomobject]@{name=$Name;path=$Relative;expected=$Expected;passed=$passed;failed=$failed;exitCode=$exit;passedAll=$ok;log=('logs/'+$Name+'.log')})
    if(-not $ok){throw "Compiler suite $Name failed $passed/$Expected (failed=$failed exit=$exit)"}
}
function New-ManifestAndZip {
    $manifest=Join-Path $candidate 'evidence-manifest.tsv'
    if(Test-Path -LiteralPath $manifest){Remove-Item -LiteralPath $manifest -Force}
    $prefix=$candidate.TrimEnd([char[]]@([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar))+[IO.Path]::DirectorySeparatorChar
    $rows=[Collections.Generic.List[string]]::new()
    foreach($f in (Get-ChildItem -LiteralPath $candidate -File -Recurse|Sort-Object FullName)){
        if($f.FullName-eq $manifest){continue}
        $rel=$f.FullName.Substring($prefix.Length).Replace('\','/')
        $rows.Add(('{0}{1}{2}{1}{3}' -f (ShaFile $f.FullName),[char]9,$f.Length,$rel))
    }
    [IO.File]::WriteAllLines($manifest,$rows,$utf8)
    if(Test-Path -LiteralPath $package){Remove-Item -LiteralPath $package -Force}
    [IO.Compression.ZipFile]::CreateFromDirectory($candidate,$package,[IO.Compression.CompressionLevel]::Optimal,$false)
    return [pscustomobject]@{path=$package;sha256=(ShaFile $package);bytes=(Get-Item -LiteralPath $package).Length;manifestRows=$rows.Count}
}

try{
    if($env:RUNNER_OS-ne 'Windows' -or $env:RUNNER_ARCH-ne 'X64' -or -not [Environment]::Is64BitProcess -or -not [Environment]::Is64BitOperatingSystem){throw 'E3.5-A requires Windows AMD64.'}
    if([Environment]::OSVersion.Version.Build-ne 20348){throw 'E3.5-A requires Windows Server 2022 build 20348.'}
    $engineHead=GitValue $EngineRoot @('rev-parse','HEAD');$compilerHead=GitValue $CompilerRoot @('rev-parse','HEAD')
    if($engineHead-ne $env:GITHUB_SHA){throw 'Engine HEAD differs from exact GITHUB_SHA.'}
    if($compilerHead-ne $compilerPin){throw 'Compiler commit differs from pinned exact commit.'}
    & git -C $EngineRoot merge-base --is-ancestor $engineBase $engineHead
    if($LASTEXITCODE-ne 0){throw 'Engine source head is not descended from accepted E3.4 implementation anchor.'}
    Check 'Exact workflow Engine SHA and E3.4 accepted ancestry' $true $engineHead
    Check 'Exact accepted Compiler pin' ($compilerHead-eq $compilerPin) $compilerHead

    $enginePins=[ordered]@{
        'docs/Implementation/REA6.1B.2-E3.5-Production-Token-Serialization-and-Response-Envelope-Integration.md'='f0280c70910cfb200bf0f26d72c9c7a2690e8e92'
        'docs/Implementation/REA6.1B.2-Byte-Lexer-Specification.md'='9dda2201278926827ca2eb70adc452b47baa0b13'
        'tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Production-Token-Response-Qualification.json'='f38f6fc01d3cbc13f6ed3bd76cb4d3e86abdca33'
        'docs/Implementation/REA6.1B.2-E3.5-A-Production-Response-Compile-PE-Qualification.md'='747ab3ce5737e49a0fbd60d624b8f57515cf7555'
        'tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-A-Compile-PE-Qualification.json'='346a6661ffdc4d3552d1befe66e39f0092ab0d26'
        'tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Production-Response-Cases.json'='df8936c9ac6c9cff0d479753247c07bc4154202c'
        $smokeRunnerRelative='8de783286f67aa0603235ab37d156a34bf419667'
        'docs/Implementation/REA6.1B.2-Native-Response-Envelope-v1.md'='4ade25b5eb85c73da2054852eb9e110bdb67b305'
        'tests/rea6-1b2/REA6.1B.2-Response-Envelope-v1.json'='757bcec391ad4409bad00b2b11bb3bd1aec3bc92'
        'tests/rea6-1b2/REA6.1B.2-Lexer-Contract.json'='f337576204d06726cddb3a6cef5f7a3b48c770b2'
        'tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json'='02a0ee8daa291e560890ebfb3e25865205bb5bec'
        'tests/rea6-1b2/e3-2/REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json'='cc3582e27c454570530cf370e472b001343bc017'
        'tests/rea6-1b2/e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Cases.json'='8d6351773aeee31c3b46d8fecc97785fce149d46'
        'tests/rea6-1b2/e3-4/REA6.1B.2-E3.4-Punctuation-Operators-Directives-Cases.json'='859f15d7aa1a51db3616dd627e903e334f0439ee'
        'tests/rea6-1b2/e3-4/REA6.1B.2-E3.4-Punctuation-Operators-Directives-Probe.sharnou'='cc94978942cbfafafb12200e66ca13df3c3e8283'
        'docs/Implementation/REA6.1B.2-E3.4-Punctuation-Operators-Directives.md'='8fe56c4e2d6577b58f8236b21608ba28cc56ffa6'
        $sourceRelative=$fixtureBlobExpected
    }
    foreach($path in $enginePins.Keys){
        $actual=GitValue $EngineRoot @('rev-parse',('HEAD:'+$path))
        Check ("Frozen Engine blob "+$path) ($actual-eq $enginePins[$path]) $actual
    }
    $compilerPins=[ordered]@{
        'Stage0/SharnouCompiler.ps1'=$compilerSourceBlob
        'Tools/SharnouPEVerify.ps1'='42e547b1059e53e4b0ea0887bba7bfe9cddbbbec'
        'Tests/Test-PeDllExports.ps1'='a70e34cba094497484c706a4df9dd3f3e9baa7ff'
        'Tests/Test-PeDllHostInvocation.ps1'='edf838ad48246b7468e1469bea575866e8c56198'
        'Tests/Test-StringPointerLengthAbi.ps1'='2493ace307478e5bdbef105caf002d1b021253ae'
        'Test.ps1'='699eb04aefdf1149aa5807107ce351f8c2aae676'
    }
    foreach($path in $compilerPins.Keys){
        $actual=GitValue $CompilerRoot @('rev-parse',('HEAD:'+$path))
        Check ("Pinned Compiler blob "+$path) ($actual-eq $compilerPins[$path]) $actual
    }

    if(-not(Test-Path -LiteralPath $fixture -PathType Leaf)){throw 'Frozen E3.5 production source missing.'}
    $src=[IO.File]::ReadAllText($fixture);$entry='export fn '+$exportName+'(string input_source, string output_response)'
    Check 'One and only one public production export' (([regex]::Matches($src,'(?m)^\s*export\s+fn\s+')).Count-eq 1 -and $src.Contains($entry))
    $entryStart=$src.IndexOf($entry)
    $bodyStart=$src.IndexOf('{',$entryStart)
    $entryBody=$src.Substring($bodyStart)
    $inputNull=$entryBody.IndexOf('sh_string_is_null(input_source)')
    $outputNull=$entryBody.IndexOf('sh_string_is_null(output_response)')
    $capacity=$entryBody.IndexOf('sh_string_length(output_response)')
    $pointerGuard=$entryBody.IndexOf('if (pointer_is_null == 1)')
    $capacityGuard=$entryBody.IndexOf('if (output_capacity < 36)')
    $prefix=$entryBody.Substring(0,$capacity)
    Check 'Both raw String pointers are observed before either String length or capacity' ($entryStart-ge 0 -and $inputNull-ge 0 -and $outputNull-ge 0 -and $capacity-gt $inputNull -and $capacity-gt $outputNull -and -not $prefix.Contains('sh_span_read_u8_at') -and -not $prefix.Contains('sh_span_write_u8'))
    Check 'Both pointer-null checks are performed exactly once at entry' (([regex]::Matches($src,'sh_string_is_null\(')).Count-eq 2)
    Check 'Null rejection and 36-byte capacity precedence are explicit' ($pointerGuard-gt $outputNull -and $capacityGuard-gt $capacity)
    Check 'Scanner has dry-preflight, diagnostic-header and token-emission modes' ($src.Contains('ReaE35ScanPreflight(input_source, output_response)') -and $src.Contains('ReaE35ScanDiagnostic(input_source, output_response)') -and $src.Contains('ReaE35ScanEmit(input_source, output_response)'))
    Check 'All three private passes preserve the four-slot two-String Win64 ABI' ($src.Contains('fn ReaE35ScanPreflight(string input, string output)') -and $src.Contains('fn ReaE35ScanDiagnostic(string input, string output)') -and $src.Contains('fn ReaE35ScanEmit(string input, string output)') -and -not $src.Contains('string output, int scan_mode'))
    Check 'SHL1 magic, diagnostic translation, source/record/response bounds are explicit' ($src.Contains('827082835') -and $src.Contains('shl1_diagnostic = 1') -and $src.Contains('shl1_diagnostic = 2') -and $src.Contains('shl1_diagnostic = 3') -and $src.Contains('shl1_diagnostic = 4') -and $src.Contains('1048576') -and $src.Contains('100000') -and $src.Contains('4194304'))
    Check 'Production writes 24-byte records at offset 36 and commits success header after the second pass' ($src.Contains('token_offset = 36 + output_offset') -and $src.IndexOf('ReaE35ScanEmit(input_source, output_response)')-lt $src.LastIndexOf('ReaE35WriteU32(output_response, 0, 827082835)'))
    Copy-Item -LiteralPath $fixture -Destination (Join-Path $candidate 'REA6.1B.2-E3.5-Lexer-Response-Probe.sharnou') -Force
    if(-not(Test-Path -LiteralPath $smokeRunner -PathType Leaf)){throw 'Frozen A native smoke runner missing.'}
    Copy-Item -LiteralPath $smokeRunner -Destination (Join-Path $candidate 'Invoke-Rea61B2E35NativeSmoke.ps1') -Force
    [IO.File]::WriteAllText((Join-Path $candidate 'compiler-pin.json'),(@{repository='Sharnou/Sharnou-Compiler';commit=$compilerPin;source_blob=$compilerSourceBlob}|ConvertTo-Json),$utf8)
    foreach($pair in @(
        @('docs/Implementation/REA6.1B.2-E3.5-A-Production-Response-Compile-PE-Qualification.md','REA6.1B.2-E3.5-A-Specification.md'),
        @('tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-A-Compile-PE-Qualification.json','REA6.1B.2-E3.5-A-Matrix.json')
    )){
        Copy-Item -LiteralPath (Join-Path $EngineRoot $pair[0]) -Destination (Join-Path $candidate $pair[1]) -Force
    }

    Run-Suite 'pe-dll-exports' 'Tests/Test-PeDllExports.ps1' 26
    Run-Suite 'pe-dll-host-invocation' 'Tests/Test-PeDllHostInvocation.ps1' 33
    Run-Suite 'string-pointer-length-abi' 'Tests/Test-StringPointerLengthAbi.ps1' 11
    Run-Suite 'stage7a' 'Test.ps1' 23
    $suiteTotal=0;foreach($s in $suites){$suiteTotal+=[int]$s.passed}
    Check 'Inherited Compiler regressions exactly 93/93' ($suiteTotal-eq 93 -and $suites.Count-eq 4) "$suiteTotal/93"
    & (Join-Path $CompilerRoot 'Stage0/SharnouCompiler.ps1') -Source $fixture -Output $dllPath -OutputKind DynamicLibrary *> (Join-Path $logs 'sharnou-compiler.log')
    if($LASTEXITCODE-ne 0 -or -not(Test-Path -LiteralPath $dllPath -PathType Leaf)){throw 'Pinned Sharnou Compiler failed to emit the production response DLL.'}
    & (Join-Path $CompilerRoot 'Tools/SharnouPEVerify.ps1') -Path $dllPath -ImageKind DynamicLibrary *> (Join-Path $logs 'pe-verifier.log')
    if($LASTEXITCODE-ne 0){throw 'Pinned SharnouPEVerify rejected the production response DLL.'}
    [byte[]]$image=[IO.File]::ReadAllBytes($dllPath);$pe=PeAudit $image
    Check 'Actual emitted PE is AMD64 PE32+ DLL' ($pe.machine-eq '0x8664' -and $pe.optionalHeader-eq '0x020B' -and $pe.isDll)
    Check 'Actual PE has one exact executable-backed non-forwarded export' ($pe.exports.Count-eq 1 -and $pe.exports[0].name-eq $exportName -and $pe.exportFunctionCount-eq 1 -and $pe.exportNameCount-eq 1)
    Check 'Actual PE import, delay-import and CLR directories are absent' ($pe.directories.normal_import.rva-eq 0 -and $pe.directories.normal_import.size-eq 0 -and $pe.directories.delay_import.rva-eq 0 -and $pe.directories.delay_import.size-eq 0 -and $pe.directories.clr.rva-eq 0 -and $pe.directories.clr.size-eq 0)
    Check 'Actual exception directory decodes into ordered non-overlapping runtime functions' ($pe.runtimeFunctionCount-ge 1) ([string]$pe.runtimeFunctionCount)
    $unwind=Verify-Unwind $image $pe $candidate $engineHead
    $nativeSmokeAttempted=$true
    $smokeResultsPath=Join-Path $candidate 'native-smoke-results.json'
    & $smokeRunner -DllPath $dllPath -OutputJson $smokeResultsPath -ExpectedDllSha256 (ShaFile $dllPath)
    if($LASTEXITCODE-ne 0 -or -not(Test-Path -LiteralPath $smokeResultsPath -PathType Leaf)){throw 'A native smoke runner failed to produce its qualification result.'}
    $smoke=Get-Content -LiteralPath $smokeResultsPath -Raw|ConvertFrom-Json
    if($smoke.disposition-ne 'PASS_NATIVE_SMOKE' -or $smoke.native_execution_performed-ne $true -or $smoke.full_221_matrix_performed-ne $false -or $smoke.call_count-ne 13 -or $smoke.failed-ne 0){throw 'A native smoke report does not show exactly 13 passing calls and the full-matrix exclusion.'}
    Check 'Actual emitted DLL passes exact/short response smoke and pointer-null precedence (13/13)' ($smoke.call_count-eq 13 -and $smoke.passed-eq 13 -and $smoke.failed-eq 0) '13/13'
    [IO.File]::WriteAllText((Join-Path $candidate 'pe-audit.json'),($pe|ConvertTo-Json -Depth 20),$utf8)
    [IO.File]::WriteAllText((Join-Path $candidate 'unwind-audit.json'),($unwind|ConvertTo-Json -Depth 24),$utf8)
    [IO.File]::WriteAllText((Join-Path $candidate 'suite-results.json'),($suites.ToArray()|ConvertTo-Json -Depth 12),$utf8)
    $report=[ordered]@{
        schema='rea61b2-e35a-primary-report/2';disposition='PASS_E3_5A_COMPILE_PE_AND_NATIVE_SMOKE'
        engine_head=$engineHead;accepted_e34_anchor=$engineBase;compiler_head=$compilerHead;compiler_source_blob=$compilerSourceBlob
        runner_os='Windows Server 2022';runner_build=[Environment]::OSVersion.Version.Build;architecture='AMD64'
        source_path=$sourceRelative;source_blob=$fixtureBlobExpected;source_sha256=(ShaFile $fixture)
        dll_file=$dllName;dll_sha256=(ShaFile $dllPath);dll_bytes=(Get-Item -LiteralPath $dllPath).Length
        export_name=$exportName;export_count=$pe.exports.Count;pe_audit=$pe;unwind_audit=$unwind
        inherited_compiler_regressions='93/93';suite_results=$suites.ToArray()
        checks=$checks.ToArray();check_count=$checks.Count;passed=$checks.Count;failed=0
        native_execution_performed=$true;native_smoke_invocations=$smoke.call_count;native_smoke_passed=$smoke.passed;full_221_matrix_performed=$false;e3_5_a_compile_pe_qualified=$true;e3_5_a_native_smoke_qualified=$true;e3_5_b_primary_qualified=$false;e3_5_accepted=$false;e3_aggregate_accepted=$false;e4_authorized=$false
    }
    [IO.File]::WriteAllText((Join-Path $candidate 'PrimaryReport.json'),($report|ConvertTo-Json -Depth 28),$utf8)
    $pkg=New-ManifestAndZip
    Write-Host ("E3.5-A PRIMARY PASS {0}/{0}; DLL_SHA256={1}; bytes={2}; manifest_rows={3}" -f $checks.Count,$report.dll_sha256,$report.dll_bytes,$pkg.manifestRows)
    Write-Host ("CANDIDATE_ZIP={0}" -f $pkg.path)
}catch{
    $failure=[ordered]@{
        schema='rea61b2-e35a-primary-report/2';disposition='REVISE_E3_5A_COMPILE_PE_OR_SMOKE_FAILED'
        engine_head='';compiler_head='';error=[string]$_.Exception.Message;exception_type=$_.Exception.GetType().FullName;script_line=[int]$_.InvocationInfo.ScriptLineNumber
        checks=$checks.ToArray();check_count=$checks.Count;passed=@($checks|Where-Object{$_.passed}).Count;failed=1
        native_execution_performed=$nativeSmokeAttempted;native_smoke_invocations=0;full_221_matrix_performed=$false;e3_5_a_compile_pe_qualified=$false;e3_5_a_native_smoke_qualified=$false;e3_5_b_primary_qualified=$false;e3_5_accepted=$false;e3_aggregate_accepted=$false;e4_authorized=$false
    }
    try{
        [IO.File]::WriteAllText((Join-Path $candidate 'PrimaryReport.json'),($failure|ConvertTo-Json -Depth 20),$utf8)
        if($suites.Count-gt 0){[IO.File]::WriteAllText((Join-Path $candidate 'suite-results.json'),($suites.ToArray()|ConvertTo-Json -Depth 12),$utf8)}
        $null=New-ManifestAndZip
    }catch{Write-Warning ("Could not package failure evidence: "+$_.Exception.Message)}
    Write-Error ("E3.5-A primary failed: "+$_.Exception.Message)
    exit 1
}
