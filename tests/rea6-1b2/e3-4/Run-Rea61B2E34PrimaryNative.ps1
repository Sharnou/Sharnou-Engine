[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$CompilerRoot,
    [Parameter(Mandatory=$true)][string]$EngineRoot,
    [Parameter(Mandatory=$true)][string]$EvidenceRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$CompilerRoot=[IO.Path]::GetFullPath($CompilerRoot)
$EngineRoot=[IO.Path]::GetFullPath($EngineRoot)
$EvidenceRoot=[IO.Path]::GetFullPath($EvidenceRoot)
$candidate=Join-Path $EvidenceRoot 'candidate'
$logs=Join-Path $candidate 'logs'
$fixture=Join-Path $EngineRoot 'tests/rea6-1b2/e3-4/REA6.1B.2-E3.4-Punctuation-Operators-Directives-Probe.sharnou'
$dllPath=Join-Path $candidate 'SharnouRea61B2E34PunctuationOperatorsDirectives.dll'
$package=Join-Path $EvidenceRoot 'REA6.1B.2-E3.4-B-Candidate.zip'
$utf8=[Text.UTF8Encoding]::new($false)
$checks=[Collections.Generic.List[object]]::new()
$suites=[Collections.Generic.List[object]]::new()
$nativeCases=[Collections.Generic.List[object]]::new()
$overlayRecords=[Collections.Generic.List[object]]::new()
$allocations=[Collections.Generic.List[IntPtr]]::new()
$module=[IntPtr]::Zero
$interop=$null
$probeDelegate=$null
$script:nativeExecuted=$false
$engineBase='b30542c00bb6e99b0fbaa4968b69ec352d47837b'
$compilerPin='2ab1ff8b90d4329e3b784ea023d3b3f8179e4794'
$fixtureBlobExpected='cc94978942cbfafafb12200e66ca13df3c3e8283'
$specBlobExpected='8fe56c4e2d6577b58f8236b21608ba28cc56ffa6'
$casesBlobExpected='859f15d7aa1a51db3616dd627e903e334f0439ee'
$planBlobExpected='27dbe3980bc6e5b2091f6f59f58ae5ed1bd9e0bf'
New-Item -ItemType Directory -Path $candidate,$logs -Force | Out-Null

function Check([string]$Name,[bool]$Passed,[string]$Detail='') {
    $checks.Add([pscustomobject]@{name=$Name;passed=$Passed;detail=$Detail})
    if(-not $Passed){throw "E3.4-B check failed: $Name $Detail"}
}
function ShaBytes([byte[]]$Bytes) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
}
function ShaFile([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}
function GitValue([string]$Root,[string[]]$GitArguments) {
    $v=& git -C $Root @GitArguments
    if($LASTEXITCODE-ne 0){throw "git failed: $($GitArguments -join ' ')"}
    return ([string]$v).Trim()
}
function U16([byte[]]$b,[int]$o) {
    if($o-lt 0 -or ($o+2)-gt $b.Length){throw 'PE U16 bounds.'}
    return [BitConverter]::ToUInt16($b,$o)
}
function U32([byte[]]$b,[int]$o) {
    if($o-lt 0 -or ($o+4)-gt $b.Length){throw 'PE U32 bounds.'}
    return [BitConverter]::ToUInt32($b,$o)
}
function RvaOffset([uint64]$r,[uint64]$n,$sections,[int]$length) {
    foreach($s in $sections) {
        if($r-ge $s.rva -and ($r+$n)-le ($s.rva+$s.rawSize)) {
            $p=[uint64]$s.rawPointer+($r-$s.rva)
            if(($p+$n)-gt [uint64]$length){throw 'PE RVA exceeds file.'}
            return [int]$p
        }
    }
    throw ('PE RVA lacks raw section backing: 0x{0:X8}' -f $r)
}
function PeAudit([byte[]]$b) {
    if($b.Length-lt 512 -or $b[0]-ne 0x4D -or $b[1]-ne 0x5A){throw 'MZ header invalid.'}
    $pe=[int](U32 $b 0x3C)
    if($pe-lt 0 -or ($pe+24)-gt $b.Length -or $b[$pe]-ne 0x50 -or $b[$pe+1]-ne 0x45){throw 'PE signature invalid.'}
    $machine=U16 $b ($pe+4);$sectionCount=U16 $b ($pe+6);$optionalSize=U16 $b ($pe+20);$characteristics=U16 $b ($pe+22);$opt=$pe+24
    if($optionalSize-lt 240 -or ($opt+$optionalSize)-gt $b.Length -or (U16 $b $opt)-ne 0x20B -or (U32 $b ($opt+108))-lt 16){throw 'PE32+ optional header/data directories invalid.'}
    $sectionTable=$opt+$optionalSize
    if(($sectionTable+$sectionCount*40)-gt $b.Length){throw 'PE section table truncated.'}
    $sections=[Collections.Generic.List[object]]::new()
    for($i=0;$i-lt $sectionCount;$i++){
        $h=$sectionTable+$i*40
        $raw=[uint64](U32 $b ($h+16));$ptr=[uint64](U32 $b ($h+20))
        if(($ptr+$raw)-gt [uint64]$b.Length){throw 'PE section range out of bounds.'}
        $sections.Add([pscustomobject]@{
            name=[Text.Encoding]::ASCII.GetString($b,$h,8).Trim([char[]]@(0))
            rva=[uint64](U32 $b ($h+12));rawSize=$raw;rawPointer=$ptr
            flags=[uint32](U32 $b ($h+36))
        })
    }
    $exportRva=[uint64](U32 $b ($opt+112));$exportSize=[uint64](U32 $b ($opt+116))
    if($exportRva-eq 0 -or $exportSize-lt 40){throw 'Export directory missing.'}
    $exportOffset=RvaOffset $exportRva 40 $sections $b.Length
    $functionCount=U32 $b ($exportOffset+20);$nameCount=U32 $b ($exportOffset+24)
    if($functionCount-gt 4096 -or $nameCount-gt 4096){throw 'Export table exceeds bound.'}
    $functionTable=RvaOffset ([uint64](U32 $b ($exportOffset+28))) ([uint64](4*$functionCount)) $sections $b.Length
    $nameTable=RvaOffset ([uint64](U32 $b ($exportOffset+32))) ([uint64](4*$nameCount)) $sections $b.Length
    $ordinalTable=RvaOffset ([uint64](U32 $b ($exportOffset+36))) ([uint64](2*$nameCount)) $sections $b.Length
    $exports=[Collections.Generic.List[object]]::new()
    for($i=0;$i-lt $nameCount;$i++){
        $nameRva=[uint64](U32 $b ($nameTable+4*$i))
        $nameOffset=RvaOffset $nameRva 1 $sections $b.Length
        $limit=$b.Length
        foreach($s in $sections){if($nameRva-ge $s.rva -and $nameRva-lt ($s.rva+$s.rawSize)){$limit=[int]($s.rawPointer+$s.rawSize);break}}
        $end=$nameOffset
        while($end-lt $limit -and $b[$end]-ne 0){$end++}
        if($end-eq $limit){throw 'Export name is not terminated.'}
        $name=[Text.Encoding]::ASCII.GetString($b,$nameOffset,$end-$nameOffset)
        $ordinalIndex=U16 $b ($ordinalTable+2*$i)
        if($ordinalIndex-ge $functionCount){throw 'Export ordinal index out of range.'}
        $functionRva=[uint64](U32 $b ($functionTable+4*$ordinalIndex))
        if($functionRva-ge $exportRva -and $functionRva-lt ($exportRva+$exportSize)){throw 'Forwarded export is prohibited.'}
        $executableSection=''
        foreach($s in $sections){
            if($functionRva-ge $s.rva -and $functionRva-lt ($s.rva+$s.rawSize) -and ($s.flags-band 0x20000000)){$executableSection=$s.name;break}
        }
        if(-not $executableSection){throw "Export $name is not executable-backed."}
        $exports.Add([pscustomobject]@{name=$name;rva=$functionRva;section=$executableSection})
    }
    $directories=[ordered]@{
        export=@{rva=$exportRva;size=$exportSize}
        normal_import=@{rva=[uint64](U32 $b ($opt+120));size=[uint64](U32 $b ($opt+124))}
        exception=@{rva=[uint64](U32 $b ($opt+136));size=[uint64](U32 $b ($opt+140))}
        delay_import=@{rva=[uint64](U32 $b ($opt+216));size=[uint64](U32 $b ($opt+220))}
        clr=@{rva=[uint64](U32 $b ($opt+224));size=[uint64](U32 $b ($opt+228))}
    }
    foreach($n in @('normal_import','delay_import','clr')){
        $d=$directories[$n]
        if(($d.rva-eq 0)-ne($d.size-eq 0)){throw "$n directory RVA/size inconsistency."}
        if($d.rva-ne 0){throw "E3.4-B fixture has a non-empty $n directory."}
    }
    $exception=$directories.exception
    if($exception.rva-eq 0 -or $exception.size-lt 12 -or ($exception.size%12)-ne 0){throw 'AMD64 exception directory missing/malformed.'}
    $pdata=RvaOffset $exception.rva $exception.size $sections $b.Length
    $runtimeCount=[int]($exception.size/12)
    $previousEnd=[uint64]0
    for($i=0;$i-lt $runtimeCount;$i++){
        $off=$pdata+12*$i
        $begin=[uint64](U32 $b $off);$finish=[uint64](U32 $b ($off+4));$unwind=[uint64](U32 $b ($off+8))
        if($begin-ge $finish -or $unwind-eq 0 -or ($i-gt 0 -and $begin-lt $previousEnd)){throw 'AMD64 runtime-function entries invalid/unordered.'}
        $previousEnd=$finish
        $executable=$false
        foreach($s in $sections){if($begin-ge $s.rva -and $finish-le ($s.rva+$s.rawSize) -and ($s.flags-band 0x20000000)){$executable=$true;break}}
        if(-not $executable){throw 'Runtime-function code range is not executable/raw-backed.'}
        $null=RvaOffset $unwind 4 $sections $b.Length
    }
    $exactNames=@($exports|ForEach-Object{$_.name}|Sort-Object -Unique)
    if($exports.Count-ne 1 -or $functionCount-ne 1 -or $nameCount-ne 1 -or ($exactNames -join '|')-ne 'SharnouRea61B2E34PunctuationOperatorsDirectives'){throw "Export boundary mismatch: functionCount=$functionCount nameCount=$nameCount names=$($exactNames -join ',')."}
    return [pscustomobject]@{
        bytes=$b.Length;sha256=(ShaBytes $b)
        machine=('0x{0:X4}' -f $machine);optionalHeader=('0x{0:X4}' -f (U16 $b $opt))
        isDll=[bool]($characteristics-band 0x2000);sectionCount=$sectionCount;sections=$sections.ToArray()
        exportFunctionCount=$functionCount;exportNameCount=$nameCount;exports=$exports.ToArray()
        directories=$directories;runtimeFunctionCount=$runtimeCount
    }
}
function Verify-UnwindLinkmap([byte[]]$Image,$Pe,[string]$Candidate,[string]$EngineHead,[string]$DllPath) {
    $stem='SharnouRea61B2E34PunctuationOperatorsDirectives.dll'
    $linkPath=Join-Path $Candidate ($stem+'.unwind-linkmap.json')
    $infoPath=Join-Path $Candidate ($stem+'.unwindinfo.json')
    $binPath=Join-Path $Candidate ($stem+'.unwindinfo.bin')
    foreach($p in @($linkPath,$infoPath,$binPath)){
        if(-not(Test-Path -LiteralPath $p -PathType Leaf)){throw "Required unwind evidence sidecar is missing: $p"}
    }
    $link=Get-Content -LiteralPath $linkPath -Raw|ConvertFrom-Json
    $info=Get-Content -LiteralPath $infoPath -Raw|ConvertFrom-Json
    [byte[]]$unwindBin=[IO.File]::ReadAllBytes($binPath)
    $dllHash=ShaBytes $Image
    Check 'Unwind linkmap binds the exact emitted DLL bytes and Engine head' ($link.pe_sha256-eq $dllHash -and $link.source_commit-eq $EngineHead)
    Check 'Unwind sidecar encoder profile and binary digest are exact' ($info.encoder_profile-eq 'AMD64_UNWIND_INFO_V1_FLAGS_ZERO' -and $info.binary_size_bytes-eq $unwindBin.Length -and $info.binary_sha256-eq (ShaBytes $unwindBin) -and $info.records_dword_aligned)
    Check 'Unwind linkmap describes the same AMD64 PE exception directory' ($link.machine-eq 'AMD64' -and $link.exception_directory.rva-eq $Pe.directories.exception.rva -and $link.exception_directory.size-eq $Pe.directories.exception.size -and $link.exception_directory.record_count-eq $Pe.runtimeFunctionCount)
    $pdataSection=$link.pdata_section
    $xdataSection=$link.xdata_section
    if($pdataSection.rva-ne $Pe.directories.exception.rva -or $pdataSection.virtual_size-ne $Pe.directories.exception.size){throw 'Linked .pdata section does not match the PE exception directory.'}
    $pdataOffset=RvaOffset ([uint64]$pdataSection.rva) ([uint64]$pdataSection.virtual_size) $Pe.sections $Image.Length
    $xdataOffset=RvaOffset ([uint64]$xdataSection.rva) ([uint64]$xdataSection.virtual_size) $Pe.sections $Image.Length
    [byte[]]$pdataBytes=[byte[]]::new([int]$pdataSection.virtual_size)
    [byte[]]$xdataBytes=[byte[]]::new([int]$xdataSection.virtual_size)
    [Array]::Copy($Image,$pdataOffset,$pdataBytes,0,$pdataBytes.Length)
    [Array]::Copy($Image,$xdataOffset,$xdataBytes,0,$xdataBytes.Length)
    Check 'PE .pdata bytes match the independently closed runtime-function table hash' ((ShaBytes $pdataBytes)-eq $link.pdata_section.sha256 -and (ShaBytes $pdataBytes)-eq $link.runtime_function_table_sha256)
    Check 'PE .xdata bytes match the emitted unwind payload and binary sidecar hashes' ((ShaBytes $xdataBytes)-eq $link.xdata_section.sha256 -and (ShaBytes $xdataBytes)-eq $link.unwind_payload_sha256 -and (ShaBytes $xdataBytes)-eq (ShaBytes $unwindBin))
    $functions=@($link.functions)
    $records=@($info.records)
    Check 'All ten nonleaf functions have one linked .pdata/.xdata record each' ($functions.Count-eq $Pe.runtimeFunctionCount -and $records.Count-eq $Pe.runtimeFunctionCount -and $info.record_count-eq $Pe.runtimeFunctionCount)
    if($functions.Count-ne $Pe.runtimeFunctionCount -or $records.Count-ne $Pe.runtimeFunctionCount){throw 'Unwind linkmap, sidecar and PE runtime-function counts diverge.'}
    for($i=0;$i-lt $functions.Count;$i++){
        $f=$functions[$i]
        $u=$records[$i]
        $tableOffset=$pdataOffset+12*$i
        $begin=[uint64](U32 $Image $tableOffset)
        $end=[uint64](U32 $Image ($tableOffset+4))
        $unwindRva=[uint64](U32 $Image ($tableOffset+8))
        if($f.runtime_function_index-ne $i -or $f.begin_rva-ne $begin -or $f.end_rva-ne $end -or $f.unwind_rva-ne $unwindRva){throw "Linkmap .pdata row $i does not match the actual PE RUNTIME_FUNCTION record."}
        if($f.unwind_size_bytes-ne 12 -or $u.record_size_bytes-ne 12 -or $f.symbol-ne $u.symbol){throw "Unwind record shape/symbol mismatch at row $i."}
        $sidecarOffset=[int]$f.unwind_sidecar_offset
        if($sidecarOffset-lt 0 -or ($sidecarOffset+12)-gt $xdataBytes.Length){throw "Unwind sidecar offset outside .xdata at row $i."}
        [byte[]]$recordBytes=[byte[]]::new(12)
        [Array]::Copy($xdataBytes,$sidecarOffset,$recordBytes,0,12)
        $recordHash=ShaBytes $recordBytes
        if($recordHash-ne $f.unwind_sha256 -or $recordHash-ne $u.unwind_info_sha256){throw "Per-function UNWIND_INFO SHA-256 mismatch at row $i."}
        $hex=([BitConverter]::ToString($recordBytes)).Replace('-','').ToLowerInvariant()
        if($hex-ne $u.unwind_info_hex){throw "Per-function UNWIND_INFO bytes do not match the decoded sidecar at row $i."}
        $version=[int]($recordBytes[0]-band 7)
        $flags=[int]($recordBytes[0]-shr 3)
        $prologue=[int]$recordBytes[1]
        $slotCount=[int]$recordBytes[2]
        $frameRegister=[int]($recordBytes[3]-band 15)
        $frameOffset=[int](($recordBytes[3]-shr 4)-band 15)
        if($version-ne 1 -or $flags-ne 0 -or $prologue-ne $u.prologue_size -or $slotCount-ne $u.count_of_codes -or $frameRegister-ne $u.frame_register -or $frameOffset-ne $u.frame_offset){throw "AMD64 UNWIND_INFO header mismatch at row $i."}
        $ops=@($u.operation_records|ForEach-Object{$_.opcode})
        if($ops.Count-ne 3 -or -not($ops -contains 'UWOP_PUSH_NONVOL') -or -not($ops -contains 'UWOP_ALLOC_LARGE') -or -not($ops -contains 'UWOP_SET_FPREG')){throw "Required AMD64 unwind operations missing at row $i."}
        $alloc=@($u.operation_records|Where-Object{$_.opcode-eq 'UWOP_ALLOC_LARGE'})
        $push=@($u.operation_records|Where-Object{$_.opcode-eq 'UWOP_PUSH_NONVOL'})
        if($alloc.Count-ne 1 -or [int64]$alloc[0].stack_offset-le 0 -or $push.Count-ne 1 -or $push[0].register-ne 5){throw "Unexpected stack allocation/nonvolatile save in unwind row $i."}
    }
    return [pscustomobject]@{
        function_records=$functions.Count
        pdata_sha256=(ShaBytes $pdataBytes)
        xdata_sha256=(ShaBytes $xdataBytes)
        unwind_binary_sha256=(ShaBytes $unwindBin)
        leaf_ranges_omitted=@($info.leaf_ranges_omitted).Count
        exported_frame_stack_allocation_bytes=[int64](@($info.records|Where-Object{$_.symbol-eq 'SharnouRea61B2E34PunctuationOperatorsDirectives'})[0].operation_records|Where-Object{$_.opcode-eq 'UWOP_ALLOC_LARGE'}|Select-Object -First 1 -ExpandProperty stack_offset)
    }
}

function Run-Suite([string]$name,[string]$relative,[int]$expected) {
    $path=Join-Path $CompilerRoot ($relative.Replace('/',[IO.Path]::DirectorySeparatorChar))
    $log=Join-Path $logs ($name+'.log')
    if(-not(Test-Path -LiteralPath $path -PathType Leaf)){throw "Missing inherited Compiler suite $relative"}
    $global:LASTEXITCODE=0
    $output=@(& $path *>&1)
    $exit=[int]$global:LASTEXITCODE
    $text=(($output|ForEach-Object{[string]$_})-join [Environment]::NewLine)
    [IO.File]::WriteAllText($log,$text+[Environment]::NewLine,$utf8)
    $passed=@($output|Where-Object{([string]$_)-match '^\s*PASS:'}).Count
    $failed=@($output|Where-Object{([string]$_)-match '^\s*FAIL:'}).Count
    if($name-eq 'stage7a'){
        $m=[regex]::Match($text,'Stage 7A tests:\s+(\d+) passed,\s+(\d+) failed,\s+(\d+) total\.')
        if($m.Success){$passed=[int]$m.Groups[1].Value;$failed=[int]$m.Groups[2].Value}
    }
    $ok=($exit-eq 0 -and $passed-eq $expected -and $failed-eq 0)
    $suites.Add([pscustomobject]@{name=$name;path=$relative;expected=$expected;passed=$passed;failed=$failed;exitCode=$exit;passedAll=$ok;log=('logs/'+$name+'.log')})
    if(-not $ok){throw "Inherited Compiler suite $name failed: $passed/$expected; failures=$failed; exit=$exit"}
}
function Package-Candidate {
    $manifest=Join-Path $candidate 'evidence-manifest.tsv'
    if(Test-Path -LiteralPath $manifest){Remove-Item -LiteralPath $manifest -Force}
    $rows=[Collections.Generic.List[string]]::new()
    $prefix=$candidate.TrimEnd([char[]]@([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar))+[IO.Path]::DirectorySeparatorChar
    foreach($f in (Get-ChildItem -LiteralPath $candidate -File -Recurse|Sort-Object FullName)){
        if($f.FullName-eq $manifest){continue}
        $relative=$f.FullName.Substring($prefix.Length).Replace('\','/')
        $rows.Add(('{0}{1}{2}{1}{3}' -f (ShaFile $f.FullName),[char]9,$f.Length,$relative))
    }
    [IO.File]::WriteAllLines($manifest,$rows,$utf8)
    if(Test-Path -LiteralPath $package){Remove-Item -LiteralPath $package -Force}
    [IO.Compression.ZipFile]::CreateFromDirectory($candidate,$package,[IO.Compression.CompressionLevel]::Optimal,$false)
    return [pscustomobject]@{path=$package;sha256=(ShaFile $package);bytes=(Get-Item -LiteralPath $package).Length;manifestRows=$rows.Count}
}

function New-Assembly([string]$Name) {
    $n=[Reflection.AssemblyName]::new($Name)
    $m=[Reflection.Emit.AssemblyBuilder].GetMethod('DefineDynamicAssembly',[Reflection.BindingFlags]::Public -bor [Reflection.BindingFlags]::Static,$null,[Type[]]@([Reflection.AssemblyName],[Reflection.Emit.AssemblyBuilderAccess]),$null)
    if($null-ne $m){return $m.Invoke($null,[object[]]@($n,[Reflection.Emit.AssemblyBuilderAccess]::Run))}
    return [AppDomain]::CurrentDomain.DefineDynamicAssembly($n,[Reflection.Emit.AssemblyBuilderAccess]::Run)
}
function New-Interop {
    $a=New-Assembly 'REA61B2E34Interop';$m=$a.DefineDynamicModule('Native');$t=$m.DefineType('NativeMethods',[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Abstract -bor [Reflection.TypeAttributes]::Sealed)
    $p=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::Static -bor [Reflection.MethodAttributes]::PinvokeImpl;$pres=[Reflection.MethodImplAttributes]::PreserveSig
    $x=$t.DefinePInvokeMethod('LoadLibraryW','kernel32.dll','LoadLibraryW',$p,[Reflection.CallingConventions]::Standard,[IntPtr],[Type[]]@([string]),[Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::Unicode);$x.SetImplementationFlags($x.GetMethodImplementationFlags()-bor $pres)
    $x=$t.DefinePInvokeMethod('GetProcAddress','kernel32.dll','GetProcAddress',$p,[Reflection.CallingConventions]::Standard,[IntPtr],[Type[]]@([IntPtr],[string]),[Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::Ansi);$x.SetImplementationFlags($x.GetMethodImplementationFlags()-bor $pres)
    $x=$t.DefinePInvokeMethod('FreeLibrary','kernel32.dll','FreeLibrary',$p,[Reflection.CallingConventions]::Standard,[bool],[Type[]]@([IntPtr]),[Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::None);$x.SetImplementationFlags($x.GetMethodImplementationFlags()-bor $pres)
    return $t.CreateType()
}
function New-DelegateType {
    $a=New-Assembly 'REA61B2E34Delegate';$m=$a.DefineDynamicModule('Delegate');$t=$m.DefineType('FourSlot',[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Class -bor [Reflection.TypeAttributes]::Sealed,[MulticastDelegate])
    $ca=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::RTSpecialName;$c=$t.DefineConstructor($ca,[Reflection.CallingConventions]::Standard,[Type[]]@([object],[IntPtr]));$c.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
    $ia=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::Virtual;$i=$t.DefineMethod('Invoke',$ia,[int],[Type[]]@([IntPtr],[UInt32],[IntPtr],[UInt32]));$i.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
    $ac=[Runtime.InteropServices.UnmanagedFunctionPointerAttribute].GetConstructor([Type[]]@([Runtime.InteropServices.CallingConvention]));$t.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($ac,[object[]]@([Runtime.InteropServices.CallingConvention]::Winapi)))
    return $t.CreateType()
}
function New-Span([byte[]]$Payload,[int]$Physical) {
    if($Physical-lt $Payload.Length -or $Physical-le 0){throw 'Invalid native span allocation.'}
    $p=[Runtime.InteropServices.Marshal]::AllocHGlobal($Physical)
    if($p-eq [IntPtr]::Zero){throw 'AllocHGlobal returned NULL.'}
    $allocations.Add($p)
    for($i=0;$i-lt $Physical;$i++){[Runtime.InteropServices.Marshal]::WriteByte($p,$i,[byte]0xA5)}
    if($Payload.Length-gt 0){[Runtime.InteropServices.Marshal]::Copy($Payload,0,$p,$Payload.Length)}
    return $p
}
function Build-EventBytes([object[]]$Events) {
    $buffer=[Collections.Generic.List[byte]]::new()
    foreach($event in $Events){
        foreach($field in @([int]$event.kind,[int]$event.source_byte_offset,[int]$event.source_byte_length,[int]$event.line,[int]$event.column,[int]$event.diagnostic_id)){
            if($field-lt 0){throw 'Negative expected-event field.'}
            $encoded=[BitConverter]::GetBytes([uint32]$field)
            foreach($b in $encoded){$buffer.Add([byte]$b)}
        }
    }
    return ,([byte[]]$buffer.ToArray())
}
function New-Event([int]$Kind,[int]$Offset,[int]$Length,[int]$Line,[int]$Column,[int]$Diagnostic=0) {
    return [pscustomobject]@{kind=$Kind;source_byte_offset=$Offset;source_byte_length=$Length;line=$Line;column=$Column;diagnostic_id=$Diagnostic}
}
function Bytes-Hex([byte[]]$Bytes) {
    return ([BitConverter]::ToString($Bytes)).Replace('-','').ToLowerInvariant()
}
function Bytes-Equal([byte[]]$Left,[byte[]]$Right) {
    if($Left.Length-ne $Right.Length){return $false}
    return ((Bytes-Hex $Left)-ceq(Bytes-Hex $Right))
}
function Build-Corpus([string]$Path,[string]$Schema,[string]$Status,[int]$ExpectedCount,[int]$ExpectedComplete,[int]$ExpectedDiagnostic,[int]$ExpectedOutOfScope) {
    $doc=Get-Content -LiteralPath $Path -Raw|ConvertFrom-Json
    if($doc.schema-ne $Schema -or $doc.status-ne $Status -or $doc.event_record_schema-notmatch '^six u32 LE fields: kind, byte_offset, byte_length, line, column, diagnostic_id'){throw "Frozen corpus schema/status/record contract mismatch: $Path"}
    $items=[Collections.Generic.List[object]]::new()
    $complete=0;$diagnostic=0;$outOfScope=0
    foreach($entry in $doc.cases){
        $hex=([string]$entry.source_hex).ToLowerInvariant()
        if(($hex.Length%2)-ne 0 -or $hex-notmatch '^[0-9a-f]*$'){throw "Invalid source-byte hex in case $($entry.id)."}
        [byte[]]$bytes=[byte[]]::new([int]($hex.Length/2))
        for($i=0;$i-lt $bytes.Length;$i++){$bytes[$i]=[Convert]::ToByte($hex.Substring($i*2,2),16)}
        [object[]]$events=@($entry.events)
        if($events.Count-lt 1){throw "Case $($entry.id) has no expected events."}
        [byte[]]$expected=Build-EventBytes $events
        if($expected.Length-ne ($events.Count*24)){throw "Case $($entry.id) event-byte size mismatch."}
        switch([string]$entry.status){
            'complete' {$complete++;if([int]$events[-1].kind-ne 5){throw "Complete case $($entry.id) does not terminate in EOF."}}
            'diagnostic' {$diagnostic++;if([int]$events[-1].kind-ne 7 -or [int]$events[-1].diagnostic_id-le 0){throw "Diagnostic case $($entry.id) lacks a final diagnostic event."}}
            'out_of_scope_stop' {$outOfScope++;if([int]$events[-1].kind-ne 6){throw "Out-of-scope case $($entry.id) lacks OutOfScopeStop."}}
            default {throw "Unknown case status $($entry.status)."}
        }
        [byte[]]$original=[byte[]]::new($expected.Length)
        if($expected.Length-gt 0){[Array]::Copy($expected,$original,$expected.Length)}
        $items.Add([pscustomobject]@{
            name=[string]$entry.id;sourceHex=$hex;bytes=[byte[]]$bytes
            expected=[byte[]]$expected;originalExpected=[byte[]]$original
            status=[string]$entry.status;eventCount=$events.Count;events=$events
        })
    }
    if($items.Count-ne $ExpectedCount -or $complete-ne $ExpectedComplete -or $diagnostic-ne $ExpectedDiagnostic -or $outOfScope-ne $ExpectedOutOfScope){
        throw "Frozen corpus partition mismatch for $($Path): total=$($items.Count), complete=$complete, diagnostic=$diagnostic, out-of-scope=$outOfScope."
    }
    return ,($items.ToArray())
}
function Assert-OriginalCase([object[]]$CaseSet,[string]$Name,[string]$SourceHex,[object[]]$GoldenEvents) {
    $rows=@($CaseSet|Where-Object{$_.name-eq $Name})
    if($rows.Count-ne 1){throw "Expected exactly one frozen case named $Name."}
    $case=$rows[0]
    if($case.sourceHex-ne $SourceHex){throw "Frozen raw source bytes changed for $Name."}
    [byte[]]$gold=Build-EventBytes $GoldenEvents
    if(-not(Bytes-Equal $case.originalExpected $gold) -or $case.eventCount-ne $GoldenEvents.Count){throw "Original expected-event golden changed for $Name."}
    return $case
}
function Set-Overlay([object[]]$CaseSet,[string]$Name,[string]$SourceHex,[object[]]$OriginalEvents,[object[]]$NextEvents,[string]$Transition) {
    $case=Assert-OriginalCase $CaseSet $Name $SourceHex $OriginalEvents
    $before=ShaBytes $case.originalExpected
    [byte[]]$next=Build-EventBytes $NextEvents
    $case.expected=[byte[]]$next
    $case.events=@($NextEvents)
    $case.eventCount=$NextEvents.Count
    $case.status='complete_after_registered_transition'
    $overlayRecords.Add([pscustomobject]@{
        case_name=$Name;transition=$Transition;source_hex=$SourceHex
        original_event_count=$OriginalEvents.Count;original_expected_sha256=$before
        replacement_event_count=$NextEvents.Count;replacement_expected_sha256=(ShaBytes $next)
        raw_source_unchanged=$true;registered_transition_only=$true
    })
}
function Invoke-E34Case([object]$Case,[bool]$Exact) {
    if($Case.expected.Length-ne ($Case.eventCount*24)){throw "$($Case.name) expected-event count does not match its byte stream."}
    $capacity=if($Exact){$Case.expected.Length}else{$Case.expected.Length-1}
    if($capacity-lt 0){throw "$($Case.name) has invalid one-byte-short output capacity."}
    $ip=New-Span ([byte[]]$Case.bytes) ([Math]::Max(1,$Case.bytes.Length))
    $op=New-Span ([byte[]]::new(0)) ($capacity+1)
    $inputAddress=[uint64]$ip.ToInt64();$outputAddress=[uint64]$op.ToInt64()
    $aboveInput=($inputAddress-gt [uint64]4294967295)
    $aboveOutput=($outputAddress-gt [uint64]4294967295)
    $actualReturn=[int]$script:probeDelegate.Invoke($ip,[uint32]$Case.bytes.Length,$op,[uint32]$capacity)
    $script:nativeExecuted=$true
    [byte[]]$sourceAfter=[byte[]]::new($Case.bytes.Length)
    if($Case.bytes.Length-gt 0){[Runtime.InteropServices.Marshal]::Copy($ip,$sourceAfter,0,$Case.bytes.Length)}
    $sourcePreserved=Bytes-Equal $sourceAfter ([byte[]]$Case.bytes)
    [byte[]]$actual=[byte[]]::new($capacity)
    if($capacity-gt 0){[Runtime.InteropServices.Marshal]::Copy($op,$actual,0,$capacity)}
    $sentinel=[int][Runtime.InteropServices.Marshal]::ReadByte($op,$capacity)
    $tailUntouched=$true
    if($Exact){
        $passed=($aboveInput -and $aboveOutput -and $actualReturn-eq $Case.expected.Length -and (Bytes-Equal $actual ([byte[]]$Case.expected)) -and $sourcePreserved -and $sentinel-eq 0xA5)
        $expectedReturn=$Case.expected.Length
    }else{
        $prefixLength=$Case.expected.Length-24
        [byte[]]$expectedPrefix=[byte[]]::new($prefixLength)
        [byte[]]$actualPrefix=[byte[]]::new($prefixLength)
        if($prefixLength-gt 0){
            [Array]::Copy($Case.expected,0,$expectedPrefix,0,$prefixLength)
            [Array]::Copy($actual,0,$actualPrefix,0,$prefixLength)
        }
        for($i=$prefixLength;$i-lt $capacity;$i++){if($actual[$i]-ne 0xA5){$tailUntouched=$false;break}}
        $passed=($aboveInput -and $aboveOutput -and $actualReturn-eq -2 -and (Bytes-Equal $actualPrefix $expectedPrefix) -and $tailUntouched -and $sourcePreserved -and $sentinel-eq 0xA5)
        $expectedReturn=-2
    }
    $row=[pscustomobject]@{
        case_name=$Case.name;mode=$(if($Exact){'exact-capacity'}else{'one-byte-short'})
        case_status=$Case.status;source_hex=$Case.sourceHex;input_bytes=$Case.bytes.Length
        event_count=$Case.eventCount;expected_trace_bytes=$Case.expected.Length;output_capacity=$capacity
        input_pointer=('0x{0:X16}' -f $ip.ToInt64());output_pointer=('0x{0:X16}' -f $op.ToInt64())
        input_pointer_above_4gib=$aboveInput;output_pointer_above_4gib=$aboveOutput
        actual_return=$actualReturn;expected_return=$expectedReturn
        expected_trace_sha256=(ShaBytes ([byte[]]$Case.expected));actual_output_sha256=(ShaBytes $actual)
        source_preserved=$sourcePreserved
        final_record_unwritten_completely=$(if($Exact){$true}else{$tailUntouched})
        unused_output_bytes_untouched=$tailUntouched
        external_sentinel=$sentinel;sentinel_is_a5=($sentinel-eq 0xA5);passed=$passed
    }
    $nativeCases.Add($row)
    if(-not $passed){throw "Native E3.4 call failed: $($Case.name), mode=$($row.mode), return=$actualReturn, highPointers=$aboveInput/$aboveOutput, sourcePreserved=$sourcePreserved, tail=$tailUntouched, sentinel=$sentinel."}
    return $row
}
function Verify-CandidateManifest {
    $manifest=Join-Path $candidate 'evidence-manifest.tsv'
    if(-not(Test-Path -LiteralPath $manifest -PathType Leaf)){throw 'Candidate evidence manifest is missing.'}
    $lines=[IO.File]::ReadAllLines($manifest)
    $files=@(Get-ChildItem -LiteralPath $candidate -File -Recurse|Where-Object{$_.FullName-ne $manifest})
    if($lines.Length-ne $files.Count){throw "Manifest is not closed: rows=$($lines.Length), payloadFiles=$($files.Count)."}
    $seen=@{}
    foreach($line in $lines){
        $parts=$line -split ([string][char]9),3
        if($parts.Count-ne 3 -or $parts[0]-notmatch '^[0-9a-f]{64}$' -or $parts[1]-notmatch '^\d+$'){throw 'Malformed SHA-256 manifest row.'}
        $relative=$parts[2]
        if([string]::IsNullOrWhiteSpace($relative) -or $relative.Contains('\') -or $relative.StartsWith('/') -or @($relative.Split('/')|Where-Object{$_-eq '..'}).Count-gt 0){throw "Unsafe manifest path: $relative"}
        if($seen.ContainsKey($relative)){throw "Duplicate manifest path: $relative"}
        $seen[$relative]=$true
        $path=Join-Path $candidate ($relative.Replace('/',[IO.Path]::DirectorySeparatorChar))
        if(-not(Test-Path -LiteralPath $path -PathType Leaf)){throw "Manifest member is missing: $relative"}
        $f=Get-Item -LiteralPath $path
        if($f.Length-ne [int64]$parts[1] -or (ShaFile $path)-cne $parts[0]){throw "Manifest digest/size mismatch: $relative"}
    }
    if($seen.Count-ne $files.Count){throw 'Manifest path set does not cover every candidate file.'}
}

try {
    if($env:RUNNER_OS-ne 'Windows' -or $env:RUNNER_ARCH-ne 'X64' -or -not [Environment]::Is64BitProcess -or -not [Environment]::Is64BitOperatingSystem){throw 'E3.4-B requires a 64-bit Windows AMD64 process and OS.'}
    if([Environment]::OSVersion.Version.Build-ne 20348){throw 'E3.4-B requires Windows Server 2022 build 20348.'}
    if(-not [BitConverter]::IsLittleEndian){throw 'E3.4-B event ABI requires a little-endian Windows host.'}
    $engineHead=GitValue $EngineRoot @('rev-parse','HEAD')
    $compilerHead=GitValue $CompilerRoot @('rev-parse','HEAD')
    if($engineHead-ne $env:GITHUB_SHA){throw 'Engine HEAD differs from exact workflow SHA.'}
    if($compilerHead-ne $compilerPin){throw 'Accepted Compiler pin mismatch.'}
    & git -C $EngineRoot merge-base --is-ancestor $engineBase $engineHead
    if($LASTEXITCODE-ne 0){throw 'E3.4-B Engine head is not descended from the exact issue-pinned starting head.'}
    if((GitValue $EngineRoot @('remote','get-url','origin'))-notmatch 'Sharnou/Sharnou-Engine' -or (GitValue $CompilerRoot @('remote','get-url','origin'))-notmatch 'Sharnou/Sharnou-Compiler'){throw 'Engine or Compiler repository origin identity mismatch.'}
    Check 'Exact workflow Engine head descends from frozen E3.4-B start' $true $engineHead
    Check 'Exact accepted Sharnou Compiler commit pin' ($compilerHead-eq $compilerPin) $compilerHead

    $compilerPins=[ordered]@{
        'Stage0/SharnouCompiler.ps1'='5faa1078ac9aa03b8bbea416b766ca667a7b2bed'
        'Tools/SharnouPEVerify.ps1'='42e547b1059e53e4b0ea0887bba7bfe9cddbbbec'
        'Tests/Test-PeDllExports.ps1'='a70e34cba094497484c706a4df9dd3f3e9baa7ff'
        'Tests/Test-PeDllHostInvocation.ps1'='edf838ad48246b7468e1469bea575866e8c56198'
        'Tests/Test-StringPointerLengthAbi.ps1'='2493ace307478e5bdbef105caf002d1b021253ae'
        'Test.ps1'='699eb04aefdf1149aa5807107ce351f8c2aae676'
    }
    $enginePins=[ordered]@{
        'docs/Implementation/REA6.1B.2-E3.4-Punctuation-Operators-Directives.md'=$specBlobExpected
        'docs/Implementation/REA6.1B.2-E3.4-B-Primary-Native-Qualification.md'='89cfb9abb2c9c4bc1497f1c0a4a99e2372780653'
        'docs/Implementation/REA6.1B.2-Lexer-Implementation-Plan.md'=$planBlobExpected
        'tests/rea6-1b2/e3-4/REA6.1B.2-E3.4-Punctuation-Operators-Directives-Cases.json'=$casesBlobExpected
        'tests/rea6-1b2/e3-4/REA6.1B.2-E3.4-Punctuation-Operators-Directives-Probe.sharnou'=$fixtureBlobExpected
        'tests/rea6-1b2/e3-2/REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json'='cc3582e27c454570530cf370e472b001343bc017'
        'tests/rea6-1b2/e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Cases.json'='8d6351773aeee31c3b46d8fecc97785fce149d46'
    }
    $compilerIdentity=[Collections.Generic.List[object]]::new();$engineIdentity=[Collections.Generic.List[object]]::new()
    foreach($path in $compilerPins.Keys){
        $actual=GitValue $CompilerRoot @('rev-parse',('HEAD:'+$path))
        Check ("Pinned Compiler implementation/regression blob "+$path) ($actual-eq $compilerPins[$path]) $actual
        $compilerIdentity.Add([pscustomobject]@{path=$path;blob=$actual})
    }
    foreach($path in $enginePins.Keys){
        $actual=GitValue $EngineRoot @('rev-parse',('HEAD:'+$path))
        Check ("Frozen Engine source/input blob "+$path) ($actual-eq $enginePins[$path]) $actual
        $engineIdentity.Add([pscustomobject]@{path=$path;blob=$actual})
    }
    [IO.File]::WriteAllText((Join-Path $candidate 'source-identities.json'),([ordered]@{
        schema='rea61b2-e34b-source-identities/1';engine_head=$engineHead;engine_start_head=$engineBase
        compiler_head=$compilerHead;engine_files=$engineIdentity.ToArray();compiler_files=$compilerIdentity.ToArray()
    }|ConvertTo-Json -Depth 20),$utf8)

    Run-Suite 'pe-dll-exports' 'Tests/Test-PeDllExports.ps1' 26
    Run-Suite 'pe-dll-host-invocation' 'Tests/Test-PeDllHostInvocation.ps1' 33
    Run-Suite 'string-pointer-length-abi' 'Tests/Test-StringPointerLengthAbi.ps1' 11
    Run-Suite 'stage7a' 'Test.ps1' 23
    $suiteTotal=0;foreach($suite in $suites){$suiteTotal+=[int]$suite.passed}
    Check 'Inherited Sharnou Compiler regression suites exactly 93/93' ($suiteTotal-eq 93 -and $suites.Count-eq 4) "$suiteTotal/93"

    $e32CaseFile=Join-Path $EngineRoot 'tests/rea6-1b2/e3-2/REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json'
    $e33CaseFile=Join-Path $EngineRoot 'tests/rea6-1b2/e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Cases.json'
    $e34CaseFile=Join-Path $EngineRoot 'tests/rea6-1b2/e3-4/REA6.1B.2-E3.4-Punctuation-Operators-Directives-Cases.json'
    $specFile=Join-Path $EngineRoot 'docs/Implementation/REA6.1B.2-E3.4-Punctuation-Operators-Directives.md'
    $planFile=Join-Path $EngineRoot 'docs/Implementation/REA6.1B.2-Lexer-Implementation-Plan.md'
    foreach($sourceFile in @($e32CaseFile,$e33CaseFile,$e34CaseFile,$fixture,$specFile,$planFile)){
        if(-not(Test-Path -LiteralPath $sourceFile -PathType Leaf)){throw "Required frozen E3.4-B source file missing: $sourceFile"}
    }
    $fixtureText=[IO.File]::ReadAllText($fixture)
    Check 'E3.4 fixture has one exact two-counted-String native export' (([regex]::Matches($fixtureText,'(?m)^\s*export\s+fn\s+')).Count-eq 1 -and $fixtureText.Contains('export fn SharnouRea61B2E34PunctuationOperatorsDirectives(string input, string output)'))
    Check 'E3.4 fixture retains borrowed counted-byte span helpers' ($fixtureText.Contains('sh_span_read_u8_at') -and $fixtureText.Contains('sh_span_write_u8') -and $fixtureText.Contains('sh_string_length'))
    Check 'Punctuation helper enumerates all ten punctuation token categories' (@('kind = 10;','kind = 11;','kind = 12;','kind = 13;','kind = 14;','kind = 15;','kind = 16;','kind = 17;','kind = 18;','kind = 19;')|Where-Object{$fixtureText.Contains($_)}).Count-eq 10
    Check 'Operator helper covers supported and unsupported longest-match prefixes' ($fixtureText.Contains('fn ReaE34OperatorCode') -and $fixtureText.Contains('if (second == 62)') -and $fixtureText.Contains('event_kind = operator_code / 10'))
    Check 'Preprocessor hash/directive/body state machine exists' ($fixtureText.Contains('preprocessor_mode = 1') -and $fixtureText.Contains('preprocessor_mode = 2') -and $fixtureText.Contains('event_kind = 26') -and $fixtureText.Contains('event_kind = 27') -and $fixtureText.Contains('event_kind = 28'))
    Check 'Logical-line directive entry state is tracked and reset on LF' ($fixtureText.Contains('line_has_non_whitespace = 0') -and $fixtureText.Contains('line_has_non_whitespace = 1'))
    Check 'No legacy E3.2/E3.3 OutOfScopeStop scanner path remains in E3.4 fixture' (-not $fixtureText.Contains('event_kind = 6') -and -not $fixtureText.Contains('ReaE33'))
    Check 'Fixture retains bounded raw-byte read/write and counted-string length APIs' ($fixtureText.Contains('sh_span_read_u8_at') -and $fixtureText.Contains('sh_span_write_u8') -and $fixtureText.Contains('sh_string_length'))

    Copy-Item -LiteralPath $e32CaseFile -Destination (Join-Path $candidate 'REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json') -Force
    Copy-Item -LiteralPath $e33CaseFile -Destination (Join-Path $candidate 'REA6.1B.2-E3.3-Decimal-Numbers-Cases.json') -Force
    Copy-Item -LiteralPath $e34CaseFile -Destination (Join-Path $candidate 'REA6.1B.2-E3.4-Punctuation-Operators-Directives-Cases.json') -Force
    New-Item -ItemType Directory -Path (Join-Path $candidate 'frozen-documents') -Force | Out-Null
    Copy-Item -LiteralPath $specFile -Destination (Join-Path $candidate 'frozen-documents/REA6.1B.2-E3.4-Punctuation-Operators-Directives.md') -Force
    Copy-Item -LiteralPath $planFile -Destination (Join-Path $candidate 'frozen-documents/REA6.1B.2-Lexer-Implementation-Plan.md') -Force
    Copy-Item -LiteralPath $fixture -Destination (Join-Path $candidate 'REA6.1B.2-E3.4-Punctuation-Operators-Directives-Probe.sharnou') -Force

    $e32Cases=Build-Corpus $e32CaseFile 'sharnou-rea6-1b2-e3-2-ascii-identifiers-comments-cases/1' 'E3.2_INPUTS_AND_EXPECTED_EVENTS_ONLY' 24 10 9 5
    $e33Cases=Build-Corpus $e33CaseFile 'sharnou-rea6-1b2-e3-3-decimal-numbers-cases/1' 'E3.3_INPUTS_AND_EXPECTED_EVENTS_ONLY' 24 12 8 4
    $e34Cases=Build-Corpus $e34CaseFile 'sharnou-rea6-1b2-e3-4-punctuation-operators-directives-cases/1' 'E3.4_INPUTS_AND_EXPECTED_EVENTS_ONLY' 33 23 10 0

    Set-Overlay $e32Cases 'out_of_scope_number' '6964656e746966696572203137' @(
        (New-Event 1 0 10 1 1),(New-Event 2 10 1 1 11),(New-Event 6 11 0 1 12)
    ) @(
        (New-Event 1 0 10 1 1),(New-Event 2 10 1 1 11),(New-Event 8 11 2 1 12),(New-Event 5 13 0 1 14)
    ) 'accepted_E3.2_to_E3.3_numeric_ownership'
    Set-Overlay $e32Cases 'out_of_scope_punctuation' '6964656e7469666965723b' @(
        (New-Event 1 0 10 1 1),(New-Event 6 10 0 1 11)
    ) @(
        (New-Event 1 0 10 1 1),(New-Event 18 10 1 1 11),(New-Event 5 11 0 1 12)
    ) 'new_E3.2_to_E3.4_semicolon'
    Set-Overlay $e32Cases 'out_of_scope_operator' '6964656e7469666965722b6f74686572' @(
        (New-Event 1 0 10 1 1),(New-Event 6 10 0 1 11)
    ) @(
        (New-Event 1 0 10 1 1),(New-Event 25 10 1 1 11),(New-Event 1 11 5 1 12),(New-Event 5 16 0 1 17)
    ) 'new_E3.2_to_E3.4_unsupported_plus'
    Set-Overlay $e32Cases 'out_of_scope_directive' '23696620464f4f' @(
        (New-Event 6 0 0 1 1)
    ) @(
        (New-Event 26 0 1 1 1),(New-Event 27 1 2 1 2),(New-Event 28 3 4 1 4),(New-Event 5 7 0 1 8)
    ) 'new_E3.2_to_E3.4_directive'
    Set-Overlay $e32Cases 'unclassified_slash' '612f62' @(
        (New-Event 1 0 1 1 1),(New-Event 6 1 0 1 2)
    ) @(
        (New-Event 1 0 1 1 1),(New-Event 25 1 1 1 2),(New-Event 1 2 1 1 3),(New-Event 5 3 0 1 4)
    ) 'new_E3.2_to_E3.4_unclassified_slash'
    Set-Overlay $e33Cases 'out_of_scope_dot' '2e' @(
        (New-Event 6 0 0 1 1)
    ) @(
        (New-Event 19 0 1 1 1),(New-Event 5 1 0 1 2)
    ) 'new_E3.3_to_E3.4_dot'
    Set-Overlay $e33Cases 'out_of_scope_unary_minus' '2d37' @(
        (New-Event 6 0 0 1 1)
    ) @(
        (New-Event 24 0 1 1 1),(New-Event 8 1 1 1 2),(New-Event 5 2 0 1 3)
    ) 'new_E3.3_to_E3.4_minus_then_integer'
    Set-Overlay $e33Cases 'out_of_scope_left_paren' '28' @(
        (New-Event 6 0 0 1 1)
    ) @(
        (New-Event 10 0 1 1 1),(New-Event 5 1 0 1 2)
    ) 'new_E3.3_to_E3.4_left_paren'
    Set-Overlay $e33Cases 'out_of_scope_comma_after_integer' '312c' @(
        (New-Event 8 0 1 1 1),(New-Event 6 1 0 1 2)
    ) @(
        (New-Event 8 0 1 1 1),(New-Event 16 1 1 1 2),(New-Event 5 2 0 1 3)
    ) 'new_E3.3_to_E3.4_integer_then_comma'

    $allCases=@($e32Cases)+@($e33Cases)+@($e34Cases)
    $uniqueRawCount=@($allCases|ForEach-Object{$_.sourceHex}|Sort-Object -Unique).Count
    $uniqueCaseNameCount=@($allCases|ForEach-Object{$_.name}|Sort-Object -Unique).Count
    $e32Changed=@('out_of_scope_number','out_of_scope_punctuation','out_of_scope_operator','out_of_scope_directive','unclassified_slash')
    $e33Changed=@('out_of_scope_dot','out_of_scope_unary_minus','out_of_scope_left_paren','out_of_scope_comma_after_integer')
    $e32Unchanged=@($e32Cases|Where-Object{$e32Changed -notcontains $_.name}).Count
    $e33Unchanged=@($e33Cases|Where-Object{$e33Changed -notcontains $_.name}).Count
    $e34Unmodified=@($e34Cases|Where-Object{Bytes-Equal $_.originalExpected $_.expected}).Count
    $duplicateDotRows=@($allCases|Where-Object{$_.sourceHex-eq '2e'})
    Check 'Combined input queue contains exactly 81 unique named case rows' ($allCases.Count-eq 81 -and $uniqueCaseNameCount-eq 81) "rows=$($allCases.Count); unique_names=$uniqueCaseNameCount"
    Check 'Combined case queue contains exactly 80 unique raw-byte sequences' ($uniqueRawCount-eq 80) ([string]$uniqueRawCount)
    Check 'The duplicate 0x2e input remains two distinct required named rows' ($duplicateDotRows.Count-eq 2 -and @($duplicateDotRows|Where-Object{$_.name-eq 'out_of_scope_dot'}).Count-eq 1 -and @($duplicateDotRows|Where-Object{$_.name-eq 'bare_dot_punctuation'}).Count-eq 1)
    Check 'E3.2 overlay accounting is exactly five migrations and 19 unchanged original goldens' ($e32Changed.Count-eq 5 -and $e32Unchanged-eq 19) "migrations=$($e32Changed.Count); unchanged=$e32Unchanged"
    Check 'E3.3 overlay accounting is exactly four migrations and 20 unchanged original goldens' ($e33Changed.Count-eq 4 -and $e33Unchanged-eq 20) "migrations=$($e33Changed.Count); unchanged=$e33Unchanged"
    Check 'All 33 E3.4 expected-event rows remain byte-for-byte unchanged' ($e34Unmodified-eq 33) ([string]$e34Unmodified)
    Check 'Nine expected-event transitions are exactly 1 accepted + 4 E3.2-to-E3.4 + 4 E3.3-to-E3.4' ($overlayRecords.Count-eq 9 -and @($overlayRecords|Where-Object{$_.transition-eq 'accepted_E3.2_to_E3.3_numeric_ownership'}).Count-eq 1 -and @($overlayRecords|Where-Object{$_.transition -like 'new_E3.2_to_E3.4_*'}).Count-eq 4 -and @($overlayRecords|Where-Object{$_.transition -like 'new_E3.3_to_E3.4_*'}).Count-eq 4)
    [IO.File]::WriteAllText((Join-Path $candidate 'expected-event-overlay-report.json'),([ordered]@{
        schema='rea61b2-e34b-expected-event-overlay-report/1'
        original_corpora_are_immutable=$true;case_count=$allCases.Count;unique_raw_input_count=$uniqueRawCount
        accepted_E3_2_to_E3_3_transitions=1;new_E3_2_to_E3_4_transitions=4;new_E3_3_to_E3_4_transitions=4
        unchanged_E3_2_golden_streams=$e32Unchanged;unchanged_E3_3_golden_streams=$e33Unchanged
        unmodified_E3_4_expected_event_rows=$e34Unmodified;transitions=$overlayRecords.ToArray()
    }|ConvertTo-Json -Depth 20),$utf8)

    & (Join-Path $CompilerRoot 'Stage0/SharnouCompiler.ps1') -Source $fixture -Output $dllPath -OutputKind DynamicLibrary *> (Join-Path $logs 'sharnou-compiler.log')
    $compileExit=[int]$LASTEXITCODE
    if($compileExit-ne 0 -or -not(Test-Path -LiteralPath $dllPath -PathType Leaf)){throw "Pinned Sharnou Compiler failed to emit the exact-head E3.4 DLL; exit=$compileExit."}
    & (Join-Path $CompilerRoot 'Tools/SharnouPEVerify.ps1') -Path $dllPath -ImageKind DynamicLibrary *> (Join-Path $logs 'pe-verifier.log')
    $verifyExit=[int]$LASTEXITCODE
    if($verifyExit-ne 0){throw "Pinned SharnouPEVerify rejected the E3.4 DLL; exit=$verifyExit."}
    [byte[]]$dllBytes=[IO.File]::ReadAllBytes($dllPath)
    $pe=PeAudit $dllBytes
    Check 'Emitted DLL is AMD64 PE32+' ($pe.machine-eq '0x8664' -and $pe.optionalHeader-eq '0x020B' -and $pe.isDll)
    Check 'Exact one named executable-backed non-forwarded native export' ($pe.exports.Count-eq 1 -and $pe.exportFunctionCount-eq 1 -and $pe.exportNameCount-eq 1 -and $pe.exports[0].name-eq 'SharnouRea61B2E34PunctuationOperatorsDirectives')
    Check 'Normal import, delay-import and CLR directory entries are absent' ($pe.directories.normal_import.rva-eq 0 -and $pe.directories.normal_import.size-eq 0 -and $pe.directories.delay_import.rva-eq 0 -and $pe.directories.delay_import.size-eq 0 -and $pe.directories.clr.rva-eq 0 -and $pe.directories.clr.size-eq 0)
    Check 'PE exception directory contains ten ordered RUNTIME_FUNCTION records (120-byte .pdata)' ($pe.runtimeFunctionCount-eq 10 -and $pe.directories.exception.size-eq 120) ([string]$pe.runtimeFunctionCount)
    $unwindAudit=Verify-UnwindLinkmap $dllBytes $pe $candidate $engineHead $dllPath
    $linkmap=Get-Content -LiteralPath (Join-Path $candidate 'SharnouRea61B2E34PunctuationOperatorsDirectives.dll.unwind-linkmap.json') -Raw|ConvertFrom-Json
    $unwindInfo=Get-Content -LiteralPath (Join-Path $candidate 'SharnouRea61B2E34PunctuationOperatorsDirectives.dll.unwindinfo.json') -Raw|ConvertFrom-Json
    $unwindBinary=Join-Path $candidate 'SharnouRea61B2E34PunctuationOperatorsDirectives.dll.unwindinfo.bin'
    [byte[]]$unwindBinaryBytes=[IO.File]::ReadAllBytes($unwindBinary)
    $invalidUnwindHeaders=[Collections.Generic.List[string]]::new()
    foreach($record in $unwindInfo.records){
        $headerHex=[string]$record.unwind_info_hex
        if([string]::IsNullOrWhiteSpace($headerHex) -or $headerHex.Length-lt 2 -or $headerHex-notmatch '^[0-9a-fA-F]{2}'){
            $invalidUnwindHeaders.Add([string]$record.symbol)
        } else {
            $headerByte=[Convert]::ToInt32($headerHex.Substring(0,2),16)
            if((($headerByte -band 7)-ne 1) -or (($headerByte -shr 3)-ne 0)){$invalidUnwindHeaders.Add([string]$record.symbol)}
        }
    }
    Check 'All ten UNWIND_INFO headers encode version 1 / flags 0 and match actual .pdata/.xdata' ($unwindAudit.function_records-eq 10 -and $unwindInfo.schema_version-eq 1 -and $unwindInfo.record_count-eq 10 -and $invalidUnwindHeaders.Count-eq 0) ("invalid_headers="+$invalidUnwindHeaders.Count)
    Check 'Unwind payload is exactly 120 bytes and DWORD aligned' ($unwindBinaryBytes.Length-eq 120 -and $unwindInfo.binary_size_bytes-eq 120 -and $unwindInfo.records_dword_aligned -and $linkmap.xdata_section.virtual_size-eq 120)
    Check 'All unwind operation hashes close over the exact linked .xdata bytes' ($unwindAudit.function_records-eq 10 -and $unwindAudit.unwind_binary_sha256-eq (ShaBytes $unwindBinaryBytes))
    [IO.File]::WriteAllText((Join-Path $candidate 'unwind-audit.json'),($unwindAudit|ConvertTo-Json -Depth 20),$utf8)
    [IO.File]::WriteAllText((Join-Path $candidate 'pe-audit.json'),($pe|ConvertTo-Json -Depth 20),$utf8)

    $interop=New-Interop;$del=New-DelegateType
    $loadArgs=[object[]]::new(1);$loadArgs[0]=[string]$dllPath
    $module=[IntPtr]$interop.GetMethod('LoadLibraryW').Invoke([object]$null,$loadArgs)
    if($module-eq [IntPtr]::Zero){throw 'LoadLibraryW failed for the newly emitted E3.4 DLL.'}
    $getArgs=[object[]]::new(2);$getArgs[0]=[IntPtr]$module;$getArgs[1]=[string]'SharnouRea61B2E34PunctuationOperatorsDirectives'
    $address=[IntPtr]$interop.GetMethod('GetProcAddress').Invoke([object]$null,$getArgs)
    if($address-eq [IntPtr]::Zero){throw 'GetProcAddress did not resolve the exact E3.4 native export.'}
    $script:probeDelegate=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($address,$del)
    Check 'Newly compiled E3.4 DLL loaded and its exact export resolved' ($module-ne [IntPtr]::Zero -and $address-ne [IntPtr]::Zero)

    foreach($case in $allCases){
        $null=Invoke-E34Case $case $true
        $null=Invoke-E34Case $case $false
    }
    Check 'All 81 named rows pass exact and one-byte-short modes (162 native invocations)' ($nativeCases.Count-eq 162 -and @($nativeCases|Where-Object{-not $_.passed}).Count-eq 0)
    Check 'All 324 input/output pointers exceed 4 GiB' (@($nativeCases|Where-Object{-not $_.input_pointer_above_4gib -or -not $_.output_pointer_above_4gib}).Count-eq 0)
    $uniqueInputs=@($nativeCases|ForEach-Object{$_.input_pointer}|Sort-Object -Unique).Count
    $uniqueOutputs=@($nativeCases|ForEach-Object{$_.output_pointer}|Sort-Object -Unique).Count
    $uniqueCombined=@(@($nativeCases|ForEach-Object{$_.input_pointer})+@($nativeCases|ForEach-Object{$_.output_pointer})|Sort-Object -Unique).Count
    Check 'All 162 input and output allocations are distinct and all 324 addresses are mutually unique' ($uniqueInputs-eq 162 -and $uniqueOutputs-eq 162 -and $uniqueCombined-eq 324) "inputs=$uniqueInputs; outputs=$uniqueOutputs; all=$uniqueCombined"
    Check 'All 162 calls preserve borrowed source spans and exact/short output tail and external sentinel guards' (@($nativeCases|Where-Object{-not $_.source_preserved -or -not $_.sentinel_is_a5 -or -not $_.final_record_unwritten_completely -or -not $_.unused_output_bytes_untouched}).Count-eq 0)
    $nativeLog=[Collections.Generic.List[string]]::new()
    foreach($row in $nativeCases){$nativeLog.Add(([string]$row.case_name)+[char]9+([string]$row.mode)+[char]9+([string]$row.input_pointer)+[char]9+([string]$row.output_pointer)+[char]9+([string]$row.actual_return)+[char]9+([string]$row.expected_trace_sha256)+[char]9+([string]$row.actual_output_sha256))}
    [IO.File]::WriteAllLines((Join-Path $logs 'native-runner.log'),$nativeLog.ToArray(),$utf8)
    [IO.File]::WriteAllText((Join-Path $candidate 'native-replay.json'),($nativeCases.ToArray()|ConvertTo-Json -Depth 24),$utf8)
    [IO.File]::WriteAllText((Join-Path $candidate 'suite-results.json'),($suites.ToArray()|ConvertTo-Json -Depth 16),$utf8)

    $freeArgs=[object[]]::new(1);$freeArgs[0]=[IntPtr]$module
    if(-not [bool]$interop.GetMethod('FreeLibrary').Invoke([object]$null,$freeArgs)){throw 'FreeLibrary failed for the E3.4 DLL.'}
    $module=[IntPtr]::Zero

    $report=[ordered]@{
        schema='rea61b2-e34b-primary-report/1';disposition='PASS_PRIMARY_NATIVE_E3_4B_CANDIDATE'
        engine_head=$engineHead;engine_start_head=$engineBase;compiler_head=$compilerHead
        runner_os='Windows Server 2022';runner_build=[Environment]::OSVersion.Version.Build;architecture='AMD64';is_64bit_process=[Environment]::Is64BitProcess
        fixture_blob=$fixtureBlobExpected;fixture_sha256=(ShaFile $fixture)
        e3_4_spec_blob=$specBlobExpected;e3_4_case_corpus_blob=$casesBlobExpected;e3_2_case_corpus_blob='cc3582e27c454570530cf370e472b001343bc017'
        e3_3_case_corpus_blob='8d6351773aeee31c3b46d8fecc97785fce149d46';implementation_plan_blob=$planBlobExpected
        dll_file='SharnouRea61B2E34PunctuationOperatorsDirectives.dll';dll_sha256=(ShaFile $dllPath);dll_bytes=(Get-Item -LiteralPath $dllPath).Length
        export_count=$pe.exports.Count;runtime_function_count=$pe.runtimeFunctionCount
        unwind_function_records=$unwindAudit.function_records;unwind_payload_bytes=$unwindBinaryBytes.Length
        normal_imports_absent=$true;delay_imports_absent=$true;clr_directory_absent=$true
        inherited_compiler_regressions='93/93';named_case_rows=$allCases.Count;unique_raw_input_sequences=$uniqueRawCount
        expected_event_transitions=$overlayRecords.Count;accepted_E3_2_to_E3_3_transitions=1;new_E3_2_to_E3_4_transitions=4;new_E3_3_to_E3_4_transitions=4
        unchanged_E3_2_goldens=$e32Unchanged;unchanged_E3_3_goldens=$e33Unchanged;unmodified_E3_4_rows=$e34Unmodified
        native_execution_performed=$true;native_invocations=$nativeCases.Count;exact_capacity_calls=81;one_byte_short_calls=81
        input_pointer_above_4gib_calls=@($nativeCases|Where-Object{$_.input_pointer_above_4gib}).Count
        output_pointer_above_4gib_calls=@($nativeCases|Where-Object{$_.output_pointer_above_4gib}).Count
        unique_input_allocations=$uniqueInputs;unique_output_allocations=$uniqueOutputs;unique_combined_addresses=$uniqueCombined
        source_preservation_passes=@($nativeCases|Where-Object{$_.source_preserved}).Count
        output_sentinel_passes=@($nativeCases|Where-Object{$_.sentinel_is_a5}).Count
        checks=$checks.ToArray();check_count=$checks.Count;passed=$checks.Count;failed=0
        e3_4_accepted=$false;e3_5_authorized=$false;integrated_b2_22_vectors_executed=$false;b2_aggregate_accepted=$false
    }
    [IO.File]::WriteAllText((Join-Path $candidate 'PrimaryReport.json'),($report|ConvertTo-Json -Depth 28),$utf8)
    $pkg=Package-Candidate
    Verify-CandidateManifest
    Write-Host ("E3.4-B PRIMARY NATIVE PASS {0}/{0}; DLL_SHA256={1}; calls={2}; manifest_rows={3}; package_sha256={4}" -f $checks.Count,$report.dll_sha256,$nativeCases.Count,$pkg.manifestRows,$pkg.sha256)
    Write-Host ("CANDIDATE_ZIP={0}" -f $pkg.path)
} catch {
    $failure=[ordered]@{
        schema='rea61b2-e34b-primary-report/1';disposition='REVISE_PRIMARY_NATIVE_E3_4B_FAILED'
        engine_head=$(try{GitValue $EngineRoot @('rev-parse','HEAD')}catch{''})
        engine_start_head=$engineBase;compiler_head=$(try{GitValue $CompilerRoot @('rev-parse','HEAD')}catch{''})
        error=[string]$_.Exception.Message;exception_type=$_.Exception.GetType().FullName
        script_stack=[string]$_.ScriptStackTrace;script_line=[int]$_.InvocationInfo.ScriptLineNumber
        checks=$checks.ToArray();check_count=$checks.Count;passed=@($checks|Where-Object{$_.passed}).Count;failed=1
        native_execution_performed=$script:nativeExecuted;e3_4_accepted=$false;e3_5_authorized=$false
        integrated_b2_22_vectors_executed=$false;b2_aggregate_accepted=$false;attempted_native_invocations=$nativeCases.Count
    }
    try {
        [IO.File]::WriteAllText((Join-Path $candidate 'PrimaryReport.json'),($failure|ConvertTo-Json -Depth 24),$utf8)
        if($suites.Count-gt 0){[IO.File]::WriteAllText((Join-Path $candidate 'suite-results.json'),($suites.ToArray()|ConvertTo-Json -Depth 16),$utf8)}
        if($nativeCases.Count-gt 0){[IO.File]::WriteAllText((Join-Path $candidate 'native-replay.json'),($nativeCases.ToArray()|ConvertTo-Json -Depth 24),$utf8)}
        if($overlayRecords.Count-gt 0){[IO.File]::WriteAllText((Join-Path $candidate 'expected-event-overlay-report.json'),($overlayRecords.ToArray()|ConvertTo-Json -Depth 20),$utf8)}
        $pkg=Package-Candidate
        try{Verify-CandidateManifest}catch{Write-Warning ("Failure candidate manifest validation: "+$_.Exception.Message)}
        Write-Host ("E3.4-B failure candidate package SHA256={0}" -f $pkg.sha256)
    } catch { Write-Warning ("Could not package E3.4-B failure evidence: "+$_.Exception.Message) }
    Write-Error ("E3.4-B primary execution failed: "+$_.Exception.Message)
    exit 1
} finally {
    foreach($p in $allocations){try{[Runtime.InteropServices.Marshal]::FreeHGlobal($p)}catch{}}
    if($module-ne [IntPtr]::Zero -and $null-ne $interop){
        try{$a=[object[]]::new(1);$a[0]=[IntPtr]$module;$null=$interop.GetMethod('FreeLibrary').Invoke([object]$null,$a)}catch{}
    }
}
