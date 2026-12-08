[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$PackageZip,
    [Parameter(Mandatory=$true)][string]$CompilerRoot,
    [Parameter(Mandatory=$true)][string]$EngineRoot,
    [Parameter(Mandatory=$true)][string]$ReviewOutput
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$PackageZip=[IO.Path]::GetFullPath($PackageZip)
$CompilerRoot=[IO.Path]::GetFullPath($CompilerRoot)
$EngineRoot=[IO.Path]::GetFullPath($EngineRoot)
$ReviewOutput=[IO.Path]::GetFullPath($ReviewOutput)
$checks=[Collections.Generic.List[object]]::new()
$allocations=[Collections.Generic.List[IntPtr]]::new()
$module=[IntPtr]::Zero
$interop=$null
$script:downloadedProbe=$null
$temp=Join-Path ([IO.Path]::GetTempPath()) ('REA61B2E34CReview-'+[guid]::NewGuid().ToString('N'))
$engineBase='b30542c00bb6e99b0fbaa4968b69ec352d47837b'
$compilerPin='2ab1ff8b90d4329e3b784ea023d3b3f8179e4794'
function Check([string]$Name,[bool]$Passed,[string]$Detail='') {
    $checks.Add([pscustomobject]@{name=$Name;passed=$Passed;detail=$Detail})
    if(-not $Passed){throw "Independent E3.4-C review failed: $Name $Detail"}
}
function Sha([byte[]]$Bytes) {
    $h=[Security.Cryptography.SHA256]::Create()
    try{return ([BitConverter]::ToString($h.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant()}
    finally{$h.Dispose()}
}
function GitValue([string]$Root,[string[]]$GitArguments) {
    $v=& git -C $Root @GitArguments
    if($LASTEXITCODE-ne 0){throw "git command failed: $($GitArguments -join ' ')"}
    return ([string]$v).Trim()
}
function U16([byte[]]$b,[int]$o) {
    if($o-lt 0 -or ($o+2)-gt $b.Length){throw 'Independent PE U16 bounds.'}
    return [BitConverter]::ToUInt16($b,$o)
}
function U32([byte[]]$b,[int]$o) {
    if($o-lt 0 -or ($o+4)-gt $b.Length){throw 'Independent PE U32 bounds.'}
    return [BitConverter]::ToUInt32($b,$o)
}
function MapRva([uint64]$r,[uint64]$n,$sections,[int]$length) {
    foreach($s in $sections) {
        if($r-ge $s.virtualAddress -and ($r+$n)-le ($s.virtualAddress+$s.rawBytes)) {
            $p=[uint64]$s.rawPointer+($r-$s.virtualAddress)
            if(($p+$n)-gt [uint64]$length){throw 'Independent PE RVA maps outside file.'}
            return [int]$p
        }
    }
    throw ('Independent PE RVA lacks raw section backing: 0x{0:X8}' -f $r)
}
function Inspect-DownloadedPe([byte[]]$b) {
    if($b.Length-lt 512 -or $b[0]-ne 0x4D -or $b[1]-ne 0x5A){throw 'Downloaded DLL has no valid MZ header.'}
    $pe=[int](U32 $b 0x3C)
    if($pe-lt 0 -or ($pe+24)-gt $b.Length -or $b[$pe]-ne 0x50 -or $b[$pe+1]-ne 0x45 -or $b[$pe+2]-ne 0 -or $b[$pe+3]-ne 0){throw 'Downloaded DLL has an invalid PE signature.'}
    $machine=U16 $b ($pe+4);$sectionCount=U16 $b ($pe+6);$optionalSize=U16 $b ($pe+20);$characteristics=U16 $b ($pe+22);$opt=$pe+24
    if($optionalSize-lt 240 -or ($opt+$optionalSize)-gt $b.Length -or (U16 $b $opt)-ne 0x20B -or (U32 $b ($opt+108))-lt 16){throw 'Downloaded image is not a complete PE32+ image.'}
    $table=$opt+$optionalSize
    if(($table+$sectionCount*40)-gt $b.Length){throw 'Downloaded PE section table is truncated.'}
    $sections=[Collections.Generic.List[object]]::new()
    for($i=0;$i -lt $sectionCount;$i++){
        $h=$table+$i*40;$raw=[uint64](U32 $b ($h+16));$ptr=[uint64](U32 $b ($h+20))
        if(($ptr+$raw)-gt [uint64]$b.Length){throw 'Downloaded PE section exceeds actual file bytes.'}
        $sections.Add([pscustomobject]@{
            name=[Text.Encoding]::ASCII.GetString($b,$h,8).Trim([char[]]@(0))
            virtualAddress=[uint64](U32 $b ($h+12))
            rawBytes=$raw
            rawPointer=$ptr
            flags=[uint32](U32 $b ($h+36))
        })
    }
    $exportRva=[uint64](U32 $b ($opt+112));$exportSize=[uint64](U32 $b ($opt+116))
    if($exportRva-eq 0 -or $exportSize-lt 40){throw 'Downloaded DLL export directory absent or truncated.'}
    $exportOffset=MapRva $exportRva 40 $sections $b.Length
    $baseOrdinal=U32 $b ($exportOffset+16);$functionCount=U32 $b ($exportOffset+20);$nameCount=U32 $b ($exportOffset+24)
    if($functionCount-gt 4096 -or $nameCount-gt 4096){throw 'Downloaded PE export count exceeds audit cap.'}
    $functionTable=MapRva ([uint64](U32 $b ($exportOffset+28))) ([uint64](4*$functionCount)) $sections $b.Length
    $nameTable=MapRva ([uint64](U32 $b ($exportOffset+32))) ([uint64](4*$nameCount)) $sections $b.Length
    $ordinalTable=MapRva ([uint64](U32 $b ($exportOffset+36))) ([uint64](2*$nameCount)) $sections $b.Length
    $exports=[Collections.Generic.List[object]]::new()
    for($i=0;$i -lt $nameCount;$i++){
        $nameRva=[uint64](U32 $b ($nameTable+4*$i));$nameOffset=MapRva $nameRva 1 $sections $b.Length;$limit=$b.Length
        foreach($s in $sections){if($nameRva-ge $s.virtualAddress -and $nameRva-lt($s.virtualAddress+$s.rawBytes)){$limit=[int]($s.rawPointer+$s.rawBytes);break}}
        $end=$nameOffset;while($end-lt $limit -and $b[$end]-ne 0){$end++}
        if($end-eq $limit){throw 'Downloaded export name is unterminated.'}
        $name=[Text.Encoding]::ASCII.GetString($b,$nameOffset,$end-$nameOffset)
        $ordinalIndex=U16 $b ($ordinalTable+2*$i)
        if($ordinalIndex-ge $functionCount){throw 'Downloaded export ordinal index out of range.'}
        $functionRva=[uint64](U32 $b ($functionTable+4*$ordinalIndex))
        if($functionRva-ge $exportRva -and $functionRva-lt($exportRva+$exportSize)){throw "Downloaded export $name is a forwarder."}
        $backed=''
        foreach($s in $sections){if($functionRva-ge $s.virtualAddress -and $functionRva-lt($s.virtualAddress+$s.rawBytes) -and ($s.flags-band 0x20000000)){$backed=$s.name;break}}
        if(-not $backed){throw "Downloaded export $name is not backed by executable raw bytes."}
        $exports.Add([pscustomobject]@{name=$name;ordinal=([uint32]$baseOrdinal+$ordinalIndex);rva=$functionRva;section=$backed})
    }
    $directories=[ordered]@{
        import=@{rva=[uint64](U32 $b ($opt+120));size=[uint64](U32 $b ($opt+124))}
        exception=@{rva=[uint64](U32 $b ($opt+136));size=[uint64](U32 $b ($opt+140))}
        delay_import=@{rva=[uint64](U32 $b ($opt+216));size=[uint64](U32 $b ($opt+220))}
        clr=@{rva=[uint64](U32 $b ($opt+224));size=[uint64](U32 $b ($opt+228))}
    }
    foreach($n in @('import','delay_import','clr')){
        $d=$directories[$n]
        if(($d.rva-eq 0)-ne($d.size-eq 0)){throw "Downloaded $n data directory contains only one of RVA/size."}
        if($d.rva-ne 0){throw "Downloaded probe has a nonempty $n directory."}
    }
    $exception=$directories.exception
    if($exception.rva-eq 0 -or $exception.size-lt 12 -or ($exception.size%12)-ne 0){throw 'Downloaded AMD64 exception directory absent or malformed.'}
    $pdata=MapRva $exception.rva $exception.size $sections $b.Length
    $functions=[Collections.Generic.List[object]]::new();$lastBegin=[uint64]0
    for($p=$pdata;$p-lt($pdata+$exception.size);$p+=12){
        $begin=[uint64](U32 $b $p);$finish=[uint64](U32 $b ($p+4));$unwindRva=[uint64](U32 $b ($p+8))
        if($begin-ge $finish -or $unwindRva-eq 0 -or ($functions.Count-gt 0 -and $begin-lt $lastBegin)){throw 'Downloaded .pdata entries are malformed or unordered.'}
        $lastBegin=$begin;$execSection=''
        foreach($s in $sections){if($begin-ge $s.virtualAddress -and $finish-le($s.virtualAddress+$s.rawBytes) -and ($s.flags-band 0x20000000)){$execSection=$s.name;break}}
        if(-not $execSection){throw 'Downloaded runtime-function range is not executable/raw-backed.'}
        $x=MapRva $unwindRva 4 $sections $b.Length
        $version=[int]($b[$x]-band 7);$flags=[int]($b[$x]-shr 3);$prologue=[int]$b[$x+1];$slots=[int]$b[$x+2]
        if($version-ne 1 -or $flags-ne 0 -or $prologue-gt($finish-$begin)){throw 'Downloaded UNWIND_INFO header invalid/unsupported.'}
        $total=4+(2*$slots);$aligned=[int]([Math]::Ceiling($total/4.0)*4);$null=MapRva $unwindRva ([uint64]$aligned) $sections $b.Length
        $stackBytes=0;$slot=0
        while($slot-lt $slots){
            $co=$x+4+(2*$slot);$op=[int]($b[$co+1]-band 15);$info=[int](($b[$co+1]-shr 4)-band 15)
            switch($op){
                0 {$stackBytes+=8;$slot+=1}
                1 {
                    if($info-eq 0){if($slot+1-ge $slots){throw 'Downloaded UWOP_ALLOC_LARGE scaled record truncated.'};$stackBytes+=([uint64](U16 $b ($x+4+2*($slot+1)))*8);$slot+=2}
                    elseif($info-eq 1){if($slot+2-ge $slots){throw 'Downloaded UWOP_ALLOC_LARGE unscaled record truncated.'};$lo=[uint64](U16 $b ($x+4+2*($slot+1)));$hi=[uint64](U16 $b ($x+4+2*($slot+2)));$stackBytes+=($lo+($hi-shl 16));$slot+=3}
                    else{throw 'Downloaded UWOP_ALLOC_LARGE OpInfo reserved.'}
                }
                2 {$stackBytes+=($info*8)+8;$slot+=1}
                3 {$slot+=1}
                4 {if($slot+1-ge $slots){throw 'Downloaded UWOP_SAVE_NONVOL truncated.'};$slot+=2}
                5 {if($slot+2-ge $slots){throw 'Downloaded UWOP_SAVE_NONVOL_FAR truncated.'};$slot+=3}
                8 {if($slot+1-ge $slots){throw 'Downloaded UWOP_SAVE_XMM128 truncated.'};$slot+=2}
                9 {if($slot+2-ge $slots){throw 'Downloaded UWOP_SAVE_XMM128_FAR truncated.'};$slot+=3}
                default {throw "Downloaded UNWIND_INFO contains unsupported opcode $op."}
            }
        }
        $functions.Add([pscustomobject]@{beginRva=$begin;endRva=$finish;unwindRva=$unwindRva;section=$execSection;version=$version;flags=$flags;codeSlots=$slots;stackAllocationBytes=$stackBytes})
    }
    $entryFunction=$null
    foreach($e in $exports){foreach($f in $functions){if($e.rva-eq $f.beginRva){$entryFunction=$f;break}}}
    if($null-eq $entryFunction){throw 'Downloaded decimal-number export has no exact .pdata/.xdata record.'}
    if($entryFunction.stackAllocationBytes-lt 32){throw "Downloaded decimal-number exported frame allocates only $($entryFunction.stackAllocationBytes) bytes."}
    return [pscustomobject]@{
        bytes=$b.Length;sha256=(Sha $b);machine=('0x{0:X4}' -f $machine)
        optionalHeader=('0x{0:X4}' -f (U16 $b $opt));isDll=[bool]($characteristics-band 0x2000)
        sectionCount=$sectionCount;sections=$sections.ToArray()
        exports=$exports.ToArray();exportFunctionCount=$functionCount;exportNameCount=$nameCount
        directories=$directories;runtimeFunctionCount=$functions.Count;runtimeFunctions=$functions.ToArray()
        exportedProbeStackAllocationBytes=$entryFunction.stackAllocationBytes
    }
}
function New-Assembly([string]$name){
    $an=[Reflection.AssemblyName]::new($name)
    $m=[Reflection.Emit.AssemblyBuilder].GetMethod('DefineDynamicAssembly',[Reflection.BindingFlags]::Public -bor [Reflection.BindingFlags]::Static,$null,[Type[]]@([Reflection.AssemblyName],[Reflection.Emit.AssemblyBuilderAccess]),$null)
    if($null-ne $m){return $m.Invoke($null,[object[]]@($an,[Reflection.Emit.AssemblyBuilderAccess]::Run))}
    return [AppDomain]::CurrentDomain.DefineDynamicAssembly($an,[Reflection.Emit.AssemblyBuilderAccess]::Run)
}
function New-InteropType {
    $a=New-Assembly 'REA61B2E2IndependentInterop';$m=$a.DefineDynamicModule('Native');$t=$m.DefineType('NativeMethods',[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Abstract -bor [Reflection.TypeAttributes]::Sealed)
    $pa=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::Static -bor [Reflection.MethodAttributes]::PinvokeImpl;$pr=[Reflection.MethodImplAttributes]::PreserveSig
    $x=$t.DefinePInvokeMethod('LoadLibraryW','kernel32.dll','LoadLibraryW',$pa,[Reflection.CallingConventions]::Standard,[IntPtr],[Type[]]@([string]),[Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::Unicode);$x.SetImplementationFlags($x.GetMethodImplementationFlags()-bor $pr)
    $x=$t.DefinePInvokeMethod('GetProcAddress','kernel32.dll','GetProcAddress',$pa,[Reflection.CallingConventions]::Standard,[IntPtr],[Type[]]@([IntPtr],[string]),[Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::Ansi);$x.SetImplementationFlags($x.GetMethodImplementationFlags()-bor $pr)
    $x=$t.DefinePInvokeMethod('FreeLibrary','kernel32.dll','FreeLibrary',$pa,[Reflection.CallingConventions]::Standard,[bool],[Type[]]@([IntPtr]),[Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::None);$x.SetImplementationFlags($x.GetMethodImplementationFlags()-bor $pr)
    return $t.CreateType()
}
function New-DelegateType {
    $a=New-Assembly 'REA61B2E2IndependentDelegate';$m=$a.DefineDynamicModule('Delegate');$t=$m.DefineType('FourSlot',[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Class -bor [Reflection.TypeAttributes]::Sealed,[MulticastDelegate])
    $ca=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::RTSpecialName;$c=$t.DefineConstructor($ca,[Reflection.CallingConventions]::Standard,[Type[]]@([object],[IntPtr]));$c.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
    $ia=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::Virtual;$i=$t.DefineMethod('Invoke',$ia,[int],[Type[]]@([IntPtr],[UInt32],[IntPtr],[UInt32]));$i.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
    $ac=[Runtime.InteropServices.UnmanagedFunctionPointerAttribute].GetConstructor([Type[]]@([Runtime.InteropServices.CallingConvention]));$t.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($ac,[object[]]@([Runtime.InteropServices.CallingConvention]::Winapi)))
    return $t.CreateType()
}
function New-GuardedSpan([byte[]]$payload,[int]$physical){
    if($physical-lt $payload.Length -or $physical-le 0){throw 'Invalid independent span size.'}
    $p=[Runtime.InteropServices.Marshal]::AllocHGlobal($physical);if($p-eq [IntPtr]::Zero){throw 'Independent AllocHGlobal returned NULL.'}
    $allocations.Add($p);for($i=0;$i-lt $physical;$i++){[Runtime.InteropServices.Marshal]::WriteByte($p,$i,[byte]0xA5)}
    if($payload.Length-gt 0){[Runtime.InteropServices.Marshal]::Copy($payload,0,$p,$payload.Length)}
    return $p
}

function Add-E33ExpectedEvent([Collections.Generic.List[byte]]$Buffer,$Event) {
    foreach($field in @([int]$Event.kind,[int]$Event.source_byte_offset,[int]$Event.source_byte_length,[int]$Event.line,[int]$Event.column,[int]$Event.diagnostic_id)){
        if($field-lt 0){throw 'Negative downloaded E3.3 event field.'}
        $encoded=[BitConverter]::GetBytes([uint32]$field)
        foreach($b in $encoded){$Buffer.Add([byte]$b)}
    }
}
function Build-E32Cases([string]$CaseSpecText) {
    $spec=$CaseSpecText|ConvertFrom-Json
    if($spec.schema-ne 'sharnou-rea6-1b2-e3-2-ascii-identifiers-comments-cases/1' -or $spec.status-ne 'E3.2_INPUTS_AND_EXPECTED_EVENTS_ONLY' -or $spec.event_record_schema-ne 'six u32 LE fields: kind, byte_offset, byte_length, line, column, diagnostic_id'){throw 'Independent E3.2 case schema/status/record contract mismatch.'}
    $items=[Collections.Generic.List[object]]::new()
    $complete=0;$diagnostic=0;$outOfScope=0
    foreach($entry in $spec.cases){
        $hex=[string]$entry.source_hex
        if(($hex.Length%2)-ne 0 -or $hex-notmatch '^[0-9A-Fa-f]*$'){throw "Invalid downloaded E3.2 raw bytes in case $($entry.id)."}
        $bytes=[byte[]]::new([int]($hex.Length/2))
        for($i=0;$i-lt $bytes.Length;$i++){$bytes[$i]=[Convert]::ToByte($hex.Substring($i*2,2),16)}
        $expected=[Collections.Generic.List[byte]]::new()
        if($null-eq $entry.events -or @($entry.events).Count-eq 0){throw "Downloaded E3.2 case $($entry.id) has no events."}
        foreach($event in $entry.events){Add-E33ExpectedEvent $expected $event}
        switch([string]$entry.status){
            'complete' {$complete++;if([int]$entry.events[-1].kind-ne 5){throw "Downloaded complete case $($entry.id) does not end in EOF."}}
            'diagnostic' {$diagnostic++;if([int]$entry.events[-1].kind-ne 7 -or [int]$entry.events[-1].diagnostic_id-lt 1){throw "Downloaded diagnostic case $($entry.id) has invalid final event."}}
            'out_of_scope_stop' {$outOfScope++;if([int]$entry.events[-1].kind-ne 6){throw "Downloaded out-of-scope case $($entry.id) has invalid final event."}}
            default {throw "Unknown downloaded E3.2 status $($entry.status)."}
        }
        $items.Add([pscustomobject]@{name=[string]$entry.id;bytes=[byte[]]$bytes;expected=[byte[]]$expected.ToArray();status=[string]$entry.status;eventCount=@($entry.events).Count})
    }
    if($items.Count-ne 24 -or $complete-ne 10 -or $diagnostic-ne 9 -or $outOfScope-ne 5){throw "Downloaded E3.2 partition mismatch: total=$($items.Count), complete=$complete, diagnostic=$diagnostic, out-of-scope=$outOfScope."}
    return $items.ToArray()
}
function Build-E33Cases([string]$CaseSpecText) {
    $spec=$CaseSpecText|ConvertFrom-Json
    if($spec.schema-ne 'sharnou-rea6-1b2-e3-3-decimal-numbers-cases/1' -or $spec.status-ne 'E3.3_INPUTS_AND_EXPECTED_EVENTS_ONLY' -or $spec.event_record_schema-ne 'six u32 LE fields: kind, byte_offset, byte_length, line, column, diagnostic_id; 24 bytes'){throw 'Independent E3.3 case schema/status/record contract mismatch.'}
    $items=[Collections.Generic.List[object]]::new();$complete=0;$diagnostic=0;$outOfScope=0
    foreach($entry in $spec.cases){
        $hex=[string]$entry.source_hex
        if(($hex.Length%2)-ne 0 -or $hex-notmatch '^[0-9A-Fa-f]*$'){throw "Invalid downloaded E3.3 raw bytes in $($entry.id)."}
        $bytes=[byte[]]::new([int]($hex.Length/2))
        for($i=0;$i-lt $bytes.Length;$i++){$bytes[$i]=[Convert]::ToByte($hex.Substring($i*2,2),16)}
        $expected=[Collections.Generic.List[byte]]::new()
        if($null-eq $entry.events -or @($entry.events).Count-eq 0){throw "Downloaded E3.2 case $($entry.id) has no events."}
        foreach($event in $entry.events){Add-E33ExpectedEvent $expected $event}
        switch([string]$entry.status){
            'complete' {$complete++;if([int]$entry.events[-1].kind-ne 5){throw "Downloaded complete E3.3 case $($entry.id) lacks EOF."}}
            'diagnostic' {$diagnostic++;if([int]$entry.events[-1].kind-ne 7 -or [int]$entry.events[-1].diagnostic_id-ne 4){throw "Downloaded E3.3 case $($entry.id) lacks INVALID_NUMBER."}}
            'out_of_scope_stop' {$outOfScope++;if([int]$entry.events[-1].kind-ne 6){throw "Downloaded E3.3 case $($entry.id) lacks OutOfScopeStop."}}
            default {throw "Unknown E3.3 status $($entry.status)."}
        }
        $items.Add([pscustomobject]@{name=[string]$entry.id;bytes=[byte[]]$bytes;expected=[byte[]]$expected.ToArray();status=[string]$entry.status;eventCount=@($entry.events).Count})
    }
    if($items.Count-ne 24 -or $complete-ne 12 -or $diagnostic-ne 8 -or $outOfScope-ne 4){throw "Downloaded E3.2 partition mismatch: total=$($items.Count), complete=$complete, diagnostic=$diagnostic, out-of-scope=$outOfScope."}
    return $items.ToArray()
}
function Replay-DownloadedE33([string]$Name,[byte[]]$Bytes,[byte[]]$Expected,[int]$EventCount,[string]$Status,[bool]$Exact) {
    if($Expected.Length-ne ($EventCount*24)){throw "$Name downloaded expected event count/length mismatch."}
    $capacity=if($Exact){$Expected.Length}else{$Expected.Length-1}
    $ip=New-GuardedSpan $Bytes ([Math]::Max(1,$Bytes.Length))
    $op=New-GuardedSpan ([byte[]]::new(0)) ($capacity+1)
    $actualReturn=[int]$script:downloadedProbe.Invoke($ip,[uint32]$Bytes.Length,$op,[uint32]$capacity)
    if($ip.ToInt64()-le [uint32]::MaxValue -or $op.ToInt64()-le [uint32]::MaxValue){throw "$Name downloaded native pointers did not exceed 4 GiB."}
    $sourceAfter=[byte[]]::new($Bytes.Length)
    if($Bytes.Length-gt 0){[Runtime.InteropServices.Marshal]::Copy($ip,$sourceAfter,0,$Bytes.Length)}
    if(([BitConverter]::ToString($sourceAfter))-ne ([BitConverter]::ToString($Bytes))){throw "$Name downloaded DLL modified the source."}
    $actual=[byte[]]::new($capacity)
    if($capacity-gt 0){[Runtime.InteropServices.Marshal]::Copy($op,$actual,0,$capacity)}
    $sentinel=[int][Runtime.InteropServices.Marshal]::ReadByte($op,$capacity)
    if($Exact){
        $expectedReturn=$Expected.Length
        if($actualReturn-ne $expectedReturn -or ([BitConverter]::ToString($actual))-ne ([BitConverter]::ToString($Expected)) -or $sentinel-ne 0xA5){throw "$Name exact downloaded E3.3 event mismatch."}
        $tailUntouched=$true
    }else{
        $expectedReturn=-2;$prefixLength=$Expected.Length-24
        $prefix=[byte[]]::new($prefixLength);if($prefixLength-gt 0){[Array]::Copy($Expected,0,$prefix,0,$prefixLength)}
        $actualPrefix=[byte[]]::new($prefixLength);if($prefixLength-gt 0){[Array]::Copy($actual,0,$actualPrefix,0,$prefixLength)}
        $tailUntouched=$true
        for($i=$prefixLength;$i-lt $capacity;$i++){if($actual[$i]-ne 0xA5){$tailUntouched=$false;break}}
        if($actualReturn-ne -2 -or ([BitConverter]::ToString($actualPrefix))-ne ([BitConverter]::ToString($prefix)) -or -not $tailUntouched -or $sentinel-ne 0xA5){throw "$Name one-byte-short downloaded E3.3 preflight mismatch."}
    }
    return [pscustomobject]@{
        caseName=$Name;mode=$(if($Exact){'exact'}else{'one-byte-short'});status=$Status
        inputBytes=$Bytes.Length;eventCount=$EventCount;expectedTraceBytes=$Expected.Length;capacity=$capacity
        inputPointer=('0x{0:X16}' -f $ip.ToInt64());outputPointer=('0x{0:X16}' -f $op.ToInt64())
        inputPointerAbove4GiB=$true;outputPointerAbove4GiB=$true
        actualReturn=$actualReturn;expectedReturn=$expectedReturn
        outputSha256=(Sha $actual);expectedTraceSha256=(Sha $Expected)
        sentinel=$sentinel;sourcePreserved=$true;tailUntouched=$tailUntouched;passed=$true
    }
}

function Evt([int]$k,[int]$o,[int]$n,[int]$l,[int]$c,[int]$d=0){[pscustomobject]@{kind=$k;source_byte_offset=$o;source_byte_length=$n;line=$l;column=$c;diagnostic_id=$d}}
function EventBytes([object[]]$events){$b=[Collections.Generic.List[byte]]::new();foreach($e in $events){Add-E33ExpectedEvent $b $e};return ,([byte[]]$b.ToArray())}
function EqBytes([byte[]]$a,[byte[]]$b){if($a.Length-ne $b.Length){return $false};return (([BitConverter]::ToString($a))-ceq([BitConverter]::ToString($b)))}
function Build-E34Cases([string]$json){
 $d=$json|ConvertFrom-Json
 if($d.schema-ne 'sharnou-rea6-1b2-e3-4-punctuation-operators-directives-cases/1'-or $d.status-ne 'E3.4_INPUTS_AND_EXPECTED_EVENTS_ONLY'-or $d.event_record_schema-notlike 'six u32 LE fields: kind, byte_offset, byte_length, line, column, diagnostic_id*'){throw 'E3.4 case contract mismatch.'}
 $rows=[Collections.Generic.List[object]]::new();$complete=0;$diagnostic=0
 foreach($e in $d.cases){
  $hex=([string]$e.source_hex).ToLowerInvariant();if(($hex.Length%2)-ne 0-or $hex-notmatch '^[0-9a-f]*$'){throw "Bad E3.4 source hex $($e.id)."}
  [byte[]]$raw=[byte[]]::new([int]($hex.Length/2));for($i=0;$i-lt $raw.Length;$i++){$raw[$i]=[Convert]::ToByte($hex.Substring(2*$i,2),16)}
  if(@($e.events).Count-lt 1){throw "Empty E3.4 golden $($e.id)."}
  $buf=[Collections.Generic.List[byte]]::new();foreach($ev in $e.events){Add-E33ExpectedEvent $buf $ev};[byte[]]$expected=$buf.ToArray()
  switch([string]$e.status){'complete'{$complete++;if([int]$e.events[-1].kind-ne 5){throw "No EOF in $($e.id)."}}'diagnostic'{$diagnostic++;if([int]$e.events[-1].kind-ne 7-or [int]$e.events[-1].diagnostic_id-notin @(1,2)){throw "Invalid diagnostic in $($e.id)."}}default{throw "Unknown E3.4 case status $($e.status)."}}
  [byte[]]$original=[byte[]]::new($expected.Length);if($expected.Length){[Array]::Copy($expected,$original,$expected.Length)}
  $rows.Add([pscustomobject]@{name=[string]$e.id;sourceHex=$hex;bytes=$raw;expected=$expected;originalExpected=$original;status=[string]$e.status;eventCount=@($e.events).Count})
 }
 if($rows.Count-ne 33-or $complete-ne 23-or $diagnostic-ne 10){throw "Bad E3.4 partition $($rows.Count)/$complete/$diagnostic."}
 return ,($rows.ToArray())
}
function Add-Original([object[]]$rows,[string]$json){
 $d=$json|ConvertFrom-Json
 foreach($r in $rows){$x=@($d.cases|Where-Object{$_.id-eq $r.name});if($x.Count-ne 1){throw "No raw source binding for $($r.name)."};$r|Add-Member sourceHex ([string]$x[0].source_hex).ToLowerInvariant() -Force;[byte[]]$copy=[byte[]]::new($r.expected.Length);if($copy.Length){[Array]::Copy($r.expected,$copy,$copy.Length)};$r|Add-Member originalExpected $copy -Force}
}
function Overlay([object[]]$rows,[string]$name,[string]$hex,[object[]]$old,[object[]]$next,[string]$kind,[Collections.Generic.List[object]]$log){
 $x=@($rows|Where-Object{$_.name-eq $name});if($x.Count-ne 1){throw "Overlay case not unique: $name."};$r=$x[0]
 $buf=EventBytes $old;if($r.sourceHex-ne $hex-or $r.eventCount-ne $old.Count-or -not(EqBytes $r.originalExpected $buf)){throw "Original raw input/event golden mismatch for $name."}
 $new=EventBytes $next;$log.Add([pscustomobject]@{case_name=$name;transition=$kind;source_hex=$hex;original_event_count=$old.Count;original_sha256=(Sha $r.originalExpected);replacement_event_count=$next.Count;replacement_sha256=(Sha $new);raw_source_unchanged=$true})
 $r.expected=$new;$r.eventCount=$next.Count;$r.status='complete_after_registered_transition'
}
function ZipCrcTable([byte[]]$z,[string]$label){
 $min=[Math]::Max(0,$z.Length-65557);$e=-1;for($i=$z.Length-22;$i-ge $min;$i--){if((U32 $z $i)-eq 0x06054b50){$e=$i;break}}
 if($e-lt 0){throw "$label EOCD absent."};$count=[int](U16 $z ($e+10));$off=[int](U32 $z ($e+16));$size=[int](U32 $z ($e+12));if($count-eq 65535-or $off+$size-gt $z.Length){throw "$label ZIP64/central directory invalid."}
 $m=@{};for($n=0;$n-lt $count;$n++){if((U32 $z $off)-ne 0x02014b50){throw "$label central entry malformed."};$crc=U32 $z ($off+16);$nl=[int](U16 $z ($off+28));$el=[int](U16 $z ($off+30));$cl=[int](U16 $z ($off+32));$name=[Text.Encoding]::UTF8.GetString($z,$off+46,$nl);if($m.ContainsKey($name)){throw "$label duplicate raw zip entry."};$m[$name]=$crc;$off+=46+$nl+$el+$cl};return $m
}
function GetCrc([byte[]]$b){[uint32]$c=[uint32]::MaxValue;$p=[Convert]::ToUInt32('EDB88320',16);foreach($v in $b){$c=[uint32]($c-bxor [uint32]$v);for($i=0;$i-lt 8;$i++){if($c-band 1){$c=[uint32](($c-shr 1)-bxor $p)}else{$c=[uint32]($c-shr 1)}}};return [uint32]($c-bxor [uint32]::MaxValue)}
function ReadZip([byte[]]$z,[string]$label){
 $crcs=ZipCrcTable $z $label;$ms=[IO.MemoryStream]::new($z);$za=[IO.Compression.ZipArchive]::new($ms,[IO.Compression.ZipArchiveMode]::Read,$true);$files=@{};$seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
 try{foreach($e in $za.Entries){$raw=[string]$e.FullName;$n=$raw.Replace('\','/');if([string]::IsNullOrWhiteSpace($n)-or $n.StartsWith('/')-or $n.Contains(':')-or $n-match '(^|/)\.\.(/|$)'){throw "$label invalid zip path $raw."};if($n.EndsWith('/')){if($e.Length-ne 0){throw "$label nonempty zip directory."};continue};if(-not $seen.Add($n)-or -not $crcs.ContainsKey($raw)){throw "$label duplicate zip member/CRC missing."};$st=$e.Open();$mem=[IO.MemoryStream]::new();try{$st.CopyTo($mem);[byte[]]$data=$mem.ToArray()}finally{$mem.Dispose();$st.Dispose()};if((GetCrc $data)-ne $crcs[$raw]){throw "$label ZIP CRC mismatch for $n."};$files[$n]=$data}}finally{$za.Dispose();$ms.Dispose()};return ,$files
}
function RunReviewSuite([string]$name,[string]$rel,[int]$expected,[string]$root,[string]$logdir,[Collections.Generic.List[object]]$rows){
 $path=Join-Path $root ($rel.Replace('/',[IO.Path]::DirectorySeparatorChar));if(-not(Test-Path $path -PathType Leaf)){throw "Missing Compiler suite $rel."}
 $global:LASTEXITCODE=0;$out=@(& $path *>&1);$exit=[int]$LASTEXITCODE;$txt=(($out|ForEach-Object{[string]$_})-join [Environment]::NewLine);[IO.File]::WriteAllText((Join-Path $logdir ($name+'.log')),$txt+[Environment]::NewLine,[Text.UTF8Encoding]::new($false))
 $pass=@($out|Where-Object{([string]$_)-match '^\s*PASS:'}).Count;$fail=@($out|Where-Object{([string]$_)-match '^\s*FAIL:'}).Count
 if($name-eq 'stage7a'){$m=[regex]::Match($txt,'Stage 7A tests:\s+(\d+) passed,\s+(\d+) failed,\s+(\d+) total\.');if($m.Success){$pass=[int]$m.Groups[1].Value;$fail=[int]$m.Groups[2].Value}}
 $ok=$exit-eq 0-and $pass-eq $expected-and $fail-eq 0;$rows.Add([pscustomobject]@{name=$name;path=$rel;expected=$expected;passed=$pass;failed=$fail;exitCode=$exit;passedAll=$ok});if(-not $ok){throw "Compiler suite $name failed $pass/$expected, failed=$fail."}
}




function Add-OriginalEvidence([object[]]$Cases,[string]$CorpusJson) {
    $document=$CorpusJson|ConvertFrom-Json
    foreach($case in $Cases){
        $rows=@($document.cases|Where-Object{[string]$_.id -eq [string]$case.name})
        if($rows.Count-ne 1){throw "Could not uniquely bind frozen original source bytes for $($case.name)."}
        $case|Add-Member -NotePropertyName sourceHex -NotePropertyValue ([string]$rows[0].source_hex).ToLowerInvariant() -Force
        [byte[]]$original=[byte[]]::new([int]$case.expected.Length)
        if($original.Length-gt 0){[Array]::Copy([byte[]]$case.expected,$original,$original.Length)}
        $case|Add-Member -NotePropertyName originalExpected -NotePropertyValue $original -Force
    }
}

function PackageReview([string]$ReviewDir,[string]$TemporaryRoot) {
    $manifest=Join-Path $ReviewDir 'evidence-manifest.tsv'
    if(Test-Path -LiteralPath $manifest){Remove-Item -LiteralPath $manifest -Force}
    $rows=[Collections.Generic.List[string]]::new()
    $prefix=$ReviewDir.TrimEnd([char[]]@([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar))+[IO.Path]::DirectorySeparatorChar
    foreach($file in (Get-ChildItem -LiteralPath $ReviewDir -File -Recurse|Sort-Object FullName)){
        if($file.FullName-eq $manifest){continue}
        $relative=$file.FullName.Substring($prefix.Length).Replace('\','/')
        $digest=Sha ([IO.File]::ReadAllBytes($file.FullName))
        $rows.Add(('{0}{1}{2}{1}{3}' -f $digest,[char]9,$file.Length,$relative))
    }
    [IO.File]::WriteAllLines($manifest,$rows.ToArray(),[Text.UTF8Encoding]::new($false))
    $seen=@{}
    foreach($line in [IO.File]::ReadAllLines($manifest)){
        $parts=$line.Split([char]9)
        if($parts.Count-ne 3){throw 'Independent-review manifest row is malformed.'}
        $relative=$parts[2]
        if($seen.ContainsKey($relative)){throw "Duplicate independent-review manifest path $relative."}
        $path=Join-Path $ReviewDir ($relative.Replace('/',[IO.Path]::DirectorySeparatorChar))
        if(-not(Test-Path -LiteralPath $path -PathType Leaf) -or (Get-Item -LiteralPath $path).Length-ne [int64]$parts[1] -or (Sha ([IO.File]::ReadAllBytes($path)))-cne $parts[0]){throw "Independent-review manifest self-check failed: $relative"}
        $seen[$relative]=$true
    }
    $actual=@(Get-ChildItem -LiteralPath $ReviewDir -File -Recurse|Where-Object{$_.FullName-ne $manifest}).Count
    if($actual-ne $seen.Count){throw 'Independent-review manifest does not close over every payload file.'}
    $temporaryZip=Join-Path $TemporaryRoot 'REA6.1B.2-E3.4-C-Independent-Review.zip'
    $finalZip=Join-Path $ReviewDir 'REA6.1B.2-E3.4-C-Independent-Review.zip'
    if(Test-Path -LiteralPath $temporaryZip){Remove-Item -LiteralPath $temporaryZip -Force}
    if(Test-Path -LiteralPath $finalZip){Remove-Item -LiteralPath $finalZip -Force}
    [IO.Compression.ZipFile]::CreateFromDirectory($ReviewDir,$temporaryZip,[IO.Compression.CompressionLevel]::Optimal,$false)
    Copy-Item -LiteralPath $temporaryZip -Destination $finalZip -Force
    return [pscustomobject]@{path=$finalZip;sha256=(Sha ([IO.File]::ReadAllBytes($finalZip)));bytes=(Get-Item -LiteralPath $finalZip).Length;manifest_rows=$seen.Count}
}


function Get-UnwindSavedNonVolBytes([byte[]]$Record) {
    if($Record.Length-ne 12){throw 'RUNTIME_FUNCTION unwind record must be exactly 12 bytes.'}
    $slots=[int]$Record[2]
    $slot=0
    $saved=0
    while($slot-lt $slots){
        $opByte=[int]$Record[5+(2*$slot)]
        $op=$opByte-band 15
        $info=($opByte-shr 4)-band 15
        switch($op){
            0 {$saved+=8;$slot+=1}
            1 {if($info-eq 0){$slot+=2}elseif($info-eq 1){$slot+=3}else{throw 'UWOP_ALLOC_LARGE has reserved OpInfo.'}}
            2 {$slot+=1}
            3 {$slot+=1}
            4 {$slot+=2}
            5 {$slot+=3}
            8 {$slot+=2}
            9 {$slot+=3}
            default {throw "Unsupported unwind opcode $op while separating saved nonvolatile bytes."}
        }
    }
    if($slot-ne $slots){throw 'UNWIND_CODE slot traversal did not close exactly.'}
    return [int]$saved
}

try{
 if($env:RUNNER_OS-ne 'Windows'-or $env:RUNNER_ARCH-ne 'X64'-or -not [Environment]::Is64BitProcess-or [Environment]::OSVersion.Version.Build-ne 20348){throw 'E3.4-C requires Windows Server 2022 AMD64 64-bit.'}
 New-Item -ItemType Directory -Path $temp -Force|Out-Null;$dir=Split-Path -Parent $ReviewOutput;if(-not $dir){$dir=$ReviewOutput};New-Item -ItemType Directory -Path $dir -Force|Out-Null;$logs=Join-Path $dir 'logs';New-Item -ItemType Directory -Path $logs -Force|Out-Null
 $suiteRows=[Collections.Generic.List[object]]::new();$overlayRecords=[Collections.Generic.List[object]]::new();$replays=[Collections.Generic.List[object]]::new()
 [byte[]]$outer=[IO.File]::ReadAllBytes($PackageZip);$outerSha=Sha $outer
 Check 'Outer artifact SHA-256 exact' ($outerSha-eq 'b2fb098776e9e7074bc736a59db661c12b494403ab751bf018f1cb43b3ed1e74')
 $outerFiles=ReadZip $outer 'B outer ZIP';Check 'Outer ZIP contains exactly candidate ZIP' ($outerFiles.Count-eq 1-and $outerFiles.ContainsKey('REA6.1B.2-E3.4-B-Candidate.zip'))
 [byte[]]$inner=[byte[]]$outerFiles['REA6.1B.2-E3.4-B-Candidate.zip'];$innerSha=Sha $inner
 Check 'Inner candidate SHA-256 exact' ($innerSha-eq '5fdb3a8f8884b9a72080a62c0860f8b997a3b5cc4926100a19fbc6e3d2adee2a')
 $files=ReadZip $inner 'B candidate ZIP';Check 'Candidate ZIP has 26 normalized members' ($files.Count-eq 26)
 if(-not $files.ContainsKey('evidence-manifest.tsv')){throw 'Candidate evidence manifest missing.'}
 $manifest=[Text.Encoding]::UTF8.GetString([byte[]]$files['evidence-manifest.tsv']);$rows=[Collections.Generic.List[object]]::new();$seen=@{}
 foreach($line in ($manifest -split '\r?\n'|Where-Object{$_})){
  $p=$line.Split([char]9);if($p.Count-ne 3-or $p[0]-notmatch '^[0-9a-f]{64}$'-or $p[1]-notmatch '^\d+$'){throw 'Candidate manifest row malformed.'}
  $n=$p[2].Replace('\','/');if($n.StartsWith('/')-or $n.Contains(':')-or $n-match '(^|/)\.\.(/|$)'-or $seen.ContainsKey($n)-or -not $files.ContainsKey($n)){throw "Invalid manifest path $n."}
  [byte[]]$v=$files[$n];$h=Sha $v;if($v.Length-ne [int64]$p[1]-or $h-cne $p[0]){throw "Candidate manifest hash/size mismatch $n."}
  $seen[$n]=$true;$rows.Add([pscustomobject]@{path=$n;sha256=$h;bytes=$v.Length;passed=$true})
 }
 $payload=@($files.Keys|Where-Object{$_-ne 'evidence-manifest.tsv'});$closed=$true;foreach($n in $payload){if(-not $seen.ContainsKey($n)){$closed=$false}}
 Check '25/25 candidate manifest rows close over every payload' ($rows.Count-eq 25-and $payload.Count-eq 25-and $closed-and $seen.Count-eq 25)
 foreach($n in @('PrimaryReport.json','source-identities.json','suite-results.json','native-replay.json','expected-event-overlay-report.json','REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json','REA6.1B.2-E3.3-Decimal-Numbers-Cases.json','REA6.1B.2-E3.4-Punctuation-Operators-Directives-Cases.json','REA6.1B.2-E3.4-Punctuation-Operators-Directives-Probe.sharnou','SharnouRea61B2E34PunctuationOperatorsDirectives.dll','pe-audit.json','unwind-audit.json','SharnouRea61B2E34PunctuationOperatorsDirectives.dll.unwind-linkmap.json','SharnouRea61B2E34PunctuationOperatorsDirectives.dll.unwindinfo.bin','SharnouRea61B2E34PunctuationOperatorsDirectives.dll.unwindinfo.json')){if(-not $files.ContainsKey($n)){throw "Required candidate member missing $n."}}
 $report=[Text.Encoding]::UTF8.GetString([byte[]]$files['PrimaryReport.json'])|ConvertFrom-Json;$ids=[Text.Encoding]::UTF8.GetString([byte[]]$files['source-identities.json'])|ConvertFrom-Json;$primary=[Text.Encoding]::UTF8.GetString([byte[]]$files['native-replay.json'])|ConvertFrom-Json;$primarySuites=[Text.Encoding]::UTF8.GetString([byte[]]$files['suite-results.json'])|ConvertFrom-Json
 Check 'Primary report 49/49 and all non-acceptance flags remain false' ($report.disposition-eq 'PASS_PRIMARY_NATIVE_E3_4B_CANDIDATE'-and $report.check_count-eq 49-and $report.passed-eq 49-and $report.failed-eq 0-and -not $report.e3_4_accepted-and -not $report.e3_5_authorized-and -not $report.integrated_b2_22_vectors_executed-and -not $report.b2_aggregate_accepted)
 Check 'Exact B Engine head/start and Compiler identities' ($report.engine_head-eq '5ba0f32242ccb951b0c63be7417f06cf3675d156'-and $ids.engine_head-eq $report.engine_head-and $report.engine_start_head-eq $engineBase-and $ids.engine_start_head-eq $engineBase-and $report.compiler_head-eq $compilerPin-and $ids.compiler_head-eq $compilerPin)
 Check '81/80 rows, nine transitions and unchanged partitions 19/20/33' ($report.named_case_rows-eq 81-and $report.unique_raw_input_sequences-eq 80-and $report.expected_event_transitions-eq 9-and $report.accepted_E3_2_to_E3_3_transitions-eq 1-and $report.new_E3_2_to_E3_4_transitions-eq 4-and $report.new_E3_3_to_E3_4_transitions-eq 4-and $report.unchanged_E3_2_goldens-eq 19-and $report.unchanged_E3_3_goldens-eq 20-and $report.unmodified_E3_4_rows-eq 33)
 Check 'Primary contains 162 calls split 81/81 with no failed row' ($report.native_execution_performed-and $report.native_invocations-eq 162-and $report.exact_capacity_calls-eq 81-and $report.one_byte_short_calls-eq 81-and $primary.Count-eq 162-and @($primary|Where-Object{-not $_.passed}).Count-eq 0)
 Check 'Primary rows preserve input/guards and assert pointers above 4 GiB' (@($primary|Where-Object{-not $_.input_pointer_above_4gib-or -not $_.output_pointer_above_4gib-or -not $_.source_preserved-or -not $_.sentinel_is_a5}).Count-eq 0)
 Check 'Primary used 324 distinct addresses' (@($primary.input_pointer|Select-Object -Unique).Count-eq 162-and @($primary.output_pointer|Select-Object -Unique).Count-eq 162-and @(@($primary.input_pointer)+@($primary.output_pointer)|Select-Object -Unique).Count-eq 324)
 $candidateHead=[string]$ids.engine_head;$reviewHead=GitValue $EngineRoot @('rev-parse','HEAD');$compilerHead=GitValue $CompilerRoot @('rev-parse','HEAD')
 Check 'Reviewer checkout is exact current workflow SHA' ($reviewHead-eq $env:GITHUB_SHA)
 & git -C $EngineRoot merge-base --is-ancestor $engineBase $candidateHead;if($LASTEXITCODE-ne 0){throw 'B head ancestry does not include exact pinned start.'}
 & git -C $EngineRoot merge-base --is-ancestor $candidateHead $reviewHead;if($LASTEXITCODE-ne 0){throw 'Reviewer head is not descended from B candidate head.'}
 Check 'Independent checkout is descended from immutable B head' $true
 Check 'Accepted Sharnou Compiler exact commit pin checked out' ($compilerHead-eq $compilerPin)
 if((GitValue $EngineRoot @('remote','get-url','origin'))-notmatch 'Sharnou/Sharnou-Engine'-or (GitValue $CompilerRoot @('remote','get-url','origin'))-notmatch 'Sharnou/Sharnou-Compiler'){throw 'Repository remote origin mismatch.'}
 $ep=[ordered]@{'docs/Implementation/REA6.1B.2-E3.4-Punctuation-Operators-Directives.md'='8fe56c4e2d6577b58f8236b21608ba28cc56ffa6';'docs/Implementation/REA6.1B.2-E3.4-B-Primary-Native-Qualification.md'='89cfb9abb2c9c4bc1497f1c0a4a99e2372780653';'docs/Implementation/REA6.1B.2-Lexer-Implementation-Plan.md'='27dbe3980bc6e5b2091f6f59f58ae5ed1bd9e0bf';'tests/rea6-1b2/e3-4/REA6.1B.2-E3.4-Punctuation-Operators-Directives-Cases.json'='859f15d7aa1a51db3616dd627e903e334f0439ee';'tests/rea6-1b2/e3-4/REA6.1B.2-E3.4-Punctuation-Operators-Directives-Probe.sharnou'='cc94978942cbfafafb12200e66ca13df3c3e8283';'tests/rea6-1b2/e3-2/REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json'='cc3582e27c454570530cf370e472b001343bc017';'tests/rea6-1b2/e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Cases.json'='8d6351773aeee31c3b46d8fecc97785fce149d46'}
 $cp=[ordered]@{'Stage0/SharnouCompiler.ps1'='5faa1078ac9aa03b8bbea416b766ca667a7b2bed';'Tools/SharnouPEVerify.ps1'='42e547b1059e53e4b0ea0887bba7bfe9cddbbbec';'Tests/Test-PeDllExports.ps1'='a70e34cba094497484c706a4df9dd3f3e9baa7ff';'Tests/Test-PeDllHostInvocation.ps1'='edf838ad48246b7468e1469bea575866e8c56198';'Tests/Test-StringPointerLengthAbi.ps1'='2493ace307478e5bdbef105caf002d1b021253ae';'Test.ps1'='699eb04aefdf1149aa5807107ce351f8c2aae676'}
 $identityRows=[Collections.Generic.List[object]]::new()
 foreach($p in $ep.Keys){$file=Join-Path $EngineRoot ([string]$p);if(-not(Test-Path -LiteralPath $file -PathType Leaf)){throw "Pinned Engine source missing: $p"};$gitBlobSha=GitValue $EngineRoot @('rev-parse',('HEAD:'+$p));if($gitBlobSha-ne $ep[$p]){throw "Engine source blob mismatch $($p): $gitBlobSha"};& git -C $EngineRoot diff --quiet -- $p;if($LASTEXITCODE-ne 0){throw "Engine working-tree source is modified: $($p)"};$identityRows.Add([pscustomobject]@{repo='engine';path=$p;blob=$gitBlobSha})}
 foreach($p in $cp.Keys){$file=Join-Path $CompilerRoot ([string]$p);if(-not(Test-Path -LiteralPath $file -PathType Leaf)){throw "Pinned Compiler source missing: $p"};$gitBlobSha=GitValue $CompilerRoot @('rev-parse',('HEAD:'+$p));if($gitBlobSha-ne $cp[$p]){throw "Compiler source blob mismatch $($p): $gitBlobSha"};& git -C $CompilerRoot diff --quiet -- $p;if($LASTEXITCODE-ne 0){throw "Compiler working-tree source is modified: $($p)"};$identityRows.Add([pscustomobject]@{repo='compiler';path=$p;blob=$gitBlobSha})}
 foreach($x in $ids.engine_files){if($ep.Keys -notcontains [string]$x.path -or $ep[[string]$x.path] -cne [string]$x.blob){throw "Unrecognized Engine identity $($x.path)"}}
 foreach($x in $ids.compiler_files){if($cp.Keys -notcontains [string]$x.path -or $cp[[string]$x.path] -cne [string]$x.blob){throw "Unrecognized Compiler identity $($x.path)"}}
 Check 'Seven frozen Engine and six Compiler source/regression blobs independently pass' ($identityRows.Count-eq 13)
 [byte[]]$fixture=[byte[]]$files['REA6.1B.2-E3.4-Punctuation-Operators-Directives-Probe.sharnou'];[byte[]]$repoFixture=[IO.File]::ReadAllBytes((Join-Path $EngineRoot 'tests/rea6-1b2/e3-4/REA6.1B.2-E3.4-Punctuation-Operators-Directives-Probe.sharnou'))
 Check 'Downloaded native fixture bytes exactly match the committed frozen source' (EqBytes $fixture $repoFixture)
 $j32=[Text.Encoding]::UTF8.GetString([byte[]]$files['REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json']);$j33=[Text.Encoding]::UTF8.GetString([byte[]]$files['REA6.1B.2-E3.3-Decimal-Numbers-Cases.json']);$j34=[Text.Encoding]::UTF8.GetString([byte[]]$files['REA6.1B.2-E3.4-Punctuation-Operators-Directives-Cases.json'])
 [byte[]]$r32=[IO.File]::ReadAllBytes((Join-Path $EngineRoot 'tests/rea6-1b2/e3-2/REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json'));[byte[]]$r33=[IO.File]::ReadAllBytes((Join-Path $EngineRoot 'tests/rea6-1b2/e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Cases.json'));[byte[]]$r34=[IO.File]::ReadAllBytes((Join-Path $EngineRoot 'tests/rea6-1b2/e3-4/REA6.1B.2-E3.4-Punctuation-Operators-Directives-Cases.json'))
 Check 'Downloaded original E3.2/E3.3/E3.4 corpora match frozen repo byte-for-byte' ((Sha $r32)-eq (Sha ([Text.Encoding]::UTF8.GetBytes($j32)))-and (Sha $r33)-eq (Sha ([Text.Encoding]::UTF8.GetBytes($j33)))-and (Sha $r34)-eq (Sha ([Text.Encoding]::UTF8.GetBytes($j34))))
 $c32=Build-E32Cases $j32;$c33=Build-E33Cases $j33;$c34=Build-E34Cases $j34;Add-OriginalEvidence $c32 $j32;Add-OriginalEvidence $c33 $j33;$all=@($c32)+@($c33)+@($c34)
 $uniqueNames=@($all|ForEach-Object{$_.name}|Sort-Object -Unique).Count;$uniqueRaw=@($all|ForEach-Object{$_.sourceHex}|Sort-Object -Unique).Count
 Check '81 independently materialized unique named rows' ($all.Count-eq 81-and $uniqueNames-eq 81)
 Check '80 unique source-byte sequences independently materialized' ($uniqueRaw-eq 80)
 Check 'Duplicate 0x2e remains two separately named test rows' (@($all|Where-Object{$_.sourceHex-eq '2e'}).Count-eq 2-and @($all|Where-Object{$_.name-eq 'out_of_scope_dot'}).Count-eq 1-and @($all|Where-Object{$_.name-eq 'bare_dot_punctuation'}).Count-eq 1)
 Overlay $c32 'out_of_scope_number' '6964656e746966696572203137' @((Evt 1 0 10 1 1),(Evt 2 10 1 1 11),(Evt 6 11 0 1 12)) @((Evt 1 0 10 1 1),(Evt 2 10 1 1 11),(Evt 8 11 2 1 12),(Evt 5 13 0 1 14)) 'accepted_E3.2_to_E3.3_numeric_ownership' $overlayRecords
 Overlay $c32 'out_of_scope_punctuation' '6964656e7469666965723b' @((Evt 1 0 10 1 1),(Evt 6 10 0 1 11)) @((Evt 1 0 10 1 1),(Evt 18 10 1 1 11),(Evt 5 11 0 1 12)) 'new_E3.2_to_E3.4_semicolon' $overlayRecords
 Overlay $c32 'out_of_scope_operator' '6964656e7469666965722b6f74686572' @((Evt 1 0 10 1 1),(Evt 6 10 0 1 11)) @((Evt 1 0 10 1 1),(Evt 25 10 1 1 11),(Evt 1 11 5 1 12),(Evt 5 16 0 1 17)) 'new_E3.2_to_E3.4_unsupported_plus' $overlayRecords
 Overlay $c32 'out_of_scope_directive' '23696620464f4f' @((Evt 6 0 0 1 1)) @((Evt 26 0 1 1 1),(Evt 27 1 2 1 2),(Evt 28 3 4 1 4),(Evt 5 7 0 1 8)) 'new_E3.2_to_E3.4_directive' $overlayRecords
 Overlay $c32 'unclassified_slash' '612f62' @((Evt 1 0 1 1 1),(Evt 6 1 0 1 2)) @((Evt 1 0 1 1 1),(Evt 25 1 1 1 2),(Evt 1 2 1 1 3),(Evt 5 3 0 1 4)) 'new_E3.2_to_E3.4_unclassified_slash' $overlayRecords
 Overlay $c33 'out_of_scope_dot' '2e' @((Evt 6 0 0 1 1)) @((Evt 19 0 1 1 1),(Evt 5 1 0 1 2)) 'new_E3.3_to_E3.4_dot' $overlayRecords
 Overlay $c33 'out_of_scope_unary_minus' '2d37' @((Evt 6 0 0 1 1)) @((Evt 24 0 1 1 1),(Evt 8 1 1 1 2),(Evt 5 2 0 1 3)) 'new_E3.3_to_E3.4_minus_then_integer' $overlayRecords
 Overlay $c33 'out_of_scope_left_paren' '28' @((Evt 6 0 0 1 1)) @((Evt 10 0 1 1 1),(Evt 5 1 0 1 2)) 'new_E3.3_to_E3.4_left_paren' $overlayRecords
 Overlay $c33 'out_of_scope_comma_after_integer' '312c' @((Evt 8 0 1 1 1),(Evt 6 1 0 1 2)) @((Evt 8 0 1 1 1),(Evt 16 1 1 1 2),(Evt 5 2 0 1 3)) 'new_E3.3_to_E3.4_integer_then_comma' $overlayRecords
 $changed32=@('out_of_scope_number','out_of_scope_punctuation','out_of_scope_operator','out_of_scope_directive','unclassified_slash');$changed33=@('out_of_scope_dot','out_of_scope_unary_minus','out_of_scope_left_paren','out_of_scope_comma_after_integer')
 $u32=@($c32|Where-Object{$changed32-notcontains $_.name-and (EqBytes $_.originalExpected $_.expected)}).Count;$u33=@($c33|Where-Object{$changed33-notcontains $_.name-and (EqBytes $_.originalExpected $_.expected)}).Count;$u34=@($c34|Where-Object{EqBytes $_.originalExpected $_.expected}).Count
 Check 'Nine overlays reconstructed as exactly one accepted + four + four' ($overlayRecords.Count-eq 9)
 Check 'Exactly 19 original E3.2 streams are unchanged' ($u32-eq 19)
 Check 'Exactly 20 original E3.3 streams are unchanged' ($u33-eq 20)
 Check 'All 33 original E3.4 streams remain unchanged' ($u34-eq 33)
 [IO.File]::WriteAllText((Join-Path $dir 'overlay-rebuild.json'),([ordered]@{case_count=81;unique_names=$uniqueNames;unique_raw_inputs=$uniqueRaw;transitions=$overlayRecords.ToArray();unchanged_e3_2=$u32;unchanged_e3_3=$u33;unmodified_e3_4=$u34}|ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))
 foreach($sp in @(@('pe-dll-exports','Tests/Test-PeDllExports.ps1',26),@('pe-dll-host-invocation','Tests/Test-PeDllHostInvocation.ps1',33),@('string-pointer-length-abi','Tests/Test-StringPointerLengthAbi.ps1',11),@('stage7a','Test.ps1',23))){RunReviewSuite $sp[0] $sp[1] $sp[2] $CompilerRoot $logs $suiteRows}
 $suiteTotal=0;foreach($x in $suiteRows){$suiteTotal+=[int]$x.passed};Check 'Independent Compiler regression re-run is exactly 93/93' ($suiteTotal-eq 93-and $suiteRows.Count-eq 4)
 Check 'Primary inherited Compiler report says 93/93' ($report.inherited_compiler_regressions-eq '93/93'-and @($primarySuites|Where-Object{$_.failed-ne 0-or -not $_.passedAll}).Count-eq 0)
 [byte[]]$dll=[byte[]]$files['SharnouRea61B2E34PunctuationOperatorsDirectives.dll'];$dllSha=Sha $dll
 Check 'Actual downloaded DLL bytes match exact candidate hash and size' ($dllSha-eq 'd8c619f3701dfea795f3929cd6b18446bca2bb9211376da7669deb6792ad0739'-and $dllSha-eq $report.dll_sha256-and $dll.Length-eq $report.dll_bytes)
 $pe=Inspect-DownloadedPe $dll
 Check 'Independent PE parser confirms AMD64 PE32+ DLL' ($pe.machine-eq '0x8664'-and $pe.optionalHeader-eq '0x020B'-and $pe.isDll)
 Check 'PE has exactly one named executable-backed non-forwarded E3.4 export' ($pe.exports.Count-eq 1-and $pe.exportFunctionCount-eq 1-and $pe.exportNameCount-eq 1-and $pe.exports[0].name-eq 'SharnouRea61B2E34PunctuationOperatorsDirectives'-and $pe.exports[0].section-eq '.text')
 Check 'No normal/delay/CLR import directories' ($pe.directories.import.rva-eq 0-and $pe.directories.import.size-eq 0-and $pe.directories.delay_import.rva-eq 0-and $pe.directories.delay_import.size-eq 0-and $pe.directories.clr.rva-eq 0-and $pe.directories.clr.size-eq 0)
 Check 'PE exception directory has ten ordered 12-byte records' ($pe.runtimeFunctionCount-eq 10-and $pe.directories.exception.size-eq 120)
 $link=[Text.Encoding]::UTF8.GetString([byte[]]$files['SharnouRea61B2E34PunctuationOperatorsDirectives.dll.unwind-linkmap.json'])|ConvertFrom-Json;$ui=[Text.Encoding]::UTF8.GetString([byte[]]$files['SharnouRea61B2E34PunctuationOperatorsDirectives.dll.unwindinfo.json'])|ConvertFrom-Json
 [byte[]]$bin=[byte[]]$files['SharnouRea61B2E34PunctuationOperatorsDirectives.dll.unwindinfo.bin'];$ua=[Text.Encoding]::UTF8.GetString([byte[]]$files['unwind-audit.json'])|ConvertFrom-Json
 $po=MapRva ([uint64]$pe.directories.exception.rva) ([uint64]$pe.directories.exception.size) $pe.sections $dll.Length;[byte[]]$pdata=[byte[]]::new(120);[Array]::Copy($dll,$po,$pdata,0,120)
 $xs=[int]$link.xdata_section.virtual_size;$xo=MapRva ([uint64]$link.xdata_section.rva) ([uint64]$xs) $pe.sections $dll.Length;[byte[]]$xdata=[byte[]]::new($xs);[Array]::Copy($dll,$xo,$xdata,0,$xs)
 $ts=[int]$link.text_section.virtual_size;$to=MapRva ([uint64]$link.text_section.rva) ([uint64]$ts) $pe.sections $dll.Length;[byte[]]$textBytes=[byte[]]::new($ts);[Array]::Copy($dll,$to,$textBytes,0,$ts)
 Check 'Actual .pdata bytes match linkmap and unwind-audit digests' ((Sha $pdata)-eq $link.pdata_section.sha256-and (Sha $pdata)-eq $link.runtime_function_table_sha256-and (Sha $pdata)-eq $ua.pdata_sha256)
 Check 'Actual .xdata bytes match binary sidecar and all recorded digests' ($xs-eq 120-and (EqBytes $xdata $bin)-and (Sha $xdata)-eq $link.xdata_section.sha256-and (Sha $xdata)-eq $link.unwind_payload_sha256-and (Sha $xdata)-eq $ui.binary_sha256-and (Sha $xdata)-eq $ua.xdata_sha256)
 Check 'Actual .text code bytes match unwind metadata source digest' ($ts-eq $ui.text_size_bytes-and (Sha $textBytes)-eq $ui.text_sha256)
 Check 'Unwind sidecar contains ten DWORD-aligned records' ($ui.record_count-eq 10-and $ui.records.Count-eq 10-and $ui.records_dword_aligned-and $link.functions.Count-eq 10)
 $pfRows=[Collections.Generic.List[object]]::new()
 for($i=0;$i-lt 10;$i++){
  $pf=$pe.runtimeFunctions[$i];$lf=$link.functions[$i];$uf=$ui.records[$i]
  if([int]$lf.runtime_function_index-ne $i-or [uint64]$pf.beginRva-ne [uint64]$lf.begin_rva-or [uint64]$pf.endRva-ne [uint64]$lf.end_rva-or [uint64]$pf.unwindRva-ne [uint64]$lf.unwind_rva-or [int]$lf.unwind_sidecar_offset-ne 12*$i){throw "PE and unwind sidecars disagree at function $i."}
  $off=MapRva ([uint64]$pf.unwindRva) 12 $pe.sections $dll.Length;[byte[]]$rec=[byte[]]::new(12);[Array]::Copy($dll,$off,$rec,0,12);$h=[int]$rec[0];$fr=[int]$rec[3];$start=[int]$lf.unwind_sidecar_offset;[byte[]]$side=[byte[]]::new(12);[Array]::Copy($xdata,$start,$side,0,12)
  if(($h-band 7)-ne 1-or ($h-shr 3)-ne 0-or [int]$rec[1]-ne [int]$uf.prologue_size-or [int]$rec[2]-ne [int]$uf.count_of_codes-or ($fr-band 15)-ne [int]$uf.frame_register-or ($fr-shr 4)-ne [int]$uf.frame_offset-or (([BitConverter]::ToString($rec)).Replace('-','').ToLowerInvariant())-cne ([string]$uf.unwind_info_hex).ToLowerInvariant()-or (Sha $rec)-cne [string]$uf.unwind_info_sha256-or (Sha $rec)-cne [string]$lf.unwind_sha256-or -not(EqBytes $rec $side)-or $pf.version-ne 1-or $pf.flags-ne 0){throw "Actual UNWIND_INFO record $i differs from sidecars."}
  $savedNonVolBytes=Get-UnwindSavedNonVolBytes $rec
  $allocationWithoutSavedNonVol=[int]$pf.stackAllocationBytes-[int]$savedNonVolBytes
  $pfRows.Add([pscustomobject]@{index=$i;symbol=$lf.symbol;begin_rva=$pf.beginRva;end_rva=$pf.endRva;unwind_rva=$pf.unwindRva;version=1;flags=0;header_hex=('{0:X2}' -f $h);prologue_size=$rec[1];code_slots=$rec[2];frame_register=($fr-band 15);frame_offset=($fr-shr 4);sha256=(Sha $rec);stack_allocation_bytes_including_pushes=$pf.stackAllocationBytes;saved_nonvolatile_push_bytes=$savedNonVolBytes;stack_allocation_excluding_pushes=$allocationWithoutSavedNonVol})
 }
 $exportFrameRows=@($pfRows|Where-Object{$_.begin_rva-eq [uint64]$pe.exports[0].rva})
 Check 'Ten actual .pdata rows bind to exact .xdata; exported frame decodes to 21,872 allocation bytes plus one saved nonvolatile register' ($pfRows.Count-eq 10-and $exportFrameRows.Count-eq 1-and $exportFrameRows[0].saved_nonvolatile_push_bytes-eq 8-and $exportFrameRows[0].stack_allocation_bytes_including_pushes-eq 21880-and $exportFrameRows[0].stack_allocation_excluding_pushes-eq 21872-and $ua.exported_frame_stack_allocation_bytes-eq $exportFrameRows[0].stack_allocation_excluding_pushes)
 [IO.File]::WriteAllText((Join-Path $dir 'pe-unwind-review.json'),([ordered]@{dll_sha256=$dllSha;dll_bytes=$dll.Length;exports=$pe.exports;directories=$pe.directories;functions=$pfRows.ToArray();pdata_sha256=(Sha $pdata);xdata_sha256=(Sha $xdata);text_sha256=(Sha $textBytes)}|ConvertTo-Json -Depth 24),[Text.UTF8Encoding]::new($false))
 $dllpath=Join-Path $temp 'downloaded-e34.dll';[IO.File]::WriteAllBytes($dllpath,$dll);$interop=New-InteropType;$dt=New-DelegateType;$la=[object[]]::new(1);$la[0]=[string]$dllpath
 $module=[IntPtr]$interop.GetMethod('LoadLibraryW').Invoke([object]$null,$la);Check 'Independent LoadLibraryW loads the downloaded DLL' ($module-ne [IntPtr]::Zero)
 $ga=[object[]]::new(2);$ga[0]=[IntPtr]$module;$ga[1]=[string]'SharnouRea61B2E34PunctuationOperatorsDirectives';$address=[IntPtr]$interop.GetMethod('GetProcAddress').Invoke([object]$null,$ga);Check 'Independent GetProcAddress resolves exact export' ($address-ne [IntPtr]::Zero)
 $script:downloadedProbe=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($address,$dt)
 foreach($case in $all){$replays.Add((Replay-DownloadedE33 $case.name $case.bytes $case.expected $case.eventCount $case.status $true));$replays.Add((Replay-DownloadedE33 $case.name $case.bytes $case.expected $case.eventCount $case.status $false))}
 Check 'All 162 independent downloaded-DLL native calls pass' ($replays.Count-eq 162)
 Check 'All reviewer pointers exceed 4 GiB and source/sentinels pass' (@($replays|Where-Object{-not $_.inputPointerAbove4GiB-or -not $_.outputPointerAbove4GiB-or -not $_.sourcePreserved-or $_.sentinel-ne 165}).Count-eq 0)
 $nuI=@($replays.inputPointer|Select-Object -Unique).Count;$nuO=@($replays.outputPointer|Select-Object -Unique).Count;$nuAll=@(@($replays.inputPointer)+@($replays.outputPointer)|Select-Object -Unique).Count
 Check 'Reviewer uses 162 unique inputs/outputs and 324 unique pointer addresses' ($nuI-eq 162-and $nuO-eq 162-and $nuAll-eq 324)
 $diff=[Collections.Generic.List[object]]::new();if($primary.Count-eq $replays.Count){for($i=0;$i-lt 162;$i++){$p=$primary[$i];$r=$replays[$i];$mode=if($r.mode-eq 'exact'){'exact-capacity'}else{$r.mode};$why=[Collections.Generic.List[string]]::new();if($p.case_name-ne $r.caseName){$why.Add('case')};if($p.mode-ne $mode){$why.Add('mode')};if($p.actual_return-ne $r.actualReturn){$why.Add('return')};if($p.expected_return-ne $r.expectedReturn){$why.Add('expected return')};if($p.actual_output_sha256-ne $r.outputSha256){$why.Add('output bytes/hash')};if($p.expected_trace_sha256-ne $r.expectedTraceSha256){$why.Add('expected trace hash')};if([int]$p.external_sentinel-ne [int]$r.sentinel){$why.Add('sentinel')};if(-not $p.passed-or -not $r.passed){$why.Add('pass flag')};if($why.Count){$diff.Add([pscustomobject]@{index=$i;case_name=$r.caseName;mode=$mode;mismatches=$why.ToArray()})}}}else{$diff.Add('primary/reviewer count mismatch')}
 Check 'Primary and independent case/mode returns and output hashes match 162/162' ($diff.Count-eq 0)
 $fa=[object[]]::new(1);$fa[0]=$module;$freed=[bool]$interop.GetMethod('FreeLibrary').Invoke([object]$null,$fa);$module=[IntPtr]::Zero;Check 'Downloaded native DLL unloads successfully' $freed
 [IO.File]::WriteAllText((Join-Path $dir 'overlay-rebuild.json'),([ordered]@{transitions=$overlayRecords.ToArray();unchanged_E3_2=$u32;unchanged_E3_3=$u33;unmodified_E3_4=$u34}|ConvertTo-Json -Depth 18),[Text.UTF8Encoding]::new($false))
 [IO.File]::WriteAllText((Join-Path $dir 'reviewer-native-replay.json'),($replays|ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))
 [IO.File]::WriteAllText((Join-Path $dir 'manifest-review.json'),([ordered]@{outer_sha256=$outerSha;inner_sha256=$innerSha;manifest_rows=$rows.Count;members=$files.Count;rows=$rows.ToArray()}|ConvertTo-Json -Depth 16),[Text.UTF8Encoding]::new($false))
 [IO.File]::WriteAllText((Join-Path $dir 'compiler-suite-results.json'),($suiteRows.ToArray()|ConvertTo-Json -Depth 16),[Text.UTF8Encoding]::new($false))
 [IO.File]::WriteAllLines((Join-Path $logs 'reviewer-native-replay.tsv'),@($replays|ForEach-Object{($_.caseName+[char]9+$_.mode+[char]9+$_.inputPointer+[char]9+$_.outputPointer+[char]9+$_.actualReturn+[char]9+$_.outputSha256)}),[Text.UTF8Encoding]::new($false))
 $res=[ordered]@{schema='rea61b2-e34c-independent-review/1';disposition='PASS_INDEPENDENT_DOWNLOADED_E3_4B_REVIEW';candidate_engine_head=$candidateHead;review_head=$reviewHead;compiler_head=$compilerHead;outer_artifact_id=16186484094;outer_artifact_sha256=$outerSha;inner_candidate_sha256=$innerSha;downloaded_dll_sha256=$dllSha;downloaded_dll_bytes=$dll.Length;manifest_payload_rows=25;case_count=81;unique_raw_inputs=80;event_transitions=9;unchanged_E3_2=$u32;unchanged_E3_3=$u33;unmodified_E3_4=$u34;compiler_regressions='93/93';independent_native_invocations=162;exact_capacity_calls=81;one_byte_short_calls=81;unique_input_allocations=$nuI;unique_output_allocations=$nuO;unique_pointer_addresses=$nuAll;primary_independent_mismatches=$diff.Count;checks=$checks.ToArray();check_count=$checks.Count;passed=$checks.Count;failed=0;e3_4_b_accepted=$true;e3_4_c_accepted=$true;e3_4_d_authorized=$true;e3_4_accepted=$false;e3_5_authorized=$false;integrated_b2_22_vectors_executed=$false;b2_aggregate_accepted=$false}
 [IO.File]::WriteAllText($ReviewOutput,($res|ConvertTo-Json -Depth 28),[Text.UTF8Encoding]::new($false))
 $reviewPackage=PackageReview $dir $temp
 Write-Host ("E3.4-C independent package SHA256={0}; manifest rows={1}" -f $reviewPackage.sha256,$reviewPackage.manifest_rows)
}catch{
 $fail=[ordered]@{schema='rea61b2-e34c-independent-review/1';disposition='REVISE_INDEPENDENT_E3_4C_REVIEW_FAILED';error=[string]$_.Exception.Message;exception_type=$_.Exception.GetType().FullName;script_stack=[string]$_.ScriptStackTrace;script_line=[int]$_.InvocationInfo.ScriptLineNumber;checks=$checks.ToArray();check_count=$checks.Count;passed=@($checks|Where-Object{$_.passed}).Count;failed=1;attempted_native_invocations=$replays.Count;e3_4_b_accepted=$true;e3_4_c_accepted=$false;e3_4_d_authorized=$false;e3_4_accepted=$false;e3_5_authorized=$false;integrated_b2_22_vectors_executed=$false;b2_aggregate_accepted=$false}
 try{[IO.File]::WriteAllText($ReviewOutput,($fail|ConvertTo-Json -Depth 24),[Text.UTF8Encoding]::new($false))}catch{}
 Write-Error ("Independent E3.4-C failed: "+$_.Exception.Message);exit 1
}finally{
 foreach($p in $allocations){try{[Runtime.InteropServices.Marshal]::FreeHGlobal($p)}catch{}}
 if($module-ne [IntPtr]::Zero-and $null-ne $interop){try{$a=[object[]]::new(1);$a[0]=$module;$null=$interop.GetMethod('FreeLibrary').Invoke([object]$null,$a)}catch{}}
 if(Test-Path $temp){Remove-Item $temp -Recurse -Force -ErrorAction SilentlyContinue}
}
