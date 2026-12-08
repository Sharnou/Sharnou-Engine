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
$temp=Join-Path ([IO.Path]::GetTempPath()) ('REA61B2E33Review-'+[guid]::NewGuid().ToString('N'))
$engineBase='8bae0a09c36a771c9c5eeed35bd78fb6cdd7d229'
$compilerPin='2ab1ff8b90d4329e3b784ea023d3b3f8179e4794'
function Check([string]$Name,[bool]$Passed,[string]$Detail='') {
    $checks.Add([pscustomobject]@{name=$Name;passed=$Passed;detail=$Detail})
    if(-not $Passed){throw "Independent E3.3 review failed: $Name $Detail"}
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

try {
    if(-not [Environment]::Is64BitOperatingSystem -or -not [Environment]::Is64BitProcess){throw 'Independent E3.3 reviewer requires 64-bit Windows.'}
    $zip=[IO.Compression.ZipFile]::OpenRead($PackageZip)
    $members=@{}
    try{
        foreach($entry in $zip.Entries){
            $name=$entry.FullName.Replace('\','/')
            if([string]::IsNullOrWhiteSpace($name) -or $name.StartsWith('/') -or $name -match '(^|/)\.\.(/|$)' -or $name.Contains(':')){throw "Unsafe ZIP member path: $name"}
            if($name.EndsWith('/')){if($entry.Length-ne 0){throw "Nonempty ZIP directory entry: $name"};continue}
            if($members.ContainsKey($name)){throw "Duplicate ZIP member path: $name"}
            $stream=$entry.Open();$memory=[IO.MemoryStream]::new()
            try{$stream.CopyTo($memory);$members[$name]=$memory.ToArray()}finally{$memory.Dispose();$stream.Dispose()}
        }
    }finally{$zip.Dispose()}
    Check 'Downloaded E3.3 ZIP members decompressed' ($members.Count-gt 0) ([string]$members.Count)
    if(-not $members.ContainsKey('evidence-manifest.tsv')){throw 'E3.3 candidate has no closed evidence manifest.'}
    $manifestText=[Text.Encoding]::UTF8.GetString([byte[]]$members['evidence-manifest.tsv']);$manifest=@{}
    foreach($line in ($manifestText-split '\r?\n'|Where-Object{$_-ne ''})){
        $parts=$line.Split([char]9)
        if($parts.Count-ne 3 -or $parts[0]-notmatch '^[0-9a-f]{64}$' -or $parts[1]-notmatch '^\d+$' -or [string]::IsNullOrWhiteSpace($parts[2])){throw 'Malformed E3.3 TSV manifest row.'}
        $p=$parts[2].Replace('\','/')
        if($manifest.ContainsKey($p)){throw "Duplicate E3.3 manifest path $p"}
        $manifest[$p]=[pscustomobject]@{sha=$parts[0];size=[int64]$parts[1]}
    }
    $payloadNames=@($members.Keys|Where-Object{$_-ne 'evidence-manifest.tsv'})
    Check 'Downloaded manifest closure exact member count' ($payloadNames.Count-eq $manifest.Count) ("members=$($payloadNames.Count);rows=$($manifest.Count)")
    foreach($p in $payloadNames){
        if(-not $manifest.ContainsKey($p)){throw "Unmanifested E3.3 payload member $p"}
        $bytes=[byte[]]$members[$p]
        if((Sha $bytes)-ne $manifest[$p].sha -or $bytes.Length-ne $manifest[$p].size){throw "E3.3 manifest hash/size mismatch: $p"}
    }
    Check 'Every downloaded E3.3 member independently rehashed and sized' $true ("$($manifest.Count)/$($manifest.Count)")
    foreach($required in @('PrimaryReport.json','source-identities.json','suite-results.json','native-replay.json','capability-profile.json','pe-audit.json','SharnouRea61B2E33DecimalNumbers.dll','REA6.1B.2-E3.3-Decimal-Numbers-Probe.sharnou','REA6.1B.2-E3.3-Decimal-Numbers-Cases.json','REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json')){
        if(-not $members.ContainsKey($required)){throw "Required E3.3 candidate member missing: $required"}
    }
    $report=[Text.Encoding]::UTF8.GetString([byte[]]$members['PrimaryReport.json'])|ConvertFrom-Json
    if([string]$report.disposition-ne 'PASS_PRIMARY_NATIVE_E33_CANDIDATE'){
        $deferred=[ordered]@{
            schema='rea61b2-e33-independent-review/1';disposition='DEFER_PRIMARY_NATIVE_E33_NOT_PASS'
            primary_disposition=[string]$report.disposition;primary_error=[string]$report.error
            candidate_zip_sha256=(Sha ([IO.File]::ReadAllBytes($PackageZip)))
            downloaded_payload_members=$payloadNames.Count;closed_manifest_rows=$manifest.Count
            checks=$checks.ToArray();check_count=$checks.Count;passed=$checks.Count;failed=1
            e3_2_classification_implemented=$true;e3_3_numeric_classification_implemented=$false;lexer_implemented=$false;lexical_vectors_executed_by_lexer=0;b2_aggregate_accepted=$false
        }
        New-Item -ItemType Directory -Path (Split-Path -Parent $ReviewOutput) -Force|Out-Null
        [IO.File]::WriteAllText($ReviewOutput,($deferred|ConvertTo-Json -Depth 24),[Text.UTF8Encoding]::new($false))
        Write-Host 'Independent E3.3 review DEFER: primary report is not a passing candidate.'
        return
    }
    $identities=[Text.Encoding]::UTF8.GetString([byte[]]$members['source-identities.json'])|ConvertFrom-Json
    $suiteResults=[Text.Encoding]::UTF8.GetString([byte[]]$members['suite-results.json'])|ConvertFrom-Json
    $nativePrimary=[Text.Encoding]::UTF8.GetString([byte[]]$members['native-replay.json'])|ConvertFrom-Json
    $profile=[Text.Encoding]::UTF8.GetString([byte[]]$members['capability-profile.json'])|ConvertFrom-Json
    Check 'Primary E3.3 report records bounded E3.2/E3.3 scope and the one authorized numeric ownership transition' ($report.failed-eq 0 -and $report.e3_2_classification_implemented-eq $true -and $report.e3_3_numeric_classification_implemented-eq $true -and $report.e3_2_case_count-eq 24 -and $report.e3_2_unchanged_golden_count-eq 23 -and $report.e3_2_numeric_scope_transition_count-eq 1 -and $report.e3_3_case_count-eq 24 -and $report.combined_case_count-eq 48 -and $report.native_invocations-eq 96 -and $nativePrimary.Count-eq 96 -and $report.lexer_implemented-eq $false -and $report.lexical_vectors_executed_by_lexer-eq 0 -and $report.b2_aggregate_accepted-eq $false)
    $engineHead=GitValue $EngineRoot @('rev-parse','HEAD');$compilerHead=GitValue $CompilerRoot @('rev-parse','HEAD')
    Check 'Exact downloaded-review Engine source head' ($engineHead-eq $report.engine_head -and $engineHead-eq $identities.engine_head -and $engineHead-eq $env:GITHUB_SHA)
    Check 'E3.3 starting head is exact ancestor of candidate head' ($report.engine_start_head-eq $engineBase -and $identities.engine_start_head-eq $engineBase)
    & git -C $EngineRoot merge-base --is-ancestor $engineBase $engineHead
    if($LASTEXITCODE-ne 0){throw 'Downloaded E3.3 Engine head does not descend from its accepted start head.'}
    Check 'Exact pinned Sharnou Compiler head' ($compilerHead-eq $compilerPin -and $report.compiler_head-eq $compilerPin -and $identities.compiler_head-eq $compilerPin) $compilerHead
    $compilerPins=@{
        'Stage0/SharnouCompiler.ps1'='5faa1078ac9aa03b8bbea416b766ca667a7b2bed'
        'Tools/SharnouPEVerify.ps1'='42e547b1059e53e4b0ea0887bba7bfe9cddbbbec'
        'Tests/Test-PeDllExports.ps1'='a70e34cba094497484c706a4df9dd3f3e9baa7ff'
        'Tests/Test-PeDllHostInvocation.ps1'='edf838ad48246b7468e1469bea575866e8c56198'
        'Tests/Test-StringPointerLengthAbi.ps1'='2493ace307478e5bdbef105caf002d1b021253ae'
        'Test.ps1'='699eb04aefdf1149aa5807107ce351f8c2aae676'
    }
    foreach($p in $compilerPins.Keys){$actual=GitValue $CompilerRoot @('rev-parse',('HEAD:'+$p));if($actual-ne $compilerPins[$p]){throw "Compiler source pin mismatch: $p"}}
    Check 'All six accepted Compiler implementation/regression blobs independently matched' $true
    $enginePins=@{
        'tests/rea6-1b2/REA6.1B.2-Lexer-Contract.json'='f337576204d06726cddb3a6cef5f7a3b48c770b2'
        'tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json'='02a0ee8daa291e560890ebfb3e25865205bb5bec'
        'tests/rea6-1b2/REA6.1B.2-Response-Envelope-v1.json'='757bcec391ad4409bad00b2b11bb3bd1aec3bc92'
        'docs/Implementation/REA6.1B.2-Native-Response-Envelope-v1.md'='4ade25b5eb85c73da2054852eb9e110bdb67b305'
        'tests/rea6-1b2/e2/REA6.1B.2-E2-Capability-Probe.sharnou'='5e50bf924993736ffb0988b87c3db43412f7369c'
        'docs/Implementation/REA6.1B.2-E3.1-Byte-Cursor-Position-State.md'='195b18ab3d6d3bfa93c4bcb9ea2d88dc4fa5781e'
        'tests/rea6-1b2/e3-1/REA6.1B.2-E3.1-Byte-Cursor-Probe.sharnou'='7c2baef8a70a3485771bf3037f41e63af8f6f10a'
        'tests/rea6-1b2/e3-1/REA6.1B.2-E3.1-Cursor-Cases.json'='339397ed86a82fa150e17c4a8c0e96920b765f12'
        'docs/Implementation/REA6.1B.2-E3.2-ASCII-Identifiers-Comments.md'='4e6315852ec342d4849aa8ec9ace9bc5622ca15e'
        'tests/rea6-1b2/e3-2/REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Probe.sharnou'='1b81f207eb5495b215a4de19afee9f56163c7100'
        'tests/rea6-1b2/e3-2/REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json'='cc3582e27c454570530cf370e472b001343bc017'
        'docs/Implementation/REA6.1B.2-E3.3-Decimal-Numbers.md'='b3736064e13582309e2f45ab8514767ddade16b3'
        'tests/rea6-1b2/e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Probe.sharnou'='ce2dd6fe1f3916a230b5946febdfa154f2b728c7'
        'tests/rea6-1b2/e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Cases.json'='8d6351773aeee31c3b46d8fecc97785fce149d46'
    }
    foreach($p in $enginePins.Keys){$actual=GitValue $EngineRoot @('rev-parse',('HEAD:'+$p));if($actual-ne $enginePins[$p]){throw "Accepted/frozen Engine blob mismatch: $p"}}
    Check 'All B.2/E1/E2/E3.1/E3.2/E3.3 frozen input/source blobs independently pinned' $true
    $fixture=[byte[]]$members['REA6.1B.2-E3.3-Decimal-Numbers-Probe.sharnou']
    $repoFixture=[IO.File]::ReadAllBytes((Join-Path $EngineRoot 'tests/rea6-1b2/e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Probe.sharnou'))
    Check 'Downloaded E3.3 Sharnou source bytes match exact repository source' ((Sha $fixture)-eq (Sha $repoFixture))
    $fixtureText=[Text.Encoding]::UTF8.GetString($fixture)
    Check 'One exact two-String export in downloaded Sharnou source' (@([regex]::Matches($fixtureText,'(?m)^\s*export\s+fn\s+')).Count-eq 1 -and $fixtureText -match '(?m)^\s*export\s+fn\s+SharnouRea61B2E33DecimalNumbers\(string input,\s*string output\)')
    Check 'Downloaded source uses bounded span read/write intrinsics only' ($fixtureText.Contains('sh_span_read_u8_at') -and $fixtureText.Contains('sh_span_write_u8') -and -not $fixtureText.Contains('sh_memory_fill'))
    $e32CaseSpecText=[Text.Encoding]::UTF8.GetString([byte[]]$members['REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json'])
    $repoE32CaseSpec=[IO.File]::ReadAllBytes((Join-Path $EngineRoot 'tests/rea6-1b2/e3-2/REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json'))
    Check 'Downloaded accepted E3.2 carry-forward case bytes match repository' ((Sha ([Text.Encoding]::UTF8.GetBytes($e32CaseSpecText)))-eq (Sha $repoE32CaseSpec))
    $e32Cases=Build-E32Cases $e32CaseSpecText
    Check 'Twenty-four accepted E3.2 regression cases independently materialized' ($e32Cases.Count-eq 24)
    $caseSpecText=[Text.Encoding]::UTF8.GetString([byte[]]$members['REA6.1B.2-E3.3-Decimal-Numbers-Cases.json'])
    $repoCaseSpec=[IO.File]::ReadAllBytes((Join-Path $EngineRoot 'tests/rea6-1b2/e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Cases.json'))
    Check 'Downloaded deterministic E3.3 numeric case bytes match repository' ((Sha ([Text.Encoding]::UTF8.GetBytes($caseSpecText)))-eq (Sha $repoCaseSpec))
    $e33Cases=Build-E33Cases $caseSpecText
    $allCases=@($e32Cases)+@($e33Cases)
    Check 'Forty-eight E3.2/E3.3 raw-byte cases independently materialized' ($allCases.Count-eq 48)
    Check 'E3.2 partition remains 10 complete/9 diagnostic/5 out-of-scope' (@($e32Cases|Where-Object{$_.status-eq 'complete'}).Count-eq 10 -and @($e32Cases|Where-Object{$_.status-eq 'diagnostic'}).Count-eq 9 -and @($e32Cases|Where-Object{$_.status-eq 'out_of_scope_stop'}).Count-eq 5)
    $legacyNumberCase=@($e32Cases|Where-Object{$_.name-eq 'out_of_scope_number'})
    if($legacyNumberCase.Count-ne 1){throw 'E3.3 requires exactly one accepted E3.2 out_of_scope_number carry-forward case.'}
    $legacyNumber=$legacyNumberCase[0]
    if([BitConverter]::ToString([byte[]]$legacyNumber.bytes)-ne '69-64-65-6E-74-69-66-69-65-72-20-31-37'){throw 'E3.2 out_of_scope_number source bytes changed; refusing E3.3 scope overlay.'}
    $originalE32Events=@(
        [pscustomobject]@{kind=1;source_byte_offset=0;source_byte_length=10;line=1;column=1;diagnostic_id=0},
        [pscustomobject]@{kind=2;source_byte_offset=10;source_byte_length=1;line=1;column=11;diagnostic_id=0},
        [pscustomobject]@{kind=6;source_byte_offset=11;source_byte_length=0;line=1;column=12;diagnostic_id=0}
    )
    $originalE32Expected=[Collections.Generic.List[byte]]::new()
    foreach($event in $originalE32Events){Add-E33ExpectedEvent $originalE32Expected $event}
    if([BitConverter]::ToString([byte[]]$legacyNumber.expected)-ne [BitConverter]::ToString([byte[]]$originalE32Expected.ToArray()) -or $legacyNumber.eventCount-ne 3 -or $legacyNumber.status-ne 'out_of_scope_stop'){throw 'Accepted E3.2 out_of_scope_number golden no longer matches its frozen OutOfScopeStop expectation.'}
    $legacyNumericEvents=@(
        [pscustomobject]@{kind=1;source_byte_offset=0;source_byte_length=10;line=1;column=1;diagnostic_id=0},
        [pscustomobject]@{kind=2;source_byte_offset=10;source_byte_length=1;line=1;column=11;diagnostic_id=0},
        [pscustomobject]@{kind=8;source_byte_offset=11;source_byte_length=2;line=1;column=12;diagnostic_id=0},
        [pscustomobject]@{kind=5;source_byte_offset=13;source_byte_length=0;line=1;column=14;diagnostic_id=0}
    )
    $legacyNumericExpected=[Collections.Generic.List[byte]]::new()
    foreach($event in $legacyNumericEvents){Add-E33ExpectedEvent $legacyNumericExpected $event}
    $legacyNumber.expected=[byte[]]$legacyNumericExpected.ToArray()
    $legacyNumber.eventCount=4
    $legacyNumber.status='complete_after_E3_3_numeric_ownership'
    $e32UnchangedCaseCount=@($e32Cases|Where-Object{$_.name-ne 'out_of_scope_number'}).Count
    Check 'E3.3 migrates only the E3.2 numeric OutOfScopeStop golden and preserves its frozen raw bytes' ($legacyNumber.expected.Length-eq 96 -and $legacyNumber.eventCount-eq 4 -and $legacyNumber.status-eq 'complete_after_E3_3_numeric_ownership' -and $e32UnchangedCaseCount-eq 23) ([BitConverter]::ToString($legacyNumber.expected))
    $allCases=@($e32Cases)+@($e33Cases)
    Check 'Combined primary/reviewer queues contain 48 cases after the exact E3.3 scope transition' ($allCases.Count-eq 48) ([string]$allCases.Count)
    Check 'E3.3 partition is 12 complete/8 invalid-number/4 out-of-scope' (@($e33Cases|Where-Object{$_.status-eq 'complete'}).Count-eq 12 -and @($e33Cases|Where-Object{$_.status-eq 'diagnostic'}).Count-eq 8 -and @($e33Cases|Where-Object{$_.status-eq 'out_of_scope_stop'}).Count-eq 4)
    Check 'Profile retains bounded E3.3 scope and excludes production lexer/token-stream/22-vector promotion' ($report.e3_2_classification_implemented-eq $true -and $report.e3_3_numeric_classification_implemented-eq $true -and -not $report.lexer_implemented -and $report.lexical_vectors_executed_by_lexer-eq 0 -and $report.b2_aggregate_accepted-eq $false -and $profile.negative_capability_not_used_not_qualified.Count-ge 10)
    Check 'No language extensions, external toolchain or SharnouRbxAbi changes' ($profile.language_extensions_added-eq $false -and $profile.external_compiler_assembler_linker_or_wrapper_used-eq $false -and $profile.SharNOUrbxAbi_changed-eq $false)
    $expectedSuites=@{'pe-dll-exports'=26;'pe-dll-host-invocation'=33;'string-pointer-length-abi'=11;'stage7a'=23};$suiteTotal=0
    foreach($suite in $suiteResults){
        $expected=$expectedSuites[[string]$suite.name]
        if($null-eq $expected -or $suite.expected-ne $expected -or $suite.passed-ne $expected -or $suite.failed-ne 0 -or $suite.exitCode-ne 0 -or -not $suite.passedAll){throw "Inherited Compiler suite record invalid: $($suite.name)"}
        $suiteTotal+=[int]$suite.passed
    }
    Check 'Inherited Compiler regressions exactly 93/93' ($suiteTotal-eq 93 -and $suiteResults.Count-eq 4)
    Check 'Primary report records exact 93/93' ($report.inherited_compiler_regressions-eq '93/93')
    [byte[]]$dll=[byte[]]$members['SharnouRea61B2E33DecimalNumbers.dll']
    $actualDllHash=Sha $dll
    Check 'Downloaded decimal-number DLL bytes independently match primary SHA/size' ($actualDllHash-eq $report.dll_sha256 -and $dll.Length-eq $report.dll_bytes)
    $pe=Inspect-DownloadedPe $dll
    Check 'Downloaded PE is AMD64 PE32+ DLL' ($pe.machine-eq '0x8664' -and $pe.optionalHeader-eq '0x020B' -and $pe.isDll)
    Check 'Downloaded DLL has exact one-name executable-backed non-forwarded export' ($pe.exports.Count-eq 1 -and $pe.exportFunctionCount-eq 1 -and $pe.exportNameCount-eq 1 -and $pe.exports[0].name-eq 'SharnouRea61B2E33DecimalNumbers')
    Check 'Downloaded complete normal/delay/CLR import directories are empty' ($pe.directories.import.rva-eq 0 -and $pe.directories.import.size-eq 0 -and $pe.directories.delay_import.rva-eq 0 -and $pe.directories.delay_import.size-eq 0 -and $pe.directories.clr.rva-eq 0 -and $pe.directories.clr.size-eq 0)
    Check 'Downloaded exported decimal-number classifier unwind allocation is valid' ($pe.exportedProbeStackAllocationBytes-ge 32)
    Check 'Downloaded AMD64 runtime-function records independently decoded' ($pe.runtimeFunctionCount-ge 3 -and @($pe.runtimeFunctions|Where-Object{$_.version-ne 1 -or $_.flags-ne 0}).Count-eq 0)
    New-Item -ItemType Directory -Path $temp -Force|Out-Null
    $downloadPath=Join-Path $temp 'Downloaded-E3.3-Decimal-Numbers.dll';[IO.File]::WriteAllBytes($downloadPath,$dll)
    $interop=New-InteropType;$delegateType=New-DelegateType
    $loadArgs=[object[]]::new(1);$loadArgs[0]=[string]$downloadPath
    $module=[IntPtr]$interop.GetMethod('LoadLibraryW').Invoke([object]$null,$loadArgs)
    Check 'Independent LoadLibraryW of downloaded decimal-number DLL' ($module-ne [IntPtr]::Zero)
    $getArgs=[object[]]::new(2);$getArgs[0]=[IntPtr]$module;$getArgs[1]=[string]'SharnouRea61B2E33DecimalNumbers'
    $address=[IntPtr]$interop.GetMethod('GetProcAddress').Invoke([object]$null,$getArgs)
    Check 'Independent GetProcAddress of exact decimal-number export' ($address-ne [IntPtr]::Zero)
    $script:downloadedProbe=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($address,$delegateType)
    $replays=[Collections.Generic.List[object]]::new()
    foreach($case in $allCases){
        $replays.Add((Replay-DownloadedE33 ($case.name+'-exact') $case.bytes $case.expected $case.eventCount $case.status $true))
        $replays.Add((Replay-DownloadedE33 ($case.name+'-one-byte-short') $case.bytes $case.expected $case.eventCount $case.status $false))
    }
    Check 'All 96 independent downloaded-DLL E3.2/E3.3 replays passed' ($replays.Count-eq 96 -and @($replays|Where-Object{-not $_.passed}).Count-eq 0)
    Check 'All 96 independent native source/output pointers exceeded 4 GiB' (@($replays|Where-Object{-not $_.inputPointerAbove4GiB -or -not $_.outputPointerAbove4GiB}).Count-eq 0)
    Check 'All 96 independent replay source buffers remained unchanged and sentinels intact' (@($replays|Where-Object{-not $_.sourcePreserved -or $_.sentinel-ne 0xA5}).Count-eq 0)
    $primaryAgrees=($nativePrimary.Count-eq $replays.Count)
    if($primaryAgrees){
        for($i=0;$i-lt $replays.Count;$i++){
            if([string]$nativePrimary[$i].caseName-ne [string]$replays[$i].caseName -or [string]$nativePrimary[$i].mode-ne [string]$replays[$i].mode -or [int]$nativePrimary[$i].actualReturn-ne [int]$replays[$i].actualReturn -or [int]$nativePrimary[$i].expectedReturn-ne [int]$replays[$i].expectedReturn -or [string]$nativePrimary[$i].outputSha256-ne [string]$replays[$i].outputSha256 -or [int]$nativePrimary[$i].sentinel-ne [int]$replays[$i].sentinel){$primaryAgrees=$false;break}
        }
    }
    Check 'Downloaded native traces match all 96 primary returns, output hashes and sentinels' $primaryAgrees
    Check 'Independent combined E3.2/E3.3 all-case event outcomes and traces replayed' ($replays.Count-eq 96 -and @($replays|Where-Object{-not $_.passed}).Count-eq 0)
    Check 'Independent replay uses 96 fresh input and output allocations' (@($replays.inputPointer|Select-Object -Unique).Count-eq 96 -and @($replays.outputPointer|Select-Object -Unique).Count-eq 96)
    $freeArgs=[object[]]::new(1);$freeArgs[0]=[IntPtr]$module
    $freed=[bool]$interop.GetMethod('FreeLibrary').Invoke([object]$null,$freeArgs);$module=[IntPtr]::Zero
    Check 'Downloaded decimal-number DLL successfully unloaded' $freed
    $review=[ordered]@{
        schema='rea61b2-e33-independent-review/1';disposition='PASS_INDEPENDENT_DOWNLOADED_E33_REPLAY'
        engine_head=$engineHead;compiler_head=$compilerHead
        candidate_zip_sha256=(Sha ([IO.File]::ReadAllBytes($PackageZip)))
        downloaded_dll_sha256=$actualDllHash;downloaded_dll_bytes=$dll.Length
        checks=$checks.ToArray();check_count=$checks.Count;passed=$checks.Count;failed=0
        independent_pe_audit=$pe;native_replay=$replays.ToArray()
        e3_2_classification_implemented=$true;e3_3_numeric_classification_implemented=$true;lexer_implemented=$false;lexical_vectors_executed_by_lexer=0;b2_aggregate_accepted=$false
    }
    New-Item -ItemType Directory -Path (Split-Path -Parent $ReviewOutput) -Force|Out-Null
    [IO.File]::WriteAllText($ReviewOutput,($review|ConvertTo-Json -Depth 30),[Text.UTF8Encoding]::new($false))
    Write-Host ("Independent E3.3 review PASS {0}/{0}" -f $checks.Count)
}catch{
    $failure=[ordered]@{
        schema='rea61b2-e33-independent-review/1';disposition='REVISE_INDEPENDENT_E33_REVIEW_FAILED'
        error=[string]$_.Exception.Message;exception_type=$_.Exception.GetType().FullName
        script_stack=[string]$_.ScriptStackTrace;script_line=[int]$_.InvocationInfo.ScriptLineNumber
        script_name=[string]$_.InvocationInfo.ScriptName
        checks=$checks.ToArray();check_count=$checks.Count
        passed=@($checks|Where-Object{$_.passed}).Count;failed=1
        e3_2_classification_implemented=$true;e3_3_numeric_classification_implemented=$false;lexer_implemented=$false;lexical_vectors_executed_by_lexer=0;b2_aggregate_accepted=$false
    }
    New-Item -ItemType Directory -Path (Split-Path -Parent $ReviewOutput) -Force|Out-Null
    [IO.File]::WriteAllText($ReviewOutput,($failure|ConvertTo-Json -Depth 24),[Text.UTF8Encoding]::new($false))
    Write-Error ("Independent E3.3 review failed: "+$_.Exception.Message)
    exit 1
}finally{
    foreach($p in $allocations){try{[Runtime.InteropServices.Marshal]::FreeHGlobal($p)}catch{}}
    if($module-ne [IntPtr]::Zero -and $null-ne $interop){try{$a=[object[]]::new(1);$a[0]=[IntPtr]$module;$null=$interop.GetMethod('FreeLibrary').Invoke([object]$null,$a)}catch{}}
    if(Test-Path -LiteralPath $temp){Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue}
}