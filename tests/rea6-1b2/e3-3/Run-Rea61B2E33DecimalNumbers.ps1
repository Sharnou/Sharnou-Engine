[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$CompilerRoot,
    [Parameter(Mandatory=$true)][string]$EngineRoot,
    [Parameter(Mandatory=$true)][string]$EvidenceRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$CompilerRoot = [IO.Path]::GetFullPath($CompilerRoot)
$EngineRoot = [IO.Path]::GetFullPath($EngineRoot)
$EvidenceRoot = [IO.Path]::GetFullPath($EvidenceRoot)
$candidate = Join-Path $EvidenceRoot 'candidate'
$logs = Join-Path $candidate 'logs'
$fixture = Join-Path $EngineRoot 'tests/rea6-1b2/e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Probe.sharnou'
$caseFile = Join-Path $EngineRoot 'tests/rea6-1b2/e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Cases.json'
$e32CaseFile = Join-Path $EngineRoot 'tests/rea6-1b2/e3-2/REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json'
$dllPath = Join-Path $candidate 'SharnouRea61B2E33DecimalNumbers.dll'
$package = Join-Path $EvidenceRoot 'REA6.1B.2-E3.3-Candidate.zip'
$utf8 = [Text.UTF8Encoding]::new($false)
$checks = [Collections.Generic.List[object]]::new()
$suites = [Collections.Generic.List[object]]::new()
$nativeCases = [Collections.Generic.List[object]]::new()
$allocations = [Collections.Generic.List[IntPtr]]::new()
$module = [IntPtr]::Zero
$interop = $null
$probeDelegate = $null
New-Item -ItemType Directory -Path $candidate,$logs -Force | Out-Null

$engineBase = '8bae0a09c36a771c9c5eeed35bd78fb6cdd7d229'
$compilerPin = '2ab1ff8b90d4329e3b784ea023d3b3f8179e4794'

function Check([string]$Name,[bool]$Passed,[string]$Detail='') {
    $checks.Add([pscustomobject]@{name=$Name;passed=$Passed;detail=$Detail})
    if (-not $Passed) { throw "E3.3 check failed: $Name $Detail" }
}
function ShaBytes([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
}
function ShaFile([string]$Path) { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
function GitValue([string]$Root,[string[]]$GitArguments) {
    $v = & git -C $Root @GitArguments
    if ($LASTEXITCODE -ne 0) { throw "git failed: $($GitArguments -join ' ')" }
    return ([string]$v).Trim()
}
function U16([byte[]]$b,[int]$o) {
    if ($o -lt 0 -or ($o+2) -gt $b.Length) { throw 'PE U16 bounds.' }
    return [BitConverter]::ToUInt16($b,$o)
}
function U32([byte[]]$b,[int]$o) {
    if ($o -lt 0 -or ($o+4) -gt $b.Length) { throw 'PE U32 bounds.' }
    return [BitConverter]::ToUInt32($b,$o)
}
function RvaOffset([uint64]$r,[uint64]$n,$sections,[int]$length) {
    foreach ($s in $sections) {
        if ($r -ge $s.rva -and ($r+$n) -le ($s.rva+$s.rawSize)) {
            $p = [uint64]$s.rawPointer + ($r-$s.rva)
            if (($p+$n) -gt [uint64]$length) { throw 'PE RVA exceeds file.' }
            return [int]$p
        }
    }
    throw ('PE RVA has no raw section backing: 0x{0:X8}' -f $r)
}
function PeAudit([byte[]]$b) {
    if ($b.Length -lt 512 -or $b[0] -ne 0x4D -or $b[1] -ne 0x5A) { throw 'MZ header invalid.' }
    $pe = [int](U32 $b 0x3C)
    if ($pe -lt 0 -or ($pe+24) -gt $b.Length -or $b[$pe] -ne 0x50 -or $b[$pe+1] -ne 0x45) { throw 'PE signature invalid.' }
    $machine=U16 $b ($pe+4);$count=U16 $b ($pe+6);$optSize=U16 $b ($pe+20);$chars=U16 $b ($pe+22);$opt=$pe+24
    if ($optSize -lt 240 -or ($opt+$optSize) -gt $b.Length -or (U16 $b $opt) -ne 0x20B -or (U32 $b ($opt+108)) -lt 16) { throw 'PE33+ optional header/data directories invalid.' }
    $sectionTable=$opt+$optSize
    if (($sectionTable+$count*40) -gt $b.Length) { throw 'PE section table truncated.' }
    $sections=[Collections.Generic.List[object]]::new()
    for($i=0;$i -lt $count;$i++){
        $h=$sectionTable+$i*40;$raw=[uint64](U32 $b ($h+16));$ptr=[uint64](U32 $b ($h+20))
        if(($ptr+$raw)-gt [uint64]$b.Length){throw 'PE section raw range out of bounds.'}
        $sections.Add([pscustomobject]@{name=[Text.Encoding]::ASCII.GetString($b,$h,8).Trim([char[]]@(0));rva=[uint64](U32 $b ($h+12));rawSize=$raw;rawPointer=$ptr;flags=[uint32](U32 $b ($h+36))})
    }
    $er=[uint64](U32 $b ($opt+112));$es=[uint64](U32 $b ($opt+116))
    if($er-eq 0 -or $es-lt 40){throw 'PE export directory missing.'}
    $eo=RvaOffset $er 40 $sections $b.Length;$fc=U32 $b ($eo+20);$nc=U32 $b ($eo+24)
    if($fc-gt 4096 -or $nc-gt 4096){throw 'PE export table exceeds bound.'}
    $fo=RvaOffset ([uint64](U32 $b ($eo+28))) ([uint64](4*$fc)) $sections $b.Length
    $no=RvaOffset ([uint64](U32 $b ($eo+32))) ([uint64](4*$nc)) $sections $b.Length
    $oo=RvaOffset ([uint64](U32 $b ($eo+36))) ([uint64](2*$nc)) $sections $b.Length
    $exports=[Collections.Generic.List[object]]::new()
    for($i=0;$i -lt $nc;$i++){
        $nr=[uint64](U32 $b ($no+4*$i));$np=RvaOffset $nr 1 $sections $b.Length;$lim=$b.Length
        foreach($s in $sections){if($nr-ge $s.rva -and $nr-lt ($s.rva+$s.rawSize)){$lim=[int]($s.rawPointer+$s.rawSize);break}}
        $end=$np;while($end-lt $lim -and $b[$end]-ne 0){$end++};if($end-eq $lim){throw 'Export name unterminated.'}
        $name=[Text.Encoding]::ASCII.GetString($b,$np,$end-$np);$oi=U16 $b ($oo+2*$i);if($oi-ge $fc){throw 'Export ordinal out of range.'}
        $fr=[uint64](U32 $b ($fo+4*$oi));if($fr-ge $er -and $fr-lt ($er+$es)){throw 'Forwarded export detected.'}
        $executable=''
        foreach($s in $sections){if($fr-ge $s.rva -and $fr-lt ($s.rva+$s.rawSize) -and ($s.flags-band 0x20000000)){$executable=$s.name;break}}
        if(-not $executable){throw "Export $name is not executable-backed."}
        $exports.Add([pscustomobject]@{name=$name;ordinal=([uint32](U32 $b ($eo+16))+$oi);rva=$fr;section=$executable})
    }
    $directories=[ordered]@{
        normal_import=@{rva=[uint64](U32 $b ($opt+120));size=[uint64](U32 $b ($opt+124))}
        exception=@{rva=[uint64](U32 $b ($opt+136));size=[uint64](U32 $b ($opt+140))}
        delay_import=@{rva=[uint64](U32 $b ($opt+216));size=[uint64](U32 $b ($opt+220))}
        clr=@{rva=[uint64](U32 $b ($opt+224));size=[uint64](U32 $b ($opt+228))}
    }
    foreach($n in @('normal_import','delay_import','clr')){
        $d=$directories[$n];if(($d.rva-eq 0)-ne($d.size-eq 0)){throw "$n directory has inconsistent RVA and size."}
        if($d.rva-ne 0){throw "E3.3 does not permit a $n directory; the complete directory entry is present."}
    }
    $exception=$directories.exception
    if($exception.rva-eq 0 -or $exception.size-lt 12 -or ($exception.size%12)-ne 0){throw 'AMD64 exception directory missing or malformed.'}
    $pdata=RvaOffset $exception.rva $exception.size $sections $b.Length
    $runtime=[Collections.Generic.List[object]]::new();$prior=[uint64]0
    for($p=$pdata;$p-lt($pdata+$exception.size);$p+=12){
        $begin=[uint64](U32 $b $p);$finish=[uint64](U32 $b ($p+4));$unwind=[uint64](U32 $b ($p+8))
        if($begin-ge $finish -or $unwind-eq 0 -or ($runtime.Count-gt 0 -and $begin-lt $prior)){throw 'AMD64 runtime-function entries invalid/unordered.'}
        $prior=$begin;$codeSection=''
        foreach($s in $sections){if($begin-ge $s.rva -and $finish-le($s.rva+$s.rawSize) -and ($s.flags-band 0x20000000)){$codeSection=$s.name;break}}
        if(-not $codeSection){throw 'Runtime-function range is not executable/raw-backed.'}
        $uo=RvaOffset $unwind 4 $sections $b.Length
        $version=[int]($b[$uo]-band 7);$flags=[int]($b[$uo]-shr 3);$prologue=[int]$b[$uo+1];$codes=[int]$b[$uo+2]
        if($version-ne 1 -or $flags-ne 0 -or $prologue-gt($finish-$begin)){throw 'Unwind header version/flags/prologue invalid.'}
        $aligned=[int]([Math]::Ceiling((4+2*$codes)/4.0)*4);$null=RvaOffset $unwind ([uint64]$aligned) $sections $b.Length
        $allocated=0;$slot=0
        while($slot-lt $codes){
            $co=$uo+4+2*$slot;$op=[int]($b[$co+1]-band 15);$info=[int](($b[$co+1]-shr 4)-band 15)
            switch($op){
                0 {$allocated+=8;$slot+=1}
                1 {
                    if($info-eq 0){if($slot+1-ge $codes){throw 'UWOP_ALLOC_LARGE scaled truncated.'};$allocated+=([uint64](U16 $b ($uo+4+2*($slot+1)))*8);$slot+=2}
                    elseif($info-eq 1){if($slot+2-ge $codes){throw 'UWOP_ALLOC_LARGE unscaled truncated.'};$lo=[uint64](U16 $b ($uo+4+2*($slot+1)));$hi=[uint64](U16 $b ($uo+4+2*($slot+2)));$allocated+=($lo+($hi-shl 16));$slot+=3}
                    else{throw 'UWOP_ALLOC_LARGE reserved OpInfo.'}
                }
                2 {$allocated+=($info*8)+8;$slot+=1}
                3 {$slot+=1}
                4 {if($slot+1-ge $codes){throw 'UWOP_SAVE_NONVOL truncated.'};$slot+=2}
                5 {if($slot+2-ge $codes){throw 'UWOP_SAVE_NONVOL_FAR truncated.'};$slot+=3}
                8 {if($slot+1-ge $codes){throw 'UWOP_SAVE_XMM128 truncated.'};$slot+=2}
                9 {if($slot+2-ge $codes){throw 'UWOP_SAVE_XMM128_FAR truncated.'};$slot+=3}
                default {throw "Unknown AMD64 unwind opcode $op."}
            }
        }
        $runtime.Add([pscustomobject]@{beginRva=$begin;endRva=$finish;unwindRva=$unwind;section=$codeSection;version=$version;flags=$flags;prologueBytes=$prologue;unwindCodeSlots=$codes;explicitStackAllocationBytes=$allocated})
    }
    $exportRuntime=$null
    foreach($e in $exports){foreach($f in $runtime){if($e.rva-eq $f.beginRva){$exportRuntime=$f;break}}}
    if($null-eq $exportRuntime){throw 'Export lacks an exact .pdata/.xdata runtime-function record.'}
    if($exportRuntime.explicitStackAllocationBytes-lt 32){throw "Exported raw byte unwind allocation $($exportRuntime.explicitStackAllocationBytes) is below 32 bytes."}
    return [pscustomobject]@{
        bytes=$b.Length;sha256=(ShaBytes $b);machine=('0x{0:X4}' -f $machine);optionalHeader=('0x{0:X4}' -f (U16 $b $opt))
        isDll=[bool]($chars-band 0x2000);sectionCount=$count;sections=$sections.ToArray()
        exportFunctionCount=$fc;exportNameCount=$nc;exports=$exports.ToArray();directories=$directories
        runtimeFunctionCount=$runtime.Count;runtimeFunctions=$runtime.ToArray()
        exportedProbeStackAllocationBytes=$exportRuntime.explicitStackAllocationBytes
    }
}
function New-Assembly([string]$Name) {
    $n=[Reflection.AssemblyName]::new($Name)
    $m=[Reflection.Emit.AssemblyBuilder].GetMethod('DefineDynamicAssembly',[Reflection.BindingFlags]::Public -bor [Reflection.BindingFlags]::Static,$null,[Type[]]@([Reflection.AssemblyName],[Reflection.Emit.AssemblyBuilderAccess]),$null)
    if($null-ne $m){return $m.Invoke($null,[object[]]@($n,[Reflection.Emit.AssemblyBuilderAccess]::Run))}
    return [AppDomain]::CurrentDomain.DefineDynamicAssembly($n,[Reflection.Emit.AssemblyBuilderAccess]::Run)
}
function New-Interop {
    $a=New-Assembly 'REA61B2E2Interop';$m=$a.DefineDynamicModule('Native');$t=$m.DefineType('NativeMethods',[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Abstract -bor [Reflection.TypeAttributes]::Sealed)
    $p=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::Static -bor [Reflection.MethodAttributes]::PinvokeImpl;$pres=[Reflection.MethodImplAttributes]::PreserveSig
    $x=$t.DefinePInvokeMethod('LoadLibraryW','kernel32.dll','LoadLibraryW',$p,[Reflection.CallingConventions]::Standard,[IntPtr],[Type[]]@([string]),[Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::Unicode);$x.SetImplementationFlags($x.GetMethodImplementationFlags()-bor $pres)
    $x=$t.DefinePInvokeMethod('GetProcAddress','kernel32.dll','GetProcAddress',$p,[Reflection.CallingConventions]::Standard,[IntPtr],[Type[]]@([IntPtr],[string]),[Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::Ansi);$x.SetImplementationFlags($x.GetMethodImplementationFlags()-bor $pres)
    $x=$t.DefinePInvokeMethod('FreeLibrary','kernel32.dll','FreeLibrary',$p,[Reflection.CallingConventions]::Standard,[bool],[Type[]]@([IntPtr]),[Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::None);$x.SetImplementationFlags($x.GetMethodImplementationFlags()-bor $pres)
    return $t.CreateType()
}
function New-DelegateType {
    $a=New-Assembly 'REA61B2E2Delegate';$m=$a.DefineDynamicModule('Delegate');$t=$m.DefineType('FourSlot',[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Class -bor [Reflection.TypeAttributes]::Sealed,[MulticastDelegate])
    $ca=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::RTSpecialName;$c=$t.DefineConstructor($ca,[Reflection.CallingConventions]::Standard,[Type[]]@([object],[IntPtr]));$c.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
    $ia=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::Virtual;$i=$t.DefineMethod('Invoke',$ia,[int],[Type[]]@([IntPtr],[UInt32],[IntPtr],[UInt32]));$i.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
    $ac=[Runtime.InteropServices.UnmanagedFunctionPointerAttribute].GetConstructor([Type[]]@([Runtime.InteropServices.CallingConvention]));$t.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($ac,[object[]]@([Runtime.InteropServices.CallingConvention]::Winapi)))
    return $t.CreateType()
}
function New-Span([byte[]]$payload,[int]$physical) {
    if($physical-lt $payload.Length -or $physical-le 0){throw 'Invalid native span allocation.'}
    $p=[Runtime.InteropServices.Marshal]::AllocHGlobal($physical);if($p-eq [IntPtr]::Zero){throw 'AllocHGlobal returned NULL.'}
    $allocations.Add($p);for($i=0;$i-lt $physical;$i++){[Runtime.InteropServices.Marshal]::WriteByte($p,$i,[byte]0xA5)}
    if($payload.Length-gt 0){[Runtime.InteropServices.Marshal]::Copy($payload,0,$p,$payload.Length)}
    return $p
}

function Add-E33ExpectedEvent([Collections.Generic.List[byte]]$Buffer,$Event) {
    foreach($field in @([int]$Event.kind,[int]$Event.source_byte_offset,[int]$Event.source_byte_length,[int]$Event.line,[int]$Event.column,[int]$Event.diagnostic_id)){
        if($field-lt 0){throw 'Negative E3.3 event field.'}
        $encoded=[BitConverter]::GetBytes([uint32]$field)
        foreach($b in $encoded){$Buffer.Add([byte]$b)}
    }
}
function Build-E32Cases([string]$CaseSpecText) {
    $spec=$CaseSpecText|ConvertFrom-Json
    if($spec.schema-ne 'sharnou-rea6-1b2-e3-2-ascii-identifiers-comments-cases/1' -or $spec.status-ne 'E3.2_INPUTS_AND_EXPECTED_EVENTS_ONLY' -or $spec.event_record_schema-ne 'six u32 LE fields: kind, byte_offset, byte_length, line, column, diagnostic_id'){throw 'E3.3 case schema/status/record contract mismatch.'}
    $items=[Collections.Generic.List[object]]::new()
    $complete=0;$diagnostic=0;$outOfScope=0
    foreach($entry in $spec.cases){
        $hex=[string]$entry.source_hex
        if(($hex.Length%2)-ne 0 -or $hex-notmatch '^[0-9A-Fa-f]*$'){throw "Invalid E3.3 raw-byte hex in case $($entry.id)."}
        $bytes=[byte[]]::new([int]($hex.Length/2))
        for($i=0;$i-lt $bytes.Length;$i++){$bytes[$i]=[Convert]::ToByte($hex.Substring($i*2,2),16)}
        $expected=[Collections.Generic.List[byte]]::new()
        if($null-eq $entry.events -or @($entry.events).Count-eq 0){throw "E3.3 case $($entry.id) has no events."}
        foreach($event in $entry.events){Add-E33ExpectedEvent $expected $event}
        switch([string]$entry.status){
            'complete' {$complete++;if([int]$entry.events[-1].kind-ne 5){throw "Complete E3.3 case $($entry.id) does not end with EOF."}}
            'diagnostic' {$diagnostic++;if([int]$entry.events[-1].kind-ne 7 -or [int]$entry.events[-1].diagnostic_id-lt 1){throw "Diagnostic E3.3 case $($entry.id) has invalid final event."}}
            'out_of_scope_stop' {$outOfScope++;if([int]$entry.events[-1].kind-ne 6){throw "Out-of-scope E3.3 case $($entry.id) has invalid final event."}}
            default {throw "Unknown E3.3 case status $($entry.status)."}
        }
        $items.Add([pscustomobject]@{name=[string]$entry.id;bytes=[byte[]]$bytes;expected=[byte[]]$expected.ToArray();status=[string]$entry.status;eventCount=@($entry.events).Count})
    }
    if($items.Count-ne 24 -or $complete-ne 10 -or $diagnostic-ne 9 -or $outOfScope-ne 5){throw "E3.2 corpus partition mismatch: total=$($items.Count); complete=$complete; diagnostic=$diagnostic; out-of-scope=$outOfScope."}
    return $items.ToArray()
}
function Build-E33Cases([string]$CaseSpecText) {
    $spec=$CaseSpecText|ConvertFrom-Json
    if($spec.schema-ne 'sharnou-rea6-1b2-e3-3-decimal-numbers-cases/1' -or $spec.status-ne 'E3.3_INPUTS_AND_EXPECTED_EVENTS_ONLY' -or $spec.event_record_schema-ne 'six u32 LE fields: kind, byte_offset, byte_length, line, column, diagnostic_id; 24 bytes'){throw 'E3.3 numeric case schema/status/record contract mismatch.'}
    $items=[Collections.Generic.List[object]]::new();$complete=0;$diagnostic=0;$outOfScope=0
    foreach($entry in $spec.cases){
        $hex=[string]$entry.source_hex
        if(($hex.Length%2)-ne 0 -or $hex-notmatch '^[0-9A-Fa-f]*$'){throw "Invalid E3.3 raw-byte hex in case $($entry.id)."}
        $bytes=[byte[]]::new([int]($hex.Length/2))
        for($i=0;$i-lt $bytes.Length;$i++){$bytes[$i]=[Convert]::ToByte($hex.Substring($i*2,2),16)}
        $expected=[Collections.Generic.List[byte]]::new()
        if($null-eq $entry.events -or @($entry.events).Count-eq 0){throw "E3.3 case $($entry.id) has no events."}
        foreach($event in $entry.events){Add-E33ExpectedEvent $expected $event}
        switch([string]$entry.status){
            'complete' {$complete++;if([int]$entry.events[-1].kind-ne 5){throw "Complete E3.3 case $($entry.id) lacks EOF."}}
            'diagnostic' {$diagnostic++;if([int]$entry.events[-1].kind-ne 7 -or [int]$entry.events[-1].diagnostic_id-ne 4){throw "E3.3 case $($entry.id) lacks INVALID_NUMBER."}}
            'out_of_scope_stop' {$outOfScope++;if([int]$entry.events[-1].kind-ne 6){throw "E3.3 case $($entry.id) lacks OutOfScopeStop."}}
            default {throw "Unknown E3.3 status $($entry.status)."}
        }
        $items.Add([pscustomobject]@{name=[string]$entry.id;bytes=[byte[]]$bytes;expected=[byte[]]$expected.ToArray();status=[string]$entry.status;eventCount=@($entry.events).Count})
    }
    if($items.Count-ne 24 -or $complete-ne 12 -or $diagnostic-ne 8 -or $outOfScope-ne 4){throw "E3.3 numeric corpus partition mismatch: total=$($items.Count), complete=$complete, diagnostic=$diagnostic, out-of-scope=$outOfScope."}
    return $items.ToArray()
}
function Invoke-E33Case([string]$Name,[byte[]]$Bytes,[byte[]]$Expected,[int]$EventCount,[string]$Status,[bool]$Exact) {
    if($Expected.Length-ne ($EventCount*24)){throw "$Name expected event count/byte length mismatch."}
    $capacity=if($Exact){$Expected.Length}else{$Expected.Length-1}
    $ip=New-Span $Bytes ([Math]::Max(1,$Bytes.Length))
    $op=New-Span ([byte[]]::new(0)) ($capacity+1)
    $actualReturn=[int]$script:probeDelegate.Invoke($ip,[uint32]$Bytes.Length,$op,[uint32]$capacity)
    if($ip.ToInt64()-le [uint32]::MaxValue -or $op.ToInt64()-le [uint32]::MaxValue){throw "$Name native pointers did not exceed 4 GiB."}
    $sourceAfter=[byte[]]::new($Bytes.Length)
    if($Bytes.Length-gt 0){[Runtime.InteropServices.Marshal]::Copy($ip,$sourceAfter,0,$Bytes.Length)}
    if([BitConverter]::ToString($sourceAfter)-ne [BitConverter]::ToString($Bytes)){throw "$Name modified its borrowed source span."}
    $actual=[byte[]]::new($capacity)
    if($capacity-gt 0){[Runtime.InteropServices.Marshal]::Copy($op,$actual,0,$capacity)}
    $sentinel=[int][Runtime.InteropServices.Marshal]::ReadByte($op,$capacity)
    if($Exact){
        $expectedReturn=$Expected.Length
        $passed=($actualReturn-eq $expectedReturn -and [BitConverter]::ToString($actual)-eq [BitConverter]::ToString($Expected) -and $sentinel-eq 0xA5)
        if(-not $passed){throw "$Name exact E3.3 event mismatch: return=$actualReturn expected=$expectedReturn; sentinel=$sentinel."}
        $tailUntouched=$true
    }else{
        $expectedReturn=-2;$prefixLength=$Expected.Length-24
        $prefix=[byte[]]::new($prefixLength);if($prefixLength-gt 0){[Array]::Copy($Expected,0,$prefix,0,$prefixLength)}
        $actualPrefix=[byte[]]::new($prefixLength);if($prefixLength-gt 0){[Array]::Copy($actual,0,$actualPrefix,0,$prefixLength)}
        $tailUntouched=$true
        for($i=$prefixLength;$i-lt $capacity;$i++){if($actual[$i]-ne 0xA5){$tailUntouched=$false;break}}
        $passed=($actualReturn-eq -2 -and [BitConverter]::ToString($actualPrefix)-eq [BitConverter]::ToString($prefix) -and $tailUntouched -and $sentinel-eq 0xA5)
        if(-not $passed){throw "$Name one-byte-short preflight mismatch: return=$actualReturn; tail=$tailUntouched; sentinel=$sentinel."}
    }
    return [pscustomobject]@{
        caseName=$Name;mode=$(if($Exact){'exact'}else{'one-byte-short'});status=$Status
        inputBytes=$Bytes.Length;eventCount=$EventCount;expectedTraceBytes=$Expected.Length;capacity=$capacity
        inputPointer=('0x{0:X16}' -f $ip.ToInt64());outputPointer=('0x{0:X16}' -f $op.ToInt64())
        inputPointerAbove4GiB=$true;outputPointerAbove4GiB=$true
        actualReturn=$actualReturn;expectedReturn=$expectedReturn
        outputSha256=(ShaBytes $actual);expectedTraceSha256=(ShaBytes $Expected)
        sentinel=$sentinel;sourcePreserved=$true;tailUntouched=$tailUntouched;passed=$true
    }
}

function Run-Suite([string]$name,[string]$relative,[int]$expected) {
    $path=Join-Path $CompilerRoot ($relative.Replace('/',[IO.Path]::DirectorySeparatorChar));$log=Join-Path $logs ($name+'.log')
    if(-not(Test-Path -LiteralPath $path -PathType Leaf)){throw "Missing inherited Compiler suite $relative"}
    $global:LASTEXITCODE=0;$output=@(& $path *>&1);$exit=[int]$global:LASTEXITCODE
    $text=(($output|ForEach-Object{[string]$_})-join [Environment]::NewLine)
    [IO.File]::WriteAllText($log,$text+[Environment]::NewLine,$utf8)
    $passed=@($output|Where-Object{([string]$_)-match '^\s*PASS:'}).Count;$failed=@($output|Where-Object{([string]$_)-match '^\s*FAIL:'}).Count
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

try {
    if($env:RUNNER_OS-ne 'Windows' -or $env:RUNNER_ARCH-ne 'X64' -or -not [Environment]::Is64BitProcess -or -not [Environment]::Is64BitOperatingSystem){throw 'E3.3 requires Windows AMD64.'}
    if([Environment]::OSVersion.Version.Build-ne 20348){throw 'E3.3 requires Windows Server 2022 build 20348.'}
    $eh=GitValue $EngineRoot @('rev-parse','HEAD');$ch=GitValue $CompilerRoot @('rev-parse','HEAD')
    if($eh-ne $env:GITHUB_SHA){throw 'Engine head differs from exact workflow SHA.'}
    if($ch-ne $compilerPin){throw 'Compiler pin mismatch.'}
    & git -C $EngineRoot merge-base --is-ancestor $engineBase $eh
    if($LASTEXITCODE-ne 0){throw 'E3.3 head is not rooted at its exact accepted starting head.'}
    if((GitValue $EngineRoot @('remote','get-url','origin'))-notmatch 'Sharnou/Sharnou-Engine' -or (GitValue $CompilerRoot @('remote','get-url','origin'))-notmatch 'Sharnou/Sharnou-Compiler'){throw 'Repository origin identity mismatch.'}
    Check 'Exact Engine head and E3.3 starting ancestry' $true $eh
    Check 'Exact pinned Compiler head' ($ch-eq $compilerPin) $ch

    $compilerPins=[ordered]@{
        'Stage0/SharnouCompiler.ps1'='5faa1078ac9aa03b8bbea416b766ca667a7b2bed'
        'Tools/SharnouPEVerify.ps1'='42e547b1059e53e4b0ea0887bba7bfe9cddbbbec'
        'Tests/Test-PeDllExports.ps1'='a70e34cba094497484c706a4df9dd3f3e9baa7ff'
        'Tests/Test-PeDllHostInvocation.ps1'='edf838ad48246b7468e1469bea575866e8c56198'
        'Tests/Test-StringPointerLengthAbi.ps1'='2493ace307478e5bdbef105caf002d1b021253ae'
        'Test.ps1'='699eb04aefdf1149aa5807107ce351f8c2aae676'
    }
    $fixtureBlobExpected='ce2dd6fe1f3916a230b5946febdfa154f2b728c7'
    $enginePins=[ordered]@{
        'tests/rea6-1b2/e3-1/REA6.1B.2-E3.1-Byte-Cursor-Probe.sharnou'='7c2baef8a70a3485771bf3037f41e63af8f6f10a'
        'tests/rea6-1b2/e3-2/REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Probe.sharnou'='1b81f207eb5495b215a4de19afee9f56163c7100'
        'tests/rea6-1b2/REA6.1B.2-Lexer-Contract.json'='f337576204d06726cddb3a6cef5f7a3b48c770b2'
        'tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json'='02a0ee8daa291e560890ebfb3e25865205bb5bec'
        'tests/rea6-1b2/REA6.1B.2-Response-Envelope-v1.json'='757bcec391ad4409bad00b2b11bb3bd1aec3bc92'
        'docs/Implementation/REA6.1B.2-Native-Response-Envelope-v1.md'='4ade25b5eb85c73da2054852eb9e110bdb67b305'
        'tests/rea6-1b2/e2/REA6.1B.2-E2-Capability-Probe.sharnou'='5e50bf924993736ffb0988b87c3db43412f7369c'
        'docs/Implementation/REA6.1B.2-E3.1-Byte-Cursor-Position-State.md'='195b18ab3d6d3bfa93c4bcb9ea2d88dc4fa5781e'
        'docs/Implementation/REA6.1B.2-E3.2-ASCII-Identifiers-Comments.md'='4e6315852ec342d4849aa8ec9ace9bc5622ca15e'
        'tests/rea6-1b2/e3-1/REA6.1B.2-E3.1-Cursor-Cases.json'='339397ed86a82fa150e17c4a8c0e96920b765f12'
        'tests/rea6-1b2/e3-2/REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json'='cc3582e27c454570530cf370e472b001343bc017'
        'tests/rea6-1b2/e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Probe.sharnou'='ce2dd6fe1f3916a230b5946febdfa154f2b728c7'
        'docs/Implementation/REA6.1B.2-E3.3-Decimal-Numbers.md'='b3736064e13582309e2f45ab8514767ddade16b3'
        'tests/rea6-1b2/e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Cases.json'='8d6351773aeee31c3b46d8fecc97785fce149d46'
    }
    $compilerIdentity=[Collections.Generic.List[object]]::new();$engineIdentity=[Collections.Generic.List[object]]::new()
    foreach($p in $compilerPins.Keys){
        $actual=GitValue $CompilerRoot @('rev-parse',('HEAD:'+$p))
        Check ("Compiler blob "+$p) ($actual-eq $compilerPins[$p]) $actual
        $compilerIdentity.Add([pscustomobject]@{path=$p;blob=$actual})
    }
    foreach($p in $enginePins.Keys){
        $actual=GitValue $EngineRoot @('rev-parse',('HEAD:'+$p))
        Check ("Engine immutable input blob "+$p) ($actual-eq $enginePins[$p]) $actual
        $engineIdentity.Add([pscustomobject]@{path=$p;blob=$actual})
    }
    [IO.File]::WriteAllText((Join-Path $candidate 'source-identities.json'),([ordered]@{
        schema='rea61b2-e33-source-identities/1';engine_head=$eh;engine_start_head=$engineBase
        compiler_head=$ch;compiler_files=$compilerIdentity.ToArray();engine_files=$engineIdentity.ToArray()
    }|ConvertTo-Json -Depth 16),$utf8)

    Run-Suite 'pe-dll-exports' 'Tests/Test-PeDllExports.ps1' 26
    Run-Suite 'pe-dll-host-invocation' 'Tests/Test-PeDllHostInvocation.ps1' 33
    Run-Suite 'string-pointer-length-abi' 'Tests/Test-StringPointerLengthAbi.ps1' 11
    Run-Suite 'stage7a' 'Test.ps1' 23
    $suiteTotal=0;foreach($s in $suites){$suiteTotal+=[int]$s.passed}
    Check 'Inherited Compiler regression suite exactly 93/93' ($suiteTotal-eq 93 -and $suites.Count-eq 4) "$suiteTotal/93"

    if(-not(Test-Path -LiteralPath $fixture -PathType Leaf)){throw 'Committed E3.3 Sharnou source fixture missing.'}
    $fixtureBlob=GitValue $EngineRoot @('rev-parse','HEAD:tests/rea6-1b2/e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Probe.sharnou')
    $fixtureHash=ShaFile $fixture
    Check 'E3.3 Sharnou fixture matches pinned source blob' ($fixtureBlob-eq $fixtureBlobExpected) $fixtureHash
    Copy-Item -LiteralPath $fixture -Destination (Join-Path $candidate 'REA6.1B.2-E3.3-Decimal-Numbers-Probe.sharnou') -Force
    $e32CaseJson=[IO.File]::ReadAllText($e32CaseFile)
    $e32CaseHash=ShaFile $e32CaseFile
    Copy-Item -LiteralPath $e32CaseFile -Destination (Join-Path $candidate 'REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json') -Force
    $e32Cases=Build-E32Cases $e32CaseJson
    $caseJson=[IO.File]::ReadAllText($caseFile)
    $caseHash=ShaFile $caseFile
    Copy-Item -LiteralPath $caseFile -Destination (Join-Path $candidate 'REA6.1B.2-E3.3-Decimal-Numbers-Cases.json') -Force
    $e33Cases=Build-E33Cases $caseJson
    $allCases=@($e32Cases)+@($e33Cases)
    Check 'Twenty-four E3.2 regression and twenty-four E3.3 numeric cases materialized' ($allCases.Count-eq 48)
    Check 'E3.2 carry-forward partition remains 10 complete/9 diagnostic/5 out-of-scope' (@($e32Cases|Where-Object{$_.status-eq 'complete'}).Count-eq 10 -and @($e32Cases|Where-Object{$_.status-eq 'diagnostic'}).Count-eq 9 -and @($e32Cases|Where-Object{$_.status-eq 'out_of_scope_stop'}).Count-eq 5)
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
    Check 'E3.3 numeric partition is exactly 12 complete/8 invalid-number/4 out-of-scope' (@($e33Cases|Where-Object{$_.status-eq 'complete'}).Count-eq 12 -and @($e33Cases|Where-Object{$_.status-eq 'diagnostic'}).Count-eq 8 -and @($e33Cases|Where-Object{$_.status-eq 'out_of_scope_stop'}).Count-eq 4)
    Check 'Source fixture has one exact two-String export and bounded E3.3 numeric classifier helpers' (([regex]::Matches([IO.File]::ReadAllText($fixture),'(?m)^\s*export\s+fn\s+')).Count-eq 1 -and ([IO.File]::ReadAllText($fixture)-match '(?m)^\s*export\s+fn\s+SharnouRea61B2E33DecimalNumbers\(string input,\s*string output\)') -and ([IO.File]::ReadAllText($fixture).Contains('ReaE33IsDigit')) -and ([IO.File]::ReadAllText($fixture).Contains('sh_span_read_u8_at')) -and ([IO.File]::ReadAllText($fixture).Contains('sh_span_write_u8')))
    & (Join-Path $CompilerRoot 'Stage0/SharnouCompiler.ps1') -Source $fixture -Output $dllPath -OutputKind DynamicLibrary
    if(-not(Test-Path -LiteralPath $dllPath -PathType Leaf)){throw 'Pinned Sharnou Compiler did not emit the E3.3 native DLL.'}
    & (Join-Path $CompilerRoot 'Tools/SharnouPEVerify.ps1') -Path $dllPath -ImageKind DynamicLibrary *> (Join-Path $logs 'pe-verifier.log')
    if($LASTEXITCODE-ne 0){throw 'Sharnou PE verifier reported failure.'}
    [byte[]]$dllBytes=[IO.File]::ReadAllBytes($dllPath)
    $pe=PeAudit $dllBytes
    Check 'Actual output is AMD64 PE32+ DLL' ($pe.machine-eq '0x8664' -and $pe.optionalHeader-eq '0x020B' -and $pe.isDll)
    $names=@($pe.exports|ForEach-Object{$_.name}|Sort-Object -Unique)
    Check 'Exact single decimal-number classification export, executable-backed and non-forwarded' ($pe.exports.Count-eq 1 -and $pe.exportFunctionCount-eq 1 -and $pe.exportNameCount-eq 1 -and ($names -join '|')-eq 'SharnouRea61B2E33DecimalNumbers') ($names -join ',')
    Check 'Complete normal/delay/CLR import-directory boundary is empty' ($pe.directories.normal_import.rva-eq 0 -and $pe.directories.normal_import.size-eq 0 -and $pe.directories.delay_import.rva-eq 0 -and $pe.directories.delay_import.size-eq 0 -and $pe.directories.clr.rva-eq 0 -and $pe.directories.clr.size-eq 0)
    Check 'Exported decimal-number classification function has independently decoded unwind allocation' ($pe.exportedProbeStackAllocationBytes-ge 32) ([string]$pe.exportedProbeStackAllocationBytes)
    Check 'All AMD64 runtime-function entries have valid decoded unwind metadata' ($pe.runtimeFunctionCount-ge 3 -and @($pe.runtimeFunctions|Where-Object{$_.version-ne 1 -or $_.flags-ne 0}).Count-eq 0) ([string]$pe.runtimeFunctionCount)
    [IO.File]::WriteAllText((Join-Path $candidate 'pe-audit.json'),($pe|ConvertTo-Json -Depth 24),$utf8)

    $interop=New-Interop;$del=New-DelegateType
    $la=[object[]]::new(1);$la[0]=[string]$dllPath
    $module=[IntPtr]$interop.GetMethod('LoadLibraryW').Invoke([object]$null,$la)
    if($module-eq [IntPtr]::Zero){throw 'LoadLibraryW failed for emitted E3.3 DLL.'}
    $ga=[object[]]::new(2);$ga[0]=[IntPtr]$module;$ga[1]=[string]'SharnouRea61B2E33DecimalNumbers'
    $address=[IntPtr]$interop.GetMethod('GetProcAddress').Invoke([object]$null,$ga)
    if($address-eq [IntPtr]::Zero){throw 'GetProcAddress did not resolve the exact E3.3 byte decimal-number export.'}
    $script:probeDelegate=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($address,$del)

    foreach($case in $allCases){
        $nativeCases.Add((Invoke-E33Case ($case.name+'-exact') $case.bytes $case.expected $case.eventCount $case.status $true))
        $nativeCases.Add((Invoke-E33Case ($case.name+'-one-byte-short') $case.bytes $case.expected $case.eventCount $case.status $false))
    }
    Check 'All 96 exact/one-byte-short native E3.3 invocations passed' ($nativeCases.Count-eq 96 -and @($nativeCases|Where-Object{-not $_.passed}).Count-eq 0)
    Check 'All E3.2/E3.3 input/output pointers exceeded 4 GiB' (@($nativeCases|Where-Object{-not $_.inputPointerAbove4GiB -or -not $_.outputPointerAbove4GiB}).Count-eq 0)
    Check 'Every E3.2/E3.3 source span remained unchanged and every output sentinel remained intact' (@($nativeCases|Where-Object{-not $_.sourcePreserved -or $_.sentinel-ne 0xA5}).Count-eq 0)
    Check 'All 48 E3.2/E3.3 cases used separate allocations for exact and one-byte-short calls (96 unique allocation pairs)' (@($nativeCases.inputPointer|Select-Object -Unique).Count-eq 96 -and @($nativeCases.outputPointer|Select-Object -Unique).Count-eq 96)
    Check 'All 48 combined case outcomes/events passed both exact and one-byte-short capacity modes (96 native invocations)' ($nativeCases.Count-eq 96 -and @($nativeCases|Where-Object{-not $_.passed}).Count-eq 0)
    $fa=[object[]]::new(1);$fa[0]=[IntPtr]$module
    if(-not [bool]$interop.GetMethod('FreeLibrary').Invoke([object]$null,$fa)){throw 'FreeLibrary failed for the E3.3 DLL.'}
    $module=[IntPtr]::Zero

    $capability=[ordered]@{
        schema='rea61b2-e33-capability-profile/1'
        positive=@(
            'Borrowed two-counted-String/four-GP-slot native export ABI',
            'Bounded raw-byte reads through sh_span_read_u8_at without source decoding or mutation',
            'Cursor progression preserves E3.1 byte-offset and line/column accounting',
            'LF alone increments line; all other consumed bytes increment byte column',
            'EOF and OutOfScopeStop preserve exact byte offset and source position',
            'Counted-span prevalidation finds the first NUL/non-ASCII byte before classification and computes its byte line/column',
            'NUL and non-ASCII are diagnosed at the first offending byte, including inside comments',
            'Exactly six whitespace bytes form maximal trivia runs',
            'DecimalInteger recognizes maximal decimal digit runs',
            'DecimalFloat recognizes leading-dot and trailing-dot/fractional decimal spellings',
            'Immediate identifier-continuation after a numeric spelling returns SHN_LEX_INVALID_NUMBER over the combined span',
            'ASCII identifiers are maximal and keyword-like words remain ordinary identifiers',
            'Line comments terminate before LF or at EOF',
            'Block comments are non-nested and end at the first closer',
            'Evidence trace records are 24-byte six-u32 little-endian records written through bounded sh_span_write_u8',
            'Complete 24-byte event-record preflight, exact capacity and one-byte-short sentinel behavior',
            'Exactly 23 non-overlapping E3.2 event goldens remain unchanged; one explicitly verified numeric ownership transition is applied',
            'All 48 E3.2/E3.3 source inputs match frozen raw-byte corpora and stage-appropriate expected events',
            'Actual AMD64 DLL execution with fresh >4-GiB input/output pointers'
        )
        negative_capability_not_used_not_qualified=@(
            'numeric value conversion/range checking','punctuation/operator classification','preprocessor directive/body classification',
            'production 24-byte token serialization','E1 response-envelope production','lexer corpus execution',
            'arrays','general heap allocation','recursion','modulo/remainder','bitwise operations','shifts',
            'compound assignment','break','continue','nested-function return'
        )
        lexer_implemented=$false
        lexical_vectors_executed_by_lexer=0
        language_extensions_added=$false
        external_compiler_assembler_linker_or_wrapper_used=$false
        SharnouRbxAbi_changed=$false
    }
    [IO.File]::WriteAllText((Join-Path $candidate 'capability-profile.json'),($capability|ConvertTo-Json -Depth 12),$utf8)
    [IO.File]::WriteAllText((Join-Path $candidate 'suite-results.json'),($suites.ToArray()|ConvertTo-Json -Depth 12),$utf8)
    [IO.File]::WriteAllText((Join-Path $candidate 'native-replay.json'),($nativeCases.ToArray()|ConvertTo-Json -Depth 20),$utf8)
    $report=[ordered]@{
        schema='rea61b2-e33-primary-report/1';disposition='PASS_PRIMARY_NATIVE_E33_CANDIDATE'
        engine_head=$eh;engine_start_head=$engineBase;compiler_head=$ch
        runner_os='Windows Server 2022';runner_build=[Environment]::OSVersion.Version.Build;architecture='AMD64'
        inherited_compiler_regressions='93/93';fixture_sha256=$fixtureHash;case_spec_sha256=$caseHash;e3_2_case_spec_sha256=$e32CaseHash
        dll_sha256=(ShaBytes $dllBytes);dll_bytes=$dllBytes.Length;export_count=$pe.exports.Count
        runtime_function_count=$pe.runtimeFunctionCount;exported_probe_stack_allocation_bytes=$pe.exportedProbeStackAllocationBytes
        normal_imports_absent=$true;delay_imports_absent=$true;clr_directory_absent=$true
        e3_2_case_count=$e32Cases.Count;e3_2_unchanged_golden_count=$e32UnchangedCaseCount;e3_2_numeric_scope_transition_count=1;e3_3_case_count=$e33Cases.Count;combined_case_count=$allCases.Count;native_invocations=$nativeCases.Count
        checks=$checks.ToArray();check_count=$checks.Count;passed=$checks.Count;failed=0
        e3_2_classification_implemented=$true;e3_3_numeric_classification_implemented=$true;lexer_implemented=$false;lexical_vectors_executed_by_lexer=0;b2_aggregate_accepted=$false
    }
    [IO.File]::WriteAllText((Join-Path $candidate 'PrimaryReport.json'),($report|ConvertTo-Json -Depth 28),$utf8)
    $pkg=Package-Candidate
    Write-Host ("E3.3 PRIMARY CANDIDATE PASS {0}/{0}; SHA256={1}; manifest_rows={2}" -f $checks.Count,$pkg.sha256,$pkg.manifestRows)
    Write-Host ("CANDIDATE_ZIP={0}" -f $pkg.path)
} catch {
    $failure=[ordered]@{
        schema='rea61b2-e33-primary-report/1';disposition='REVISE_PRIMARY_NATIVE_E33_FAILED'
        engine_head='';compiler_head='';error=[string]$_.Exception.Message
        exception_type=$_.Exception.GetType().FullName;script_stack=[string]$_.ScriptStackTrace
        script_line=[int]$_.InvocationInfo.ScriptLineNumber;script_name=[string]$_.InvocationInfo.ScriptName
        checks=$checks.ToArray();check_count=$checks.Count;passed=@($checks|Where-Object{$_.passed}).Count;failed=1
        e3_2_classification_implemented=$true;e3_3_numeric_classification_implemented=$false;lexer_implemented=$false;lexical_vectors_executed_by_lexer=0;b2_aggregate_accepted=$false
    }
    try {
        [IO.File]::WriteAllText((Join-Path $candidate 'PrimaryReport.json'),($failure|ConvertTo-Json -Depth 24),$utf8)
        if($suites.Count-gt 0){[IO.File]::WriteAllText((Join-Path $candidate 'suite-results.json'),($suites.ToArray()|ConvertTo-Json -Depth 16),$utf8)}
        if($nativeCases.Count-gt 0){[IO.File]::WriteAllText((Join-Path $candidate 'native-replay.json'),($nativeCases.ToArray()|ConvertTo-Json -Depth 16),$utf8)}
        $pkg=Package-Candidate;Write-Host ("E3.3 failure package SHA256={0}" -f $pkg.sha256)
    } catch { Write-Warning ("Could not package failure evidence: "+$_.Exception.Message) }
    Write-Error ("E3.3 primary execution failed: "+$_.Exception.Message)
    exit 1
} finally {
    foreach($p in $allocations){try{[Runtime.InteropServices.Marshal]::FreeHGlobal($p)}catch{}}
    if($module-ne [IntPtr]::Zero -and $null-ne $interop){
        try{$a=[object[]]::new(1);$a[0]=[IntPtr]$module;$null=$interop.GetMethod('FreeLibrary').Invoke([object]$null,$a)}catch{}
    }
}