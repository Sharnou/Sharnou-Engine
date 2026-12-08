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
$script:probe=$null
$temp=Join-Path ([IO.Path]::GetTempPath()) ('REA61B2E2Review-'+[guid]::NewGuid().ToString('N'))
$engineBase='8835b9f61b41fbcb85bd062d4bc8e51d260a3f74'
$compilerPin='2ab1ff8b90d4329e3b784ea023d3b3f8179e4794'
function Check([string]$Name,[bool]$Passed,[string]$Detail='') {
    $checks.Add([pscustomobject]@{name=$Name;passed=$Passed;detail=$Detail})
    if(-not $Passed){throw "Independent E2 review failed: $Name $Detail"}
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
    if($null-eq $entryFunction){throw 'Downloaded exported function has no exact .pdata/.xdata record.'}
    if($entryFunction.stackAllocationBytes-lt 192){throw "Downloaded exported frame allocates only $($entryFunction.stackAllocationBytes) bytes."}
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
function Independent-Expected([byte[]]$inputBytes){
    $e=[byte[]]::new(66);for($i=0;$i-lt 48;$i++){$e[$i]=[byte]($i+2)}
    $a=[int]$inputBytes[0];$b=[int]$inputBytes[1]
    $e[48]=[byte][int]($a-lt $b);$e[49]=[byte][int]($a-gt $b);$e[50]=[byte][int]($a-le $b)
    $e[51]=[byte][int]($a-ge $b);$e[52]=[byte][int]($a-eq $b);$e[53]=[byte][int]($a-ne $b)
    $e[54]=3;if($a-eq 0){$e[55]=5}elseif($a-lt $b){$e[55]=7}else{$e[55]=9}
    $sum=$a+$b;$difference=$sum-$b;$product=$difference*2;$quotient=0
    if($b-ne 0){$quotient=[int][Math]::Floor($product/$b)}
    $e[56]=[byte]$sum;$e[57]=[byte]$difference;$e[58]=[byte]$product;$e[59]=[byte]$quotient;$e[60]=4
    $e[61]=[byte]$a;$e[62]=[byte]$b;$e[63]=[byte](4+$b);$e[64]=[byte]([int]$inputBytes[2]+20);$e[65]=[byte]([int]$e[63]+[int]$e[64])
    return $e
}
function Replay-Downloaded([string]$name,[byte[]]$inputBytes,[bool]$exact){
    $expected=Independent-Expected $inputBytes
    $capacity=if($exact){66}else{65};$physical=$capacity+1
    $ip=New-GuardedSpan $inputBytes 4;$op=New-GuardedSpan ([byte[]]::new($capacity)) $physical
    $actualReturn=[int]$script:downloadedProbe.Invoke($ip,[uint32]4,$op,[uint32]$capacity)
    if($ip.ToInt64()-le [uint32]::MaxValue -or $op.ToInt64()-le [uint32]::MaxValue){throw "$name downloaded replay did not use >4-GiB pointers."}
    $sourceAfter=[byte[]]::new(4);[Runtime.InteropServices.Marshal]::Copy($ip,$sourceAfter,0,4)
    if(([BitConverter]::ToString($sourceAfter))-ne ([BitConverter]::ToString($inputBytes))){throw "$name modified its source span."}
    if($exact){
        $actual=[byte[]]::new(66);[Runtime.InteropServices.Marshal]::Copy($op,$actual,0,66);$guard=[int][Runtime.InteropServices.Marshal]::ReadByte($op,66)
        $expectedReturn=1+[int]$expected[55]+3+[int]$expected[59]
        if($actualReturn-ne $expectedReturn -or ([BitConverter]::ToString($actual))-ne ([BitConverter]::ToString($expected)) -or $guard-ne 0xA5){throw "$name exact-capacity native replay mismatch."}
    }else{
        $actual=[byte[]]::new(65);[Runtime.InteropServices.Marshal]::Copy($op,$actual,0,65);$guard=[int][Runtime.InteropServices.Marshal]::ReadByte($op,65)
        $prefix=[byte[]]$expected[0..64];$expectedReturn=-1+[int]$expected[55]+3+[int]$expected[59]
        if($actualReturn-ne $expectedReturn -or ([BitConverter]::ToString($actual))-ne ([BitConverter]::ToString($prefix)) -or $guard-ne 0xA5){throw "$name one-byte-short native replay mismatch."}
    }
    return [pscustomobject]@{name=$name;input=([BitConverter]::ToString($inputBytes));inputPointer=('0x{0:X16}' -f $ip.ToInt64());outputPointer=('0x{0:X16}' -f $op.ToInt64());inputPointerAbove4GiB=($ip.ToInt64() -gt [uint32]::MaxValue);outputPointerAbove4GiB=($op.ToInt64() -gt [uint32]::MaxValue);capacity=$capacity;actualReturn=$actualReturn;expectedReturn=$expectedReturn;outputSha256=(Sha $actual);sentinel=$guard;sourcePreserved=$true;passed=$true}
}

try {
    if(-not [Environment]::Is64BitOperatingSystem -or -not [Environment]::Is64BitProcess){throw 'Independent reviewer requires 64-bit Windows.'}
    $zip=[IO.Compression.ZipFile]::OpenRead($PackageZip)
    $members=@{}
    try{
        foreach($entry in $zip.Entries){
            $name=$entry.FullName.Replace('\','/')
            if([string]::IsNullOrWhiteSpace($name) -or $name.StartsWith('/') -or $name -match '(^|/)\.\.(/|$)' -or $name.Contains(':')){throw "Unsafe ZIP member path: $name"}
            if($name.EndsWith('/')){if($entry.Length -ne 0){throw "Nonempty ZIP directory entry: $name"};continue}
            if($members.ContainsKey($name)){throw "Duplicate ZIP member path: $name"}
            $stream=$entry.Open();$memory=[IO.MemoryStream]::new()
            try{$stream.CopyTo($memory);$members[$name]=$memory.ToArray()}
            finally{$memory.Dispose();$stream.Dispose()}
        }
    }finally{$zip.Dispose()}
    Check 'Downloaded ZIP opened and members decompressed' ($members.Count-gt 0) ([string]$members.Count)
    if(-not $members.ContainsKey('evidence-manifest.tsv')){throw 'Downloaded candidate has no closed evidence manifest.'}
    $manifestText=[Text.Encoding]::UTF8.GetString([byte[]]$members['evidence-manifest.tsv'])
    $manifest=@{}
    foreach($line in ($manifestText -split '\r?\n' | Where-Object {$_ -ne ''})){
        $parts=$line.Split([char]9)
        if($parts.Count-ne 3 -or $parts[0]-notmatch '^[0-9a-f]{64}$' -or $parts[1]-notmatch '^\d+$' -or [string]::IsNullOrWhiteSpace($parts[2])){throw 'Malformed TSV manifest row.'}
        $p=$parts[2].Replace('\','/')
        if($manifest.ContainsKey($p)){throw "Duplicate manifest path $p"}
        $manifest[$p]=[pscustomobject]@{sha=$parts[0];size=[int64]$parts[1]}
    }
    $payloadNames=@($members.Keys | Where-Object {$_ -ne 'evidence-manifest.tsv'})
    Check 'Manifest closure exact member count' ($payloadNames.Count-eq $manifest.Count) ("members=$($payloadNames.Count);rows=$($manifest.Count)")
    foreach($p in $payloadNames){
        if(-not $manifest.ContainsKey($p)){throw "Unmanifested downloaded member $p"}
        $bytes=[byte[]]$members[$p]
        if((Sha $bytes)-ne $manifest[$p].sha -or $bytes.Length-ne $manifest[$p].size){throw "Manifest hash/size mismatch: $p"}
    }
    Check 'Every downloaded member independently rehashed and sized' $true ("$($manifest.Count)/$($manifest.Count)")

    # A primary failure package is still a valid review object. Verify its closed
    # manifest, then record DEFER instead of failing on evidence files that cannot
    # exist before native replay (for example native-replay.json).
    if(-not $members.ContainsKey('PrimaryReport.json')){throw 'Downloaded candidate has no PrimaryReport.json.'}
    $earlyReport=[Text.Encoding]::UTF8.GetString([byte[]]$members['PrimaryReport.json'])|ConvertFrom-Json
    if([string]$earlyReport.disposition -ne 'PASS_PRIMARY_NATIVE_E2_CANDIDATE'){
        $deferred=[ordered]@{
            schema='rea61b2-e2-independent-review/1'
            disposition='DEFER_PRIMARY_NATIVE_E2_NOT_PASS'
            primary_disposition=[string]$earlyReport.disposition
            primary_error=[string]$earlyReport.error
            candidate_zip_sha256=(Sha ([IO.File]::ReadAllBytes($PackageZip)))
            closed_manifest_rows=$manifest.Count
            downloaded_payload_members=$payloadNames.Count
            checks=$checks.ToArray()
            check_count=$checks.Count
            passed=$checks.Count
            failed=1
            downloaded_dll_pe_inspection_performed=$false
            independent_native_replay_performed=$false
            lexer_implemented=$false
            lexical_vectors_executed_by_lexer=0
            b2_aggregate_accepted=$false
        }
        New-Item -ItemType Directory -Path (Split-Path -Parent $ReviewOutput) -Force|Out-Null
        [IO.File]::WriteAllText($ReviewOutput,($deferred|ConvertTo-Json -Depth 24),[Text.UTF8Encoding]::new($false))
        Write-Host 'Independent E2 package review: DEFER; primary report is not a passing candidate.'
        return
    }
    foreach($required in @('PrimaryReport.json','source-identities.json','suite-results.json','native-replay.json','capability-profile.json','pe-audit.json','SharnouRea61B2E2CapabilityProbe.dll','REA6.1B.2-E2-Capability-Probe.sharnou')){
        if(-not $members.ContainsKey($required)){throw "Required E2 package member missing: $required"}
    }
    $report=[Text.Encoding]::UTF8.GetString([byte[]]$members['PrimaryReport.json'])|ConvertFrom-Json
    $identities=[Text.Encoding]::UTF8.GetString([byte[]]$members['source-identities.json'])|ConvertFrom-Json
    $suiteResults=[Text.Encoding]::UTF8.GetString([byte[]]$members['suite-results.json'])|ConvertFrom-Json
    $nativePrimary=[Text.Encoding]::UTF8.GetString([byte[]]$members['native-replay.json'])|ConvertFrom-Json
    $profile=[Text.Encoding]::UTF8.GetString([byte[]]$members['capability-profile.json'])|ConvertFrom-Json
    Check 'Primary disposition is a complete native E2 candidate only' ($report.disposition-eq 'PASS_PRIMARY_NATIVE_E2_CANDIDATE' -and $report.failed-eq 0 -and $report.lexer_implemented-eq $false -and $report.lexical_vectors_executed_by_lexer-eq 0 -and $report.scanner_implementation_authorized-eq $false -and $report.b2_aggregate_accepted-eq $false)
    $engineHead=GitValue $EngineRoot @('rev-parse','HEAD');$compilerHead=GitValue $CompilerRoot @('rev-parse','HEAD')
    Check 'Exact downloaded-review Engine source head' ($engineHead-eq $report.engine_head -and $engineHead-eq $identities.engine_head)
    Check 'Accepted E2 starting head is an ancestor' ($report.engine_start_head-eq $engineBase -and $identities.engine_start_head-eq $engineBase -and $engineHead-eq $env:GITHUB_SHA) $engineHead
    & git -C $EngineRoot merge-base --is-ancestor $engineBase $engineHead
    if($LASTEXITCODE-ne 0){throw 'Downloaded candidate Engine head does not descend from the accepted E2 base.'}
    Check 'Exact pinned Sharnou Compiler head' ($compilerHead-eq $compilerPin -and $report.compiler_head-eq $compilerPin -and $identities.compiler_head-eq $compilerPin) $compilerHead
    $compilerPins=@{
        'Stage0/SharnouCompiler.ps1'='5faa1078ac9aa03b8bbea416b766ca667a7b2bed'
        'Tools/SharnouPEVerify.ps1'='42e547b1059e53e4b0ea0887bba7bfe9cddbbbec'
        'Tests/Test-PeDllExports.ps1'='a70e34cba094497484c706a4df9dd3f3e9baa7ff'
        'Tests/Test-PeDllHostInvocation.ps1'='edf838ad48246b7468e1469bea575866e8c56198'
        'Tests/Test-StringPointerLengthAbi.ps1'='2493ace307478e5bdbef105caf002d1b021253ae'
        'Test.ps1'='699eb04aefdf1149aa5807107ce351f8c2aae676'
    }
    foreach($p in $compilerPins.Keys){
        $actual=GitValue $CompilerRoot @('rev-parse',('HEAD:'+$p))
        if($actual-ne $compilerPins[$p]){throw "Compiler source pin mismatch in downloaded review: $p"}
    }
    Check 'All six pinned Compiler implementation/regression blobs independently matched' $true
    $enginePins=@{
        'tests/rea6-1b2/REA6.1B.2-Lexer-Contract.json'='f337576204d06726cddb3a6cef5f7a3b48c770b2'
        'tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json'='02a0ee8daa291e560890ebfb3e25865205bb5bec'
        'tests/rea6-1b2/REA6.1B.2-Response-Envelope-v1.json'='757bcec391ad4409bad00b2b11bb3bd1aec3bc92'
        'docs/Implementation/REA6.1B.2-Native-Response-Envelope-v1.md'='4ade25b5eb85c73da2054852eb9e110bdb67b305'
                'tests/rea6-1b2/e2/REA6.1B.2-E2-Capability-Probe.sharnou'='5e50bf924993736ffb0988b87c3db43412f7369c'
    }
    foreach($p in $enginePins.Keys){
        $actual=GitValue $EngineRoot @('rev-parse',('HEAD:'+$p))
        if($actual-ne $enginePins[$p]){throw "Accepted Engine input or E2 fixture changed: $p"}
    }
    Check 'Frozen contract, corpus, plan and E2 fixture blobs independently pinned' $true
    $fixture=[byte[]]$members['REA6.1B.2-E2-Capability-Probe.sharnou']
    $repoFixture=[IO.File]::ReadAllBytes((Join-Path $EngineRoot 'tests/rea6-1b2/e2/REA6.1B.2-E2-Capability-Probe.sharnou'))
    Check 'Downloaded Sharnou probe source matches accepted repository source bytes' ((Sha $fixture)-eq (Sha $repoFixture)) 
    $fixtureText=[Text.Encoding]::UTF8.GetString($fixture)
    Check 'Source exposes exactly one two-String exported function' (@([regex]::Matches($fixtureText,'(?m)^\s*export\s+fn\s+')).Count-eq 1 -and $fixtureText -match '(?m)^\s*export\s+fn\s+SharnouRea61B2E2CapabilityProbe\(string input,\s*string output\)')
    Check '48 independently named local slots are initialized and mutated' (@([regex]::Matches($fixtureText,'(?m)^\s*let slot_\d{2}\s*=\s*\d+;')).Count-eq 48 -and @([regex]::Matches($fixtureText,'(?m)^\s*slot_\d{2}\s*=\s*slot_\d{2}\s*\+\s*1;')).Count-eq 48)
    Check 'Required intrinsics and all exclusions explicitly recorded' ($fixtureText.Contains('sh_string_length') -and $fixtureText.Contains('sh_span_read_u8_at') -and $fixtureText.Contains('sh_span_write_u8') -and $profile.negative_capability_not_used_not_qualified.Count-ge 10)
    Check 'No external compiler/toolchain/delegation claim in primary evidence' ($profile.external_compiler_assembler_linker_or_wrapper_used-eq $false -and $profile.language_extensions_added-eq $false)
    $expectedSuites=@{'pe-dll-exports'=26;'pe-dll-host-invocation'=33;'string-pointer-length-abi'=11;'stage7a'=23}
    $suiteTotal=0
    foreach($suite in $suiteResults){
        $expected=$expectedSuites[[string]$suite.name]
        if($null-eq $expected -or $suite.expected-ne $expected -or $suite.passed-ne $expected -or $suite.failed-ne 0 -or $suite.exitCode-ne 0 -or -not $suite.passedAll){throw "Inherited Compiler suite record invalid: $($suite.name)"}
        $suiteTotal+=[int]$suite.passed
    }
    Check 'Inherited Compiler regression result exactly 93/93' ($suiteTotal-eq 93 -and $suiteResults.Count-eq 4) "$suiteTotal/93"
    Check 'Primary native report records exact 93/93' ($report.inherited_compiler_regressions-eq '93/93')
    [byte[]]$dll=[byte[]]$members['SharnouRea61B2E2CapabilityProbe.dll']
    $actualDllHash=Sha $dll
    Check 'Downloaded DLL bytes independently match primary report SHA/length' ($actualDllHash-eq $report.dll_sha256 -and $dll.Length-eq $report.dll_bytes)
    $pe=Inspect-DownloadedPe $dll
    Check 'Independently parsed DLL is AMD64 PE32+' ($pe.machine-eq '0x8664' -and $pe.optionalHeader-eq '0x020B' -and $pe.isDll)
    Check 'Downloaded DLL has exactly one declared executable-backed non-forwarded export' ($pe.exports.Count-eq 1 -and $pe.exportFunctionCount-eq 1 -and $pe.exportNameCount-eq 1 -and $pe.exports[0].name-eq 'SharnouRea61B2E2CapabilityProbe')
    Check 'Downloaded normal/delay/CLR import directories independently verified absent' ($pe.directories.import.rva-eq 0 -and $pe.directories.import.size-eq 0 -and $pe.directories.delay_import.rva-eq 0 -and $pe.directories.delay_import.size-eq 0 -and $pe.directories.clr.rva-eq 0 -and $pe.directories.clr.size-eq 0)
    Check 'Downloaded exported function unwind allocation meets 48-local lower bound' ($pe.exportedProbeStackAllocationBytes-ge 192) ([string]$pe.exportedProbeStackAllocationBytes)
    Check 'Downloaded runtime-function table/unwind entries independently decoded' ($pe.runtimeFunctionCount-ge 4 -and @($pe.runtimeFunctions|Where-Object{$_.version-ne 1 -or $_.flags-ne 0}).Count-eq 0)
    New-Item -ItemType Directory -Path $temp -Force|Out-Null
    $downloadPath=Join-Path $temp 'Downloaded-E2-Capability-Probe.dll'
    [IO.File]::WriteAllBytes($downloadPath,$dll)
    $interop=New-InteropType;$delegateType=New-DelegateType;$loadArgs=[object[]]::new(1);$loadArgs[0]=[string]$downloadPath
    $module=[IntPtr]$interop.GetMethod('LoadLibraryW').Invoke([object]$null,$loadArgs)
    Check 'Independent LoadLibraryW of downloaded DLL' ($module-ne [IntPtr]::Zero)
    $getArgs=[object[]]::new(2);$getArgs[0]=[IntPtr]$module;$getArgs[1]=[string]'SharnouRea61B2E2CapabilityProbe'
    $address=[IntPtr]$interop.GetMethod('GetProcAddress').Invoke([object]$null,$getArgs)
    Check 'Independent GetProcAddress of exact export' ($address-ne [IntPtr]::Zero)
    $script:downloadedProbe=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($address,$delegateType)
    $replays=[Collections.Generic.List[object]]::new()
    foreach($case in @(
        @{name='download-a-exact';bytes=[byte[]]@(7,11,13,17);exact=$true},
        @{name='download-a-one-short';bytes=[byte[]]@(7,11,13,17);exact=$false},
        @{name='download-b-exact';bytes=[byte[]]@(5,3,9,12);exact=$true},
        @{name='download-b-one-short';bytes=[byte[]]@(5,3,9,12);exact=$false},
        @{name='download-c-exact';bytes=[byte[]]@(0,0,1,2);exact=$true},
        @{name='download-c-one-short';bytes=[byte[]]@(0,0,1,2);exact=$false}
    )){$replays.Add((Replay-Downloaded $case.name $case.bytes $case.exact))}
    Check 'Independent native replay passed all six downloaded-DLL cases' ($replays.Count-eq 6 -and @($replays|Where-Object{-not $_.passed}).Count-eq 0)
    $primaryReplayAgrees=($nativePrimary.Count-eq 6 -and $replays.Count-eq 6)
    if($primaryReplayAgrees){
        for($i=0;$i -lt 6;$i++){
            if([int]$nativePrimary[$i].actualReturn-ne [int]$replays[$i].actualReturn -or
               [int]$nativePrimary[$i].expectedReturn-ne [int]$replays[$i].expectedReturn -or
               [string]$nativePrimary[$i].outputSha256-ne [string]$replays[$i].outputSha256 -or
               [int]$nativePrimary[$i].sentinel-ne [int]$replays[$i].sentinel){
                $primaryReplayAgrees=$false;break
            }
        }
    }
    Check 'Downloaded native replay matches all six primary return/output records' $primaryReplayAgrees
    Check 'All independent replay pointers exceed 4 GiB' (@($replays|Where-Object{-not $_.inputPointerAbove4GiB -or -not $_.outputPointerAbove4GiB}).Count-eq 0)
    Check 'Independent call buffers were freshly allocated for each replay' (@($replays.inputPointer|Select-Object -Unique).Count-eq 6 -and @($replays.outputPointer|Select-Object -Unique).Count-eq 6)
    $freeArgs=[object[]]::new(1);$freeArgs[0]=[IntPtr]$module
    $freed=[bool]$interop.GetMethod('FreeLibrary').Invoke([object]$null,$freeArgs);$module=[IntPtr]::Zero
    Check 'Downloaded DLL successfully unloaded after independent native replay' $freed
    Check 'Independent replay did not execute the lexer corpus or promote scanner implementation' ($report.lexical_vectors_executed_by_lexer-eq 0 -and -not $report.lexer_implemented -and -not $report.b2_aggregate_accepted)
    $review=[ordered]@{
        schema='rea61b2-e2-independent-review/1'
        disposition='PASS_INDEPENDENT_DOWNLOADED_E2_REPLAY'
        engine_head=$engineHead;compiler_head=$compilerHead
        candidate_zip_sha256=(Sha ([IO.File]::ReadAllBytes($PackageZip)))
        downloaded_dll_sha256=$actualDllHash;downloaded_dll_bytes=$dll.Length
        checks=$checks.ToArray();check_count=$checks.Count;passed=$checks.Count;failed=0
        independent_pe_audit=$pe;native_replay=$replays.ToArray()
        lexer_implemented=$false;lexical_vectors_executed_by_lexer=0;b2_aggregate_accepted=$false
    }
    New-Item -ItemType Directory -Path (Split-Path -Parent $ReviewOutput) -Force|Out-Null
    [IO.File]::WriteAllText($ReviewOutput,($review|ConvertTo-Json -Depth 28),[Text.UTF8Encoding]::new($false))
    Write-Host ("Independent E2 review PASS {0}/{0}" -f $checks.Count)
}catch{
    $failure=[ordered]@{
        schema='rea61b2-e2-independent-review/1';disposition='REVISE_INDEPENDENT_REVIEW_FAILED'
        error=[string]$_.Exception.Message;exception_type=$_.Exception.GetType().FullName
        script_stack=[string]$_.ScriptStackTrace;script_line=[int]$_.InvocationInfo.ScriptLineNumber
        script_name=[string]$_.InvocationInfo.ScriptName
        checks=$checks.ToArray();check_count=$checks.Count
        passed=@($checks|Where-Object{$_.passed}).Count;failed=1
        lexer_implemented=$false;lexical_vectors_executed_by_lexer=0;b2_aggregate_accepted=$false
    }
    New-Item -ItemType Directory -Path (Split-Path -Parent $ReviewOutput) -Force|Out-Null
    [IO.File]::WriteAllText($ReviewOutput,($failure|ConvertTo-Json -Depth 24),[Text.UTF8Encoding]::new($false))
    Write-Error ("Independent E2 review failed: "+$_.Exception.Message)
    exit 1
}finally{
    foreach($p in $allocations){try{[Runtime.InteropServices.Marshal]::FreeHGlobal($p)}catch{}}
    if($module-ne [IntPtr]::Zero -and $null-ne $interop){try{$a=[object[]]::new(1);$a[0]=[IntPtr]$module;$null=$interop.GetMethod('FreeLibrary').Invoke([object]$null,$a)}catch{}}
    if(Test-Path -LiteralPath $temp){Remove-Item -LiteralPath $temp -Recurse -Force -ErrorAction SilentlyContinue}
}