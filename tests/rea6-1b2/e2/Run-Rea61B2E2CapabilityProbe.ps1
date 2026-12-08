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
$fixture = Join-Path $EngineRoot 'tests/rea6-1b2/e2/REA6.1B.2-E2-Capability-Probe.sharnou'
$dllPath = Join-Path $candidate 'SharnouRea61B2E2CapabilityProbe.dll'
$package = Join-Path $EvidenceRoot 'REA6.1B.2-E2-Candidate.zip'
$utf8 = [Text.UTF8Encoding]::new($false)
$checks = [Collections.Generic.List[object]]::new()
$suites = [Collections.Generic.List[object]]::new()
$nativeCases = [Collections.Generic.List[object]]::new()
$allocations = [Collections.Generic.List[IntPtr]]::new()
$module = [IntPtr]::Zero
$interop = $null
$probeDelegate = $null
New-Item -ItemType Directory -Path $candidate,$logs -Force | Out-Null

$engineBase = '8835b9f61b41fbcb85bd062d4bc8e51d260a3f74'
$compilerPin = '2ab1ff8b90d4329e3b784ea023d3b3f8179e4794'

function Check([string]$Name,[bool]$Passed,[string]$Detail='') {
    $checks.Add([pscustomobject]@{name=$Name;passed=$Passed;detail=$Detail})
    if (-not $Passed) { throw "E2 check failed: $Name $Detail" }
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
    if ($optSize -lt 240 -or ($opt+$optSize) -gt $b.Length -or (U16 $b $opt) -ne 0x20B -or (U32 $b ($opt+108)) -lt 16) { throw 'PE32+ optional header/data directories invalid.' }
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
        if($d.rva-ne 0){throw "E2 does not permit a $n directory; the complete directory entry is present."}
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
    if($exportRuntime.explicitStackAllocationBytes-lt 192){throw "Export unwind stack allocation $($exportRuntime.explicitStackAllocationBytes) is below 192 bytes."}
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
function Expected-Output([byte[]]$inputBytes) {
    $e=[byte[]]::new(66)
    for($i=0;$i -lt 48;$i++){$e[$i]=[byte]($i+2)}
    $left=[int]$inputBytes[0];$right=[int]$inputBytes[1]
    $e[48]=[byte][int]($left -lt $right)
    $e[49]=[byte][int]($left -gt $right)
    $e[50]=[byte][int]($left -le $right)
    $e[51]=[byte][int]($left -ge $right)
    $e[52]=[byte][int]($left -eq $right)
    $e[53]=[byte][int]($left -ne $right)
    $e[54]=3
    if($left -eq 0){$e[55]=5}elseif($left -lt $right){$e[55]=7}else{$e[55]=9}
    $sum=$left+$right
    $difference=$sum-$right
    $product=$difference*2
    $quotient=0
    if($right -ne 0){$quotient=[int][Math]::Floor($product/$right)}
    $e[56]=[byte]$sum;$e[57]=[byte]$difference;$e[58]=[byte]$product;$e[59]=[byte]$quotient;$e[60]=4
    $e[61]=[byte]$left;$e[62]=[byte]$right
    $e[63]=[byte](4+$right);$e[64]=[byte]([int]$inputBytes[2]+20)
    $e[65]=[byte]([int]$e[63]+[int]$e[64])
    return $e
}
function Invoke-Case([string]$Name,[byte[]]$bytes,[bool]$complete) {
    $expected=Expected-Output $bytes;$capacity=if($complete){66}else{65};$physical=$capacity+1
    $ip=New-Span $bytes 4;$op=New-Span ([byte[]]::new($capacity)) $physical
    $actualReturn=[int]$script:probe.Invoke($ip,[uint32]4,$op,[uint32]$capacity)
    if($ip.ToInt64()-le [uint32]::MaxValue -or $op.ToInt64()-le [uint32]::MaxValue){throw "$Name pointer did not exceed 4 GiB."}
    $unchanged=[byte[]]::new(4);[Runtime.InteropServices.Marshal]::Copy($ip,$unchanged,0,4)
    if([BitConverter]::ToString($unchanged)-ne [BitConverter]::ToString($bytes)){throw "$Name source span was modified."}
    if($complete){
        $actual=[byte[]]::new(66);[Runtime.InteropServices.Marshal]::Copy($op,$actual,0,66);$sentinel=[int][Runtime.InteropServices.Marshal]::ReadByte($op,66)
        $expectedReturn=1+[int]$expected[55]+3+[int]$expected[59]
        $actualHex=[BitConverter]::ToString($actual);$expectedHex=[BitConverter]::ToString($expected)
        $returnOk=($actualReturn-eq $expectedReturn);$bytesOk=($actualHex-eq $expectedHex);$sentinelOk=($sentinel-eq 0xA5)
        if(-not($returnOk -and $bytesOk -and $sentinelOk)){
            $firstDiff=-1
            for($di=0;$di-lt 66;$di++){if($actual[$di]-ne $expected[$di]){$firstDiff=$di;break}}
            throw "$Name exact-capacity replay mismatch: return=$actualReturn expectedReturn=$expectedReturn returnOk=$returnOk; sentinel=$sentinel expectedSentinel=165 sentinelOk=$sentinelOk; bytesOk=$bytesOk firstDiff=$firstDiff; actual=$actualHex; expected=$expectedHex."
        }
    }else{
        $actual=[byte[]]::new(65);[Runtime.InteropServices.Marshal]::Copy($op,$actual,0,65);$sentinel=[int][Runtime.InteropServices.Marshal]::ReadByte($op,65)
        $prefix=[byte[]]$expected[0..64];$expectedReturn=-1+[int]$expected[55]+3+[int]$expected[59]
        $actualHex=[BitConverter]::ToString($actual);$expectedHex=[BitConverter]::ToString($prefix)
        $returnOk=($actualReturn-eq $expectedReturn);$bytesOk=($actualHex-eq $expectedHex);$sentinelOk=($sentinel-eq 0xA5)
        if(-not($returnOk -and $bytesOk -and $sentinelOk)){
            $firstDiff=-1
            for($di=0;$di-lt 65;$di++){if($actual[$di]-ne $prefix[$di]){$firstDiff=$di;break}}
            throw "$Name one-byte-short replay mismatch: return=$actualReturn expectedReturn=$expectedReturn returnOk=$returnOk; sentinel=$sentinel expectedSentinel=165 sentinelOk=$sentinelOk; bytesOk=$bytesOk firstDiff=$firstDiff; actual=$actualHex; expected=$expectedHex."
        }
    }
    return [pscustomobject]@{
        name=$Name;input=([BitConverter]::ToString($bytes))
        inputPointer=('0x{0:X16}' -f $ip.ToInt64());outputPointer=('0x{0:X16}' -f $op.ToInt64())
        inputPointerAbove4GiB=$true;outputPointerAbove4GiB=$true;capacity=$capacity
        expectedReturn=$expectedReturn;actualReturn=$actualReturn;outputSha256=(ShaBytes $actual);sentinel=$sentinel;passed=$true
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
    if($env:RUNNER_OS-ne 'Windows' -or $env:RUNNER_ARCH-ne 'X64' -or -not [Environment]::Is64BitProcess -or -not [Environment]::Is64BitOperatingSystem){throw 'E2 requires Windows AMD64.'}
    if([Environment]::OSVersion.Version.Build-ne 20348){throw 'E2 requires Windows Server 2022 build 20348.'}
    $eh=GitValue $EngineRoot @('rev-parse','HEAD');$ch=GitValue $CompilerRoot @('rev-parse','HEAD')
    if($eh-ne $env:GITHUB_SHA){throw 'Engine head differs from exact workflow SHA.'}
    if($ch-ne $compilerPin){throw 'Compiler pin mismatch.'}
    & git -C $EngineRoot merge-base --is-ancestor $engineBase $eh;if($LASTEXITCODE-ne 0){throw 'E2 head is not rooted at the accepted E2 start head.'}
    if((GitValue $EngineRoot @('remote','get-url','origin'))-notmatch 'Sharnou/Sharnou-Engine' -or (GitValue $CompilerRoot @('remote','get-url','origin'))-notmatch 'Sharnou/Sharnou-Compiler'){throw 'Repository origin identity mismatch.'}
    Check 'Exact Engine head and accepted starting ancestry' $true $eh
    Check 'Exact pinned Compiler head' $true $ch

    $compilerPins=[ordered]@{
        'Stage0/SharnouCompiler.ps1'='5faa1078ac9aa03b8bbea416b766ca667a7b2bed'
        'Tools/SharnouPEVerify.ps1'='42e547b1059e53e4b0ea0887bba7bfe9cddbbbec'
        'Tests/Test-PeDllExports.ps1'='a70e34cba094497484c706a4df9dd3f3e9baa7ff'
        'Tests/Test-PeDllHostInvocation.ps1'='edf838ad48246b7468e1469bea575866e8c56198'
        'Tests/Test-StringPointerLengthAbi.ps1'='2493ace307478e5bdbef105caf002d1b021253ae'
        'Test.ps1'='699eb04aefdf1149aa5807107ce351f8c2aae676'
    }
    $enginePins=[ordered]@{
        'tests/rea6-1b2/REA6.1B.2-Lexer-Contract.json'='f337576204d06726cddb3a6cef5f7a3b48c770b2'
        'tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json'='02a0ee8daa291e560890ebfb3e25865205bb5bec'
        'tests/rea6-1b2/REA6.1B.2-Response-Envelope-v1.json'='757bcec391ad4409bad00b2b11bb3bd1aec3bc92'
        'docs/Implementation/REA6.1B.2-Native-Response-Envelope-v1.md'='4ade25b5eb85c73da2054852eb9e110bdb67b305'
                'tests/rea6-1b2/e2/REA6.1B.2-E2-Capability-Probe.sharnou'='3aaeb0cad147857b6a0791b106daf2dbfef116e9'
    }
    $compilerIdentity=[Collections.Generic.List[object]]::new();$engineIdentity=[Collections.Generic.List[object]]::new()
    foreach($p in $compilerPins.Keys){
        $actual=GitValue $CompilerRoot @('rev-parse',('HEAD:'+$p));Check ("Compiler blob "+$p) ($actual-eq $compilerPins[$p]) $actual
        $compilerIdentity.Add([pscustomobject]@{path=$p;blob=$actual})
    }
    foreach($p in $enginePins.Keys){
        $actual=GitValue $EngineRoot @('rev-parse',('HEAD:'+$p));Check ("Engine frozen-input blob "+$p) ($actual-eq $enginePins[$p]) $actual
        $engineIdentity.Add([pscustomobject]@{path=$p;blob=$actual})
    }
    [IO.File]::WriteAllText((Join-Path $candidate 'source-identities.json'),([ordered]@{schema='rea61b2-e2-source-identities/1';engine_head=$eh;engine_start_head=$engineBase;compiler_head=$ch;compiler_files=$compilerIdentity.ToArray();engine_files=$engineIdentity.ToArray()}|ConvertTo-Json -Depth 16),$utf8)

    Run-Suite 'pe-dll-exports' 'Tests/Test-PeDllExports.ps1' 26
    Run-Suite 'pe-dll-host-invocation' 'Tests/Test-PeDllHostInvocation.ps1' 33
    Run-Suite 'string-pointer-length-abi' 'Tests/Test-StringPointerLengthAbi.ps1' 11
    Run-Suite 'stage7a' 'Test.ps1' 23
    $suiteTotal=0;foreach($s in $suites){$suiteTotal+=[int]$s.passed}
    Check 'Inherited Compiler regression suite exactly 93/93' ($suiteTotal-eq 93 -and $suites.Count-eq 4) "$suiteTotal/93"

    if(-not(Test-Path -LiteralPath $fixture -PathType Leaf)){throw 'Committed E2 Sharnou source fixture missing.'}
    $fixtureHash=ShaFile $fixture
    Check 'E2 fixture matches accepted source blob' ((GitValue $EngineRoot @('rev-parse','HEAD:tests/rea6-1b2/e2/REA6.1B.2-E2-Capability-Probe.sharnou'))-eq '3aaeb0cad147857b6a0791b106daf2dbfef116e9') $fixtureHash
    Copy-Item -LiteralPath $fixture -Destination (Join-Path $candidate 'REA6.1B.2-E2-Capability-Probe.sharnou') -Force
    & (Join-Path $CompilerRoot 'Stage0/SharnouCompiler.ps1') -Source $fixture -Output $dllPath -OutputKind DynamicLibrary
    if(-not(Test-Path -LiteralPath $dllPath -PathType Leaf)){throw 'Pinned Sharnou Compiler did not emit the native E2 DLL.'}
    & (Join-Path $CompilerRoot 'Tools/SharnouPEVerify.ps1') -Path $dllPath -ImageKind DynamicLibrary *> (Join-Path $logs 'pe-verifier.log')
    if($LASTEXITCODE-ne 0){throw 'Sharnou PE verifier reported failure.'}
    [byte[]]$dllBytes=[IO.File]::ReadAllBytes($dllPath)
    $pe=PeAudit $dllBytes
    Check 'Actual output is AMD64 PE32+ DLL' ($pe.machine-eq '0x8664' -and $pe.optionalHeader-eq '0x020B' -and $pe.isDll)
    $names=@($pe.exports|ForEach-Object{$_.name}|Sort-Object -Unique)
    Check 'Exact single export, executable-backed and non-forwarded' ($pe.exports.Count-eq 1 -and $pe.exportFunctionCount-eq 1 -and $pe.exportNameCount-eq 1 -and ($names -join '|')-eq 'SharnouRea61B2E2CapabilityProbe') ($names -join ',')
    Check 'Complete normal/delay/CLR import-directory boundary is empty' ($pe.directories.normal_import.rva-eq 0 -and $pe.directories.normal_import.size-eq 0 -and $pe.directories.delay_import.rva-eq 0 -and $pe.directories.delay_import.size-eq 0 -and $pe.directories.clr.rva-eq 0 -and $pe.directories.clr.size-eq 0)
    Check 'Exported probe has unwind allocation for at least 48 integer slots' ($pe.exportedProbeStackAllocationBytes-ge 192) ([string]$pe.exportedProbeStackAllocationBytes)
    Check 'All runtime function entries have valid unwind metadata' ($pe.runtimeFunctionCount-ge 4 -and @($pe.runtimeFunctions|Where-Object{$_.version-ne 1 -or $_.flags-ne 0}).Count-eq 0) ([string]$pe.runtimeFunctionCount)
    [IO.File]::WriteAllText((Join-Path $candidate 'pe-audit.json'),($pe|ConvertTo-Json -Depth 24),$utf8)

    $interop=New-Interop;$del=New-DelegateType;$la=[object[]]::new(1);$la[0]=[string]$dllPath
    $module=[IntPtr]$interop.GetMethod('LoadLibraryW').Invoke([object]$null,$la)
    if($module-eq [IntPtr]::Zero){throw 'LoadLibraryW failed for emitted E2 DLL.'}
    $ga=[object[]]::new(2);$ga[0]=[IntPtr]$module;$ga[1]=[string]'SharnouRea61B2E2CapabilityProbe'
    $address=[IntPtr]$interop.GetMethod('GetProcAddress').Invoke([object]$null,$ga)
    if($address-eq [IntPtr]::Zero){throw 'GetProcAddress did not resolve exact export.'}
    $script:probe=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($address,$del)
    foreach($case in @(
        @{name='input-a-exact';bytes=[byte[]]@(7,11,13,17);complete=$true},
        @{name='input-a-one-short';bytes=[byte[]]@(7,11,13,17);complete=$false},
        @{name='input-b-exact';bytes=[byte[]]@(5,3,9,12);complete=$true},
        @{name='input-b-one-short';bytes=[byte[]]@(5,3,9,12);complete=$false},
        @{name='input-c-exact';bytes=[byte[]]@(0,0,1,2);complete=$true},
        @{name='input-c-one-short';bytes=[byte[]]@(0,0,1,2);complete=$false}
    )){$nativeCases.Add((Invoke-Case $case.name $case.bytes $case.complete))}
    Check 'Six native replay cases passed with exact and one-byte-short bounds' ($nativeCases.Count-eq 6 -and @($nativeCases|Where-Object{-not $_.passed}).Count-eq 0)
    Check 'All source/output pointers were above 4 GiB' (@($nativeCases|Where-Object{-not $_.inputPointerAbove4GiB -or -not $_.outputPointerAbove4GiB}).Count-eq 0)
    Check 'Repeated calls used six distinct source and six distinct output pointers' (@($nativeCases.inputPointer|Select-Object -Unique).Count-eq 6 -and @($nativeCases.outputPointer|Select-Object -Unique).Count-eq 6)
    $fa=[object[]]::new(1);$fa[0]=[IntPtr]$module
    if(-not [bool]$interop.GetMethod('FreeLibrary').Invoke([object]$null,$fa)){throw 'FreeLibrary failed.'}
    $module=[IntPtr]::Zero

    $capability=[ordered]@{
        schema='rea61b2-e2-capability-profile/1'
        positive=@(
            '48 simultaneously initialized/mutated/read-back integer locals',
            'String local initialization, reassignment and helper passing',
            'nested if/else, nested lexical blocks and while loop',
            'all six integer comparisons',
            'bounded nonnegative signed add/subtract/multiply/divide with divisor guard',
            'sh_string_length, sh_span_read_u8_at and sh_span_write_u8',
            'String+Integer and String+Integer+Integer internal helpers',
            'nested helper-to-helper calls and four-GP-slot helper call shape',
            'actual AMD64 DLL invocation with >4-GiB pointers and guarded capacities',
            'PE export, executable section, forwarder, import and unwind inspection'
        )
        negative_capability_not_used_not_qualified=@(
            'arrays','general heap allocation','recursion','modulo/remainder','bitwise operations',
            'shifts','compound assignment','break','continue','nested-function return'
        )
        language_extensions_added=$false
        external_compiler_assembler_linker_or_wrapper_used=$false
    }
    [IO.File]::WriteAllText((Join-Path $candidate 'capability-profile.json'),($capability|ConvertTo-Json -Depth 12),$utf8)
    [IO.File]::WriteAllText((Join-Path $candidate 'suite-results.json'),($suites.ToArray()|ConvertTo-Json -Depth 12),$utf8)
    [IO.File]::WriteAllText((Join-Path $candidate 'native-replay.json'),($nativeCases.ToArray()|ConvertTo-Json -Depth 16),$utf8)
    $report=[ordered]@{
        schema='rea61b2-e2-primary-report/1';disposition='PASS_PRIMARY_NATIVE_E2_CANDIDATE'
        engine_head=$eh;engine_start_head=$engineBase;compiler_head=$ch
        runner_os='Windows Server 2022';runner_build=[Environment]::OSVersion.Version.Build;architecture='AMD64'
        inherited_compiler_regressions='93/93';fixture_sha256=$fixtureHash
        dll_sha256=(ShaBytes $dllBytes);dll_bytes=$dllBytes.Length;export_count=$pe.exports.Count
        runtime_function_count=$pe.runtimeFunctionCount;exported_probe_stack_allocation_bytes=$pe.exportedProbeStackAllocationBytes
        normal_imports_absent=$true;delay_imports_absent=$true;clr_directory_absent=$true
        native_replay_cases=$nativeCases.Count;checks=$checks.ToArray();check_count=$checks.Count;passed=$checks.Count;failed=0
        lexer_implemented=$false;lexical_vectors_executed_by_lexer=0;scanner_implementation_authorized=$false;b2_aggregate_accepted=$false
    }
    [IO.File]::WriteAllText((Join-Path $candidate 'PrimaryReport.json'),($report|ConvertTo-Json -Depth 24),$utf8)
    $pkg=Package-Candidate
    Write-Host ("E2 PRIMARY CANDIDATE PASS {0}/{0}; SHA256={1}; manifest_rows={2}" -f $checks.Count,$pkg.sha256,$pkg.manifestRows)
    Write-Host ("CANDIDATE_ZIP={0}" -f $pkg.path)
} catch {
    $failure=[ordered]@{
        schema='rea61b2-e2-primary-report/1';disposition='REVISE_PRIMARY_NATIVE_E2_FAILED'
        engine_head='';compiler_head='';error=[string]$_.Exception.Message
        exception_type=$_.Exception.GetType().FullName;script_stack=[string]$_.ScriptStackTrace
        script_line=[int]$_.InvocationInfo.ScriptLineNumber;script_name=[string]$_.InvocationInfo.ScriptName
        checks=$checks.ToArray();check_count=$checks.Count;passed=@($checks|Where-Object{$_.passed}).Count;failed=1
        lexer_implemented=$false;lexical_vectors_executed_by_lexer=0;scanner_implementation_authorized=$false;b2_aggregate_accepted=$false
    }
    try {
        [IO.File]::WriteAllText((Join-Path $candidate 'PrimaryReport.json'),($failure|ConvertTo-Json -Depth 24),$utf8)
        if($suites.Count-gt 0){[IO.File]::WriteAllText((Join-Path $candidate 'suite-results.json'),($suites.ToArray()|ConvertTo-Json -Depth 16),$utf8)}
        if($nativeCases.Count-gt 0){[IO.File]::WriteAllText((Join-Path $candidate 'native-replay.json'),($nativeCases.ToArray()|ConvertTo-Json -Depth 16),$utf8)}
        $pkg=Package-Candidate;Write-Host ("E2 failure package SHA256={0}" -f $pkg.sha256)
    } catch { Write-Warning ("Could not package failure evidence: "+$_.Exception.Message) }
    Write-Error ("E2 primary execution failed: "+$_.Exception.Message)
    exit 1
} finally {
    foreach($p in $allocations){try{[Runtime.InteropServices.Marshal]::FreeHGlobal($p)}catch{}}
    if($module-ne [IntPtr]::Zero -and $null-ne $interop){
        try{$a=[object[]]::new(1);$a[0]=[IntPtr]$module;$null=$interop.GetMethod('FreeLibrary').Invoke([object]$null,$a)}catch{}
    }
}