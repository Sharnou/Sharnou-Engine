[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$PackageRoot,[Parameter(Mandatory=$true)][string]$ReviewOutput,[Parameter(Mandatory=$true)][string]$ExpectedEngineHead)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$PackageRoot=[IO.Path]::GetFullPath($PackageRoot);$ReviewOutput=[IO.Path]::GetFullPath($ReviewOutput)
if($ExpectedEngineHead -notmatch '^[0-9a-f]{40}$'){throw 'EXPECTED_HEAD_INVALID'}
$manifestPath=Join-Path $PackageRoot 'evidence-manifest.json'
if(-not(Test-Path -LiteralPath $manifestPath -PathType Leaf)){throw 'PRIMARY_MANIFEST_MISSING'}
$manifest=Get-Content -LiteralPath $manifestPath -Raw|ConvertFrom-Json
if($manifest.schema -cne 'sharnou-stage0-builtin-evidence-manifest/1' -or $manifest.engine_head -cne $ExpectedEngineHead){throw 'PRIMARY_MANIFEST_IDENTITY_MISMATCH'}
$prefix=$PackageRoot.TrimEnd([char[]]@([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar))+[IO.Path]::DirectorySeparatorChar
$seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach($row in $manifest.files){
    $rel=[string]$row.path
    if([IO.Path]::IsPathRooted($rel) -or $rel.Contains('\') -or $rel.StartsWith('/') -or $rel.Split('/').Contains('..')){throw "UNSAFE_MANIFEST_PATH:$rel"}
    if(-not $seen.Add($rel)){throw "DUPLICATE_PATH:$rel"}
    $full=[IO.Path]::GetFullPath((Join-Path $PackageRoot $rel.Replace('/',[IO.Path]::DirectorySeparatorChar)))
    if(-not $full.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase) -or -not(Test-Path -LiteralPath $full -PathType Leaf)){throw "PACKAGE_PATH_MISSING_OR_ESCAPE:$rel"}
    $item=Get-Item -LiteralPath $full
    if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw "PACKAGE_REPARSE_POINT:$rel"}
    $hash=(Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant()
    if([Int64]$item.Length -ne [Int64]$row.bytes -or $hash -cne [string]$row.sha256){throw "PACKAGE_HASH_MISMATCH:$rel"}
}
$actual=@(Get-ChildItem -LiteralPath $PackageRoot -File -Recurse|Where-Object{$_.FullName -ne $manifestPath}|ForEach-Object{$_.FullName.Substring($prefix.Length).Replace('\','/')}|Sort-Object)
$expected=@($seen|Sort-Object)
if(($actual -join [Environment]::NewLine) -cne ($expected -join [Environment]::NewLine)){throw 'PACKAGE_CLOSURE_MISMATCH'}

function U16([byte[]]$b,[int]$o){if($o -lt 0 -or $o+2 -gt $b.Length){throw 'PE_U16_BOUNDS'};[BitConverter]::ToUInt16($b,$o)}
function U32([byte[]]$b,[int]$o){if($o -lt 0 -or $o+4 -gt $b.Length){throw 'PE_U32_BOUNDS'};[BitConverter]::ToUInt32($b,$o)}
function U64([byte[]]$b,[int]$o){if($o -lt 0 -or $o+8 -gt $b.Length){throw 'PE_U64_BOUNDS'};[BitConverter]::ToUInt64($b,$o)}
function Z([byte[]]$b,[int]$o){if($o -lt 0 -or $o -ge $b.Length){throw 'PE_STR_BOUNDS'};$e=$o;while($e -lt $b.Length -and $b[$e] -ne 0){$e++};if($e -eq $b.Length){throw 'PE_STR_UNTERMINATED'};[Text.Encoding]::ASCII.GetString($b,$o,$e-$o)}
function Raw([UInt32]$r,[UInt32]$n,[object[]]$s,[int]$length){foreach($x in $s){$d=[Int64]$r-[Int64]$x.rva;if($d -ge 0 -and $d+[Int64]$n -le [Int64]$x.raw){$o=[Int64]$x.ptr+$d;if($o -lt 0 -or $o+[Int64]$n -gt $length){throw 'PE_RVA_FILE_BOUNDS'};return [int]$o}};throw ('PE_RVA_UNMAPPED:{0:X8}' -f $r)}
function Inspect-Dll([string]$Path){
    [byte[]]$b=[IO.File]::ReadAllBytes($Path)
    if($b.Length -lt 512 -or $b[0] -ne 0x4D -or $b[1] -ne 0x5A){throw 'DLL_MZ_INVALID'}
    $pe=[int](U32 $b 0x3C);if(($pe+24) -gt $b.Length -or $b[$pe] -ne 0x50 -or $b[$pe+1] -ne 0x45){throw 'DLL_PE_SIGNATURE_INVALID'}
    $machine=U16 $b ($pe+4);$count=U16 $b ($pe+6);$characteristics=U16 $b ($pe+22);$optSize=U16 $b ($pe+20);$opt=$pe+24;$magic=U16 $b $opt
    if($machine -ne 0x8664 -or $magic -ne 0x20B -or (($characteristics -band 0x2000) -eq 0)){throw 'NOT_AMD64_PE32_PLUS_DLL'}
    $sections=[Collections.Generic.List[object]]::new()
    for($i=0;$i -lt $count;$i++){$h=$opt+$optSize+40*$i;if($h+40 -gt $b.Length){throw 'SECTION_TABLE_BOUNDS'};$sections.Add([pscustomobject]@{name=([Text.Encoding]::ASCII.GetString($b,$h,8).Trim([char[]]@(0)));rva=(U32 $b ($h+12));raw=(U32 $b ($h+16));ptr=(U32 $b ($h+20))})}
    $s=$sections.ToArray()
    $exportRva=U32 $b ($opt+112);$exportSize=U32 $b ($opt+116)
    if($exportRva -eq 0 -or $exportSize -lt 40){throw 'EXPORT_DIRECTORY_MISSING'}
    $e=Raw $exportRva 40 $s $b.Length
    $functionCount=U32 $b ($e+20);$nameCount=U32 $b ($e+24)
    $func=Raw (U32 $b ($e+28)) ([UInt32]($functionCount*4)) $s $b.Length
    $names=Raw (U32 $b ($e+32)) ([UInt32]($nameCount*4)) $s $b.Length
    $ords=Raw (U32 $b ($e+36)) ([UInt32]($nameCount*2)) $s $b.Length
    $exports=[Collections.Generic.List[string]]::new()
    for($i=0;$i -lt $nameCount;$i++){
        $name=Z $b (Raw (U32 $b ($names+4*$i)) 1 $s $b.Length)
        $ordinal=U16 $b ($ords+2*$i);if($ordinal -ge $functionCount){throw 'EXPORT_ORDINAL_INDEX_INVALID'}
        if((U32 $b ($func+4*$ordinal)) -eq 0){throw "EXPORT_RVA_ZERO:$name"}
        $exports.Add($name)
    }
    $importRva=U32 $b ($opt+120);$importSize=U32 $b ($opt+124)
    $dlls=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $imports=[Collections.Generic.List[string]]::new()
    $descriptors=0
    if($importRva -ne 0 -and $importSize -ge 20){
        $terminated=$false
        for($d=0;$d -lt [Math]::Min(128,[int]($importSize/20));$d++){
            $at=Raw ([UInt32]($importRva+20*$d)) 20 $s $b.Length
            $oft=U32 $b $at;$nr=U32 $b ($at+12);$ft=U32 $b ($at+16)
            if(($oft -bor $nr -bor $ft) -eq 0){$terminated=$true;break}
            $descriptors++;$dll=Z $b (Raw $nr 1 $s $b.Length);$null=$dlls.Add($dll);if($oft -eq 0){$oft=$ft}
            $thunkEnd=$false
            for($t=0;$t -lt 4096;$t++){
                $v=U64 $b (Raw ([UInt32]($oft+8*$t)) 8 $s $b.Length)
                if($v -eq 0){$thunkEnd=$true;break}
                $vb=[BitConverter]::GetBytes($v)
                if(($vb[7] -band 0x80) -ne 0){$imports.Add($dll+'!ORDINAL_'+([UInt16]($v -band 0xFFFF)))}
                else{$mask=([UInt64]::MaxValue-[UInt64]0x7FFFFFFFFFFFFFFF);$hn=Raw ([UInt32]($v -band $mask)) 3 $s $b.Length;$imports.Add($dll+'!'+(Z $b ($hn+2)))}
            }
            if(-not $thunkEnd){throw 'IMPORT_THUNK_UNTERMINATED'}
        }
        if(-not $terminated -or $descriptors -eq 0){throw 'IMPORT_DESCRIPTOR_UNTERMINATED'}
    }
    [pscustomobject]@{
        bytes=$b.Length;sha256=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
        machine=('0x{0:X4}' -f $machine);optional_magic=('0x{0:X4}' -f $magic)
        sections=@($sections.ToArray());exports=@($exports.ToArray()|Sort-Object)
        import_dlls=@($dlls|Sort-Object);imports=@($imports.ToArray()|Sort-Object);import_count=$imports.Count
        exception_rva=(U32 $b ($opt+136));exception_size=(U32 $b ($opt+140))
        delay_import_rva=(U32 $b ($opt+216));clr_rva=(U32 $b ($opt+224))
    }
}
function Inspect-Executable([string]$Path){
    [byte[]]$b=[IO.File]::ReadAllBytes($Path)
    if($b.Length -lt 512 -or $b[0] -ne 0x4D -or $b[1] -ne 0x5A){throw 'EXE_MZ_INVALID'}
    $pe=[int](U32 $b 0x3C)
    if(($pe+24) -gt $b.Length -or $b[$pe] -ne 0x50 -or $b[$pe+1] -ne 0x45){throw 'EXE_PE_SIGNATURE_INVALID'}
    $machine=U16 $b ($pe+4);$count=U16 $b ($pe+6);$optSize=U16 $b ($pe+20);$opt=$pe+24;$magic=U16 $b $opt
    if($machine -ne 0x8664 -or $magic -ne 0x20B){throw 'EXE_NOT_AMD64_PE32_PLUS'}
    $sections=[Collections.Generic.List[object]]::new()
    for($i=0;$i -lt $count;$i++){
        $h=$opt+$optSize+40*$i
        if($h+40 -gt $b.Length){throw 'EXE_SECTION_BOUNDS'}
        $sections.Add([pscustomobject]@{name=([Text.Encoding]::ASCII.GetString($b,$h,8).Trim([char[]]@(0)));rva=(U32 $b ($h+12));raw=(U32 $b ($h+16));ptr=(U32 $b ($h+20))})
    }
    $s=$sections.ToArray()
    $importRva=U32 $b ($opt+120);$importSize=U32 $b ($opt+124)
    if($importRva -eq 0 -or $importSize -lt 20){throw 'EXE_IMPORT_DIRECTORY_MISSING'}
    $dlls=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $imports=[Collections.Generic.List[string]]::new()
    $descriptors=0;$terminated=$false
    for($d=0;$d -lt [Math]::Min(128,[int]($importSize/20));$d++){
        $at=Raw ([UInt32]($importRva+20*$d)) 20 $s $b.Length
        $oft=U32 $b $at;$nameRva=U32 $b ($at+12);$ft=U32 $b ($at+16)
        if(($oft -bor $nameRva -bor $ft) -eq 0){$terminated=$true;break}
        $descriptors++;$dll=Z $b (Raw $nameRva 1 $s $b.Length);$null=$dlls.Add($dll);if($oft -eq 0){$oft=$ft}
        $thunkEnd=$false
        for($t=0;$t -lt 4096;$t++){
            $value=U64 $b (Raw ([UInt32]($oft+8*$t)) 8 $s $b.Length)
            if($value -eq 0){$thunkEnd=$true;break}
            $vb=[BitConverter]::GetBytes($value)
            if(($vb[7] -band 0x80) -ne 0){$imports.Add($dll+'!ORDINAL_'+([UInt16]($value -band 0xFFFF)))}
            else{$mask=([UInt64]::MaxValue-[UInt64]0x7FFFFFFFFFFFFFFF);$hint=Raw ([UInt32]($value -band $mask)) 3 $s $b.Length;$imports.Add($dll+'!'+(Z $b ($hint+2)))}
        }
        if(-not $thunkEnd){throw 'EXE_IMPORT_THUNK_UNTERMINATED'}
    }
    if(-not $terminated -or $descriptors -eq 0){throw 'EXE_IMPORT_DESCRIPTOR_UNTERMINATED'}
    [pscustomobject]@{
        bytes=$b.Length;sha256=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
        machine=('0x{0:X4}' -f $machine);optional_magic=('0x{0:X4}' -f $magic)
        sections=@($sections.ToArray());import_dlls=@($dlls|Sort-Object)
        imports=@($imports|Sort-Object);import_count=$imports.Count
        exception_rva=(U32 $b ($opt+136));exception_size=(U32 $b ($opt+140))
        delay_import_rva=(U32 $b ($opt+216));clr_rva=(U32 $b ($opt+224))
    }
}

$dll=Join-Path $PackageRoot 'Stage0BuiltinProbe.dll'
$pe=Inspect-Dll $dll
$exe=Join-Path $PackageRoot 'Stage0ExeBuiltinProbe.exe'
$exePe=Inspect-Executable $exe
foreach($required in @('KERNEL32.dll','USER32.dll')){if($exePe.import_dlls -notcontains $required){throw "B3_EXE_REQUIRED_DLL_MISSING:$required"}}
foreach($required in @('KERNEL32.dll!WriteFile','USER32.dll!PeekMessageA','USER32.dll!TranslateMessage','USER32.dll!DispatchMessageA')){if($exePe.imports -notcontains $required){throw "B3_EXE_REQUIRED_IMPORT_MISSING:$required"}}
foreach($forbidden in @('KERNEL32.dll!LoadLibraryA','KERNEL32.dll!LoadLibraryW','KERNEL32.dll!GetProcAddress','D3DCOMPILER_47.dll!D3DCompile','WINHTTP.dll!WinHttpOpen','WININET.dll!InternetOpenA')){if($exePe.imports -contains $forbidden){throw "B3_EXE_FORBIDDEN_IMPORT:$forbidden"}}
if($exePe.delay_import_rva -ne 0 -or $exePe.clr_rva -ne 0){throw 'B3_EXE_DELAY_OR_CLR_DIRECTORY'}

$exeStdout=Join-Path $env:RUNNER_TEMP 'b3-exe-independent.stdout.txt'
$exeStderr=Join-Path $env:RUNNER_TEMP 'b3-exe-independent.stderr.txt'
$exeStart=[Diagnostics.ProcessStartInfo]::new()
$exeStart.FileName=$exe;$exeStart.WorkingDirectory=$PackageRoot;$exeStart.UseShellExecute=$false;$exeStart.CreateNoWindow=$true
$exeStart.RedirectStandardOutput=$true;$exeStart.RedirectStandardError=$true
$exeProcess=[Diagnostics.Process]::new();$exeProcess.StartInfo=$exeStart
if(-not $exeProcess.Start()){throw 'B3_EXE_REPLAY_START_FAILED'}
$exeOutTask=$exeProcess.StandardOutput.ReadToEndAsync();$exeErrTask=$exeProcess.StandardError.ReadToEndAsync()
if(-not $exeProcess.WaitForExit(30000)){try{$exeProcess.Kill()}catch{};throw 'B3_EXE_REPLAY_TIMEOUT'}
$exeProcess.WaitForExit()
$exeOutput=$exeOutTask.GetAwaiter().GetResult();$exeError=$exeErrTask.GetAwaiter().GetResult()
[IO.File]::WriteAllText($exeStdout,$exeOutput,[Text.UTF8Encoding]::new($false))
[IO.File]::WriteAllText($exeStderr,$exeError,[Text.UTF8Encoding]::new($false))
if($exeProcess.ExitCode -ne 0){throw "B3_EXE_REPLAY_EXIT:$($exeProcess.ExitCode):$exeError"}
if(-not $exeOutput.Contains('B3_LOG_MARKER')){throw "B3_EXE_LOG_OUTPUT_MISSING:$exeOutput"}
if(-not [Regex]::IsMatch($exeOutput,'(?m)^log_result\r?\n1\r?\n')){throw "B3_EXE_LOG_RETURN_MISMATCH:$exeOutput"}
if(-not [Regex]::IsMatch($exeOutput,'(?m)^window_pump_result\r?\n[01]\r?\n')){throw "B3_EXE_WINDOW_PUMP_MISMATCH:$exeOutput"}

$expectedExports=@(
    'B3_StringLength','B3_StringIsNull','B3_StringEqual',
    'B3_SpanRead0','B3_SpanRead14','B3_SpanRead15','B3_SpanReadNegative','B3_SpanReadNull',
    'B3_SpanReadAt15','B3_SpanReadAtEnd','B3_SpanReadAtNegative','B3_SpanReadAtNull',
    'B3_SpanWriteValid','B3_SpanWriteNegativeIndex','B3_SpanWriteEnd','B3_SpanWriteOverflowValue','B3_SpanWriteNegativeValue','B3_SpanWriteNull',
    'B3_MemoryFillAndRead','B3_MemoryFillNegativeLength','B3_MemoryFillLengthOverflow','B3_MemoryFillMaxCapacity','B3_MemoryFillValueOverflow','B3_MemoryReadNegative','B3_MemoryReadEnd'
)
if(($pe.exports -join [Environment]::NewLine) -cne (@($expectedExports|Sort-Object) -join [Environment]::NewLine)){throw 'B3_EXPORT_SET_MISMATCH'}
if($pe.import_count -ne 0 -or $pe.import_dlls.Count -ne 0){throw 'B3_EXPORTED_DLL_MUST_BE_IMPORT_FREE'}
foreach($forbidden in @('KERNEL32.dll!LoadLibraryA','KERNEL32.dll!LoadLibraryW','KERNEL32.dll!GetProcAddress')){if($pe.imports -contains $forbidden){throw "B3_DYNAMIC_LOADER_IMPORT_PRESENT:$forbidden"}}
if($pe.delay_import_rva -ne 0 -or $pe.clr_rva -ne 0){throw 'B3_DELAY_OR_CLR_DIRECTORY_PRESENT'}

$script:Passed=0;$script:Failed=0
$script:Allocations=[Collections.Generic.List[IntPtr]]::new()
$script:Exports=@{}
$script:ModuleHandle=[IntPtr]::Zero
function Record([string]$Name,[bool]$Success,[string]$Detail=''){if($Success){$script:Passed++;Write-Host ('PASS: '+$Name)}else{$script:Failed++;Write-Host ('FAIL: '+$Name+' — '+$Detail)}}
function Check([string]$Name,[int]$Actual,[int]$Expected){Record $Name ($Actual -eq $Expected) ("actual={0}; expected={1}" -f $Actual,$Expected)}
function Buffer([string]$Text){[byte[]]$bytes=[Text.Encoding]::ASCII.GetBytes($Text);$p=[Runtime.InteropServices.Marshal]::AllocHGlobal([Math]::Max(1,$bytes.Length));if($p -eq [IntPtr]::Zero){throw 'REVIEW_ALLOC_FAILED'};$script:Allocations.Add($p);if($bytes.Length -gt 0){[Runtime.InteropServices.Marshal]::Copy($bytes,0,$p,$bytes.Length)};[pscustomobject]@{Pointer=$p;Length=[UInt32]$bytes.Length}}
function NullBuffer(){[pscustomobject]@{Pointer=[IntPtr]::Zero;Length=[UInt32]0}}
function PairDelegate([Reflection.Emit.ModuleBuilder]$M){
    $tb=$M.DefineType('B3IndependentStringPair',[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Class -bor [Reflection.TypeAttributes]::Sealed,[MulticastDelegate])
    $ctor=$tb.DefineConstructor([Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::RTSpecialName,[Reflection.CallingConventions]::Standard,[Type[]]@([object],[IntPtr]))
    $ctor.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
    $invoke=$tb.DefineMethod('Invoke',[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::Virtual,[int],[Type[]]@([IntPtr],[UInt32],[IntPtr],[UInt32]))
    $invoke.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
    $uc=[Runtime.InteropServices.UnmanagedFunctionPointerAttribute].GetConstructor([Type[]]@([Runtime.InteropServices.CallingConvention]))
    $tb.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($uc,[object[]]@([Runtime.InteropServices.CallingConvention]::Winapi)))
    $tb.CreateType()
}
function CallB3([string]$Name,$First,$Second){[int]$script:Exports[$Name].Invoke($First.Pointer,$First.Length,$Second.Pointer,$Second.Length)}

$module=[IntPtr]::Zero
try{
    $an=[Reflection.AssemblyName]::new('B3IndependentDelegateTypes')
    $assembly=[Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly($an,[Reflection.Emit.AssemblyBuilderAccess]::Run)
    $mb=$assembly.DefineDynamicModule('B3Independent')
    $delegateType=PairDelegate $mb
    $module=[Runtime.InteropServices.NativeLibrary]::Load($dll)
    $script:ModuleHandle=$module
    foreach($name in $expectedExports){
        $ptr=[Runtime.InteropServices.NativeLibrary]::GetExport($module,$name)
        $script:Exports[$name]=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($ptr,$delegateType)
    }
    $alpha=Buffer 'Alpha';$alpha2=Buffer 'Alpha';$different=Buffer 'AlphB';$empty=Buffer ''; $unused=Buffer ''
    $nullBuf=NullBuffer;$span=Buffer 'ABCDEFGHIJKLMNOP';$writable=Buffer '................'
    Check 'Independent StringLength nonempty' (CallB3 'B3_StringLength' $alpha $unused) 5
    Check 'Independent StringLength empty' (CallB3 'B3_StringLength' $empty $unused) 0
    Check 'Independent StringIsNull null' (CallB3 'B3_StringIsNull' $nullBuf $unused) 1
    Check 'Independent StringIsNull empty non-null' (CallB3 'B3_StringIsNull' $empty $unused) 0
    Check 'Independent StringEqual true' (CallB3 'B3_StringEqual' $alpha $alpha2) 1
    Check 'Independent StringEqual false' (CallB3 'B3_StringEqual' $alpha $different) 0
    Check 'Independent StringEqual empty' (CallB3 'B3_StringEqual' $nullBuf $empty) 1
    Check 'Independent SpanReadByte offset 0' (CallB3 'B3_SpanRead0' $span $unused) 65
    Check 'Independent SpanReadByte offset 14' (CallB3 'B3_SpanRead14' $span $unused) 79
    Check 'Independent SpanReadByte ceiling 15' (CallB3 'B3_SpanRead15' $span $unused) -1
    Check 'Independent SpanReadByte negative' (CallB3 'B3_SpanReadNegative' $span $unused) -1
    Check 'Independent SpanReadByte null' (CallB3 'B3_SpanReadNull' $nullBuf $unused) -1
    Check 'Independent SpanReadByteAt offset 15' (CallB3 'B3_SpanReadAt15' $span $unused) 80
    Check 'Independent SpanReadByteAt end' (CallB3 'B3_SpanReadAtEnd' $span $unused) -1
    Check 'Independent SpanReadByteAt negative' (CallB3 'B3_SpanReadAtNegative' $span $unused) -1
    Check 'Independent SpanReadByteAt null' (CallB3 'B3_SpanReadAtNull' $nullBuf $unused) -1
    Check 'Independent SpanWriteByte success' (CallB3 'B3_SpanWriteValid' $writable $unused) 1
    Check 'Independent SpanWriteByte mutation' ([Runtime.InteropServices.Marshal]::ReadByte($writable.Pointer,2)) 222
    Check 'Independent SpanWriteByte negative index' (CallB3 'B3_SpanWriteNegativeIndex' $writable $unused) -1
    Check 'Independent SpanWriteByte end index' (CallB3 'B3_SpanWriteEnd' $writable $unused) -1
    Check 'Independent SpanWriteByte value >255' (CallB3 'B3_SpanWriteOverflowValue' $writable $unused) -1
    Check 'Independent SpanWriteByte negative value' (CallB3 'B3_SpanWriteNegativeValue' $writable $unused) -1
    Check 'Independent SpanWriteByte null' (CallB3 'B3_SpanWriteNull' $nullBuf $unused) -1
    Check 'Independent MemoryFill + read' (CallB3 'B3_MemoryFillAndRead' $unused $unused) 170
    Check 'Independent MemoryFill negative length' (CallB3 'B3_MemoryFillNegativeLength' $unused $unused) -1
    Check 'Independent MemoryFill over 4096' (CallB3 'B3_MemoryFillLengthOverflow' $unused $unused) -1
    Check 'Independent MemoryFill max capacity' (CallB3 'B3_MemoryFillMaxCapacity' $unused $unused) 4351
    Check 'Independent MemoryFill value overflow' (CallB3 'B3_MemoryFillValueOverflow' $unused $unused) -1
    Check 'Independent MemoryByteAt negative' (CallB3 'B3_MemoryReadNegative' $unused $unused) -1
    Check 'Independent MemoryByteAt index 4096' (CallB3 'B3_MemoryReadEnd' $unused $unused) -1
    $primary=Get-Content -LiteralPath (Join-Path $PackageRoot 'PrimaryReport.json') -Raw|ConvertFrom-Json
    if($primary.engine_head -cne $ExpectedEngineHead -or $primary.compiler_head -cne $manifest.compiler_head){throw 'PRIMARY_HEAD_MISMATCH'}
    if($primary.dll.sha256 -cne $pe.sha256 -or [Int64]$primary.dll.bytes -ne [Int64]$pe.bytes){throw 'PRIMARY_DLL_IDENTITY_MISMATCH'}
    if($primary.executable.sha256 -cne $exePe.sha256 -or [Int64]$primary.executable.bytes -ne [Int64]$exePe.bytes){throw 'B3_EXE_IDENTITY_MISMATCH'}
    if($script:Failed -ne 0){throw "B3_INDEPENDENT_FAILURES:$($script:Failed)"}
    $report=[ordered]@{
        schema='sharnou-stage0-builtin-conformance-independent/1'
        disposition='PASS_B3_BUILTIN_INDEPENDENT'
        engine_head=$ExpectedEngineHead
        compiler_head=$manifest.compiler_head
        primary_manifest_sha256=(Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
        primary_report_sha256=(Get-FileHash -LiteralPath (Join-Path $PackageRoot 'PrimaryReport.json') -Algorithm SHA256).Hash.ToLowerInvariant()
        dll=$pe
        executable=$exePe
        executable_exit_code=$exeProcess.ExitCode
        executable_log_observed=$exeOutput.Contains('B3_LOG_MARKER')
        executable_window_pump_result=([Regex]::Match($exeOutput,'(?m)^window_pump_result\r?\n([01])\r?\n').Groups[1].Value)
        package_files_verified=$manifest.files.Count
        downloaded_dll_reexecuted=$true
        downloaded_executable_reexecuted=$true
        passed=$script:Passed
        failed=$script:Failed
        test_count=($script:Passed+$script:Failed)
        executable_builtin_checks=2
    }
    $parent=Split-Path -Parent $ReviewOutput;New-Item -ItemType Directory -Path $parent -Force|Out-Null
    [IO.File]::WriteAllText($ReviewOutput,($report|ConvertTo-Json -Depth 28),[Text.UTF8Encoding]::new($false))
    $sha=(Get-FileHash -LiteralPath $ReviewOutput -Algorithm SHA256).Hash.ToLowerInvariant()
    $bytes=(Get-Item -LiteralPath $ReviewOutput).Length
    [IO.File]::WriteAllText((Join-Path $parent 'evidence-manifest.tsv'),$sha+[string][char]9+$bytes+[string][char]9+'IndependentReport.json',[Text.UTF8Encoding]::new($false))
}finally{
    if($module -ne [IntPtr]::Zero){[Runtime.InteropServices.NativeLibrary]::Free($module)}
    foreach($ptr in $script:Allocations){if($ptr -ne [IntPtr]::Zero){[Runtime.InteropServices.Marshal]::FreeHGlobal($ptr)}}
}
Write-Host ('PASS: independent B3 intrinsic corpus '+$script:Passed+'/'+($script:Passed+$script:Failed))
