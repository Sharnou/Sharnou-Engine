[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$PackageRoot,
    [Parameter(Mandatory=$true)][string]$ReviewOutput,
    [Parameter(Mandatory=$true)][string]$ExpectedEngineHead
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$PackageRoot=[IO.Path]::GetFullPath($PackageRoot)
$ReviewOutput=[IO.Path]::GetFullPath($ReviewOutput)
if($ExpectedEngineHead -notmatch '^[0-9a-f]{40}$'){throw 'EXPECTED_ENGINE_HEAD_INVALID'}

$manifestPath=Join-Path $PackageRoot 'evidence-manifest.json'
if(-not(Test-Path -LiteralPath $manifestPath -PathType Leaf)){throw 'PRIMARY_MANIFEST_MISSING'}
$manifest=Get-Content -LiteralPath $manifestPath -Raw|ConvertFrom-Json
if($manifest.schema -cne 'sharnou-stage0-builtin-evidence-manifest/1' -or $manifest.engine_head -cne $ExpectedEngineHead){throw 'PRIMARY_MANIFEST_IDENTITY_MISMATCH'}
$rootPrefix=$PackageRoot.TrimEnd([char[]]@([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar))+[IO.Path]::DirectorySeparatorChar
$seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach($row in $manifest.files){
    $rel=[string]$row.path
    if([IO.Path]::IsPathRooted($rel) -or $rel.Contains('\') -or $rel.StartsWith('/') -or $rel.Split('/').Contains('..')){throw "UNSAFE_MANIFEST_PATH:$rel"}
    if(-not $seen.Add($rel)){throw "DUPLICATE_MANIFEST_PATH:$rel"}
    $full=[IO.Path]::GetFullPath((Join-Path $PackageRoot $rel.Replace('/',[IO.Path]::DirectorySeparatorChar)))
    if(-not $full.StartsWith($rootPrefix,[StringComparison]::OrdinalIgnoreCase) -or -not(Test-Path -LiteralPath $full -PathType Leaf)){throw "MISSING_OR_ESCAPING_FILE:$rel"}
    $item=Get-Item -LiteralPath $full
    if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw "REPARSE_POINT_IN_PACKAGE:$rel"}
    $sha=(Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant()
    if([Int64]$item.Length -ne [Int64]$row.bytes -or $sha -cne [string]$row.sha256){throw "MANIFEST_FILE_MISMATCH:$rel"}
}
$actual=@(Get-ChildItem -LiteralPath $PackageRoot -File -Recurse|Where-Object{$_.FullName -ne $manifestPath}|ForEach-Object{$_.FullName.Substring($rootPrefix.Length).Replace('\','/')}|Sort-Object)
$expected=@($seen|Sort-Object)
if(($actual -join [Environment]::NewLine) -cne ($expected -join [Environment]::NewLine)){throw 'PRIMARY_PACKAGE_CLOSURE_MISMATCH'}

function U16([byte[]]$b,[int]$o){if($o -lt 0 -or $o+2 -gt $b.Length){throw 'PE_U16_BOUNDS'};[BitConverter]::ToUInt16($b,$o)}
function U32([byte[]]$b,[int]$o){if($o -lt 0 -or $o+4 -gt $b.Length){throw 'PE_U32_BOUNDS'};[BitConverter]::ToUInt32($b,$o)}
function U64([byte[]]$b,[int]$o){if($o -lt 0 -or $o+8 -gt $b.Length){throw 'PE_U64_BOUNDS'};[BitConverter]::ToUInt64($b,$o)}
function ZString([byte[]]$b,[int]$o){if($o -lt 0 -or $o -ge $b.Length){throw 'PE_STRING_BOUNDS'};$e=$o;while($e -lt $b.Length -and $b[$e] -ne 0){$e++};if($e -eq $b.Length){throw 'PE_STRING_UNTERMINATED'};[Text.Encoding]::ASCII.GetString($b,$o,$e-$o)}
function RawOffset([UInt32]$r,[UInt32]$n,[object[]]$s,[int]$length){
    foreach($x in $s){$d=[Int64]$r-[Int64]$x.rva;if($d -ge 0 -and $d+[Int64]$n -le [Int64]$x.raw){$o=[Int64]$x.ptr+$d;if($o -lt 0 -or $o+[Int64]$n -gt $length){throw 'PE_RVA_FILE_BOUNDS'};return [int]$o}}
    throw ('PE_RVA_UNMAPPED:{0:X8}' -f $r)
}
function Inspect-B3PE([string]$Path){
    [byte[]]$b=[IO.File]::ReadAllBytes($Path)
    if($b.Length -lt 512 -or $b[0] -ne 0x4D -or $b[1] -ne 0x5A){throw 'DLL_MZ_INVALID'}
    $pe=[int](U32 $b 0x3C)
    if(($pe+24) -gt $b.Length -or $b[$pe] -ne 0x50 -or $b[$pe+1] -ne 0x45){throw 'DLL_PE_SIGNATURE_INVALID'}
    $machine=U16 $b ($pe+4);$count=U16 $b ($pe+6);$chars=U16 $b ($pe+22);$optSize=U16 $b ($pe+20);$opt=$pe+24;$magic=U16 $b $opt
    if($machine -ne 0x8664 -or $magic -ne 0x20B -or (($chars -band 0x2000) -eq 0)){throw 'NOT_AMD64_PE32_PLUS_DLL'}
    $sections=[Collections.Generic.List[object]]::new()
    for($i=0;$i -lt $count;$i++){$h=$opt+$optSize+40*$i;if($h+40 -gt $b.Length){throw 'SECTION_BOUNDS'};$sections.Add([pscustomobject]@{name=([Text.Encoding]::ASCII.GetString($b,$h,8).Trim([char[]]@(0)));rva=(U32 $b ($h+12));raw=(U32 $b ($h+16));ptr=(U32 $b ($h+20))})}
    $s=$sections.ToArray()
    $exportRva=U32 $b ($opt+112);$exportSize=U32 $b ($opt+116)
    if($exportRva -eq 0 -or $exportSize -lt 40){throw 'EXPORT_DIRECTORY_MISSING'}
    $eo=RawOffset $exportRva 40 $s $b.Length
    $base=U32 $b ($eo+16);$functionCount=U32 $b ($eo+20);$nameCount=U32 $b ($eo+24)
    $functionTable=RawOffset (U32 $b ($eo+28)) ([UInt32]($functionCount*4)) $s $b.Length
    $nameTable=RawOffset (U32 $b ($eo+32)) ([UInt32]($nameCount*4)) $s $b.Length
    $ordinalTable=RawOffset (U32 $b ($eo+36)) ([UInt32]($nameCount*2)) $s $b.Length
    $exports=[Collections.Generic.List[object]]::new()
    for($i=0;$i -lt $nameCount;$i++){
        $n=ZString $b (RawOffset (U32 $b ($nameTable+4*$i)) 1 $s $b.Length)
        $ordinal=U16 $b ($ordinalTable+2*$i)
        if($ordinal -ge $functionCount){throw 'EXPORT_ORDINAL_INDEX_OUT_OF_RANGE'}
        $fnRva=U32 $b ($functionTable+4*$ordinal)
        if($fnRva -eq 0){throw "EXPORT_FUNCTION_RVA_ZERO:$n"}
        $exports.Add($n)
    }
    $importRva=U32 $b ($opt+120);$importSize=U32 $b ($opt+124)
    $dlls=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    $imports=[Collections.Generic.List[string]]::new()
    $descriptors=0
    if($importRva -ne 0 -and $importSize -ge 20){
        $term=$false
        for($d=0;$d -lt [Math]::Min(128,[int]($importSize/20));$d++){
            $at=RawOffset ([UInt32]($importRva+20*$d)) 20 $s $b.Length
            $oft=U32 $b $at;$nameRva=U32 $b ($at+12);$ft=U32 $b ($at+16)
            if(($oft -bor $nameRva -bor $ft) -eq 0){$term=$true;break}
            $descriptors++;$dll=ZString $b (RawOffset $nameRva 1 $s $b.Length);$null=$dlls.Add($dll)
            if($oft -eq 0){$oft=$ft}
            $thunkTerm=$false
            for($t=0;$t -lt 4096;$t++){
                $v=U64 $b (RawOffset ([UInt32]($oft+8*$t)) 8 $s $b.Length)
                if($v -eq 0){$thunkTerm=$true;break}
                $vb=[BitConverter]::GetBytes($v)
                if(($vb[7] -band 0x80) -ne 0){$imports.Add($dll+'!ORDINAL_'+([UInt16]($v -band 0xFFFF)))}
                else{
                    $mask=([UInt64]::MaxValue-[UInt64]0x7FFFFFFFFFFFFFFF)
                    $hn=RawOffset ([UInt32]($v -band $mask)) 3 $s $b.Length
                    $imports.Add($dll+'!'+(ZString $b ($hn+2)))
                }
            }
            if(-not $thunkTerm){throw 'IMPORT_THUNK_UNTERMINATED'}
        }
        if(-not $term -or $descriptors -eq 0){throw 'IMPORT_DESCRIPTOR_UNTERMINATED'}
    }
    [pscustomobject]@{
        bytes=$b.Length
        sha256=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
        machine=('0x{0:X4}' -f $machine)
        optional_magic=('0x{0:X4}' -f $magic)
        sections=@($sections.ToArray())
        exports=@($exports.ToArray()|Sort-Object)
        import_dlls=@($dlls|Sort-Object)
        imports=@($imports.ToArray()|Sort-Object)
        import_count=$imports.Count
        exception_rva=(U32 $b ($opt+136))
        exception_size=(U32 $b ($opt+140))
        delay_import_rva=(U32 $b ($opt+216))
        clr_rva=(U32 $b ($opt+224))
    }
}
$dll=Join-Path $PackageRoot 'Stage0BuiltinProbe.dll'
$pe=Inspect-B3PE $dll
$expectedExports=@('B3_StringLength','B3_StringIsNull','B3_StringEqual','B3_Log','B3_SpanRead','B3_SpanReadAt','B3_SpanWrite','B3_MemoryFillAndRead','B3_MemoryFillInvalid','B3_MemoryRead','B3_WindowPumpOnce')
if(($pe.exports -join [Environment]::NewLine) -cne (@($expectedExports|Sort-Object) -join [Environment]::NewLine)){throw ('EXPORT_SET_MISMATCH:{0}' -f ($pe.exports -join ','))}
foreach($required in @('KERNEL32.dll','USER32.dll')){if($pe.import_dlls -notcontains $required){throw "REQUIRED_IMPORT_DLL_MISSING:$required"}}
foreach($forbidden in @('KERNEL32.dll!LoadLibraryA','KERNEL32.dll!LoadLibraryW','KERNEL32.dll!GetProcAddress')){if($pe.imports -contains $forbidden){throw "DYNAMIC_LOADER_IMPORT_PRESENT:$forbidden"}}
if($pe.delay_import_rva -ne 0 -or $pe.clr_rva -ne 0){throw 'DELAY_OR_CLR_DIRECTORY_PRESENT'}

$script:Passed=0;$script:Failed=0
$script:Allocations=[Collections.Generic.List[IntPtr]]::new()
$script:Exports=@{};$script:ModuleHandle=[IntPtr]::Zero;$script:EmitModule=$null
function Record([string]$Name,[bool]$Success,[string]$Detail=''){
    if($Success){$script:Passed++;Write-Host ("PASS: "+$Name)}
    else{$script:Failed++;Write-Host ("FAIL: "+$Name+" — "+$Detail)}
}
function Check([string]$Name,[int]$Actual,[int]$Expected){Record $Name ($Actual -eq $Expected) ("actual={0}; expected={1}" -f $Actual,$Expected)}
function Buffer([string]$Text){
    [byte[]]$bytes=[Text.Encoding]::ASCII.GetBytes($Text);$ptr=[Runtime.InteropServices.Marshal]::AllocHGlobal([Math]::Max(1,$bytes.Length))
    if($ptr -eq [IntPtr]::Zero){throw 'INDEPENDENT_ALLOC_FAILED'}
    $script:Allocations.Add($ptr);if($bytes.Length -gt 0){[Runtime.InteropServices.Marshal]::Copy($bytes,0,$ptr,$bytes.Length)}
    [pscustomobject]@{Pointer=$ptr;Length=[UInt32]$bytes.Length}
}
function DelegateType([Reflection.Emit.ModuleBuilder]$M,[string]$N,[Type]$R,[Type[]]$P){
    $tb=$M.DefineType($N,[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Class -bor [Reflection.TypeAttributes]::Sealed,[MulticastDelegate])
    $ctor=$tb.DefineConstructor([Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::RTSpecialName,[Reflection.CallingConventions]::Standard,[Type[]]@([object],[IntPtr]))
    $ctor.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
    $invoke=$tb.DefineMethod('Invoke',[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::Virtual,$R,$P)
    $invoke.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
    $aCtor=[Runtime.InteropServices.UnmanagedFunctionPointerAttribute].GetConstructor([Type[]]@([Runtime.InteropServices.CallingConvention]))
    $tb.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($aCtor,[object[]]@([Runtime.InteropServices.CallingConvention]::Winapi)))
    $tb.CreateType()
}
function Export([string]$Name,[Type]$R,[Type[]]$P){
    if(-not $script:Exports.ContainsKey($Name)){
        $address=[Runtime.InteropServices.NativeLibrary]::GetExport($script:ModuleHandle,$Name)
        $t=DelegateType $script:EmitModule ('Independent_'+$Name) $R $P
        $script:Exports[$Name]=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($address,$t)
    }
    $script:Exports[$Name]
}
$module=[IntPtr]::Zero
try{
    $an=[Reflection.AssemblyName]::new('SharnouB3Independent')
    $assembly=[Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly($an,[Reflection.Emit.AssemblyBuilderAccess]::Run)
    $script:EmitModule=$assembly.DefineDynamicModule('SharnouB3Review')
    $module=[Runtime.InteropServices.NativeLibrary]::Load($dll);$script:ModuleHandle=$module
    $s=[Type[]]@([IntPtr],[UInt32]);$eq=[Type[]]@([IntPtr],[UInt32],[IntPtr],[UInt32]);$idx=[Type[]]@([IntPtr],[UInt32],[int]);$wr=[Type[]]@([IntPtr],[UInt32],[int],[int]);$one=[Type[]]@([int]);$two=[Type[]]@([int],[int]);$three=[Type[]]@([int],[int],[int]);$none=[Type[]]@()
    $len=Export 'B3_StringLength' ([int]) $s
    $nullFn=Export 'B3_StringIsNull' ([int]) $s
    $eqFn=Export 'B3_StringEqual' ([int]) $eq
    $log=Export 'B3_Log' ([int]) $s
    $read=Export 'B3_SpanRead' ([int]) $idx
    $readAt=Export 'B3_SpanReadAt' ([int]) $idx
    $write=Export 'B3_SpanWrite' ([int]) $wr
    $memory=Export 'B3_MemoryFillAndRead' ([int]) $three
    $memoryInvalid=Export 'B3_MemoryFillInvalid' ([int]) $two
    $memoryRead=Export 'B3_MemoryRead' ([int]) $one
    $pump=Export 'B3_WindowPumpOnce' ([int]) $none
    $a=Buffer 'Alpha';$a2=Buffer 'Alpha';$b=Buffer 'AlphB';$empty=Buffer ''
    $span=Buffer 'ABCDEFGHIJKLMNOP';$writable=Buffer '................'
    Check 'StringLength' $len.Invoke($a.Pointer,$a.Length) 5
    Check 'StringIsNull null' $nullFn.Invoke([IntPtr]::Zero,[UInt32]0) 1
    Check 'StringIsNull non-null empty' $nullFn.Invoke($empty.Pointer,[UInt32]0) 0
    Check 'StringEqual equal' $eqFn.Invoke($a.Pointer,$a.Length,$a2.Pointer,$a2.Length) 1
    Check 'StringEqual not equal' $eqFn.Invoke($a.Pointer,$a.Length,$b.Pointer,$b.Length) 0
    Check 'StringEqual zero length' $eqFn.Invoke([IntPtr]::Zero,[UInt32]0,$empty.Pointer,[UInt32]0) 1
    Check 'SpanReadByte offset 0' $read.Invoke($span.Pointer,$span.Length,[int]0) 65
    Check 'SpanReadByte offset 14' $read.Invoke($span.Pointer,$span.Length,[int]14) 79
    Check 'SpanReadByte fixed window 15' $read.Invoke($span.Pointer,$span.Length,[int]15) -1
    Check 'SpanReadByte negative' $read.Invoke($span.Pointer,$span.Length,([int]-1)) -1
    Check 'SpanReadByteAt offset 15' $readAt.Invoke($span.Pointer,$span.Length,[int]15) 80
    Check 'SpanReadByteAt end' $readAt.Invoke($span.Pointer,$span.Length,[int]16) -1
    Check 'SpanReadByteAt null' $readAt.Invoke([IntPtr]::Zero,[UInt32]0,[int]0) -1
    Check 'SpanWriteByte success' $write.Invoke($writable.Pointer,$writable.Length,[int]2,[int]222) 1
    Check 'SpanWriteByte target byte changed' ([Runtime.InteropServices.Marshal]::ReadByte($writable.Pointer,2)) 222
    Check 'SpanWriteByte negative index' $write.Invoke($writable.Pointer,$writable.Length,([int]-1),[int]90) -1
    Check 'SpanWriteByte at capacity' $write.Invoke($writable.Pointer,$writable.Length,[int]16,[int]90) -1
    Check 'SpanWriteByte overflow value' $write.Invoke($writable.Pointer,$writable.Length,[int]0,[int]256) -1
    Check 'SpanWriteByte negative value' $write.Invoke($writable.Pointer,$writable.Length,[int]0,([int]-1)) -1
    Check 'SpanWriteByte null pointer' $write.Invoke([IntPtr]::Zero,[UInt32]0,[int]0,[int]90) -1
    Check 'MemoryFill and MemoryByteAt same active frame' $memory.Invoke([int]5,[int]165,[int]4) 170
    Check 'MemoryFill negative length' $memoryInvalid.Invoke(([int]-1),[int]90) -1
    Check 'MemoryFill over 4096 bytes' $memoryInvalid.Invoke([int]4097,[int]90) -1
    Check 'MemoryFill value over 255' $memoryInvalid.Invoke([int]5,[int]256) -1
    Check 'MemoryByteAt negative index' $memoryRead.Invoke(([int]-1)) -1
    Check 'MemoryByteAt index 4096' $memoryRead.Invoke([int]4096) -1
    Check 'Log success' $log.Invoke($a.Pointer,$a.Length) 1
    $pumpResult=$pump.Invoke()
    Record 'WindowPump boolean result' ($pumpResult -eq 0 -or $pumpResult -eq 1) ("actual={0}" -f $pumpResult)

    $primaryReport=Get-Content -LiteralPath (Join-Path $PackageRoot 'PrimaryReport.json') -Raw|ConvertFrom-Json
    if($primaryReport.engine_head -cne $ExpectedEngineHead -or $primaryReport.compiler_head -cne $manifest.compiler_head){throw 'PRIMARY_REPORT_IDENTITY_MISMATCH'}
    if($primaryReport.dll.sha256 -cne $pe.sha256 -or [Int64]$primaryReport.dll.bytes -ne [Int64]$pe.bytes){throw 'PRIMARY_REPORT_DLL_IDENTITY_MISMATCH'}
    if($script:Failed -ne 0){throw "B3_INDEPENDENT_REPLAY_FAILURES:$($script:Failed)"}
    $report=[ordered]@{
        schema='sharnou-stage0-builtin-conformance-independent/1'
        disposition='PASS_B3_BUILTIN_INDEPENDENT'
        engine_head=$ExpectedEngineHead
        compiler_head=$manifest.compiler_head
        primary_manifest_sha256=(Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
        dll=$pe
        primary_report_sha256=(Get-FileHash -LiteralPath (Join-Path $PackageRoot 'PrimaryReport.json') -Algorithm SHA256).Hash.ToLowerInvariant()
        package_files_verified=$manifest.files.Count
        downloaded_dll_reexecuted=$true
        passed=$script:Passed
        failed=$script:Failed
        test_count=($script:Passed+$script:Failed)
    }
    $parent=Split-Path -Parent $ReviewOutput
    New-Item -ItemType Directory -Path $parent -Force|Out-Null
    [IO.File]::WriteAllText($ReviewOutput,($report|ConvertTo-Json -Depth 28),[Text.UTF8Encoding]::new($false))
    $sha=(Get-FileHash -LiteralPath $ReviewOutput -Algorithm SHA256).Hash.ToLowerInvariant()
    $size=(Get-Item -LiteralPath $ReviewOutput).Length
    [IO.File]::WriteAllText((Join-Path $parent 'evidence-manifest.tsv'),$sha+[string][char]9+$size+[string][char]9+'IndependentReport.json',[Text.UTF8Encoding]::new($false))
}finally{
    if($module -ne [IntPtr]::Zero){[Runtime.InteropServices.NativeLibrary]::Free($module)}
    foreach($ptr in $script:Allocations){if($ptr -ne [IntPtr]::Zero){[Runtime.InteropServices.Marshal]::FreeHGlobal($ptr)}}
}
Write-Host ('PASS: independent B3 replay '+$script:Passed+'/'+($script:Passed+$script:Failed))
