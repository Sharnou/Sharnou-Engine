[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$RepositoryRoot,
    [Parameter(Mandatory=$true)][string]$CompilerRoot,
    [Parameter(Mandatory=$true)][string]$EvidenceRoot,
    [Parameter(Mandatory=$true)][string]$EngineHead
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ExpectedCompilerHead='915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
$ExpectedStage0Blob='23d0dd2a99093f25abae5cc4bf1829f7f0e6a469'
if($EngineHead -notmatch '^[0-9a-f]{40}$'){throw 'ENGINE_HEAD_INVALID'}
$RepositoryRoot=[IO.Path]::GetFullPath($RepositoryRoot)
$CompilerRoot=[IO.Path]::GetFullPath($CompilerRoot)
$EvidenceRoot=[IO.Path]::GetFullPath($EvidenceRoot)
if(Test-Path -LiteralPath $EvidenceRoot){Remove-Item -LiteralPath $EvidenceRoot -Recurse -Force}
New-Item -ItemType Directory -Path $EvidenceRoot -Force|Out-Null

$compilerHead=(& git -C $CompilerRoot rev-parse HEAD).Trim()
$stage0Blob=(& git -C $CompilerRoot rev-parse 'HEAD:Stage0/SharnouCompiler.ps1').Trim()
if($LASTEXITCODE -ne 0 -or $compilerHead -cne $ExpectedCompilerHead -or $stage0Blob -cne $ExpectedStage0Blob){
    throw ('COMPILER_PIN_MISMATCH:{0}:{1}' -f $compilerHead,$stage0Blob)
}
$stage0=Join-Path $CompilerRoot 'Stage0\SharnouCompiler.ps1'
$verifier=Join-Path $CompilerRoot 'Tools\SharnouPEVerify.ps1'
if(-not(Test-Path -LiteralPath $stage0 -PathType Leaf) -or -not(Test-Path -LiteralPath $verifier -PathType Leaf)){throw 'PINNED_COMPILER_FILES_MISSING'}

$sourceOriginal=Join-Path $RepositoryRoot 'tests\stage0-builtin\Stage0BuiltinProbe.sharnou'
if(-not(Test-Path -LiteralPath $sourceOriginal -PathType Leaf)){throw 'B3_SOURCE_MISSING'}
$sourceDir=Join-Path $EvidenceRoot 'source'
New-Item -ItemType Directory -Path $sourceDir -Force|Out-Null
$source=Join-Path $sourceDir 'Stage0BuiltinProbe.sharnou'
Copy-Item -LiteralPath $sourceOriginal -Destination $source
$sourceSha=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant()
$dll=Join-Path $EvidenceRoot 'Stage0BuiltinProbe.dll'
$compilerLog=Join-Path $EvidenceRoot 'compiler-output.txt'
try{
    & $stage0 -Source $source -Output $dll -OutputKind DynamicLibrary *> $compilerLog
}catch{
    $_|Out-String|Add-Content -LiteralPath $compilerLog
    throw "STAGE0_DLL_COMPILE_FAILED:$($_.Exception.Message)"
}
if(-not(Test-Path -LiteralPath $dll -PathType Leaf)){throw 'B3_DLL_MISSING'}
$verifyLog=Join-Path $EvidenceRoot 'pe-verifier-output.txt'
try{
    & $verifier -Path $dll -ImageKind DynamicLibrary *> $verifyLog
}catch{
    $_|Out-String|Add-Content -LiteralPath $verifyLog
    throw "SHARNOU_PE_VERIFIER_FAILED:$($_.Exception.Message)"
}

$script:Passed=0
$script:Failed=0
$script:Allocations=[Collections.Generic.List[IntPtr]]::new()
$script:Exports=@{}
$script:ModuleHandle=[IntPtr]::Zero
$script:EmitModule=$null
function Record([string]$Name,[bool]$Success,[string]$Detail=''){
    if($Success){$script:Passed++;Write-Host ("PASS: "+$Name)}
    else{$script:Failed++;Write-Host ("FAIL: "+$Name+" — "+$Detail)}
}
function Assert-Equal([string]$Name,[int]$Actual,[int]$Expected){
    Record $Name ($Actual -eq $Expected) ("actual={0}; expected={1}" -f $Actual,$Expected)
}
function New-Buffer([string]$Text){
    [byte[]]$bytes=[Text.Encoding]::ASCII.GetBytes($Text)
    $ptr=[Runtime.InteropServices.Marshal]::AllocHGlobal([Math]::Max(1,$bytes.Length))
    if($ptr -eq [IntPtr]::Zero){throw 'ALLOC_HGLOBAL_FAILED'}
    $script:Allocations.Add($ptr)
    if($bytes.Length -gt 0){[Runtime.InteropServices.Marshal]::Copy($bytes,0,$ptr,$bytes.Length)}
    return [pscustomobject]@{Pointer=$ptr;Length=[UInt32]$bytes.Length;Bytes=$bytes}
}
function New-ExportDelegateType([Reflection.Emit.ModuleBuilder]$Module,[string]$Name,[Type]$ReturnType,[Type[]]$ParameterTypes){
    $attrs=[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Class -bor [Reflection.TypeAttributes]::Sealed
    $builder=$Module.DefineType($Name,$attrs,[MulticastDelegate])
    $ctorAttrs=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::RTSpecialName
    $ctor=$builder.DefineConstructor($ctorAttrs,[Reflection.CallingConventions]::Standard,[Type[]]@([object],[IntPtr]))
    $ctor.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
    $invokeAttrs=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::Virtual
    $invoke=$builder.DefineMethod('Invoke',$invokeAttrs,$ReturnType,$ParameterTypes)
    $invoke.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
    $unmanagedCtor=[Runtime.InteropServices.UnmanagedFunctionPointerAttribute].GetConstructor([Type[]]@([Runtime.InteropServices.CallingConvention]))
    $custom=[Reflection.Emit.CustomAttributeBuilder]::new($unmanagedCtor,[object[]]@([Runtime.InteropServices.CallingConvention]::Winapi))
    $builder.SetCustomAttribute($custom)
    return $builder.CreateType()
}
function Get-B3Export([string]$Name,[Type]$ReturnType,[Type[]]$ParameterTypes){
    if(-not $script:Exports.ContainsKey($Name)){
        $address=[Runtime.InteropServices.NativeLibrary]::GetExport($script:ModuleHandle,$Name)
        $delegateType=New-ExportDelegateType -Module $script:EmitModule -Name ("B3_"+$Name) -ReturnType $ReturnType -ParameterTypes $ParameterTypes
        $script:Exports[$Name]=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($address,$delegateType)
    }
    return $script:Exports[$Name]
}

$reportPath=Join-Path $EvidenceRoot 'PrimaryReport.json'
$moduleHandle=[IntPtr]::Zero
try{
    $assemblyName=[Reflection.AssemblyName]::new('SharnouB3IntrinsicInterop')
    $assembly=[Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly($assemblyName,[Reflection.Emit.AssemblyBuilderAccess]::Run)
    $script:EmitModule=$assembly.DefineDynamicModule('SharnouB3IntrinsicInteropModule')
    $moduleHandle=[Runtime.InteropServices.NativeLibrary]::Load($dll)
    $script:ModuleHandle=$moduleHandle

    $sigString=[Type[]]@([IntPtr],[UInt32])
    $sigEqual=[Type[]]@([IntPtr],[UInt32],[IntPtr],[UInt32])
    $sigIndex=[Type[]]@([IntPtr],[UInt32],[int])
    $sigWrite=[Type[]]@([IntPtr],[UInt32],[int],[int])
    $sigTwoInt=[Type[]]@([int],[int])
    $sigThreeInt=[Type[]]@([int],[int],[int])
    $sigOneInt=[Type[]]@([int])
    $sigNone=[Type[]]@()

    $stringLength=Get-B3Export 'B3_StringLength' ([int]) $sigString
    $stringNull=Get-B3Export 'B3_StringIsNull' ([int]) $sigString
    $stringEqual=Get-B3Export 'B3_StringEqual' ([int]) $sigEqual
    $log=Get-B3Export 'B3_Log' ([int]) $sigString
    $spanRead=Get-B3Export 'B3_SpanRead' ([int]) $sigIndex
    $spanReadAt=Get-B3Export 'B3_SpanReadAt' ([int]) $sigIndex
    $spanWrite=Get-B3Export 'B3_SpanWrite' ([int]) $sigWrite
    $memoryFillAndRead=Get-B3Export 'B3_MemoryFillAndRead' ([int]) $sigThreeInt
    $memoryFillInvalid=Get-B3Export 'B3_MemoryFillInvalid' ([int]) $sigTwoInt
    $memoryRead=Get-B3Export 'B3_MemoryRead' ([int]) $sigOneInt
    $windowPump=Get-B3Export 'B3_WindowPumpOnce' ([int]) $sigNone

    $alpha=New-Buffer 'Alpha'
    $alpha2=New-Buffer 'Alpha'
    $other=New-Buffer 'AlphB'
    $empty=New-Buffer ''
    $span=New-Buffer 'ABCDEFGHIJKLMNOP'
    $writeBuffer=New-Buffer '................'

    Assert-Equal 'StringLength returns caller byte length' $stringLength.Invoke($alpha.Pointer,$alpha.Length) 5
    Assert-Equal 'StringIsNull detects null pointer' $stringNull.Invoke([IntPtr]::Zero,[UInt32]0) 1
    Assert-Equal 'StringIsNull preserves non-null empty String' $stringNull.Invoke($empty.Pointer,[UInt32]0) 0
    Assert-Equal 'StringEqual matches byte-identical strings' $stringEqual.Invoke($alpha.Pointer,$alpha.Length,$alpha2.Pointer,$alpha2.Length) 1
    Assert-Equal 'StringEqual rejects different bytes' $stringEqual.Invoke($alpha.Pointer,$alpha.Length,$other.Pointer,$other.Length) 0
    Assert-Equal 'StringEqual treats zero-length strings as equal' $stringEqual.Invoke([IntPtr]::Zero,[UInt32]0,$empty.Pointer,[UInt32]0) 1

    Assert-Equal 'SpanReadByte reads byte at offset 0' $spanRead.Invoke($span.Pointer,$span.Length,[int]0) 65
    Assert-Equal 'SpanReadByte reads byte at offset 14' $spanRead.Invoke($span.Pointer,$span.Length,[int]14) 79
    Assert-Equal 'SpanReadByte rejects offset 15 (fixed 15-byte window)' $spanRead.Invoke($span.Pointer,$span.Length,[int]15) -1
    Assert-Equal 'SpanReadByte rejects negative offset' $spanRead.Invoke($span.Pointer,$span.Length,([int]-1)) -1
    Assert-Equal 'SpanReadByteAt reads byte at offset 15' $spanReadAt.Invoke($span.Pointer,$span.Length,[int]15) 80
    Assert-Equal 'SpanReadByteAt rejects offset equal to length' $spanReadAt.Invoke($span.Pointer,$span.Length,[int]16) -1
    Assert-Equal 'SpanReadByteAt rejects null pointer' $spanReadAt.Invoke([IntPtr]::Zero,[UInt32]0,[int]0) -1

    Assert-Equal 'SpanWriteByte returns success for writable buffer' $spanWrite.Invoke($writeBuffer.Pointer,$writeBuffer.Length,[int]2,[int]222) 1
    Assert-Equal 'SpanWriteByte mutates exactly the requested byte' ([Runtime.InteropServices.Marshal]::ReadByte($writeBuffer.Pointer,2)) 222
    Assert-Equal 'SpanWriteByte rejects negative offset' $spanWrite.Invoke($writeBuffer.Pointer,$writeBuffer.Length,([int]-1),[int]90) -1
    Assert-Equal 'SpanWriteByte rejects offset equal to capacity' $spanWrite.Invoke($writeBuffer.Pointer,$writeBuffer.Length,[int]16,[int]90) -1
    Assert-Equal 'SpanWriteByte rejects value greater than 255' $spanWrite.Invoke($writeBuffer.Pointer,$writeBuffer.Length,[int]0,[int]256) -1
    Assert-Equal 'SpanWriteByte rejects negative value' $spanWrite.Invoke($writeBuffer.Pointer,$writeBuffer.Length,[int]0,([int]-1)) -1
    Assert-Equal 'SpanWriteByte rejects null pointer' $spanWrite.Invoke([IntPtr]::Zero,[UInt32]0,[int]0,[int]90) -1

    Assert-Equal 'MemoryFill plus MemoryByteAt reads the filled byte' $memoryFillAndRead.Invoke([int]5,[int]165,[int]4) 170
    Assert-Equal 'MemoryFill rejects negative length' $memoryFillInvalid.Invoke(([int]-1),[int]90) -1
    Assert-Equal 'MemoryFill rejects length above 4096' $memoryFillInvalid.Invoke([int]4097,[int]90) -1
    Assert-Equal 'MemoryFill rejects value above 255' $memoryFillInvalid.Invoke([int]5,[int]256) -1
    Assert-Equal 'MemoryByteAt rejects negative index' $memoryRead.Invoke(([int]-1)) -1
    Assert-Equal 'MemoryByteAt rejects index 4096' $memoryRead.Invoke([int]4096) -1

    Assert-Equal 'Log builtin returns success after host output' $log.Invoke($alpha.Pointer,$alpha.Length) 1
    $pumpResult=$windowPump.Invoke()
    Record 'WindowPumpOnce returns a bounded boolean result' ($pumpResult -eq 0 -or $pumpResult -eq 1) ("actual={0}" -f $pumpResult)

    $dllBytes=[IO.File]::ReadAllBytes($dll)
    $report=[ordered]@{
        schema='sharnou-stage0-builtin-conformance-primary/1'
        disposition=if($script:Failed -eq 0){'PASS_B3_BUILTIN_PRIMARY'}else{'FAIL_B3_BUILTIN_PRIMARY'}
        engine_head=$EngineHead
        compiler_head=$compilerHead
        stage0_blob=$stage0Blob
        powershell_version=$PSVersionTable.PSVersion.ToString()
        os_caption=(Get-CimInstance Win32_OperatingSystem).Caption
        os_build=(Get-CimInstance Win32_OperatingSystem).BuildNumber
        source=[ordered]@{path='source/Stage0BuiltinProbe.sharnou';bytes=(Get-Item $source).Length;sha256=$sourceSha}
        dll=[ordered]@{path='Stage0BuiltinProbe.dll';bytes=$dllBytes.Length;sha256=(Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()}
        passed=$script:Passed
        failed=$script:Failed
        test_count=($script:Passed+$script:Failed)
        tested_services=@('sh_string_length','sh_string_is_null','sh_string_equal','sh_log','sh_memory_fill','sh_memory_byte_at','sh_span_read_u8','sh_span_read_u8_at','sh_span_write_u8','sh_window_pump_once')
    }
    [IO.File]::WriteAllText($reportPath,($report|ConvertTo-Json -Depth 24),[Text.UTF8Encoding]::new($false))
    if($script:Failed -ne 0){throw "B3_PRIMARY_TEST_FAILURES:$($script:Failed)"}
}finally{
    if($moduleHandle -ne [IntPtr]::Zero){[Runtime.InteropServices.NativeLibrary]::Free($moduleHandle)}
    foreach($ptr in $script:Allocations){if($ptr -ne [IntPtr]::Zero){[Runtime.InteropServices.Marshal]::FreeHGlobal($ptr)}}
}
$prefix=$EvidenceRoot.TrimEnd([char[]]@([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar))+[IO.Path]::DirectorySeparatorChar
$files=[Collections.Generic.List[object]]::new()
foreach($item in (Get-ChildItem -LiteralPath $EvidenceRoot -File -Recurse|Sort-Object FullName)){
    if($item.Name -eq 'evidence-manifest.json'){continue}
    $relative=$item.FullName.Substring($prefix.Length).Replace('\','/')
    if($relative.StartsWith('/') -or $relative.Split('/').Contains('..')){throw "EVIDENCE_PATH_INVALID:$relative"}
    $files.Add([pscustomobject]@{path=$relative;bytes=[Int64]$item.Length;sha256=(Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant()})
}
$manifest=[ordered]@{schema='sharnou-stage0-builtin-evidence-manifest/1';engine_head=$EngineHead;compiler_head=$compilerHead;files=@($files.ToArray())}
[IO.File]::WriteAllText((Join-Path $EvidenceRoot 'evidence-manifest.json'),($manifest|ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))
Write-Host ("PASS: B3 Stage0 builtin corpus "+$script:Passed+"/"+($script:Passed+$script:Failed))
