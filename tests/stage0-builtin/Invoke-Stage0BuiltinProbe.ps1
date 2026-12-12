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
$exeSourceOriginal=Join-Path $RepositoryRoot 'tests\stage0-builtin\Stage0ExeBuiltinProbe.sharnou'
if(-not(Test-Path -LiteralPath $exeSourceOriginal -PathType Leaf)){throw 'B3_EXECUTABLE_SOURCE_MISSING'}
$exeSource=Join-Path $sourceDir 'Stage0ExeBuiltinProbe.sharnou'
Copy-Item -LiteralPath $exeSourceOriginal -Destination $exeSource
$exeSourceSha=(Get-FileHash -LiteralPath $exeSource -Algorithm SHA256).Hash.ToLowerInvariant()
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
try{& $verifier -Path $dll -ImageKind DynamicLibrary *> $verifyLog}
catch{$_|Out-String|Add-Content -LiteralPath $verifyLog;throw "SHARNOU_PE_VERIFIER_FAILED:$($_.Exception.Message)"}

$script:Passed=0;$script:Failed=0
$script:Allocations=[Collections.Generic.List[IntPtr]]::new()
$script:Exports=@{}
$script:ModuleHandle=[IntPtr]::Zero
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
function New-NullBuffer(){
    return [pscustomobject]@{Pointer=[IntPtr]::Zero;Length=[UInt32]0;Bytes=[byte[]]@()}
}
function New-ExportDelegateType([Reflection.Emit.ModuleBuilder]$Module){
    $attrs=[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Class -bor [Reflection.TypeAttributes]::Sealed
    $builder=$Module.DefineType('B3StringPairExport',[Reflection.TypeAttributes]$attrs,[MulticastDelegate])
    $ctorAttrs=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::RTSpecialName
    $ctor=$builder.DefineConstructor($ctorAttrs,[Reflection.CallingConventions]::Standard,[Type[]]@([object],[IntPtr]))
    $ctor.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
    $invokeAttrs=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::Virtual
    $parameters=[Type[]]@([IntPtr],[UInt32],[IntPtr],[UInt32])
    $invoke=$builder.DefineMethod('Invoke',$invokeAttrs,[int],$parameters)
    $invoke.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
    $unmanagedCtor=[Runtime.InteropServices.UnmanagedFunctionPointerAttribute].GetConstructor([Type[]]@([Runtime.InteropServices.CallingConvention]))
    $custom=[Reflection.Emit.CustomAttributeBuilder]::new($unmanagedCtor,[object[]]@([Runtime.InteropServices.CallingConvention]::Winapi))
    $builder.SetCustomAttribute($custom)
    return $builder.CreateType()
}
function Invoke-B3([string]$Name,$InputBuffer,$SecondBuffer){
    return [int]$script:Exports[$Name].Invoke($InputBuffer.Pointer,$InputBuffer.Length,$SecondBuffer.Pointer,$SecondBuffer.Length)
}

$reportPath=Join-Path $EvidenceRoot 'PrimaryReport.json'
$moduleHandle=[IntPtr]::Zero
$expectedExports=@(
    'B3_StringLength','B3_StringIsNull','B3_StringEqual',
    'B3_SpanRead0','B3_SpanRead14','B3_SpanRead15','B3_SpanReadNegative','B3_SpanReadNull',
    'B3_SpanReadAt15','B3_SpanReadAtEnd','B3_SpanReadAtNegative','B3_SpanReadAtNull',
    'B3_SpanWriteValid','B3_SpanWriteNegativeIndex','B3_SpanWriteEnd','B3_SpanWriteOverflowValue','B3_SpanWriteNegativeValue','B3_SpanWriteNull',
    'B3_MemoryFillAndRead','B3_MemoryFillNegativeLength','B3_MemoryFillLengthOverflow','B3_MemoryFillMaxCapacity','B3_MemoryFillValueOverflow','B3_MemoryReadNegative','B3_MemoryReadEnd'
)
try{
    $assemblyName=[Reflection.AssemblyName]::new('SharnouB3IntrinsicInterop')
    $assembly=[Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly($assemblyName,[Reflection.Emit.AssemblyBuilderAccess]::Run)
    $emitModule=$assembly.DefineDynamicModule('SharnouB3IntrinsicInteropModule')
    $delegateType=New-ExportDelegateType -Module $emitModule
    $moduleHandle=[Runtime.InteropServices.NativeLibrary]::Load($dll)
    $script:ModuleHandle=$moduleHandle
    foreach($name in $expectedExports){
        $address=[Runtime.InteropServices.NativeLibrary]::GetExport($moduleHandle,$name)
        $script:Exports[$name]=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($address,$delegateType)
    }
    $alpha=New-Buffer 'Alpha';$alpha2=New-Buffer 'Alpha';$different=New-Buffer 'AlphB'
    $empty=New-Buffer ''; $unused=New-Buffer ''; $nullBuffer=New-NullBuffer
    $span=New-Buffer 'ABCDEFGHIJKLMNOP';$writeBuffer=New-Buffer '................'

    Assert-Equal 'StringLength returns supplied byte length' (Invoke-B3 'B3_StringLength' $alpha $unused) 5
    Assert-Equal 'StringLength handles empty input' (Invoke-B3 'B3_StringLength' $empty $unused) 0
    Assert-Equal 'StringIsNull detects null pointer' (Invoke-B3 'B3_StringIsNull' $nullBuffer $unused) 1
    Assert-Equal 'StringIsNull preserves non-null empty string' (Invoke-B3 'B3_StringIsNull' $empty $unused) 0
    Assert-Equal 'StringEqual matches equal content' (Invoke-B3 'B3_StringEqual' $alpha $alpha2) 1
    Assert-Equal 'StringEqual rejects unequal content' (Invoke-B3 'B3_StringEqual' $alpha $different) 0
    Assert-Equal 'StringEqual considers zero-length strings equal' (Invoke-B3 'B3_StringEqual' $nullBuffer $empty) 1

    Assert-Equal 'SpanReadByte offset 0' (Invoke-B3 'B3_SpanRead0' $span $unused) 65
    Assert-Equal 'SpanReadByte offset 14' (Invoke-B3 'B3_SpanRead14' $span $unused) 79
    Assert-Equal 'SpanReadByte fixed 15-byte ceiling' (Invoke-B3 'B3_SpanRead15' $span $unused) -1
    Assert-Equal 'SpanReadByte rejects negative index' (Invoke-B3 'B3_SpanReadNegative' $span $unused) -1
    Assert-Equal 'SpanReadByte rejects null span' (Invoke-B3 'B3_SpanReadNull' $nullBuffer $unused) -1

    Assert-Equal 'SpanReadByteAt offset 15' (Invoke-B3 'B3_SpanReadAt15' $span $unused) 80
    Assert-Equal 'SpanReadByteAt rejects end index' (Invoke-B3 'B3_SpanReadAtEnd' $span $unused) -1
    Assert-Equal 'SpanReadByteAt rejects negative index' (Invoke-B3 'B3_SpanReadAtNegative' $span $unused) -1
    Assert-Equal 'SpanReadByteAt rejects null span' (Invoke-B3 'B3_SpanReadAtNull' $nullBuffer $unused) -1

    Assert-Equal 'SpanWriteByte returns success for writable buffer' (Invoke-B3 'B3_SpanWriteValid' $writeBuffer $unused) 1
    Assert-Equal 'SpanWriteByte mutates requested byte' ([Runtime.InteropServices.Marshal]::ReadByte($writeBuffer.Pointer,2)) 222
    Assert-Equal 'SpanWriteByte rejects negative index' (Invoke-B3 'B3_SpanWriteNegativeIndex' $writeBuffer $unused) -1
    Assert-Equal 'SpanWriteByte rejects capacity-end index' (Invoke-B3 'B3_SpanWriteEnd' $writeBuffer $unused) -1
    Assert-Equal 'SpanWriteByte rejects value above 255' (Invoke-B3 'B3_SpanWriteOverflowValue' $writeBuffer $unused) -1
    Assert-Equal 'SpanWriteByte rejects negative value' (Invoke-B3 'B3_SpanWriteNegativeValue' $writeBuffer $unused) -1
    Assert-Equal 'SpanWriteByte rejects null span' (Invoke-B3 'B3_SpanWriteNull' $nullBuffer $unused) -1

    Assert-Equal 'MemoryFill and MemoryByteAt same active function frame' (Invoke-B3 'B3_MemoryFillAndRead' $unused $unused) 170
    Assert-Equal 'MemoryFill rejects negative length' (Invoke-B3 'B3_MemoryFillNegativeLength' $unused $unused) -1
    Assert-Equal 'MemoryFill rejects length above 4096' (Invoke-B3 'B3_MemoryFillLengthOverflow' $unused $unused) -1
    Assert-Equal 'MemoryFill fills maximum 4096-byte scratch area' (Invoke-B3 'B3_MemoryFillMaxCapacity' $unused $unused) 4351
    Assert-Equal 'MemoryFill rejects value above 255' (Invoke-B3 'B3_MemoryFillValueOverflow' $unused $unused) -1
    Assert-Equal 'MemoryByteAt rejects negative index' (Invoke-B3 'B3_MemoryReadNegative' $unused $unused) -1
    Assert-Equal 'MemoryByteAt rejects index 4096' (Invoke-B3 'B3_MemoryReadEnd' $unused $unused) -1

    # OS-importing builtins are tested in an Executable. EXPORTED-1 dynamic libraries
    # deliberately reject IAT call fixups, so the DLL lane remains import-free.
    $exe=Join-Path $EvidenceRoot 'Stage0ExeBuiltinProbe.exe'
    $exeCompilerLog=Join-Path $EvidenceRoot 'executable-compiler-output.txt'
    try{& $stage0 -Source $exeSource -Output $exe -OutputKind Executable *> $exeCompilerLog}
    catch{$_|Out-String|Add-Content -LiteralPath $exeCompilerLog;throw "B3_HOST_EXECUTABLE_COMPILE_FAILED:$($_.Exception.Message)"}
    if(-not(Test-Path -LiteralPath $exe -PathType Leaf)){throw 'B3_HOST_EXECUTABLE_MISSING'}
    $exeVerifyLog=Join-Path $EvidenceRoot 'executable-pe-verifier-output.txt'
    try{& $verifier -Path $exe -ImageKind Executable *> $exeVerifyLog}
    catch{$_|Out-String|Add-Content -LiteralPath $exeVerifyLog;throw "B3_HOST_EXECUTABLE_PE_VERIFY_FAILED:$($_.Exception.Message)"}
    $hostPsi=[Diagnostics.ProcessStartInfo]::new()
    $hostPsi.FileName=$exe
    $hostPsi.WorkingDirectory=$EvidenceRoot
    $hostPsi.UseShellExecute=$false
    $hostPsi.CreateNoWindow=$true
    $hostPsi.RedirectStandardOutput=$true
    $hostPsi.RedirectStandardError=$true
    $hostProcess=[Diagnostics.Process]::new()
    $hostProcess.StartInfo=$hostPsi
    if(-not $hostProcess.Start()){throw 'B3_HOST_EXECUTABLE_START_FAILED'}
    $hostOutTask=$hostProcess.StandardOutput.ReadToEndAsync()
    $hostErrTask=$hostProcess.StandardError.ReadToEndAsync()
    if(-not $hostProcess.WaitForExit(30000)){try{$hostProcess.Kill()}catch{};throw 'B3_HOST_EXECUTABLE_TIMEOUT'}
    $hostProcess.WaitForExit()
    $hostStdout=$hostOutTask.GetAwaiter().GetResult()
    $hostStderr=$hostErrTask.GetAwaiter().GetResult()
    [IO.File]::WriteAllText((Join-Path $EvidenceRoot 'host-executable-stdout.txt'),$hostStdout,[Text.UTF8Encoding]::new($false))
    [IO.File]::WriteAllText((Join-Path $EvidenceRoot 'host-executable-stderr.txt'),$hostStderr,[Text.UTF8Encoding]::new($false))
    if($hostProcess.ExitCode -ne 0){throw "B3_HOST_EXECUTABLE_EXIT:$($hostProcess.ExitCode):$hostStderr"}
    if(-not $hostStdout.Contains('B3_LOG_MARKER')){throw "B3_LOG_OUTPUT_MISSING:$hostStdout"}
    if(-not [Regex]::IsMatch($hostStdout,'(?m)^log_result\r?\n1\r?\n')){throw "B3_LOG_RETURN_MISMATCH:$hostStdout"}
    if(-not [Regex]::IsMatch($hostStdout,'(?m)^window_pump_result\r?\n[01]\r?\n')){throw "B3_WINDOW_PUMP_RESULT_MISMATCH:$hostStdout"}

    $dllBytes=[IO.File]::ReadAllBytes($dll)
    $exeBytes=[IO.File]::ReadAllBytes($exe)
    $report=[ordered]@{
        schema='sharnou-stage0-builtin-conformance-primary/1'
        disposition=if($script:Failed -eq 0){'PASS_B3_BUILTIN_PRIMARY'}else{'FAIL_B3_BUILTIN_PRIMARY'}
        engine_head=$EngineHead
        compiler_head=$compilerHead
        stage0_blob=$stage0Blob
        os_caption=(Get-CimInstance Win32_OperatingSystem).Caption
        os_build=(Get-CimInstance Win32_OperatingSystem).BuildNumber
        powershell_version=$PSVersionTable.PSVersion.ToString()
        source=[ordered]@{path='source/Stage0BuiltinProbe.sharnou';bytes=(Get-Item $source).Length;sha256=$sourceSha}
        executable_source=[ordered]@{path='source/Stage0ExeBuiltinProbe.sharnou';bytes=(Get-Item $exeSource).Length;sha256=$exeSourceSha}
        dll=[ordered]@{path='Stage0BuiltinProbe.dll';bytes=$dllBytes.Length;sha256=(Get-FileHash -LiteralPath $dll -Algorithm SHA256).Hash.ToLowerInvariant()}
        executable=[ordered]@{path='Stage0ExeBuiltinProbe.exe';bytes=$exeBytes.Length;sha256=(Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant();exit_code=$hostProcess.ExitCode;stdout_path='host-executable-stdout.txt';stderr_path='host-executable-stderr.txt';log_output_observed=$hostStdout.Contains('B3_LOG_MARKER');window_pump_result=([Regex]::Match($hostStdout,'(?m)^window_pump_result\r?\n([01])\r?\n').Groups[1].Value)}
        exports=$expectedExports
        passed=$script:Passed
        failed=$script:Failed
        test_count=($script:Passed+$script:Failed)
        executable_builtin_checks=2
    }
    [IO.File]::WriteAllText($reportPath,($report|ConvertTo-Json -Depth 24),[Text.UTF8Encoding]::new($false))
    if($script:Failed -ne 0){throw "B3_PRIMARY_FAILURES:$($script:Failed)"}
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
Write-Host ('PASS: B3 fixed Stage0 intrinsic corpus '+$script:Passed+'/'+($script:Passed+$script:Failed))
