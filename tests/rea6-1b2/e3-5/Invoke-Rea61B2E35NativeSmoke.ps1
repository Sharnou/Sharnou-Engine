[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$DllPath,
    [Parameter(Mandatory=$true)][string]$OutputJson,
    [Parameter(Mandatory=$true)][string]$ExpectedDllSha256
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$DllPath=[IO.Path]::GetFullPath($DllPath)
$OutputJson=[IO.Path]::GetFullPath($OutputJson)
$allocations=[Collections.Generic.List[IntPtr]]::new()
$calls=[Collections.Generic.List[object]]::new()
$module=[IntPtr]::Zero
$native=$null
$delegate=$null
$exportName='SharnouRea61B2LexerResponseV1'

function ShaBytes([byte[]]$Bytes){
    $sha=[Security.Cryptography.SHA256]::Create()
    try{return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant()}
    finally{$sha.Dispose()}
}
function BytesHex([byte[]]$Bytes){return ([BitConverter]::ToString($Bytes)).Replace('-','').ToLowerInvariant()}
function BytesEqual([byte[]]$A,[byte[]]$B){return ($A.Length-eq $B.Length -and (BytesHex $A)-ceq(BytesHex $B))}
function AddU32([Collections.Generic.List[byte]]$List,[uint32]$Value){foreach($v in [BitConverter]::GetBytes($Value)){$List.Add([byte]$v)}}
function Header([uint32]$Status,[uint32]$TokenCount,[uint32]$DiagnosticKind=0,[uint32]$Offset=0,[uint32]$Length=0,[uint32]$Line=0,[uint32]$Column=0){
    $list=[Collections.Generic.List[byte]]::new()
    AddU32 $list 827082835;AddU32 $list 36;AddU32 $list $Status;AddU32 $list $TokenCount
    AddU32 $list $DiagnosticKind;AddU32 $list $Offset;AddU32 $list $Length;AddU32 $list $Line;AddU32 $list $Column
    return ,([byte[]]$list.ToArray())
}
function Record([uint32]$Kind,[uint32]$Offset,[uint32]$Length,[uint32]$Line,[uint32]$Column){
    $list=[Collections.Generic.List[byte]]::new()
    AddU32 $list $Kind;AddU32 $list 0;AddU32 $list $Offset;AddU32 $list $Length;AddU32 $list $Line;AddU32 $list $Column
    return ,([byte[]]$list.ToArray())
}
function JoinBytes([byte[][]]$Arrays){
    $list=[Collections.Generic.List[byte]]::new()
    foreach($arr in $Arrays){foreach($v in $arr){$list.Add([byte]$v)}}
    return ,([byte[]]$list.ToArray())
}
function NewAssembly([string]$Name){
    $an=[Reflection.AssemblyName]::new($Name)
    $m=[Reflection.Emit.AssemblyBuilder].GetMethod('DefineDynamicAssembly',[Reflection.BindingFlags]::Public -bor [Reflection.BindingFlags]::Static,$null,[Type[]]@([Reflection.AssemblyName],[Reflection.Emit.AssemblyBuilderAccess]),$null)
    if($null-ne $m){return $m.Invoke($null,[object[]]@($an,[Reflection.Emit.AssemblyBuilderAccess]::Run))}
    return [AppDomain]::CurrentDomain.DefineDynamicAssembly($an,[Reflection.Emit.AssemblyBuilderAccess]::Run)
}
function NewNativeMethods{
    $a=NewAssembly 'Rea61B2E35SmokeNative';$m=$a.DefineDynamicModule('Native')
    $t=$m.DefineType('NativeMethods',[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Abstract -bor [Reflection.TypeAttributes]::Sealed)
    $attrs=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::Static -bor [Reflection.MethodAttributes]::PinvokeImpl
    $pres=[Reflection.MethodImplAttributes]::PreserveSig
    $x=$t.DefinePInvokeMethod('LoadLibraryW','kernel32.dll','LoadLibraryW',$attrs,[Reflection.CallingConventions]::Standard,[IntPtr],[Type[]]@([string]),[Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::Unicode);$x.SetImplementationFlags($x.GetMethodImplementationFlags()-bor $pres)
    $x=$t.DefinePInvokeMethod('GetProcAddress','kernel32.dll','GetProcAddress',$attrs,[Reflection.CallingConventions]::Standard,[IntPtr],[Type[]]@([IntPtr],[string]),[Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::Ansi);$x.SetImplementationFlags($x.GetMethodImplementationFlags()-bor $pres)
    $x=$t.DefinePInvokeMethod('FreeLibrary','kernel32.dll','FreeLibrary',$attrs,[Reflection.CallingConventions]::Standard,[bool],[Type[]]@([IntPtr]),[Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::None);$x.SetImplementationFlags($x.GetMethodImplementationFlags()-bor $pres)
    return $t.CreateType()
}
function NewExportDelegate{
    $a=NewAssembly 'Rea61B2E35SmokeDelegate';$m=$a.DefineDynamicModule('Delegate')
    $t=$m.DefineType('FourSlot',[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Class -bor [Reflection.TypeAttributes]::Sealed,[MulticastDelegate])
    $ca=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::RTSpecialName
    $ctor=$t.DefineConstructor($ca,[Reflection.CallingConventions]::Standard,[Type[]]@([object],[IntPtr]));$ctor.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
    $invoke=$t.DefineMethod('Invoke',[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::Virtual,[int],[Type[]]@([IntPtr],[uint32],[IntPtr],[uint32]))
    $invoke.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
    $ctorAttr=[Runtime.InteropServices.UnmanagedFunctionPointerAttribute].GetConstructor([Type[]]@([Runtime.InteropServices.CallingConvention]))
    $t.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($ctorAttr,[object[]]@([Runtime.InteropServices.CallingConvention]::Winapi)))
    return $t.CreateType()
}
function NewGuarded([byte[]]$Payload,[int]$Capacity){
    if($Capacity-lt $Payload.Length){throw 'Guarded allocation capacity is smaller than payload.'}
    $total=$Capacity+16
    $base=[Runtime.InteropServices.Marshal]::AllocHGlobal($total)
    if($base-eq [IntPtr]::Zero){throw 'AllocHGlobal returned NULL.'}
    $allocations.Add($base)
    for($i=0;$i-lt $total;$i++){[Runtime.InteropServices.Marshal]::WriteByte($base,$i,[byte]0xA5)}
    $ptr=[IntPtr]::Add($base,8)
    if($Payload.Length-gt 0){[Runtime.InteropServices.Marshal]::Copy($Payload,0,$ptr,$Payload.Length)}
    return [pscustomobject]@{Base=$base;Pointer=$ptr;Capacity=$Capacity;PayloadBytes=$Payload.Length;Total=$total}
}
function CheckGuards($Span){
    for($i=0;$i-lt 8;$i++){if([Runtime.InteropServices.Marshal]::ReadByte($Span.Base,$i)-ne 0xA5){return $false}}
    for($i=(8+$Span.Capacity);$i-lt $Span.Total;$i++){if([Runtime.InteropServices.Marshal]::ReadByte($Span.Base,$i)-ne 0xA5){return $false}}
    return $true
}
function ReadSpan($Span){
    [byte[]]$out=[byte[]]::new($Span.Capacity)
    if($out.Length-gt 0){[Runtime.InteropServices.Marshal]::Copy($Span.Pointer,$out,0,$out.Length)}
    return ,$out
}
function InvokeSmokeCase([string]$Name,[byte[]]$Source,[byte[]]$Expected,[string]$Mode,[bool]$Diagnostic){
    $cap=$Expected.Length
    if($Mode-eq 'short'){$cap=$Expected.Length-1}
    if($cap-lt 0){throw 'Negative smoke output capacity.'}
    $inputSpan=NewGuarded $Source ([Math]::Max(1,$Source.Length))
    $output=NewGuarded ([byte[]]::new(0)) $cap
    $inAddress=[uint64]$inputSpan.Pointer.ToInt64();$outAddress=[uint64]$output.Pointer.ToInt64()
    $ret=[int]$delegate.Invoke($inputSpan.Pointer,[uint32]$Source.Length,$output.Pointer,[uint32]$cap)
    [byte[]]$sourceAfter=[byte[]]::new($Source.Length)
    if($sourceAfter.Length-gt 0){[Runtime.InteropServices.Marshal]::Copy($inputSpan.Pointer,$sourceAfter,0,$sourceAfter.Length)}
    [byte[]]$actual=ReadSpan $output
    $expectedReturn=0;$expectedBytes=$Expected
    if($Mode-eq 'short'){
        if($Diagnostic){$expectedReturn=-2;$expectedBytes=[byte[]]::new(0)}
        else{$expectedReturn=0;$expectedBytes=Header 2 0}
    }
    $actualCheck=$false
    if($expectedReturn-eq -2){$actualCheck=($ret-eq -2 -and $cap-eq 35);foreach($v in $actual){if($v-ne 0xA5){$actualCheck=$false;break}}}
    else{
        if($expectedBytes.Length-le $actual.Length){[byte[]]$prefix=[byte[]]::new($expectedBytes.Length);if($prefix.Length-gt 0){[Array]::Copy($actual,0,$prefix,0,$prefix.Length)};$actualCheck=($ret-eq $expectedReturn -and (BytesEqual $prefix $expectedBytes))}
    }
    if($Mode-eq 'short' -and -not $Diagnostic){for($i=36;$i-lt $actual.Length;$i++){if($actual[$i]-ne 0xA5){$actualCheck=$false;break}}}
    if($Mode-eq 'exact'){$actualCheck=($ret-eq 0 -and (BytesEqual $actual $Expected))}
    $guards=CheckGuards $inputSpan -and (CheckGuards $output)
    $sourceOk=BytesEqual $sourceAfter $Source
    $passed=$actualCheck -and $guards -and $sourceOk -and $inAddress-gt [uint64]4294967295 -and $outAddress-gt [uint64]4294967295 -and $inAddress-ne $outAddress
    $row=[pscustomobject]@{case=$Name;mode=$Mode;source_hex=(BytesHex $Source);capacity=$cap;input_pointer=('0x{0:X16}' -f $inputSpan.Pointer.ToInt64());output_pointer=('0x{0:X16}' -f $output.Pointer.ToInt64());return=$ret;expected_return=$expectedReturn;expected_response_hex=(BytesHex $expectedBytes);actual_response_hex=(BytesHex $actual);expected_response_sha256=(ShaBytes $expectedBytes);actual_response_sha256=(ShaBytes $actual);source_unchanged=$sourceOk;guards_unchanged=$guards;passed=$passed}
    $calls.Add($row)
    if(-not $passed){throw "Native smoke failure: $Name/$Mode return=$ret capacity=$cap guards=$guards source=$sourceOk actual=$(BytesHex $actual)"}
}
function InvokeNullCase([string]$Name,[bool]$NullInput,[bool]$NullOutput){
    $source=[byte[]]@(0x41)
    $inputSpan=NewGuarded $source 1
    $output=NewGuarded ([byte[]]::new(0)) 36
    $inPtr=if($NullInput){[IntPtr]::Zero}else{$inputSpan.Pointer}
    $outPtr=if($NullOutput){[IntPtr]::Zero}else{$output.Pointer}
    $ret=[int]$delegate.Invoke($inPtr,[uint32]1,$outPtr,[uint32]36)
    $outputBytes=ReadSpan $output
    $untouched=$true;if(-not $NullOutput){foreach($v in $outputBytes){if($v-ne 0xA5){$untouched=$false;break}}}
    $sourceAfter=[byte[]]::new(1);[Runtime.InteropServices.Marshal]::Copy($inputSpan.Pointer,$sourceAfter,0,1)
    $sourceOk=BytesEqual $sourceAfter $source
    $guards=CheckGuards $inputSpan -and (CheckGuards $output)
    $passed=($ret-eq -1 -and $sourceOk -and $guards -and $untouched)
    $calls.Add([pscustomobject]@{case=$Name;mode='pointer-null-precedence';return=$ret;expected_return=-1;input_pointer=$(if($NullInput){'NULL'}else{'0x{0:X16}' -f $inputSpan.Pointer.ToInt64()});output_pointer=$(if($NullOutput){'NULL'}else{'0x{0:X16}' -f $output.Pointer.ToInt64()});source_unchanged=$sourceOk;output_untouched=$untouched;guards_unchanged=$guards;passed=$passed})
    if(-not $passed){throw "Native smoke pointer-null test failed: $Name return=$ret"}
}

try{
    if(-not(Test-Path -LiteralPath $DllPath -PathType Leaf)){throw 'Native smoke DLL does not exist.'}
    $dllHash=(Get-FileHash -LiteralPath $DllPath -Algorithm SHA256).Hash.ToLowerInvariant()
    if($dllHash-ne $ExpectedDllSha256.ToLowerInvariant()){throw "Native smoke DLL hash mismatch: $dllHash"}
    if(-not [Environment]::Is64BitProcess -or -not [Environment]::Is64BitOperatingSystem){throw 'Native smoke requires a 64-bit process and OS.'}
    if([Environment]::OSVersion.Version.Build-ne 20348){throw 'Native smoke requires Windows Server 2022 build 20348.'}
    $native=NewNativeMethods;$delegateType=NewExportDelegate
    $loadArgs=[object[]]::new(1);$loadArgs[0]=$DllPath
    $module=[IntPtr]$native.GetMethod('LoadLibraryW').Invoke([object]$null,$loadArgs)
    if($module-eq [IntPtr]::Zero){throw 'LoadLibraryW failed for smoke DLL.'}
    $getArgs=[object[]]::new(2);$getArgs[0]=$module;$getArgs[1]=$exportName
    $address=[IntPtr]$native.GetMethod('GetProcAddress').Invoke([object]$null,$getArgs)
    if($address-eq [IntPtr]::Zero){throw 'GetProcAddress failed for production export.'}
    $delegate=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($address,$delegateType)
    $eof=Record 0 0 0 1 1
    $emptyResponse=JoinBytes @((Header 0 1),$eof)
    $identifierResponse=JoinBytes @((Header 0 2),(Record 1 0 1 1 1),(Record 0 1 0 1 2))
    $integerResponse=JoinBytes @((Header 0 2),(Record 2 0 2 1 1),(Record 0 2 0 1 3))
    $invalidCharacterResponse=Header 1 0 1 0 1 1 1
    $invalidNumberResponse=Header 1 0 2 0 2 1 1
    InvokeSmokeCase 'S01_EMPTY_SOURCE' ([byte[]]@()) $emptyResponse 'exact' $false
    InvokeSmokeCase 'S01_EMPTY_SOURCE' ([byte[]]@()) $emptyResponse 'short' $false
    InvokeSmokeCase 'S02_IDENTIFIER_A' ([Text.Encoding]::ASCII.GetBytes('a')) $identifierResponse 'exact' $false
    InvokeSmokeCase 'S02_IDENTIFIER_A' ([Text.Encoding]::ASCII.GetBytes('a')) $identifierResponse 'short' $false
    InvokeSmokeCase 'S03_INTEGER_42' ([Text.Encoding]::ASCII.GetBytes('42')) $integerResponse 'exact' $false
    InvokeSmokeCase 'S03_INTEGER_42' ([Text.Encoding]::ASCII.GetBytes('42')) $integerResponse 'short' $false
    InvokeSmokeCase 'S04_INVALID_CHARACTER_AT' ([Text.Encoding]::ASCII.GetBytes('@')) $invalidCharacterResponse 'exact' $true
    InvokeSmokeCase 'S04_INVALID_CHARACTER_AT' ([Text.Encoding]::ASCII.GetBytes('@')) $invalidCharacterResponse 'short' $true
    InvokeSmokeCase 'S05_INVALID_NUMBER_SUFFIX' ([Text.Encoding]::ASCII.GetBytes('1f')) $invalidNumberResponse 'exact' $true
    InvokeSmokeCase 'S05_INVALID_NUMBER_SUFFIX' ([Text.Encoding]::ASCII.GetBytes('1f')) $invalidNumberResponse 'short' $true
    InvokeNullCase 'S06_NULL_INPUT' $true $false
    InvokeNullCase 'S07_NULL_OUTPUT' $false $true
    InvokeNullCase 'S08_BOTH_NULL' $true $true
    $freeArgs=[object[]]::new(1);$freeArgs[0]=$module
    if(-not [bool]$native.GetMethod('FreeLibrary').Invoke([object]$null,$freeArgs)){throw 'FreeLibrary failed after native smoke.'}
    $module=[IntPtr]::Zero
    $failed=@($calls|Where-Object{-not $_.passed}).Count
    if($calls.Count-ne 13 -or $failed-ne 0){throw "Native smoke call accounting invalid: $($calls.Count)/13; failed=$failed"}
    $report=[ordered]@{schema='rea61b2-e35a-native-smoke/1';disposition='PASS_NATIVE_SMOKE';dll_path=$DllPath;dll_sha256=$dllHash;dll_bytes=(Get-Item -LiteralPath $DllPath).Length;export=$exportName;environment=@{os_build=[Environment]::OSVersion.Version.Build;process_64_bit=[Environment]::Is64BitProcess;os_64_bit=[Environment]::Is64BitOperatingSystem};calls=$calls.ToArray();call_count=$calls.Count;passed=$calls.Count;failed=0;native_execution_performed=$true;full_221_matrix_performed=$false;full_e35_runtime_qualified=$false}
    $parent=Split-Path -Parent $OutputJson
    if(-not(Test-Path -LiteralPath $parent)){New-Item -ItemType Directory -Path $parent -Force|Out-Null}
    [IO.File]::WriteAllText($OutputJson,($report|ConvertTo-Json -Depth 24),[Text.UTF8Encoding]::new($false))
    Write-Host ("E3.5-A native smoke PASS {0}/13; DLL_SHA256={1}" -f $calls.Count,$dllHash)
}catch{
    $failure=[ordered]@{schema='rea61b2-e35a-native-smoke/1';disposition='REVISE_NATIVE_SMOKE_FAILED';dll_path=$DllPath;error=[string]$_.Exception.Message;script_line=[int]$_.InvocationInfo.ScriptLineNumber;calls=$calls.ToArray();call_count=$calls.Count;passed=@($calls|Where-Object{$_.passed}).Count;failed=1;native_execution_performed=($calls.Count-gt 0);full_221_matrix_performed=$false;full_e35_runtime_qualified=$false}
    try{$parent=Split-Path -Parent $OutputJson;if(-not(Test-Path -LiteralPath $parent)){New-Item -ItemType Directory -Path $parent -Force|Out-Null};[IO.File]::WriteAllText($OutputJson,($failure|ConvertTo-Json -Depth 24),[Text.UTF8Encoding]::new($false))}catch{}
    throw
}finally{
    if($module-ne [IntPtr]::Zero -and $null-ne $native){try{$a=[object[]]::new(1);$a[0]=$module;$null=$native.GetMethod('FreeLibrary').Invoke([object]$null,$a)}catch{}}
    foreach($p in $allocations){try{[Runtime.InteropServices.Marshal]::FreeHGlobal($p)}catch{}}
}