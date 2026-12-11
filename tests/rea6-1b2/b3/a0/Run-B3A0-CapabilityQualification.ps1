[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][string]$CompilerRoot,
 [Parameter(Mandatory=$true)][string]$ProbeSource,
 [Parameter(Mandatory=$true)][string]$ControlFlowSource,
 [Parameter(Mandatory=$true)][string]$EvidenceRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$Pin='915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
$CompilerRoot=[IO.Path]::GetFullPath($CompilerRoot)
$ProbeSource=[IO.Path]::GetFullPath($ProbeSource)
$ControlFlowSource=[IO.Path]::GetFullPath($ControlFlowSource)
$EvidenceRoot=[IO.Path]::GetFullPath($EvidenceRoot)
$compiler=Join-Path $CompilerRoot 'Stage0\SharnouCompiler.ps1'
$verifier=Join-Path $CompilerRoot 'Tools\SharnouPEVerify.ps1'
$nullTest=Join-Path $CompilerRoot 'Tests\Test-StringNullObservation.ps1'
foreach($p in @($compiler,$verifier,$nullTest,$ProbeSource,$ControlFlowSource)){if(-not(Test-Path -LiteralPath $p -PathType Leaf)){throw "Missing A0 input: $p"}}
if(-not [Environment]::Is64BitProcess -or $env:RUNNER_OS -ne 'Windows'){throw 'A0 requires a 64-bit Windows runner.'}

function HashFile([string]$p){
 $s=[IO.File]::OpenRead($p);$h=[Security.Cryptography.SHA256]::Create()
 try{return ([BitConverter]::ToString($h.ComputeHash($s))).Replace('-','').ToLowerInvariant()}
 finally{$h.Dispose();$s.Dispose()}
}
function GitValue([string]$root,[string[]]$gitArgs){
 $old=Get-Location
 try{Set-Location $root;$v=& git @gitArgs 2>&1;if($LASTEXITCODE -ne 0){throw ("git failed: "+($v -join [Environment]::NewLine))};return (($v|Out-String).Trim())}
 finally{Set-Location $old}
}
function NewAssembly([string]$name){
 $an=[Reflection.AssemblyName]::new($name)
 $method=[Reflection.Emit.AssemblyBuilder].GetMethod('DefineDynamicAssembly',[Reflection.BindingFlags]::Public -bor [Reflection.BindingFlags]::Static,$null,[Type[]]@([Reflection.AssemblyName],[Reflection.Emit.AssemblyBuilderAccess]),$null)
 if($null -ne $method){return $method.Invoke($null,[object[]]@($an,[Reflection.Emit.AssemblyBuilderAccess]::Run))}
 return [AppDomain]::CurrentDomain.DefineDynamicAssembly($an,[Reflection.Emit.AssemblyBuilderAccess]::Run)
}
function NewPairDelegate{
 $ab=NewAssembly 'B3A0PairDelegate';$mb=$ab.DefineDynamicModule('Delegate')
 $tb=$mb.DefineType('PairProbe',[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Class -bor [Reflection.TypeAttributes]::Sealed,[MulticastDelegate])
 $ca=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::RTSpecialName
 $ctor=$tb.DefineConstructor($ca,[Reflection.CallingConventions]::Standard,[Type[]]@([object],[IntPtr]))
 $ctor.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
 $ia=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::Virtual
 $invoke=$tb.DefineMethod('Invoke',$ia,[int],[Type[]]@([IntPtr],[UInt32],[IntPtr],[UInt32]))
 $invoke.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
 $ci=[Runtime.InteropServices.UnmanagedFunctionPointerAttribute].GetConstructor([Type[]]@([Runtime.InteropServices.CallingConvention]))
 $tb.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($ci,[object[]]@([Runtime.InteropServices.CallingConvention]::Winapi)))
 return $tb.CreateType()
}
function ExportCall([IntPtr]$module,[Type]$delegate,[string]$name){
 $ptr=[IntPtr][Runtime.InteropServices.NativeLibrary]::GetExport($module,[string]$name)
 if($ptr -eq [IntPtr]::Zero){throw "Missing generated probe export: $name"}
 return [Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($ptr,$delegate)
}
function NewSpan([int]$length,[byte]$fill){
 if($length -lt 0){throw 'Negative span length.'}
 $raw=[Runtime.InteropServices.Marshal]::AllocHGlobal([Math]::Max(2,$length+2))
 if($raw -eq [IntPtr]::Zero){throw 'AllocHGlobal failed.'}
 $script:allocs.Add($raw)
 [Runtime.InteropServices.Marshal]::WriteByte($raw,0,[byte]0xA5)
 for($i=0;$i -lt $length;$i++){[Runtime.InteropServices.Marshal]::WriteByte($raw,$i+1,$fill)}
 [Runtime.InteropServices.Marshal]::WriteByte($raw,$length+1,[byte]0x5A)
 return [pscustomobject]@{Raw=$raw;Pointer=[IntPtr]::Add($raw,1);Length=$length}
}
function SpanBytes([object]$s){
 $b=[byte[]]::new($s.Length);for($i=0;$i -lt $s.Length;$i++){$b[$i]=[Runtime.InteropServices.Marshal]::ReadByte($s.Pointer,$i)};return ,$b
}
function SetSpan([object]$s,[byte[]]$b){
 if($b.Length -gt $s.Length){throw 'Bytes exceed span length.'}
 for($i=0;$i -lt $b.Length;$i++){[Runtime.InteropServices.Marshal]::WriteByte($s.Pointer,$i,$b[$i])}
}
function Check([string]$name,[bool]$ok,[string]$detail=''){
 $script:checks.Add([pscustomobject]@{name=$name;result=$(if($ok){'PASS'}else{'FAIL'});detail=$detail})
 if(-not $ok){throw "A0 check failed: $name — $detail"}
}
function Guard([object]$s,[string]$name){
 $a=[Runtime.InteropServices.Marshal]::ReadByte($s.Raw,0);$b=[Runtime.InteropServices.Marshal]::ReadByte($s.Raw,$s.Length+1)
 Check "$name leading guard" ($a -eq 0xA5) ("actual={0:X2}" -f $a)
 Check "$name trailing guard" ($b -eq 0x5A) ("actual={0:X2}" -f $b)
}
function IntArgs([int[]]$values){
 $s=NewSpan ($values.Length*4) 0
 for($i=0;$i -lt $values.Length;$i++){[Runtime.InteropServices.Marshal]::WriteInt32($s.Pointer,$i*4,$values[$i])}
 return $s
}
function PairCall([System.Delegate]$fn,[object]$a,[object]$b){return [int]$fn.Invoke($a.Pointer,[UInt32]$a.Length,$b.Pointer,[UInt32]$b.Length)}
function EqualBytes([byte[]]$a,[byte[]]$b){
 if($a.Length -ne $b.Length){return $false}
 for($i=0;$i -lt $a.Length;$i++){if($a[$i] -ne $b[$i]){return $false}}
 return $true
}
function Compile([string]$src,[string]$out,[string]$kind,[string]$log){
 $old=Get-Location
 try{Set-Location $CompilerRoot;$lines=& $compiler -Source $src -Output $out -OutputKind $kind *>&1;$lines|Out-File -LiteralPath $log -Encoding utf8;if(-not(Test-Path -LiteralPath $out -PathType Leaf)){throw ("No compiler output: "+($lines -join [Environment]::NewLine))}}
 finally{Set-Location $old}
}
function VerifyPe([string]$p,[string]$kind,[string]$log){
 $old=Get-Location
 try{Set-Location $CompilerRoot;$lines=& $verifier -Path $p -ImageKind $kind *>&1;$lines|Out-File -LiteralPath $log -Encoding utf8;$t=$lines -join [Environment]::NewLine;if($t -notmatch 'PE verifier: PASS'){throw "PE verification failed: $t"};return $t}
 finally{Set-Location $old}
}
function Get-RvaOffset([byte[]]$bytes,[object[]]$sections,[UInt32]$rva){
 foreach($section in $sections){
  $start=[UInt64]$section.rva
  $extent=[UInt64][Math]::Max([UInt64]$section.virtual_size,[UInt64]$section.raw_size)
  if(([UInt64]$rva -ge $start) -and ([UInt64]$rva -lt ($start+$extent))){
   $delta=[UInt64]$rva-$start
   if($delta -ge [UInt64]$section.raw_size){throw ("RVA points to virtual-only section data: 0x{0:X}" -f $rva)}
   $offset=[UInt64]$section.raw+$delta
   if($offset -ge [UInt64]$bytes.Length){throw ("RVA offset outside file: 0x{0:X}" -f $rva)}
   return [int]$offset
  }
 }
 throw ("Unmapped PE RVA 0x{0:X}" -f $rva)
}
function Get-RvaCString([byte[]]$bytes,[object[]]$sections,[UInt32]$rva){
 $offset=Get-RvaOffset $bytes $sections $rva
 $end=$offset
 while($end -lt $bytes.Length -and $bytes[$end] -ne 0){$end++}
 if($end -ge $bytes.Length){throw ("Unterminated PE string at RVA 0x{0:X}" -f $rva)}
 return [Text.Encoding]::ASCII.GetString($bytes,$offset,$end-$offset)
}
function PeSummary([string]$p){
 $b=[IO.File]::ReadAllBytes($p)
 if($b.Length -lt 512 -or $b[0] -ne 0x4D -or $b[1] -ne 0x5A){throw 'Invalid MZ image.'}
 $pe=[BitConverter]::ToInt32($b,0x3C)
 if($pe -lt 0 -or $pe+24 -gt $b.Length -or $b[$pe] -ne 0x50 -or $b[$pe+1] -ne 0x45 -or $b[$pe+2] -ne 0 -or $b[$pe+3] -ne 0){throw 'Invalid PE header.'}
 $machine=[BitConverter]::ToUInt16($b,$pe+4)
 $count=[BitConverter]::ToUInt16($b,$pe+6)
 $characteristics=[BitConverter]::ToUInt16($b,$pe+22)
 $optSize=[BitConverter]::ToUInt16($b,$pe+20)
 $opt=$pe+24
 $magic=[BitConverter]::ToUInt16($b,$opt)
 if($machine -ne 0x8664 -or $magic -ne 0x20B){throw 'Expected AMD64 PE32+.'}
 if($opt+$optSize -gt $b.Length){throw 'Optional header extends outside PE image.'}
 $entry=[BitConverter]::ToUInt32($b,$opt+16)
 $nDirs=[BitConverter]::ToUInt32($b,$opt+108)
 $map=@{0='export';1='import';3='exception';9='tls';11='bound_import';12='iat';13='delay_import';14='clr'}
 $dirs=@{}
 foreach($i in $map.Keys){
  if($nDirs -gt [int]$i){
   $dirs[$map[$i]]=@(
    [BitConverter]::ToUInt32($b,$opt+112+([int]$i*8)),
    [BitConverter]::ToUInt32($b,$opt+116+([int]$i*8))
   )
  }else{$dirs[$map[$i]]=@(0,0)}
 }
 $sections=@()
 $start=$opt+$optSize
 if($start+($count*40) -gt $b.Length){throw 'Section headers extend beyond file.'}
 for($i=0;$i -lt $count;$i++){
  $o=$start+$i*40
  $name=[Text.Encoding]::ASCII.GetString($b,$o,8).Trim([char]0)
  $vs=[BitConverter]::ToUInt32($b,$o+8)
  $va=[BitConverter]::ToUInt32($b,$o+12)
  $rs=[BitConverter]::ToUInt32($b,$o+16)
  $raw=[BitConverter]::ToUInt32($b,$o+20)
  if(([UInt64]$raw+[UInt64]$rs) -gt [UInt64]$b.Length){throw "Section $name raw range exceeds file."}
  $sections+= [pscustomobject]@{name=$name;virtual_size=$vs;rva=$va;raw_size=$rs;raw=$raw}
 }
 # Export table: retain names, ordinal indexes and target RVAs.
 $exports=@()
 $exportFunctions=0
 $exportNames=0
 $exportForwarders=0
 $exportRva=[UInt32]$dirs['export'][0]
 if($exportRva -ne 0 -and $dirs['export'][1] -ge 40){
  $eo=Get-RvaOffset $b $sections $exportRva
  $exportFunctions=[BitConverter]::ToUInt32($b,$eo+20)
  $exportNames=[BitConverter]::ToUInt32($b,$eo+24)
  $functionsRva=[BitConverter]::ToUInt32($b,$eo+28)
  $namesRva=[BitConverter]::ToUInt32($b,$eo+32)
  $ordinalsRva=[BitConverter]::ToUInt32($b,$eo+36)
  for($i=0;$i -lt $exportNames;$i++){
   $no=Get-RvaOffset $b $sections ([UInt32]([BitConverter]::ToUInt32($b,(Get-RvaOffset $b $sections $namesRva)+($i*4))))
   $nameEnd=$no
   while($nameEnd -lt $b.Length -and $b[$nameEnd] -ne 0){$nameEnd++}
   if($nameEnd -ge $b.Length){throw 'Unterminated PE export name.'}
   $name=[Text.Encoding]::ASCII.GetString($b,$no,$nameEnd-$no)
   $ordinalIndex=[BitConverter]::ToUInt16($b,(Get-RvaOffset $b $sections $ordinalsRva)+($i*2))
   if($ordinalIndex -ge $exportFunctions){throw "Export $name ordinal index outside function table."}
   $functionRva=[BitConverter]::ToUInt32($b,(Get-RvaOffset $b $sections $functionsRva)+($ordinalIndex*4))
   if($functionRva -ge $exportRva -and $functionRva -lt ($exportRva+[UInt32]$dirs['export'][1])){$exportForwarders++}
   $exports+= [pscustomobject]@{name=$name;ordinal_index=$ordinalIndex;function_rva=$functionRva}
  }
 }
 # Import table: parse every descriptor and every 64-bit thunk; group by DLL name.
 $importDescriptors=@()
 $importMap=@{}
 $importSymbolCount=0
 $importRva=[UInt32]$dirs['import'][0]
 if($importRva -ne 0){
  $io=Get-RvaOffset $b $sections $importRva
  $terminated=$false
  for($descriptor=0;$descriptor -lt 256;$descriptor++){
   $d=$io+($descriptor*20)
   if($d+20 -gt $b.Length){throw 'Import descriptor table exceeds file.'}
   $original=[BitConverter]::ToUInt32($b,$d)
   $timestamp=[BitConverter]::ToUInt32($b,$d+4)
   $forwarder=[BitConverter]::ToUInt32($b,$d+8)
   $nameRva=[BitConverter]::ToUInt32($b,$d+12)
   $firstThunk=[BitConverter]::ToUInt32($b,$d+16)
   if(($original -bor $timestamp -bor $forwarder -bor $nameRva -bor $firstThunk) -eq 0){$terminated=$true;break}
   if($nameRva -eq 0 -or $firstThunk -eq 0){throw 'Import descriptor has missing DLL name or IAT.'}
   $dllName=Get-RvaCString $b $sections $nameRva
   $thunkRva=if($original -ne 0){[UInt32]$original}else{[UInt32]$firstThunk}
   $thunkOffset=Get-RvaOffset $b $sections $thunkRva
   $symbols=@()
   for($index=0;$index -lt 65536;$index++){
    $at=$thunkOffset+($index*8)
    if($at+8 -gt $b.Length){throw "Import thunk table for $dllName exceeds file."}
    $value=[BitConverter]::ToUInt64($b,$at)
    if($value -eq 0){break}
    $ordinalMask=[UInt64]::Parse('9223372036854775808')
    if(($value -band $ordinalMask) -ne 0){
     $symbol='#'+([UInt16]($value -band 0xFFFF)).ToString()
    }else{
     $byName=Get-RvaOffset $b $sections ([UInt32]$value)
     if($byName+2 -ge $b.Length){throw 'Import-by-name record exceeds file.'}
     $symbolEnd=$byName+2
     while($symbolEnd -lt $b.Length -and $b[$symbolEnd] -ne 0){$symbolEnd++}
     if($symbolEnd -ge $b.Length){throw 'Unterminated imported symbol name.'}
     $symbol=[Text.Encoding]::ASCII.GetString($b,$byName+2,$symbolEnd-($byName+2))
    }
    $symbols+= $symbol
    $importSymbolCount++
   }
   if(-not $importMap.ContainsKey($dllName)){$importMap[$dllName]=@()}
   $importMap[$dllName]+=$symbols
   $importDescriptors+= [pscustomobject]@{module=$dllName;symbols=$symbols}
  }
  if(-not $terminated){throw 'Import descriptor table has no null terminator within 256 entries.'}
 }
 $imports=@()
 foreach($moduleName in ($importMap.Keys | Sort-Object)){
  $uniqueSymbols=@($importMap[$moduleName] | Sort-Object -Unique)
  $imports+= [pscustomobject]@{module=$moduleName;symbols=$uniqueSymbols}
 }
 $idata=$sections | Where-Object name -eq '.idata' | Select-Object -First 1
 $idataBytes=0
 $idataZero=$false
 $idataSha=$null
 if($null -ne $idata){
  $idataData=$b[[int]$idata.raw..([int]($idata.raw+$idata.raw_size-1))]
  $idataBytes=$idataData.Length
  $idataZero=($idataData | Where-Object {$_ -ne 0} | Measure-Object).Count -eq 0
  $h=[Security.Cryptography.SHA256]::Create()
  try{$idataSha=([BitConverter]::ToString($h.ComputeHash([byte[]]$idataData))).Replace('-','').ToLowerInvariant()}
  finally{$h.Dispose()}
 }
 $exceptionSize=[UInt32]$dirs['exception'][1]
 if(($exceptionSize%12)-ne 0){$runtimeFunctions=-1}else{$runtimeFunctions=[int]($exceptionSize/12)}
 return [pscustomobject]@{
  path=$p;bytes=$b.Length;sha256=(HashFile $p)
  machine=('0x{0:X4}' -f $machine);pe32_plus=($magic -eq 0x20B)
  image_is_dll=(($characteristics -band 0x2000)-ne 0)
  sections=@($sections | ForEach-Object name);section_count=$count
  entrypoint_rva=('0x{0:X}' -f $entry)
  directories=$dirs
  export_function_count=$exportFunctions;export_name_count=$exportNames
  exports=@($exports | ForEach-Object name)
  export_forwarder_count=$exportForwarders
  import_descriptor_count=$importDescriptors.Count
  import_symbol_count=$importSymbolCount
  imports=$imports
  idata_raw_bytes=$idataBytes;idata_all_zero=$idataZero;idata_sha256=$idataSha
  exception_directory_size=$exceptionSize;runtime_function_count=$runtimeFunctions
 }
}
function NegativeCompile([string]$name,[string]$text,[string]$kind,[string]$build){
 $src=Join-Path $build ($name+'.sharnou');$out=Join-Path $build ($name+'.out');$log=Join-Path $build ($name+'.log')
 [IO.File]::WriteAllText($src,$text,[Text.UTF8Encoding]::new($false));$old=Get-Location;$rejected=$false;$detail=''
 try{Set-Location $CompilerRoot;try{$lines=& $compiler -Source $src -Output $out -OutputKind $kind *>&1;$lines|Out-File -LiteralPath $log -Encoding utf8;$detail=$lines -join [Environment]::NewLine;if(-not(Test-Path -LiteralPath $out -PathType Leaf)){$rejected=$true}}catch{$rejected=$true;$detail=$_.Exception.Message;$_|Out-String|Out-File -LiteralPath $log -Encoding utf8}}
 finally{Set-Location $old}
 if(Test-Path -LiteralPath $out){Remove-Item -LiteralPath $out -Force;$rejected=$false}
 Check "$name rejected without output" $rejected $detail
 return [pscustomobject]@{source=$src;sha256=(HashFile $src);log=$log}
}

$null=New-Item -ItemType Directory -Force -Path $EvidenceRoot
$build=Join-Path $EvidenceRoot 'native-probes';$nullRoot=Join-Path $EvidenceRoot 'null-observation';$null=New-Item -ItemType Directory -Force -Path $build
$script:checks=[Collections.Generic.List[object]]::new();$script:allocs=[Collections.Generic.List[IntPtr]]::new();$module=[IntPtr]::Zero
try{
 $head=GitValue $CompilerRoot @('rev-parse','HEAD')
 Check 'Pinned compiler HEAD' ($head -eq $Pin) "actual=$head"
 $stageBlob=GitValue $CompilerRoot @('rev-parse','HEAD:Stage0/SharnouCompiler.ps1')
 $abiBlob=GitValue $CompilerRoot @('rev-parse','HEAD:Tests/Test-StringPointerLengthAbi.ps1')
 Check 'Stage0 compiler Git blob pin' ($stageBlob -eq '23d0dd2a99093f25abae5cc4bf1829f7f0e6a469') $stageBlob
 Check 'String pointer/length ABI test Git blob pin' ($abiBlob -eq '2493ace307478e5bdbef105caf002d1b021253ae') $abiBlob

 $oldSha=$env:GITHUB_SHA;$oldRepo=$env:GITHUB_REPOSITORY
 try{$env:GITHUB_SHA=$Pin;$env:GITHUB_REPOSITORY='Sharnou/Sharnou-Compiler';& $nullTest -EvidenceRoot $nullRoot}
 finally{$env:GITHUB_SHA=$oldSha;$env:GITHUB_REPOSITORY=$oldRepo}
 $nullZip=Join-Path $nullRoot 'StringNullObservation-Candidate.zip'
 if(-not(Test-Path -LiteralPath $nullZip -PathType Leaf)){throw 'Pinned null observation script produced no evidence package.'}
 Check 'Existing null-state native evidence package created' $true (HashFile $nullZip)

 $dll=Join-Path $build 'Sharnou.dll';$exe=Join-Path $build 'B3A0-ControlFlow-32.exe'
 Compile $ProbeSource $dll 'DynamicLibrary' (Join-Path $build 'probe-compile.log')
 Compile $ControlFlowSource $exe 'Executable' (Join-Path $build 'control-flow-compile.log')
 $null=VerifyPe $dll 'DynamicLibrary' (Join-Path $build 'probe-pe.log')
 $null=VerifyPe $exe 'Executable' (Join-Path $build 'control-pe.log')
 $dllPe=PeSummary $dll;$exePe=PeSummary $exe
 Check 'Generated probe DLL AMD64 PE32+ with embedded unwind records' ($dllPe.pe32_plus -and $dllPe.image_is_dll -and $dllPe.runtime_function_count -gt 0 -and $dllPe.exception_directory_size -eq ($dllPe.runtime_function_count*12)) ($dllPe|ConvertTo-Json -Depth 8 -Compress)
 $zeroDirs=$true
 foreach($n in @('import','iat','tls','bound_import','delay_import','clr')){if($dllPe.directories[$n][0] -ne 0 -or $dllPe.directories[$n][1] -ne 0){$zeroDirs=$false}}
 Check 'Probe DLL import/IAT/TLS/bound/delay/CLR directories are zero' ($zeroDirs -and $dllPe.import_symbol_count -eq 0 -and $dllPe.idata_all_zero -and $dllPe.idata_raw_bytes -eq 512) ($dllPe|ConvertTo-Json -Depth 8 -Compress)
 $expectedExports=@('B3A0Add','B3A0AddOverflow','B3A0CommitResult','B3A0CopySpan','B3A0Multiply','B3A0MultiplyOverflow','B3A0PrepareResponse','B3A0ReadByte','B3A0ScratchProbe','B3A0StringIsNull','B3A0StringLength','B3A0SumSpan','B3A0WriteByte' | Sort-Object)
 $actualExports=@($dllPe.exports | Sort-Object)
 Check 'Probe DLL exports exactly the 13 declared two-String entrypoints' (
  $dllPe.export_function_count -eq 13 -and $dllPe.export_name_count -eq 13 -and
  $dllPe.export_forwarder_count -eq 0 -and (($actualExports -join '|') -eq ($expectedExports -join '|'))
 ) ($actualExports -join ',')
 Check 'Control executable is AMD64 PE32+ with embedded unwind records' ($exePe.pe32_plus -and -not $exePe.image_is_dll -and $exePe.runtime_function_count -gt 0 -and $exePe.exception_directory_size -eq ($exePe.runtime_function_count*12)) ($exePe|ConvertTo-Json -Depth 8 -Compress)
 $expectedImports=@(
  'KERNEL32.dll!GetStdHandle','KERNEL32.dll!WriteFile','KERNEL32.dll!ExitProcess',
  'KERNEL32.dll!CreateFileA','KERNEL32.dll!GetFileSizeEx','KERNEL32.dll!ReadFile',
  'KERNEL32.dll!CloseHandle','KERNEL32.dll!GetModuleHandleA','KERNEL32.dll!CreateThread',
  'KERNEL32.dll!WaitForSingleObject','KERNEL32.dll!CreateMutexA','KERNEL32.dll!ReleaseMutex',
  'KERNEL32.dll!QueryPerformanceCounter','KERNEL32.dll!QueryPerformanceFrequency',
  'USER32.dll!wsprintfA','USER32.dll!CreateWindowExA','USER32.dll!ShowWindow',
  'USER32.dll!UpdateWindow','USER32.dll!PeekMessageA','USER32.dll!TranslateMessage',
  'USER32.dll!DispatchMessageA','USER32.dll!DestroyWindow','USER32.dll!IsWindow',
  'D3D11.dll!D3D11CreateDeviceAndSwapChain','DXGI.dll!CreateDXGIFactory'
 )
 $actualImports=@()
 foreach($record in $exePe.imports){foreach($symbol in $record.symbols){$actualImports+=("$($record.module)!$symbol")}}
 $expectedImports=@($expectedImports | ForEach-Object {$_.ToLowerInvariant()} | Sort-Object)
 $actualImports=@($actualImports | ForEach-Object {$_.ToLowerInvariant()} | Sort-Object)
 Check 'Control executable full import table equals pinned Windows runtime allow-list' (
  $exePe.import_symbol_count -eq 25 -and (($actualImports -join '|') -eq ($expectedImports -join '|')) -and
  $exePe.imports.Count -eq 4
 ) ($actualImports -join ',')
 Check 'Control executable has no TLS/bound/delay/CLR directories' (
  @('tls','bound_import','delay_import','clr') | Where-Object {
   $exePe.directories[$_][0] -ne 0 -or $exePe.directories[$_][1] -ne 0
  } | Measure-Object | ForEach-Object Count | ForEach-Object { $_ -eq 0 }
 ) ($exePe.directories|ConvertTo-Json -Compress)
 $out=@(& $exe 2>&1);$exit=$LASTEXITCODE;$lines=@($out|ForEach-Object{"$($_)".Trim()}|Where-Object{$_ -ne ''})
 $lines|Out-File -LiteralPath (Join-Path $build 'control-flow-stdout.txt') -Encoding utf8
 Check '32 nested branches, 96 locals and 512 loop exact output' ($exit -eq 0 -and ($lines -join '|') -eq '1|288|130816|528|B3A0_CONTROL_FLOW_PASS') "exit=$exit output=$($lines -join '|')"

 $delegate=NewPairDelegate;$load=[object[]]::new(1);$load[0]=$dll
 $isolatedDirectory=Join-Path $build 'isolated-load'
 $null=New-Item -ItemType Directory -Force -Path $isolatedDirectory
 $isolatedDll=Join-Path $isolatedDirectory 'Sharnou.dll'
 Copy-Item -LiteralPath $dll -Destination $isolatedDll -Force
 $isolatedEntries=@(Get-ChildItem -LiteralPath $isolatedDirectory -Force)
 Check 'Isolated runtime-load directory contains only the PE image, no sidecars' (
  $isolatedEntries.Count -eq 1 -and $isolatedEntries[0].Name -eq 'Sharnou.dll'
 ) ($isolatedEntries.Name -join ',')
 $module=[IntPtr][Runtime.InteropServices.NativeLibrary]::Load([string]$isolatedDll)
 if($module -eq [IntPtr]::Zero){throw 'Could not load isolated A0 probe DLL.'}
 $calls=@{}
 foreach($n in @('B3A0StringIsNull','B3A0StringLength','B3A0ReadByte','B3A0WriteByte','B3A0SumSpan','B3A0CopySpan','B3A0ScratchProbe','B3A0AddOverflow','B3A0Add','B3A0MultiplyOverflow','B3A0Multiply','B3A0PrepareResponse','B3A0CommitResult')){$calls[$n]=ExportCall $module $delegate $n}
 $dummy=NewSpan 1 0
 Check '64-bit host can allocate spans above 4 GiB' ($dummy.Pointer.ToInt64() -gt [UInt32]::MaxValue) ("0x{0:X}" -f $dummy.Pointer.ToInt64())
 $empty=NewSpan 0 0;$text=NewSpan 4 0;SetSpan $text ([byte[]](65,66,67,68))
 $nullSpan=[pscustomobject]@{Pointer=[IntPtr]::Zero;Length=0}
 Check 'Null pointer distinct from non-null empty string' ((PairCall $calls['B3A0StringIsNull'] $nullSpan $dummy)-eq 1 -and (PairCall $calls['B3A0StringIsNull'] $empty $dummy)-eq 0) ''
 Check 'String byte length follows supplied span' ((PairCall $calls['B3A0StringLength'] $text $dummy)-eq 4 -and (PairCall $calls['B3A0StringLength'] $empty $dummy)-eq 0) ''
 $read=NewSpan 32 0;$bytes=[byte[]]::new(32)
 for($i=0;$i -lt 32;$i++){$bytes[$i]=[byte](($i*7+3)%256)}
 $bytes[0]=17;$bytes[15]=31;$bytes[16]=33;$bytes[31]=255;SetSpan $read $bytes
 foreach($pair in @(@(0,17),@(15,31),@(16,33),@(31,255))){$argSpan=IntArgs @([int]$pair[0]);$v=PairCall $calls['B3A0ReadByte'] $read $argSpan;Check "Read index $($pair[0])" ($v -eq $pair[1]) "actual=$v"}
 foreach($idx in @(-1,32,2147483647)){$argSpan=IntArgs @([int]$idx);$v=PairCall $calls['B3A0ReadByte'] $read $argSpan;Check "Reject read index $idx" ($v -eq -1) "actual=$v"}
 Guard $read 'Read span'
 $write=NewSpan 32 0xCC;$argSpan=IntArgs @([int]31,[int]201);$v=PairCall $calls['B3A0WriteByte'] $write $argSpan
 Check 'Valid byte write' ($v -eq 1 -and [Runtime.InteropServices.Marshal]::ReadByte($write.Pointer,31)-eq 201) "return=$v"
 foreach($bad in @(@(-1,7),@(32,7),@(0,256),@(0,-1))){
  $before=SpanBytes $write;$argSpan=IntArgs @([int]$bad[0],[int]$bad[1]);$v=PairCall $calls['B3A0WriteByte'] $write $argSpan
  Check "Reject byte write $($bad[0])/$($bad[1]) without mutation" ($v -eq -1 -and (EqualBytes $before (SpanBytes $write))) "return=$v"
 }
 Guard $write 'Write span'
 $tableBytes=[byte[]]::new(512);$sumExpected=0
 for($i=0;$i -lt 512;$i++){$tableBytes[$i]=[byte](($i*13+17)%251);$sumExpected += [int]$tableBytes[$i]}
 $table=NewSpan 512 0;SetSpan $table $tableBytes;$sum=PairCall $calls['B3A0SumSpan'] $table $dummy
 Check '512-byte streaming table scan' ($sum -eq $sumExpected) "actual=$sum expected=$sumExpected"
 Guard $table 'Table span'
 $src=NewSpan 32 0;$srcBytes=[byte[]]::new(32)
 for($i=0;$i -lt 32;$i++){$srcBytes[$i]=[byte](255-$i)}
 SetSpan $src $srcBytes;$dest=NewSpan 32 0xCC;$copied=PairCall $calls['B3A0CopySpan'] $src $dest
 Check 'Same-length projection exact bytes' ($copied -eq 32 -and (EqualBytes (SpanBytes $dest) $srcBytes)) "return=$copied"
 Check 'Projection preserves source bytes' (EqualBytes (SpanBytes $src) $srcBytes) ''
 Guard $src 'Projection source';Guard $dest 'Projection target'
 $short=NewSpan 31 0xCC;$before=SpanBytes $short;$v=PairCall $calls['B3A0CopySpan'] $src $short
 Check 'Short output fails before writing' ($v -eq -3 -and (EqualBytes $before (SpanBytes $short))) "return=$v"
 $v=PairCall $calls['B3A0CopySpan'] $src $src
 Check 'Exact in-place alias stability' ($v -eq 32 -and (EqualBytes (SpanBytes $src) $srcBytes)) "return=$v"
 foreach($case in @(@(4096,169,4095,169),@(4096,169,4096,-1),@(4097,169,0,-1),@(16,256,0,-1))){
  $argSpan=IntArgs @([int]$case[0],[int]$case[1],[int]$case[2]);$v=PairCall $calls['B3A0ScratchProbe'] $argSpan $dummy
  Check "Scratch $($case[0])/$($case[1])/$($case[2])" ($v -eq $case[3]) "actual=$v expected=$($case[3])"
 }
 $addCases=@(
  [pscustomobject]@{a=[int]::MaxValue;b=1;o=1;v=$null},
  [pscustomobject]@{a=[int]::MinValue;b=-1;o=1;v=$null},
  [pscustomobject]@{a=[int]::MaxValue;b=-1;o=0;v=2147483646},
  [pscustomobject]@{a=[int]::MinValue;b=1;o=0;v=-2147483647},
  [pscustomobject]@{a=10;b=-10;o=0;v=0},
  [pscustomobject]@{a=-30;b=20;o=0;v=-10}
 )
 foreach($c in $addCases){$argSpan=IntArgs @([int]$c.a,[int]$c.b);$o=PairCall $calls['B3A0AddOverflow'] $argSpan $dummy;Check "Add overflow $($c.a)/$($c.b)" ($o -eq $c.o) "actual=$o";if($c.o -eq 0){$v=PairCall $calls['B3A0Add'] $argSpan $dummy;Check "Add result $($c.a)/$($c.b)" ($v -eq $c.v) "actual=$v expected=$($c.v)"}}
 $mulCases=@(
  [pscustomobject]@{a=[int]::MaxValue;b=2;o=1;v=$null},
  [pscustomobject]@{a=[int]::MinValue;b=-1;o=1;v=$null},
  [pscustomobject]@{a=46340;b=46340;o=0;v=2147395600},
  [pscustomobject]@{a=46341;b=46341;o=1;v=$null},
  [pscustomobject]@{a=[int]::MinValue;b=1;o=0;v=[int]::MinValue},
  [pscustomobject]@{a=[int]::MinValue;b=0;o=0;v=0},
  [pscustomobject]@{a=-46340;b=-46340;o=0;v=2147395600},
  [pscustomobject]@{a=-46341;b=-46341;o=1;v=$null},
  [pscustomobject]@{a=-2147483647;b=-1;o=0;v=[int]::MaxValue}
 )
 foreach($c in $mulCases){$argSpan=IntArgs @([int]$c.a,[int]$c.b);$o=PairCall $calls['B3A0MultiplyOverflow'] $argSpan $dummy;Check "Multiply overflow $($c.a)/$($c.b)" ($o -eq $c.o) "actual=$o";if($c.o -eq 0){$v=PairCall $calls['B3A0Multiply'] $argSpan $dummy;Check "Multiply result $($c.a)/$($c.b)" ($v -eq $c.v) "actual=$v expected=$($c.v)"}}
 $response=NewSpan 39 0xA5;$argSpan=IntArgs @([int]38);$before=SpanBytes $response;$v=PairCall $calls['B3A0PrepareResponse'] $response $argSpan
 Check 'Response capacity below required makes no writes' ($v -eq -1 -and (EqualBytes $before (SpanBytes $response))) "return=$v"
 $argSpan=IntArgs @([int]39);$v=PairCall $calls['B3A0PrepareResponse'] $response $argSpan;$expected=[byte[]]@(0x53,0x48,0x50,0x31,0x24,0,0,0,0xA5,0xA5,0xA5,0xA5,0x18,0,0,0,7,0,0,0,2,0,0,0,1,0,0,0,3,0,0,0,0x27,0,0,0,0x65,0x72,0x72)
 Check 'Response header commits payload before result code' ($v -eq 1 -and (EqualBytes (SpanBytes $response) $expected)) "return=$v"
 $argSpan=IntArgs @([int]4100);$v=PairCall $calls['B3A0CommitResult'] $response $argSpan;$final=[byte[]]@(0x53,0x48,0x50,0x31,0x24,0,0,0,4,0x10,0,0,0x18,0,0,0,7,0,0,0,2,0,0,0,1,0,0,0,3,0,0,0,0x27,0,0,0,0x65,0x72,0x72)
 Check 'Exact final SHP1-like response after ResultCode commit' ($v -eq 1 -and (EqualBytes (SpanBytes $response) $final)) "return=$v"
 Guard $response 'Response'
 $negativeSrc=Join-Path $build 'B3A0-Negative-Arity.sharnou';$negativeOut=Join-Path $build 'B3A0-Negative-Arity.exe';$negativeLog=Join-Path $build 'B3A0-Negative-Arity.log'
 [IO.File]::WriteAllText($negativeSrc,'fn B3A0Bad(string s) { return sh_span_read_u8_at(s); }'+[Environment]::NewLine+'print(B3A0Bad("x"));',[Text.UTF8Encoding]::new($false))
 $old=Get-Location;$rejected=$false
 try{Set-Location $CompilerRoot;try{$lines=& $compiler -Source $negativeSrc -Output $negativeOut -OutputKind Executable *>&1;$lines|Out-File -LiteralPath $negativeLog -Encoding utf8;if(-not(Test-Path -LiteralPath $negativeOut)){$rejected=$true}}catch{$rejected=$true;$_|Out-String|Out-File -LiteralPath $negativeLog -Encoding utf8}}
 finally{Set-Location $old}
 if(Test-Path -LiteralPath $negativeOut){Remove-Item -LiteralPath $negativeOut -Force;$rejected=$false}
 Check 'Compiler rejects incorrect intrinsic arity' $rejected (HashFile $negativeSrc)
 $negativeSrc2=Join-Path $build 'B3A0-Negative-Export-ABI.sharnou';$negativeOut2=Join-Path $build 'B3A0-Negative-Export-ABI.dll';$negativeLog2=Join-Path $build 'B3A0-Negative-Export-ABI.log'
 [IO.File]::WriteAllText($negativeSrc2,'export fn B3A0BadExport(string a, string b, string c) { return 0; }',[Text.UTF8Encoding]::new($false))
 $old=Get-Location;$rejected2=$false
 try{Set-Location $CompilerRoot;try{$lines=& $compiler -Source $negativeSrc2 -Output $negativeOut2 -OutputKind DynamicLibrary *>&1;$lines|Out-File -LiteralPath $negativeLog2 -Encoding utf8;if(-not(Test-Path -LiteralPath $negativeOut2)){$rejected2=$true}}catch{$rejected2=$true;$_|Out-String|Out-File -LiteralPath $negativeLog2 -Encoding utf8}}
 finally{Set-Location $old}
 if(Test-Path -LiteralPath $negativeOut2){Remove-Item -LiteralPath $negativeOut2 -Force;$rejected2=$false}
 Check 'Compiler rejects non-two-String export signature' $rejected2 (HashFile $negativeSrc2)

 Copy-Item -LiteralPath $ProbeSource -Destination (Join-Path $EvidenceRoot 'B3A0-Probes.sharnou') -Force
 Copy-Item -LiteralPath $ControlFlowSource -Destination (Join-Path $EvidenceRoot 'B3A0-ControlFlow-32.sharnou') -Force
 Copy-Item -LiteralPath $dll -Destination (Join-Path $EvidenceRoot 'Sharnou.dll') -Force
 Copy-Item -LiteralPath $exe -Destination (Join-Path $EvidenceRoot 'B3A0-ControlFlow-32.exe') -Force
 Copy-Item -LiteralPath $nullZip -Destination (Join-Path $EvidenceRoot 'StringNullObservation-Candidate.zip') -Force
 $rows=$script:checks.ToArray();$passed=@($rows|Where-Object result -eq 'PASS').Count;$failed=@($rows|Where-Object result -eq 'FAIL').Count
 $report=[ordered]@{
  schema='sharnou-rea61b3-b3-a0-capability-qualification/1';disposition='PASS'
  runner=[ordered]@{os=$env:RUNNER_OS;arch=$env:RUNNER_ARCH;name=$env:RUNNER_NAME;run_id=$env:GITHUB_RUN_ID;attempt=$env:GITHUB_RUN_ATTEMPT;engine_commit=$env:GITHUB_SHA;compiler_commit=$head}
  compiler=[ordered]@{repository='Sharnou/Sharnou-Compiler';commit=$head;stage0_blob=$stageBlob;abi_test_blob=$abiBlob;stage0_sha256=(HashFile $compiler);null_test_sha256=(HashFile $nullTest)}
  outputs=[ordered]@{probe_dll=$dllPe;control_executable=$exePe}
  check_count=$rows.Count;pass_count=$passed;fail_count=$failed;checks=$rows
  features=@(
   [pscustomobject]@{name='Null and empty string pointer distinction';status='PROVEN'},
   [pscustomobject]@{name='Explicit byte string length';status='PROVEN'},
   [pscustomobject]@{name='Bounded arbitrary byte reads/writes';status='PROVEN'},
   [pscustomobject]@{name='512-byte fixed table streaming';status='PROVEN'},
   [pscustomobject]@{name='Same-length projection and source immutability';status='PROVEN'},
   [pscustomobject]@{name='Checked signed Int32 add/multiply';status='PROVEN'},
   [pscustomobject]@{name='Bounded 4 KiB scratch memory';status='PROVEN'},
   [pscustomobject]@{name='32 nested branches and 96 locals';status='PROVEN'},
   [pscustomobject]@{name='Byte-level response field writes and final commit';status='PROVEN'},
   [pscustomobject]@{name='Builtin arity and export ABI negative diagnostics';status='PROVEN'}
  )
  limitations=@('The probe DLL is a fresh A0 test product; E4-C was never loaded or invoked.','No SHNP1 production source is implemented.','Unprobed arrays, records, bitwise operators, 64-bit arithmetic, recursion and heap allocation are not assumed.')
 }
 $reportPath=Join-Path $EvidenceRoot 'B3A0-Capability-Report.json';$report|ConvertTo-Json -Depth 12|Set-Content -LiteralPath $reportPath -Encoding utf8
 $manifest=@()
 foreach($f in (Get-ChildItem -LiteralPath $EvidenceRoot -File -Recurse|Sort-Object FullName)){$rel=$f.FullName.Substring($EvidenceRoot.Length).TrimStart('\','/');$manifest+=('{0}  {1}  {2}' -f $f.Length,(HashFile $f.FullName),$rel)}
 $manifest|Set-Content -LiteralPath (Join-Path $EvidenceRoot 'B3A0-SHA256SUMS.txt') -Encoding utf8
 if($failed -ne 0 -or $passed -ne $rows.Count){throw 'One or more A0 checks failed.'}
 $zip=Join-Path (Split-Path $EvidenceRoot -Parent) 'REA6.1B.3-B3-A0-Capability-Evidence.zip'
 if(Test-Path -LiteralPath $zip){Remove-Item -LiteralPath $zip -Force}
 [IO.Compression.ZipFile]::CreateFromDirectory($EvidenceRoot,$zip,[IO.Compression.CompressionLevel]::Optimal,$false)
 Write-Host ("B3-A0 PASS {0}/{1}; evidence={2}" -f $passed,$rows.Count,$zip) -ForegroundColor Green
} finally {
 if($module -ne [IntPtr]::Zero){try{[Runtime.InteropServices.NativeLibrary]::Free($module)}catch{}}
 foreach($p in $script:allocs){if($p -ne [IntPtr]::Zero){try{[Runtime.InteropServices.Marshal]::FreeHGlobal($p)}catch{}}}
}
