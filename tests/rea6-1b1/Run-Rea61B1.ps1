[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$CompilerRoot,[Parameter(Mandatory=$true)][string]$EngineRoot,[Parameter(Mandatory=$true)][string]$EvidenceRoot)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$CompilerRoot=[IO.Path]::GetFullPath($CompilerRoot);$EngineRoot=[IO.Path]::GetFullPath($EngineRoot);$EvidenceRoot=[IO.Path]::GetFullPath($EvidenceRoot)
$root=Join-Path $EvidenceRoot 'candidate';$logs=Join-Path $root 'logs';$suiteDir=Join-Path $root 'suites'
New-Item -ItemType Directory -Path $root,$logs,$suiteDir -Force|Out-Null
$pin='2ab1ff8b90d4329e3b784ea023d3b3f8179e4794';$engineBase='4f9da4f6d8764bb51f3ec5fe31350a9afbc51805'
$fixturePath=Join-Path $root 'probe-source.sharnou';$dllPath=Join-Path $root 'SharnouRea61B1HostProbe.dll';$zipPath=Join-Path $EvidenceRoot 'REA6.1B.1-Candidate.zip'
$allocs=[Collections.Generic.List[IntPtr]]::new();$module=[IntPtr]::Zero;$interop=$null
function HashBytes([byte[]]$b){$s=[Security.Cryptography.SHA256]::Create();try{return ([BitConverter]::ToString($s.ComputeHash($b))).Replace('-','').ToLowerInvariant()}finally{$s.Dispose()}}
function HashFile([string]$p){return (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash.ToLowerInvariant()}
function GitValue([string]$repo,[string[]]$gitArgs){$v=& git -C $repo @gitArgs;if($LASTEXITCODE-ne 0){throw ('git failed: '+($gitArgs -join ' '))};return ([string]$v).Trim()}
function U16([byte[]]$b,[int]$o){if($o-lt 0 -or ($o+2)-gt $b.Length){throw 'PE U16 bounds'};return [BitConverter]::ToUInt16($b,$o)}
function U32([byte[]]$b,[int]$o){if($o-lt 0 -or ($o+4)-gt $b.Length){throw 'PE U32 bounds'};return [BitConverter]::ToUInt32($b,$o)}
function RvaOff([uint64]$r,[uint64]$n,$ss,[int]$len){foreach($s in $ss){if($r-ge $s.rva -and ($r+$n)-le ($s.rva+$s.raw_size)){$p=[uint64]$s.raw_pointer+($r-[uint64]$s.rva);if(($p+$n)-gt [uint64]$len){throw 'RVA out of bounds'};return [int]$p}};throw 'RVA lacks raw backing'}
function PeAudit([byte[]]$b){
 if($b.Length-lt 512 -or $b[0]-ne 0x4D -or $b[1]-ne 0x5A){throw 'MZ invalid'};$pe=[int](U32 $b 0x3C)
 if($pe-lt 0 -or ($pe+24)-gt $b.Length -or $b[$pe]-ne 0x50 -or $b[$pe+1]-ne 0x45 -or $b[$pe+2]-ne 0 -or $b[$pe+3]-ne 0){throw 'PE signature invalid'}
 $mach=U16 $b ($pe+4);$n=U16 $b ($pe+6);$os=U16 $b ($pe+20);$ch=U16 $b ($pe+22);$op=$pe+24
 if($os-lt 240 -or ($op+$os)-gt $b.Length -or (U16 $b $op)-ne 0x20B -or (U32 $b ($op+108))-lt 16){throw 'PE32+ or data directories invalid'}
 $tab=$op+$os;if(($tab+$n*40)-gt $b.Length){throw 'Section table truncated'};$ss=@()
 for($i=0;$i-lt $n;$i++){$h=$tab+$i*40;$raw=[uint64](U32 $b ($h+16));$ptr=[uint64](U32 $b ($h+20));if(($ptr+$raw)-gt [uint64]$b.Length){throw 'Section exceeds file'};$ss+= [pscustomobject]@{name=[Text.Encoding]::ASCII.GetString($b,$h,8).Trim([char[]]@(0));rva=[uint64](U32 $b ($h+12));raw_size=$raw;raw_pointer=$ptr;flags=[uint32](U32 $b ($h+36))}}
 $er=[uint64](U32 $b ($op+112));$es=[uint64](U32 $b ($op+116));if($er-eq 0 -or $es-lt 40){throw 'Export directory missing'};$eo=RvaOff $er 40 $ss $b.Length
 $fc=U32 $b ($eo+20);$nc=U32 $b ($eo+24);if($fc-gt 4096 -or $nc-gt 4096){throw 'Export count bound'}
 $fo=RvaOff ([uint64](U32 $b ($eo+28))) ([uint64](4*$fc)) $ss $b.Length;$no=RvaOff ([uint64](U32 $b ($eo+32))) ([uint64](4*$nc)) $ss $b.Length;$oo=RvaOff ([uint64](U32 $b ($eo+36))) ([uint64](2*$nc)) $ss $b.Length
 $ex=@()
 for($i=0;$i-lt $nc;$i++){$nr=[uint64](U32 $b ($no+4*$i));$np=RvaOff $nr 1 $ss $b.Length;$lim=$b.Length;foreach($s in $ss){if($nr-ge $s.rva -and $nr-lt ($s.rva+$s.raw_size)){$lim=[int]($s.raw_pointer+$s.raw_size);break}};$end=$np;while($end-lt $lim -and $b[$end]-ne 0){$end++};if($end-eq $lim){throw 'Export name unterminated'};$name=[Text.Encoding]::ASCII.GetString($b,$np,$end-$np);$oi=U16 $b ($oo+2*$i);if($oi-ge $fc){throw 'Ordinal invalid'};$fr=[uint64](U32 $b ($fo+4*$oi));if($fr-ge $er -and $fr-lt ($er+$es)){throw 'Forwarded export'};$sec='';foreach($s in $ss){if($fr-ge $s.rva -and $fr-lt ($s.rva+$s.raw_size) -and ($s.flags-band 0x20000000)){$sec=$s.name;break}};if(-not $sec){throw 'Export target not executable'};$ex+= [pscustomobject]@{name=$name;ordinal=$oi+1;section=$sec}}
 return [pscustomobject]@{bytes=$b.Length;sha256=(HashBytes $b);machine=('0x{0:X4}' -f $mach);magic=('0x{0:X4}' -f (U16 $b $op));is_dll=[bool]($ch-band 0x2000);exports=$ex;function_count=$fc;name_count=$nc;import_rva=(U32 $b ($op+120));import_size=(U32 $b ($op+124));delay_rva=(U32 $b ($op+216));delay_size=(U32 $b ($op+220));clr_rva=(U32 $b ($op+224));clr_size=(U32 $b ($op+228))}
}
function NewAsm([string]$n){$an=[Reflection.AssemblyName]::new($n);$m=[Reflection.Emit.AssemblyBuilder].GetMethod('DefineDynamicAssembly',[Reflection.BindingFlags]::Public -bor [Reflection.BindingFlags]::Static,$null,[Type[]]@([Reflection.AssemblyName],[Reflection.Emit.AssemblyBuilderAccess]),$null);if($null-ne $m){return $m.Invoke($null,[object[]]@($an,[Reflection.Emit.AssemblyBuilderAccess]::Run))};return [AppDomain]::CurrentDomain.DefineDynamicAssembly($an,[Reflection.Emit.AssemblyBuilderAccess]::Run)}
function NewInterop{$a=NewAsm 'B1Interop';$m=$a.DefineDynamicModule('N');$t=$m.DefineType('Native',[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Abstract -bor [Reflection.TypeAttributes]::Sealed);$pa=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::Static -bor [Reflection.MethodAttributes]::PinvokeImpl;$pr=[Reflection.MethodImplAttributes]::PreserveSig
 $x=$t.DefinePInvokeMethod('LoadLibraryW','kernel32.dll','LoadLibraryW',$pa,[Reflection.CallingConventions]::Standard,[IntPtr],[Type[]]@([string]),[Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::Unicode);$x.SetImplementationFlags($x.GetMethodImplementationFlags()-bor $pr)
 $x=$t.DefinePInvokeMethod('GetProcAddress','kernel32.dll','GetProcAddress',$pa,[Reflection.CallingConventions]::Standard,[IntPtr],[Type[]]@([IntPtr],[string]),[Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::Ansi);$x.SetImplementationFlags($x.GetMethodImplementationFlags()-bor $pr)
 $x=$t.DefinePInvokeMethod('FreeLibrary','kernel32.dll','FreeLibrary',$pa,[Reflection.CallingConventions]::Standard,[bool],[Type[]]@([IntPtr]),[Runtime.InteropServices.CallingConvention]::Winapi,[Runtime.InteropServices.CharSet]::None);$x.SetImplementationFlags($x.GetMethodImplementationFlags()-bor $pr);return $t.CreateType()}
function NewDelegate{$a=NewAsm 'B1Delegate';$m=$a.DefineDynamicModule('D');$t=$m.DefineType('ExportDelegate',[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Class -bor [Reflection.TypeAttributes]::Sealed,[MulticastDelegate]);$ca=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::RTSpecialName;$c=$t.DefineConstructor($ca,[Reflection.CallingConventions]::Standard,[Type[]]@([object],[IntPtr]));$c.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed);$ia=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::Virtual;$i=$t.DefineMethod('Invoke',$ia,[int],[Type[]]@([IntPtr],[UInt32],[IntPtr],[UInt32]));$i.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed);$ac=[Runtime.InteropServices.UnmanagedFunctionPointerAttribute].GetConstructor([Type[]]@([Runtime.InteropServices.CallingConvention]));$t.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($ac,[object[]]@([Runtime.InteropServices.CallingConvention]::Winapi)));return $t.CreateType()}
function GetCall([IntPtr]$h,[Type]$native,[Type]$del,[string]$name){$a=[object[]]::new(2);$a[0]=[IntPtr]$h;$a[1]=[string]$name;$p=[IntPtr]$native.GetMethod('GetProcAddress').Invoke([object]$null,$a);if($p-eq [IntPtr]::Zero){throw "Missing export $name"};return [Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($p,$del)}
function NewSpan([byte[]]$b,[int]$physical){if($physical-lt $b.Length){throw 'Invalid span allocation'};$p=[Runtime.InteropServices.Marshal]::AllocHGlobal($physical);if($p-eq [IntPtr]::Zero){throw 'AllocHGlobal NULL'};$allocs.Add($p);for($i=0;$i-lt $physical;$i++){[Runtime.InteropServices.Marshal]::WriteByte($p,$i,[byte]0xA5)};if($b.Length-gt 0){[Runtime.InteropServices.Marshal]::Copy($b,0,$p,$b.Length)};return $p}
try{
 if($env:RUNNER_OS-ne 'Windows' -or $env:RUNNER_ARCH-ne 'X64' -or -not [Environment]::Is64BitProcess -or -not [Environment]::Is64BitOperatingSystem){throw 'Windows AMD64 host required'}
 if([Environment]::OSVersion.Version.Build-ne 20348){throw 'Expected Windows Server 2022 build 20348'}
 $eh=GitValue $EngineRoot @('rev-parse','HEAD');$ch=GitValue $CompilerRoot @('rev-parse','HEAD')
 if($eh-ne $env:GITHUB_SHA -or $ch-ne $pin){throw 'Exact Engine/Compiler pin mismatch'}
 & git -C $EngineRoot merge-base --is-ancestor $engineBase $eh;if($LASTEXITCODE-ne 0){throw 'Accepted Engine base is not an ancestor'}
 $eo=GitValue $EngineRoot @('remote','get-url','origin');$co=GitValue $CompilerRoot @('remote','get-url','origin');if($eo-notmatch 'Sharnou/Sharnou-Engine' -or $co-notmatch 'Sharnou/Sharnou-Compiler'){throw 'Repository identity mismatch'}
 $cblobs=[ordered]@{'Stage0/SharnouCompiler.ps1'='5faa1078ac9aa03b8bbea416b766ca667a7b2bed';'Tools/SharnouPEVerify.ps1'='42e547b1059e53e4b0ea0887bba7bfe9cddbbbec';'Tests/Test-PeDllExports.ps1'='a70e34cba094497484c706a4df9dd3f3e9baa7ff';'Tests/Test-PeDllHostInvocation.ps1'='edf838ad48246b7468e1469bea575866e8c56198';'Tests/Test-StringPointerLengthAbi.ps1'='2493ace307478e5bdbef105caf002d1b021253ae';'Test.ps1'='699eb04aefdf1149aa5807107ce351f8c2aae676';'Tests/Test-Stage7A.ps1'='80d8df1c9a6da7c8fb6f2b414c2929f07ba44804'}
 $cids=@();foreach($p in $cblobs.Keys){$b=GitValue $CompilerRoot @('rev-parse',('HEAD:'+$p));if($b-ne $cblobs[$p]){throw "Compiler blob changed $p"};$cids+= [pscustomobject]@{path=$p;blob=$b}}
 $eblobs=[ordered]@{'docs/Implementation/REA6.1-HLSL-Subset-Specification.md'='fee60c7f72d451c6480a6faa586cd744534c8882';'tests/rea6-1/REA6.1-HLSL-Subset.json'='79e9d4539341e0acbcf4f207dd0899267662c21d';'tests/rea6-1/REA6.1-Corpus.json'='30818ebec6945ef15d6585e52c5f815e1f84899d';'tests/rea4/engine_shader.hlsl'='33bd48b65d01a6c2755c857b1afd29d98df137de';'tests/rea4/macro_probe.hlsl'='778cbdb5e91ea18b4f92c50c772e7059941b3508';'tests/rea4/.gitattributes'='9cece8e905c0ce40f820a276edeee47879ad29d9'}
 $eids=@();foreach($p in $eblobs.Keys){$b=GitValue $EngineRoot @('rev-parse',('HEAD:'+$p));if($b-ne $eblobs[$p]){throw "Engine blob changed $p"};$eids+= [pscustomobject]@{path=$p;blob=$b}}
 $srcSpecs=@([pscustomobject]@{path='tests/rea4/engine_shader.hlsl';name='engine_shader.hlsl';size=603;sha='fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1'},[pscustomobject]@{path='tests/rea4/macro_probe.hlsl';name='macro_probe.hlsl';size=357;sha='4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f'})
 $sourceMap=@{};foreach($s in $srcSpecs){[byte[]]$b=[IO.File]::ReadAllBytes((Join-Path $EngineRoot $s.path));if($b.Length-ne $s.size -or (HashBytes $b)-ne $s.sha){throw "Source mismatch $($s.path)"};$sourceMap[$s.name]=$b;[IO.File]::WriteAllBytes((Join-Path $root $s.name),$b)}
 Copy-Item (Join-Path $EngineRoot 'docs/Implementation/REA6.1-HLSL-Subset-Specification.md') (Join-Path $root 'accepted-subset-spec.md') -Force
 Copy-Item (Join-Path $EngineRoot 'tests/rea6-1/REA6.1-HLSL-Subset.json') (Join-Path $root 'REA6.1-HLSL-Subset.json') -Force
 Copy-Item (Join-Path $EngineRoot 'tests/rea6-1/REA6.1-Corpus.json') (Join-Path $root 'REA6.1-Corpus.json') -Force
 $suiteDefs=@([pscustomobject]@{name='pe-dll-exports';script='Tests/Test-PeDllExports.ps1';count=26;report='Build/PeDllExports/pe-dll-export-profile-evidence.json'},[pscustomobject]@{name='pe-dll-host-invocation';script='Tests/Test-PeDllHostInvocation.ps1';count=33;report='Build/PeDllExports/pe-dll-host-invocation-evidence.json'},[pscustomobject]@{name='string-pointer-length-abi';script='Tests/Test-StringPointerLengthAbi.ps1';count=11;report='Build/StringPointerLengthAbi/abi-qualification-evidence.json'})
 $suiteResults=[Collections.Generic.List[object]]::new()
 foreach($s in $suiteDefs){$log=Join-Path $logs ($s.name+'.log');& (Join-Path $CompilerRoot $s.script) *> $log;if(-not $?){throw "Compiler suite failed: $($s.name)"};$rp=Join-Path $CompilerRoot $s.report;if(-not(Test-Path $rp)){throw "Suite report absent: $($s.report)"};$r=Get-Content $rp -Raw|ConvertFrom-Json;if($r.test_count-ne $s.count -or $r.passed-ne $s.count -or $r.failed-ne 0){throw "Suite count mismatch: $($s.name)"};Copy-Item $rp (Join-Path $suiteDir ($s.name+'.json')) -Force;Copy-Item $log (Join-Path $suiteDir ($s.name+'.log')) -Force;$suiteResults.Add([pscustomobject]@{name=$s.name;expected=$s.count;passed=$r.passed;failed=$r.failed;exit_code=0})}
 $stageLog=Join-Path $logs 'stage7a.log';& (Join-Path $CompilerRoot 'Test.ps1') *> $stageLog;if(-not $?){throw 'Stage7A runner failed'};$sm=[regex]::Match((Get-Content $stageLog -Raw),'Stage 7A tests:\s+(\d+) passed,\s+(\d+) failed,\s+(\d+) total\.');if(-not $sm.Success -or $sm.Groups[1].Value-ne '23' -or $sm.Groups[2].Value-ne '0' -or $sm.Groups[3].Value-ne '23'){throw 'Stage7A not 23/23'};Copy-Item $stageLog (Join-Path $suiteDir 'stage7a.log') -Force;$suiteResults.Add([pscustomobject]@{name='stage7a';expected=23;passed=23;failed=0;exit_code=0})
 $fixture=@'
export fn SharnouB1RecordSourceOffsets(string input, string output) {
 let b0 = sh_span_read_u8_at(input, 0);
 let b14 = sh_span_read_u8_at(input, 14);
 let b15 = sh_span_read_u8_at(input, 15);
 let b602 = sh_span_read_u8_at(input, 602);
 let failures = 0;
 let s0 = sh_span_write_u8(output, 0, 0);
 let s1 = sh_span_write_u8(output, 1, 0);
 let s2 = sh_span_write_u8(output, 2, b0);
 let s3 = sh_span_write_u8(output, 3, 14);
 let s4 = sh_span_write_u8(output, 4, 0);
 let s5 = sh_span_write_u8(output, 5, b14);
 let s6 = sh_span_write_u8(output, 6, 15);
 let s7 = sh_span_write_u8(output, 7, 0);
 let s8 = sh_span_write_u8(output, 8, b15);
 let s9 = sh_span_write_u8(output, 9, 90);
 let s10 = sh_span_write_u8(output, 10, 2);
 let s11 = sh_span_write_u8(output, 11, b602);
 if (s0 < 0) { failures = failures + 1; }
 if (s1 < 0) { failures = failures + 1; }
 if (s2 < 0) { failures = failures + 1; }
 if (s3 < 0) { failures = failures + 1; }
 if (s4 < 0) { failures = failures + 1; }
 if (s5 < 0) { failures = failures + 1; }
 if (s6 < 0) { failures = failures + 1; }
 if (s7 < 0) { failures = failures + 1; }
 if (s8 < 0) { failures = failures + 1; }
 if (s9 < 0) { failures = failures + 1; }
 if (s10 < 0) { failures = failures + 1; }
 if (s11 < 0) { failures = failures + 1; }
 let result = 12;
 if (failures > 0) { result = -10; }
 return result;
}
export fn SharnouB1ReadMacroOffset356(string input, string output) { return sh_span_read_u8_at(input, 356); }
export fn SharnouB1ReadPastEnd(string input, string output) { return sh_span_read_u8_at(input, 603); }
export fn SharnouB1ReadNegative(string input, string output) { return sh_span_read_u8_at(input, -1); }
export fn SharnouB1ReadNullIndex(string input, string output) { return sh_span_read_u8_at(input, 0); }
export fn SharnouB1ConditionalStack32(string input, string output) {
 let depth = 0;
 let failures = 0;
 let status = 0;
 while (depth < 32) {
  status = sh_span_write_u8(output, depth, depth);
  if (status < 0) { failures = 1; }
  depth = depth + 1;
 }
 let overflowStatus = sh_span_write_u8(output, depth, 33);
 let result = depth;
 if (failures > 0) { result = -20; }
 if (overflowStatus != -1) { result = -21; }
 return result;
}
export fn SharnouB1WritePastCapacity(string input, string output) { return sh_span_write_u8(output, 32, 33); }
export fn SharnouB1CheckedAddOverflow(string input, string output) {
 let maxValue = 0;
 let step = 0;
 while (step < 31) {
  maxValue = maxValue * 2;
  maxValue = maxValue + 1;
  step = step + 1;
 }
 let one = 1;
 return maxValue + one;
}
'@
 [IO.File]::WriteAllText($fixturePath,$fixture+[Environment]::NewLine,[Text.UTF8Encoding]::new($false))
 & (Join-Path $CompilerRoot 'Stage0/SharnouCompiler.ps1') -Source $fixturePath -Output $dllPath -OutputKind DynamicLibrary
 if(-not $? -or -not(Test-Path $dllPath)){throw 'Native probe compilation failed'}
 & (Join-Path $CompilerRoot 'Tools/SharnouPEVerify.ps1') -Path $dllPath -ImageKind DynamicLibrary
 if(-not $?){throw 'PE verifier failed'}
 $pe=PeAudit ([IO.File]::ReadAllBytes($dllPath))
 if($pe.machine-ne '0x8664' -or $pe.magic-ne '0x020B' -or -not $pe.is_dll){throw 'Not AMD64 PE32+ DLL'}
 if($pe.import_rva-ne 0 -or $pe.import_size-ne 0 -or $pe.delay_rva-ne 0 -or $pe.delay_size-ne 0 -or $pe.clr_rva-ne 0 -or $pe.clr_size-ne 0){throw 'Unexpected import/CLR directory'}
 $expected=@('SharnouB1RecordSourceOffsets','SharnouB1ReadMacroOffset356','SharnouB1ReadPastEnd','SharnouB1ReadNegative','SharnouB1ReadNullIndex','SharnouB1ConditionalStack32','SharnouB1WritePastCapacity','SharnouB1CheckedAddOverflow')
 if((@($pe.exports|%{$_.name}|Sort-Object)-join '|')-ne (($expected|Sort-Object)-join '|') -or $pe.function_count-ne 8 -or $pe.name_count-ne 8 -or @($pe.exports|?{$_.section-eq '.text'}).Count-ne 8){throw 'Unexpected B.1 exports'}
 [IO.File]::WriteAllText((Join-Path $root 'PE-Audit.json'),($pe|ConvertTo-Json -Depth 12),[Text.UTF8Encoding]::new($false))
 $engine=[byte[]]$sourceMap['engine_shader.hlsl'];$macro=[byte[]]$sourceMap['macro_probe.hlsl'];$runtime=[ordered]@{loaded=$false;freed=$false;resolved_exports=@();engine_pointer_above_4GiB=$false;macro_pointer_above_4GiB=$false;response_pointer_above_4GiB=$false;observations=@()}
 $interop=NewInterop;$delegate=NewDelegate;$la=[object[]]::new(1);$la[0]=[string]$dllPath;$module=[IntPtr]$interop.GetMethod('LoadLibraryW').Invoke([object]$null,$la);if($module-eq [IntPtr]::Zero){throw 'LoadLibraryW failed'}
 $runtime.loaded=$true;$calls=@{};foreach($n in $expected){$calls[$n]=GetCall $module $interop $delegate $n};$runtime.resolved_exports=@($expected|Sort-Object)
 $ep=NewSpan $engine $engine.Length;$mp=NewSpan $macro $macro.Length;$rp=NewSpan ([byte[]]::new(12)) 12
 $runtime.engine_pointer_above_4GiB=$ep.ToInt64()-gt [uint32]::MaxValue;$runtime.macro_pointer_above_4GiB=$mp.ToInt64()-gt [uint32]::MaxValue;$runtime.response_pointer_above_4GiB=$rp.ToInt64()-gt [uint32]::MaxValue
 if(-not $runtime.engine_pointer_above_4GiB -or -not $runtime.macro_pointer_above_4GiB -or -not $runtime.response_pointer_above_4GiB){throw 'Host pointers were not above 4GiB'}
 $v=[int]$calls['SharnouB1RecordSourceOffsets'].Invoke($ep,[uint32]$engine.Length,$rp,[uint32]12);$rec=[byte[]]::new(12);[Runtime.InteropServices.Marshal]::Copy($rp,$rec,0,12)
 if($v-ne 12 -or [BitConverter]::ToString($rec)-ne '00-00-0A-0E-00-20-0F-00-3A-5A-02-0A'){throw 'Offset/value record mismatch'};$runtime.observations+= [pscustomobject]@{name='four_offset_value_records';result=$v;bytes=[BitConverter]::ToString($rec);passed=$true}
 $v=[int]$calls['SharnouB1ReadMacroOffset356'].Invoke($mp,[uint32]$macro.Length,$rp,[uint32]12);if($v-ne [int]$macro[356]){throw 'Macro offset mismatch'};$runtime.observations+= [pscustomobject]@{name='macro_byte_356';result=$v;passed=$true}
 foreach($c in @(@('equal_length','SharnouB1ReadPastEnd',$ep,$engine.Length),@('negative','SharnouB1ReadNegative',$ep,$engine.Length),@('null','SharnouB1ReadNullIndex',[IntPtr]::Zero,$engine.Length))){$v=[int]$calls[$c[1]].Invoke([IntPtr]$c[2],[uint32]$c[3],$rp,[uint32]12);if($v-ne -1){throw "Invalid read did not fail: $($c[0])"};$runtime.observations+= [pscustomobject]@{name=$c[0];result=$v;passed=$true}}
 $stack=NewSpan ([byte[]]::new(32)) 33;$v=[int]$calls['SharnouB1ConditionalStack32'].Invoke($ep,[uint32]$engine.Length,$stack,[uint32]32);$cells=[byte[]]::new(32);[Runtime.InteropServices.Marshal]::Copy($stack,$cells,0,32);$marker=[int][Runtime.InteropServices.Marshal]::ReadByte($stack,32);if($v-ne 32 -or [BitConverter]::ToString($cells)-ne ((0..31|%{('{0:X2}' -f $_)})-join '-') -or $marker-ne 0xA5){throw '32-depth/33rd-push boundary failed'};$runtime.observations+= [pscustomobject]@{name='stack32_reject33_no_overwrite';result=$v;sentinel=$marker;passed=$true}
 $short=NewSpan ([byte[]]::new(31)) 32;$v=[int]$calls['SharnouB1ConditionalStack32'].Invoke($ep,[uint32]$engine.Length,$short,[uint32]31);$marker=[int][Runtime.InteropServices.Marshal]::ReadByte($short,31);if($v-ne -20 -or $marker-ne 0xA5){throw 'Capacity31 stack did not fail safely'};$runtime.observations+= [pscustomobject]@{name='stack_capacity31';result=$v;sentinel=$marker;passed=$true}
 $past=NewSpan ([byte[]]::new(32)) 33;$v=[int]$calls['SharnouB1WritePastCapacity'].Invoke($ep,[uint32]$engine.Length,$past,[uint32]32);$marker=[int][Runtime.InteropServices.Marshal]::ReadByte($past,32);if($v-ne -1 -or $marker-ne 0xA5){throw 'Output capacity failure mutated sentinel'};$runtime.observations+= [pscustomobject]@{name='write_capacity32_reject_index32';result=$v;sentinel=$marker;passed=$true}
 $v=[int]$calls['SharnouB1CheckedAddOverflow'].Invoke($ep,[uint32]$engine.Length,$rp,[uint32]12);if($v-ne 0){throw 'Signed overflow did not fail closed'};$runtime.observations+= [pscustomobject]@{name='signed_overflow';result=$v;passed=$true}
 $fa=[object[]]::new(1);$fa[0]=[IntPtr]$module;$runtime.freed=[bool]$interop.GetMethod('FreeLibrary').Invoke([object]$null,$fa);$module=[IntPtr]::Zero;if(-not $runtime.freed){throw 'FreeLibrary failed'}
 $inventory=[ordered]@{schema='rea61b1-capability-inventory/1';compiler_commit=$pin;stage0_blob=$cblobs['Stage0/SharnouCompiler.ps1'];capabilities=@(
 @{feature='String pointer/length arguments';status='SOURCE_BACKED_AND_PROBED';lines='1684-1715';blob=$cblobs['Stage0/SharnouCompiler.ps1']},
 @{feature='Checked full-span byte read';status='SOURCE_BACKED_AND_PROBED';lines='869-900,1805-1814';blob=$cblobs['Stage0/SharnouCompiler.ps1']},
 @{feature='Caller-owned bounded write';status='SOURCE_BACKED_AND_PROBED';lines='901-940,1805-1814';blob=$cblobs['Stage0/SharnouCompiler.ps1']},
 @{feature='Integer overflow failure handling';status='SOURCE_BACKED_AND_PROBED';lines='1360-1410,1920-1924';blob=$cblobs['Stage0/SharnouCompiler.ps1']},
 @{feature='Conditional and loop control';status='SOURCE_BACKED_AND_PROBED';lines='1485-1532';blob=$cblobs['Stage0/SharnouCompiler.ps1']},
 @{feature='Native calls and Win64 ABI';status='SOURCE_BACKED_AND_PROBED';lines='1410-1450,1684-1715';blob=$cblobs['Stage0/SharnouCompiler.ps1']},
 @{feature='Native DLL emission';status='SOURCE_BACKED_AND_PROBED';lines='1754-1792,1929-1948';blob=$cblobs['Stage0/SharnouCompiler.ps1']},
 @{feature='Source arrays/general allocator';status='NOT_DEMONSTRATED';lines='1805-1820';blob=$cblobs['Stage0/SharnouCompiler.ps1']},
 @{feature='Recursion limit';status='NOT_ASSESSED';lines='1410-1450';blob=$cblobs['Stage0/SharnouCompiler.ps1']},
 @{feature='HLSL lexer/parser/type checker';status='NOT_IMPLEMENTED_OR_TESTED';lines='accepted bounded subset specification';blob='fee60c7f72d451c6480a6faa586cd744534c8882'}
 );representation='Counted output String as fixed-capacity byte arena';gaps=@('Arrays/general allocator not proven','Recursion limit not proven','No parser implementation or corpus execution','No typed IR/DXBC/SM5/D3D11/rendering')}
 [IO.File]::WriteAllText((Join-Path $root 'LanguageCapabilityInventory.json'),($inventory|ConvertTo-Json -Depth 16),[Text.UTF8Encoding]::new($false))
 [IO.File]::WriteAllText((Join-Path $root 'compiler-identities.json'),([ordered]@{compiler_origin=$co;compiler_head=$ch;compiler_blobs=$cids;engine_origin=$eo;engine_head=$eh;accepted_engine_base=$engineBase;engine_blobs=$eids;frozen_inputs=$srcSpecs;parser_implementation_qualified=$false;dxbc_qualified=$false;engine_runtime_changed=$false;sharnou_rbx_abi_changed=$false}|ConvertTo-Json -Depth 16),[Text.UTF8Encoding]::new($false))
 [IO.File]::WriteAllText((Join-Path $root 'suite-results.json'),($suiteResults.ToArray()|ConvertTo-Json -Depth 10),[Text.UTF8Encoding]::new($false))
 [IO.File]::WriteAllText((Join-Path $root 'runtime-observations.json'),($runtime|ConvertTo-Json -Depth 16),[Text.UTF8Encoding]::new($false))
 Copy-Item -LiteralPath $fixturePath -Destination (Join-Path $root 'probe-source-copy.sharnou') -Force
 Copy-Item -LiteralPath $PSCommandPath -Destination (Join-Path $root 'Run-Rea61B1.ps1') -Force
 $report=[ordered]@{schema='rea61b1-primary/1';disposition='PASS_REA61B1_NATIVE_FEASIBILITY_CANDIDATE';engine_head=$eh;compiler_head=$ch;dll_name='SharnouRea61B1HostProbe.dll';dll_bytes=(Get-Item $dllPath).Length;dll_sha256=(HashFile $dllPath);pe=$pe;suites=$suiteResults.ToArray();runtime=$runtime;parser_implementation_qualified=$false;all_26_corpus_vectors_executed_by_parser=$false;dxbc_qualified=$false}
 [IO.File]::WriteAllText((Join-Path $root 'PrimaryReport.json'),($report|ConvertTo-Json -Depth 18),[Text.UTF8Encoding]::new($false))
 $mf=Join-Path $root 'evidence-manifest.tsv';$rows=[Collections.Generic.List[string]]::new();foreach($f in (Get-ChildItem -LiteralPath $root -File -Recurse|Sort-Object FullName)){if($f.FullName-eq $mf){continue};$rel=$f.FullName.Substring($root.Length).TrimStart([char[]]@([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar)).Replace('\','/');$rows.Add((HashFile $f.FullName)+[char]9+[string]$f.Length+[char]9+$rel)};[IO.File]::WriteAllText($mf,($rows-join [Environment]::NewLine)+[Environment]::NewLine,[Text.UTF8Encoding]::new($false))
 if(Test-Path $zipPath){Remove-Item $zipPath -Force};[IO.Compression.ZipFile]::CreateFromDirectory($root,$zipPath,[IO.Compression.CompressionLevel]::Optimal,$false)
 Write-Host ("B.1 candidate created; files={0}; SHA256={1}" -f $rows.Count,(HashFile $zipPath))
}
finally{foreach($p in $allocs){try{[Runtime.InteropServices.Marshal]::FreeHGlobal($p)}catch{}};if($module-ne [IntPtr]::Zero -and $null-ne $interop){try{$a=[object[]]::new(1);$a[0]=[IntPtr]$module;$null=$interop.GetMethod('FreeLibrary').Invoke([object]$null,$a)}catch{}}}
