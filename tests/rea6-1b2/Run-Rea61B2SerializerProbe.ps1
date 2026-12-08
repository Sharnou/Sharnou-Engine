[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$CompilerRoot,[Parameter(Mandatory=$true)][string]$EngineRoot,[Parameter(Mandatory=$true)][string]$EvidenceRoot)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$CompilerRoot=[IO.Path]::GetFullPath($CompilerRoot);$EngineRoot=[IO.Path]::GetFullPath($EngineRoot);$EvidenceRoot=[IO.Path]::GetFullPath($EvidenceRoot)
$root=Join-Path $EvidenceRoot 'candidate';$logs=Join-Path $root 'logs';$suiteDir=Join-Path $root 'suites'
New-Item -ItemType Directory -Path $root,$logs,$suiteDir -Force|Out-Null
$pin='2ab1ff8b90d4329e3b784ea023d3b3f8179e4794';$engineBase='474423f282c155122dbc05d1f783cd86ea9bf74f'
$fixturePath=Join-Path $root 'probe-source.sharnou';$dllPath=Join-Path $root 'SharnouRea61B2SerializerProbe.dll';$zipPath=Join-Path $EvidenceRoot 'REA6.1B.2-Serializer-Candidate.zip'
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
 $eblobs=[ordered]@{
 'docs/Implementation/REA6.1-HLSL-Subset-Specification.md'='fee60c7f72d451c6480a6faa586cd744534c8882';
 'tests/rea6-1/REA6.1-HLSL-Subset.json'='79e9d4539341e0acbcf4f207dd0899267662c21d';
 'tests/rea6-1/REA6.1-Corpus.json'='30818ebec6945ef15d6585e52c5f815e1f84899d';
 'tests/rea4/engine_shader.hlsl'='33bd48b65d01a6c2755c857b1afd29d98df137de';
 'tests/rea4/macro_probe.hlsl'='778cbdb5e91ea18b4f92c50c772e7059941b3508';
 'tests/rea4/.gitattributes'='9cece8e905c0ce40f820a276edeee47879ad29d9';
 'docs/Implementation/REA6.1B.2-Byte-Lexer-Specification.md'='9dda2201278926827ca2eb70adc452b47baa0b13';
 'docs/Implementation/REA6.1B.2-Lexer-Implementation-Plan.md'='bf01cba63018b2a68cc22b03753c2bd77a50d378';
 'docs/Implementation/REA6.1B.2-LE-Serializer-Phase0.md'='b89061ae999b59f04021af85a6d1c3e8454d5620';
 'tests/rea6-1b2/REA6.1B.2-Lexer-Contract.json'='f337576204d06726cddb3a6cef5f7a3b48c770b2';
 'tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json'='02a0ee8daa291e560890ebfb3e25865205bb5bec';
 'tests/rea6-1b2/REA6.1B.2-LE-U32-Serializer-Probe.sharnou'='36672928a349943dea29587c2361e27430f6ac37'
 }
 $eids=@();foreach($p in $eblobs.Keys){$b=GitValue $EngineRoot @('rev-parse',('HEAD:'+$p));if($b-ne $eblobs[$p]){throw "Engine blob changed $p"};$eids+= [pscustomobject]@{path=$p;blob=$b}}
 $srcSpecs=@([pscustomobject]@{path='tests/rea4/engine_shader.hlsl';name='engine_shader.hlsl';size=603;sha='fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1'},[pscustomobject]@{path='tests/rea4/macro_probe.hlsl';name='macro_probe.hlsl';size=357;sha='4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f'})
 $sourceMap=@{};foreach($s in $srcSpecs){[byte[]]$b=[IO.File]::ReadAllBytes((Join-Path $EngineRoot $s.path));if($b.Length-ne $s.size -or (HashBytes $b)-ne $s.sha){throw "Source mismatch $($s.path)"};$sourceMap[$s.name]=$b;[IO.File]::WriteAllBytes((Join-Path $root $s.name),$b)}
 Copy-Item (Join-Path $EngineRoot 'docs/Implementation/REA6.1-HLSL-Subset-Specification.md') (Join-Path $root 'accepted-subset-spec.md') -Force
 Copy-Item (Join-Path $EngineRoot 'tests/rea6-1/REA6.1-HLSL-Subset.json') (Join-Path $root 'REA6.1-HLSL-Subset.json') -Force
 Copy-Item (Join-Path $EngineRoot 'tests/rea6-1/REA6.1-Corpus.json') (Join-Path $root 'REA6.1-Corpus.json') -Force
  Copy-Item (Join-Path $EngineRoot 'docs/Implementation/REA6.1B.2-Byte-Lexer-Specification.md') (Join-Path $root 'REA6.1B.2-Byte-Lexer-Specification.md') -Force
  Copy-Item (Join-Path $EngineRoot 'docs/Implementation/REA6.1B.2-Lexer-Implementation-Plan.md') (Join-Path $root 'REA6.1B.2-Lexer-Implementation-Plan.md') -Force
  Copy-Item (Join-Path $EngineRoot 'docs/Implementation/REA6.1B.2-LE-Serializer-Phase0.md') (Join-Path $root 'REA6.1B.2-LE-Serializer-Phase0.md') -Force
  Copy-Item (Join-Path $EngineRoot 'tests/rea6-1b2/REA6.1B.2-Lexer-Contract.json') (Join-Path $root 'REA6.1B.2-Lexer-Contract.json') -Force
  Copy-Item (Join-Path $EngineRoot 'tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json') (Join-Path $root 'REA6.1B.2-Lexer-Corpus.json') -Force
  Copy-Item (Join-Path $EngineRoot 'tests/rea6-1b2/REA6.1B.2-LE-U32-Serializer-Probe.sharnou') (Join-Path $root 'REA6.1B.2-LE-U32-Serializer-Probe.sharnou') -Force
 $suiteDefs=@([pscustomobject]@{name='pe-dll-exports';script='Tests/Test-PeDllExports.ps1';count=26;report='Build/PeDllExports/pe-dll-export-profile-evidence.json'},[pscustomobject]@{name='pe-dll-host-invocation';script='Tests/Test-PeDllHostInvocation.ps1';count=33;report='Build/PeDllExports/pe-dll-host-invocation-evidence.json'},[pscustomobject]@{name='string-pointer-length-abi';script='Tests/Test-StringPointerLengthAbi.ps1';count=11;report='Build/StringPointerLengthAbi/abi-qualification-evidence.json'})
 $suiteResults=[Collections.Generic.List[object]]::new()
 foreach($s in $suiteDefs){$log=Join-Path $logs ($s.name+'.log');& (Join-Path $CompilerRoot $s.script) *> $log;if(-not $?){throw "Compiler suite failed: $($s.name)"};$rp=Join-Path $CompilerRoot $s.report;if(-not(Test-Path $rp)){throw "Suite report absent: $($s.report)"};$r=Get-Content $rp -Raw|ConvertFrom-Json;if($r.test_count-ne $s.count -or $r.passed-ne $s.count -or $r.failed-ne 0){throw "Suite count mismatch: $($s.name)"};Copy-Item $rp (Join-Path $suiteDir ($s.name+'.json')) -Force;Copy-Item $log (Join-Path $suiteDir ($s.name+'.log')) -Force;$suiteResults.Add([pscustomobject]@{name=$s.name;expected=$s.count;passed=$r.passed;failed=$r.failed;exit_code=0})}
 $stageLog=Join-Path $logs 'stage7a.log';& (Join-Path $CompilerRoot 'Test.ps1') *> $stageLog;if(-not $?){throw 'Stage7A runner failed'};$sm=[regex]::Match((Get-Content $stageLog -Raw),'Stage 7A tests:\s+(\d+) passed,\s+(\d+) failed,\s+(\d+) total\.');if(-not $sm.Success -or $sm.Groups[1].Value-ne '23' -or $sm.Groups[2].Value-ne '0' -or $sm.Groups[3].Value-ne '23'){throw 'Stage7A not 23/23'};Copy-Item $stageLog (Join-Path $suiteDir 'stage7a.log') -Force;$suiteResults.Add([pscustomobject]@{name='stage7a';expected=23;passed=23;failed=0;exit_code=0})
 $fixtureSource=Join-Path $EngineRoot 'tests/rea6-1b2/REA6.1B.2-LE-U32-Serializer-Probe.sharnou'
  $fixtureBlob=GitValue $EngineRoot @('rev-parse','HEAD:tests/rea6-1b2/REA6.1B.2-LE-U32-Serializer-Probe.sharnou')
  if($fixtureBlob-ne '36672928a349943dea29587c2361e27430f6ac37'){throw 'Phase 0 fixture Git blob identity mismatch'}
  Copy-Item -LiteralPath $fixtureSource -Destination $fixturePath -Force
 & (Join-Path $CompilerRoot 'Stage0/SharnouCompiler.ps1') -Source $fixturePath -Output $dllPath -OutputKind DynamicLibrary
 if(-not $? -or -not(Test-Path $dllPath)){throw 'Native probe compilation failed'}
 & (Join-Path $CompilerRoot 'Tools/SharnouPEVerify.ps1') -Path $dllPath -ImageKind DynamicLibrary
 if(-not $?){throw 'PE verifier failed'}
 $pe=PeAudit ([IO.File]::ReadAllBytes($dllPath))
 if($pe.machine-ne '0x8664' -or $pe.magic-ne '0x020B' -or -not $pe.is_dll){throw 'Not AMD64 PE32+ DLL'}
 if($pe.import_rva-ne 0 -or $pe.import_size-ne 0 -or $pe.delay_rva-ne 0 -or $pe.delay_size-ne 0 -or $pe.clr_rva-ne 0 -or $pe.clr_size-ne 0){throw 'Unexpected import/CLR directory'}
 $expected=@('SharnouRea61B2SerializerProbe')
  if((@($pe.exports|%{$_.name}|Sort-Object)-join '|')-ne ($expected -join '|') -or $pe.function_count-ne 1 -or $pe.name_count-ne 1 -or @($pe.exports|?{$_.section-eq '.text'}).Count-ne 1){throw 'Unexpected B.2 serializer export profile'}
  [IO.File]::WriteAllText((Join-Path $root 'PE-Audit.json'),($pe|ConvertTo-Json -Depth 12),[Text.UTF8Encoding]::new($false))
  $engine=[byte[]]$sourceMap['engine_shader.hlsl']
  $runtime=[ordered]@{loaded=$false;freed=$false;resolved_exports=@();input_pointer_above_4GiB=$false;output_pointer_above_4GiB=$false;exact_capacity_result=$null;short_capacity_result=$null;observations=@()}
  $interop=NewInterop;$delegate=NewDelegate;$la=[object[]]::new(1);$la[0]=[string]$dllPath;$module=[IntPtr]$interop.GetMethod('LoadLibraryW').Invoke([object]$null,$la)
  if($module-eq [IntPtr]::Zero){throw 'LoadLibraryW failed'}
  $runtime.loaded=$true;$calls=@{};foreach($n in $expected){$calls[$n]=GetCall $module $interop $delegate $n};$runtime.resolved_exports=@($expected|Sort-Object)
  $ip=NewSpan $engine $engine.Length;$op=NewSpan ([byte[]]::new(40)) 41
  $runtime.input_pointer_above_4GiB=$ip.ToInt64()-gt [uint32]::MaxValue;$runtime.output_pointer_above_4GiB=$op.ToInt64()-gt [uint32]::MaxValue
  if(-not $runtime.input_pointer_above_4GiB -or -not $runtime.output_pointer_above_4GiB){throw 'Input/output pointer did not exceed 4GiB'}
  [byte[]]$expectedBytes=@(0x53,0x48,0x4C,0x31,0x24,0,0,0,0,0,0,0,1,0,0,0,0,0,0,0,0,0,0,0,0,0,0,0,1,0,0,0,1,0,0,0,0xFF,0xFF,0xFF,0x7F)
  $v=[int]$calls['SharnouRea61B2SerializerProbe'].Invoke($ip,[uint32]$engine.Length,$op,[uint32]40)
  [byte[]]$actualBytes=[byte[]]::new(40);[Runtime.InteropServices.Marshal]::Copy($op,$actualBytes,0,40);$sentinel=[int][Runtime.InteropServices.Marshal]::ReadByte($op,40)
  Write-Host ('B2_SERIALIZER_EXACT_DIAGNOSTIC return={0}; input_first_byte={1}; actual={2}; expected={3}; sentinel={4}' -f $v,[int][Runtime.InteropServices.Marshal]::ReadByte($ip,0),[BitConverter]::ToString($actualBytes),[BitConverter]::ToString($expectedBytes),$sentinel)
  if($v-ne 50 -or [int][Runtime.InteropServices.Marshal]::ReadByte($ip,0)-ne 10 -or [BitConverter]::ToString($actualBytes)-ne [BitConverter]::ToString($expectedBytes) -or $sentinel-ne 0xA5){throw 'Exact 40-byte LE serialization or trailing sentinel mismatch'}
  $runtime.exact_capacity_result=$v;$runtime.observations+= [pscustomobject]@{name='exact_40_byte_response';return_value=$v;expected_return=50;bytes=[BitConverter]::ToString($actualBytes);expected_bytes=[BitConverter]::ToString($expectedBytes);sentinel=$sentinel;passed=$true}
  $short=NewSpan ([byte[]]::new(39)) 40;$v=[int]$calls['SharnouRea61B2SerializerProbe'].Invoke($ip,[uint32]$engine.Length,$short,[uint32]39)
  [byte[]]$shortBytes=[byte[]]::new(39);[Runtime.InteropServices.Marshal]::Copy($short,$shortBytes,0,39);$shortSentinel=[int][Runtime.InteropServices.Marshal]::ReadByte($short,39);[byte[]]$expectedPrefix=$expectedBytes[0..38]
  Write-Host ('B2_SERIALIZER_SHORT_DIAGNOSTIC return={0}; actual={1}; expected_prefix={2}; sentinel={3}' -f $v,[BitConverter]::ToString($shortBytes),[BitConverter]::ToString($expectedPrefix),$shortSentinel)
  if($v-ne 48 -or [BitConverter]::ToString($shortBytes)-ne [BitConverter]::ToString($expectedPrefix) -or $shortSentinel-ne 0xA5){throw '39-byte capacity boundary failed to preserve byte-39 sentinel'}
  $runtime.short_capacity_result=$v;$runtime.observations+= [pscustomobject]@{name='capacity_39_rejects_byte_39';return_value=$v;expected_return=48;sentinel=$shortSentinel;sentinel_expected=165;bytes=[BitConverter]::ToString($shortBytes);passed=$true}
  $fa=[object[]]::new(1);$fa[0]=[IntPtr]$module;$runtime.freed=[bool]$interop.GetMethod('FreeLibrary').Invoke([object]$null,$fa);$module=[IntPtr]::Zero;if(-not $runtime.freed){throw 'FreeLibrary failed'}
 $inventory=[ordered]@{schema='rea61b2-serializer-capability-inventory/1';compiler_commit=$pin;stage0_blob=$cblobs['Stage0/SharnouCompiler.ps1'];capabilities=@(
 @{feature='Counted String pointer/length ABI';status='SOURCE_BACKED_AND_PROBED';compiler_source_lines='1684-1715';blob=$cblobs['Stage0/SharnouCompiler.ps1']},
 @{feature='Checked full-span byte read';status='SOURCE_BACKED_AND_PROBED';compiler_source_lines='869-900,1805-1814';blob=$cblobs['Stage0/SharnouCompiler.ps1']},
 @{feature='Caller-owned bounded byte write';status='SOURCE_BACKED_AND_PROBED';compiler_source_lines='901-940,1805-1814';blob=$cblobs['Stage0/SharnouCompiler.ps1']},
 @{feature='Signed integer add/subtract/multiply/divide';status='SOURCE_BACKED_STATIC_REVIEW';compiler_source_lines='246-263,1360-1410';blob=$cblobs['Stage0/SharnouCompiler.ps1']},
 @{feature='Four-byte little-endian u32 serialization';status='PHASE0_NATIVE_PROBE_CANDIDATE';fixture_blob='36672928a349943dea29587c2361e27430f6ac37'},
 @{feature='Native DLL and Win64 four-slot export';status='SOURCE_BACKED_AND_PROBED';compiler_source_lines='1754-1792,1929-1948';blob=$cblobs['Stage0/SharnouCompiler.ps1']},
 @{feature='Arrays/general heap/remainder/bitwise/shift';status='NOT_ASSUMED_OR_REQUIRED';notes='Phase 0 uses division, multiplication, subtraction and bounded byte writes only.'},
 @{feature='Native HLSL byte lexer';status='NOT_IMPLEMENTED'},
 @{feature='22 lexical corpus vectors';status='NOT_EXECUTED_BY_LEXER'},
 @{feature='26 original integrated parser vectors';status='NOT_EXECUTED_BY_PARSER'},
 @{feature='DXBC/SM5/D3D11/rendering';status='NOT_QUALIFIED'}
 );representation='Caller-owned counted output String used as fixed-capacity byte arena';gaps=@('Response envelope remains a proposal pending exact-head Windows and independent downloaded-package review','No native lexer/scanner implementation is present in this Phase 0 deliverable','No arrays, general allocator or recursion assumptions are made','No parser, typed IR, DXBC, SM5, D3D11 or rendering')}
 [IO.File]::WriteAllText((Join-Path $root 'LanguageCapabilityInventory.json'),($inventory|ConvertTo-Json -Depth 16),[Text.UTF8Encoding]::new($false))
 [IO.File]::WriteAllText((Join-Path $root 'compiler-identities.json'),([ordered]@{compiler_origin=$co;compiler_head=$ch;compiler_blobs=$cids;engine_origin=$eo;engine_head=$eh;accepted_engine_base=$engineBase;engine_blobs=$eids;frozen_inputs=$srcSpecs;native_lexer_implemented=$false;response_envelope_frozen=$false;parser_implementation_qualified=$false;dxbc_qualified=$false;engine_runtime_changed=$false;sharnou_rbx_abi_changed=$false}|ConvertTo-Json -Depth 16),[Text.UTF8Encoding]::new($false))
 [IO.File]::WriteAllText((Join-Path $root 'suite-results.json'),($suiteResults.ToArray()|ConvertTo-Json -Depth 10),[Text.UTF8Encoding]::new($false))
 [IO.File]::WriteAllText((Join-Path $root 'runtime-observations.json'),($runtime|ConvertTo-Json -Depth 16),[Text.UTF8Encoding]::new($false))
 Copy-Item -LiteralPath $fixturePath -Destination (Join-Path $root 'probe-source-copy.sharnou') -Force
 Copy-Item -LiteralPath $PSCommandPath -Destination (Join-Path $root 'Run-Rea61B2SerializerProbe.ps1') -Force
 $responseEnvelope=[ordered]@{state='PROPOSAL_ONLY_PHASE0_PROBE';magic='SHL1';magic_u32=827082835;header_size_bytes=36;header_fields=@('magic','header_size','status','token_count','diagnostic_kind','diagnostic_byte_offset','diagnostic_byte_length','diagnostic_line','diagnostic_column');field_width_bits=32;byte_order='little-endian';token_record_size_bytes=24;token_records_begin_at_byte=36;status_values=@{success=0;lexical_diagnostic=1;resource_or_capacity_failure=2};token_count_on_failure=0;phase0_probe_appends_int32_max_word_at_byte=36;frozen_only_after_independent_review=$false}
 [IO.File]::WriteAllText((Join-Path $root 'response-envelope-proposal.json'),($responseEnvelope|ConvertTo-Json -Depth 12),[Text.UTF8Encoding]::new($false))
 $report=[ordered]@{schema='rea61b2-serializer-primary/1';disposition='PASS_REA61B2_SERIALIZER_FEASIBILITY_CANDIDATE';engine_head=$eh;compiler_head=$ch;dll_name='SharnouRea61B2SerializerProbe.dll';dll_bytes=(Get-Item $dllPath).Length;dll_sha256=(HashFile $dllPath);pe=$pe;suites=$suiteResults.ToArray();runtime=$runtime;response_envelope=$responseEnvelope;native_lexer_implemented=$false;response_envelope_frozen=$false;all_22_lexical_vectors_executed_by_lexer=$false;all_26_parser_vectors_executed_by_parser=$false;dxbc_qualified=$false}
 [IO.File]::WriteAllText((Join-Path $root 'PrimaryReport.json'),($report|ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))
 $mf=Join-Path $root 'evidence-manifest.tsv';$rows=[Collections.Generic.List[string]]::new();foreach($f in (Get-ChildItem -LiteralPath $root -File -Recurse|Sort-Object FullName)){if($f.FullName-eq $mf){continue};$rel=$f.FullName.Substring($root.Length).TrimStart([char[]]@([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar)).Replace('\','/');$rows.Add((HashFile $f.FullName)+[char]9+[string]$f.Length+[char]9+$rel)};[IO.File]::WriteAllText($mf,($rows-join [Environment]::NewLine)+[Environment]::NewLine,[Text.UTF8Encoding]::new($false))
 if(Test-Path $zipPath){Remove-Item $zipPath -Force};[IO.Compression.ZipFile]::CreateFromDirectory($root,$zipPath,[IO.Compression.CompressionLevel]::Optimal,$false)
 Write-Host ("B.2 serializer feasibility candidate created; files={0}; SHA256={1}" -f $rows.Count,(HashFile $zipPath))
}
finally{foreach($p in $allocs){try{[Runtime.InteropServices.Marshal]::FreeHGlobal($p)}catch{}};if($module-ne [IntPtr]::Zero -and $null-ne $interop){try{$a=[object[]]::new(1);$a[0]=[IntPtr]$module;$null=$interop.GetMethod('FreeLibrary').Invoke([object]$null,$a)}catch{}}}
