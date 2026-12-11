[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$RepositoryRoot,[Parameter(Mandatory=$true)][string]$CompilerRoot,[Parameter(Mandatory=$true)][string]$EvidenceRoot,[Parameter(Mandatory=$true)][string]$EngineHead)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$ExpectedCompilerHead='915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
$ExpectedStage0Blob='23d0dd2a99093f25abae5cc4bf1829f7f0e6a469'
if($EngineHead -notmatch '^[0-9a-f]{40}$'){throw 'ENGINE_HEAD_INVALID'}
$RepositoryRoot=[IO.Path]::GetFullPath($RepositoryRoot);$CompilerRoot=[IO.Path]::GetFullPath($CompilerRoot);$EvidenceRoot=[IO.Path]::GetFullPath($EvidenceRoot)
if(Test-Path -LiteralPath $EvidenceRoot){Remove-Item -LiteralPath $EvidenceRoot -Recurse -Force}
New-Item -ItemType Directory -Path $EvidenceRoot -Force|Out-Null
$stage0=Join-Path $CompilerRoot 'Stage0\SharnouCompiler.ps1'
if(-not(Test-Path -LiteralPath $stage0 -PathType Leaf)){throw 'STAGE0_MISSING'}
if(-not(Test-Path -LiteralPath (Join-Path $CompilerRoot 'Tools\SharnouPEVerify.ps1') -PathType Leaf)){throw 'PE_VERIFIER_MISSING'}
$compilerHead=(& git -C $CompilerRoot rev-parse HEAD).Trim()
$stage0Blob=(& git -C $CompilerRoot rev-parse 'HEAD:Stage0/SharnouCompiler.ps1').Trim()
if($LASTEXITCODE -ne 0 -or $compilerHead -cne $ExpectedCompilerHead -or $stage0Blob -cne $ExpectedStage0Blob){throw ("COMPILER_PIN_MISMATCH:{0}:{1}" -f $compilerHead,$stage0Blob)}
$sourceOriginal=Join-Path $RepositoryRoot 'tests\native-host\NativeHostProbe.sharnou'
if(-not(Test-Path -LiteralPath $sourceOriginal -PathType Leaf)){throw 'SOURCE_FIXTURE_MISSING'}
$sourceDir=Join-Path $EvidenceRoot 'source';New-Item -ItemType Directory -Path $sourceDir -Force|Out-Null
$source=Join-Path $sourceDir 'NativeHostProbe.sharnou';Copy-Item -LiteralPath $sourceOriginal -Destination $source
$sourceSha=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash.ToLowerInvariant()
$fixture=Join-Path $EvidenceRoot 'host-binding-fixture.bin'
[IO.File]::WriteAllBytes($fixture,[byte[]]@(0x53,0x48,0x41,0x52,0x4E))
$fixtureSha=(Get-FileHash -LiteralPath $fixture -Algorithm SHA256).Hash.ToLowerInvariant()
$exe=Join-Path $EvidenceRoot 'NativeHostProbe.exe';$compilerLog=Join-Path $EvidenceRoot 'compiler-output.txt'
$env:SHARNOU_EXACT_HEAD_SHA=$EngineHead
try{& $stage0 -Source $source -Output $exe -OutputKind Executable *> $compilerLog}catch{$_|Out-String|Add-Content -LiteralPath $compilerLog;throw "STAGE0_COMPILE_FAILED:$($_.Exception.Message)"}
if(-not(Test-Path -LiteralPath $exe -PathType Leaf)){throw 'STAGE0_OUTPUT_MISSING'}

function U16([byte[]]$b,[int]$o){if($o -lt 0 -or $o+2 -gt $b.Length){throw 'PE_U16_BOUNDS'};[BitConverter]::ToUInt16($b,$o)}
function U32([byte[]]$b,[int]$o){if($o -lt 0 -or $o+4 -gt $b.Length){throw 'PE_U32_BOUNDS'};[BitConverter]::ToUInt32($b,$o)}
function U64([byte[]]$b,[int]$o){if($o -lt 0 -or $o+8 -gt $b.Length){throw 'PE_U64_BOUNDS'};[BitConverter]::ToUInt64($b,$o)}
function ZStr([byte[]]$b,[int]$o){if($o -lt 0 -or $o -ge $b.Length){throw 'PE_STRING_BOUNDS'};$e=$o;while($e -lt $b.Length -and $b[$e] -ne 0){$e++};if($e -eq $b.Length){throw 'PE_STRING_TERMINATOR'};[Text.Encoding]::ASCII.GetString($b,$o,$e-$o)}
function Rva([UInt32]$r,[UInt32]$n,[object[]]$s,[int]$length){foreach($x in $s){$d=[Int64]$r-[Int64]$x.va;if($d -ge 0 -and $d+[Int64]$n -le [Int64]$x.raw){$o=[Int64]$x.ptr+$d;if($o -lt 0 -or $o+[Int64]$n -gt $length){throw 'PE_RVA_FILE_ESCAPE'};return [int]$o}};throw ('PE_RVA_UNMAPPED:{0:X8}' -f $r)}
function Get-PEImports([string]$path){
 [byte[]]$b=[IO.File]::ReadAllBytes($path)
 if($b.Length -lt 512 -or $b[0] -ne 0x4D -or $b[1] -ne 0x5A){throw 'PE_MZ_INVALID'}
 $pe=[int](U32 $b 0x3C);if($b[$pe] -ne 0x50 -or $b[$pe+1] -ne 0x45){throw 'PE_SIGNATURE_INVALID'}
 $machine=U16 $b ($pe+4);$count=U16 $b ($pe+6);$optSize=U16 $b ($pe+20);$opt=$pe+24
 if($machine -ne 0x8664 -or (U16 $b $opt) -ne 0x20B){throw 'PE_NOT_AMD64_PE32_PLUS'}
 $sections=[Collections.Generic.List[object]]::new()
 for($i=0;$i -lt $count;$i++){$h=$opt+$optSize+40*$i;$sections.Add([pscustomobject]@{name=([Text.Encoding]::ASCII.GetString($b,$h,8).Trim([char[]]@(0)));va=(U32 $b ($h+12));raw=(U32 $b ($h+16));ptr=(U32 $b ($h+20))})}
 $importRva=U32 $b ($opt+120);$importSize=U32 $b ($opt+124);if($importRva -eq 0 -or $importSize -lt 20){throw 'PE_IMPORT_DIR_MISSING'}
 $dlls=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);$imports=[Collections.Generic.List[object]]::new();$descriptorCount=0
 for($d=0;$d -lt [Math]::Min(128,[int]($importSize/20));$d++){
  $at=Rva ([UInt32]($importRva+$d*20)) 20 $sections.ToArray() $b.Length
  $oft=U32 $b $at;$nr=U32 $b ($at+12);$ft=U32 $b ($at+16);if(($oft -bor $nr -bor $ft) -eq 0){break}
  $descriptorCount++;$dll=ZStr $b (Rva $nr 1 $sections.ToArray() $b.Length);$null=$dlls.Add($dll);$lookup=if($oft -ne 0){$oft}else{$ft};$terminated=$false
  for($t=0;$t -lt 4096;$t++){
   $thunk=U64 $b (Rva ([UInt32]($lookup+$t*8)) 8 $sections.ToArray() $b.Length)
   if($thunk -eq 0){$terminated=$true;break}
   $thunkBytes=[BitConverter]::GetBytes($thunk)
   if(($thunkBytes[7] -band 0x80) -ne 0){$imports.Add([pscustomobject]@{dll=$dll;name=('ORDINAL_'+([UInt16]($thunk -band 0xFFFF)))})}
   else{$hint=Rva ([UInt32]($thunk -band [UInt64]0x7FFFFFFF)) 3 $sections.ToArray() $b.Length;$imports.Add([pscustomobject]@{dll=$dll;name=(ZStr $b ($hint+2))})}
  }
  if(-not $terminated){throw 'PE_THUNK_UNTERMINATED'}
 }
 if($descriptorCount -eq 0){throw 'PE_IMPORTS_EMPTY'}
 return [pscustomobject]@{bytes=$b.Length;sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant();machine=('0x{0:X4}' -f $machine);optional_magic='0x020B';entry_point_rva=('0x{0:X8}' -f (U32 $b ($opt+16)));section_count=$count;sections=@($sections.ToArray());import_descriptor_count=$descriptorCount;import_dlls=@($dlls|Sort-Object);imports=@($imports.ToArray());import_count=$imports.Count;exception_directory_rva=(U32 $b ($opt+136));exception_directory_size=(U32 $b ($opt+140));delay_import_directory_rva=(U32 $b ($opt+216));delay_import_directory_size=(U32 $b ($opt+220));clr_directory_rva=(U32 $b ($opt+224));clr_directory_size=(U32 $b ($opt+228))}
}

$stdoutPath=Join-Path $EvidenceRoot 'runtime-stdout.txt';$stderrPath=Join-Path $EvidenceRoot 'runtime-stderr.txt'
$psi=[Diagnostics.ProcessStartInfo]::new();$psi.FileName=$exe;$psi.WorkingDirectory=$EvidenceRoot;$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true
$p=[Diagnostics.Process]::new();$p.StartInfo=$psi
if(-not $p.Start()){throw 'NATIVE_PROCESS_START_FAILED'}
$outTask=$p.StandardOutput.ReadToEndAsync();$errTask=$p.StandardError.ReadToEndAsync()
if(-not $p.WaitForExit(60000)){try{$p.Kill()}catch{};throw 'NATIVE_HOST_TIMEOUT'}
$p.WaitForExit();$stdout=$outTask.GetAwaiter().GetResult();$stderr=$errTask.GetAwaiter().GetResult()
[IO.File]::WriteAllText($stdoutPath,$stdout,[Text.UTF8Encoding]::new($false));[IO.File]::WriteAllText($stderrPath,$stderr,[Text.UTF8Encoding]::new($false))
if($p.ExitCode -ne 0){throw "NATIVE_HOST_EXIT_CODE:$($p.ExitCode):$stderr"}
$expected=[ordered]@{file_exists='1';file_size='5';asset_read_count='5';asset_read_byte0='83';window_probe='1';thread_sync_probe='1';d3d11_frames='3'}
foreach($key in $expected.Keys){$rx='(?m)^'+[Regex]::Escape($key)+'\r?\n'+[Regex]::Escape([string]$expected[$key])+'\r?\n';if(-not [Regex]::IsMatch($stdout,$rx)){throw "NATIVE_HOST_VALUE_MISMATCH:$key; output=$stdout"}}
if($stdout -notmatch 'D3D11: window=PASS device=PASS swapchain=PASS rtv=PASS frames=3 elapsed_ms='){throw "D3D11_CHECKPOINTS_MISSING:$stdout"}
$pe=Get-PEImports $exe
foreach($dll in @('KERNEL32.dll','USER32.dll','D3D11.dll','DXGI.dll')){if($pe.import_dlls -notcontains $dll){throw "IMPORT_DLL_MISSING:$dll"}}
$names=@($pe.imports|ForEach-Object{$_.name})
foreach($name in @('CreateFileA','GetFileSizeEx','ReadFile','CloseHandle','CreateWindowExA','PeekMessageA','CreateThread','WaitForSingleObject','CreateMutexA','ReleaseMutex','D3D11CreateDeviceAndSwapChain','CreateDXGIFactory')){if($names -notcontains $name){throw "IMPORT_MISSING:$name"}}
foreach($name in @('D3DCompile','D3DReflect','LoadLibraryA','LoadLibraryW','GetProcAddress','WinHttpOpen','InternetOpenA')){if($names -contains $name){throw "UNEXPECTED_IMPORT:$name"}}
$report=[ordered]@{
 schema='sharnou-native-host-runtime-primary/1';disposition='PASS_NATIVE_HOST_RUNTIME_PRIMARY'
 engine_head=$EngineHead;compiler_head=$compilerHead;stage0_blob=$stage0Blob
 stage0_cli='-Source <Sharnou source> -Output <PE path> -OutputKind Executable';compiler_host='Windows PowerShell/.NET Stage0 bootstrap';powershell_version=$PSVersionTable.PSVersion.ToString()
 os_caption=(Get-CimInstance Win32_OperatingSystem).Caption;os_build=(Get-CimInstance Win32_OperatingSystem).BuildNumber
 source=[ordered]@{path='source/NativeHostProbe.sharnou';bytes=(Get-Item $source).Length;sha256=$sourceSha}
 fixture=[ordered]@{path='host-binding-fixture.bin';bytes=(Get-Item $fixture).Length;sha256=$fixtureSha}
 executable=$pe
 runtime=[ordered]@{executed=$true;exit_code=$p.ExitCode;stdout_path='runtime-stdout.txt';stderr_path='runtime-stderr.txt';validated_values=$expected;d3d11_checkpoints='window/device/swapchain/rtv';d3d11_frames=3;adapter_mode='NOT_OBSERVED: hardware versus WARP not distinguished by intrinsic';geometry_draw=$false}
 scope=@('exact Stage0 pin source compilation','AMD64 PE32+ output','bounded native file reads','hidden Win32 window create/update/pump/destroy','native worker-thread and mutex probe','D3D11 device/swapchain/render-target solid-clear loop','actual executable run and return-value checks','normal PE import parsing')
 exclusions=@('full Engine C++ translation unit build','general FFI or COM','application WndProc callbacks','persistent event loop','shader compilation or geometry draw','physical GPU adapter identification','selected-root filesystem sandbox','capability permission enforcement')
}
$reportPath=Join-Path $EvidenceRoot 'PrimaryReport.json';[IO.File]::WriteAllText($reportPath,($report|ConvertTo-Json -Depth 32),[Text.UTF8Encoding]::new($false))
$prefix=$EvidenceRoot.TrimEnd([char[]]@([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar))+[IO.Path]::DirectorySeparatorChar;$files=[Collections.Generic.List[object]]::new()
foreach($item in (Get-ChildItem -LiteralPath $EvidenceRoot -File -Recurse|Sort-Object FullName)){
 if($item.Name -eq 'evidence-manifest.json'){continue}
 $relative=$item.FullName.Substring($prefix.Length).Replace('\','/')
 if($relative.StartsWith('/') -or $relative.Split('/').Contains('..')){throw "EVIDENCE_PATH_INVALID:$relative"}
 $files.Add([pscustomobject]@{path=$relative;bytes=[Int64]$item.Length;sha256=(Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash.ToLowerInvariant()})
}
$manifest=[ordered]@{schema='sharnou-native-host-evidence-manifest/1';engine_head=$EngineHead;compiler_head=$compilerHead;files=@($files.ToArray())}
[IO.File]::WriteAllText((Join-Path $EvidenceRoot 'evidence-manifest.json'),($manifest|ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))
Write-Host ('PASS: native host executable '+$pe.sha256)
Write-Host 'PASS: seven host API result checks and D3D11 runtime checkpoints.'

# Regression guard: compiler-pin mismatch diagnostics use format placeholders to avoid PowerShell variable-colon parsing.
