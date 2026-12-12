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
if($ExpectedEngineHead -notmatch '^[0-9a-f]{40}$'){throw 'EXPECTED_HEAD_INVALID'}
$manifestPath=Join-Path $PackageRoot 'evidence-manifest.json'
if(-not(Test-Path -LiteralPath $manifestPath -PathType Leaf)){throw 'MANIFEST_MISSING'}
$manifest=Get-Content -LiteralPath $manifestPath -Raw|ConvertFrom-Json
if($manifest.schema -cne 'sharnou-native-host-evidence-manifest/1' -or $manifest.engine_head -cne $ExpectedEngineHead){throw 'MANIFEST_IDENTITY_MISMATCH'}
$prefix=$PackageRoot.TrimEnd([char[]]@([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar))+[IO.Path]::DirectorySeparatorChar
$seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach($row in $manifest.files){
 $rel=[string]$row.path
 if([IO.Path]::IsPathRooted($rel) -or $rel.Contains('\') -or $rel.StartsWith('/') -or $rel.Split('/').Contains('..')){throw "UNSAFE_PATH:$rel"}
 $full=[IO.Path]::GetFullPath((Join-Path $PackageRoot $rel.Replace('/',[IO.Path]::DirectorySeparatorChar)))
 if(-not $full.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase) -or -not(Test-Path -LiteralPath $full -PathType Leaf)){throw "MISSING_OR_ESCAPING:$rel"}
 if(-not $seen.Add($rel)){throw "DUPLICATE_PATH:$rel"}
 $item=Get-Item -LiteralPath $full
 $sha=(Get-FileHash -LiteralPath $full -Algorithm SHA256).Hash.ToLowerInvariant()
 if([Int64]$item.Length -ne [Int64]$row.bytes -or $sha -cne [string]$row.sha256){throw "FILE_HASH_MISMATCH:$rel"}
}
$actual=@(Get-ChildItem -LiteralPath $PackageRoot -File -Recurse|Where-Object{$_.FullName -ne $manifestPath}|ForEach-Object{$_.FullName.Substring($prefix.Length).Replace('\','/')}|Sort-Object)
$expected=@($seen|Sort-Object)
if(($actual -join [Environment]::NewLine) -cne ($expected -join [Environment]::NewLine)){throw 'PACKAGE_CLOSURE_MISMATCH'}

function U16([byte[]]$b,[int]$o){if($o -lt 0 -or $o+2 -gt $b.Length){throw 'PE_U16_BOUNDS'};[BitConverter]::ToUInt16($b,$o)}
function U32([byte[]]$b,[int]$o){if($o -lt 0 -or $o+4 -gt $b.Length){throw 'PE_U32_BOUNDS'};[BitConverter]::ToUInt32($b,$o)}
function U64([byte[]]$b,[int]$o){if($o -lt 0 -or $o+8 -gt $b.Length){throw 'PE_U64_BOUNDS'};[BitConverter]::ToUInt64($b,$o)}
function ZStr([byte[]]$b,[int]$o){if($o -lt 0 -or $o -ge $b.Length){throw 'PE_STRING_BOUNDS'};$e=$o;while($e -lt $b.Length -and $b[$e] -ne 0){$e++};if($e -eq $b.Length){throw 'PE_STRING_NOT_TERMINATED'};[Text.Encoding]::ASCII.GetString($b,$o,$e-$o)}
function Raw([UInt32]$r,[UInt32]$n,[object[]]$sections,[int]$fileLength){
 foreach($s in $sections){$d=[Int64]$r-[Int64]$s.rva;if($d -ge 0 -and $d+[Int64]$n -le [Int64]$s.raw){$o=[Int64]$s.ptr+$d;if($o -lt 0 -or $o+[Int64]$n -gt $fileLength){throw 'PE_RVA_FILE_ESCAPE'};return [int]$o}}
 throw ('PE_RVA_UNMAPPED:{0:X8}' -f $r)
}
function Inspect-PE([string]$path){
 [byte[]]$image=[IO.File]::ReadAllBytes($path)
 if($image.Length -lt 512 -or $image[0] -ne 0x4D -or $image[1] -ne 0x5A){throw 'MZ_SIGNATURE_INVALID'}
 $pe=[int](U32 $image 0x3C)
 if(($pe+24) -gt $image.Length -or $image[$pe] -ne 0x50 -or $image[$pe+1] -ne 0x45){throw 'PE_SIGNATURE_INVALID'}
 $machine=U16 $image ($pe+4);$sectionCount=U16 $image ($pe+6);$optionalSize=U16 $image ($pe+20);$optional=$pe+24;$magic=U16 $image $optional
 if($machine -ne 0x8664 -or $magic -ne 0x20B){throw 'NOT_AMD64_PE32_PLUS'}
 $importRva=U32 $image ($optional+120);$importSize=U32 $image ($optional+124)
 if($importRva -eq 0 -or $importSize -lt 20){throw 'IMPORT_DIRECTORY_MISSING'}
 $sections=[Collections.Generic.List[object]]::new()
 for($i=0;$i -lt $sectionCount;$i++){
  $h=$optional+$optionalSize+40*$i
  if($h+40 -gt $image.Length){throw 'SECTION_TABLE_BOUNDS'}
  $sections.Add([pscustomobject]@{Name=([Text.Encoding]::ASCII.GetString($image,$h,8).Trim([char[]]@(0)));rva=(U32 $image ($h+12));raw=(U32 $image ($h+16));ptr=(U32 $image ($h+20))})
 }
 $dlls=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase);$imports=[Collections.Generic.List[object]]::new();$descriptorCount=0;$descriptorTerminated=$false
 for($d=0;$d -lt [Math]::Min(128,[int]($importSize/20));$d++){
  $at=Raw ([UInt32]($importRva+$d*20)) 20 $sections.ToArray() $image.Length
  $lookup=U32 $image $at;$nameRva=U32 $image ($at+12);$first=U32 $image ($at+16)
  if(($lookup -bor $nameRva -bor $first) -eq 0){$descriptorTerminated=$true;break}
  $descriptorCount++;$dll=ZStr $image (Raw $nameRva 1 $sections.ToArray() $image.Length);$null=$dlls.Add($dll)
  if($lookup -eq 0){$lookup=$first}
  $thunkTerminated=$false
  for($j=0;$j -lt 4096;$j++){
   $value=U64 $image (Raw ([UInt32]($lookup+8*$j)) 8 $sections.ToArray() $image.Length)
   if($value -eq 0){$thunkTerminated=$true;break}
   $valueBytes=[BitConverter]::GetBytes($value)
   if(($valueBytes[7] -band 0x80) -ne 0){$imports.Add([pscustomobject]@{Dll=$dll;Name=('ORDINAL_'+([UInt16]($value -band 0xFFFF)))})}
   else{$hint=Raw ([UInt32]($value -band [UInt64]0x7FFFFFFFFFFFFFFF)) 3 $sections.ToArray() $image.Length;$imports.Add([pscustomobject]@{Dll=$dll;Name=(ZStr $image ($hint+2))})}
  }
  if(-not $thunkTerminated){throw 'IMPORT_THUNK_UNTERMINATED'}
 }
 if(-not $descriptorTerminated -or $descriptorCount -eq 0){throw 'IMPORT_DESCRIPTOR_TERMINATOR_MISSING'}
 return [pscustomobject]@{
  bytes=$image.Length;sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
  machine=('0x{0:X4}' -f $machine);optional_magic=('0x{0:X4}' -f $magic)
  entry_point_rva=('0x{0:X8}' -f (U32 $image ($optional+16)))
  sections=@($sections.ToArray());import_descriptor_count=$descriptorCount
  import_dlls=@($dlls|Sort-Object);imports=@($imports.ToArray());import_count=$imports.Count
  exception_directory_rva=(U32 $image ($optional+136));exception_directory_size=(U32 $image ($optional+140))
  delay_import_directory_rva=(U32 $image ($optional+216));delay_import_directory_size=(U32 $image ($optional+220))
  clr_directory_rva=(U32 $image ($optional+224));clr_directory_size=(U32 $image ($optional+228))
 }
}
$exe=Join-Path $PackageRoot 'NativeHostProbe.exe'
$pe=Inspect-PE $exe
foreach($dll in @('KERNEL32.dll','USER32.dll','D3D11.dll','DXGI.dll')){if($pe.import_dlls -notcontains $dll){throw "REQUIRED_DLL_MISSING:$dll"}}
$names=@($pe.imports|ForEach-Object{$_.Name})
foreach($name in @('CreateFileA','GetFileSizeEx','ReadFile','CloseHandle','CreateWindowExA','PeekMessageA','CreateThread','WaitForSingleObject','CreateMutexA','ReleaseMutex','D3D11CreateDeviceAndSwapChain','CreateDXGIFactory')){if($names -notcontains $name){throw "REQUIRED_IMPORT_MISSING:$name"}}
foreach($name in @('D3DCompile','D3DReflect','LoadLibraryA','LoadLibraryW','GetProcAddress','WinHttpOpen','InternetOpenA')){if($names -contains $name){throw "FORBIDDEN_IMPORT_PRESENT:$name"}}

$stdoutPath=Join-Path $env:RUNNER_TEMP 'native-host-independent.stdout.txt';$stderrPath=Join-Path $env:RUNNER_TEMP 'native-host-independent.stderr.txt'
$psi=[Diagnostics.ProcessStartInfo]::new();$psi.FileName=$exe;$psi.WorkingDirectory=$PackageRoot;$psi.UseShellExecute=$false;$psi.CreateNoWindow=$true;$psi.RedirectStandardOutput=$true;$psi.RedirectStandardError=$true
$process=[Diagnostics.Process]::new();$process.StartInfo=$psi
if(-not $process.Start()){throw 'DOWNLOADED_PE_START_FAILED'}
$stdoutTask=$process.StandardOutput.ReadToEndAsync();$stderrTask=$process.StandardError.ReadToEndAsync()
if(-not $process.WaitForExit(60000)){try{$process.Kill()}catch{};throw 'DOWNLOADED_PE_TIMEOUT'}
$process.WaitForExit();$stdout=$stdoutTask.GetAwaiter().GetResult();$stderr=$stderrTask.GetAwaiter().GetResult()
[IO.File]::WriteAllText($stdoutPath,$stdout,[Text.UTF8Encoding]::new($false));[IO.File]::WriteAllText($stderrPath,$stderr,[Text.UTF8Encoding]::new($false))
if($process.ExitCode -ne 0){throw "DOWNLOADED_PE_EXIT:$($process.ExitCode):$stderr"}
$expectedValues=[ordered]@{file_exists='1';file_size='5';asset_read_count='5';asset_read_byte0='83';window_probe='1';thread_sync_probe='1';d3d11_frames='3'}
foreach($key in $expectedValues.Keys){$pattern='(?m)^'+[Regex]::Escape($key)+'\r?\n'+[Regex]::Escape([string]$expectedValues[$key])+'\r?\n';if(-not [Regex]::IsMatch($stdout,$pattern)){throw "DOWNLOADED_RUNTIME_VALUE_MISMATCH:$key"}}
if($stdout -notmatch 'D3D11: window=PASS device=PASS swapchain=PASS rtv=PASS frames=3 elapsed_ms='){throw 'DOWNLOADED_D3D11_CHECKPOINTS_MISSING'}
$report=[ordered]@{
 schema='sharnou-native-host-runtime-independent-review/1';disposition='PASS_NATIVE_HOST_RUNTIME_INDEPENDENT'
 engine_head=$ExpectedEngineHead;compiler_head=$manifest.compiler_head
 primary_manifest_sha256=(Get-FileHash -LiteralPath $manifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
 executable=$pe;package_files_verified=$manifest.files.Count;downloaded_executable_reexecuted=$true
 runtime_exit_code=$process.ExitCode;runtime_values=$expectedValues
 adapter_mode='NOT_OBSERVED: hardware versus WARP is not identified by intrinsic output';failures=0
}
$parent=Split-Path -Parent $ReviewOutput;New-Item -ItemType Directory -Path $parent -Force|Out-Null
[IO.File]::WriteAllText($ReviewOutput,($report|ConvertTo-Json -Depth 28),[Text.UTF8Encoding]::new($false))
$sha=(Get-FileHash -LiteralPath $ReviewOutput -Algorithm SHA256).Hash.ToLowerInvariant();$bytes=(Get-Item -LiteralPath $ReviewOutput).Length
[IO.File]::WriteAllText((Join-Path $parent 'evidence-manifest.tsv'),$sha+[string][char]9+$bytes+[string][char]9+'IndependentReport.json',[Text.UTF8Encoding]::new($false))
Write-Host ('PASS: independently inspected and re-executed downloaded PE '+$pe.sha256)
