[CmdletBinding()]
param([string]$OutputDirectory = ".\Build\Evidence\DG-0.2B.6",[string]$PredecessorDirectory = ".\Build\Predecessors")
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$NL=[Environment]::NewLine
$Out=[IO.Path]::GetFullPath($OutputDirectory)
$Pred=[IO.Path]::GetFullPath($PredecessorDirectory)
$Log=[Collections.Generic.List[string]]::new()
function Log([string]$m){$line="[{0}] {1}" -f [DateTime]::UtcNow.ToString("o"),$m;$Log.Add($line);Write-Host $line}
function HashBytes([byte[]]$b){$s=[Security.Cryptography.SHA256]::Create();try{return ([BitConverter]::ToString($s.ComputeHash($b))).Replace("-","").ToLowerInvariant()}finally{$s.Dispose()}}
function WriteText([string]$p,[string]$v){$parent=Split-Path -Parent $p;if($parent -and !(Test-Path -LiteralPath $parent)){New-Item -ItemType Directory -Path $parent -Force|Out-Null};[IO.File]::WriteAllText($p,$v,[Text.UTF8Encoding]::new($false))}
function WriteJson([string]$p,$v){WriteText $p ($v|ConvertTo-Json -Depth 60)}
function GetSpan([string]$id,[string]$header,[string]$pattern,$texts,$paths){
  $src=[string]$texts[$header];$m=[regex]::Match($src,$pattern)
  if(!$m.Success){throw "Source declaration missing: $id ($header)"}
  $value=$m.Value.TrimEnd([char[]]@(13,10));$start=([regex]::Matches($src.Substring(0,$m.Index),"\n")).Count+1
  return [pscustomobject]@{id=$id;header=$header;source_relative_path=$paths[$header];evidence_copy=("Headers/10.0.26100.0/"+$paths[$header]);line_start=$start;line_end=($start+([regex]::Matches($value,"\n")).Count);text=$value;sha256_utf8=(HashBytes ([Text.Encoding]::UTF8.GetBytes($value)))}
}
function FindHeader([string]$name,[string]$root){
  $all=@(Get-ChildItem -LiteralPath $root -Filter $name -File -Recurse -ErrorAction SilentlyContinue|Where-Object {$_.FullName -match [regex]::Escape([IO.Path]::DirectorySeparatorChar+"um"+[IO.Path]::DirectorySeparatorChar) -or $_.FullName -match [regex]::Escape([IO.Path]::DirectorySeparatorChar+"shared"+[IO.Path]::DirectorySeparatorChar)}|Sort-Object FullName)
  if($all.Count -eq 1){return $all[0]}
  if($all.Count -gt 1){$um=@($all|Where-Object {$_.FullName -match [regex]::Escape([IO.Path]::DirectorySeparatorChar+"um"+[IO.Path]::DirectorySeparatorChar)});if($um.Count -eq 1){return $um[0]};throw "Ambiguous SDK header: $name"}
  throw "SDK header not found: $name"
}
function ReadZipEntry([System.IO.Compression.ZipArchive]$z,[string]$n){$a=@($z.Entries|Where-Object {$_.FullName -ceq $n});if($a.Count -ne 1){throw "Expected one archive entry '$n'"};$s=$a[0].Open();$m=[IO.MemoryStream]::new();try{$s.CopyTo($m);return ,$m.ToArray()}finally{$s.Dispose();$m.Dispose()}}
function ComputeCrc32([byte[]]$b){[uint32]$c=4294967295;foreach($v in $b){$c=[uint32]($c -bxor [uint32]$v);for($i=0;$i -lt 8;$i++){if(($c -band 1)-ne 0){$c=[uint32](($c -shr 1)-bxor [uint32]3988292384)}else{$c=[uint32]($c -shr 1)}}};return [uint32]($c -bxor [uint32]4294967295)}
function GetZipCrcMap([byte[]]$b){
  $e=-1;$lo=[Math]::Max(0,$b.Length-65557);for($i=$b.Length-22;$i -ge $lo;$i--){if($b[$i] -eq 0x50 -and $b[$i+1] -eq 0x4b -and $b[$i+2] -eq 0x05 -and $b[$i+3] -eq 0x06){$e=$i;break}}
  if($e -lt 0){throw "ZIP EOCD missing"};$count=[BitConverter]::ToUInt16($b,$e+10);$p=[int][BitConverter]::ToUInt32($b,$e+16);$map=@{}
  for($i=0;$i -lt $count;$i++){if($b[$p] -ne 0x50 -or $b[$p+1] -ne 0x4b -or $b[$p+2] -ne 0x01 -or $b[$p+3] -ne 0x02){throw "Bad ZIP central directory"};$crc=[BitConverter]::ToUInt32($b,$p+16);$nl=[BitConverter]::ToUInt16($b,$p+28);$el=[BitConverter]::ToUInt16($b,$p+30);$cl=[BitConverter]::ToUInt16($b,$p+32);$name=[Text.Encoding]::UTF8.GetString($b,$p+46,$nl);if($map.ContainsKey($name)){throw "Duplicate ZIP path $name"};$map[$name]=$crc;$p+=46+$nl+$el+$cl}
  return $map
}
function VerifyArchive([string]$path,[string]$sha,[long]$bytes,[int]$entries,[int]$records,[string]$manifest){
  if(!(Test-Path -LiteralPath $path -PathType Leaf)){throw "Predecessor archive missing: $path"};$raw=[IO.File]::ReadAllBytes($path)
  if($raw.LongLength -ne $bytes -or (HashBytes $raw) -ne $sha){throw "Predecessor digest/length mismatch: $path"};$crc=GetZipCrcMap $raw;$z=[IO.Compression.ZipFile]::OpenRead($path)
  try{
    if($z.Entries.Count -ne $entries -or $crc.Count -ne $entries){throw "Predecessor entry count mismatch: $path"}
    foreach($entry in $z.Entries){$data=ReadZipEntry $z $entry.FullName;if((ComputeCrc32 $data) -ne [uint32]$crc[$entry.FullName]){throw "CRC mismatch: $($entry.FullName)"}}
    $manifestText=[Text.Encoding]::UTF8.GetString((ReadZipEntry $z $manifest));$rows=[Collections.Generic.List[object]]::new()
    foreach($ln0 in ($manifestText -split [char]10)){$ln=$ln0.TrimEnd([char]13);$first=$ln.IndexOf("  ",[StringComparison]::Ordinal);$last=$ln.LastIndexOf("  (",[StringComparison]::Ordinal);if($first -eq 64 -and $last -gt $first -and $ln.EndsWith(" bytes)",[StringComparison]::Ordinal)){[long]$n=0;$st=$ln.Substring($last+3,$ln.Length-($last+3)-7);if(![long]::TryParse($st,[ref]$n)){throw "Bad manifest byte count"};$rows.Add([pscustomobject]@{sha=$ln.Substring(0,64);path=$ln.Substring(66,$last-66);bytes=$n})}}
    if($rows.Count -ne $records){throw "Predecessor manifest row count mismatch: $path"}
    foreach($r in $rows){$data=ReadZipEntry $z $r.path;if($data.LongLength -ne $r.bytes -or (HashBytes $data) -ne $r.sha){throw "Predecessor manifest mismatch: $($r.path)"}}
    return [pscustomobject]@{path=[IO.Path]::GetFileName($path);sha256=$sha;bytes=$bytes;entries=$entries;manifest_records=$records;crc="PASS_ALL_ENTRIES";manifest="PASS_ALL_RECORDS"}
  }finally{$z.Dispose()}
}
function PlainHtml([string]$h){$p=[regex]::Replace($h,'(?is)<script\b.*?</script>|<style\b.*?</style>',' ');$p=[regex]::Replace($p,'(?s)<[^>]+>',' ');return [regex]::Replace([Net.WebUtility]::HtmlDecode($p),'\s+',' ').Trim()}
function Excerpt([string]$plain,[string]$anchor,[int]$before=160,[int]$after=850){$i=$plain.IndexOf($anchor,[StringComparison]::OrdinalIgnoreCase);if($i -lt 0){throw "Documentation anchor missing: $anchor"};$s=[Math]::Max(0,$i-$before);$n=[Math]::Min($plain.Length-$s,$before+$after);return $plain.Substring($s,$n)}
function Normalize([string]$s){return [regex]::Replace($s,'\s+',' ').Trim()}
function SplitArgs([string]$s){$s=[regex]::Replace($s,'(?m)^\s*THIS_\s*','');$s=[regex]::Replace($s,'(?m)^\s*THIS\s*$','');$s=$s.Trim();if(!$s){return @()};$a=[Collections.Generic.List[string]]::new();$d=0;$start=0;for($i=0;$i -lt $s.Length;$i++){if($s[$i] -eq '('){$d++}elseif($s[$i] -eq ')'){$d--}elseif($s[$i] -eq ',' -and $d -eq 0){$a.Add($s.Substring($start,$i-$start).Trim());$start=$i+1}};$a.Add($s.Substring($start).Trim());return ,@($a)}
$Started=[DateTime]::UtcNow
New-Item -ItemType Directory -Path $Out -Force|Out-Null
Log "DG-0.2B.6 source-only ID3DInclude ABI and lifetime capture."
Log "No D3DCompile/D3DPreprocess call, callback invocation, COM activation, DLL load, compiler, runtime vtable read or Engine mutation."
if($env:RUNNER_OS -ne "Windows" -or $env:RUNNER_ARCH -ne "X64"){throw "Pinned Windows AMD64 runner required."}
$os=Get-CimInstance Win32_OperatingSystem
if($os.BuildNumber -ne "20348" -or $env:ImageOS -ne "win22" -or $env:ImageVersion -ne "20261129.381.1"){throw "Pinned win22 20261129.381.1 image mismatch."}
$SdkVersion="10.0.26100.0";$sdkRoot=Join-Path (Join-Path ([Environment]::GetEnvironmentVariable("ProgramFiles(x86)")) "Windows Kits\10\Include") $SdkVersion
if(!(Test-Path -LiteralPath $sdkRoot -PathType Container)){throw "Pinned SDK include root absent."}
$specs=@(
 @{name="DG-0.2B.1-Baseline.zip";sha="3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0";bytes=639092;entries=32;records=24;manifest="DG-0.2B.1-Hashes.txt"},
 @{name="DG-0.2B.2-Call-Frame-ABI.zip";sha="668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2";bytes=297747;entries=23;records=22;manifest="DG-0.2B.2-Hashes.txt"},
 @{name="DG-0.2B.3-GUID-REFIID-HRESULT.zip";sha="404bfc80d71ac0b62dc3e92cc52e51a94b1764d8f1e121ebd22a7722ef6d2cfe";bytes=514122;entries=19;records=18;manifest="DG-0.2B.3-Hashes.txt"},
 @{name="DG-0.2B.4-IUnknown-Blob-Interface.zip";sha="9f96a807fc7df482ff4be73194d2661571ce289808f83d144f20c99391f1468a";bytes=778683;entries=38;records=37;manifest="DG-0.2B.4-Hashes.txt"},
 @{name="DG-0.2B.5-ID3D11ShaderReflection-Interface.zip";sha="a7929c1cff1577e3787c754aa30819ad7fc38328bc57b0a2c1c29fb0567d96bf";bytes=605448;entries=28;records=27;manifest="DG-0.2B.5-Hashes.txt"}
)
$archiveResults=[Collections.Generic.List[object]]::new()
foreach($spec in $specs){$archiveResults.Add((VerifyArchive (Join-Path $Pred $spec.name) $spec.sha $spec.bytes $spec.entries $spec.records $spec.manifest));Log "PREDECESSOR $($spec.name) verified"}
$required=@("d3dcommon.h","d3dcompiler.h","basetsd.h","guiddef.h","minwindef.h","windef.h","winerror.h","winnt.h","basetyps.h","rpcndr.h")
$texts=@{};$paths=@{};$headerRows=[Collections.Generic.List[object]]::new()
$b5=[IO.Compression.ZipFile]::OpenRead((Join-Path $Pred "DG-0.2B.5-ID3D11ShaderReflection-Interface.zip"));$b5HeaderHashes=@{}
try{
 foreach($name in @("d3dcommon.h","basetsd.h","guiddef.h","minwindef.h","windef.h","winerror.h","winnt.h","basetyps.h","rpcndr.h")){
  $matches=@($b5.Entries|Where-Object {$_.FullName -match ("Headers/10\.0\.26100\.0/.*/"+[regex]::Escape($name)+"$")})
  if($matches.Count -ne 1){throw "B.5 accepted source does not contain exactly one $name"}
  $data=ReadZipEntry $b5 $matches[0].FullName;$b5HeaderHashes[$name]=HashBytes $data
 }
}finally{$b5.Dispose()}
$headerRoot=Join-Path $Out "Headers\10.0.26100.0";New-Item -ItemType Directory -Path $headerRoot -Force|Out-Null
foreach($name in $required){
 $f=FindHeader $name $sdkRoot;$raw=[IO.File]::ReadAllBytes($f.FullName);$hash=HashBytes $raw
 if($b5HeaderHashes.ContainsKey($name) -and $hash -ne $b5HeaderHashes[$name]){throw "SDK source drift versus accepted B.5 header $name"}
 $rel=$f.FullName.Substring($sdkRoot.Length).TrimStart([char[]]@([char]92,[char]47)).Replace("\","/")
 $dest=Join-Path $headerRoot ($rel.Replace("/",[IO.Path]::DirectorySeparatorChar));New-Item -ItemType Directory -Path (Split-Path -Parent $dest) -Force|Out-Null;[IO.File]::WriteAllBytes($dest,$raw)
 $texts[$name]=[Text.Encoding]::UTF8.GetString($raw);$paths[$name]=$rel
 $headerRows.Add([pscustomobject]@{header=$name;installed_path=$f.FullName;source_relative_path=$rel;evidence_copy=("Headers/10.0.26100.0/"+$rel);byte_length=$raw.Length;sha256=$hash;accepted_B5_identical=($b5HeaderHashes.ContainsKey($name))})
 Log "HEADER $rel bytes=$($raw.Length) sha256=$hash"
}
$d3d=[string]$texts["d3dcommon.h"]
$blockPattern='(?ms)typedef\s+interface\s+ID3DInclude\s+ID3DInclude\s*;\s*#undef\s+INTERFACE\s*#define\s+INTERFACE\s+ID3DInclude\s*DECLARE_INTERFACE\(ID3DInclude\)\s*\{.*?\}\s*;\s*typedef\s+ID3DInclude\s*\*\s*LPD3DINCLUDE\s*;'
$blockMatch=[regex]::Match($d3d,$blockPattern)
if(!$blockMatch.Success){throw "Complete ID3DInclude typedef, macro declaration and trailing alias not found"}
$block=$blockMatch.Value
$methodPattern='(?ms)STDMETHOD(?:_\(\s*(?<return>[^,]+),\s*(?<name>\w+)\s*\)|\(\s*(?<hresult>\w+)\s*\))\s*\((?<args>.*?)\)\s*PURE;'
$mm=[regex]::Matches($block,$methodPattern);if($mm.Count -ne 2){throw "Expected exactly Open and Close declarations; found $($mm.Count)"}
$methodNames=@();$parsed=[Collections.Generic.List[object]]::new()
foreach($m in $mm){$name=if($m.Groups["name"].Success){$m.Groups["name"].Value}else{$m.Groups["hresult"].Value};$ret=if($m.Groups["return"].Success){$m.Groups["return"].Value.Trim()}else{"HRESULT"};$methodNames+= $name;$parsed.Add([pscustomobject]@{name=$name;return_type=$ret;arguments=$m.Groups["args"].Value.Trim();source=$m.Value.Trim()})}
if(($methodNames -join ",") -cne "Open,Close"){throw "Unexpected ID3DInclude method order: $($methodNames -join ',')"}
$openArgs=SplitArgs $parsed[0].arguments;$closeArgs=SplitArgs $parsed[1].arguments
$openExpected=@("D3D_INCLUDE_TYPE IncludeType","LPCSTR pFileName","LPCVOID pParentData","LPCVOID *ppData","UINT *pBytes")
if($openArgs.Count -ne 5 -or $closeArgs.Count -ne 1){throw "Open/Close parameter count mismatch"}
for($i=0;$i -lt 5;$i++){if((Normalize $openArgs[$i]) -cne (Normalize $openExpected[$i])){throw "Open argument $i mismatch: $($openArgs[$i])"}}
if((Normalize $closeArgs[0]) -cne "LPCVOID pData"){throw "Close pData declaration mismatch"}
$noUuid=($block -notmatch "MIDL_INTERFACE|DECLSPEC_UUID|DEFINE_GUID|IID_ID3DInclude") -and ($d3d -notmatch "IID_ID3DInclude")
if(!$noUuid){throw "ID3DInclude UUID/IID token unexpectedly present in declaration/header"}
if($block -match "IUnknown|:\s*public"){throw "Unexpected IUnknown/base inheritance in ID3DInclude block"}
$sal=@([regex]::Matches($block,'(?<!\w)_(?:In|Out|Inout|Outptr|Outptr_result|Ret_maybenull|When|Success)\w*_')|ForEach-Object {$_.Value}|Select-Object -Unique)
$enumPattern='(?ms)typedef\s+enum\s+_D3D_INCLUDE_TYPE\s*\{.*?\}\s*D3D_INCLUDE_TYPE\s*;'
$enumSpan=GetSpan "D3D_INCLUDE_TYPE_ENUM" "d3dcommon.h" $enumPattern $texts $paths
$enumText=$enumSpan.text
$enumPatterns=@{
 D3D_INCLUDE_LOCAL='(?m)D3D_INCLUDE_LOCAL\s*=\s*0\s*,'
 D3D_INCLUDE_SYSTEM='(?m)D3D_INCLUDE_SYSTEM\s*=\s*\(\s*D3D_INCLUDE_LOCAL\s*\+\s*1\s*\)\s*,'
 D3D10_INCLUDE_LOCAL='(?m)D3D10_INCLUDE_LOCAL\s*=\s*D3D_INCLUDE_LOCAL\s*,'
 D3D10_INCLUDE_SYSTEM='(?m)D3D10_INCLUDE_SYSTEM\s*=\s*D3D_INCLUDE_SYSTEM\s*,'
 D3D_INCLUDE_FORCE_DWORD='(?m)D3D_INCLUDE_FORCE_DWORD\s*=\s*0x7fffffff\b'
}
foreach($key in $enumPatterns.Keys){if(![regex]::IsMatch($enumText,$enumPatterns[$key])){throw "Pinned enum expression mismatch: $key"}}
$enumRecords=@(
 @{name="D3D_INCLUDE_LOCAL";value=0;expression="0"}
 @{name="D3D_INCLUDE_SYSTEM";value=1;expression="( D3D_INCLUDE_LOCAL + 1 )"}
 @{name="D3D10_INCLUDE_LOCAL";value=0;expression="D3D_INCLUDE_LOCAL"}
 @{name="D3D10_INCLUDE_SYSTEM";value=1;expression="D3D_INCLUDE_SYSTEM"}
 @{name="D3D_INCLUDE_FORCE_DWORD";value=2147483647;expression="0x7fffffff"}
)
$basetyps=[string]$texts["basetyps.h"]
$cppMacro=[regex]::Match($basetyps,'(?s)#if\s+defined\(__cplusplus\)\s*&&\s*!defined\(CINTERFACE\)(?<body>.*?)\r?\n#else\r?\n\s*#define\s+interface\s+struct')
$cMacro=[regex]::Match($basetyps,'(?s)#if\s+defined\(__cplusplus\)\s*&&\s*!defined\(CINTERFACE\).*?\r?\n#else\r?\n\s*#define\s+interface\s+struct(?<body>.*?)\r?\n#endif')
if(!$cppMacro.Success -or !$cMacro.Success){throw "Could not capture complete basetyps C++/C macro branches"}
$cppNorm=Normalize $cppMacro.Groups["body"].Value;$cNorm=Normalize $cMacro.Groups["body"].Value
foreach($needle in @("#define DECLARE_INTERFACE(iface) interface DECLSPEC_NOVTABLE iface","#define STDMETHOD(method) virtual COM_DECLSPEC_NOTHROW HRESULT STDMETHODCALLTYPE method","#define THIS_","#define THIS void")){if(!$cppNorm.Contains($needle)){throw "C++ interface macro not found: $needle"}}
foreach($needle in @("#define DECLARE_INTERFACE(iface) typedef interface iface {","struct iface##Vtbl FAR* lpVtbl;","#define STDMETHOD(method) HRESULT (STDMETHODCALLTYPE * method)","#define THIS_ INTERFACE FAR* This,","#define THIS INTERFACE FAR* This")){if(!$cNorm.Contains($needle)){throw "C interface macro not found: $needle"}}
if($cNorm -notmatch 'typedef\s+interface\s+iface' -or $cNorm -notmatch 'struct\s+iface##Vtbl' -or $cNorm -notmatch 'lpVtbl'){throw "C vtable expansion evidence incomplete"}
$compileText=[string]$texts["d3dcompiler.h"]
$compilePattern='(?ms)HRESULT\s+WINAPI\s+D3DCompile\s*\(.*?\)\s*;'
$preprocessPattern='(?ms)HRESULT\s+WINAPI\s+D3DPreprocess\s*\(.*?\)\s*;'
$compileDecl=[regex]::Match($compileText,$compilePattern);$preprocessDecl=[regex]::Match($compileText,$preprocessPattern)
if(!$compileDecl.Success -or !$preprocessDecl.Success){throw "Pinned d3dcompiler.h D3DCompile/D3DPreprocess declaration not found"}
foreach($decl in @($compileDecl.Value,$preprocessDecl.Value)){if($decl -notmatch 'ID3DInclude\s*\*\s*pInclude'){throw "Compiler entrypoint does not declare ID3DInclude* pInclude"}}
$spanList=[Collections.Generic.List[object]]::new()
$spanList.Add((GetSpan "ID3DINCLUDE_COMPLETE_DECLARATION" "d3dcommon.h" $blockPattern $texts $paths))
$spanList.Add($enumSpan)
$spanList.Add((GetSpan "BASETYPS_CPP_INTERFACE_MACROS" "basetyps.h" '(?s)#if\s+defined\(__cplusplus\)\s*&&\s*!defined\(CINTERFACE\).*?\r?\n#else\r?\n\s*#define\s+interface\s+struct' $texts $paths))
$spanList.Add((GetSpan "BASETYPS_C_INTERFACE_MACROS" "basetyps.h" '(?s)#if\s+defined\(__cplusplus\)\s*&&\s*!defined\(CINTERFACE\).*?\r?\n#else\r?\n\s*#define\s+interface\s+struct(?<body>.*?)\r?\n#endif' $texts $paths))
$spanList.Add((GetSpan "D3D_COMPILE_INCLUDE_PARAMETER" "d3dcompiler.h" $compilePattern $texts $paths))
$spanList.Add((GetSpan "D3D_PREPROCESS_INCLUDE_PARAMETER" "d3dcompiler.h" $preprocessPattern $texts $paths))
foreach($spec in @(
 @{id="LPCSTR_TYPE";header="winnt.h";pattern='(?m)^.*\btypedef\b.*\bLPCSTR\b.*;\s*$'},
 @{id="LPCVOID_TYPE";header="minwindef.h";pattern='(?m)^.*\btypedef\b.*\bLPCVOID\b.*;\s*$'},
 @{id="UINT_TYPE";header="minwindef.h";pattern='(?m)^.*\btypedef\b.*\bUINT\b.*;\s*$'},
 @{id="HRESULT_TYPE";header="winnt.h";pattern='(?m)^.*\btypedef\b.*\bHRESULT\b.*;\s*$'},
 @{id="STDMETHODCALLTYPE_BRANCH";header="winnt.h";pattern='(?ms)#if\s+defined\(_WIN32\)\s+\|\|\s+defined\(_MPPC_\).*?#ifdef\s+_68K_\s*#define\s+STDMETHODCALLTYPE\s+__cdecl\s*#else\s*#define\s+STDMETHODCALLTYPE\s+__stdcall\s*#endif'}
)){
 try{$spanList.Add((GetSpan $spec.id $spec.header $spec.pattern $texts $paths))}catch{if($spec.id -eq "LPCVOID_TYPE" -or $spec.id -eq "HRESULT_TYPE"){foreach($hn in @("windef.h","winerror.h","basetsd.h")){try{$spanList.Add((GetSpan $spec.id $hn $spec.pattern $texts $paths));break}catch{}};if(@($spanList|Where-Object {$_.id -eq $spec.id}).Count -ne 1){throw}}else{throw}}
}
$docSpecs=@(
 @{id="ID3DInclude-Interface";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/nn-d3dcommon-id3dinclude";anchor="user implements to allow an application"},
 @{id="ID3DInclude-Open";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/nf-d3dcommon-id3dinclude-open";anchor="Pointer to the buffer that contains the include directives"},
 @{id="ID3DInclude-Close";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/nf-d3dcommon-id3dinclude-close";anchor="guaranteed to be called before the API"},
 @{id="D3D_INCLUDE_TYPE";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/ne-d3dcommon-d3d_include_type";anchor="D3D_INCLUDE_LOCAL = 0"},
 @{id="Compile-an-Effect";url="https://learn.microsoft.com/en-us/windows/desktop/direct3d11/d3d11-graphics-programming-guide-effects-compile";anchor="compiler might pass NULL in pParentData"},
 @{id="D3DCompile";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dcompile";anchor="A pointer to an ID3DInclude for handling include files"},
 @{id="D3DPreprocess";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dpreprocess";anchor="A pointer to an ID3DInclude for handling include files"}
)
$docRoot=Join-Path $Out "Docs\Microsoft-Learn";New-Item -ItemType Directory -Path $docRoot -Force|Out-Null
$handler=[Net.Http.HttpClientHandler]::new();$handler.AutomaticDecompression=[Net.DecompressionMethods]::GZip -bor [Net.DecompressionMethods]::Deflate -bor [Net.DecompressionMethods]::Brotli
$client=[Net.Http.HttpClient]::new($handler);$client.Timeout=[TimeSpan]::FromSeconds(90);$null=$client.DefaultRequestHeaders.UserAgent.ParseAdd("Sharnou-DG-0.2B.6-Evidence/1.0")
$docs=[Collections.Generic.List[object]]::new()
try{
 foreach($d in $docSpecs){$fetched=[DateTime]::UtcNow;$resp=$client.GetAsync($d.url).GetAwaiter().GetResult();$status=[int]$resp.StatusCode;$raw=$resp.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult();if($status -ne 200 -or $raw.Length -lt 500){throw "Learn fetch failed $($d.id): HTTP $status"};$html=[Text.Encoding]::UTF8.GetString($raw);$plain=PlainHtml $html;$ex=Excerpt $plain $d.anchor;$rel="Docs/Microsoft-Learn/$($d.id).html";[IO.File]::WriteAllBytes((Join-Path $Out ($rel.Replace("/",[IO.Path]::DirectorySeparatorChar))),$raw);$ct=$null;if($resp.Content.Headers.ContentType){$ct=$resp.Content.Headers.ContentType.ToString()};$docs.Add([pscustomobject]@{id=$d.id;url=$d.url;http_status=$status;fetched_utc=$fetched.ToString("o");content_type=$ct;evidence_copy=$rel;byte_length=$raw.Length;sha256=(HashBytes $raw);excerpt_anchor=$d.anchor;excerpt_text=$ex;excerpt_sha256_utf8=(HashBytes ([Text.Encoding]::UTF8.GetBytes($ex)));source="Official Microsoft Learn"});Log "DOC $($d.id) HTTP=$status bytes=$($raw.Length)"}
}finally{$client.Dispose();$handler.Dispose()}
$provenance=[pscustomobject]@{schema="sharnou-dg-0.2b6-source-provenance/1";source_sha=$env:GITHUB_SHA;sdk_include_version=$SdkVersion;runner=@{os=$os.Caption;build=$os.BuildNumber;architecture=$env:RUNNER_ARCH;image_os=$env:ImageOS;image_version=$env:ImageVersion};sdk_root=$sdkRoot;selected_headers=@($headerRows);source_spans=@($spanList);documentation_snapshots=@($docs);predecessor_archives=@($archiveResults);no_compiler_or_runtime_probe=$true}
$declaration=[pscustomobject]@{schema="sharnou-dg-0.2b6-id3dinclude-declaration/1";interface_name="ID3DInclude";declaration_kind="DECLARE_INTERFACE(ID3DInclude)";source_header="d3dcommon.h";source_span_id="ID3DINCLUDE_COMPLETE_DECLARATION";classification="Microsoft include callback interface; source-declared C/C++ dual form; no IUnknown inheritance or UUID/IID identity contract in the pinned declaration/header.";inherits_IUnknown=$false;declared_base_class=$null;uuid_annotation_present=$false;iid_symbol_present_in_d3dcommon_h=$false;iid_or_guid_contract="EXCLUDED_NOT_PRESENT_IN_PINNED_DECLARATION";include_type_enum=@{underlying_contract="signed 32-bit int";width_bytes=4;values=@($enumRecords)};methods=@($parsed|ForEach-Object {@{index=[array]::IndexOf($methodNames,$_.name);name=$_.name;return_type=$_.return_type;raw_arguments=$_.arguments;calling_convention="STDMETHODCALLTYPE";source_macro=$_.source}});method_count=2;IUnknown_slots=0;source_declared_order=@("Open","Close");cxx_implicit_this=$true;c_form_explicit_this=$true;sal_annotations=@($sal);sal_annotation_presence=($sal.Count -gt 0);c_form_vtable_generated_by_basetyps_macro=$true;no_queryinterface_addref_release_contract=$true;no_activation_or_runtime_probe=$true}
$vtable=[pscustomobject]@{schema="sharnou-dg-0.2b6-id3dinclude-vtable/1";c_form="DECLARE_INTERFACE expands to a C interface struct containing lpVtbl and a generated ID3DIncludeVtbl";cpp_form="interface/virtual STDMETHOD members without an IUnknown base";slot_count=2;slots=@(@{index=0;method="Open"},@{index=1;method="Close"});pointer_width_bytes=8;amd64_pointer_array_bytes=16;IUnknown_base_slots=0;this_pointer_register="RCX";explicit_parameter_registers=@("RDX","R8","R9");no_queryinterface_addref_release=$true;runtime_vtable_inspection_performed=$false}
$open=[pscustomobject]@{schema="sharnou-dg-0.2b6-open-callback/1";method="ID3DInclude::Open";vtable_index=0;return_type="HRESULT";return_width_bytes=4;return_signedness="signed";return_contract="Microsoft Learn says Open must return S_OK.";calling_convention="STDMETHODCALLTYPE";cpp_signature="HRESULT Open(D3D_INCLUDE_TYPE IncludeType, LPCSTR pFileName, LPCVOID pParentData, LPCVOID * ppData, UINT * pBytes)";c_signature="HRESULT (STDMETHODCALLTYPE *Open)(ID3DInclude *This, D3D_INCLUDE_TYPE IncludeType, LPCSTR pFileName, LPCVOID pParentData, LPCVOID * ppData, UINT * pBytes)";parameters=@(
 @{position=1;name="IncludeType";type="D3D_INCLUDE_TYPE";direction="input_documented";pointer_depth=0;width_bytes=4;signedness="signed_enum32";register="RDX"},
 @{position=2;name="pFileName";type="LPCSTR";direction="input_documented";pointer_depth=1;width_bytes=8;pointee="const CHAR";register="R8"},
 @{position=3;name="pParentData";type="LPCVOID";direction="input_documented";pointer_depth=1;width_bytes=8;pointee="const void";nullable_documented=$true;register="R9"},
 @{position=4;name="ppData";type="LPCVOID *";direction="output_documented";pointer_depth=2;width_bytes=8;pointee="pointer to const void";stack_slot_index=5;callee_entry_rsp_offset="0x28"},
 @{position=5;name="pBytes";type="UINT *";direction="output_documented";pointer_depth=1;width_bytes=8;pointee="unsigned 32-bit UINT";stack_slot_index=6;callee_entry_rsp_offset="0x30"}
);explicit_parameter_count=5;including_this_argument_count=6;stack_argument_count=2;source_spelling_is_raw_without_SAL=$true}
$close=[pscustomobject]@{schema="sharnou-dg-0.2b6-close-callback/1";method="ID3DInclude::Close";vtable_index=1;return_type="HRESULT";return_width_bytes=4;return_signedness="signed";return_contract="Microsoft Learn says Close should return S_OK.";calling_convention="STDMETHODCALLTYPE";cpp_signature="HRESULT Close(LPCVOID pData)";c_signature="HRESULT (STDMETHODCALLTYPE *Close)(ID3DInclude *This, LPCVOID pData)";parameters=@(@{position=1;name="pData";type="LPCVOID";direction="input_documented";pointer_depth=1;width_bytes=8;pointee="const void";register="RDX";semantic="exact pointer returned by corresponding successful Open, per Microsoft Learn"});explicit_parameter_count=1;including_this_argument_count=2;stack_argument_count=0}
$callFrame=[pscustomobject]@{schema="sharnou-dg-0.2b6-call-frame/1";abi="Windows AMD64";basis="B.1 8-byte pointers and 32-bit enum/UINT; B.2 integer/pointer positional register and stack rules";open=@{arguments=@(@{position=1;name="this";location="RCX"},@{position=2;name="IncludeType";location="RDX"},@{position=3;name="pFileName";location="R8"},@{position=4;name="pParentData";location="R9"},@{position=5;name="ppData";location="callee [RSP+0x28]"},@{position=6;name="pBytes";location="callee [RSP+0x30]"});register_arguments=4;stack_arguments=2;shadow_space_bytes=32;stack_argument_bytes=16;minimum_outgoing_argument_area_bytes=48;callsite_rsp_alignment_bytes=16;callee_entry_rsp_mod16=8};close=@{arguments=@(@{position=1;name="this";location="RCX"},@{position=2;name="pData";location="RDX"});register_arguments=2;stack_arguments=0;shadow_space_bytes=32;stack_argument_bytes=0;minimum_outgoing_argument_area_bytes=32;callsite_rsp_alignment_bytes=16;callee_entry_rsp_mod16=8};note="Offsets are callee-entry offsets after CALL pushes the return address. The 32-byte home area is reserved by caller; stack slots are positions five and six. ABI arithmetic only; no callback was executed."}
$bufferLife=[pscustomobject]@{schema="sharnou-dg-0.2b6-buffer-lifetime/1";supported=@(
 @{claim="A successful Open returns an include-data buffer through ppData and its byte count through pBytes.";basis="Open Microsoft Learn parameter descriptions";source_ids=@("ID3DInclude-Open")}
 @{claim="The returned include buffer remains valid until ID3DInclude::Close is called.";basis="Open Microsoft Learn ppData description";source_ids=@("ID3DInclude-Open")}
 @{claim="Close receives the pointer returned by the corresponding Open call.";basis="Close Microsoft Learn pData parameter description";source_ids=@("ID3DInclude-Close")}
 @{claim="If Open was successful, Close is guaranteed before the API using ID3DInclude returns.";basis="Close Microsoft Learn Remarks";source_ids=@("ID3DInclude-Close")}
 @{claim="The Open pParentData parameter is documented as a pointer to a container, but Microsoft guidance warns it may not identify the containing include and may be NULL; handler code should search its own include locations.";basis="Open parameter documentation and Searching for Include Files guidance";source_ids=@("ID3DInclude-Open","Compile-an-Effect")}
 @{claim="Open method must return S_OK; failure while reading the include causes the calling API to fail.";basis="Open Microsoft Learn return-value description";source_ids=@("ID3DInclude-Open")}
  @{claim="Close method should return S_OK; failure while closing the include causes the calling API to fail.";basis="Close Microsoft Learn return-value description";source_ids=@("ID3DInclude-Close")}
  @{claim="D3DCompile and D3DPreprocess expose an ID3DInclude* pInclude argument.";basis="Pinned d3dcompiler.h and official API documentation";source_ids=@("D3DCompile","D3DPreprocess")}
 );excluded=@(
 @{claim="Exact allocator/deallocator operation and whether Close must call free/delete.";reason="Documentation establishes validity through Close and describes Close as closing the include, but does not prescribe an allocator or explicit deallocation primitive."}
 @{claim="Exact moment after entering/returning Close when the buffer becomes invalid or may be reclaimed.";reason="Documentation guarantees validity until Close is called; it does not define post-call pointer invalidation timing."}
 @{claim="pParentData validity interval or ownership and guaranteed parent-buffer relationship for nested includes.";reason="The guide permits NULL and describes a container relation, but does not state a normative lifetime interval."}
 @{claim="Formal ID3DInclude handler-object lifetime interval.";reason="The docs identify a caller-supplied interface pointer and describe callbacks but do not specify a separate formal object-lifetime clause."}
 @{claim="Failed-Open Close behavior, strict callback counts, LIFO/recursive close ordering, parallelism, thread safety and duplicate-open policy.";reason="No normative rule for these edges was found in the captured Microsoft Learn source scope."}
 );implementation_policy=@("Keep the handler object alive and stable for the complete synchronous D3DCompile or D3DPreprocess invocation that receives its pointer; conservative integration policy, not a separately stated Microsoft lifetime guarantee.","Keep each returned buffer address and contents valid until its corresponding Close is entered; treat reclamation as the implementation's Close responsibility, without asserting a particular allocator or exact invalidation instant.");unresolved=@();scope_boundary="No callback was invoked; no compiler/runtime behavior measured."}
$declDiff=@"
# DG-0.2B.6 declaration reconciliation

Pinned SDK: Windows SDK include $SdkVersion; Windows Server 2022 AMD64 image $($env:ImageOS) / $($env:ImageVersion).

The exact d3dcommon.h block declares ID3DInclude using DECLARE_INTERFACE(ID3DInclude) with exactly two methods, Open then Close. It has no base argument, no IUnknown inheritance, and no UUID/IID annotation or symbol in the target declaration/header. The basetyps.h C++ branch expresses virtual methods and implicit this; the C branch expands DECLARE_INTERFACE into an interface/vtable form with explicit This. Therefore the pinned SDK exposes a source-generated two-slot C vtable form, without COM identity/reference-counting slots.

Open has five explicit parameters. Including this, its six positional integer/pointer arguments map to RCX, RDX, R8, R9, then caller stack argument positions five and six at callee [RSP+0x28] and [RSP+0x30]. The minimum outgoing area is 32-byte shadow space plus 16 bytes of stack arguments (48 bytes), with 16-byte caller stack alignment before CALL.

Close has one explicit parameter after this, so both arguments are in RCX and RDX; the minimum outgoing area is the 32-byte shadow space.

Both methods return signed 32-bit HRESULT and use STDMETHODCALLTYPE. D3D_INCLUDE_TYPE is a signed 32-bit enum under the accepted B.1 LLP64/enum baseline. UINT is unsigned 32-bit; LPCSTR and LPCVOID are 8-byte pointers; ppData is a pointer to pointer to const void.

Microsoft Learn states that Open must return S_OK and Close should return S_OK; an Open read failure or Close failure causes the API that invoked the callback to fail. The ppData buffer remains valid until Close, Close receives the pointer returned by the corresponding Open, and Close is guaranteed before the using API returns if Open succeeded. The effect guide warns that pParentData may not point to the actual containing include and may be NULL, so independent include search locations are recommended. It does not prescribe free/delete, exact post-Close invalidation timing, pParentData lifetime, handler-object lifetime, recursive ordering, concurrency or failed-Open cleanup pairing. Those unspecified edges are explicitly excluded.
"@
$unresolvedText=@"
# DG-0.2B.6 unresolved and excluded behavior

No unresolved interface identity, method order, parameter signature, pointer-width, HRESULT, enum-width or Windows AMD64 call-frame fact remains within the source-backed accepted scope.

The following lifecycle details are intentionally EXCLUDED (not silently asserted): allocator/deallocator primitive; exact post-Close pointer invalidation instant; pParentData lifetime/ownership; formal handler-object lifetime; failed-Open pairing behavior; recursion/strict LIFO ordering; invocation counts; concurrency/thread-safety; duplicate-open semantics. Conservative policies are separated in DG-0.2B.6-Buffer-Lifetime.json and are not labeled Microsoft normative rules.

No ID3DInclude callback, D3DCompile, D3DPreprocess, COM activation/method, DLL load, compiler, generated executable or runtime vtable was used. No Engine runtime/source/import/EXE was modified.
"@
WriteJson (Join-Path $Out "DG-0.2B.6-ID3DInclude-Declaration.json") $declaration
WriteJson (Join-Path $Out "DG-0.2B.6-ID3DInclude-VTable.json") $vtable
WriteJson (Join-Path $Out "DG-0.2B.6-Open-Callback.json") $open
WriteJson (Join-Path $Out "DG-0.2B.6-Close-Callback.json") $close
WriteJson (Join-Path $Out "DG-0.2B.6-Buffer-Lifetime.json") $bufferLife
WriteJson (Join-Path $Out "DG-0.2B.6-Call-Frame.json") $callFrame
WriteJson (Join-Path $Out "DG-0.2B.6-SourceProvenance.json") $provenance
WriteText (Join-Path $Out "DG-0.2B.6-DeclarationDiff.md") $declDiff
WriteText (Join-Path $Out "DG-0.2B.6-Unresolved.md") $unresolvedText
$runPath=Join-Path $Out "DG-0.2B.6-Run.log";$Log.Add("Captured $($headerRows.Count) headers, $($spanList.Count) source spans, $($docs.Count) Microsoft Learn pages, $($archiveResults.Count) verified predecessor archives.");$Log.Add("ID3DInclude: no IUnknown base/IID in declaration; Open,Close; 2 slots; AMD64 vtable 16 bytes.");$Log.Add("Open: 5 explicit args; this+args=6 positions; two stack args; min outgoing area 48 bytes. Close: 0 stack args; 32-byte shadow area.");$Log.Add("Lifecycle exclusions retained; no memory deallocation primitive or handler lifetime inferred.");WriteText $runPath (($Log -join $NL)+$NL)
Write-Host "CAPTURE_DG_0_2B_6_COMPLETE: candidate evidence written; independent verifier required."
