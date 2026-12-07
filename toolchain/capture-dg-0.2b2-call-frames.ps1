[CmdletBinding()]
param([string]$OutputDirectory = ".\Build\Evidence\DG-0.2B.2")
Set-StrictMode -Version Latest
$ErrorActionPreference="Stop"
$script:LogLines=[Collections.Generic.List[string]]::new()
$NL=[Environment]::NewLine
function Log([string]$m){$line="[{0}] {1}" -f [DateTime]::UtcNow.ToString("o"),$m;$script:LogLines.Add($line);Write-Host $line}
function HashBytes([byte[]]$b){$a=[Security.Cryptography.SHA256]::Create();try{return ([BitConverter]::ToString($a.ComputeHash($b))).Replace("-","").ToLowerInvariant()}finally{$a.Dispose()}}
function WriteText([string]$p,[string]$s){$d=Split-Path -Parent $p;if($d -and !(Test-Path $d)){New-Item -ItemType Directory -Path $d -Force|Out-Null};[IO.File]::WriteAllText($p,$s,[Text.UTF8Encoding]::new($false))}
function Prop($o,[string]$n){$p=$o.PSObject.Properties[$n];if($null -ne $p){return $p.Value};return $null}
function Get-FirstHeader([string]$root,[string]$name,[string]$folder){$all=@(Get-ChildItem -LiteralPath $root -Filter $name -File -Recurse -ErrorAction SilentlyContinue);if(!$all.Count){return $null};$pref=@($all|Where-Object {$_.FullName -match [regex]::Escape([IO.Path]::DirectorySeparatorChar+$folder+[IO.Path]::DirectorySeparatorChar)});if($pref.Count){return ($pref|Sort-Object FullName|Select-Object -First 1)};return ($all|Sort-Object FullName|Select-Object -First 1)}
function SourceBlock([string]$name,[string]$pattern,$headers,$texts){foreach($h in $headers){$src=[string]$texts[[string]$h.header];$m=[regex]::Match($src,$pattern);if(!$m.Success){continue};$st=([regex]::Matches($src.Substring(0,$m.Index),[string][char]10)).Count+1;$block=$m.Value.TrimEnd();$en=$st+([regex]::Matches($block,[string][char]10)).Count;return [pscustomobject]@{id=$name;header=$h.header;source_relative_path=$h.source_relative_path;extraction="EXACT_REGEX_MATCH";line_start=$st;line_end=$en;text=$block;sha256_utf8=(HashBytes ([Text.Encoding]::UTF8.GetBytes($block)))}};return [pscustomobject]@{id=$name;header=$null;source_relative_path=$null;extraction="NOT_FOUND";line_start=$null;line_end=$null;text=$null;sha256_utf8=$null}}
function SplitParams([string]$body){$list=[Collections.Generic.List[string]]::new();$depth=0;$start=0;for($i=0;$i -lt $body.Length;$i++){if($body[$i] -eq '('){$depth++}elseif($body[$i] -eq ')'){$depth--;if($depth -lt 0){throw "Unbalanced SAL parentheses."}}elseif($body[$i] -eq ',' -and $depth -eq 0){$list.Add($body.Substring($start,$i-$start).Trim());$start=$i+1}};if($depth -ne 0){throw "Unbalanced parameter annotation."};$tail=$body.Substring($start).Trim();if($tail){$list.Add($tail)};return @($list.ToArray())}
function TypeContract([string]$type){$k=($type -replace '\s+',' ').Trim();switch($k){
"LPCVOID"{return @{width=8;sign="not-applicable-pointer";depth=1;const="pointer to const void";alias="LPCVOID";c=$null;cpp=$null}}
"LPCSTR"{return @{width=8;sign="not-applicable-pointer";depth=1;const="pointer to const CHAR";alias="LPCSTR";c=$null;cpp=$null}}
"SIZE_T"{return @{width=8;sign="unsigned";depth=0;const="value";alias="ULONG_PTR";c=$null;cpp=$null}}
"CONST D3D_SHADER_MACRO*"{return @{width=8;sign="not-applicable-pointer";depth=1;const="pointer to const D3D_SHADER_MACRO";alias=$null;c=$null;cpp=$null}}
"ID3DInclude*"{return @{width=8;sign="not-applicable-pointer";depth=1;const="mutable interface pointer";alias=$null;c=$null;cpp=$null}}
"ID3DBlob**"{return @{width=8;sign="not-applicable-pointer";depth=2;const="pointer to interface pointer";alias=$null;c=$null;cpp=$null}}
"void**"{return @{width=8;sign="not-applicable-pointer";depth=2;const="pointer to void pointer";alias=$null;c=$null;cpp=$null}}
"REFIID"{return @{width=8;sign="not-applicable-address";depth=1;const="const IID address";alias="REFIID";c="const IID * __MIDL_CONST";cpp="const IID &"}}
"D3D_BLOB_PART"{return @{width=4;sign="signed-enum";depth=0;const="value";alias=$null;c=$null;cpp=$null}}
"UINT"{return @{width=4;sign="unsigned";depth=0;const="value";alias=$null;c=$null;cpp=$null}}
default{throw "Unmapped declared parameter type '$type'."}
}}
function ParseParameter([string]$raw,[int]$index,[string]$fn){$nm=[regex]::Match($raw,'(?<name>[A-Za-z_][A-Za-z0-9_]*)\s*$');if(!$nm.Success){throw "Cannot parse argument name: $raw"};$name=$nm.Groups["name"].Value;$left=$raw.Substring(0,$nm.Index).TrimEnd();$tm=[regex]::Match($left,'(?<type>(?:CONST\s+)?(?:D3D_SHADER_MACRO|ID3DInclude|ID3DBlob|LPCVOID|SIZE_T|LPCSTR|REFIID|D3D_BLOB_PART|UINT|void)\s*(?:\*+)?)\s*$');if(!$tm.Success){throw "Cannot parse type in ${fn} argument ${index}: $raw"};$type=($tm.Groups["type"].Value -replace '\s+',' ' -replace '\s*\*','*').Trim();$sal=$left.Substring(0,$tm.Index).Trim();if(!$sal){throw "Missing SAL annotation on ${fn}.${name}"};$c=TypeContract $type;$dir="UNRESOLVED";if($sal -match '(?i)_Out'){$dir="OUT"}elseif($sal -match '(?i)_In'){$dir="IN"};[pscustomobject]@{function=$fn;position=$index;name=$name;declared_type=$type;sal_annotation=$sal;sal_direction=$dir;width_bytes=$c.width;signedness=$c.sign;pointer_depth=$c.depth;abi_class="INTEGER_OR_POINTER";constness=$c.const;source_alias=$c.alias;refiid_c_form=$c.c;refiid_cpp_form=$c.cpp}}

$started=[DateTime]::UtcNow
$out=[IO.Path]::GetFullPath($OutputDirectory)
$headersOut=Join-Path $out "Headers\10.0.26100.0"
$pagesOut=Join-Path $out "Sources\MicrosoftLearn"
New-Item -ItemType Directory -Path $headersOut -Force|Out-Null
New-Item -ItemType Directory -Path $pagesOut -Force|Out-Null
Log "DG-0.2B.2 read-only source and ABI evidence capture."
Log "No compiler/assembler, DLL load, D3DCompiler call, COM dispatch, callback, CPU feature probe, or Engine runtime/source/import/executable modification."
if($env:RUNNER_OS -ne "Windows" -or $env:RUNNER_ARCH -ne "X64"){throw "Requires Windows AMD64."}
$os=Get-CimInstance Win32_OperatingSystem
if($os.BuildNumber -ne "20348" -or $env:ImageOS -ne "win22" -or $env:ImageVersion -ne "20261129.381.1"){throw "Runner image does not match accepted B.1 baseline."}
$sdkVersion="10.0.26100.0"
$pf86=[Environment]::GetEnvironmentVariable("ProgramFiles(x86)")
$sdkRoot=Join-Path (Join-Path $pf86 "Windows Kits\10\Include") $sdkVersion
if(!(Test-Path $sdkRoot -PathType Container)){throw "Pinned SDK include version unavailable."}
$expected=[ordered]@{
"d3dcompiler.h"="76e944c8dfabb05cfab099fa316b464786a46e60718039290e6f6ed4e3d3937f"
"d3dcommon.h"="1eae450a81bc357709f07feb724ca5813dde3c3fd8bb44f603f2172ae9e43b04"
"guiddef.h"="0c08463fbc5a23a8862e57699e2f30dd14cd3db4a40903e4fca9392a57942dae"
"minwindef.h"="a9cf08be8407a196104124d5ade2308e204e47d3252bcd2ad20d0f2137843d62"
"windef.h"="040535b19a60264e5fe6971f7cb13cbf24be17abeeaa8acd21e44f5d7dfe8d22"
"basetsd.h"="d35b73f885d7ef7dfd27fce3762c190c1c952a21e10a3945bcb3d1860c673b12"
"winnt.h"="797b974b2c95697bcb28a4c1d7ca33d9b0be602b4e0b28118fb1edf770d82d21"
}
$folders=@{ "d3dcompiler.h"="um";"d3dcommon.h"="um";"guiddef.h"="shared";"minwindef.h"="shared";"windef.h"="shared";"basetsd.h"="shared";"winnt.h"="shared" }
$headers=[Collections.Generic.List[object]]::new();$texts=@{}
foreach($name in $expected.Keys){
    $file=Get-FirstHeader $sdkRoot $name $folders[$name]
    if($null -eq $file){throw "Missing pinned header $name"}
    $bytes=[IO.File]::ReadAllBytes($file.FullName);$sha=HashBytes $bytes
    if($sha -ne $expected[$name]){throw "Immutable B.1 header mismatch $name expected=$($expected[$name]) found=$sha"}
    $relative=$file.FullName.Substring($sdkRoot.Length).TrimStart([char]'\',[char]'/')
    $destRel=$relative.Replace('\',[IO.Path]::DirectorySeparatorChar)
    $dest=Join-Path $headersOut $destRel
    New-Item -ItemType Directory -Path (Split-Path -Parent $dest) -Force|Out-Null
    [IO.File]::WriteAllBytes($dest,$bytes)
    $headers.Add([pscustomobject]@{header=$name;source_relative_path=$relative;evidence_copy=("Headers/10.0.26100.0/"+$relative.Replace('\','/'));byte_length=$bytes.Length;sha256=$sha;predecessor="DG-0.2B.1 accepted artifact 16073760561"})
    $texts[$name]=[IO.File]::ReadAllText($file.FullName)
    Log "REUSED B.1 SOURCE $relative $sha"
}
$b1Revision="41698202aa2de0f0e0b11cd73e8f8f09f4fb58e7"
$b1ArtifactId="16073760561"
$b1ArtifactSha="3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0"
$baseline=[ordered]@{
D3DPreprocess=@{line=273;end=280;sha="9df17be7e517b51343da47847171880d45a4a9b7595b9614fa41525dbd0f15cf"}
D3DCompile=@{line=209;end=220;sha="98539d8a8e17f9bb39c318efda8425d5f4fd244c400f77c46f9a976b1ec9203e"}
D3DReflect=@{line=310;end=314;sha="7d77b77585d7ba0c44fdccc924a85ff98cb14c8e496dcec11493aacb35dc9b82"}
D3DGetBlobPart=@{line=487;end=492;sha="cd8a3aef904deb173931ee10ac68b0f22debeea78baff466e39597cf0de160bc"}
D3DStripShader=@{line=451;end=455;sha="fcc4b57254ebc87161104d553eb19092a8212864d200af64f0cdf40678449df5"}
D3DDisassemble=@{line=344;end=349;sha="354dcedf03823bff58304eb4f7668f5c3e3cd2ec6b8857d18f0ccfb04694b0c8"}
}
$functions=[Collections.Generic.List[object]]::new();$parameters=[Collections.Generic.List[object]]::new()
$regNames=@("RCX","RDX","R8","R9")
$expectedCounts=@{D3DPreprocess=7;D3DCompile=11;D3DReflect=4;D3DGetBlobPart=5;D3DStripShader=4;D3DDisassemble=5}
foreach($name in $baseline.Keys){
    $b=$baseline[$name]
    $block=SourceBlock $name ("(?ms)HRESULT\s+WINAPI\s+"+[regex]::Escape($name)+"\s*\(.*?\)\s*;") $headers.ToArray() $texts
    if($block.extraction -ne "EXACT_REGEX_MATCH" -or $block.line_start -ne $b.line -or $block.line_end -ne $b.end -or $block.sha256_utf8 -ne $b.sha){throw "B.1 prototype mismatch or missing exact source span: $name"}
    $m=[regex]::Match($block.text,'(?s)\b'+[regex]::Escape($name)+'\s*\((?<args>.*?)\)\s*;')
    if(!$m.Success){throw "Cannot isolate prototype argument text $name"}
    $raw=SplitParams $m.Groups["args"].Value
    if($raw.Count -ne $expectedCounts[$name]){throw "Parameter count mismatch ${name}: actual=$($raw.Count) expected=$($expectedCounts[$name])"}
    $fnParams=[Collections.Generic.List[object]]::new()
    for($i=0;$i -lt $raw.Count;$i++){
        $p=ParseParameter $raw[$i] ($i+1) $name
        if($p.sal_direction -eq "UNRESOLVED"){throw "Unresolved SAL direction $name.$($p.name)"}
        if($p.position -le 4){
            $p|Add-Member -NotePropertyName location_kind -NotePropertyValue "INTEGER_REGISTER"
            $p|Add-Member -NotePropertyName register -NotePropertyValue $regNames[$p.position-1]
            $p|Add-Member -NotePropertyName caller_home_offset -NotePropertyValue ("0x{0:X2}" -f (($p.position-1)*8))
            $p|Add-Member -NotePropertyName callee_home_offset -NotePropertyValue ("0x{0:X2}" -f (8+($p.position-1)*8))
            $p|Add-Member -NotePropertyName caller_pre_call_stack_offset -NotePropertyValue $null
            $p|Add-Member -NotePropertyName callee_entry_stack_offset -NotePropertyValue $null
        }else{
            $slot=0x20+($p.position-5)*8
            $p|Add-Member -NotePropertyName location_kind -NotePropertyValue "STACK_ARGUMENT"
            $p|Add-Member -NotePropertyName register -NotePropertyValue $null
            $p|Add-Member -NotePropertyName caller_home_offset -NotePropertyValue $null
            $p|Add-Member -NotePropertyName callee_home_offset -NotePropertyValue $null
            $p|Add-Member -NotePropertyName caller_pre_call_stack_offset -NotePropertyValue ("0x{0:X2}" -f $slot)
            $p|Add-Member -NotePropertyName callee_entry_stack_offset -NotePropertyValue ("0x{0:X2}" -f ($slot+8))
        }
        $fnParams.Add($p);$parameters.Add($p)
    }
    $functions.Add([pscustomobject]@{
        name=$name;return_type="HRESULT";return_width_bytes=4;return_signedness="signed"
        return_register="EAX";containing_register="RAX";unused_upper_RAX_bits="UNDEFINED"
        parameter_count=$raw.Count;parameters=@($fnParams)
        source_header="d3dcompiler.h";source_line_start=$block.line_start;source_line_end=$block.line_end
        source_sha256_utf8=$block.sha256_utf8;prototype_text=$block.text
    })
    Log "MAPPED $name $($raw.Count) parameters; B.1 prototype hash matched."
}
$winapi=SourceBlock "WINAPI_AMD64_STDCALL_BRANCH" '(?m)^#elif \(_MSC_VER >= 800\) \|\| defined\(_STDCALL_SUPPORTED\)\r?\n#define CALLBACK\s+__stdcall\r?\n#define WINAPI\s+__stdcall\r?\n#define WINAPIV\s+__cdecl\r?\n#define APIENTRY\s+WINAPI\r?\n#define APIPRIVATE\s+__stdcall\r?\n#define PASCAL\s+__stdcall' $headers.ToArray() $texts
if($winapi.extraction -ne "EXACT_REGEX_MATCH"){throw "WINAPI __stdcall source branch not found."}
$refiid=SourceBlock "REFIID_C_AND_CPP_FORMS" '(?ms)#ifndef _REFIID_DEFINED\s*#define _REFIID_DEFINED\s*#ifdef __cplusplus\s*#define REFIID const IID &\s*#else\s*#define REFIID const IID \* __MIDL_CONST\s*#endif\s*#endif' $headers.ToArray() $texts
if($refiid.extraction -ne "EXACT_REGEX_MATCH" -or $refiid.sha256_utf8 -ne "eb04b0ed6e8e4c55fbe37361db07c818a859570a00a457aaaa48370e8c60e57e"){throw "REFIID source condition differs from accepted B.1."}

$docs=@(
[pscustomobject]@{id="x64-calling-convention";url="https://learn.microsoft.com/en-us/cpp/build/x64-calling-convention?view=msvc-170";file="x64-calling-convention.html";excerpts=@("The caller must always allocate sufficient space to store four register parameters, even if the callee doesn't take that many parameters.","Integer arguments are passed in registers RCX, RDX, R8, and R9.","The state of unused bits in the value returned in RAX or XMM0 is undefined.")},
[pscustomobject]@{id="x64-stack-usage";url="https://learn.microsoft.com/en-us/cpp/build/stack-usage?view=msvc-170";file="x64-stack-usage.html";excerpts=@("Even if the called function has fewer than 4 parameters, these 4 stack locations are effectively owned by the called function","The stack will always be maintained 16-byte aligned, except within the prolog")},
[pscustomobject]@{id="x64-software-conventions";url="https://learn.microsoft.com/en-us/cpp/build/x64-software-conventions?view=msvc-170";file="x64-software-conventions.html";excerpts=@("XMM6: XMM15, YMM6: YMM15 Nonvolatile","upper half of YMM")},
[pscustomobject]@{id="stdcall";url="https://learn.microsoft.com/en-us/cpp/cpp/stdcall?view=msvc-170";file="stdcall.html";excerpts=@("On ARM and x64 processors, __stdcall is accepted and ignored by the compiler")},
[pscustomobject]@{id="windows-data-types";url="https://learn.microsoft.com/en-us/windows/win32/winprog/windows-data-types";file="windows-data-types.html";excerpts=@("#define WINAPI __stdcall")}
)
[Net.ServicePointManager]::SecurityProtocol=[Net.SecurityProtocolType]::Tls12
$pages=[Collections.Generic.List[object]]::new()
foreach($doc in $docs){
    $response=Invoke-WebRequest -Uri $doc.url -Method Get -Headers @{"User-Agent"="Sharnou-DG-0.2B.2-Evidence/1.0"} -TimeoutSec 60 -ErrorAction Stop
    if([int]$response.StatusCode -ne 200){throw "Microsoft Learn HTTP status $($response.StatusCode) for $($doc.id)"}
    $html=[string]$response.Content;$bytes=[Text.Encoding]::UTF8.GetBytes($html)
    $dest=Join-Path $pagesOut $doc.file;[IO.File]::WriteAllBytes($dest,$bytes)
    $plain=[Net.WebUtility]::HtmlDecode([regex]::Replace($html,'(?is)<script\b.*?</script>|<style\b.*?</style>',' '))
    $plain=[regex]::Replace($plain,'(?s)<[^>]+>',' ');$plain=[regex]::Replace($plain,'\s+',' ').Trim();$plain=[regex]::Replace($plain,'\s+([,.;:])','$1')
    $ex=[Collections.Generic.List[object]]::new()
    foreach($phrase in $doc.excerpts){$normalized=[regex]::Replace($phrase,'\s+',' ').Trim();if(!$plain.Contains($normalized)){throw "Required excerpt is absent from $($doc.id): $phrase"};$ex.Add([pscustomobject]@{text=$phrase;sha256_utf8=(HashBytes ([Text.Encoding]::UTF8.GetBytes($phrase)))})}
    $last=$null;$dm=[regex]::Match($plain,'Last updated on\s+(\d{4}-\d{2}-\d{2})');if($dm.Success){$last=$dm.Groups[1].Value}
    $pages.Add([pscustomobject]@{id=$doc.id;url=$doc.url;file=("Sources/MicrosoftLearn/"+$doc.file);http_status=[int]$response.StatusCode;fetched_utc=[DateTime]::UtcNow.ToString("o");last_updated=$last;body_representation="PowerShell-decoded HTTP Content serialized as UTF-8";byte_length=$bytes.Length;sha256=(HashBytes $bytes);verified_excerpts=@($ex)})
    Log "PINNED MICROSOFT LEARN $($doc.id) bytes=$($bytes.Length)"
}
$areas=[Collections.Generic.List[object]]::new()
foreach($fn in $functions){$n=$fn.parameter_count;$stack=[Math]::Max(0,$n-4);$rawBytes=32+8*$stack;$aligned=[int]([Math]::Ceiling($rawBytes/16.0)*16);$areas.Add([pscustomobject]@{function=$fn.name;parameter_count=$n;stack_argument_count=$stack;shadow_home_bytes=32;stack_argument_bytes=($stack*8);raw_outgoing_bytes=$rawBytes;outgoing_bytes_rounded_to_16=$aligned;tail_alignment_padding_bytes=($aligned-$rawBytes);caller_pre_call_rsp_alignment=16;callee_entry_rsp_mod16=8;caller_arg5_offset="0x20";callee_arg5_offset="0x28"})}
$registry=[Collections.Generic.List[object]]::new()
foreach($rk in @("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*","HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*")){foreach($item in @(Get-ItemProperty -Path $rk -ErrorAction SilentlyContinue)){if((Prop $item "DisplayName") -eq "Windows Software Development Kit - Windows 10.0.26100.9457"){$registry.Add([pscustomobject]@{display_name=(Prop $item "DisplayName");display_version=(Prop $item "DisplayVersion");publisher=(Prop $item "Publisher");install_location=(Prop $item "InstallLocation");registry_path=(Prop $item "PSPath")})}}}
if(@($registry|Where-Object {$_.publisher -eq "Microsoft Corporation"}).Count -lt 1){throw "Microsoft SDK product registration not verified."}
$runner=[pscustomobject]@{runner_os=$env:RUNNER_OS;runner_arch=$env:RUNNER_ARCH;image_os=$env:ImageOS;image_version=$env:ImageVersion;github_sha=$env:GITHUB_SHA;github_ref=$env:GITHUB_REF;run_id=$env:GITHUB_RUN_ID;run_attempt=$env:GITHUB_RUN_ATTEMPT;os_caption=$os.Caption;os_version=$os.Version;os_build=$os.BuildNumber;os_architecture=$os.OSArchitecture}
$b1=[pscustomobject]@{accepted=$true;milestone="DG-0.2B.1";source_revision=$b1Revision;windows_run_id="47848969749";windows_run_number=11;artifact_id=$b1ArtifactId;artifact_sha256=$b1ArtifactSha;immutable_header_hashes=$expected;prototype_spans=$baseline}
$functionDoc=[pscustomobject]@{schema="sharnou-dg-0.2b2-function-declarations/1";source_sha=$env:GITHUB_SHA;sdk_include_version=$sdkVersion;accepted_b1_baseline=$b1;functions=@($functions);winapi_source_block=$winapi;refiid_source_block=$refiid;winapi_semantics="Windows SDK minwindef.h defines WINAPI as __stdcall under the captured MSVC-compatible non-_MAC branch. Microsoft Learn documents that __stdcall is accepted and ignored on x64.";compiler_or_runtime_probes=$false}
$parameterDoc=[pscustomobject]@{schema="sharnou-dg-0.2b2-parameter-locations/1";source_sha=$env:GITHUB_SHA;mapping_rule="Integer/pointer parameters 1-4 in RCX,RDX,R8,R9; position 5+ in 8-byte stack slots. Caller pre-CALL arg5=[RSP+0x20]; callee-entry arg5=[RSP+0x28].";parameters=@($parameters)}
$callDoc=[pscustomobject]@{schema="sharnou-dg-0.2b2-call-area-calculations/1";source_sha=$env:GITHUB_SHA;formula="align_up_16(32 + 8 * max(parameter_count - 4, 0))";assumptions=@("Call-site RSP is 16-byte aligned before CALL.","CALL pushes an 8-byte return address; callee-entry RSP is 8 modulo 16.","The 32-byte shadow/home area exists even when the callee has fewer than four parameters.","Unrelated locals, saved registers, and full callee frames are excluded.");caller_pre_call_layout=@{shadow_home="[RSP+0x00..0x1F]";first_stack_argument="[RSP+0x20]";stack_slot_bytes=8;call_site_rsp_mod16=0};callee_entry_layout=@{return_address="[RSP+0x00..0x07]";shadow_home="[RSP+0x08..0x27]";first_stack_argument="[RSP+0x28]";stack_slot_bytes=8;entry_rsp_mod16=8};functions=@($areas)}
$registerDoc=[pscustomobject]@{schema="sharnou-dg-0.2b2-register-preservation/1";source_sha=$env:GITHUB_SHA;caller_volatile=@("RAX","RCX","RDX","R8","R9","R10","R11","XMM0","XMM1","XMM2","XMM3","XMM4","XMM5");callee_nonvolatile=@("RBX","RBP","RDI","RSI","RSP","R12","R13","R14","R15","XMM6","XMM7","XMM8","XMM9","XMM10","XMM11","XMM12","XMM13","XMM14","XMM15");vector_state=@{preserved_low_128="XMM6-XMM15";volatile_upper="Upper YMM/ZMM portions for YMM0-YMM15 and ZMM0-ZMM15, when present."};excluded_features=@("APX R16-R31 additions; availability is not inferred.","AVX-512 register additions and AMX tile registers; feature-dependent and outside this legacy AMD64 scope.","No CPUID/XGETBV or processor-feature probe.");mxcsr_and_x87="Excluded; not part of the requested GPR/XMM preservation inventory."}
$sourceDoc=[pscustomobject]@{schema="sharnou-dg-0.2b2-source-provenance/1";captured_utc=$started.ToString("o");sdk_include_version=$sdkVersion;runner_image=$runner;matched_microsoft_sdk_product=@($registry);immutable_b1_headers=@($headers);microsoft_learn_pages=@($pages);source_boundaries=@([pscustomobject]@{id="WINAPI_AMD64_STDCALL_BRANCH";header="minwindef.h";line_start=$winapi.line_start;line_end=$winapi.line_end;sha256_utf8=$winapi.sha256_utf8;text=$winapi.text},[pscustomobject]@{id="REFIID_C_AND_CPP_FORMS";header="guiddef.h";line_start=$refiid.line_start;line_end=$refiid.line_end;sha256_utf8=$refiid.sha256_utf8;text=$refiid.text});limits=@("B.1 function prototypes are checked against accepted source-span hashes and source coordinates.","No source-level or generated-code compiler validation was used.","No runtime calls or Engine binary/source/import modifications occurred.")}
$diff=[Text.StringBuilder]::new()
[void]$diff.AppendLine("# DG-0.2B.2 — Windows x64 call-frame ABI evidence");[void]$diff.AppendLine()
[void]$diff.AppendLine("**Status:** capture candidate; independent verification pending. This is not ACCEPT.")
[void]$diff.AppendLine("Source SHA: $env:GITHUB_SHA; immutable B.1 source: $b1Revision.")
[void]$diff.AppendLine("## Exact function prototypes")
foreach($f in $functions){[void]$diff.AppendLine();[void]$diff.AppendLine("### $($f.name) ($($f.parameter_count) parameters)");[void]$diff.AppendLine("Prototype SHA-256: $($f.source_sha256_utf8)");[void]$diff.AppendLine($f.prototype_text)}
[void]$diff.AppendLine();[void]$diff.AppendLine("## Parameter locations");[void]$diff.AppendLine("| Function | # | Name | Type | Width | SAL | ABI location |");[void]$diff.AppendLine("|---|---:|---|---|---:|---|---|")
foreach($p in $parameters){$loc=if($p.location_kind -eq "INTEGER_REGISTER"){$p.register}else{"caller $($p.caller_pre_call_stack_offset) / callee $($p.callee_entry_stack_offset)"};[void]$diff.AppendLine("| $($p.function) | $($p.position) | $($p.name) | $($p.declared_type) | $($p.width_bytes) | $($p.sal_annotation) | $loc |")}
[void]$diff.AppendLine();[void]$diff.AppendLine("## Outgoing call areas");[void]$diff.AppendLine("| Function | Params | Stack args | Raw bytes | Rounded bytes | Tail padding |");[void]$diff.AppendLine("|---|---:|---:|---:|---:|---:|")
foreach($a in $areas){[void]$diff.AppendLine("| $($a.function) | $($a.parameter_count) | $($a.stack_argument_count) | $($a.raw_outgoing_bytes) | $($a.outgoing_bytes_rounded_to_16) | $($a.tail_alignment_padding_bytes) |")}
[void]$diff.AppendLine();[void]$diff.AppendLine("## Return and register rules")
[void]$diff.AppendLine("HRESULT is signed 32-bit; its scalar result occupies EAX within RAX. Microsoft documents unused upper RAX bits as undefined.")
[void]$diff.AppendLine("XMM6-XMM15 low 128-bit state is nonvolatile; upper YMM/ZMM portions are volatile when present. APX, AVX-512-specific additions and AMX are excluded.")
[void]$diff.AppendLine();[void]$diff.AppendLine("No compiler/assembler, DLL load, API call, COM dispatch, callback, CPUID/XGETBV or Engine runtime modification occurred.")
WriteText (Join-Path $out "DG-0.2B.2-FunctionDeclarations.json") ($functionDoc|ConvertTo-Json -Depth 45)
WriteText (Join-Path $out "DG-0.2B.2-ParameterLocations.json") ($parameterDoc|ConvertTo-Json -Depth 45)
WriteText (Join-Path $out "DG-0.2B.2-CallAreaCalculations.json") ($callDoc|ConvertTo-Json -Depth 35)
WriteText (Join-Path $out "DG-0.2B.2-RegisterPreservation.json") ($registerDoc|ConvertTo-Json -Depth 30)
WriteText (Join-Path $out "DG-0.2B.2-SourceProvenance.json") ($sourceDoc|ConvertTo-Json -Depth 45)
WriteText (Join-Path $out "DG-0.2B.2-B1-Baseline.json") ($b1|ConvertTo-Json -Depth 30)
WriteText (Join-Path $out "DG-0.2B.2-DeclarationDiff.md") $diff.ToString()
WriteText (Join-Path $out "DG-0.2B.2-Unresolved.md") ("# DG-0.2B.2 unresolved items"+$NL+$NL+"Independent verification pending. Capture output is not milestone acceptance.")
WriteText (Join-Path $out "DG-0.2B.2-Run.log") ($script:LogLines -join $NL)
Log "Captured six accepted B.1 prototypes, $($parameters.Count) parameter records, seven immutable headers and five Microsoft Learn source pages."
WriteText (Join-Path $out "DG-0.2B.2-Run.log") ($script:LogLines -join $NL)
