[CmdletBinding()]
param([string]$OutputDirectory = ".\Build\Evidence\DG-0.2B.4")
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$NL = [Environment]::NewLine
$Log = [Collections.Generic.List[string]]::new()

function Log([string]$Message) {
    $line = "[{0}] {1}" -f [DateTime]::UtcNow.ToString("o"),$Message
    $Log.Add($line); Write-Host $line
}
function HashBytes([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace("-","").ToLowerInvariant() }
    finally { $sha.Dispose() }
}
function WriteText([string]$Path,[string]$Value) {
    $parent = Split-Path -Parent $Path
    if ($parent -and !(Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    [IO.File]::WriteAllText($Path,$Value,[Text.UTF8Encoding]::new($false))
}
function WriteJson([string]$Path,$Value) { WriteText $Path ($Value | ConvertTo-Json -Depth 40) }
function FindSdkHeader([string]$Name,[string]$SdkRoot) {
    $all = @(Get-ChildItem -LiteralPath $SdkRoot -Filter $Name -File -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match [regex]::Escape([IO.Path]::DirectorySeparatorChar + "um" + [IO.Path]::DirectorySeparatorChar) -or $_.FullName -match [regex]::Escape([IO.Path]::DirectorySeparatorChar + "shared" + [IO.Path]::DirectorySeparatorChar) } |
        Sort-Object FullName)
    if ($all.Count -eq 1) { return $all[0] }
    if ($all.Count -gt 1) {
        $um = @($all | Where-Object { $_.FullName -match [regex]::Escape([IO.Path]::DirectorySeparatorChar + "um" + [IO.Path]::DirectorySeparatorChar) })
        if ($um.Count -eq 1) { return $um[0] }
        throw "Ambiguous Microsoft SDK header path for $Name."
    }
    return $null
}
function GetSpan([string]$Id,[string]$Header,[string]$Pattern,$HeaderTexts,$HeaderPaths) {
    $source = [string]$HeaderTexts[$Header]
    $match = [regex]::Match($source,$Pattern)
    if (!$match.Success) { throw "Required declaration/source span not found: $Id in $Header" }
    $value = $match.Value.TrimEnd([char[]]@(13,10))
    $start = ([regex]::Matches($source.Substring(0,$match.Index),[string][char]10)).Count + 1
    $end = $start + ([regex]::Matches($value,[string][char]10)).Count
    return [pscustomobject]@{
        id=$Id;header=$Header;source_relative_path=$HeaderPaths[$Header]
        extraction="EXACT_SOURCE_MATCH";line_start=$start;line_end=$end
        text=$value;sha256_utf8=HashBytes ([Text.Encoding]::UTF8.GetBytes($value))
    }
}
function GetPlainHtml([string]$Html) {
    $plain = [regex]::Replace($Html,'(?is)<script\b.*?</script>|<style\b.*?</style>',' ')
    $plain = [regex]::Replace($plain,'(?s)<[^>]+>',' ')
    $plain = [Net.WebUtility]::HtmlDecode($plain)
    return [regex]::Replace($plain,'\s+',' ').Trim()
}
function GetExcerpt([string]$Plain,[string]$Anchor,[int]$Before=160,[int]$After=420) {
    $at = $Plain.IndexOf($Anchor,[StringComparison]::OrdinalIgnoreCase)
    if ($at -lt 0) { return "" }
    $start = [Math]::Max(0,$at-$Before)
    $length = [Math]::Min($Plain.Length-$start,$Before+$After)
    return $Plain.Substring($start,$length)
}

$Started = [DateTime]::UtcNow
$Out = [IO.Path]::GetFullPath($OutputDirectory)
$HeaderRoot = Join-Path $Out "Headers\10.0.26100.0"
$DocRoot = Join-Path $Out "Docs\Microsoft-Learn"
New-Item -ItemType Directory -Path $HeaderRoot -Force | Out-Null
New-Item -ItemType Directory -Path $DocRoot -Force | Out-Null
Log "DG-0.2B.4 read-only IUnknown / ID3D10Blob source and Microsoft documentation capture."
Log "No compiler, DLL load, COM activation, QueryInterface, AddRef, Release, GetBufferPointer, GetBufferSize, D3DCompiler API or callback is invoked. No Engine runtime/source/import/EXE is modified."
if ($env:RUNNER_OS -ne "Windows" -or $env:RUNNER_ARCH -ne "X64") { throw "Requires Windows AMD64 runner." }
$os = Get-CimInstance -ClassName Win32_OperatingSystem
if ($os.BuildNumber -ne "20348" -or $env:ImageOS -ne "win22" -or $env:ImageVersion -ne "20261129.381.1") {
    throw "Runner image differs from accepted B.1-B.3 Windows image."
}
$sdkVersion = "10.0.26100.0"
$pf86 = [Environment]::GetEnvironmentVariable("ProgramFiles(x86)")
$sdkRoot = Join-Path (Join-Path $pf86 "Windows Kits\10\Include") $sdkVersion
if (!(Test-Path -LiteralPath $sdkRoot -PathType Container)) { throw "Pinned Microsoft SDK include directory is missing." }

$baseline = @{
    "basetsd.h"="d35b73f885d7ef7dfd27fce3762c190c1c952a21e10a3945bcb3d1860c673b12"
    "guiddef.h"="0c08463fbc5a23a8862e57699e2f30dd14cd3db4a40903e4fca9392a57942dae"
    "minwindef.h"="a9cf08be8407a196104124d5ade2308e204e47d3252bcd2ad20d0f2137843d62"
    "windef.h"="040535b19a60264e5fe6971f7cb13cbf24be17abeeaa8acd21e44f5d7dfe8d22"
    "winerror.h"="4c965127e2ec9019d19edcbfe771a7daf91fe469931d8a7e84a96f51f19a581a"
    "d3dcommon.h"="1eae450a81bc357709f07feb724ca5813dde3c3fd8bb44f603f2172ae9e43b04"
    "d3dcompiler.h"="76e944c8dfabb05cfab099fa316b464786a46e60718039290e6f6ed4e3d3937f"
    "winnt.h"="797b974b2c95697bcb28a4c1d7ca33d9b0be602b4e0b28118fb1edf770d82d21"
}
$requiredHeaders = @("basetsd.h","guiddef.h","minwindef.h","windef.h","winerror.h","d3dcommon.h","d3dcompiler.h","winnt.h")
$discoveryHeaders = @("unknwn.h","unknwnbase.h","oaidl.h","ocidl.h","objidlbase.h","objidl.h","wtypesbase.h","rpcndr.h")
$HeaderTexts = @{}; $HeaderPaths = @{}
$HeaderRecords = [Collections.Generic.List[object]]::new()
foreach ($name in $requiredHeaders) {
    $file = FindSdkHeader $name $sdkRoot
    if ($null -eq $file) { throw "Required Microsoft SDK header not found: $name" }
    $raw = [IO.File]::ReadAllBytes($file.FullName); $hash = HashBytes $raw
    if ($hash -ne $baseline[$name]) { throw "Accepted predecessor header changed: $name expected=$($baseline[$name]) actual=$hash" }
    $relative = $file.FullName.Substring($sdkRoot.Length).TrimStart([char[]]@([char]92,[char]47)).Replace([string][char]92,"/")
    $destination = Join-Path $HeaderRoot ($relative.Replace("/",[IO.Path]::DirectorySeparatorChar))
    New-Item -ItemType Directory -Path (Split-Path -Parent $destination) -Force | Out-Null
    [IO.File]::WriteAllBytes($destination,$raw)
    $HeaderTexts[$name] = [Text.Encoding]::UTF8.GetString($raw); $HeaderPaths[$name] = $relative
    $HeaderRecords.Add([pscustomobject]@{
        header=$name;source_relative_path=$relative;evidence_copy=("Headers/10.0.26100.0/"+$relative)
        byte_length=$raw.Length;sha256=$hash;accepted_predecessor_sha256=$baseline[$name]
        predecessor_scope="DG-0.2B.1 / DG-0.2B.3"
    })
    Log "PINNED accepted baseline header $relative bytes=$($raw.Length) sha256=$hash"
}
foreach ($name in $discoveryHeaders) {
    $file = FindSdkHeader $name $sdkRoot
    if ($null -eq $file) { Log "OPTIONAL_DISCOVERY_HEADER_NOT_FOUND $name"; continue }
    $raw = [IO.File]::ReadAllBytes($file.FullName); $hash = HashBytes $raw
    $relative = $file.FullName.Substring($sdkRoot.Length).TrimStart([char[]]@([char]92,[char]47)).Replace([string][char]92,"/")
    $destination = Join-Path $HeaderRoot ($relative.Replace("/",[IO.Path]::DirectorySeparatorChar))
    New-Item -ItemType Directory -Path (Split-Path -Parent $destination) -Force | Out-Null
    [IO.File]::WriteAllBytes($destination,$raw)
    $HeaderTexts[$name] = [Text.Encoding]::UTF8.GetString($raw); $HeaderPaths[$name] = $relative
    $HeaderRecords.Add([pscustomobject]@{
        header=$name;source_relative_path=$relative;evidence_copy=("Headers/10.0.26100.0/"+$relative)
        byte_length=$raw.Length;sha256=$hash;origin="Exact preinstalled Microsoft Windows SDK include tree"
    })
    Log "CAPTURED Microsoft COM/import header $relative bytes=$($raw.Length) sha256=$hash"
}

$unknownCppPattern = '(?ms)MIDL_INTERFACE\("(?<uuid>00000000-0000-0000-C000-000000000046)"\)\s*IUnknown\s*\{.*?\};'
$unknownCpp=$null; $unknownCppHeader=$null; $unknownC=$null; $unknownCHeader=$null; $unknownInterfaceC=$null; $unknownInterfaceCHeader=$null
foreach ($name in @($HeaderTexts.Keys)) {
    $source = [string]$HeaderTexts[$name]
    $cpp = [regex]::Match($source,$unknownCppPattern)
    if ($cpp.Success) {
        if ($null -ne $unknownCpp) { throw "Multiple IUnknown C++ definition blocks found; manual reconciliation required." }
        $unknownCpp=$cpp; $unknownCppHeader=$name
    }
    $c = [regex]::Match($source,'(?ms)typedef struct IUnknownVtbl\s*\{.*?\}\s*IUnknownVtbl;')
    if ($c.Success) { $unknownC=$c; $unknownCHeader=$name }
    $ci = [regex]::Match($source,'(?ms)interface IUnknown\s*\{\s*CONST_VTBL\s+struct IUnknownVtbl\s*\*lpVtbl;\s*\};')
    if ($ci.Success) { $unknownInterfaceC=$ci; $unknownInterfaceCHeader=$name }
}
if ($null -eq $unknownCpp -or $null -eq $unknownC -or $null -eq $unknownInterfaceC -or $null -eq $unknownInterfaceCHeader) {
    throw "Could not establish complete Microsoft IUnknown C++ and C/vtable declarations from captured installed headers."
}
$unknownMethodNames = @([regex]::Matches($unknownC.Value,'\*\s*(?<name>QueryInterface|AddRef|Release)\s*\)') | ForEach-Object {$_.Groups["name"].Value})
if (($unknownMethodNames -join ",") -ne "QueryInterface,AddRef,Release") { throw "IUnknown C vtable order mismatch: $($unknownMethodNames -join ',')." }
$unknownCppNames = @([regex]::Matches($unknownCpp.Value,'virtual\s+(?:HRESULT|ULONG)\s+STDMETHODCALLTYPE\s+(?<name>QueryInterface|AddRef|Release)\s*\(') | ForEach-Object {$_.Groups["name"].Value})
if (($unknownCppNames -join ",") -ne "QueryInterface,AddRef,Release") { throw "IUnknown C++ declaration order mismatch: $($unknownCppNames -join ',')." }
$unknownUuid = $unknownCpp.Groups["uuid"].Value
$unknownCppSpan = GetSpan "IUNKNOWN_CPP_DECLARATION" $unknownCppHeader $unknownCppPattern $HeaderTexts $HeaderPaths
$unknownCSpan = GetSpan "IUNKNOWN_C_VTABLE" $unknownCHeader '(?ms)typedef struct IUnknownVtbl\s*\{.*?\}\s*IUnknownVtbl;' $HeaderTexts $HeaderPaths
$unknownCInterfaceSpan = GetSpan "IUNKNOWN_C_INTERFACE_POINTER" $unknownInterfaceCHeader '(?ms)interface IUnknown\s*\{\s*CONST_VTBL\s+struct IUnknownVtbl\s*\*lpVtbl;\s*\};' $HeaderTexts $HeaderPaths

$blobCppPattern = '(?ms)MIDL_INTERFACE\("(?<uuid>8BA5FB08-5195-40e2-AC58-0D989C3A0102)"\)\s*ID3D10Blob\s*:\s*public\s+IUnknown\s*\{.*?\};'
$blobCpp = [regex]::Match($HeaderTexts["d3dcommon.h"],$blobCppPattern)
$blobC = [regex]::Match($HeaderTexts["d3dcommon.h"],'(?ms)typedef struct ID3D10BlobVtbl\s*\{.*?\}\s*ID3D10BlobVtbl;')
$blobInterfaceC = [regex]::Match($HeaderTexts["d3dcommon.h"],'(?ms)interface ID3D10Blob\s*\{\s*CONST_VTBL\s+struct ID3D10BlobVtbl\s*\*lpVtbl;\s*\};')
$blobAlias = [regex]::Match($HeaderTexts["d3dcommon.h"],'(?m)^typedef ID3D10Blob ID3DBlob;\s*$')
$blobIidAlias = [regex]::Match($HeaderTexts["d3dcommon.h"],'(?m)^#define IID_ID3DBlob IID_ID3D10Blob\s*$')
if (!$blobCpp.Success -or !$blobC.Success -or !$blobInterfaceC.Success -or !$blobAlias.Success -or !$blobIidAlias.Success) {
    throw "Complete ID3D10Blob C++/C definition or ID3DBlob alias not found in pinned d3dcommon.h."
}
$blobCNames = @([regex]::Matches($blobC.Value,'\*\s*(?<name>QueryInterface|AddRef|Release|GetBufferPointer|GetBufferSize)\s*\)') | ForEach-Object {$_.Groups["name"].Value})
if (($blobCNames -join ",") -ne "QueryInterface,AddRef,Release,GetBufferPointer,GetBufferSize") { throw "Blob C vtable order mismatch: $($blobCNames -join ',')." }
$blobCppNames = @([regex]::Matches($blobCpp.Value,'virtual\s+(?:HRESULT|ULONG|LPVOID|SIZE_T)\s+STDMETHODCALLTYPE\s+(?<name>QueryInterface|AddRef|Release|GetBufferPointer|GetBufferSize)\s*\(') | ForEach-Object {$_.Groups["name"].Value})
if (($blobCppNames -join ",") -ne "GetBufferPointer,GetBufferSize") { throw "ID3D10Blob C++ direct method order mismatch: $($blobCppNames -join ',')." }

$spans = [Collections.Generic.List[object]]::new()
$spans.Add((GetSpan "IUNKNOWN_CPP_DECLARATION" $unknownCppHeader $unknownCppPattern $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "IUNKNOWN_C_VTABLE" $unknownCHeader '(?ms)typedef struct IUnknownVtbl\s*\{.*?\}\s*IUnknownVtbl;' $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "IUNKNOWN_C_INTERFACE_POINTER" $unknownInterfaceCHeader '(?ms)interface IUnknown\s*\{\s*CONST_VTBL\s+struct IUnknownVtbl\s*\*lpVtbl;\s*\};' $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "ID3D10BLOB_CPP_INHERITANCE_AND_METHODS" "d3dcommon.h" $blobCppPattern $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "ID3D10BLOB_C_VTABLE" "d3dcommon.h" '(?ms)typedef struct ID3D10BlobVtbl\s*\{.*?\}\s*ID3D10BlobVtbl;' $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "ID3D10BLOB_C_INTERFACE_POINTER" "d3dcommon.h" '(?ms)interface ID3D10Blob\s*\{\s*CONST_VTBL\s+struct ID3D10BlobVtbl\s*\*lpVtbl;\s*\};' $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "ID3DBLOB_TYPEDEF_ALIAS" "d3dcommon.h" '(?m)^typedef ID3D10Blob ID3DBlob;\s*$' $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "IID_ID3DBLOB_SYMBOL_ALIAS" "d3dcommon.h" '(?m)^#define IID_ID3DBlob IID_ID3D10Blob\s*$' $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "ULONG_UNSIGNED_LONG_ALIAS" "minwindef.h" '(?m)^typedef unsigned long ULONG;\s*$' $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "SIZE_T_ULONG_PTR_ALIAS" "basetsd.h" '(?m)^typedef ULONG_PTR SIZE_T, \*PSIZE_T;\s*$' $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "LPVOID_VOID_POINTER_ALIAS" "minwindef.h" '(?m)^typedef void far\s+\*LPVOID;\s*$' $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "ULONG_PTR_WIN64_BRANCH" "basetsd.h" '(?ms)#if defined\(_WIN64\)\s*\r?\n\s*typedef __int64 INT_PTR, \*PINT_PTR;\s*\r?\n\s*typedef unsigned __int64 UINT_PTR, \*PUINT_PTR;\s*\r?\n\s*typedef __int64 LONG_PTR, \*PLONG_PTR;\s*\r?\n\s*typedef unsigned __int64 ULONG_PTR, \*PULONG_PTR;' $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "STDMETHODCALLTYPE_WINDOWS_BRANCH" "winnt.h" '(?ms)#if defined\(_WIN32\) \|\| defined\(_MPPC_\)\s*\r?\n.*?#define STDMETHODCALLTYPE\s+__stdcall' $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "HRESULT_SIGNED_ALIAS" "winnt.h" '(?ms)#ifndef _HRESULT_DEFINED\s*\r?\n#define _HRESULT_DEFINED\s*\r?\n#ifdef __midl\s*\r?\ntypedef LONG HRESULT;\s*\r?\n#else\s*\r?\ntypedef _Return_type_success_\(return >= 0\) long HRESULT;\s*\r?\n#endif // __midl\s*\r?\n#endif // !_HRESULT_DEFINED' $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "D3DCOMPILE_OUTPUT_BLOBS" "d3dcompiler.h" '(?ms)HRESULT WINAPI\s*\r?\nD3DCompile\(.*?ID3DBlob\*\* ppCode,.*?ID3DBlob\*\* ppErrorMsgs\);' $HeaderTexts $HeaderPaths))
$sdkProducts = @()
foreach ($registryPath in @("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*","HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*")) {
    foreach ($entry in @(Get-ItemProperty -Path $registryPath -ErrorAction SilentlyContinue)) {
        $dn=$entry.PSObject.Properties["DisplayName"]
        if ($null -ne $dn -and $dn.Value -eq "Windows Software Development Kit - Windows 10.0.26100.9457") {
            $dv=$entry.PSObject.Properties["DisplayVersion"]; $pub=$entry.PSObject.Properties["Publisher"]
            $sdkProducts += [pscustomobject]@{display_name=$dn.Value;display_version=$(if($null -ne $dv){$dv.Value}else{$null});publisher=$(if($null -ne $pub){$pub.Value}else{$null});registry_path=$registryPath}
        }
    }
}
if ($sdkProducts.Count -lt 1 -or @($sdkProducts | Where-Object {$_.publisher -ne "Microsoft Corporation" -or $_.display_version -ne "10.1.26100.9457"}).Count -gt 0) {
    throw "Exact registered Microsoft SDK product 10.1.26100.9457 was not established."
}

$documentation = @(
    @{id="IUnknown-Interface";url="https://learn.microsoft.com/en-us/windows/win32/api/unknwn/nn-unknwn-iunknown";anchor="the three methods in IUnknown are the first entries in the vtable for every interface"},
    @{id="IUnknown-AddRef";url="https://learn.microsoft.com/en-us/windows/win32/api/unknwn/nf-unknwn-iunknown-addref";anchor="You should call this method whenever you make a copy of an interface pointer"},
    @{id="IUnknown-Release";url="https://learn.microsoft.com/en-us/windows/win32/api/unknwn/nf-unknwn-iunknown-release";anchor="Call this method when you no longer need to use an interface pointer"},
    @{id="COM-Reference-Counting";url="https://learn.microsoft.com/en-us/windows/win32/com/implementing-reference-counting";anchor="the method being called is responsible for incrementing the reference count through the returned pointer"},
    @{id="COM-Managing-Lifetime";url="https://learn.microsoft.com/en-us/windows/win32/learnwin32/managing-the-lifetime-of-an-object";anchor="When you are finished using a pointer to the object, you must call Release"},
    @{id="COM-Coding-Practices";url="https://learn.microsoft.com/en-us/windows/win32/learnwin32/com-coding-practices";anchor="Dereferencing an interface pointer after Release is called"},
    @{id="ID3D10Blob-Interface";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/nn-d3dcommon-id3d10blob";anchor="The ID3DBlob interface is type-defined in the D3DCommon.h header file as a ID3D10Blob interface"},
    @{id="ID3D10Blob-GetBufferPointer";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/nf-d3dcommon-id3d10blob-getbufferpointer";anchor="Returns a pointer"},
    @{id="ID3D10Blob-GetBufferSize";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/nf-d3dcommon-id3d10blob-getbuffersize";anchor="The size of the data, in bytes"},
    @{id="D3DCompile-Outputs";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dcompile";anchor="A pointer to a variable that receives a pointer to the ID3DBlob interface"},
    @{id="HowToCompileShader-Release";url="https://learn.microsoft.com/en-us/windows/win32/direct3d11/how-to--compile-a-shader";anchor="shaderBlob"}
)
$handler=[Net.Http.HttpClientHandler]::new()
$handler.AutomaticDecompression=[Net.DecompressionMethods]::GZip -bor [Net.DecompressionMethods]::Deflate -bor [Net.DecompressionMethods]::Brotli
$client=[Net.Http.HttpClient]::new($handler)
$client.Timeout=[TimeSpan]::FromSeconds(90)
$null=$client.DefaultRequestHeaders.UserAgent.ParseAdd("Sharnou-DG-0.2B.4-Evidence/1.0")
$DocRecords=[Collections.Generic.List[object]]::new()
$DocClaims=[Collections.Generic.List[object]]::new()
try {
    foreach ($doc in $documentation) {
        $fetched=[DateTime]::UtcNow
        $response=$client.GetAsync($doc.url).GetAwaiter().GetResult()
        $status=[int]$response.StatusCode
        $body=$response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
        if ($status -ne 200 -or $body.Length -lt 500) { throw "Official Microsoft Learn capture failed: $($doc.url), HTTP=$status bytes=$($body.Length)" }
        $html=[Text.Encoding]::UTF8.GetString($body)
        $plain=GetPlainHtml $html
        $excerpt=GetExcerpt $plain $doc.anchor
        if ([string]::IsNullOrWhiteSpace($excerpt)) { throw "Required Microsoft Learn text anchor not found: $($doc.id)" }
        $relative="Docs/Microsoft-Learn/$($doc.id).html"
        $path=Join-Path $Out ($relative.Replace("/",[IO.Path]::DirectorySeparatorChar))
        [IO.File]::WriteAllBytes($path,$body)
        $contentType=$null
        if ($null -ne $response.Content.Headers.ContentType) { $contentType=$response.Content.Headers.ContentType.ToString() }
        $record=[pscustomobject]@{
            id=$doc.id;url=$doc.url;http_status=$status;fetched_utc=$fetched.ToString("o")
            content_type=$contentType;source="Official Microsoft Learn";evidence_copy=$relative
            byte_length=$body.Length;sha256=HashBytes $body;excerpt_anchor=$doc.anchor
            excerpt_text=$excerpt;excerpt_sha256_utf8=HashBytes ([Text.Encoding]::UTF8.GetBytes($excerpt))
        }
        $DocRecords.Add($record)
        $DocClaims.Add([pscustomobject]@{claim_id=$doc.id;source_doc_id=$doc.id;excerpt_text=$excerpt;source_url=$doc.url;source_sha256=$record.sha256})
        Log "DOC_CAPTURED $($doc.id) HTTP=$status bytes=$($body.Length) sha256=$($record.sha256)"
        $response.Dispose()
    }
}
finally { $client.Dispose(); $handler.Dispose() }

$blobGuid=$blobCpp.Groups["uuid"].Value
$unknownDeclaration=[pscustomobject]@{
    schema="sharnou-dg-0.2b4-iunknown-declaration/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    interface="IUnknown";source_header=$unknownCppHeader;source_relative_path=$HeaderPaths[$unknownCppHeader]
    iid_uuid=$unknownUuid;cpp_method_order=$unknownCppNames
    methods=@(
        @{index=0;name="QueryInterface";return_type="HRESULT";parameters=@(@{name="riid";type="REFIID";width_bytes=8;direction="input"},@{name="ppvObject";type="void **";outer_pointer_width_bytes=8;inner_pointer_width_bytes=8;depth=2;direction="output"})},
        @{index=1;name="AddRef";return_type="ULONG";return_width_bytes=4;return_signedness="unsigned";parameters=@()},
        @{index=2;name="Release";return_type="ULONG";return_width_bytes=4;return_signedness="unsigned";parameters=@()}
    )
    source_spans=@("IUNKNOWN_CPP_DECLARATION","IUNKNOWN_C_VTABLE","IUNKNOWN_C_INTERFACE_POINTER")
    calling_convention="STDMETHODCALLTYPE";source_macro_branch="WIN32 maps STDMETHODCALLTYPE to __stdcall"
    x64_abi_reconciliation="The accepted B.2 Windows AMD64 ABI governs the x64 call frame; the source spelling does not create a distinct 32-bit stack-cleanup convention."
    no_runtime_queryinterface=$true;no_addref_release_calls=$true
}
$unknownVtable=[pscustomobject]@{
    schema="sharnou-dg-0.2b4-iunknown-vtable/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    source_c_vtable_order=$unknownMethodNames
    slots=@(
        @{index=0;method="QueryInterface";pointer_slot_bytes=8},
        @{index=1;method="AddRef";pointer_slot_bytes=8},
        @{index=2;method="Release";pointer_slot_bytes=8}
    )
    slot_count=3;pointer_slot_width_bytes=8;calculated_amd64_vtable_array_bytes=24
    calculation="3 source-declared function-pointer slots × accepted AMD64 pointer width 8 bytes = 24 bytes; layout arithmetic only, no runtime vtable inspection."
}
$blobInterface=[pscustomobject]@{
    schema="sharnou-dg-0.2b4-blob-interface/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    declared_interface="ID3D10Blob";iid_uuid=$blobGuid;cpp_base="IUnknown"
    direct_cpp_method_order=@("GetBufferPointer","GetBufferSize");complete_c_vtable_order=$blobCNames
    alias=@{source_text=$blobAlias.Value.Trim();target="ID3D10Blob";alias="ID3DBlob";iid_symbol_alias=$blobIidAlias.Value.Trim()}
    methods=@(
        @{index=0;name="QueryInterface";origin="IUnknown";return_type="HRESULT";parameters=@("REFIID","void **")},
        @{index=1;name="AddRef";origin="IUnknown";return_type="ULONG";return_width_bytes=4;signedness="unsigned"},
        @{index=2;name="Release";origin="IUnknown";return_type="ULONG";return_width_bytes=4;signedness="unsigned"},
        @{index=3;name="GetBufferPointer";origin="ID3D10Blob";return_type="LPVOID";return_width_bytes=8;pointer_depth=1;meaning="pointer to blob data"},
        @{index=4;name="GetBufferSize";origin="ID3D10Blob";return_type="SIZE_T";return_width_bytes=8;return_signedness="unsigned";unit="bytes"}
    )
    slot_count=5;pointer_slot_width_bytes=8;calculated_amd64_vtable_array_bytes=40
    c_interface_storage="The C interface object contains a pointer to the source-defined ID3D10BlobVtbl."
    complete_source_scope="Pinned d3dcommon.h declaration guard contains C++ inheritance, C vtable, C interface and closing guard."
    no_runtime_vtable_inspection=$true
}
$blobLifetime=[pscustomobject]@{
    schema="sharnou-dg-0.2b4-blob-lifetime/1";status="SOURCE_AND_DOCUMENTATION_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    interface_reference_contract=@{
        d3dcompile_output_parameters=@("ppCode","ppErrorMsgs")
        source_signature="D3DCompile returns ID3DBlob** through required ppCode and optional ppErrorMsgs output parameters."
        documentation="D3DCompile Learn page identifies the returned ID3DBlob interface pointers; Microsoft's COM reference-counting guidance says the returning API increments the reference count; Microsoft's shader sample releases non-null output blobs."
        client_rule="Treat each non-null returned interface pointer as one owned COM reference and Release it once when finished; call AddRef before making an independently owned copy."
        source_docs=@("D3DCompile-Outputs","COM-Reference-Counting","HowToCompileShader-Release","IUnknown-AddRef","IUnknown-Release")
    }
    addref_release=@{
        addref="increments an interface pointer reference count; call when copying an interface pointer."
        release="decrements a reference count; an object's final Release destroys the object when its count reaches zero."
        per_pointer="each interface pointer reference is separately balanced; copied pointers require AddRef and each acquired reference requires Release."
        source_docs=@("IUnknown-AddRef","IUnknown-Release","COM-Reference-Counting","COM-Managing-Lifetime")
    }
    buffer_access=@{
        get_buffer_pointer="LPVOID return; Microsoft documentation describes it as a pointer to blob data."
        get_buffer_size="SIZE_T return; Microsoft documentation specifies the size in bytes."
        buffer_ownership="The raw data pointer is not a COM interface pointer and no AddRef/Release method is attached to the accessor return."
        pointer_validity_beyond_owner_lifetime="EXCLUDED_NOT_SPECIFIED: captured Microsoft documentation does not specify a formal raw-buffer-pointer validity interval or guarantee validity after the blob's final Release."
        conservative_usage="Retain an owning blob interface reference while consuming its data; do not rely on the data pointer after releasing the final blob interface reference. This is a conservative caller rule, not a claim about a formally documented invalidation instant."
        source_docs=@("ID3D10Blob-Interface","ID3D10Blob-GetBufferPointer","ID3D10Blob-GetBufferSize","COM-Managing-Lifetime","COM-Coding-Practices")
    }
    unresolved=@()
    excluded_edges=@("The raw LPVOID validity interval after the owning blob's final Release is not stated by the captured Microsoft documentation and is explicitly excluded from the accepted contract.")
    no_runtime_blob_creation=$true;no_runtime_blob_release=$true;no_buffer_pointer_call=$true;no_buffer_dereference=$true
}
$provenance=[pscustomobject]@{
    schema="sharnou-dg-0.2b4-source-provenance/1";status="MICROSOFT_SOURCE_AND_DOCUMENTATION_CAPTURED"
    captured_utc=$Started.ToString("o");sdk_include_version=$sdkVersion
    runner_image=@{runner_os=$env:RUNNER_OS;runner_arch=$env:RUNNER_ARCH;image_os=$env:ImageOS;image_version=$env:ImageVersion;os_caption=$os.Caption;os_version=$os.Version;os_build=$os.BuildNumber;os_architecture=$os.OSArchitecture;github_sha=$env:GITHUB_SHA;github_ref=$env:GITHUB_REF;run_id=$env:GITHUB_RUN_ID;run_attempt=$env:GITHUB_RUN_ATTEMPT}
    sdk_product_registry=$sdkProducts;selected_headers=@($HeaderRecords);source_spans=@($spans);documentation_snapshots=@($DocRecords)
    immutable_predecessors=@(
        @{milestone="DG-0.2B.1";source_sha="41698202aa2de0f0e0b11cd73e8f8f09f4fb58e7";artifact_id="16073760561";artifact_bytes=639092;artifact_sha256="3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0";manifest_records=24;zip_entries=32},
        @{milestone="DG-0.2B.2";source_sha="f750696c13e9c7b67461d67dfcb93f1923985bec";artifact_id="16076343609";artifact_bytes=297747;artifact_sha256="668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2";manifest_records=22;zip_entries=23},
        @{milestone="DG-0.2B.3";source_sha="ace6f1f9b80977effce5c35ed939142aa622ff0a";artifact_id="16079838043";artifact_bytes=514122;artifact_sha256="404bfc80d71ac0b62dc3e92cc52e51a94b1764d8f1e121ebd22a7722ef6d2cfe";manifest_records=18;zip_entries=19}
    )
    capture_limits=@("Exact installed Microsoft Windows SDK headers only; no SDK installation or mirror.","Official Microsoft Learn pages fetched read-only and stored with raw response body bytes, status, time and digest.","No compiler, DLL load, COM activation/method, QueryInterface, AddRef, Release, blob allocation, buffer access, D3DCompiler call or Engine runtime/import/EXE modification.")
}
$diff=[Text.StringBuilder]::new()
[void]$diff.AppendLine("# DG-0.2B.4 — IUnknown and ID3D10Blob declaration reconciliation")
[void]$diff.AppendLine()
[void]$diff.AppendLine("**Status:** source and official documentation captured; independent verifier and external archive inspection pending. No acceptance is claimed.")
[void]$diff.AppendLine("Source revision: $env:GITHUB_SHA. SDK: $sdkVersion. Runner: $($os.Caption) build $($os.BuildNumber), AMD64.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## IUnknown")
[void]$diff.AppendLine("Microsoft source UUID: $unknownUuid. C++ and C headers establish QueryInterface, AddRef, Release at indexes 0, 1, 2. The 3-slot pointer array is 24 bytes on AMD64.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## ID3D10Blob / ID3DBlob")
[void]$diff.AppendLine("ID3D10Blob derives from IUnknown. Its C vtable lists all inherited methods first, followed by GetBufferPointer and GetBufferSize. Exact typedef: $($blobAlias.Value.Trim()). Exact IID alias: $($blobIidAlias.Value.Trim()).")
[void]$diff.AppendLine("Slots: QueryInterface 0, AddRef 1, Release 2, GetBufferPointer 3, GetBufferSize 4. Five AMD64 function-pointer slots × 8 bytes = 40 bytes. This is a source-derived calculation, not runtime observation.")
[void]$diff.AppendLine("GetBufferPointer returns LPVOID; GetBufferSize returns SIZE_T and official documentation specifies bytes. D3DCompile outputs use ID3DBlob**.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Ownership and lifetime boundary")
[void]$diff.AppendLine("Microsoft COM documentation establishes AddRef on copies, Release when an interface pointer is no longer needed, and the returned interface pointer's reference-count obligation. D3DCompile documents ppCode/ppErrorMsgs as ID3DBlob** outputs; Microsoft's shader sample releases non-null output blobs.")
[void]$diff.AppendLine("GetBufferPointer is documented as returning a pointer to blob data; GetBufferSize is documented as bytes. The captured official documentation does not specify the raw data pointer's formal validity interval after the final Release. That post-release raw-pointer lifetime is explicitly excluded.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Calling convention and type widths")
[void]$diff.AppendLine("STDMETHODCALLTYPE is defined in the Windows source branch as __stdcall. Accepted B.2 Windows AMD64 call-frame evidence governs x64 call behavior. HRESULT is signed 32-bit by B.3; ULONG is unsigned 32-bit; SIZE_T/ULONG_PTR and LPVOID are 64-bit on Windows AMD64.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Explicit exclusions")
[void]$diff.AppendLine("No COM activation, QueryInterface, AddRef/Release call, GetBufferPointer/GetBufferSize call, blob allocation/read, D3DCompiler invocation, callback, compiler, DLL or Engine runtime/import/EXE modification.")
$unresolved=@"
# DG-0.2B.4 unresolved and excluded scope

No unresolved declaration, method-order, vtable-slot, pointer-width, return-type or COM interface-reference ownership fact is currently known within the bounded acceptance scope, subject to independent verification.

**Explicitly excluded, not accepted as a proven contract:** the captured Microsoft documentation describes GetBufferPointer as returning a pointer to blob data but does not specify a formal validity interval for that raw LPVOID after the owning blob's final Release. The accepted scope will not claim independent ownership or post-release validity. The conservative client rule is to retain an owning blob interface reference while consuming the data and not rely on the raw pointer after releasing the final owner.

No COM call, D3DCompiler call, callback, blob allocation, buffer access, compiler or runtime test was executed. Independent verification and downloaded artifact inspection remain mandatory before ACCEPT.
"@
WriteJson (Join-Path $Out "DG-0.2B.4-IUnknown-Declaration.json") $unknownDeclaration
WriteJson (Join-Path $Out "DG-0.2B.4-IUnknown-VTable.json") $unknownVtable
WriteJson (Join-Path $Out "DG-0.2B.4-Blob-Interface.json") $blobInterface
WriteJson (Join-Path $Out "DG-0.2B.4-Blob-Lifetime.json") $blobLifetime
WriteJson (Join-Path $Out "DG-0.2B.4-SourceProvenance.json") $provenance
WriteJson (Join-Path $Out "DG-0.2B.4-Documentation-Claims.json") @($DocClaims)
WriteText (Join-Path $Out "DG-0.2B.4-DeclarationDiff.md") $diff.ToString()
WriteText (Join-Path $Out "DG-0.2B.4-Unresolved.md") $unresolved
Log "Captured $($HeaderRecords.Count) Microsoft headers; $($spans.Count) declaration/alias/type spans; $($DocRecords.Count) official documentation snapshots."
Log "IUnknown methods: $($unknownMethodNames -join ','); blob methods: $($blobCNames -join ','); vtable size: 40 bytes."
Log "Raw GetBufferPointer lifetime beyond final owner Release is explicitly excluded; no unsupported guarantee is inferred."
WriteText (Join-Path $Out "DG-0.2B.4-Run.log") (($Log -join $NL)+$NL)
if ($unknownMethodNames.Count -ne 3 -or $blobCNames.Count -ne 5 -or $spans.Count -lt 14 -or $DocRecords.Count -ne $documentation.Count) {
    throw "Unexpected captured method, source or documentation set."
}
 $HeaderTexts $HeaderPaths),
    (GetSpan "ULONG_UNSIGNED_LONG_ALIAS" "minwindef.h" '(?m)^typedef unsigned long ULONG;\s*$' $HeaderTexts $HeaderPaths),
    (GetSpan "SIZE_T_ULONG_PTR_ALIAS" "basetsd.h" '(?m)^typedef ULONG_PTR SIZE_T, \*PSIZE_T;\s*$' $HeaderTexts $HeaderPaths),
    (GetSpan "LPVOID_VOID_POINTER_ALIAS" "minwindef.h" '(?m)^typedef void far\s+\*LPVOID;\s*$' $HeaderTexts $HeaderPaths),
    (GetSpan "ULONG_PTR_WIN64_BRANCH" "basetsd.h" '(?ms)#if defined\(_WIN64\)\s*\r?\n\s*typedef __int64 INT_PTR, \*PINT_PTR;\s*\r?\n\s*typedef unsigned __int64 UINT_PTR, \*PUINT_PTR;\s*\r?\n\s*typedef __int64 LONG_PTR, \*PLONG_PTR;\s*\r?\n\s*typedef unsigned __int64 ULONG_PTR, \*PULONG_PTR;' $HeaderTexts $HeaderPaths),
    (GetSpan "STDMETHODCALLTYPE_WINDOWS_BRANCH" "winnt.h" '(?ms)#if defined\(_WIN32\) \|\| defined\(_MPPC_\)\s*\r?\n.*?#define STDMETHODCALLTYPE\s+__stdcall' $HeaderTexts $HeaderPaths),
    (GetSpan "HRESULT_SIGNED_ALIAS" "winnt.h" '(?ms)#ifndef _HRESULT_DEFINED\s*\r?\n#define _HRESULT_DEFINED\s*\r?\n#ifdef __midl\s*\r?\ntypedef LONG HRESULT;\s*\r?\n#else\s*\r?\ntypedef _Return_type_success_\(return >= 0\) long HRESULT;\s*\r?\n#endif // __midl\s*\r?\n#endif // !_HRESULT_DEFINED' $HeaderTexts $HeaderPaths),
    (GetSpan "D3DCOMPILE_OUTPUT_BLOBS" "d3dcompiler.h" '(?ms)HRESULT WINAPI\s*\r?\nD3DCompile\(.*?ID3DBlob\*\* ppCode,.*?ID3DBlob\*\* ppErrorMsgs\);' $HeaderTexts $HeaderPaths)
)) { $spans.Add($span) }

$sdkProducts = @()
foreach ($registryPath in @("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*","HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*")) {
    foreach ($entry in @(Get-ItemProperty -Path $registryPath -ErrorAction SilentlyContinue)) {
        $dn=$entry.PSObject.Properties["DisplayName"]
        if ($null -ne $dn -and $dn.Value -eq "Windows Software Development Kit - Windows 10.0.26100.9457") {
            $dv=$entry.PSObject.Properties["DisplayVersion"]; $pub=$entry.PSObject.Properties["Publisher"]
            $sdkProducts += [pscustomobject]@{display_name=$dn.Value;display_version=$(if($null -ne $dv){$dv.Value}else{$null});publisher=$(if($null -ne $pub){$pub.Value}else{$null});registry_path=$registryPath}
        }
    }
}
if ($sdkProducts.Count -lt 1 -or @($sdkProducts | Where-Object {$_.publisher -ne "Microsoft Corporation" -or $_.display_version -ne "10.1.26100.9457"}).Count -gt 0) {
    throw "Exact registered Microsoft SDK product 10.1.26100.9457 was not established."
}

$documentation = @(
    @{id="IUnknown-Interface";url="https://learn.microsoft.com/en-us/windows/win32/api/unknwn/nn-unknwn-iunknown";anchor="the three methods in IUnknown are the first entries in the vtable for every interface"},
    @{id="IUnknown-AddRef";url="https://learn.microsoft.com/en-us/windows/win32/api/unknwn/nf-unknwn-iunknown-addref";anchor="You should call this method whenever you make a copy of an interface pointer"},
    @{id="IUnknown-Release";url="https://learn.microsoft.com/en-us/windows/win32/api/unknwn/nf-unknwn-iunknown-release";anchor="Call this method when you no longer need to use an interface pointer"},
    @{id="COM-Reference-Counting";url="https://learn.microsoft.com/en-us/windows/win32/com/implementing-reference-counting";anchor="the method being called is responsible for incrementing the reference count through the returned pointer"},
    @{id="COM-Managing-Lifetime";url="https://learn.microsoft.com/en-us/windows/win32/learnwin32/managing-the-lifetime-of-an-object";anchor="When you are finished using a pointer to the object, you must call Release"},
    @{id="COM-Coding-Practices";url="https://learn.microsoft.com/en-us/windows/win32/learnwin32/com-coding-practices";anchor="Dereferencing an interface pointer after Release is called"},
    @{id="ID3D10Blob-Interface";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/nn-d3dcommon-id3d10blob";anchor="The ID3DBlob interface is type-defined in the D3DCommon.h header file as a ID3D10Blob interface"},
    @{id="ID3D10Blob-GetBufferPointer";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/nf-d3dcommon-id3d10blob-getbufferpointer";anchor="Returns a pointer"},
    @{id="ID3D10Blob-GetBufferSize";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/nf-d3dcommon-id3d10blob-getbuffersize";anchor="The size of the data, in bytes"},
    @{id="D3DCompile-Outputs";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dcompile";anchor="A pointer to a variable that receives a pointer to the ID3DBlob interface"},
    @{id="HowToCompileShader-Release";url="https://learn.microsoft.com/en-us/windows/win32/direct3d11/how-to--compile-a-shader";anchor="shaderBlob"}
)
$handler=[Net.Http.HttpClientHandler]::new()
$handler.AutomaticDecompression=[Net.DecompressionMethods]::GZip -bor [Net.DecompressionMethods]::Deflate -bor [Net.DecompressionMethods]::Brotli
$client=[Net.Http.HttpClient]::new($handler)
$client.Timeout=[TimeSpan]::FromSeconds(90)
$null=$client.DefaultRequestHeaders.UserAgent.ParseAdd("Sharnou-DG-0.2B.4-Evidence/1.0")
$DocRecords=[Collections.Generic.List[object]]::new()
$DocClaims=[Collections.Generic.List[object]]::new()
try {
    foreach ($doc in $documentation) {
        $fetched=[DateTime]::UtcNow
        $response=$client.GetAsync($doc.url).GetAwaiter().GetResult()
        $status=[int]$response.StatusCode
        $body=$response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
        if ($status -ne 200 -or $body.Length -lt 500) { throw "Official Microsoft Learn capture failed: $($doc.url), HTTP=$status bytes=$($body.Length)" }
        $html=[Text.Encoding]::UTF8.GetString($body)
        $plain=GetPlainHtml $html
        $excerpt=GetExcerpt $plain $doc.anchor
        if ([string]::IsNullOrWhiteSpace($excerpt)) { throw "Required Microsoft Learn text anchor not found: $($doc.id)" }
        $relative="Docs/Microsoft-Learn/$($doc.id).html"
        $path=Join-Path $Out ($relative.Replace("/",[IO.Path]::DirectorySeparatorChar))
        [IO.File]::WriteAllBytes($path,$body)
        $contentType=$null
        if ($null -ne $response.Content.Headers.ContentType) { $contentType=$response.Content.Headers.ContentType.ToString() }
        $record=[pscustomobject]@{
            id=$doc.id;url=$doc.url;http_status=$status;fetched_utc=$fetched.ToString("o")
            content_type=$contentType;source="Official Microsoft Learn";evidence_copy=$relative
            byte_length=$body.Length;sha256=HashBytes $body;excerpt_anchor=$doc.anchor
            excerpt_text=$excerpt;excerpt_sha256_utf8=HashBytes ([Text.Encoding]::UTF8.GetBytes($excerpt))
        }
        $DocRecords.Add($record)
        $DocClaims.Add([pscustomobject]@{claim_id=$doc.id;source_doc_id=$doc.id;excerpt_text=$excerpt;source_url=$doc.url;source_sha256=$record.sha256})
        Log "DOC_CAPTURED $($doc.id) HTTP=$status bytes=$($body.Length) sha256=$($record.sha256)"
        $response.Dispose()
    }
}
finally { $client.Dispose(); $handler.Dispose() }

$blobGuid=$blobCpp.Groups["uuid"].Value
$unknownDeclaration=[pscustomobject]@{
    schema="sharnou-dg-0.2b4-iunknown-declaration/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    interface="IUnknown";source_header=$unknownCppHeader;source_relative_path=$HeaderPaths[$unknownCppHeader]
    iid_uuid=$unknownUuid;cpp_method_order=$unknownCppNames
    methods=@(
        @{index=0;name="QueryInterface";return_type="HRESULT";parameters=@(@{name="riid";type="REFIID";width_bytes=8;direction="input"},@{name="ppvObject";type="void **";outer_pointer_width_bytes=8;inner_pointer_width_bytes=8;depth=2;direction="output"})},
        @{index=1;name="AddRef";return_type="ULONG";return_width_bytes=4;return_signedness="unsigned";parameters=@()},
        @{index=2;name="Release";return_type="ULONG";return_width_bytes=4;return_signedness="unsigned";parameters=@()}
    )
    source_spans=@("IUNKNOWN_CPP_DECLARATION","IUNKNOWN_C_VTABLE","IUNKNOWN_C_INTERFACE_POINTER")
    calling_convention="STDMETHODCALLTYPE";source_macro_branch="WIN32 maps STDMETHODCALLTYPE to __stdcall"
    x64_abi_reconciliation="The accepted B.2 Windows AMD64 ABI governs the x64 call frame; the source spelling does not create a distinct 32-bit stack-cleanup convention."
    no_runtime_queryinterface=$true;no_addref_release_calls=$true
}
$unknownVtable=[pscustomobject]@{
    schema="sharnou-dg-0.2b4-iunknown-vtable/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    source_c_vtable_order=$unknownMethodNames
    slots=@(
        @{index=0;method="QueryInterface";pointer_slot_bytes=8},
        @{index=1;method="AddRef";pointer_slot_bytes=8},
        @{index=2;method="Release";pointer_slot_bytes=8}
    )
    slot_count=3;pointer_slot_width_bytes=8;calculated_amd64_vtable_array_bytes=24
    calculation="3 source-declared function-pointer slots × accepted AMD64 pointer width 8 bytes = 24 bytes; layout arithmetic only, no runtime vtable inspection."
}
$blobInterface=[pscustomobject]@{
    schema="sharnou-dg-0.2b4-blob-interface/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    declared_interface="ID3D10Blob";iid_uuid=$blobGuid;cpp_base="IUnknown"
    direct_cpp_method_order=@("GetBufferPointer","GetBufferSize");complete_c_vtable_order=$blobCNames
    alias=@{source_text=$blobAlias.Value.Trim();target="ID3D10Blob";alias="ID3DBlob";iid_symbol_alias=$blobIidAlias.Value.Trim()}
    methods=@(
        @{index=0;name="QueryInterface";origin="IUnknown";return_type="HRESULT";parameters=@("REFIID","void **")},
        @{index=1;name="AddRef";origin="IUnknown";return_type="ULONG";return_width_bytes=4;signedness="unsigned"},
        @{index=2;name="Release";origin="IUnknown";return_type="ULONG";return_width_bytes=4;signedness="unsigned"},
        @{index=3;name="GetBufferPointer";origin="ID3D10Blob";return_type="LPVOID";return_width_bytes=8;pointer_depth=1;meaning="pointer to blob data"},
        @{index=4;name="GetBufferSize";origin="ID3D10Blob";return_type="SIZE_T";return_width_bytes=8;return_signedness="unsigned";unit="bytes"}
    )
    slot_count=5;pointer_slot_width_bytes=8;calculated_amd64_vtable_array_bytes=40
    c_interface_storage="The C interface object contains a pointer to the source-defined ID3D10BlobVtbl."
    complete_source_scope="Pinned d3dcommon.h declaration guard contains C++ inheritance, C vtable, C interface and closing guard."
    no_runtime_vtable_inspection=$true
}
$blobLifetime=[pscustomobject]@{
    schema="sharnou-dg-0.2b4-blob-lifetime/1";status="SOURCE_AND_DOCUMENTATION_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    interface_reference_contract=@{
        d3dcompile_output_parameters=@("ppCode","ppErrorMsgs")
        source_signature="D3DCompile returns ID3DBlob** through required ppCode and optional ppErrorMsgs output parameters."
        documentation="D3DCompile Learn page identifies the returned ID3DBlob interface pointers; Microsoft's COM reference-counting guidance says the returning API increments the reference count; Microsoft's shader sample releases non-null output blobs."
        client_rule="Treat each non-null returned interface pointer as one owned COM reference and Release it once when finished; call AddRef before making an independently owned copy."
        source_docs=@("D3DCompile-Outputs","COM-Reference-Counting","HowToCompileShader-Release","IUnknown-AddRef","IUnknown-Release")
    }
    addref_release=@{
        addref="increments an interface pointer reference count; call when copying an interface pointer."
        release="decrements a reference count; an object's final Release destroys the object when its count reaches zero."
        per_pointer="each interface pointer reference is separately balanced; copied pointers require AddRef and each acquired reference requires Release."
        source_docs=@("IUnknown-AddRef","IUnknown-Release","COM-Reference-Counting","COM-Managing-Lifetime")
    }
    buffer_access=@{
        get_buffer_pointer="LPVOID return; Microsoft documentation describes it as a pointer to blob data."
        get_buffer_size="SIZE_T return; Microsoft documentation specifies the size in bytes."
        buffer_ownership="The raw data pointer is not a COM interface pointer and no AddRef/Release method is attached to the accessor return."
        pointer_validity_beyond_owner_lifetime="EXCLUDED_NOT_SPECIFIED: captured Microsoft documentation does not specify a formal raw-buffer-pointer validity interval or guarantee validity after the blob's final Release."
        conservative_usage="Retain an owning blob interface reference while consuming its data; do not rely on the data pointer after releasing the final blob interface reference. This is a conservative caller rule, not a claim about a formally documented invalidation instant."
        source_docs=@("ID3D10Blob-Interface","ID3D10Blob-GetBufferPointer","ID3D10Blob-GetBufferSize","COM-Managing-Lifetime","COM-Coding-Practices")
    }
    unresolved=@()
    excluded_edges=@("The raw LPVOID validity interval after the owning blob's final Release is not stated by the captured Microsoft documentation and is explicitly excluded from the accepted contract.")
    no_runtime_blob_creation=$true;no_runtime_blob_release=$true;no_buffer_pointer_call=$true;no_buffer_dereference=$true
}
$provenance=[pscustomobject]@{
    schema="sharnou-dg-0.2b4-source-provenance/1";status="MICROSOFT_SOURCE_AND_DOCUMENTATION_CAPTURED"
    captured_utc=$Started.ToString("o");sdk_include_version=$sdkVersion
    runner_image=@{runner_os=$env:RUNNER_OS;runner_arch=$env:RUNNER_ARCH;image_os=$env:ImageOS;image_version=$env:ImageVersion;os_caption=$os.Caption;os_version=$os.Version;os_build=$os.BuildNumber;os_architecture=$os.OSArchitecture;github_sha=$env:GITHUB_SHA;github_ref=$env:GITHUB_REF;run_id=$env:GITHUB_RUN_ID;run_attempt=$env:GITHUB_RUN_ATTEMPT}
    sdk_product_registry=$sdkProducts;selected_headers=@($HeaderRecords);source_spans=@($spans);documentation_snapshots=@($DocRecords)
    immutable_predecessors=@(
        @{milestone="DG-0.2B.1";source_sha="41698202aa2de0f0e0b11cd73e8f8f09f4fb58e7";artifact_id="16073760561";artifact_bytes=639092;artifact_sha256="3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0";manifest_records=24;zip_entries=32},
        @{milestone="DG-0.2B.2";source_sha="f750696c13e9c7b67461d67dfcb93f1923985bec";artifact_id="16076343609";artifact_bytes=297747;artifact_sha256="668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2";manifest_records=22;zip_entries=23},
        @{milestone="DG-0.2B.3";source_sha="ace6f1f9b80977effce5c35ed939142aa622ff0a";artifact_id="16079838043";artifact_bytes=514122;artifact_sha256="404bfc80d71ac0b62dc3e92cc52e51a94b1764d8f1e121ebd22a7722ef6d2cfe";manifest_records=18;zip_entries=19}
    )
    capture_limits=@("Exact installed Microsoft Windows SDK headers only; no SDK installation or mirror.","Official Microsoft Learn pages fetched read-only and stored with raw response body bytes, status, time and digest.","No compiler, DLL load, COM activation/method, QueryInterface, AddRef, Release, blob allocation, buffer access, D3DCompiler call or Engine runtime/import/EXE modification.")
}
$diff=[Text.StringBuilder]::new()
[void]$diff.AppendLine("# DG-0.2B.4 — IUnknown and ID3D10Blob declaration reconciliation")
[void]$diff.AppendLine()
[void]$diff.AppendLine("**Status:** source and official documentation captured; independent verifier and external archive inspection pending. No acceptance is claimed.")
[void]$diff.AppendLine("Source revision: $env:GITHUB_SHA. SDK: $sdkVersion. Runner: $($os.Caption) build $($os.BuildNumber), AMD64.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## IUnknown")
[void]$diff.AppendLine("Microsoft source UUID: $unknownUuid. C++ and C headers establish QueryInterface, AddRef, Release at indexes 0, 1, 2. The 3-slot pointer array is 24 bytes on AMD64.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## ID3D10Blob / ID3DBlob")
[void]$diff.AppendLine("ID3D10Blob derives from IUnknown. Its C vtable lists all inherited methods first, followed by GetBufferPointer and GetBufferSize. Exact typedef: $($blobAlias.Value.Trim()). Exact IID alias: $($blobIidAlias.Value.Trim()).")
[void]$diff.AppendLine("Slots: QueryInterface 0, AddRef 1, Release 2, GetBufferPointer 3, GetBufferSize 4. Five AMD64 function-pointer slots × 8 bytes = 40 bytes. This is a source-derived calculation, not runtime observation.")
[void]$diff.AppendLine("GetBufferPointer returns LPVOID; GetBufferSize returns SIZE_T and official documentation specifies bytes. D3DCompile outputs use ID3DBlob**.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Ownership and lifetime boundary")
[void]$diff.AppendLine("Microsoft COM documentation establishes AddRef on copies, Release when an interface pointer is no longer needed, and the returned interface pointer's reference-count obligation. D3DCompile documents ppCode/ppErrorMsgs as ID3DBlob** outputs; Microsoft's shader sample releases non-null output blobs.")
[void]$diff.AppendLine("GetBufferPointer is documented as returning a pointer to blob data; GetBufferSize is documented as bytes. The captured official documentation does not specify the raw data pointer's formal validity interval after the final Release. That post-release raw-pointer lifetime is explicitly excluded.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Calling convention and type widths")
[void]$diff.AppendLine("STDMETHODCALLTYPE is defined in the Windows source branch as __stdcall. Accepted B.2 Windows AMD64 call-frame evidence governs x64 call behavior. HRESULT is signed 32-bit by B.3; ULONG is unsigned 32-bit; SIZE_T/ULONG_PTR and LPVOID are 64-bit on Windows AMD64.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Explicit exclusions")
[void]$diff.AppendLine("No COM activation, QueryInterface, AddRef/Release call, GetBufferPointer/GetBufferSize call, blob allocation/read, D3DCompiler invocation, callback, compiler, DLL or Engine runtime/import/EXE modification.")
$unresolved=@"
# DG-0.2B.4 unresolved and excluded scope

No unresolved declaration, method-order, vtable-slot, pointer-width, return-type or COM interface-reference ownership fact is currently known within the bounded acceptance scope, subject to independent verification.

**Explicitly excluded, not accepted as a proven contract:** the captured Microsoft documentation describes GetBufferPointer as returning a pointer to blob data but does not specify a formal validity interval for that raw LPVOID after the owning blob's final Release. The accepted scope will not claim independent ownership or post-release validity. The conservative client rule is to retain an owning blob interface reference while consuming the data and not rely on the raw pointer after releasing the final owner.

No COM call, D3DCompiler call, callback, blob allocation, buffer access, compiler or runtime test was executed. Independent verification and downloaded artifact inspection remain mandatory before ACCEPT.
"@
WriteJson (Join-Path $Out "DG-0.2B.4-IUnknown-Declaration.json") $unknownDeclaration
WriteJson (Join-Path $Out "DG-0.2B.4-IUnknown-VTable.json") $unknownVtable
WriteJson (Join-Path $Out "DG-0.2B.4-Blob-Interface.json") $blobInterface
WriteJson (Join-Path $Out "DG-0.2B.4-Blob-Lifetime.json") $blobLifetime
WriteJson (Join-Path $Out "DG-0.2B.4-SourceProvenance.json") $provenance
WriteJson (Join-Path $Out "DG-0.2B.4-Documentation-Claims.json") @($DocClaims)
WriteText (Join-Path $Out "DG-0.2B.4-DeclarationDiff.md") $diff.ToString()
WriteText (Join-Path $Out "DG-0.2B.4-Unresolved.md") $unresolved
Log "Captured $($HeaderRecords.Count) Microsoft headers; $($spans.Count) declaration/alias/type spans; $($DocRecords.Count) official documentation snapshots."
Log "IUnknown methods: $($unknownMethodNames -join ','); blob methods: $($blobCNames -join ','); vtable size: 40 bytes."
Log "Raw GetBufferPointer lifetime beyond final owner Release is explicitly excluded; no unsupported guarantee is inferred."
WriteText (Join-Path $Out "DG-0.2B.4-Run.log") (($Log -join $NL)+$NL)
if ($unknownMethodNames.Count -ne 3 -or $blobCNames.Count -ne 5 -or $spans.Count -lt 14 -or $DocRecords.Count -ne $documentation.Count) {
    throw "Unexpected captured method, source or documentation set."
}
