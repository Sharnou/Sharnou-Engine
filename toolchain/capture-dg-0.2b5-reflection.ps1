[CmdletBinding()]
param([string]$OutputDirectory = ".\Build\Evidence\DG-0.2B.5")
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$NL=[Environment]::NewLine
$Log=[Collections.Generic.List[string]]::new()

function Log([string]$Message) {
    $line="[{0}] {1}" -f [DateTime]::UtcNow.ToString("o"),$Message
    $Log.Add($line);Write-Host $line
}
function HashBytes([byte[]]$Bytes) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try{return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace("-","").ToLowerInvariant()}
    finally{$sha.Dispose()}
}
function WriteText([string]$Path,[string]$Value) {
    $parent=Split-Path -Parent $Path
    if($parent -and !(Test-Path -LiteralPath $parent)){New-Item -ItemType Directory -Path $parent -Force | Out-Null}
    [IO.File]::WriteAllText($Path,$Value,[Text.UTF8Encoding]::new($false))
}
function WriteJson([string]$Path,$Value){WriteText $Path ($Value | ConvertTo-Json -Depth 50)}
function FindSdkHeader([string]$Name,[string]$SdkRoot) {
    $all=@(Get-ChildItem -LiteralPath $SdkRoot -Filter $Name -File -Recurse -ErrorAction SilentlyContinue |
        Where-Object {$_.FullName -match [regex]::Escape([IO.Path]::DirectorySeparatorChar+"um"+[IO.Path]::DirectorySeparatorChar) -or $_.FullName -match [regex]::Escape([IO.Path]::DirectorySeparatorChar+"shared"+[IO.Path]::DirectorySeparatorChar)} |
        Sort-Object FullName)
    if($all.Count -eq 1){return $all[0]}
    if($all.Count -gt 1){
        $um=@($all|Where-Object {$_.FullName -match [regex]::Escape([IO.Path]::DirectorySeparatorChar+"um"+[IO.Path]::DirectorySeparatorChar)})
        if($um.Count -eq 1){return $um[0]}
        throw "Ambiguous SDK header path for $Name."
    }
    return $null
}
function GetSpan([string]$Id,[string]$Header,[string]$Pattern,$Texts,$Paths) {
    $source=[string]$Texts[$Header]
    $m=[regex]::Match($source,$Pattern)
    if(!$m.Success){throw "Required exact source span not found: $Id in $Header"}
    $value=$m.Value.TrimEnd([char[]]@(13,10))
    $start=([regex]::Matches($source.Substring(0,$m.Index),[string][char]10)).Count+1
    $end=$start+([regex]::Matches($value,[string][char]10)).Count
    return [pscustomobject]@{
        id=$Id;header=$Header;source_relative_path=$Paths[$Header]
        evidence_copy=("Headers/10.0.26100.0/"+$Paths[$Header])
        line_start=$start;line_end=$end;text=$value
        sha256_utf8=HashBytes ([Text.Encoding]::UTF8.GetBytes($value))
    }
}
function GetPlainHtml([string]$Html) {
    $plain=[regex]::Replace($Html,'(?is)<script\b.*?</script>|<style\b.*?</style>',' ')
    $plain=[regex]::Replace($plain,'(?s)<[^>]+>',' ')
    $plain=[Net.WebUtility]::HtmlDecode($plain)
    return [regex]::Replace($plain,'\s+',' ').Trim()
}
function GetExcerpt([string]$Plain,[string]$Anchor,[int]$Before=180,[int]$After=600) {
    $at=$Plain.IndexOf($Anchor,[StringComparison]::OrdinalIgnoreCase)
    if($at -lt 0){return ""}
    $start=[Math]::Max(0,$at-$Before)
    $length=[Math]::Min($Plain.Length-$start,$Before+$After)
    return $Plain.Substring($start,$length)
}
function SplitMethodArguments([string]$Text) {
    $clean=[regex]::Replace($Text,'(?m)^\s*THIS_?\s*','')
    $clean=[regex]::Replace($clean,'(?m)^\s*THIS\s*$','')
    $clean=$clean.Trim()
    if([string]::IsNullOrWhiteSpace($clean)){return @()}
    $parts=[Collections.Generic.List[string]]::new()
    $depth=0;$start=0
    for($i=0;$i -lt $clean.Length;$i++){
        if($clean[$i] -eq '('){$depth++}
        elseif($clean[$i] -eq ')'){$depth--}
        elseif($clean[$i] -eq ',' -and $depth -eq 0){
            $parts.Add($clean.Substring($start,$i-$start).Trim());$start=$i+1
        }
    }
    $parts.Add($clean.Substring($start).Trim())
    return @($parts|Where-Object {$_ -ne ""})
}

$Started=[DateTime]::UtcNow
$Out=[IO.Path]::GetFullPath($OutputDirectory)
$SdkVersion="10.0.26100.0"
$HeaderRoot=Join-Path $Out "Headers\10.0.26100.0"
$DocRoot=Join-Path $Out "Docs\Microsoft-Learn"
New-Item -ItemType Directory -Path $HeaderRoot -Force | Out-Null
New-Item -ItemType Directory -Path $DocRoot -Force | Out-Null
Log "DG-0.2B.5 source-only ID3D11ShaderReflection interface and vtable capture."
Log "No compiler, DLL load, COM activation, D3DReflect, reflection method, QueryInterface, callback or runtime vtable inspection is performed."
if($env:RUNNER_OS -ne "Windows" -or $env:RUNNER_ARCH -ne "X64"){throw "Windows AMD64 runner required."}
$os=Get-CimInstance -ClassName Win32_OperatingSystem
if($os.BuildNumber -ne "20348" -or $env:ImageOS -ne "win22" -or $env:ImageVersion -ne "20261129.381.1"){throw "Runner image does not match accepted B.1-B.4 image."}
$pf86=[Environment]::GetEnvironmentVariable("ProgramFiles(x86)")
$sdkRoot=Join-Path (Join-Path $pf86 "Windows Kits\10\Include") $SdkVersion
if(!(Test-Path -LiteralPath $sdkRoot -PathType Container)){throw "Pinned Windows SDK include directory missing."}

$PinnedHashes=@{
    "d3d11shader.h"="cc5b6359ce97ec951fb117297cc920fedb24665cf60f0536e53ada06e42cdd75"
    "d3dcommon.h"="1eae450a81bc357709f07feb724ca5813dde3c3fd8bb44f603f2172ae9e43b04"
    "basetsd.h"="d35b73f885d7ef7dfd27fce3762c190c1c952a21e10a3945bcb3d1860c673b12"
    "guiddef.h"="0c08463fbc5a23a8862e57699e2f30dd14cd3db4a40903e4fca9392a57942dae"
    "minwindef.h"="a9cf08be8407a196104124d5ade2308e204e47d3252bcd2ad20d0f2137843d62"
    "windef.h"="040535b19a60264e5fe6971f7cb13cbf24be17abeeaa8acd21e44f5d7dfe8d22"
    "winerror.h"="4c965127e2ec9019d19edcbfe771a7daf91fe469931d8a7e84a96f51f19a581a"
    "winnt.h"="797b974b2c95697bcb28a4c1d7ca33d9b0be602b4e0b28118fb1edf770d82d21"
    "Unknwnbase.h"="7fc28ae112c678a18567387fdbb43c615af6253429c9c1a8037cd0861f7568b6"
    "rpcndr.h"="2e77ad831f8300436d86d7d1a90ccba470f9fe7f09f59b4bde8c60eece41339a"
}
$required=@("d3d11shader.h","d3dcommon.h","basetsd.h","guiddef.h","minwindef.h","windef.h","winerror.h","winnt.h","Unknwnbase.h","rpcndr.h","basetyps.h")
$Texts=@{};$Paths=@{};$Headers=[Collections.Generic.List[object]]::new()
foreach($name in $required){
    $file=FindSdkHeader $name $sdkRoot
    if($null -eq $file){throw "Required Microsoft SDK header not found: $name"}
    $raw=[IO.File]::ReadAllBytes($file.FullName);$hash=HashBytes $raw
    if($PinnedHashes.ContainsKey($name) -and $hash -ne $PinnedHashes[$name]){throw "Accepted Microsoft header changed: $name expected=$($PinnedHashes[$name]) actual=$hash"}
    $relative=$file.FullName.Substring($sdkRoot.Length).TrimStart([char[]]@([char]92,[char]47)).Replace([string][char]92,"/")
    $destination=Join-Path $HeaderRoot ($relative.Replace("/",[IO.Path]::DirectorySeparatorChar))
    New-Item -ItemType Directory -Path (Split-Path -Parent $destination) -Force | Out-Null
    [IO.File]::WriteAllBytes($destination,$raw)
    $Texts[$name]=[Text.Encoding]::UTF8.GetString($raw);$Paths[$name]=$relative
    $Headers.Add([pscustomobject]@{
        header=$name;source_relative_path=$relative;evidence_copy=("Headers/10.0.26100.0/"+$relative)
        byte_length=$raw.Length;sha256=$hash
        accepted_predecessor_sha256=$(if($PinnedHashes.ContainsKey($name)){$PinnedHashes[$name]}else{$null})
        origin="Exact preinstalled Microsoft Windows SDK include tree"
    })
    Log "HEADER $relative bytes=$($raw.Length) sha256=$hash"
}
if($Headers.Count -ne $required.Count){throw "Unexpected Microsoft header capture count."}

$shader=[string]$Texts["d3d11shader.h"]
$warningPattern='(?ms)// The ID3D11ShaderReflection IID may change from SDK version to SDK version.*?// if the reflection API changes\..*?// will pick up the new IID\.'
$warning=[regex]::Match($shader,$warningPattern)
$iidComment=[regex]::Match($shader,'(?m)^// 8d536ca1-0cca-4956-a837-786963755584\s*$')
$uuidPattern='(?m)^interface DECLSPEC_UUID\("(?<uuid>8d536ca1-0cca-4956-a837-786963755584)"\) ID3D11ShaderReflection;\s*$'
$uuidMatch=[regex]::Match($shader,$uuidPattern)
$iidDefinePattern='(?ms)^DEFINE_GUID\(IID_ID3D11ShaderReflection,\s*(?<values>.*?)\);\s*$'
$iidDefine=[regex]::Match($shader,$iidDefinePattern)
$interfaceStart=$shader.IndexOf("DECLARE_INTERFACE_(ID3D11ShaderReflection, IUnknown)",[StringComparison]::Ordinal)
$interfaceEnd=-1
if($interfaceStart -ge 0){$interfaceEnd=$shader.IndexOf("};",$interfaceStart,[StringComparison]::Ordinal)}
if(!$warning.Success -or !$iidComment.Success -or !$uuidMatch.Success -or !$iidDefine.Success -or $interfaceStart -lt 0 -or $interfaceEnd -lt $interfaceStart){throw "Incomplete ID3D11ShaderReflection IID / interface declarations."}
$interfaceBlock=$shader.Substring($interfaceStart,$interfaceEnd+2-$interfaceStart)
$iidTokens=[regex]::Matches($iidDefine.Groups["values"].Value,'0x[0-9a-fA-F]+')
$iidValues=@($iidTokens|ForEach-Object {[Convert]::ToUInt64($_.Value.Substring(2),16)})
if($iidValues.Count -ne 11){throw "Expected 11 DEFINE_GUID initializer fields; got $($iidValues.Count)."}
$guidBytes=New-Object byte[] 16
for($i=0;$i -lt 4;$i++){$guidBytes[$i]=[byte](($iidValues[0] -shr (8*$i)) -band 255)}
for($i=0;$i -lt 2;$i++){$guidBytes[4+$i]=[byte](($iidValues[1] -shr (8*$i)) -band 255)}
for($i=0;$i -lt 2;$i++){$guidBytes[6+$i]=[byte](($iidValues[2] -shr (8*$i)) -band 255)}
for($i=0;$i -lt 8;$i++){$guidBytes[8+$i]=[byte]$iidValues[$i+3]}
$canonical=("{0:X8}-{1:X4}-{2:X4}-{3:X2}{4:X2}-{5:X2}{6:X2}{7:X2}{8:X2}{9:X2}{10:X2}" -f $iidValues[0],$iidValues[1],$iidValues[2],$iidValues[3],$iidValues[4],$iidValues[5],$iidValues[6],$iidValues[7],$iidValues[8],$iidValues[9],$iidValues[10])
$nativeHex=(($guidBytes|ForEach-Object {"{0:X2}" -f $_}) -join " ")
if($canonical -ne "8D536CA1-0CCA-4956-A837-786963755584" -or $uuidMatch.Groups["uuid"].Value.ToUpperInvariant() -ne $canonical){throw "Pinned Microsoft IID did not reconcile to accepted B.3 identifier."}

$methodPattern='(?ms)STDMETHOD(?:_\(\s*(?<return>[^,]+),\s*(?<name>\w+)\s*\)|\(\s*(?<hresult>\w+)\s*\))\s*\((?<args>.*?)\)\s*PURE;'
$matches=[regex]::Matches($interfaceBlock,$methodPattern)
$expectedNames=@("QueryInterface","AddRef","Release","GetDesc","GetConstantBufferByIndex","GetConstantBufferByName","GetResourceBindingDesc","GetInputParameterDesc","GetOutputParameterDesc","GetPatchConstantParameterDesc","GetVariableByName","GetResourceBindingDescByName","GetMovInstructionCount","GetMovcInstructionCount","GetConversionInstructionCount","GetBitwiseInstructionCount","GetGSInputPrimitive","IsSampleFrequencyShader","GetNumInterfaceSlots","GetMinFeatureLevel","GetThreadGroupSize","GetRequiresFlags")
if($matches.Count -ne $expectedNames.Count){throw "Target interface method count mismatch: found=$($matches.Count), expected=$($expectedNames.Count)."}
$methodRecords=[Collections.Generic.List[object]]::new()
$contracts=@{
"QueryInterface"=@{return="HRESULT";width=4;signedness="signed";selected=$false;params=@(@{name="iid";type="REFIID";direction="in";pointer_depth=1;width=8;register="RDX"},@{name="ppv";type="LPVOID *";direction="out";pointer_depth=2;width=8;register="R8"})}
"AddRef"=@{return="ULONG";width=4;signedness="unsigned";selected=$false;params=@()}
"Release"=@{return="ULONG";width=4;signedness="unsigned";selected=$false;params=@()}
"GetDesc"=@{return="HRESULT";width=4;signedness="signed";selected=$true;params=@(@{name="pDesc";type="D3D11_SHADER_DESC *";direction="out";pointer_depth=1;width=8;register="RDX"})}
"GetConstantBufferByIndex"=@{return="ID3D11ShaderReflectionConstantBuffer *";width=8;signedness="pointer";selected=$false;params=@(@{name="Index";type="UINT";direction="in";pointer_depth=0;width=4;register="RDX"})}
"GetConstantBufferByName"=@{return="ID3D11ShaderReflectionConstantBuffer *";width=8;signedness="pointer";selected=$false;params=@(@{name="Name";type="LPCSTR";direction="in";pointer_depth=1;width=8;register="RDX"})}
"GetResourceBindingDesc"=@{return="HRESULT";width=4;signedness="signed";selected=$true;params=@(@{name="ResourceIndex";type="UINT";direction="in";pointer_depth=0;width=4;register="RDX"},@{name="pDesc";type="D3D11_SHADER_INPUT_BIND_DESC *";direction="out";pointer_depth=1;width=8;register="R8"})}
"GetInputParameterDesc"=@{return="HRESULT";width=4;signedness="signed";selected=$false;params=@(@{name="ParameterIndex";type="UINT";direction="in";pointer_depth=0;width=4;register="RDX"},@{name="pDesc";type="D3D11_SIGNATURE_PARAMETER_DESC *";direction="out";pointer_depth=1;width=8;register="R8"})}
"GetOutputParameterDesc"=@{return="HRESULT";width=4;signedness="signed";selected=$false;params=@(@{name="ParameterIndex";type="UINT";direction="in";pointer_depth=0;width=4;register="RDX"},@{name="pDesc";type="D3D11_SIGNATURE_PARAMETER_DESC *";direction="out";pointer_depth=1;width=8;register="R8"})}
"GetPatchConstantParameterDesc"=@{return="HRESULT";width=4;signedness="signed";selected=$false;params=@(@{name="ParameterIndex";type="UINT";direction="in";pointer_depth=0;width=4;register="RDX"},@{name="pDesc";type="D3D11_SIGNATURE_PARAMETER_DESC *";direction="out";pointer_depth=1;width=8;register="R8"})}
"GetVariableByName"=@{return="ID3D11ShaderReflectionVariable *";width=8;signedness="pointer";selected=$false;params=@(@{name="Name";type="LPCSTR";direction="in";pointer_depth=1;width=8;register="RDX"})}
"GetResourceBindingDescByName"=@{return="HRESULT";width=4;signedness="signed";selected=$false;params=@(@{name="Name";type="LPCSTR";direction="in";pointer_depth=1;width=8;register="RDX"},@{name="pDesc";type="D3D11_SHADER_INPUT_BIND_DESC *";direction="out";pointer_depth=1;width=8;register="R8"})}
"GetMovInstructionCount"=@{return="UINT";width=4;signedness="unsigned";selected=$false;params=@()}
"GetMovcInstructionCount"=@{return="UINT";width=4;signedness="unsigned";selected=$false;params=@()}
"GetConversionInstructionCount"=@{return="UINT";width=4;signedness="unsigned";selected=$false;params=@()}
"GetBitwiseInstructionCount"=@{return="UINT";width=4;signedness="unsigned";selected=$false;params=@()}
"GetGSInputPrimitive"=@{return="D3D_PRIMITIVE";width=4;signedness="enum_signed32";selected=$false;params=@()}
"IsSampleFrequencyShader"=@{return="BOOL";width=4;signedness="signed";selected=$false;params=@()}
"GetNumInterfaceSlots"=@{return="UINT";width=4;signedness="unsigned";selected=$false;params=@()}
"GetMinFeatureLevel"=@{return="HRESULT";width=4;signedness="signed";selected=$false;params=@(@{name="pLevel";type="enum D3D_FEATURE_LEVEL *";direction="out";pointer_depth=1;width=8;register="RDX"})}
"GetThreadGroupSize"=@{return="UINT";width=4;signedness="unsigned";selected=$true;params=@(@{name="pSizeX";type="UINT *";direction="out_optional";pointer_depth=1;width=8;register="RDX"},@{name="pSizeY";type="UINT *";direction="out_optional";pointer_depth=1;width=8;register="R8"},@{name="pSizeZ";type="UINT *";direction="out_optional";pointer_depth=1;width=8;register="R9"})}
"GetRequiresFlags"=@{return="UINT64";width=8;signedness="unsigned";selected=$true;params=@()}
}
for($i=0;$i -lt $matches.Count;$i++){
    $m=$matches[$i]
    $name=if($m.Groups["name"].Success){$m.Groups["name"].Value}else{$m.Groups["hresult"].Value}
    if($name -cne $expectedNames[$i]){throw "Method source sequence mismatch at slot ${i}: found=$name expected=$($expectedNames[$i])"}
    if(!$contracts.ContainsKey($name)){throw "No explicit ABI contract for source method $name"}
    $contract=$contracts[$name]
    $ret=if($m.Groups["return"].Success){$m.Groups["return"].Value.Trim()}else{"HRESULT"}
    if((([regex]::Replace($ret,"\s*\*\s*","*")).Trim()) -cne (([regex]::Replace([string]$contract.return,"\s*\*\s*","*")).Trim())){throw "Return type mismatch for ${name}: source=$ret expected=$($contract.return)"}
    $args=$m.Groups["args"].Value
    foreach($param in $contract.params){
        if(!$args.Contains($param.name) -or !$args.Contains($param.type.Replace(" *","*")) -and !$args.Contains($param.type)){throw "Source argument token mismatch for ${name}::$($param.name) ($($param.type))."}
    }
    $parameters=@($contract.params|ForEach-Object { [pscustomobject]@{name=$_.name;declared_type=$_.type;direction=$_.direction;pointer_depth=$_.pointer_depth;width_bytes=$_.width;first_explicit_parameter_register=$_.register} })
    $thisRegister="RCX"
    $methodRecords.Add([pscustomobject]@{
        index=$i;name=$name;category=$(if($i -lt 3){"IUnknown_override"}else{"ID3D11ShaderReflection_direct"})
        return_type=$ret;return_width_bytes=$contract.width;return_signedness=$contract.signedness
        calling_convention="STDMETHODCALLTYPE";this_pointer_register=$thisRegister
        explicit_parameters=$parameters;source_macro=$m.Value.Trim();source_arguments=$args.Trim()
        selected_for_initial_abi_subset=[bool]$contract.selected
        stack_argument_count=0
    })
}
if(@($methodRecords|Where-Object {$_.category -eq "IUnknown_override"}).Count -ne 3){throw "IUnknown override count is not exactly three."}

$basisTypes=[string]$Texts["basetyps.h"]
$cppGate='(?s)#if\s+defined\(__cplusplus\)\s*&&\s*!defined\(CINTERFACE\).*?#else'
$cGate='(?s)#if\s+defined\(__cplusplus\)\s*&&\s*!defined\(CINTERFACE\).*?#else(?<body>.*?)\r?\n#endif\s*\r?\n\s*#include\s*<guiddef\.h>'
$cppMacroBody=[regex]::Match($basisTypes,'(?s)#if\s+defined\(__cplusplus\)\s*&&\s*!defined\(CINTERFACE\)(?<body>.*?)#else')
$cMacroBody=[regex]::Match($basisTypes,'(?s)#if\s+defined\(__cplusplus\)\s*&&\s*!defined\(CINTERFACE\).*?#else(?<body>.*?)\r?\n#endif\s*\r?\n\s*#include\s*<guiddef\.h>')
if(!$cppMacroBody.Success -or !$cMacroBody.Success){throw "basetyps.h does not expose independently capturable C++ and C interface macro branches."}
$cppMacros=$cppMacroBody.Groups["body"].Value
$cMacros=$cMacroBody.Groups["body"].Value
$cppNormalized = [regex]::Replace($cppMacros,'\s+',' ').Trim()
$cNormalized = [regex]::Replace($cMacros,'\s+',' ').Trim()
$cppMacroPass = (
    $cppNormalized.Contains('#define DECLARE_INTERFACE_(iface, baseiface) interface DECLSPEC_NOVTABLE iface : public baseiface') -and
    $cppNormalized.Contains('#define STDMETHOD(method) virtual COM_DECLSPEC_NOTHROW HRESULT STDMETHODCALLTYPE method') -and
    $cppNormalized.Contains('#define STDMETHOD_(type,method) virtual COM_DECLSPEC_NOTHROW type STDMETHODCALLTYPE method')
)
$cMacroPass = (
    $cNormalized.Contains('#define DECLARE_INTERFACE_(iface, baseiface) DECLARE_INTERFACE(iface)') -and
    $cNormalized.Contains('#define STDMETHOD(method) HRESULT (STDMETHODCALLTYPE * method)') -and
    $cNormalized.Contains('#define STDMETHOD_(type,method) type (STDMETHODCALLTYPE * method)') -and
    $cNormalized.Contains('typedef interface iface') -and
    $cNormalized.Contains('struct iface##Vtbl') -and
    $cNormalized.Contains('lpVtbl')
)
if(!$cppMacroPass){throw 'Microsoft basetyps.h C++ macro expansion did not match the exact public-inheritance and virtual-method definitions.'}
if(!$cMacroPass){throw 'Microsoft basetyps.h C macro expansion did not match the exact interface/vtable and function-pointer definitions.'}
$spanList=[Collections.Generic.List[object]]::new()
$spanList.Add((GetSpan "IID_VERSION_WARNING" "d3d11shader.h" $warningPattern $Texts $Paths))
$spanList.Add((GetSpan "IID_UUID_ANNOTATION" "d3d11shader.h" $uuidPattern $Texts $Paths))
$spanList.Add((GetSpan "IID_DEFINE_GUID" "d3d11shader.h" $iidDefinePattern $Texts $Paths))
$spanList.Add((GetSpan "ID3D11SHADERREFLECTION_INTERFACE_BLOCK" "d3d11shader.h" '(?ms)DECLARE_INTERFACE_\(ID3D11ShaderReflection,\s*IUnknown\)\s*\{.*?\};' $Texts $Paths))
$spanList.Add((GetSpan "BASETYPS_CPP_INTERFACE_MACROS" "basetyps.h" '(?s)#if\s+defined\(__cplusplus\)\s*&&\s*!defined\(CINTERFACE\).*?#else' $Texts $Paths))
$spanList.Add((GetSpan "BASETYPS_C_INTERFACE_MACROS" "basetyps.h" '(?s)#if\s+defined\(__cplusplus\)\s*&&\s*!defined\(CINTERFACE\).*?#else(?<body>.*?)\r?\n#endif\s*\r?\n\s*#include\s*<guiddef\.h>' $Texts $Paths))
$spanList.Add((GetSpan "UINT32_TYPE" "minwindef.h" '(?m)^typedef unsigned int\s+UINT;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "BOOL32_TYPE" "minwindef.h" '(?m)^typedef int\s+BOOL;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "LPCSTR_TYPE" "minwindef.h" '(?m)^typedef const CHAR\s+\*LPCSTR;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "UINT64_TYPE" "basetsd.h" '(?m)^typedef unsigned __int64\s+UINT64,\s*\*PUINT64;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "D3D_FEATURE_LEVEL_ENUM" "d3dcommon.h" '(?ms)enum D3D_FEATURE_LEVEL\s*\{.*?\}\s*D3D_FEATURE_LEVEL;' $Texts $Paths))
$spanList.Add((GetSpan "D3D_PRIMITIVE_ENUM" "d3dcommon.h" '(?ms)enum D3D_PRIMITIVE\s*\{.*?\}\s*D3D_PRIMITIVE;' $Texts $Paths))
$spanList.Add((GetSpan "D3D11_SHADER_DESC" "d3d11shader.h" '(?ms)typedef struct _D3D11_SHADER_DESC\s*\{.*?\}\s*D3D11_SHADER_DESC;' $Texts $Paths))
$spanList.Add((GetSpan "D3D11_SHADER_INPUT_BIND_DESC" "d3d11shader.h" '(?ms)typedef struct _D3D11_SHADER_INPUT_BIND_DESC\s*\{.*?\}\s*D3D11_SHADER_INPUT_BIND_DESC;' $Texts $Paths))
$spanList.Add((GetSpan "D3D11_SIGNATURE_PARAMETER_DESC" "d3d11shader.h" '(?ms)typedef struct _D3D11_SIGNATURE_PARAMETER_DESC\s*\{.*?\}\s*D3D11_SIGNATURE_PARAMETER_DESC;' $Texts $Paths))
$spanList.Add((GetSpan "IUnknown_CXX_DECLARATION" "Unknwnbase.h" '(?ms)MIDL_INTERFACE\("00000000-0000-0000-C000-000000000046"\)\s*IUnknown\s*\{.*?\};' $Texts $Paths))
$spanList.Add((GetSpan "IUnknown_C_VTABLE" "Unknwnbase.h" '(?ms)typedef struct IUnknownVtbl\s*\{.*?\}\s*IUnknownVtbl;' $Texts $Paths))

$methodDocSpecs=@(
    @{id="ID3D11ShaderReflection-Interface";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nn-d3d11shader-id3d11shaderreflection";anchor="inherits from the IUnknown interface"},
    @{id="D3DReflect-Output";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dreflect";anchor="Gets a pointer to a reflection interface"},
    @{id="GetDesc";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getdesc";anchor="Get a shader description"},
    @{id="GetResourceBindingDesc";url="https://learn.microsoft.com/en-us/windows/desktop/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getresourcebindingdesc";anchor="Get a description of how a resource is bound"},
    @{id="GetThreadGroupSize";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getthreadgroupsize";anchor="Retrieves the sizes"},
    @{id="GetRequiresFlags";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getrequiresflags";anchor="Gets a group of flags"}
)
$handler=[Net.Http.HttpClientHandler]::new()
$handler.AutomaticDecompression=[Net.DecompressionMethods]::GZip -bor [Net.DecompressionMethods]::Deflate -bor [Net.DecompressionMethods]::Brotli
$client=[Net.Http.HttpClient]::new($handler);$client.Timeout=[TimeSpan]::FromSeconds(90)
$null=$client.DefaultRequestHeaders.UserAgent.ParseAdd("Sharnou-DG-0.2B.5-Evidence/1.0")
$Docs=[Collections.Generic.List[object]]::new()
try{
    foreach($doc in $methodDocSpecs){
        $fetched=[DateTime]::UtcNow
        $response=$client.GetAsync($doc.url).GetAwaiter().GetResult()
        $status=[int]$response.StatusCode
        $raw=$response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
        if($status -ne 200 -or $raw.Length -lt 500){throw "Official Microsoft documentation fetch failed: $($doc.id), HTTP=$status, bytes=$($raw.Length)"}
        $html=[Text.Encoding]::UTF8.GetString($raw);$plain=GetPlainHtml $html
        $excerpt=GetExcerpt $plain $doc.anchor
        if([string]::IsNullOrWhiteSpace($excerpt)){throw "Required Microsoft Learn excerpt anchor not found: $($doc.id)"}
        $relative="Docs/Microsoft-Learn/$($doc.id).html"
        [IO.File]::WriteAllBytes((Join-Path $Out ($relative.Replace("/",[IO.Path]::DirectorySeparatorChar))),$raw)
        $contentType=$null;if($null -ne $response.Content.Headers.ContentType){$contentType=$response.Content.Headers.ContentType.ToString()}
        $Docs.Add([pscustomobject]@{
            id=$doc.id;url=$doc.url;http_status=$status;fetched_utc=$fetched.ToString("o");content_type=$contentType
            evidence_copy=$relative;byte_length=$raw.Length;sha256=HashBytes $raw
            excerpt_anchor=$doc.anchor;excerpt_text=$excerpt;excerpt_sha256_utf8=HashBytes ([Text.Encoding]::UTF8.GetBytes($excerpt))
            source="Official Microsoft Learn"
        })
        Log "DOC $($doc.id) HTTP=$status bytes=$($raw.Length) sha256=$(HashBytes $raw)"
        $response.Dispose()
    }
}finally{$client.Dispose();$handler.Dispose()}

$iidObject=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-iid/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    interface="ID3D11ShaderReflection";iid_symbol="IID_ID3D11ShaderReflection"
    source_uuid_annotation=$uuidMatch.Groups["uuid"].Value
    source_iid_initializer=$iidDefine.Value.Trim()
    source_guid_values=@($iidValues)
    canonical_guid_text=$canonical
    native_guid_memory_bytes_hex=$nativeHex
    native_guid_memory_bytes=@($guidBytes|ForEach-Object {[int]$_})
    source_version_warning=$warning.Value
    accepted_b3_iid="8D536CA1-0CCA-4956-A837-786963755584"
    sdk_include_version=$SdkVersion
    sdk_version_boundary="The Microsoft SDK header explicitly warns this IID may change when the reflection API changes. This evidence qualifies only SDK include 10.0.26100.0."
}
$declaration=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-declaration/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    interface="ID3D11ShaderReflection";declaration_macro="DECLARE_INTERFACE_(ID3D11ShaderReflection, IUnknown)"
    base_interface="IUnknown";cpp_inheritance="public IUnknown"
    source_header="d3d11shader.h";source_span_id="ID3D11SHADERREFLECTION_INTERFACE_BLOCK"
    c_mode="DECLARE_INTERFACE_(iface,baseiface) expands through DECLARE_INTERFACE(iface) to a C struct containing a vtable pointer and a vtable struct."
    cpp_mode="DECLARE_INTERFACE_(i,b) expands to interface i : public b; STDMETHOD/STDMETHOD_ expand to virtual methods."
    c_method_count=$methodRecords.Count;cpp_declared_method_count=$methodRecords.Count
    inherited_override_names=@("QueryInterface","AddRef","Release")
    direct_method_count=($methodRecords.Count-3)
    complete_method_order=@($expectedNames)
    iid=$canonical
    selected_subset=@("GetDesc","GetResourceBindingDesc","GetThreadGroupSize","GetRequiresFlags")
    no_runtime_object_creation=$true;no_method_dispatch=$true;no_runtime_vtable_read=$true
}
$slots=[Collections.Generic.List[object]]::new()
foreach($m in $methodRecords){
    $slots.Add([pscustomobject]@{
        index=$m.index;method=$m.name;source_category=$m.category
        origin=$(if($m.index -lt 3){"IUnknown"}else{"ID3D11ShaderReflection"})
        function_pointer_width_bytes=8;calling_convention=$m.calling_convention
    })
}
$vtable=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-vtable/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    base_interface="IUnknown";base_slot_order=@("QueryInterface","AddRef","Release")
    base_slot_count=3;direct_method_count=19;complete_slot_count=$slots.Count
    pointer_width_bytes=8;amd64_vtable_pointer_array_bytes=($slots.Count*8)
    c_slots=@($slots);cpp_effective_slots=@($slots)
    derivation="The C++ macro branch inherits public IUnknown; the first three STDMETHOD declarations are overrides occupying the inherited IUnknown slots. The C branch expands the declaration body into 22 function-pointer entries; its first three entries reproduce the IUnknown slots. No duplicated or additional base slots are counted."
    this_register="RCX";explicit_parameter_register_sequence=@("RDX","R8","R9")
    maximum_explicit_parameter_count=3;max_total_call_arguments_including_this=4;stack_arguments_for_interface_methods=0
    calculation="22 source-declared effective slots × 8-byte AMD64 pointers = 176 bytes. This is source layout arithmetic, not runtime inspection."
    no_runtime_vtable_inspection=$true
}
$selected=@($methodRecords|Where-Object {$_.selected_for_initial_abi_subset})
$methods=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-methods/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    complete_method_count=$methodRecords.Count;methods=@($methodRecords)
    selected_subset=@($selected|ForEach-Object {$_.name})
    selected_method_rationale="Initial ABI-only subset comprises four documented methods with caller-provided descriptor/scalar outputs or scalar returns; pointer-returning child-reflection methods are declaration-qualified but excluded from the initial selected subset because this milestone does not establish their ownership/lifetime contract."
    excluded_from_selected_subset=@($methodRecords|Where-Object {!$_.selected_for_initial_abi_subset}|ForEach-Object {$_.name})
    no_invocation_authorized=$true
}
$semantics=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-semantics/1";status="DOCUMENTED_SELECTED_METHOD_SUMMARIES_ONLY"
    selected_methods=@(
        @{name="GetDesc";vtable_index=3;documentation_id="GetDesc";bounded_semantics="Microsoft documents this as retrieving a D3D11_SHADER_DESC through the caller-provided output pointer."},
        @{name="GetResourceBindingDesc";vtable_index=6;documentation_id="GetResourceBindingDesc";bounded_semantics="Microsoft documents that ResourceIndex selects a shader resource binding and pDesc receives the D3D11_SHADER_INPUT_BIND_DESC."},
        @{name="GetThreadGroupSize";vtable_index=20;documentation_id="GetThreadGroupSize";bounded_semantics="Microsoft documents X/Y/Z thread-dimension outputs and a UINT total thread count; the three output pointers are marked optional in the documentation."},
        @{name="GetRequiresFlags";vtable_index=21;documentation_id="GetRequiresFlags";bounded_semantics="Microsoft documents a UINT64 bitset describing shader requirement flags."}
    )
    acquisition_documentation_id="D3DReflect-Output"
    excluded_semantics=@(
        "No reflection object acquisition, method call, output contents, error behavior, internal implementation, threading behavior, or descriptor/data lifetime is claimed.",
        "Pointer-returning child reflection methods are captured as ABI declarations but excluded from the selected subset; their ownership/lifetime is not qualified here.",
        "D3DReflect is documented as the acquisition API but is not called by this milestone."
    )
    raw_method_docs=@($Docs|ForEach-Object {$_.id})
    no_runtime_reflection=$true
}
$provenance=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-source-provenance/1";status="MICROSOFT_SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    captured_utc=$Started.ToString("o");sdk_include_version=$SdkVersion
    runner_image=@{runner_os=$env:RUNNER_OS;runner_arch=$env:RUNNER_ARCH;image_os=$env:ImageOS;image_version=$env:ImageVersion;os_caption=$os.Caption;os_version=$os.Version;os_build=$os.BuildNumber;os_architecture=$os.OSArchitecture;github_sha=$env:GITHUB_SHA;github_ref=$env:GITHUB_REF;run_id=$env:GITHUB_RUN_ID;run_attempt=$env:GITHUB_RUN_ATTEMPT}
    selected_headers=@($Headers);source_spans=@($spanList);documentation_snapshots=@($Docs)
    immutable_predecessors=@(
        @{milestone="DG-0.2B.1";source_sha="41698202aa2de0f0e0b11cd73e8f8f09f4fb58e7";artifact_id="16073760561";artifact_bytes=639092;artifact_sha256="3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0";manifest_records=24;zip_entries=32},
        @{milestone="DG-0.2B.2";source_sha="f750696c13e9c7b67461d67dfcb93f1923985bec";artifact_id="16076343609";artifact_bytes=297747;artifact_sha256="668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2";manifest_records=22;zip_entries=23},
        @{milestone="DG-0.2B.3";source_sha="ace6f1f9b80977effce5c35ed939142aa622ff0a";artifact_id="16079838043";artifact_bytes=514122;artifact_sha256="404bfc80d71ac0b62dc3e92cc52e51a94b1764d8f1e121ebd22a7722ef6d2cfe";manifest_records=18;zip_entries=19},
        @{milestone="DG-0.2B.4";source_sha="0600c952bfc30c30486473ed4efb692b0f828991";artifact_id="16083880212";artifact_bytes=778683;artifact_sha256="9f96a807fc7df482ff4be73194d2661571ce289808f83d144f20c99391f1468a";manifest_records=37;zip_entries=38}
    )
    capture_limits=@("Exact installed Microsoft Windows SDK headers only; no SDK installation or third-party header mirror.","Official Microsoft Learn pages captured read-only with complete response bytes, status, timestamp, excerpts and digests.","No compiler, DLL load, COM activation, D3DReflect call, reflection method, QueryInterface, callback or runtime vtable read.")
}
$diff=[Text.StringBuilder]::new()
[void]$diff.AppendLine("# DG-0.2B.5 — ID3D11ShaderReflection declaration and vtable reconciliation")
[void]$diff.AppendLine()
[void]$diff.AppendLine("Status: source/documentation candidate; independent verification and downloaded artifact inspection pending.")
[void]$diff.AppendLine("Source SHA: $env:GITHUB_SHA. SDK: $SdkVersion. Runner: $($os.Caption) build $($os.BuildNumber), AMD64.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Identity")
[void]$diff.AppendLine("IID_ID3D11ShaderReflection = $canonical. Native field-order bytes: $nativeHex. The exact Microsoft header's SDK-version variability warning is preserved.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Interface and vtable")
[void]$diff.AppendLine("DECLARE_INTERFACE_(ID3D11ShaderReflection, IUnknown) derives from IUnknown in the C++ basetyps.h branch. The first three explicit STDMETHOD entries redeclare QueryInterface/AddRef/Release and occupy inherited slots 0–2; 19 additional methods occupy slots 3–21.")
[void]$diff.AppendLine("The C macro branch builds an interface object with lpVtbl and a function-pointer vtable from the same declaration body. Its method order is identical. Total: 22 slots × 8 bytes = 176-byte AMD64 vtable pointer array.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Complete method list")
foreach($m in $methodRecords){[void]$diff.AppendLine(("{0,2}: {1} — {2}" -f $m.index,$m.name,$m.return_type))}
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Initial documented ABI subset")
[void]$diff.AppendLine("Selected, source-indexed methods: GetDesc (3), GetResourceBindingDesc (6), GetThreadGroupSize (20), GetRequiresFlags (21). All other methods are captured and ABI-listed but not in the initial selected subset.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Excluded")
[void]$diff.AppendLine("No runtime acquisition/invocation, no returned child-interface ownership/lifetime claim, no output descriptor lifetime claim, no implementation/loader guarantee, no engine/runtime/import/executable changes.")
$unresolved=@"
# DG-0.2B.5 unresolved and excluded scope

No known unresolved IID, base-interface, method-order, C/C++ macro-correspondence, method-index or selected-method signature fact remains in the proposed source-backed ABI scope, subject to the independent verifier and external ZIP inspection.

Explicit exclusions:
- This is a declaration/vtable contract only. It does not qualify D3DReflect runtime behavior, reflection output contents, method failure conditions, concurrency or implementation behavior.
- The selected subset is GetDesc, GetResourceBindingDesc, GetThreadGroupSize and GetRequiresFlags. All other methods are captured in the full source inventory but are not selected for initial use in this milestone.
- Ownership/lifetime of pointer-returning child-reflection methods and the validity/lifetime of descriptor/data beyond caller-managed storage are not claimed.
- No reflection object was created and no method, QueryInterface, callback, D3DCompiler function or runtime vtable was accessed.

The source candidate cannot be accepted until the separate verifier passes and the downloaded package is re-inspected against GitHub's artifact digest, ZIP CRC and complete non-self-referential manifest.
"@
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-Declaration.json") $declaration
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-VTable.json") $vtable
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-Methods.json") $methods
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-IID.json") $iidObject
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-Semantics.json") $semantics
WriteJson (Join-Path $Out "DG-0.2B.5-SourceProvenance.json") $provenance
WriteText (Join-Path $Out "DG-0.2B.5-DeclarationDiff.md") $diff.ToString()
WriteText (Join-Path $Out "DG-0.2B.5-Unresolved.md") $unresolved
Log "Captured $($Headers.Count) Microsoft SDK headers, $($spanList.Count) exact source spans, $($Docs.Count) official Microsoft Learn pages."
Log "IID=$canonical; methods=$($methodRecords.Count); base overrides=3; direct methods=19; AMD64 vtable bytes=$($methodRecords.Count*8)."
Log "Selected ABI subset: $(@($selected|ForEach-Object {$_.name}) -join ', ')."
WriteText (Join-Path $Out "DG-0.2B.5-Run.log") (($Log -join $NL)+$NL)
if($methodRecords.Count -ne 22 -or $spanList.Count -lt 17 -or $Docs.Count -ne $methodDocSpecs.Count){throw "B.5 source capture counts unexpected."}
) -and
    [regex]::IsMatch($cppMacros,'(?m)^#define\s+STDMETHOD\(method\)\s+virtual\s+COM_DECLSPEC_NOTHROW\s+HRESULT\s+STDMETHODCALLTYPE\s+method\s*

$spanList=[Collections.Generic.List[object]]::new()
$spanList.Add((GetSpan "IID_VERSION_WARNING" "d3d11shader.h" $warningPattern $Texts $Paths))
$spanList.Add((GetSpan "IID_UUID_ANNOTATION" "d3d11shader.h" $uuidPattern $Texts $Paths))
$spanList.Add((GetSpan "IID_DEFINE_GUID" "d3d11shader.h" $iidDefinePattern $Texts $Paths))
$spanList.Add((GetSpan "ID3D11SHADERREFLECTION_INTERFACE_BLOCK" "d3d11shader.h" '(?ms)DECLARE_INTERFACE_\(ID3D11ShaderReflection,\s*IUnknown\)\s*\{.*?\};' $Texts $Paths))
$spanList.Add((GetSpan "BASETYPS_CPP_INTERFACE_MACROS" "basetyps.h" '(?s)#if\s+defined\(__cplusplus\)\s*&&\s*!defined\(CINTERFACE\).*?#else' $Texts $Paths))
$spanList.Add((GetSpan "BASETYPS_C_INTERFACE_MACROS" "basetyps.h" '(?s)#else(?<body>.*?)#endif' $Texts $Paths))
$spanList.Add((GetSpan "UINT32_TYPE" "minwindef.h" '(?m)^typedef unsigned int\s+UINT;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "BOOL32_TYPE" "minwindef.h" '(?m)^typedef int\s+BOOL;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "LPCSTR_TYPE" "minwindef.h" '(?m)^typedef const CHAR\s+\*LPCSTR;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "UINT64_TYPE" "basetsd.h" '(?m)^typedef unsigned __int64\s+UINT64,\s*\*PUINT64;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "D3D_FEATURE_LEVEL_ENUM" "d3dcommon.h" '(?ms)enum D3D_FEATURE_LEVEL\s*\{.*?\}\s*D3D_FEATURE_LEVEL;' $Texts $Paths))
$spanList.Add((GetSpan "D3D_PRIMITIVE_ENUM" "d3dcommon.h" '(?ms)enum D3D_PRIMITIVE\s*\{.*?\}\s*D3D_PRIMITIVE;' $Texts $Paths))
$spanList.Add((GetSpan "D3D11_SHADER_DESC" "d3d11shader.h" '(?ms)typedef struct _D3D11_SHADER_DESC\s*\{.*?\}\s*D3D11_SHADER_DESC;' $Texts $Paths))
$spanList.Add((GetSpan "D3D11_SHADER_INPUT_BIND_DESC" "d3d11shader.h" '(?ms)typedef struct _D3D11_SHADER_INPUT_BIND_DESC\s*\{.*?\}\s*D3D11_SHADER_INPUT_BIND_DESC;' $Texts $Paths))
$spanList.Add((GetSpan "D3D11_SIGNATURE_PARAMETER_DESC" "d3d11shader.h" '(?ms)typedef struct _D3D11_SIGNATURE_PARAMETER_DESC\s*\{.*?\}\s*D3D11_SIGNATURE_PARAMETER_DESC;' $Texts $Paths))
$spanList.Add((GetSpan "IUnknown_CXX_DECLARATION" "Unknwnbase.h" '(?ms)MIDL_INTERFACE\("00000000-0000-0000-C000-000000000046"\)\s*IUnknown\s*\{.*?\};' $Texts $Paths))
$spanList.Add((GetSpan "IUnknown_C_VTABLE" "Unknwnbase.h" '(?ms)typedef struct IUnknownVtbl\s*\{.*?\}\s*IUnknownVtbl;' $Texts $Paths))

$methodDocSpecs=@(
    @{id="ID3D11ShaderReflection-Interface";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nn-d3d11shader-id3d11shaderreflection";anchor="inherits from the IUnknown interface"},
    @{id="D3DReflect-Output";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dreflect";anchor="Gets a pointer to a reflection interface"},
    @{id="GetDesc";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getdesc";anchor="Get a shader description"},
    @{id="GetResourceBindingDesc";url="https://learn.microsoft.com/en-us/windows/desktop/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getresourcebindingdesc";anchor="Get a description of how a resource is bound"},
    @{id="GetThreadGroupSize";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getthreadgroupsize";anchor="Retrieves the sizes"},
    @{id="GetRequiresFlags";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getrequiresflags";anchor="Gets a group of flags"}
)
$handler=[Net.Http.HttpClientHandler]::new()
$handler.AutomaticDecompression=[Net.DecompressionMethods]::GZip -bor [Net.DecompressionMethods]::Deflate -bor [Net.DecompressionMethods]::Brotli
$client=[Net.Http.HttpClient]::new($handler);$client.Timeout=[TimeSpan]::FromSeconds(90)
$null=$client.DefaultRequestHeaders.UserAgent.ParseAdd("Sharnou-DG-0.2B.5-Evidence/1.0")
$Docs=[Collections.Generic.List[object]]::new()
try{
    foreach($doc in $methodDocSpecs){
        $fetched=[DateTime]::UtcNow
        $response=$client.GetAsync($doc.url).GetAwaiter().GetResult()
        $status=[int]$response.StatusCode
        $raw=$response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
        if($status -ne 200 -or $raw.Length -lt 500){throw "Official Microsoft documentation fetch failed: $($doc.id), HTTP=$status, bytes=$($raw.Length)"}
        $html=[Text.Encoding]::UTF8.GetString($raw);$plain=GetPlainHtml $html
        $excerpt=GetExcerpt $plain $doc.anchor
        if([string]::IsNullOrWhiteSpace($excerpt)){throw "Required Microsoft Learn excerpt anchor not found: $($doc.id)"}
        $relative="Docs/Microsoft-Learn/$($doc.id).html"
        [IO.File]::WriteAllBytes((Join-Path $Out ($relative.Replace("/",[IO.Path]::DirectorySeparatorChar))),$raw)
        $contentType=$null;if($null -ne $response.Content.Headers.ContentType){$contentType=$response.Content.Headers.ContentType.ToString()}
        $Docs.Add([pscustomobject]@{
            id=$doc.id;url=$doc.url;http_status=$status;fetched_utc=$fetched.ToString("o");content_type=$contentType
            evidence_copy=$relative;byte_length=$raw.Length;sha256=HashBytes $raw
            excerpt_anchor=$doc.anchor;excerpt_text=$excerpt;excerpt_sha256_utf8=HashBytes ([Text.Encoding]::UTF8.GetBytes($excerpt))
            source="Official Microsoft Learn"
        })
        Log "DOC $($doc.id) HTTP=$status bytes=$($raw.Length) sha256=$(HashBytes $raw)"
        $response.Dispose()
    }
}finally{$client.Dispose();$handler.Dispose()}

$iidObject=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-iid/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    interface="ID3D11ShaderReflection";iid_symbol="IID_ID3D11ShaderReflection"
    source_uuid_annotation=$uuidMatch.Groups["uuid"].Value
    source_iid_initializer=$iidDefine.Value.Trim()
    source_guid_values=@($iidValues)
    canonical_guid_text=$canonical
    native_guid_memory_bytes_hex=$nativeHex
    native_guid_memory_bytes=@($guidBytes|ForEach-Object {[int]$_})
    source_version_warning=$warning.Value
    accepted_b3_iid="8D536CA1-0CCA-4956-A837-786963755584"
    sdk_include_version=$SdkVersion
    sdk_version_boundary="The Microsoft SDK header explicitly warns this IID may change when the reflection API changes. This evidence qualifies only SDK include 10.0.26100.0."
}
$declaration=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-declaration/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    interface="ID3D11ShaderReflection";declaration_macro="DECLARE_INTERFACE_(ID3D11ShaderReflection, IUnknown)"
    base_interface="IUnknown";cpp_inheritance="public IUnknown"
    source_header="d3d11shader.h";source_span_id="ID3D11SHADERREFLECTION_INTERFACE_BLOCK"
    c_mode="DECLARE_INTERFACE_(iface,baseiface) expands through DECLARE_INTERFACE(iface) to a C struct containing a vtable pointer and a vtable struct."
    cpp_mode="DECLARE_INTERFACE_(i,b) expands to interface i : public b; STDMETHOD/STDMETHOD_ expand to virtual methods."
    c_method_count=$methodRecords.Count;cpp_declared_method_count=$methodRecords.Count
    inherited_override_names=@("QueryInterface","AddRef","Release")
    direct_method_count=($methodRecords.Count-3)
    complete_method_order=@($expectedNames)
    iid=$canonical
    selected_subset=@("GetDesc","GetResourceBindingDesc","GetThreadGroupSize","GetRequiresFlags")
    no_runtime_object_creation=$true;no_method_dispatch=$true;no_runtime_vtable_read=$true
}
$slots=[Collections.Generic.List[object]]::new()
foreach($m in $methodRecords){
    $slots.Add([pscustomobject]@{
        index=$m.index;method=$m.name;source_category=$m.category
        origin=$(if($m.index -lt 3){"IUnknown"}else{"ID3D11ShaderReflection"})
        function_pointer_width_bytes=8;calling_convention=$m.calling_convention
    })
}
$vtable=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-vtable/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    base_interface="IUnknown";base_slot_order=@("QueryInterface","AddRef","Release")
    base_slot_count=3;direct_method_count=19;complete_slot_count=$slots.Count
    pointer_width_bytes=8;amd64_vtable_pointer_array_bytes=($slots.Count*8)
    c_slots=@($slots);cpp_effective_slots=@($slots)
    derivation="The C++ macro branch inherits public IUnknown; the first three STDMETHOD declarations are overrides occupying the inherited IUnknown slots. The C branch expands the declaration body into 22 function-pointer entries; its first three entries reproduce the IUnknown slots. No duplicated or additional base slots are counted."
    this_register="RCX";explicit_parameter_register_sequence=@("RDX","R8","R9")
    maximum_explicit_parameter_count=3;max_total_call_arguments_including_this=4;stack_arguments_for_interface_methods=0
    calculation="22 source-declared effective slots × 8-byte AMD64 pointers = 176 bytes. This is source layout arithmetic, not runtime inspection."
    no_runtime_vtable_inspection=$true
}
$selected=@($methodRecords|Where-Object {$_.selected_for_initial_abi_subset})
$methods=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-methods/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    complete_method_count=$methodRecords.Count;methods=@($methodRecords)
    selected_subset=@($selected|ForEach-Object {$_.name})
    selected_method_rationale="Initial ABI-only subset comprises four documented methods with caller-provided descriptor/scalar outputs or scalar returns; pointer-returning child-reflection methods are declaration-qualified but excluded from the initial selected subset because this milestone does not establish their ownership/lifetime contract."
    excluded_from_selected_subset=@($methodRecords|Where-Object {!$_.selected_for_initial_abi_subset}|ForEach-Object {$_.name})
    no_invocation_authorized=$true
}
$semantics=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-semantics/1";status="DOCUMENTED_SELECTED_METHOD_SUMMARIES_ONLY"
    selected_methods=@(
        @{name="GetDesc";vtable_index=3;documentation_id="GetDesc";bounded_semantics="Microsoft documents this as retrieving a D3D11_SHADER_DESC through the caller-provided output pointer."},
        @{name="GetResourceBindingDesc";vtable_index=6;documentation_id="GetResourceBindingDesc";bounded_semantics="Microsoft documents that ResourceIndex selects a shader resource binding and pDesc receives the D3D11_SHADER_INPUT_BIND_DESC."},
        @{name="GetThreadGroupSize";vtable_index=20;documentation_id="GetThreadGroupSize";bounded_semantics="Microsoft documents X/Y/Z thread-dimension outputs and a UINT total thread count; the three output pointers are marked optional in the documentation."},
        @{name="GetRequiresFlags";vtable_index=21;documentation_id="GetRequiresFlags";bounded_semantics="Microsoft documents a UINT64 bitset describing shader requirement flags."}
    )
    acquisition_documentation_id="D3DReflect-Output"
    excluded_semantics=@(
        "No reflection object acquisition, method call, output contents, error behavior, internal implementation, threading behavior, or descriptor/data lifetime is claimed.",
        "Pointer-returning child reflection methods are captured as ABI declarations but excluded from the selected subset; their ownership/lifetime is not qualified here.",
        "D3DReflect is documented as the acquisition API but is not called by this milestone."
    )
    raw_method_docs=@($Docs|ForEach-Object {$_.id})
    no_runtime_reflection=$true
}
$provenance=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-source-provenance/1";status="MICROSOFT_SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    captured_utc=$Started.ToString("o");sdk_include_version=$SdkVersion
    runner_image=@{runner_os=$env:RUNNER_OS;runner_arch=$env:RUNNER_ARCH;image_os=$env:ImageOS;image_version=$env:ImageVersion;os_caption=$os.Caption;os_version=$os.Version;os_build=$os.BuildNumber;os_architecture=$os.OSArchitecture;github_sha=$env:GITHUB_SHA;github_ref=$env:GITHUB_REF;run_id=$env:GITHUB_RUN_ID;run_attempt=$env:GITHUB_RUN_ATTEMPT}
    selected_headers=@($Headers);source_spans=@($spanList);documentation_snapshots=@($Docs)
    immutable_predecessors=@(
        @{milestone="DG-0.2B.1";source_sha="41698202aa2de0f0e0b11cd73e8f8f09f4fb58e7";artifact_id="16073760561";artifact_bytes=639092;artifact_sha256="3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0";manifest_records=24;zip_entries=32},
        @{milestone="DG-0.2B.2";source_sha="f750696c13e9c7b67461d67dfcb93f1923985bec";artifact_id="16076343609";artifact_bytes=297747;artifact_sha256="668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2";manifest_records=22;zip_entries=23},
        @{milestone="DG-0.2B.3";source_sha="ace6f1f9b80977effce5c35ed939142aa622ff0a";artifact_id="16079838043";artifact_bytes=514122;artifact_sha256="404bfc80d71ac0b62dc3e92cc52e51a94b1764d8f1e121ebd22a7722ef6d2cfe";manifest_records=18;zip_entries=19},
        @{milestone="DG-0.2B.4";source_sha="0600c952bfc30c30486473ed4efb692b0f828991";artifact_id="16083880212";artifact_bytes=778683;artifact_sha256="9f96a807fc7df482ff4be73194d2661571ce289808f83d144f20c99391f1468a";manifest_records=37;zip_entries=38}
    )
    capture_limits=@("Exact installed Microsoft Windows SDK headers only; no SDK installation or third-party header mirror.","Official Microsoft Learn pages captured read-only with complete response bytes, status, timestamp, excerpts and digests.","No compiler, DLL load, COM activation, D3DReflect call, reflection method, QueryInterface, callback or runtime vtable read.")
}
$diff=[Text.StringBuilder]::new()
[void]$diff.AppendLine("# DG-0.2B.5 — ID3D11ShaderReflection declaration and vtable reconciliation")
[void]$diff.AppendLine()
[void]$diff.AppendLine("Status: source/documentation candidate; independent verification and downloaded artifact inspection pending.")
[void]$diff.AppendLine("Source SHA: $env:GITHUB_SHA. SDK: $SdkVersion. Runner: $($os.Caption) build $($os.BuildNumber), AMD64.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Identity")
[void]$diff.AppendLine("IID_ID3D11ShaderReflection = $canonical. Native field-order bytes: $nativeHex. The exact Microsoft header's SDK-version variability warning is preserved.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Interface and vtable")
[void]$diff.AppendLine("DECLARE_INTERFACE_(ID3D11ShaderReflection, IUnknown) derives from IUnknown in the C++ basetyps.h branch. The first three explicit STDMETHOD entries redeclare QueryInterface/AddRef/Release and occupy inherited slots 0–2; 19 additional methods occupy slots 3–21.")
[void]$diff.AppendLine("The C macro branch builds an interface object with lpVtbl and a function-pointer vtable from the same declaration body. Its method order is identical. Total: 22 slots × 8 bytes = 176-byte AMD64 vtable pointer array.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Complete method list")
foreach($m in $methodRecords){[void]$diff.AppendLine(("{0,2}: {1} — {2}" -f $m.index,$m.name,$m.return_type))}
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Initial documented ABI subset")
[void]$diff.AppendLine("Selected, source-indexed methods: GetDesc (3), GetResourceBindingDesc (6), GetThreadGroupSize (20), GetRequiresFlags (21). All other methods are captured and ABI-listed but not in the initial selected subset.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Excluded")
[void]$diff.AppendLine("No runtime acquisition/invocation, no returned child-interface ownership/lifetime claim, no output descriptor lifetime claim, no implementation/loader guarantee, no engine/runtime/import/executable changes.")
$unresolved=@"
# DG-0.2B.5 unresolved and excluded scope

No known unresolved IID, base-interface, method-order, C/C++ macro-correspondence, method-index or selected-method signature fact remains in the proposed source-backed ABI scope, subject to the independent verifier and external ZIP inspection.

Explicit exclusions:
- This is a declaration/vtable contract only. It does not qualify D3DReflect runtime behavior, reflection output contents, method failure conditions, concurrency or implementation behavior.
- The selected subset is GetDesc, GetResourceBindingDesc, GetThreadGroupSize and GetRequiresFlags. All other methods are captured in the full source inventory but are not selected for initial use in this milestone.
- Ownership/lifetime of pointer-returning child-reflection methods and the validity/lifetime of descriptor/data beyond caller-managed storage are not claimed.
- No reflection object was created and no method, QueryInterface, callback, D3DCompiler function or runtime vtable was accessed.

The source candidate cannot be accepted until the separate verifier passes and the downloaded package is re-inspected against GitHub's artifact digest, ZIP CRC and complete non-self-referential manifest.
"@
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-Declaration.json") $declaration
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-VTable.json") $vtable
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-Methods.json") $methods
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-IID.json") $iidObject
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-Semantics.json") $semantics
WriteJson (Join-Path $Out "DG-0.2B.5-SourceProvenance.json") $provenance
WriteText (Join-Path $Out "DG-0.2B.5-DeclarationDiff.md") $diff.ToString()
WriteText (Join-Path $Out "DG-0.2B.5-Unresolved.md") $unresolved
Log "Captured $($Headers.Count) Microsoft SDK headers, $($spanList.Count) exact source spans, $($Docs.Count) official Microsoft Learn pages."
Log "IID=$canonical; methods=$($methodRecords.Count); base overrides=3; direct methods=19; AMD64 vtable bytes=$($methodRecords.Count*8)."
Log "Selected ABI subset: $(@($selected|ForEach-Object {$_.name}) -join ', ')."
WriteText (Join-Path $Out "DG-0.2B.5-Run.log") (($Log -join $NL)+$NL)
if($methodRecords.Count -ne 22 -or $spanList.Count -lt 17 -or $Docs.Count -ne $methodDocSpecs.Count){throw "B.5 source capture counts unexpected."}
) -and
    [regex]::IsMatch($cppMacros,'(?m)^#define\s+STDMETHOD_\(type,method\)\s+virtual\s+COM_DECLSPEC_NOTHROW\s+type\s+STDMETHODCALLTYPE\s+method\s*

$spanList=[Collections.Generic.List[object]]::new()
$spanList.Add((GetSpan "IID_VERSION_WARNING" "d3d11shader.h" $warningPattern $Texts $Paths))
$spanList.Add((GetSpan "IID_UUID_ANNOTATION" "d3d11shader.h" $uuidPattern $Texts $Paths))
$spanList.Add((GetSpan "IID_DEFINE_GUID" "d3d11shader.h" $iidDefinePattern $Texts $Paths))
$spanList.Add((GetSpan "ID3D11SHADERREFLECTION_INTERFACE_BLOCK" "d3d11shader.h" '(?ms)DECLARE_INTERFACE_\(ID3D11ShaderReflection,\s*IUnknown\)\s*\{.*?\};' $Texts $Paths))
$spanList.Add((GetSpan "BASETYPS_CPP_INTERFACE_MACROS" "basetyps.h" '(?s)#if\s+defined\(__cplusplus\)\s*&&\s*!defined\(CINTERFACE\).*?#else' $Texts $Paths))
$spanList.Add((GetSpan "BASETYPS_C_INTERFACE_MACROS" "basetyps.h" '(?s)#else(?<body>.*?)#endif' $Texts $Paths))
$spanList.Add((GetSpan "UINT32_TYPE" "minwindef.h" '(?m)^typedef unsigned int\s+UINT;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "BOOL32_TYPE" "minwindef.h" '(?m)^typedef int\s+BOOL;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "LPCSTR_TYPE" "minwindef.h" '(?m)^typedef const CHAR\s+\*LPCSTR;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "UINT64_TYPE" "basetsd.h" '(?m)^typedef unsigned __int64\s+UINT64,\s*\*PUINT64;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "D3D_FEATURE_LEVEL_ENUM" "d3dcommon.h" '(?ms)enum D3D_FEATURE_LEVEL\s*\{.*?\}\s*D3D_FEATURE_LEVEL;' $Texts $Paths))
$spanList.Add((GetSpan "D3D_PRIMITIVE_ENUM" "d3dcommon.h" '(?ms)enum D3D_PRIMITIVE\s*\{.*?\}\s*D3D_PRIMITIVE;' $Texts $Paths))
$spanList.Add((GetSpan "D3D11_SHADER_DESC" "d3d11shader.h" '(?ms)typedef struct _D3D11_SHADER_DESC\s*\{.*?\}\s*D3D11_SHADER_DESC;' $Texts $Paths))
$spanList.Add((GetSpan "D3D11_SHADER_INPUT_BIND_DESC" "d3d11shader.h" '(?ms)typedef struct _D3D11_SHADER_INPUT_BIND_DESC\s*\{.*?\}\s*D3D11_SHADER_INPUT_BIND_DESC;' $Texts $Paths))
$spanList.Add((GetSpan "D3D11_SIGNATURE_PARAMETER_DESC" "d3d11shader.h" '(?ms)typedef struct _D3D11_SIGNATURE_PARAMETER_DESC\s*\{.*?\}\s*D3D11_SIGNATURE_PARAMETER_DESC;' $Texts $Paths))
$spanList.Add((GetSpan "IUnknown_CXX_DECLARATION" "Unknwnbase.h" '(?ms)MIDL_INTERFACE\("00000000-0000-0000-C000-000000000046"\)\s*IUnknown\s*\{.*?\};' $Texts $Paths))
$spanList.Add((GetSpan "IUnknown_C_VTABLE" "Unknwnbase.h" '(?ms)typedef struct IUnknownVtbl\s*\{.*?\}\s*IUnknownVtbl;' $Texts $Paths))

$methodDocSpecs=@(
    @{id="ID3D11ShaderReflection-Interface";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nn-d3d11shader-id3d11shaderreflection";anchor="inherits from the IUnknown interface"},
    @{id="D3DReflect-Output";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dreflect";anchor="Gets a pointer to a reflection interface"},
    @{id="GetDesc";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getdesc";anchor="Get a shader description"},
    @{id="GetResourceBindingDesc";url="https://learn.microsoft.com/en-us/windows/desktop/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getresourcebindingdesc";anchor="Get a description of how a resource is bound"},
    @{id="GetThreadGroupSize";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getthreadgroupsize";anchor="Retrieves the sizes"},
    @{id="GetRequiresFlags";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getrequiresflags";anchor="Gets a group of flags"}
)
$handler=[Net.Http.HttpClientHandler]::new()
$handler.AutomaticDecompression=[Net.DecompressionMethods]::GZip -bor [Net.DecompressionMethods]::Deflate -bor [Net.DecompressionMethods]::Brotli
$client=[Net.Http.HttpClient]::new($handler);$client.Timeout=[TimeSpan]::FromSeconds(90)
$null=$client.DefaultRequestHeaders.UserAgent.ParseAdd("Sharnou-DG-0.2B.5-Evidence/1.0")
$Docs=[Collections.Generic.List[object]]::new()
try{
    foreach($doc in $methodDocSpecs){
        $fetched=[DateTime]::UtcNow
        $response=$client.GetAsync($doc.url).GetAwaiter().GetResult()
        $status=[int]$response.StatusCode
        $raw=$response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
        if($status -ne 200 -or $raw.Length -lt 500){throw "Official Microsoft documentation fetch failed: $($doc.id), HTTP=$status, bytes=$($raw.Length)"}
        $html=[Text.Encoding]::UTF8.GetString($raw);$plain=GetPlainHtml $html
        $excerpt=GetExcerpt $plain $doc.anchor
        if([string]::IsNullOrWhiteSpace($excerpt)){throw "Required Microsoft Learn excerpt anchor not found: $($doc.id)"}
        $relative="Docs/Microsoft-Learn/$($doc.id).html"
        [IO.File]::WriteAllBytes((Join-Path $Out ($relative.Replace("/",[IO.Path]::DirectorySeparatorChar))),$raw)
        $contentType=$null;if($null -ne $response.Content.Headers.ContentType){$contentType=$response.Content.Headers.ContentType.ToString()}
        $Docs.Add([pscustomobject]@{
            id=$doc.id;url=$doc.url;http_status=$status;fetched_utc=$fetched.ToString("o");content_type=$contentType
            evidence_copy=$relative;byte_length=$raw.Length;sha256=HashBytes $raw
            excerpt_anchor=$doc.anchor;excerpt_text=$excerpt;excerpt_sha256_utf8=HashBytes ([Text.Encoding]::UTF8.GetBytes($excerpt))
            source="Official Microsoft Learn"
        })
        Log "DOC $($doc.id) HTTP=$status bytes=$($raw.Length) sha256=$(HashBytes $raw)"
        $response.Dispose()
    }
}finally{$client.Dispose();$handler.Dispose()}

$iidObject=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-iid/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    interface="ID3D11ShaderReflection";iid_symbol="IID_ID3D11ShaderReflection"
    source_uuid_annotation=$uuidMatch.Groups["uuid"].Value
    source_iid_initializer=$iidDefine.Value.Trim()
    source_guid_values=@($iidValues)
    canonical_guid_text=$canonical
    native_guid_memory_bytes_hex=$nativeHex
    native_guid_memory_bytes=@($guidBytes|ForEach-Object {[int]$_})
    source_version_warning=$warning.Value
    accepted_b3_iid="8D536CA1-0CCA-4956-A837-786963755584"
    sdk_include_version=$SdkVersion
    sdk_version_boundary="The Microsoft SDK header explicitly warns this IID may change when the reflection API changes. This evidence qualifies only SDK include 10.0.26100.0."
}
$declaration=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-declaration/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    interface="ID3D11ShaderReflection";declaration_macro="DECLARE_INTERFACE_(ID3D11ShaderReflection, IUnknown)"
    base_interface="IUnknown";cpp_inheritance="public IUnknown"
    source_header="d3d11shader.h";source_span_id="ID3D11SHADERREFLECTION_INTERFACE_BLOCK"
    c_mode="DECLARE_INTERFACE_(iface,baseiface) expands through DECLARE_INTERFACE(iface) to a C struct containing a vtable pointer and a vtable struct."
    cpp_mode="DECLARE_INTERFACE_(i,b) expands to interface i : public b; STDMETHOD/STDMETHOD_ expand to virtual methods."
    c_method_count=$methodRecords.Count;cpp_declared_method_count=$methodRecords.Count
    inherited_override_names=@("QueryInterface","AddRef","Release")
    direct_method_count=($methodRecords.Count-3)
    complete_method_order=@($expectedNames)
    iid=$canonical
    selected_subset=@("GetDesc","GetResourceBindingDesc","GetThreadGroupSize","GetRequiresFlags")
    no_runtime_object_creation=$true;no_method_dispatch=$true;no_runtime_vtable_read=$true
}
$slots=[Collections.Generic.List[object]]::new()
foreach($m in $methodRecords){
    $slots.Add([pscustomobject]@{
        index=$m.index;method=$m.name;source_category=$m.category
        origin=$(if($m.index -lt 3){"IUnknown"}else{"ID3D11ShaderReflection"})
        function_pointer_width_bytes=8;calling_convention=$m.calling_convention
    })
}
$vtable=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-vtable/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    base_interface="IUnknown";base_slot_order=@("QueryInterface","AddRef","Release")
    base_slot_count=3;direct_method_count=19;complete_slot_count=$slots.Count
    pointer_width_bytes=8;amd64_vtable_pointer_array_bytes=($slots.Count*8)
    c_slots=@($slots);cpp_effective_slots=@($slots)
    derivation="The C++ macro branch inherits public IUnknown; the first three STDMETHOD declarations are overrides occupying the inherited IUnknown slots. The C branch expands the declaration body into 22 function-pointer entries; its first three entries reproduce the IUnknown slots. No duplicated or additional base slots are counted."
    this_register="RCX";explicit_parameter_register_sequence=@("RDX","R8","R9")
    maximum_explicit_parameter_count=3;max_total_call_arguments_including_this=4;stack_arguments_for_interface_methods=0
    calculation="22 source-declared effective slots × 8-byte AMD64 pointers = 176 bytes. This is source layout arithmetic, not runtime inspection."
    no_runtime_vtable_inspection=$true
}
$selected=@($methodRecords|Where-Object {$_.selected_for_initial_abi_subset})
$methods=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-methods/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    complete_method_count=$methodRecords.Count;methods=@($methodRecords)
    selected_subset=@($selected|ForEach-Object {$_.name})
    selected_method_rationale="Initial ABI-only subset comprises four documented methods with caller-provided descriptor/scalar outputs or scalar returns; pointer-returning child-reflection methods are declaration-qualified but excluded from the initial selected subset because this milestone does not establish their ownership/lifetime contract."
    excluded_from_selected_subset=@($methodRecords|Where-Object {!$_.selected_for_initial_abi_subset}|ForEach-Object {$_.name})
    no_invocation_authorized=$true
}
$semantics=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-semantics/1";status="DOCUMENTED_SELECTED_METHOD_SUMMARIES_ONLY"
    selected_methods=@(
        @{name="GetDesc";vtable_index=3;documentation_id="GetDesc";bounded_semantics="Microsoft documents this as retrieving a D3D11_SHADER_DESC through the caller-provided output pointer."},
        @{name="GetResourceBindingDesc";vtable_index=6;documentation_id="GetResourceBindingDesc";bounded_semantics="Microsoft documents that ResourceIndex selects a shader resource binding and pDesc receives the D3D11_SHADER_INPUT_BIND_DESC."},
        @{name="GetThreadGroupSize";vtable_index=20;documentation_id="GetThreadGroupSize";bounded_semantics="Microsoft documents X/Y/Z thread-dimension outputs and a UINT total thread count; the three output pointers are marked optional in the documentation."},
        @{name="GetRequiresFlags";vtable_index=21;documentation_id="GetRequiresFlags";bounded_semantics="Microsoft documents a UINT64 bitset describing shader requirement flags."}
    )
    acquisition_documentation_id="D3DReflect-Output"
    excluded_semantics=@(
        "No reflection object acquisition, method call, output contents, error behavior, internal implementation, threading behavior, or descriptor/data lifetime is claimed.",
        "Pointer-returning child reflection methods are captured as ABI declarations but excluded from the selected subset; their ownership/lifetime is not qualified here.",
        "D3DReflect is documented as the acquisition API but is not called by this milestone."
    )
    raw_method_docs=@($Docs|ForEach-Object {$_.id})
    no_runtime_reflection=$true
}
$provenance=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-source-provenance/1";status="MICROSOFT_SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    captured_utc=$Started.ToString("o");sdk_include_version=$SdkVersion
    runner_image=@{runner_os=$env:RUNNER_OS;runner_arch=$env:RUNNER_ARCH;image_os=$env:ImageOS;image_version=$env:ImageVersion;os_caption=$os.Caption;os_version=$os.Version;os_build=$os.BuildNumber;os_architecture=$os.OSArchitecture;github_sha=$env:GITHUB_SHA;github_ref=$env:GITHUB_REF;run_id=$env:GITHUB_RUN_ID;run_attempt=$env:GITHUB_RUN_ATTEMPT}
    selected_headers=@($Headers);source_spans=@($spanList);documentation_snapshots=@($Docs)
    immutable_predecessors=@(
        @{milestone="DG-0.2B.1";source_sha="41698202aa2de0f0e0b11cd73e8f8f09f4fb58e7";artifact_id="16073760561";artifact_bytes=639092;artifact_sha256="3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0";manifest_records=24;zip_entries=32},
        @{milestone="DG-0.2B.2";source_sha="f750696c13e9c7b67461d67dfcb93f1923985bec";artifact_id="16076343609";artifact_bytes=297747;artifact_sha256="668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2";manifest_records=22;zip_entries=23},
        @{milestone="DG-0.2B.3";source_sha="ace6f1f9b80977effce5c35ed939142aa622ff0a";artifact_id="16079838043";artifact_bytes=514122;artifact_sha256="404bfc80d71ac0b62dc3e92cc52e51a94b1764d8f1e121ebd22a7722ef6d2cfe";manifest_records=18;zip_entries=19},
        @{milestone="DG-0.2B.4";source_sha="0600c952bfc30c30486473ed4efb692b0f828991";artifact_id="16083880212";artifact_bytes=778683;artifact_sha256="9f96a807fc7df482ff4be73194d2661571ce289808f83d144f20c99391f1468a";manifest_records=37;zip_entries=38}
    )
    capture_limits=@("Exact installed Microsoft Windows SDK headers only; no SDK installation or third-party header mirror.","Official Microsoft Learn pages captured read-only with complete response bytes, status, timestamp, excerpts and digests.","No compiler, DLL load, COM activation, D3DReflect call, reflection method, QueryInterface, callback or runtime vtable read.")
}
$diff=[Text.StringBuilder]::new()
[void]$diff.AppendLine("# DG-0.2B.5 — ID3D11ShaderReflection declaration and vtable reconciliation")
[void]$diff.AppendLine()
[void]$diff.AppendLine("Status: source/documentation candidate; independent verification and downloaded artifact inspection pending.")
[void]$diff.AppendLine("Source SHA: $env:GITHUB_SHA. SDK: $SdkVersion. Runner: $($os.Caption) build $($os.BuildNumber), AMD64.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Identity")
[void]$diff.AppendLine("IID_ID3D11ShaderReflection = $canonical. Native field-order bytes: $nativeHex. The exact Microsoft header's SDK-version variability warning is preserved.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Interface and vtable")
[void]$diff.AppendLine("DECLARE_INTERFACE_(ID3D11ShaderReflection, IUnknown) derives from IUnknown in the C++ basetyps.h branch. The first three explicit STDMETHOD entries redeclare QueryInterface/AddRef/Release and occupy inherited slots 0–2; 19 additional methods occupy slots 3–21.")
[void]$diff.AppendLine("The C macro branch builds an interface object with lpVtbl and a function-pointer vtable from the same declaration body. Its method order is identical. Total: 22 slots × 8 bytes = 176-byte AMD64 vtable pointer array.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Complete method list")
foreach($m in $methodRecords){[void]$diff.AppendLine(("{0,2}: {1} — {2}" -f $m.index,$m.name,$m.return_type))}
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Initial documented ABI subset")
[void]$diff.AppendLine("Selected, source-indexed methods: GetDesc (3), GetResourceBindingDesc (6), GetThreadGroupSize (20), GetRequiresFlags (21). All other methods are captured and ABI-listed but not in the initial selected subset.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Excluded")
[void]$diff.AppendLine("No runtime acquisition/invocation, no returned child-interface ownership/lifetime claim, no output descriptor lifetime claim, no implementation/loader guarantee, no engine/runtime/import/executable changes.")
$unresolved=@"
# DG-0.2B.5 unresolved and excluded scope

No known unresolved IID, base-interface, method-order, C/C++ macro-correspondence, method-index or selected-method signature fact remains in the proposed source-backed ABI scope, subject to the independent verifier and external ZIP inspection.

Explicit exclusions:
- This is a declaration/vtable contract only. It does not qualify D3DReflect runtime behavior, reflection output contents, method failure conditions, concurrency or implementation behavior.
- The selected subset is GetDesc, GetResourceBindingDesc, GetThreadGroupSize and GetRequiresFlags. All other methods are captured in the full source inventory but are not selected for initial use in this milestone.
- Ownership/lifetime of pointer-returning child-reflection methods and the validity/lifetime of descriptor/data beyond caller-managed storage are not claimed.
- No reflection object was created and no method, QueryInterface, callback, D3DCompiler function or runtime vtable was accessed.

The source candidate cannot be accepted until the separate verifier passes and the downloaded package is re-inspected against GitHub's artifact digest, ZIP CRC and complete non-self-referential manifest.
"@
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-Declaration.json") $declaration
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-VTable.json") $vtable
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-Methods.json") $methods
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-IID.json") $iidObject
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-Semantics.json") $semantics
WriteJson (Join-Path $Out "DG-0.2B.5-SourceProvenance.json") $provenance
WriteText (Join-Path $Out "DG-0.2B.5-DeclarationDiff.md") $diff.ToString()
WriteText (Join-Path $Out "DG-0.2B.5-Unresolved.md") $unresolved
Log "Captured $($Headers.Count) Microsoft SDK headers, $($spanList.Count) exact source spans, $($Docs.Count) official Microsoft Learn pages."
Log "IID=$canonical; methods=$($methodRecords.Count); base overrides=3; direct methods=19; AMD64 vtable bytes=$($methodRecords.Count*8)."
Log "Selected ABI subset: $(@($selected|ForEach-Object {$_.name}) -join ', ')."
WriteText (Join-Path $Out "DG-0.2B.5-Run.log") (($Log -join $NL)+$NL)
if($methodRecords.Count -ne 22 -or $spanList.Count -lt 17 -or $Docs.Count -ne $methodDocSpecs.Count){throw "B.5 source capture counts unexpected."}
)
)
$cMacroPass = (
    [regex]::IsMatch($cMacros,'(?m)^#define\s+DECLARE_INTERFACE_\(iface,\s*baseiface\)\s+DECLARE_INTERFACE\(iface\)\s*

$spanList=[Collections.Generic.List[object]]::new()
$spanList.Add((GetSpan "IID_VERSION_WARNING" "d3d11shader.h" $warningPattern $Texts $Paths))
$spanList.Add((GetSpan "IID_UUID_ANNOTATION" "d3d11shader.h" $uuidPattern $Texts $Paths))
$spanList.Add((GetSpan "IID_DEFINE_GUID" "d3d11shader.h" $iidDefinePattern $Texts $Paths))
$spanList.Add((GetSpan "ID3D11SHADERREFLECTION_INTERFACE_BLOCK" "d3d11shader.h" '(?ms)DECLARE_INTERFACE_\(ID3D11ShaderReflection,\s*IUnknown\)\s*\{.*?\};' $Texts $Paths))
$spanList.Add((GetSpan "BASETYPS_CPP_INTERFACE_MACROS" "basetyps.h" '(?s)#if\s+defined\(__cplusplus\)\s*&&\s*!defined\(CINTERFACE\).*?#else' $Texts $Paths))
$spanList.Add((GetSpan "BASETYPS_C_INTERFACE_MACROS" "basetyps.h" '(?s)#else(?<body>.*?)#endif' $Texts $Paths))
$spanList.Add((GetSpan "UINT32_TYPE" "minwindef.h" '(?m)^typedef unsigned int\s+UINT;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "BOOL32_TYPE" "minwindef.h" '(?m)^typedef int\s+BOOL;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "LPCSTR_TYPE" "minwindef.h" '(?m)^typedef const CHAR\s+\*LPCSTR;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "UINT64_TYPE" "basetsd.h" '(?m)^typedef unsigned __int64\s+UINT64,\s*\*PUINT64;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "D3D_FEATURE_LEVEL_ENUM" "d3dcommon.h" '(?ms)enum D3D_FEATURE_LEVEL\s*\{.*?\}\s*D3D_FEATURE_LEVEL;' $Texts $Paths))
$spanList.Add((GetSpan "D3D_PRIMITIVE_ENUM" "d3dcommon.h" '(?ms)enum D3D_PRIMITIVE\s*\{.*?\}\s*D3D_PRIMITIVE;' $Texts $Paths))
$spanList.Add((GetSpan "D3D11_SHADER_DESC" "d3d11shader.h" '(?ms)typedef struct _D3D11_SHADER_DESC\s*\{.*?\}\s*D3D11_SHADER_DESC;' $Texts $Paths))
$spanList.Add((GetSpan "D3D11_SHADER_INPUT_BIND_DESC" "d3d11shader.h" '(?ms)typedef struct _D3D11_SHADER_INPUT_BIND_DESC\s*\{.*?\}\s*D3D11_SHADER_INPUT_BIND_DESC;' $Texts $Paths))
$spanList.Add((GetSpan "D3D11_SIGNATURE_PARAMETER_DESC" "d3d11shader.h" '(?ms)typedef struct _D3D11_SIGNATURE_PARAMETER_DESC\s*\{.*?\}\s*D3D11_SIGNATURE_PARAMETER_DESC;' $Texts $Paths))
$spanList.Add((GetSpan "IUnknown_CXX_DECLARATION" "Unknwnbase.h" '(?ms)MIDL_INTERFACE\("00000000-0000-0000-C000-000000000046"\)\s*IUnknown\s*\{.*?\};' $Texts $Paths))
$spanList.Add((GetSpan "IUnknown_C_VTABLE" "Unknwnbase.h" '(?ms)typedef struct IUnknownVtbl\s*\{.*?\}\s*IUnknownVtbl;' $Texts $Paths))

$methodDocSpecs=@(
    @{id="ID3D11ShaderReflection-Interface";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nn-d3d11shader-id3d11shaderreflection";anchor="inherits from the IUnknown interface"},
    @{id="D3DReflect-Output";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dreflect";anchor="Gets a pointer to a reflection interface"},
    @{id="GetDesc";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getdesc";anchor="Get a shader description"},
    @{id="GetResourceBindingDesc";url="https://learn.microsoft.com/en-us/windows/desktop/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getresourcebindingdesc";anchor="Get a description of how a resource is bound"},
    @{id="GetThreadGroupSize";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getthreadgroupsize";anchor="Retrieves the sizes"},
    @{id="GetRequiresFlags";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getrequiresflags";anchor="Gets a group of flags"}
)
$handler=[Net.Http.HttpClientHandler]::new()
$handler.AutomaticDecompression=[Net.DecompressionMethods]::GZip -bor [Net.DecompressionMethods]::Deflate -bor [Net.DecompressionMethods]::Brotli
$client=[Net.Http.HttpClient]::new($handler);$client.Timeout=[TimeSpan]::FromSeconds(90)
$null=$client.DefaultRequestHeaders.UserAgent.ParseAdd("Sharnou-DG-0.2B.5-Evidence/1.0")
$Docs=[Collections.Generic.List[object]]::new()
try{
    foreach($doc in $methodDocSpecs){
        $fetched=[DateTime]::UtcNow
        $response=$client.GetAsync($doc.url).GetAwaiter().GetResult()
        $status=[int]$response.StatusCode
        $raw=$response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
        if($status -ne 200 -or $raw.Length -lt 500){throw "Official Microsoft documentation fetch failed: $($doc.id), HTTP=$status, bytes=$($raw.Length)"}
        $html=[Text.Encoding]::UTF8.GetString($raw);$plain=GetPlainHtml $html
        $excerpt=GetExcerpt $plain $doc.anchor
        if([string]::IsNullOrWhiteSpace($excerpt)){throw "Required Microsoft Learn excerpt anchor not found: $($doc.id)"}
        $relative="Docs/Microsoft-Learn/$($doc.id).html"
        [IO.File]::WriteAllBytes((Join-Path $Out ($relative.Replace("/",[IO.Path]::DirectorySeparatorChar))),$raw)
        $contentType=$null;if($null -ne $response.Content.Headers.ContentType){$contentType=$response.Content.Headers.ContentType.ToString()}
        $Docs.Add([pscustomobject]@{
            id=$doc.id;url=$doc.url;http_status=$status;fetched_utc=$fetched.ToString("o");content_type=$contentType
            evidence_copy=$relative;byte_length=$raw.Length;sha256=HashBytes $raw
            excerpt_anchor=$doc.anchor;excerpt_text=$excerpt;excerpt_sha256_utf8=HashBytes ([Text.Encoding]::UTF8.GetBytes($excerpt))
            source="Official Microsoft Learn"
        })
        Log "DOC $($doc.id) HTTP=$status bytes=$($raw.Length) sha256=$(HashBytes $raw)"
        $response.Dispose()
    }
}finally{$client.Dispose();$handler.Dispose()}

$iidObject=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-iid/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    interface="ID3D11ShaderReflection";iid_symbol="IID_ID3D11ShaderReflection"
    source_uuid_annotation=$uuidMatch.Groups["uuid"].Value
    source_iid_initializer=$iidDefine.Value.Trim()
    source_guid_values=@($iidValues)
    canonical_guid_text=$canonical
    native_guid_memory_bytes_hex=$nativeHex
    native_guid_memory_bytes=@($guidBytes|ForEach-Object {[int]$_})
    source_version_warning=$warning.Value
    accepted_b3_iid="8D536CA1-0CCA-4956-A837-786963755584"
    sdk_include_version=$SdkVersion
    sdk_version_boundary="The Microsoft SDK header explicitly warns this IID may change when the reflection API changes. This evidence qualifies only SDK include 10.0.26100.0."
}
$declaration=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-declaration/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    interface="ID3D11ShaderReflection";declaration_macro="DECLARE_INTERFACE_(ID3D11ShaderReflection, IUnknown)"
    base_interface="IUnknown";cpp_inheritance="public IUnknown"
    source_header="d3d11shader.h";source_span_id="ID3D11SHADERREFLECTION_INTERFACE_BLOCK"
    c_mode="DECLARE_INTERFACE_(iface,baseiface) expands through DECLARE_INTERFACE(iface) to a C struct containing a vtable pointer and a vtable struct."
    cpp_mode="DECLARE_INTERFACE_(i,b) expands to interface i : public b; STDMETHOD/STDMETHOD_ expand to virtual methods."
    c_method_count=$methodRecords.Count;cpp_declared_method_count=$methodRecords.Count
    inherited_override_names=@("QueryInterface","AddRef","Release")
    direct_method_count=($methodRecords.Count-3)
    complete_method_order=@($expectedNames)
    iid=$canonical
    selected_subset=@("GetDesc","GetResourceBindingDesc","GetThreadGroupSize","GetRequiresFlags")
    no_runtime_object_creation=$true;no_method_dispatch=$true;no_runtime_vtable_read=$true
}
$slots=[Collections.Generic.List[object]]::new()
foreach($m in $methodRecords){
    $slots.Add([pscustomobject]@{
        index=$m.index;method=$m.name;source_category=$m.category
        origin=$(if($m.index -lt 3){"IUnknown"}else{"ID3D11ShaderReflection"})
        function_pointer_width_bytes=8;calling_convention=$m.calling_convention
    })
}
$vtable=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-vtable/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    base_interface="IUnknown";base_slot_order=@("QueryInterface","AddRef","Release")
    base_slot_count=3;direct_method_count=19;complete_slot_count=$slots.Count
    pointer_width_bytes=8;amd64_vtable_pointer_array_bytes=($slots.Count*8)
    c_slots=@($slots);cpp_effective_slots=@($slots)
    derivation="The C++ macro branch inherits public IUnknown; the first three STDMETHOD declarations are overrides occupying the inherited IUnknown slots. The C branch expands the declaration body into 22 function-pointer entries; its first three entries reproduce the IUnknown slots. No duplicated or additional base slots are counted."
    this_register="RCX";explicit_parameter_register_sequence=@("RDX","R8","R9")
    maximum_explicit_parameter_count=3;max_total_call_arguments_including_this=4;stack_arguments_for_interface_methods=0
    calculation="22 source-declared effective slots × 8-byte AMD64 pointers = 176 bytes. This is source layout arithmetic, not runtime inspection."
    no_runtime_vtable_inspection=$true
}
$selected=@($methodRecords|Where-Object {$_.selected_for_initial_abi_subset})
$methods=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-methods/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    complete_method_count=$methodRecords.Count;methods=@($methodRecords)
    selected_subset=@($selected|ForEach-Object {$_.name})
    selected_method_rationale="Initial ABI-only subset comprises four documented methods with caller-provided descriptor/scalar outputs or scalar returns; pointer-returning child-reflection methods are declaration-qualified but excluded from the initial selected subset because this milestone does not establish their ownership/lifetime contract."
    excluded_from_selected_subset=@($methodRecords|Where-Object {!$_.selected_for_initial_abi_subset}|ForEach-Object {$_.name})
    no_invocation_authorized=$true
}
$semantics=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-semantics/1";status="DOCUMENTED_SELECTED_METHOD_SUMMARIES_ONLY"
    selected_methods=@(
        @{name="GetDesc";vtable_index=3;documentation_id="GetDesc";bounded_semantics="Microsoft documents this as retrieving a D3D11_SHADER_DESC through the caller-provided output pointer."},
        @{name="GetResourceBindingDesc";vtable_index=6;documentation_id="GetResourceBindingDesc";bounded_semantics="Microsoft documents that ResourceIndex selects a shader resource binding and pDesc receives the D3D11_SHADER_INPUT_BIND_DESC."},
        @{name="GetThreadGroupSize";vtable_index=20;documentation_id="GetThreadGroupSize";bounded_semantics="Microsoft documents X/Y/Z thread-dimension outputs and a UINT total thread count; the three output pointers are marked optional in the documentation."},
        @{name="GetRequiresFlags";vtable_index=21;documentation_id="GetRequiresFlags";bounded_semantics="Microsoft documents a UINT64 bitset describing shader requirement flags."}
    )
    acquisition_documentation_id="D3DReflect-Output"
    excluded_semantics=@(
        "No reflection object acquisition, method call, output contents, error behavior, internal implementation, threading behavior, or descriptor/data lifetime is claimed.",
        "Pointer-returning child reflection methods are captured as ABI declarations but excluded from the selected subset; their ownership/lifetime is not qualified here.",
        "D3DReflect is documented as the acquisition API but is not called by this milestone."
    )
    raw_method_docs=@($Docs|ForEach-Object {$_.id})
    no_runtime_reflection=$true
}
$provenance=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-source-provenance/1";status="MICROSOFT_SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    captured_utc=$Started.ToString("o");sdk_include_version=$SdkVersion
    runner_image=@{runner_os=$env:RUNNER_OS;runner_arch=$env:RUNNER_ARCH;image_os=$env:ImageOS;image_version=$env:ImageVersion;os_caption=$os.Caption;os_version=$os.Version;os_build=$os.BuildNumber;os_architecture=$os.OSArchitecture;github_sha=$env:GITHUB_SHA;github_ref=$env:GITHUB_REF;run_id=$env:GITHUB_RUN_ID;run_attempt=$env:GITHUB_RUN_ATTEMPT}
    selected_headers=@($Headers);source_spans=@($spanList);documentation_snapshots=@($Docs)
    immutable_predecessors=@(
        @{milestone="DG-0.2B.1";source_sha="41698202aa2de0f0e0b11cd73e8f8f09f4fb58e7";artifact_id="16073760561";artifact_bytes=639092;artifact_sha256="3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0";manifest_records=24;zip_entries=32},
        @{milestone="DG-0.2B.2";source_sha="f750696c13e9c7b67461d67dfcb93f1923985bec";artifact_id="16076343609";artifact_bytes=297747;artifact_sha256="668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2";manifest_records=22;zip_entries=23},
        @{milestone="DG-0.2B.3";source_sha="ace6f1f9b80977effce5c35ed939142aa622ff0a";artifact_id="16079838043";artifact_bytes=514122;artifact_sha256="404bfc80d71ac0b62dc3e92cc52e51a94b1764d8f1e121ebd22a7722ef6d2cfe";manifest_records=18;zip_entries=19},
        @{milestone="DG-0.2B.4";source_sha="0600c952bfc30c30486473ed4efb692b0f828991";artifact_id="16083880212";artifact_bytes=778683;artifact_sha256="9f96a807fc7df482ff4be73194d2661571ce289808f83d144f20c99391f1468a";manifest_records=37;zip_entries=38}
    )
    capture_limits=@("Exact installed Microsoft Windows SDK headers only; no SDK installation or third-party header mirror.","Official Microsoft Learn pages captured read-only with complete response bytes, status, timestamp, excerpts and digests.","No compiler, DLL load, COM activation, D3DReflect call, reflection method, QueryInterface, callback or runtime vtable read.")
}
$diff=[Text.StringBuilder]::new()
[void]$diff.AppendLine("# DG-0.2B.5 — ID3D11ShaderReflection declaration and vtable reconciliation")
[void]$diff.AppendLine()
[void]$diff.AppendLine("Status: source/documentation candidate; independent verification and downloaded artifact inspection pending.")
[void]$diff.AppendLine("Source SHA: $env:GITHUB_SHA. SDK: $SdkVersion. Runner: $($os.Caption) build $($os.BuildNumber), AMD64.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Identity")
[void]$diff.AppendLine("IID_ID3D11ShaderReflection = $canonical. Native field-order bytes: $nativeHex. The exact Microsoft header's SDK-version variability warning is preserved.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Interface and vtable")
[void]$diff.AppendLine("DECLARE_INTERFACE_(ID3D11ShaderReflection, IUnknown) derives from IUnknown in the C++ basetyps.h branch. The first three explicit STDMETHOD entries redeclare QueryInterface/AddRef/Release and occupy inherited slots 0–2; 19 additional methods occupy slots 3–21.")
[void]$diff.AppendLine("The C macro branch builds an interface object with lpVtbl and a function-pointer vtable from the same declaration body. Its method order is identical. Total: 22 slots × 8 bytes = 176-byte AMD64 vtable pointer array.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Complete method list")
foreach($m in $methodRecords){[void]$diff.AppendLine(("{0,2}: {1} — {2}" -f $m.index,$m.name,$m.return_type))}
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Initial documented ABI subset")
[void]$diff.AppendLine("Selected, source-indexed methods: GetDesc (3), GetResourceBindingDesc (6), GetThreadGroupSize (20), GetRequiresFlags (21). All other methods are captured and ABI-listed but not in the initial selected subset.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Excluded")
[void]$diff.AppendLine("No runtime acquisition/invocation, no returned child-interface ownership/lifetime claim, no output descriptor lifetime claim, no implementation/loader guarantee, no engine/runtime/import/executable changes.")
$unresolved=@"
# DG-0.2B.5 unresolved and excluded scope

No known unresolved IID, base-interface, method-order, C/C++ macro-correspondence, method-index or selected-method signature fact remains in the proposed source-backed ABI scope, subject to the independent verifier and external ZIP inspection.

Explicit exclusions:
- This is a declaration/vtable contract only. It does not qualify D3DReflect runtime behavior, reflection output contents, method failure conditions, concurrency or implementation behavior.
- The selected subset is GetDesc, GetResourceBindingDesc, GetThreadGroupSize and GetRequiresFlags. All other methods are captured in the full source inventory but are not selected for initial use in this milestone.
- Ownership/lifetime of pointer-returning child-reflection methods and the validity/lifetime of descriptor/data beyond caller-managed storage are not claimed.
- No reflection object was created and no method, QueryInterface, callback, D3DCompiler function or runtime vtable was accessed.

The source candidate cannot be accepted until the separate verifier passes and the downloaded package is re-inspected against GitHub's artifact digest, ZIP CRC and complete non-self-referential manifest.
"@
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-Declaration.json") $declaration
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-VTable.json") $vtable
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-Methods.json") $methods
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-IID.json") $iidObject
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-Semantics.json") $semantics
WriteJson (Join-Path $Out "DG-0.2B.5-SourceProvenance.json") $provenance
WriteText (Join-Path $Out "DG-0.2B.5-DeclarationDiff.md") $diff.ToString()
WriteText (Join-Path $Out "DG-0.2B.5-Unresolved.md") $unresolved
Log "Captured $($Headers.Count) Microsoft SDK headers, $($spanList.Count) exact source spans, $($Docs.Count) official Microsoft Learn pages."
Log "IID=$canonical; methods=$($methodRecords.Count); base overrides=3; direct methods=19; AMD64 vtable bytes=$($methodRecords.Count*8)."
Log "Selected ABI subset: $(@($selected|ForEach-Object {$_.name}) -join ', ')."
WriteText (Join-Path $Out "DG-0.2B.5-Run.log") (($Log -join $NL)+$NL)
if($methodRecords.Count -ne 22 -or $spanList.Count -lt 17 -or $Docs.Count -ne $methodDocSpecs.Count){throw "B.5 source capture counts unexpected."}
) -and
    [regex]::IsMatch($cMacros,'(?m)^#define\s+STDMETHOD\(method\)\s+HRESULT\s+\(STDMETHODCALLTYPE\s+\*\s*method\)\s*

$spanList=[Collections.Generic.List[object]]::new()
$spanList.Add((GetSpan "IID_VERSION_WARNING" "d3d11shader.h" $warningPattern $Texts $Paths))
$spanList.Add((GetSpan "IID_UUID_ANNOTATION" "d3d11shader.h" $uuidPattern $Texts $Paths))
$spanList.Add((GetSpan "IID_DEFINE_GUID" "d3d11shader.h" $iidDefinePattern $Texts $Paths))
$spanList.Add((GetSpan "ID3D11SHADERREFLECTION_INTERFACE_BLOCK" "d3d11shader.h" '(?ms)DECLARE_INTERFACE_\(ID3D11ShaderReflection,\s*IUnknown\)\s*\{.*?\};' $Texts $Paths))
$spanList.Add((GetSpan "BASETYPS_CPP_INTERFACE_MACROS" "basetyps.h" '(?s)#if\s+defined\(__cplusplus\)\s*&&\s*!defined\(CINTERFACE\).*?#else' $Texts $Paths))
$spanList.Add((GetSpan "BASETYPS_C_INTERFACE_MACROS" "basetyps.h" '(?s)#else(?<body>.*?)#endif' $Texts $Paths))
$spanList.Add((GetSpan "UINT32_TYPE" "minwindef.h" '(?m)^typedef unsigned int\s+UINT;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "BOOL32_TYPE" "minwindef.h" '(?m)^typedef int\s+BOOL;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "LPCSTR_TYPE" "minwindef.h" '(?m)^typedef const CHAR\s+\*LPCSTR;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "UINT64_TYPE" "basetsd.h" '(?m)^typedef unsigned __int64\s+UINT64,\s*\*PUINT64;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "D3D_FEATURE_LEVEL_ENUM" "d3dcommon.h" '(?ms)enum D3D_FEATURE_LEVEL\s*\{.*?\}\s*D3D_FEATURE_LEVEL;' $Texts $Paths))
$spanList.Add((GetSpan "D3D_PRIMITIVE_ENUM" "d3dcommon.h" '(?ms)enum D3D_PRIMITIVE\s*\{.*?\}\s*D3D_PRIMITIVE;' $Texts $Paths))
$spanList.Add((GetSpan "D3D11_SHADER_DESC" "d3d11shader.h" '(?ms)typedef struct _D3D11_SHADER_DESC\s*\{.*?\}\s*D3D11_SHADER_DESC;' $Texts $Paths))
$spanList.Add((GetSpan "D3D11_SHADER_INPUT_BIND_DESC" "d3d11shader.h" '(?ms)typedef struct _D3D11_SHADER_INPUT_BIND_DESC\s*\{.*?\}\s*D3D11_SHADER_INPUT_BIND_DESC;' $Texts $Paths))
$spanList.Add((GetSpan "D3D11_SIGNATURE_PARAMETER_DESC" "d3d11shader.h" '(?ms)typedef struct _D3D11_SIGNATURE_PARAMETER_DESC\s*\{.*?\}\s*D3D11_SIGNATURE_PARAMETER_DESC;' $Texts $Paths))
$spanList.Add((GetSpan "IUnknown_CXX_DECLARATION" "Unknwnbase.h" '(?ms)MIDL_INTERFACE\("00000000-0000-0000-C000-000000000046"\)\s*IUnknown\s*\{.*?\};' $Texts $Paths))
$spanList.Add((GetSpan "IUnknown_C_VTABLE" "Unknwnbase.h" '(?ms)typedef struct IUnknownVtbl\s*\{.*?\}\s*IUnknownVtbl;' $Texts $Paths))

$methodDocSpecs=@(
    @{id="ID3D11ShaderReflection-Interface";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nn-d3d11shader-id3d11shaderreflection";anchor="inherits from the IUnknown interface"},
    @{id="D3DReflect-Output";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dreflect";anchor="Gets a pointer to a reflection interface"},
    @{id="GetDesc";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getdesc";anchor="Get a shader description"},
    @{id="GetResourceBindingDesc";url="https://learn.microsoft.com/en-us/windows/desktop/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getresourcebindingdesc";anchor="Get a description of how a resource is bound"},
    @{id="GetThreadGroupSize";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getthreadgroupsize";anchor="Retrieves the sizes"},
    @{id="GetRequiresFlags";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getrequiresflags";anchor="Gets a group of flags"}
)
$handler=[Net.Http.HttpClientHandler]::new()
$handler.AutomaticDecompression=[Net.DecompressionMethods]::GZip -bor [Net.DecompressionMethods]::Deflate -bor [Net.DecompressionMethods]::Brotli
$client=[Net.Http.HttpClient]::new($handler);$client.Timeout=[TimeSpan]::FromSeconds(90)
$null=$client.DefaultRequestHeaders.UserAgent.ParseAdd("Sharnou-DG-0.2B.5-Evidence/1.0")
$Docs=[Collections.Generic.List[object]]::new()
try{
    foreach($doc in $methodDocSpecs){
        $fetched=[DateTime]::UtcNow
        $response=$client.GetAsync($doc.url).GetAwaiter().GetResult()
        $status=[int]$response.StatusCode
        $raw=$response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
        if($status -ne 200 -or $raw.Length -lt 500){throw "Official Microsoft documentation fetch failed: $($doc.id), HTTP=$status, bytes=$($raw.Length)"}
        $html=[Text.Encoding]::UTF8.GetString($raw);$plain=GetPlainHtml $html
        $excerpt=GetExcerpt $plain $doc.anchor
        if([string]::IsNullOrWhiteSpace($excerpt)){throw "Required Microsoft Learn excerpt anchor not found: $($doc.id)"}
        $relative="Docs/Microsoft-Learn/$($doc.id).html"
        [IO.File]::WriteAllBytes((Join-Path $Out ($relative.Replace("/",[IO.Path]::DirectorySeparatorChar))),$raw)
        $contentType=$null;if($null -ne $response.Content.Headers.ContentType){$contentType=$response.Content.Headers.ContentType.ToString()}
        $Docs.Add([pscustomobject]@{
            id=$doc.id;url=$doc.url;http_status=$status;fetched_utc=$fetched.ToString("o");content_type=$contentType
            evidence_copy=$relative;byte_length=$raw.Length;sha256=HashBytes $raw
            excerpt_anchor=$doc.anchor;excerpt_text=$excerpt;excerpt_sha256_utf8=HashBytes ([Text.Encoding]::UTF8.GetBytes($excerpt))
            source="Official Microsoft Learn"
        })
        Log "DOC $($doc.id) HTTP=$status bytes=$($raw.Length) sha256=$(HashBytes $raw)"
        $response.Dispose()
    }
}finally{$client.Dispose();$handler.Dispose()}

$iidObject=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-iid/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    interface="ID3D11ShaderReflection";iid_symbol="IID_ID3D11ShaderReflection"
    source_uuid_annotation=$uuidMatch.Groups["uuid"].Value
    source_iid_initializer=$iidDefine.Value.Trim()
    source_guid_values=@($iidValues)
    canonical_guid_text=$canonical
    native_guid_memory_bytes_hex=$nativeHex
    native_guid_memory_bytes=@($guidBytes|ForEach-Object {[int]$_})
    source_version_warning=$warning.Value
    accepted_b3_iid="8D536CA1-0CCA-4956-A837-786963755584"
    sdk_include_version=$SdkVersion
    sdk_version_boundary="The Microsoft SDK header explicitly warns this IID may change when the reflection API changes. This evidence qualifies only SDK include 10.0.26100.0."
}
$declaration=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-declaration/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    interface="ID3D11ShaderReflection";declaration_macro="DECLARE_INTERFACE_(ID3D11ShaderReflection, IUnknown)"
    base_interface="IUnknown";cpp_inheritance="public IUnknown"
    source_header="d3d11shader.h";source_span_id="ID3D11SHADERREFLECTION_INTERFACE_BLOCK"
    c_mode="DECLARE_INTERFACE_(iface,baseiface) expands through DECLARE_INTERFACE(iface) to a C struct containing a vtable pointer and a vtable struct."
    cpp_mode="DECLARE_INTERFACE_(i,b) expands to interface i : public b; STDMETHOD/STDMETHOD_ expand to virtual methods."
    c_method_count=$methodRecords.Count;cpp_declared_method_count=$methodRecords.Count
    inherited_override_names=@("QueryInterface","AddRef","Release")
    direct_method_count=($methodRecords.Count-3)
    complete_method_order=@($expectedNames)
    iid=$canonical
    selected_subset=@("GetDesc","GetResourceBindingDesc","GetThreadGroupSize","GetRequiresFlags")
    no_runtime_object_creation=$true;no_method_dispatch=$true;no_runtime_vtable_read=$true
}
$slots=[Collections.Generic.List[object]]::new()
foreach($m in $methodRecords){
    $slots.Add([pscustomobject]@{
        index=$m.index;method=$m.name;source_category=$m.category
        origin=$(if($m.index -lt 3){"IUnknown"}else{"ID3D11ShaderReflection"})
        function_pointer_width_bytes=8;calling_convention=$m.calling_convention
    })
}
$vtable=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-vtable/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    base_interface="IUnknown";base_slot_order=@("QueryInterface","AddRef","Release")
    base_slot_count=3;direct_method_count=19;complete_slot_count=$slots.Count
    pointer_width_bytes=8;amd64_vtable_pointer_array_bytes=($slots.Count*8)
    c_slots=@($slots);cpp_effective_slots=@($slots)
    derivation="The C++ macro branch inherits public IUnknown; the first three STDMETHOD declarations are overrides occupying the inherited IUnknown slots. The C branch expands the declaration body into 22 function-pointer entries; its first three entries reproduce the IUnknown slots. No duplicated or additional base slots are counted."
    this_register="RCX";explicit_parameter_register_sequence=@("RDX","R8","R9")
    maximum_explicit_parameter_count=3;max_total_call_arguments_including_this=4;stack_arguments_for_interface_methods=0
    calculation="22 source-declared effective slots × 8-byte AMD64 pointers = 176 bytes. This is source layout arithmetic, not runtime inspection."
    no_runtime_vtable_inspection=$true
}
$selected=@($methodRecords|Where-Object {$_.selected_for_initial_abi_subset})
$methods=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-methods/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    complete_method_count=$methodRecords.Count;methods=@($methodRecords)
    selected_subset=@($selected|ForEach-Object {$_.name})
    selected_method_rationale="Initial ABI-only subset comprises four documented methods with caller-provided descriptor/scalar outputs or scalar returns; pointer-returning child-reflection methods are declaration-qualified but excluded from the initial selected subset because this milestone does not establish their ownership/lifetime contract."
    excluded_from_selected_subset=@($methodRecords|Where-Object {!$_.selected_for_initial_abi_subset}|ForEach-Object {$_.name})
    no_invocation_authorized=$true
}
$semantics=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-semantics/1";status="DOCUMENTED_SELECTED_METHOD_SUMMARIES_ONLY"
    selected_methods=@(
        @{name="GetDesc";vtable_index=3;documentation_id="GetDesc";bounded_semantics="Microsoft documents this as retrieving a D3D11_SHADER_DESC through the caller-provided output pointer."},
        @{name="GetResourceBindingDesc";vtable_index=6;documentation_id="GetResourceBindingDesc";bounded_semantics="Microsoft documents that ResourceIndex selects a shader resource binding and pDesc receives the D3D11_SHADER_INPUT_BIND_DESC."},
        @{name="GetThreadGroupSize";vtable_index=20;documentation_id="GetThreadGroupSize";bounded_semantics="Microsoft documents X/Y/Z thread-dimension outputs and a UINT total thread count; the three output pointers are marked optional in the documentation."},
        @{name="GetRequiresFlags";vtable_index=21;documentation_id="GetRequiresFlags";bounded_semantics="Microsoft documents a UINT64 bitset describing shader requirement flags."}
    )
    acquisition_documentation_id="D3DReflect-Output"
    excluded_semantics=@(
        "No reflection object acquisition, method call, output contents, error behavior, internal implementation, threading behavior, or descriptor/data lifetime is claimed.",
        "Pointer-returning child reflection methods are captured as ABI declarations but excluded from the selected subset; their ownership/lifetime is not qualified here.",
        "D3DReflect is documented as the acquisition API but is not called by this milestone."
    )
    raw_method_docs=@($Docs|ForEach-Object {$_.id})
    no_runtime_reflection=$true
}
$provenance=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-source-provenance/1";status="MICROSOFT_SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    captured_utc=$Started.ToString("o");sdk_include_version=$SdkVersion
    runner_image=@{runner_os=$env:RUNNER_OS;runner_arch=$env:RUNNER_ARCH;image_os=$env:ImageOS;image_version=$env:ImageVersion;os_caption=$os.Caption;os_version=$os.Version;os_build=$os.BuildNumber;os_architecture=$os.OSArchitecture;github_sha=$env:GITHUB_SHA;github_ref=$env:GITHUB_REF;run_id=$env:GITHUB_RUN_ID;run_attempt=$env:GITHUB_RUN_ATTEMPT}
    selected_headers=@($Headers);source_spans=@($spanList);documentation_snapshots=@($Docs)
    immutable_predecessors=@(
        @{milestone="DG-0.2B.1";source_sha="41698202aa2de0f0e0b11cd73e8f8f09f4fb58e7";artifact_id="16073760561";artifact_bytes=639092;artifact_sha256="3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0";manifest_records=24;zip_entries=32},
        @{milestone="DG-0.2B.2";source_sha="f750696c13e9c7b67461d67dfcb93f1923985bec";artifact_id="16076343609";artifact_bytes=297747;artifact_sha256="668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2";manifest_records=22;zip_entries=23},
        @{milestone="DG-0.2B.3";source_sha="ace6f1f9b80977effce5c35ed939142aa622ff0a";artifact_id="16079838043";artifact_bytes=514122;artifact_sha256="404bfc80d71ac0b62dc3e92cc52e51a94b1764d8f1e121ebd22a7722ef6d2cfe";manifest_records=18;zip_entries=19},
        @{milestone="DG-0.2B.4";source_sha="0600c952bfc30c30486473ed4efb692b0f828991";artifact_id="16083880212";artifact_bytes=778683;artifact_sha256="9f96a807fc7df482ff4be73194d2661571ce289808f83d144f20c99391f1468a";manifest_records=37;zip_entries=38}
    )
    capture_limits=@("Exact installed Microsoft Windows SDK headers only; no SDK installation or third-party header mirror.","Official Microsoft Learn pages captured read-only with complete response bytes, status, timestamp, excerpts and digests.","No compiler, DLL load, COM activation, D3DReflect call, reflection method, QueryInterface, callback or runtime vtable read.")
}
$diff=[Text.StringBuilder]::new()
[void]$diff.AppendLine("# DG-0.2B.5 — ID3D11ShaderReflection declaration and vtable reconciliation")
[void]$diff.AppendLine()
[void]$diff.AppendLine("Status: source/documentation candidate; independent verification and downloaded artifact inspection pending.")
[void]$diff.AppendLine("Source SHA: $env:GITHUB_SHA. SDK: $SdkVersion. Runner: $($os.Caption) build $($os.BuildNumber), AMD64.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Identity")
[void]$diff.AppendLine("IID_ID3D11ShaderReflection = $canonical. Native field-order bytes: $nativeHex. The exact Microsoft header's SDK-version variability warning is preserved.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Interface and vtable")
[void]$diff.AppendLine("DECLARE_INTERFACE_(ID3D11ShaderReflection, IUnknown) derives from IUnknown in the C++ basetyps.h branch. The first three explicit STDMETHOD entries redeclare QueryInterface/AddRef/Release and occupy inherited slots 0–2; 19 additional methods occupy slots 3–21.")
[void]$diff.AppendLine("The C macro branch builds an interface object with lpVtbl and a function-pointer vtable from the same declaration body. Its method order is identical. Total: 22 slots × 8 bytes = 176-byte AMD64 vtable pointer array.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Complete method list")
foreach($m in $methodRecords){[void]$diff.AppendLine(("{0,2}: {1} — {2}" -f $m.index,$m.name,$m.return_type))}
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Initial documented ABI subset")
[void]$diff.AppendLine("Selected, source-indexed methods: GetDesc (3), GetResourceBindingDesc (6), GetThreadGroupSize (20), GetRequiresFlags (21). All other methods are captured and ABI-listed but not in the initial selected subset.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Excluded")
[void]$diff.AppendLine("No runtime acquisition/invocation, no returned child-interface ownership/lifetime claim, no output descriptor lifetime claim, no implementation/loader guarantee, no engine/runtime/import/executable changes.")
$unresolved=@"
# DG-0.2B.5 unresolved and excluded scope

No known unresolved IID, base-interface, method-order, C/C++ macro-correspondence, method-index or selected-method signature fact remains in the proposed source-backed ABI scope, subject to the independent verifier and external ZIP inspection.

Explicit exclusions:
- This is a declaration/vtable contract only. It does not qualify D3DReflect runtime behavior, reflection output contents, method failure conditions, concurrency or implementation behavior.
- The selected subset is GetDesc, GetResourceBindingDesc, GetThreadGroupSize and GetRequiresFlags. All other methods are captured in the full source inventory but are not selected for initial use in this milestone.
- Ownership/lifetime of pointer-returning child-reflection methods and the validity/lifetime of descriptor/data beyond caller-managed storage are not claimed.
- No reflection object was created and no method, QueryInterface, callback, D3DCompiler function or runtime vtable was accessed.

The source candidate cannot be accepted until the separate verifier passes and the downloaded package is re-inspected against GitHub's artifact digest, ZIP CRC and complete non-self-referential manifest.
"@
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-Declaration.json") $declaration
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-VTable.json") $vtable
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-Methods.json") $methods
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-IID.json") $iidObject
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-Semantics.json") $semantics
WriteJson (Join-Path $Out "DG-0.2B.5-SourceProvenance.json") $provenance
WriteText (Join-Path $Out "DG-0.2B.5-DeclarationDiff.md") $diff.ToString()
WriteText (Join-Path $Out "DG-0.2B.5-Unresolved.md") $unresolved
Log "Captured $($Headers.Count) Microsoft SDK headers, $($spanList.Count) exact source spans, $($Docs.Count) official Microsoft Learn pages."
Log "IID=$canonical; methods=$($methodRecords.Count); base overrides=3; direct methods=19; AMD64 vtable bytes=$($methodRecords.Count*8)."
Log "Selected ABI subset: $(@($selected|ForEach-Object {$_.name}) -join ', ')."
WriteText (Join-Path $Out "DG-0.2B.5-Run.log") (($Log -join $NL)+$NL)
if($methodRecords.Count -ne 22 -or $spanList.Count -lt 17 -or $Docs.Count -ne $methodDocSpecs.Count){throw "B.5 source capture counts unexpected."}
) -and
    [regex]::IsMatch($cMacros,'(?m)^#define\s+STDMETHOD_\(type,method\)\s+type\s+\(STDMETHODCALLTYPE\s+\*\s*method\)\s*

$spanList=[Collections.Generic.List[object]]::new()
$spanList.Add((GetSpan "IID_VERSION_WARNING" "d3d11shader.h" $warningPattern $Texts $Paths))
$spanList.Add((GetSpan "IID_UUID_ANNOTATION" "d3d11shader.h" $uuidPattern $Texts $Paths))
$spanList.Add((GetSpan "IID_DEFINE_GUID" "d3d11shader.h" $iidDefinePattern $Texts $Paths))
$spanList.Add((GetSpan "ID3D11SHADERREFLECTION_INTERFACE_BLOCK" "d3d11shader.h" '(?ms)DECLARE_INTERFACE_\(ID3D11ShaderReflection,\s*IUnknown\)\s*\{.*?\};' $Texts $Paths))
$spanList.Add((GetSpan "BASETYPS_CPP_INTERFACE_MACROS" "basetyps.h" '(?s)#if\s+defined\(__cplusplus\)\s*&&\s*!defined\(CINTERFACE\).*?#else' $Texts $Paths))
$spanList.Add((GetSpan "BASETYPS_C_INTERFACE_MACROS" "basetyps.h" '(?s)#else(?<body>.*?)#endif' $Texts $Paths))
$spanList.Add((GetSpan "UINT32_TYPE" "minwindef.h" '(?m)^typedef unsigned int\s+UINT;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "BOOL32_TYPE" "minwindef.h" '(?m)^typedef int\s+BOOL;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "LPCSTR_TYPE" "minwindef.h" '(?m)^typedef const CHAR\s+\*LPCSTR;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "UINT64_TYPE" "basetsd.h" '(?m)^typedef unsigned __int64\s+UINT64,\s*\*PUINT64;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "D3D_FEATURE_LEVEL_ENUM" "d3dcommon.h" '(?ms)enum D3D_FEATURE_LEVEL\s*\{.*?\}\s*D3D_FEATURE_LEVEL;' $Texts $Paths))
$spanList.Add((GetSpan "D3D_PRIMITIVE_ENUM" "d3dcommon.h" '(?ms)enum D3D_PRIMITIVE\s*\{.*?\}\s*D3D_PRIMITIVE;' $Texts $Paths))
$spanList.Add((GetSpan "D3D11_SHADER_DESC" "d3d11shader.h" '(?ms)typedef struct _D3D11_SHADER_DESC\s*\{.*?\}\s*D3D11_SHADER_DESC;' $Texts $Paths))
$spanList.Add((GetSpan "D3D11_SHADER_INPUT_BIND_DESC" "d3d11shader.h" '(?ms)typedef struct _D3D11_SHADER_INPUT_BIND_DESC\s*\{.*?\}\s*D3D11_SHADER_INPUT_BIND_DESC;' $Texts $Paths))
$spanList.Add((GetSpan "D3D11_SIGNATURE_PARAMETER_DESC" "d3d11shader.h" '(?ms)typedef struct _D3D11_SIGNATURE_PARAMETER_DESC\s*\{.*?\}\s*D3D11_SIGNATURE_PARAMETER_DESC;' $Texts $Paths))
$spanList.Add((GetSpan "IUnknown_CXX_DECLARATION" "Unknwnbase.h" '(?ms)MIDL_INTERFACE\("00000000-0000-0000-C000-000000000046"\)\s*IUnknown\s*\{.*?\};' $Texts $Paths))
$spanList.Add((GetSpan "IUnknown_C_VTABLE" "Unknwnbase.h" '(?ms)typedef struct IUnknownVtbl\s*\{.*?\}\s*IUnknownVtbl;' $Texts $Paths))

$methodDocSpecs=@(
    @{id="ID3D11ShaderReflection-Interface";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nn-d3d11shader-id3d11shaderreflection";anchor="inherits from the IUnknown interface"},
    @{id="D3DReflect-Output";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dreflect";anchor="Gets a pointer to a reflection interface"},
    @{id="GetDesc";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getdesc";anchor="Get a shader description"},
    @{id="GetResourceBindingDesc";url="https://learn.microsoft.com/en-us/windows/desktop/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getresourcebindingdesc";anchor="Get a description of how a resource is bound"},
    @{id="GetThreadGroupSize";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getthreadgroupsize";anchor="Retrieves the sizes"},
    @{id="GetRequiresFlags";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getrequiresflags";anchor="Gets a group of flags"}
)
$handler=[Net.Http.HttpClientHandler]::new()
$handler.AutomaticDecompression=[Net.DecompressionMethods]::GZip -bor [Net.DecompressionMethods]::Deflate -bor [Net.DecompressionMethods]::Brotli
$client=[Net.Http.HttpClient]::new($handler);$client.Timeout=[TimeSpan]::FromSeconds(90)
$null=$client.DefaultRequestHeaders.UserAgent.ParseAdd("Sharnou-DG-0.2B.5-Evidence/1.0")
$Docs=[Collections.Generic.List[object]]::new()
try{
    foreach($doc in $methodDocSpecs){
        $fetched=[DateTime]::UtcNow
        $response=$client.GetAsync($doc.url).GetAwaiter().GetResult()
        $status=[int]$response.StatusCode
        $raw=$response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
        if($status -ne 200 -or $raw.Length -lt 500){throw "Official Microsoft documentation fetch failed: $($doc.id), HTTP=$status, bytes=$($raw.Length)"}
        $html=[Text.Encoding]::UTF8.GetString($raw);$plain=GetPlainHtml $html
        $excerpt=GetExcerpt $plain $doc.anchor
        if([string]::IsNullOrWhiteSpace($excerpt)){throw "Required Microsoft Learn excerpt anchor not found: $($doc.id)"}
        $relative="Docs/Microsoft-Learn/$($doc.id).html"
        [IO.File]::WriteAllBytes((Join-Path $Out ($relative.Replace("/",[IO.Path]::DirectorySeparatorChar))),$raw)
        $contentType=$null;if($null -ne $response.Content.Headers.ContentType){$contentType=$response.Content.Headers.ContentType.ToString()}
        $Docs.Add([pscustomobject]@{
            id=$doc.id;url=$doc.url;http_status=$status;fetched_utc=$fetched.ToString("o");content_type=$contentType
            evidence_copy=$relative;byte_length=$raw.Length;sha256=HashBytes $raw
            excerpt_anchor=$doc.anchor;excerpt_text=$excerpt;excerpt_sha256_utf8=HashBytes ([Text.Encoding]::UTF8.GetBytes($excerpt))
            source="Official Microsoft Learn"
        })
        Log "DOC $($doc.id) HTTP=$status bytes=$($raw.Length) sha256=$(HashBytes $raw)"
        $response.Dispose()
    }
}finally{$client.Dispose();$handler.Dispose()}

$iidObject=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-iid/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    interface="ID3D11ShaderReflection";iid_symbol="IID_ID3D11ShaderReflection"
    source_uuid_annotation=$uuidMatch.Groups["uuid"].Value
    source_iid_initializer=$iidDefine.Value.Trim()
    source_guid_values=@($iidValues)
    canonical_guid_text=$canonical
    native_guid_memory_bytes_hex=$nativeHex
    native_guid_memory_bytes=@($guidBytes|ForEach-Object {[int]$_})
    source_version_warning=$warning.Value
    accepted_b3_iid="8D536CA1-0CCA-4956-A837-786963755584"
    sdk_include_version=$SdkVersion
    sdk_version_boundary="The Microsoft SDK header explicitly warns this IID may change when the reflection API changes. This evidence qualifies only SDK include 10.0.26100.0."
}
$declaration=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-declaration/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    interface="ID3D11ShaderReflection";declaration_macro="DECLARE_INTERFACE_(ID3D11ShaderReflection, IUnknown)"
    base_interface="IUnknown";cpp_inheritance="public IUnknown"
    source_header="d3d11shader.h";source_span_id="ID3D11SHADERREFLECTION_INTERFACE_BLOCK"
    c_mode="DECLARE_INTERFACE_(iface,baseiface) expands through DECLARE_INTERFACE(iface) to a C struct containing a vtable pointer and a vtable struct."
    cpp_mode="DECLARE_INTERFACE_(i,b) expands to interface i : public b; STDMETHOD/STDMETHOD_ expand to virtual methods."
    c_method_count=$methodRecords.Count;cpp_declared_method_count=$methodRecords.Count
    inherited_override_names=@("QueryInterface","AddRef","Release")
    direct_method_count=($methodRecords.Count-3)
    complete_method_order=@($expectedNames)
    iid=$canonical
    selected_subset=@("GetDesc","GetResourceBindingDesc","GetThreadGroupSize","GetRequiresFlags")
    no_runtime_object_creation=$true;no_method_dispatch=$true;no_runtime_vtable_read=$true
}
$slots=[Collections.Generic.List[object]]::new()
foreach($m in $methodRecords){
    $slots.Add([pscustomobject]@{
        index=$m.index;method=$m.name;source_category=$m.category
        origin=$(if($m.index -lt 3){"IUnknown"}else{"ID3D11ShaderReflection"})
        function_pointer_width_bytes=8;calling_convention=$m.calling_convention
    })
}
$vtable=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-vtable/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    base_interface="IUnknown";base_slot_order=@("QueryInterface","AddRef","Release")
    base_slot_count=3;direct_method_count=19;complete_slot_count=$slots.Count
    pointer_width_bytes=8;amd64_vtable_pointer_array_bytes=($slots.Count*8)
    c_slots=@($slots);cpp_effective_slots=@($slots)
    derivation="The C++ macro branch inherits public IUnknown; the first three STDMETHOD declarations are overrides occupying the inherited IUnknown slots. The C branch expands the declaration body into 22 function-pointer entries; its first three entries reproduce the IUnknown slots. No duplicated or additional base slots are counted."
    this_register="RCX";explicit_parameter_register_sequence=@("RDX","R8","R9")
    maximum_explicit_parameter_count=3;max_total_call_arguments_including_this=4;stack_arguments_for_interface_methods=0
    calculation="22 source-declared effective slots × 8-byte AMD64 pointers = 176 bytes. This is source layout arithmetic, not runtime inspection."
    no_runtime_vtable_inspection=$true
}
$selected=@($methodRecords|Where-Object {$_.selected_for_initial_abi_subset})
$methods=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-methods/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    complete_method_count=$methodRecords.Count;methods=@($methodRecords)
    selected_subset=@($selected|ForEach-Object {$_.name})
    selected_method_rationale="Initial ABI-only subset comprises four documented methods with caller-provided descriptor/scalar outputs or scalar returns; pointer-returning child-reflection methods are declaration-qualified but excluded from the initial selected subset because this milestone does not establish their ownership/lifetime contract."
    excluded_from_selected_subset=@($methodRecords|Where-Object {!$_.selected_for_initial_abi_subset}|ForEach-Object {$_.name})
    no_invocation_authorized=$true
}
$semantics=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-semantics/1";status="DOCUMENTED_SELECTED_METHOD_SUMMARIES_ONLY"
    selected_methods=@(
        @{name="GetDesc";vtable_index=3;documentation_id="GetDesc";bounded_semantics="Microsoft documents this as retrieving a D3D11_SHADER_DESC through the caller-provided output pointer."},
        @{name="GetResourceBindingDesc";vtable_index=6;documentation_id="GetResourceBindingDesc";bounded_semantics="Microsoft documents that ResourceIndex selects a shader resource binding and pDesc receives the D3D11_SHADER_INPUT_BIND_DESC."},
        @{name="GetThreadGroupSize";vtable_index=20;documentation_id="GetThreadGroupSize";bounded_semantics="Microsoft documents X/Y/Z thread-dimension outputs and a UINT total thread count; the three output pointers are marked optional in the documentation."},
        @{name="GetRequiresFlags";vtable_index=21;documentation_id="GetRequiresFlags";bounded_semantics="Microsoft documents a UINT64 bitset describing shader requirement flags."}
    )
    acquisition_documentation_id="D3DReflect-Output"
    excluded_semantics=@(
        "No reflection object acquisition, method call, output contents, error behavior, internal implementation, threading behavior, or descriptor/data lifetime is claimed.",
        "Pointer-returning child reflection methods are captured as ABI declarations but excluded from the selected subset; their ownership/lifetime is not qualified here.",
        "D3DReflect is documented as the acquisition API but is not called by this milestone."
    )
    raw_method_docs=@($Docs|ForEach-Object {$_.id})
    no_runtime_reflection=$true
}
$provenance=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-source-provenance/1";status="MICROSOFT_SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    captured_utc=$Started.ToString("o");sdk_include_version=$SdkVersion
    runner_image=@{runner_os=$env:RUNNER_OS;runner_arch=$env:RUNNER_ARCH;image_os=$env:ImageOS;image_version=$env:ImageVersion;os_caption=$os.Caption;os_version=$os.Version;os_build=$os.BuildNumber;os_architecture=$os.OSArchitecture;github_sha=$env:GITHUB_SHA;github_ref=$env:GITHUB_REF;run_id=$env:GITHUB_RUN_ID;run_attempt=$env:GITHUB_RUN_ATTEMPT}
    selected_headers=@($Headers);source_spans=@($spanList);documentation_snapshots=@($Docs)
    immutable_predecessors=@(
        @{milestone="DG-0.2B.1";source_sha="41698202aa2de0f0e0b11cd73e8f8f09f4fb58e7";artifact_id="16073760561";artifact_bytes=639092;artifact_sha256="3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0";manifest_records=24;zip_entries=32},
        @{milestone="DG-0.2B.2";source_sha="f750696c13e9c7b67461d67dfcb93f1923985bec";artifact_id="16076343609";artifact_bytes=297747;artifact_sha256="668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2";manifest_records=22;zip_entries=23},
        @{milestone="DG-0.2B.3";source_sha="ace6f1f9b80977effce5c35ed939142aa622ff0a";artifact_id="16079838043";artifact_bytes=514122;artifact_sha256="404bfc80d71ac0b62dc3e92cc52e51a94b1764d8f1e121ebd22a7722ef6d2cfe";manifest_records=18;zip_entries=19},
        @{milestone="DG-0.2B.4";source_sha="0600c952bfc30c30486473ed4efb692b0f828991";artifact_id="16083880212";artifact_bytes=778683;artifact_sha256="9f96a807fc7df482ff4be73194d2661571ce289808f83d144f20c99391f1468a";manifest_records=37;zip_entries=38}
    )
    capture_limits=@("Exact installed Microsoft Windows SDK headers only; no SDK installation or third-party header mirror.","Official Microsoft Learn pages captured read-only with complete response bytes, status, timestamp, excerpts and digests.","No compiler, DLL load, COM activation, D3DReflect call, reflection method, QueryInterface, callback or runtime vtable read.")
}
$diff=[Text.StringBuilder]::new()
[void]$diff.AppendLine("# DG-0.2B.5 — ID3D11ShaderReflection declaration and vtable reconciliation")
[void]$diff.AppendLine()
[void]$diff.AppendLine("Status: source/documentation candidate; independent verification and downloaded artifact inspection pending.")
[void]$diff.AppendLine("Source SHA: $env:GITHUB_SHA. SDK: $SdkVersion. Runner: $($os.Caption) build $($os.BuildNumber), AMD64.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Identity")
[void]$diff.AppendLine("IID_ID3D11ShaderReflection = $canonical. Native field-order bytes: $nativeHex. The exact Microsoft header's SDK-version variability warning is preserved.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Interface and vtable")
[void]$diff.AppendLine("DECLARE_INTERFACE_(ID3D11ShaderReflection, IUnknown) derives from IUnknown in the C++ basetyps.h branch. The first three explicit STDMETHOD entries redeclare QueryInterface/AddRef/Release and occupy inherited slots 0–2; 19 additional methods occupy slots 3–21.")
[void]$diff.AppendLine("The C macro branch builds an interface object with lpVtbl and a function-pointer vtable from the same declaration body. Its method order is identical. Total: 22 slots × 8 bytes = 176-byte AMD64 vtable pointer array.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Complete method list")
foreach($m in $methodRecords){[void]$diff.AppendLine(("{0,2}: {1} — {2}" -f $m.index,$m.name,$m.return_type))}
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Initial documented ABI subset")
[void]$diff.AppendLine("Selected, source-indexed methods: GetDesc (3), GetResourceBindingDesc (6), GetThreadGroupSize (20), GetRequiresFlags (21). All other methods are captured and ABI-listed but not in the initial selected subset.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Excluded")
[void]$diff.AppendLine("No runtime acquisition/invocation, no returned child-interface ownership/lifetime claim, no output descriptor lifetime claim, no implementation/loader guarantee, no engine/runtime/import/executable changes.")
$unresolved=@"
# DG-0.2B.5 unresolved and excluded scope

No known unresolved IID, base-interface, method-order, C/C++ macro-correspondence, method-index or selected-method signature fact remains in the proposed source-backed ABI scope, subject to the independent verifier and external ZIP inspection.

Explicit exclusions:
- This is a declaration/vtable contract only. It does not qualify D3DReflect runtime behavior, reflection output contents, method failure conditions, concurrency or implementation behavior.
- The selected subset is GetDesc, GetResourceBindingDesc, GetThreadGroupSize and GetRequiresFlags. All other methods are captured in the full source inventory but are not selected for initial use in this milestone.
- Ownership/lifetime of pointer-returning child-reflection methods and the validity/lifetime of descriptor/data beyond caller-managed storage are not claimed.
- No reflection object was created and no method, QueryInterface, callback, D3DCompiler function or runtime vtable was accessed.

The source candidate cannot be accepted until the separate verifier passes and the downloaded package is re-inspected against GitHub's artifact digest, ZIP CRC and complete non-self-referential manifest.
"@
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-Declaration.json") $declaration
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-VTable.json") $vtable
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-Methods.json") $methods
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-IID.json") $iidObject
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-Semantics.json") $semantics
WriteJson (Join-Path $Out "DG-0.2B.5-SourceProvenance.json") $provenance
WriteText (Join-Path $Out "DG-0.2B.5-DeclarationDiff.md") $diff.ToString()
WriteText (Join-Path $Out "DG-0.2B.5-Unresolved.md") $unresolved
Log "Captured $($Headers.Count) Microsoft SDK headers, $($spanList.Count) exact source spans, $($Docs.Count) official Microsoft Learn pages."
Log "IID=$canonical; methods=$($methodRecords.Count); base overrides=3; direct methods=19; AMD64 vtable bytes=$($methodRecords.Count*8)."
Log "Selected ABI subset: $(@($selected|ForEach-Object {$_.name}) -join ', ')."
WriteText (Join-Path $Out "DG-0.2B.5-Run.log") (($Log -join $NL)+$NL)
if($methodRecords.Count -ne 22 -or $spanList.Count -lt 17 -or $Docs.Count -ne $methodDocSpecs.Count){throw "B.5 source capture counts unexpected."}
) -and
    $cMacros.Contains("typedef interface iface") -and
    $cMacros.Contains("struct iface##Vtbl") -and
    $cMacros.Contains("lpVtbl")
)
if(!$cppMacroPass){throw "Microsoft basetyps.h C++ macro expansion did not match exact source: public base inheritance and virtual STDMETHODCALLTYPE declarations."}
if(!$cMacroPass){throw "Microsoft basetyps.h C macro expansion did not match exact source: interface/vtable typedef and STDMETHODCALLTYPE function-pointer declarations."}

$spanList=[Collections.Generic.List[object]]::new()
$spanList.Add((GetSpan "IID_VERSION_WARNING" "d3d11shader.h" $warningPattern $Texts $Paths))
$spanList.Add((GetSpan "IID_UUID_ANNOTATION" "d3d11shader.h" $uuidPattern $Texts $Paths))
$spanList.Add((GetSpan "IID_DEFINE_GUID" "d3d11shader.h" $iidDefinePattern $Texts $Paths))
$spanList.Add((GetSpan "ID3D11SHADERREFLECTION_INTERFACE_BLOCK" "d3d11shader.h" '(?ms)DECLARE_INTERFACE_\(ID3D11ShaderReflection,\s*IUnknown\)\s*\{.*?\};' $Texts $Paths))
$spanList.Add((GetSpan "BASETYPS_CPP_INTERFACE_MACROS" "basetyps.h" '(?s)#if\s+defined\(__cplusplus\)\s*&&\s*!defined\(CINTERFACE\).*?#else' $Texts $Paths))
$spanList.Add((GetSpan "BASETYPS_C_INTERFACE_MACROS" "basetyps.h" '(?s)#else(?<body>.*?)#endif' $Texts $Paths))
$spanList.Add((GetSpan "UINT32_TYPE" "minwindef.h" '(?m)^typedef unsigned int\s+UINT;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "BOOL32_TYPE" "minwindef.h" '(?m)^typedef int\s+BOOL;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "LPCSTR_TYPE" "minwindef.h" '(?m)^typedef const CHAR\s+\*LPCSTR;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "UINT64_TYPE" "basetsd.h" '(?m)^typedef unsigned __int64\s+UINT64,\s*\*PUINT64;\s*$' $Texts $Paths))
$spanList.Add((GetSpan "D3D_FEATURE_LEVEL_ENUM" "d3dcommon.h" '(?ms)enum D3D_FEATURE_LEVEL\s*\{.*?\}\s*D3D_FEATURE_LEVEL;' $Texts $Paths))
$spanList.Add((GetSpan "D3D_PRIMITIVE_ENUM" "d3dcommon.h" '(?ms)enum D3D_PRIMITIVE\s*\{.*?\}\s*D3D_PRIMITIVE;' $Texts $Paths))
$spanList.Add((GetSpan "D3D11_SHADER_DESC" "d3d11shader.h" '(?ms)typedef struct _D3D11_SHADER_DESC\s*\{.*?\}\s*D3D11_SHADER_DESC;' $Texts $Paths))
$spanList.Add((GetSpan "D3D11_SHADER_INPUT_BIND_DESC" "d3d11shader.h" '(?ms)typedef struct _D3D11_SHADER_INPUT_BIND_DESC\s*\{.*?\}\s*D3D11_SHADER_INPUT_BIND_DESC;' $Texts $Paths))
$spanList.Add((GetSpan "D3D11_SIGNATURE_PARAMETER_DESC" "d3d11shader.h" '(?ms)typedef struct _D3D11_SIGNATURE_PARAMETER_DESC\s*\{.*?\}\s*D3D11_SIGNATURE_PARAMETER_DESC;' $Texts $Paths))
$spanList.Add((GetSpan "IUnknown_CXX_DECLARATION" "Unknwnbase.h" '(?ms)MIDL_INTERFACE\("00000000-0000-0000-C000-000000000046"\)\s*IUnknown\s*\{.*?\};' $Texts $Paths))
$spanList.Add((GetSpan "IUnknown_C_VTABLE" "Unknwnbase.h" '(?ms)typedef struct IUnknownVtbl\s*\{.*?\}\s*IUnknownVtbl;' $Texts $Paths))

$methodDocSpecs=@(
    @{id="ID3D11ShaderReflection-Interface";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nn-d3d11shader-id3d11shaderreflection";anchor="inherits from the IUnknown interface"},
    @{id="D3DReflect-Output";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dreflect";anchor="Gets a pointer to a reflection interface"},
    @{id="GetDesc";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getdesc";anchor="Get a shader description"},
    @{id="GetResourceBindingDesc";url="https://learn.microsoft.com/en-us/windows/desktop/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getresourcebindingdesc";anchor="Get a description of how a resource is bound"},
    @{id="GetThreadGroupSize";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getthreadgroupsize";anchor="Retrieves the sizes"},
    @{id="GetRequiresFlags";url="https://learn.microsoft.com/en-us/windows/win32/api/d3d11shader/nf-d3d11shader-id3d11shaderreflection-getrequiresflags";anchor="Gets a group of flags"}
)
$handler=[Net.Http.HttpClientHandler]::new()
$handler.AutomaticDecompression=[Net.DecompressionMethods]::GZip -bor [Net.DecompressionMethods]::Deflate -bor [Net.DecompressionMethods]::Brotli
$client=[Net.Http.HttpClient]::new($handler);$client.Timeout=[TimeSpan]::FromSeconds(90)
$null=$client.DefaultRequestHeaders.UserAgent.ParseAdd("Sharnou-DG-0.2B.5-Evidence/1.0")
$Docs=[Collections.Generic.List[object]]::new()
try{
    foreach($doc in $methodDocSpecs){
        $fetched=[DateTime]::UtcNow
        $response=$client.GetAsync($doc.url).GetAwaiter().GetResult()
        $status=[int]$response.StatusCode
        $raw=$response.Content.ReadAsByteArrayAsync().GetAwaiter().GetResult()
        if($status -ne 200 -or $raw.Length -lt 500){throw "Official Microsoft documentation fetch failed: $($doc.id), HTTP=$status, bytes=$($raw.Length)"}
        $html=[Text.Encoding]::UTF8.GetString($raw);$plain=GetPlainHtml $html
        $excerpt=GetExcerpt $plain $doc.anchor
        if([string]::IsNullOrWhiteSpace($excerpt)){throw "Required Microsoft Learn excerpt anchor not found: $($doc.id)"}
        $relative="Docs/Microsoft-Learn/$($doc.id).html"
        [IO.File]::WriteAllBytes((Join-Path $Out ($relative.Replace("/",[IO.Path]::DirectorySeparatorChar))),$raw)
        $contentType=$null;if($null -ne $response.Content.Headers.ContentType){$contentType=$response.Content.Headers.ContentType.ToString()}
        $Docs.Add([pscustomobject]@{
            id=$doc.id;url=$doc.url;http_status=$status;fetched_utc=$fetched.ToString("o");content_type=$contentType
            evidence_copy=$relative;byte_length=$raw.Length;sha256=HashBytes $raw
            excerpt_anchor=$doc.anchor;excerpt_text=$excerpt;excerpt_sha256_utf8=HashBytes ([Text.Encoding]::UTF8.GetBytes($excerpt))
            source="Official Microsoft Learn"
        })
        Log "DOC $($doc.id) HTTP=$status bytes=$($raw.Length) sha256=$(HashBytes $raw)"
        $response.Dispose()
    }
}finally{$client.Dispose();$handler.Dispose()}

$iidObject=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-iid/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    interface="ID3D11ShaderReflection";iid_symbol="IID_ID3D11ShaderReflection"
    source_uuid_annotation=$uuidMatch.Groups["uuid"].Value
    source_iid_initializer=$iidDefine.Value.Trim()
    source_guid_values=@($iidValues)
    canonical_guid_text=$canonical
    native_guid_memory_bytes_hex=$nativeHex
    native_guid_memory_bytes=@($guidBytes|ForEach-Object {[int]$_})
    source_version_warning=$warning.Value
    accepted_b3_iid="8D536CA1-0CCA-4956-A837-786963755584"
    sdk_include_version=$SdkVersion
    sdk_version_boundary="The Microsoft SDK header explicitly warns this IID may change when the reflection API changes. This evidence qualifies only SDK include 10.0.26100.0."
}
$declaration=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-declaration/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    interface="ID3D11ShaderReflection";declaration_macro="DECLARE_INTERFACE_(ID3D11ShaderReflection, IUnknown)"
    base_interface="IUnknown";cpp_inheritance="public IUnknown"
    source_header="d3d11shader.h";source_span_id="ID3D11SHADERREFLECTION_INTERFACE_BLOCK"
    c_mode="DECLARE_INTERFACE_(iface,baseiface) expands through DECLARE_INTERFACE(iface) to a C struct containing a vtable pointer and a vtable struct."
    cpp_mode="DECLARE_INTERFACE_(i,b) expands to interface i : public b; STDMETHOD/STDMETHOD_ expand to virtual methods."
    c_method_count=$methodRecords.Count;cpp_declared_method_count=$methodRecords.Count
    inherited_override_names=@("QueryInterface","AddRef","Release")
    direct_method_count=($methodRecords.Count-3)
    complete_method_order=@($expectedNames)
    iid=$canonical
    selected_subset=@("GetDesc","GetResourceBindingDesc","GetThreadGroupSize","GetRequiresFlags")
    no_runtime_object_creation=$true;no_method_dispatch=$true;no_runtime_vtable_read=$true
}
$slots=[Collections.Generic.List[object]]::new()
foreach($m in $methodRecords){
    $slots.Add([pscustomobject]@{
        index=$m.index;method=$m.name;source_category=$m.category
        origin=$(if($m.index -lt 3){"IUnknown"}else{"ID3D11ShaderReflection"})
        function_pointer_width_bytes=8;calling_convention=$m.calling_convention
    })
}
$vtable=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-vtable/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    base_interface="IUnknown";base_slot_order=@("QueryInterface","AddRef","Release")
    base_slot_count=3;direct_method_count=19;complete_slot_count=$slots.Count
    pointer_width_bytes=8;amd64_vtable_pointer_array_bytes=($slots.Count*8)
    c_slots=@($slots);cpp_effective_slots=@($slots)
    derivation="The C++ macro branch inherits public IUnknown; the first three STDMETHOD declarations are overrides occupying the inherited IUnknown slots. The C branch expands the declaration body into 22 function-pointer entries; its first three entries reproduce the IUnknown slots. No duplicated or additional base slots are counted."
    this_register="RCX";explicit_parameter_register_sequence=@("RDX","R8","R9")
    maximum_explicit_parameter_count=3;max_total_call_arguments_including_this=4;stack_arguments_for_interface_methods=0
    calculation="22 source-declared effective slots × 8-byte AMD64 pointers = 176 bytes. This is source layout arithmetic, not runtime inspection."
    no_runtime_vtable_inspection=$true
}
$selected=@($methodRecords|Where-Object {$_.selected_for_initial_abi_subset})
$methods=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-methods/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    complete_method_count=$methodRecords.Count;methods=@($methodRecords)
    selected_subset=@($selected|ForEach-Object {$_.name})
    selected_method_rationale="Initial ABI-only subset comprises four documented methods with caller-provided descriptor/scalar outputs or scalar returns; pointer-returning child-reflection methods are declaration-qualified but excluded from the initial selected subset because this milestone does not establish their ownership/lifetime contract."
    excluded_from_selected_subset=@($methodRecords|Where-Object {!$_.selected_for_initial_abi_subset}|ForEach-Object {$_.name})
    no_invocation_authorized=$true
}
$semantics=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-reflection-semantics/1";status="DOCUMENTED_SELECTED_METHOD_SUMMARIES_ONLY"
    selected_methods=@(
        @{name="GetDesc";vtable_index=3;documentation_id="GetDesc";bounded_semantics="Microsoft documents this as retrieving a D3D11_SHADER_DESC through the caller-provided output pointer."},
        @{name="GetResourceBindingDesc";vtable_index=6;documentation_id="GetResourceBindingDesc";bounded_semantics="Microsoft documents that ResourceIndex selects a shader resource binding and pDesc receives the D3D11_SHADER_INPUT_BIND_DESC."},
        @{name="GetThreadGroupSize";vtable_index=20;documentation_id="GetThreadGroupSize";bounded_semantics="Microsoft documents X/Y/Z thread-dimension outputs and a UINT total thread count; the three output pointers are marked optional in the documentation."},
        @{name="GetRequiresFlags";vtable_index=21;documentation_id="GetRequiresFlags";bounded_semantics="Microsoft documents a UINT64 bitset describing shader requirement flags."}
    )
    acquisition_documentation_id="D3DReflect-Output"
    excluded_semantics=@(
        "No reflection object acquisition, method call, output contents, error behavior, internal implementation, threading behavior, or descriptor/data lifetime is claimed.",
        "Pointer-returning child reflection methods are captured as ABI declarations but excluded from the selected subset; their ownership/lifetime is not qualified here.",
        "D3DReflect is documented as the acquisition API but is not called by this milestone."
    )
    raw_method_docs=@($Docs|ForEach-Object {$_.id})
    no_runtime_reflection=$true
}
$provenance=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-source-provenance/1";status="MICROSOFT_SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    captured_utc=$Started.ToString("o");sdk_include_version=$SdkVersion
    runner_image=@{runner_os=$env:RUNNER_OS;runner_arch=$env:RUNNER_ARCH;image_os=$env:ImageOS;image_version=$env:ImageVersion;os_caption=$os.Caption;os_version=$os.Version;os_build=$os.BuildNumber;os_architecture=$os.OSArchitecture;github_sha=$env:GITHUB_SHA;github_ref=$env:GITHUB_REF;run_id=$env:GITHUB_RUN_ID;run_attempt=$env:GITHUB_RUN_ATTEMPT}
    selected_headers=@($Headers);source_spans=@($spanList);documentation_snapshots=@($Docs)
    immutable_predecessors=@(
        @{milestone="DG-0.2B.1";source_sha="41698202aa2de0f0e0b11cd73e8f8f09f4fb58e7";artifact_id="16073760561";artifact_bytes=639092;artifact_sha256="3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0";manifest_records=24;zip_entries=32},
        @{milestone="DG-0.2B.2";source_sha="f750696c13e9c7b67461d67dfcb93f1923985bec";artifact_id="16076343609";artifact_bytes=297747;artifact_sha256="668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2";manifest_records=22;zip_entries=23},
        @{milestone="DG-0.2B.3";source_sha="ace6f1f9b80977effce5c35ed939142aa622ff0a";artifact_id="16079838043";artifact_bytes=514122;artifact_sha256="404bfc80d71ac0b62dc3e92cc52e51a94b1764d8f1e121ebd22a7722ef6d2cfe";manifest_records=18;zip_entries=19},
        @{milestone="DG-0.2B.4";source_sha="0600c952bfc30c30486473ed4efb692b0f828991";artifact_id="16083880212";artifact_bytes=778683;artifact_sha256="9f96a807fc7df482ff4be73194d2661571ce289808f83d144f20c99391f1468a";manifest_records=37;zip_entries=38}
    )
    capture_limits=@("Exact installed Microsoft Windows SDK headers only; no SDK installation or third-party header mirror.","Official Microsoft Learn pages captured read-only with complete response bytes, status, timestamp, excerpts and digests.","No compiler, DLL load, COM activation, D3DReflect call, reflection method, QueryInterface, callback or runtime vtable read.")
}
$diff=[Text.StringBuilder]::new()
[void]$diff.AppendLine("# DG-0.2B.5 — ID3D11ShaderReflection declaration and vtable reconciliation")
[void]$diff.AppendLine()
[void]$diff.AppendLine("Status: source/documentation candidate; independent verification and downloaded artifact inspection pending.")
[void]$diff.AppendLine("Source SHA: $env:GITHUB_SHA. SDK: $SdkVersion. Runner: $($os.Caption) build $($os.BuildNumber), AMD64.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Identity")
[void]$diff.AppendLine("IID_ID3D11ShaderReflection = $canonical. Native field-order bytes: $nativeHex. The exact Microsoft header's SDK-version variability warning is preserved.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Interface and vtable")
[void]$diff.AppendLine("DECLARE_INTERFACE_(ID3D11ShaderReflection, IUnknown) derives from IUnknown in the C++ basetyps.h branch. The first three explicit STDMETHOD entries redeclare QueryInterface/AddRef/Release and occupy inherited slots 0–2; 19 additional methods occupy slots 3–21.")
[void]$diff.AppendLine("The C macro branch builds an interface object with lpVtbl and a function-pointer vtable from the same declaration body. Its method order is identical. Total: 22 slots × 8 bytes = 176-byte AMD64 vtable pointer array.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Complete method list")
foreach($m in $methodRecords){[void]$diff.AppendLine(("{0,2}: {1} — {2}" -f $m.index,$m.name,$m.return_type))}
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Initial documented ABI subset")
[void]$diff.AppendLine("Selected, source-indexed methods: GetDesc (3), GetResourceBindingDesc (6), GetThreadGroupSize (20), GetRequiresFlags (21). All other methods are captured and ABI-listed but not in the initial selected subset.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Excluded")
[void]$diff.AppendLine("No runtime acquisition/invocation, no returned child-interface ownership/lifetime claim, no output descriptor lifetime claim, no implementation/loader guarantee, no engine/runtime/import/executable changes.")
$unresolved=@"
# DG-0.2B.5 unresolved and excluded scope

No known unresolved IID, base-interface, method-order, C/C++ macro-correspondence, method-index or selected-method signature fact remains in the proposed source-backed ABI scope, subject to the independent verifier and external ZIP inspection.

Explicit exclusions:
- This is a declaration/vtable contract only. It does not qualify D3DReflect runtime behavior, reflection output contents, method failure conditions, concurrency or implementation behavior.
- The selected subset is GetDesc, GetResourceBindingDesc, GetThreadGroupSize and GetRequiresFlags. All other methods are captured in the full source inventory but are not selected for initial use in this milestone.
- Ownership/lifetime of pointer-returning child-reflection methods and the validity/lifetime of descriptor/data beyond caller-managed storage are not claimed.
- No reflection object was created and no method, QueryInterface, callback, D3DCompiler function or runtime vtable was accessed.

The source candidate cannot be accepted until the separate verifier passes and the downloaded package is re-inspected against GitHub's artifact digest, ZIP CRC and complete non-self-referential manifest.
"@
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-Declaration.json") $declaration
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-VTable.json") $vtable
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-Methods.json") $methods
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-IID.json") $iidObject
WriteJson (Join-Path $Out "DG-0.2B.5-Reflection-Semantics.json") $semantics
WriteJson (Join-Path $Out "DG-0.2B.5-SourceProvenance.json") $provenance
WriteText (Join-Path $Out "DG-0.2B.5-DeclarationDiff.md") $diff.ToString()
WriteText (Join-Path $Out "DG-0.2B.5-Unresolved.md") $unresolved
Log "Captured $($Headers.Count) Microsoft SDK headers, $($spanList.Count) exact source spans, $($Docs.Count) official Microsoft Learn pages."
Log "IID=$canonical; methods=$($methodRecords.Count); base overrides=3; direct methods=19; AMD64 vtable bytes=$($methodRecords.Count*8)."
Log "Selected ABI subset: $(@($selected|ForEach-Object {$_.name}) -join ', ')."
WriteText (Join-Path $Out "DG-0.2B.5-Run.log") (($Log -join $NL)+$NL)
if($methodRecords.Count -ne 22 -or $spanList.Count -lt 17 -or $Docs.Count -ne $methodDocSpecs.Count){throw "B.5 source capture counts unexpected."}
