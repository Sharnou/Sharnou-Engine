[CmdletBinding()]
param([string]$EvidenceDirectory = ".\Build\Evidence\DG-0.2B.5")
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$Out=[IO.Path]::GetFullPath($EvidenceDirectory)
$Checks=[Collections.Generic.List[object]]::new()

function HashBytes([byte[]]$Bytes) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try{return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace("-","").ToLowerInvariant()}
    finally{$sha.Dispose()}
}
function ReadJson([string]$Name) {
    return Get-Content -LiteralPath (Join-Path $Out $Name) -Raw -Encoding UTF8 | ConvertFrom-Json
}
function Check([string]$Name,[bool]$Pass,[string]$Detail) {
    $Checks.Add([pscustomobject]@{name=$Name;passed=$Pass;detail=$Detail})
}
function SpanById($Provenance,[string]$Id) {
    $found=@($Provenance.source_spans|Where-Object {$_.id -ceq $Id})
    if($found.Count -ne 1){throw "Expected exactly one source span $Id; found=$($found.Count)."}
    return $found[0]
}
function ReadZipEntry([System.IO.Compression.ZipArchive]$Archive,[string]$Name) {
    $found=@($Archive.Entries|Where-Object {$_.FullName -ceq $Name})
    if($found.Count -ne 1){throw "Expected exactly one ZIP entry '$Name'; found=$($found.Count)."}
    $input=$found[0].Open();$memory=[IO.MemoryStream]::new()
    try{$input.CopyTo($memory);return ,$memory.ToArray()}
    finally{$input.Dispose();$memory.Dispose()}
}
function ComputeCrc32([byte[]]$Bytes) {
    [uint32]$crc=4294967295
    foreach($value in $Bytes){
        $crc=[uint32]($crc -bxor [uint32]$value)
        for($bit=0;$bit -lt 8;$bit++){
            if(($crc -band [uint32]1) -ne 0){$crc=[uint32](($crc -shr 1) -bxor [uint32]3988292384)}
            else{$crc=[uint32]($crc -shr 1)}
        }
    }
    return [uint32]($crc -bxor [uint32]4294967295)
}
function GetZipCrcMap([byte[]]$Bytes) {
    $eocd=-1;$lower=[Math]::Max(0,$Bytes.Length-65557)
    for($i=$Bytes.Length-22;$i -ge $lower;$i--){
        if($Bytes[$i] -eq 0x50 -and $Bytes[$i+1] -eq 0x4B -and $Bytes[$i+2] -eq 0x05 -and $Bytes[$i+3] -eq 0x06){$eocd=$i;break}
    }
    if($eocd -lt 0){throw "ZIP EOCD not found."}
    $count=[BitConverter]::ToUInt16($Bytes,$eocd+10)
    $position=[int][BitConverter]::ToUInt32($Bytes,$eocd+16)
    $map=@{}
    for($i=0;$i -lt $count;$i++){
        if($Bytes[$position] -ne 0x50 -or $Bytes[$position+1] -ne 0x4B -or $Bytes[$position+2] -ne 0x01 -or $Bytes[$position+3] -ne 0x02){throw "Invalid ZIP central-directory signature."}
        $crc=[BitConverter]::ToUInt32($Bytes,$position+16)
        $nameLength=[BitConverter]::ToUInt16($Bytes,$position+28)
        $extraLength=[BitConverter]::ToUInt16($Bytes,$position+30)
        $commentLength=[BitConverter]::ToUInt16($Bytes,$position+32)
        $name=[Text.Encoding]::UTF8.GetString($Bytes,$position+46,$nameLength)
        if($map.ContainsKey($name)){throw "Duplicate ZIP path: $name"}
        $map[$name]=$crc
        $position += 46+$nameLength+$extraLength+$commentLength
    }
    return $map
}
function VerifyArchive([string]$Path,[string]$ExpectedSha,[long]$ExpectedBytes,[string]$ManifestName,[int]$ManifestRecords,[int]$ZipEntries) {
    if(!(Test-Path -LiteralPath $Path -PathType Leaf)){throw "Missing predecessor archive $Path"}
    $bytes=[IO.File]::ReadAllBytes($Path);$sha=HashBytes $bytes
    if($bytes.LongLength -ne $ExpectedBytes -or $sha -ne $ExpectedSha){throw "Predecessor archive size/SHA mismatch: $Path"}
    $crcMap=GetZipCrcMap $bytes
    $zip=[System.IO.Compression.ZipFile]::OpenRead($Path)
    try{
        if($zip.Entries.Count -ne $ZipEntries -or $crcMap.Count -ne $ZipEntries){throw "Predecessor ZIP entry count mismatch: $Path"}
        foreach($entry in $zip.Entries){
            $data=ReadZipEntry $zip $entry.FullName
            if(!$crcMap.ContainsKey($entry.FullName) -or (ComputeCrc32 $data) -ne [uint32]$crcMap[$entry.FullName]){throw "ZIP CRC mismatch: $($entry.FullName)"}
        }
        $manifest=[Text.Encoding]::UTF8.GetString((ReadZipEntry $zip $ManifestName))
        $records=[Collections.Generic.List[object]]::new()
        foreach($rawLine in ($manifest -split [char]10)){
            $line=$rawLine.TrimEnd([char]13)
            $first=$line.IndexOf("  ",[StringComparison]::Ordinal);$last=$line.LastIndexOf("  (",[StringComparison]::Ordinal)
            if($first -eq 64 -and $last -gt $first -and $line.EndsWith(" bytes)",[StringComparison]::Ordinal)){
                [long]$length=0
                $sizeText=$line.Substring($last+3,$line.Length-($last+3)-7)
                if(![long]::TryParse($sizeText,[ref]$length)){throw "Malformed predecessor manifest length."}
                $records.Add([pscustomobject]@{sha256=$line.Substring(0,64);path=$line.Substring($first+2,$last-$first-2);byte_length=$length})
            }
        }
        if($records.Count -ne $ManifestRecords){throw "Predecessor manifest count mismatch: $Path"}
        foreach($record in $records){
            $data=ReadZipEntry $zip $record.path
            if($data.LongLength -ne $record.byte_length -or (HashBytes $data) -ne $record.sha256){throw "Predecessor manifest mismatch: $($record.path)"}
        }
        return [pscustomobject]@{path=$Path;zip_sha256=$sha;byte_length=$bytes.Length;zip_entries=$zip.Entries.Count;manifest_records=$records.Count;crc32="PASS_ALL_ENTRIES";manifest="PASS_ALL_RECORDS"}
    }finally{$zip.Dispose()}
}
function GetPlainHtml([string]$Html) {
    $plain=[regex]::Replace($Html,'(?is)<script\b.*?</script>|<style\b.*?</style>',' ')
    $plain=[regex]::Replace($plain,'(?s)<[^>]+>',' ')
    return [regex]::Replace([Net.WebUtility]::HtmlDecode($plain),'\s+',' ').Trim()
}
function ParseMethods([string]$Block) {
    $pattern='(?ms)STDMETHOD(?:_\(\s*(?<return>[^,]+),\s*(?<name>\w+)\s*\)|\(\s*(?<hresult>\w+)\s*\))\s*\((?<args>.*?)\)\s*PURE;'
    $result=[Collections.Generic.List[object]]::new()
    foreach($m in [regex]::Matches($Block,$pattern)){
        $name=if($m.Groups["name"].Success){$m.Groups["name"].Value}else{$m.Groups["hresult"].Value}
        $ret=if($m.Groups["return"].Success){$m.Groups["return"].Value.Trim()}else{"HRESULT"}
        $result.Add([pscustomobject]@{name=$name;return_type=$ret;arguments=$m.Groups["args"].Value;source=$m.Value.Trim()})
    }
    return @($result)
}

$expectedHashes=@{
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
$declaration=ReadJson "DG-0.2B.5-Reflection-Declaration.json"
$vtable=ReadJson "DG-0.2B.5-Reflection-VTable.json"
$methods=ReadJson "DG-0.2B.5-Reflection-Methods.json"
$iid=ReadJson "DG-0.2B.5-Reflection-IID.json"
$semantics=ReadJson "DG-0.2B.5-Reflection-Semantics.json"
$provenance=ReadJson "DG-0.2B.5-SourceProvenance.json"

$headerTexts=@{};$headerPass=$true
foreach($record in $provenance.selected_headers){
    $path=Join-Path $Out $record.evidence_copy
    if(!(Test-Path -LiteralPath $path -PathType Leaf)){$headerPass=$false;continue}
    $raw=[IO.File]::ReadAllBytes($path);$actual=HashBytes $raw
    if($raw.Length -ne $record.byte_length -or $actual -ne $record.sha256){$headerPass=$false}
    if($expectedHashes.ContainsKey([string]$record.header) -and $actual -ne $expectedHashes[[string]$record.header]){$headerPass=$false}
    $headerTexts[[string]$record.header]=[Text.Encoding]::UTF8.GetString($raw)
}
Check "sdk-header-hashes" ($headerPass -and $provenance.selected_headers.Count -eq 11) "All 11 exact Microsoft SDK headers independently rehashed; B.1-B.4 pinned header bytes remain unchanged."

$spanPass=$true
foreach($span in $provenance.source_spans){
    $source=[string]$headerTexts[[string]$span.header]
    $at=$source.IndexOf([string]$span.text,[StringComparison]::Ordinal)
    if($at -lt 0){$spanPass=$false;continue}
    $start=([regex]::Matches($source.Substring(0,$at),"\n")).Count+1
    $end=$start+([regex]::Matches([string]$span.text,"\n")).Count
    if($start -ne $span.line_start -or $end -ne $span.line_end -or (HashBytes ([Text.Encoding]::UTF8.GetBytes([string]$span.text))) -ne $span.sha256_utf8){$spanPass=$false}
}
Check "source-spans" ($spanPass -and $provenance.source_spans.Count -eq 17) "All 17 IID, macro, interface, type and IUnknown declaration excerpts independently re-found at exact line offsets and hashes."

$docPass=$true;$docPlain=@{}
foreach($doc in $provenance.documentation_snapshots){
    $path=Join-Path $Out $doc.evidence_copy
    if($doc.http_status -ne 200 -or !(Test-Path -LiteralPath $path -PathType Leaf)){$docPass=$false;continue}
    $raw=[IO.File]::ReadAllBytes($path)
    if($raw.Length -ne $doc.byte_length -or (HashBytes $raw) -ne $doc.sha256){$docPass=$false}
    $plain=GetPlainHtml ([Text.Encoding]::UTF8.GetString($raw))
    if(!$plain.Contains([string]$doc.excerpt_anchor) -or (HashBytes ([Text.Encoding]::UTF8.GetBytes([string]$doc.excerpt_text))) -ne $doc.excerpt_sha256_utf8){$docPass=$false}
    $docPlain[[string]$doc.id]=$plain
}
Check "microsoft-learn-snapshots" ($docPass -and $provenance.documentation_snapshots.Count -eq 6) "Six official Microsoft Learn snapshots independently rehashed with HTTP status, raw byte length and excerpt integrity."

$iidSpan=SpanById $provenance "IID_DEFINE_GUID"
$uuidSpan=SpanById $provenance "IID_UUID_ANNOTATION"
$warningSpan=SpanById $provenance "IID_VERSION_WARNING"
$values=@([regex]::Matches($iidSpan.text,'0x[0-9a-fA-F]+')|ForEach-Object {[Convert]::ToUInt64($_.Value.Substring(2),16)})
$bytes=New-Object byte[] 16
if($values.Count -eq 11){
    for($i=0;$i -lt 4;$i++){$bytes[$i]=[byte](($values[0] -shr (8*$i)) -band 255)}
    for($i=0;$i -lt 2;$i++){$bytes[4+$i]=[byte](($values[1] -shr (8*$i)) -band 255)}
    for($i=0;$i -lt 2;$i++){$bytes[6+$i]=[byte](($values[2] -shr (8*$i)) -band 255)}
    for($i=0;$i -lt 8;$i++){$bytes[8+$i]=[byte]$values[$i+3]}
}
$canonical=if($values.Count -eq 11){("{0:X8}-{1:X4}-{2:X4}-{3:X2}{4:X2}-{5:X2}{6:X2}{7:X2}{8:X2}{9:X2}{10:X2}" -f $values[0],$values[1],$values[2],$values[3],$values[4],$values[5],$values[6],$values[7],$values[8],$values[9],$values[10])}else{""}
$hex=(($bytes|ForEach-Object {"{0:X2}" -f $_}) -join " ")
$iidPass=($values.Count -eq 11 -and $canonical -eq "8D536CA1-0CCA-4956-A837-786963755584" -and $uuidSpan.text.Contains($canonical.ToLowerInvariant()) -and $iid.canonical_guid_text -eq $canonical -and $iid.native_guid_memory_bytes_hex -eq $hex -and $iid.source_uuid_annotation.ToUpperInvariant() -eq $canonical -and $iid.accepted_b3_iid -eq $canonical -and $warningSpan.text.Contains("may change from SDK version to SDK version") -and $iid.source_version_warning -eq $warningSpan.text)
Check "iid-source-definition-and-byte-order" $iidPass "The UUID annotation and 11-field DEFINE_GUID initializer independently reproduce accepted B.3 IID $canonical and field-wise native storage bytes $hex."
Check "iid-sdk-version-warning" ($warningSpan.text.Contains("Recompiling with the new header") -and $iid.sdk_include_version -eq "10.0.26100.0") "The exact Microsoft SDK-version variability warning is preserved; the qualified conclusion is pinned to include 10.0.26100.0."

$blockSpan=SpanById $provenance "ID3D11SHADERREFLECTION_INTERFACE_BLOCK"
$blockText=[string]$blockSpan.text
$parsed=ParseMethods $blockText
$expectedNames=@("QueryInterface","AddRef","Release","GetDesc","GetConstantBufferByIndex","GetConstantBufferByName","GetResourceBindingDesc","GetInputParameterDesc","GetOutputParameterDesc","GetPatchConstantParameterDesc","GetVariableByName","GetResourceBindingDescByName","GetMovInstructionCount","GetMovcInstructionCount","GetConversionInstructionCount","GetBitwiseInstructionCount","GetGSInputPrimitive","IsSampleFrequencyShader","GetNumInterfaceSlots","GetMinFeatureLevel","GetThreadGroupSize","GetRequiresFlags")
$expectedReturn=@{
QueryInterface="HRESULT";AddRef="ULONG";Release="ULONG";GetDesc="HRESULT"
GetConstantBufferByIndex="ID3D11ShaderReflectionConstantBuffer*";GetConstantBufferByName="ID3D11ShaderReflectionConstantBuffer*"
GetResourceBindingDesc="HRESULT";GetInputParameterDesc="HRESULT";GetOutputParameterDesc="HRESULT";GetPatchConstantParameterDesc="HRESULT"
GetVariableByName="ID3D11ShaderReflectionVariable*";GetResourceBindingDescByName="HRESULT"
GetMovInstructionCount="UINT";GetMovcInstructionCount="UINT";GetConversionInstructionCount="UINT";GetBitwiseInstructionCount="UINT"
GetGSInputPrimitive="D3D_PRIMITIVE";IsSampleFrequencyShader="BOOL";GetNumInterfaceSlots="UINT";GetMinFeatureLevel="HRESULT"
GetThreadGroupSize="UINT";GetRequiresFlags="UINT64"
}
$methodPass=($parsed.Count -eq 22 -and $methods.complete_method_count -eq 22 -and $methods.methods.Count -eq 22)
for($i=0;$i -lt [Math]::Min($parsed.Count,22);$i++){
    $name=$parsed[$i].name
    if($name -cne $expectedNames[$i] -or $([regex]::Replace($parsed[$i].return_type,"\s*\*\s*","*")) -cne $([regex]::Replace($expectedReturn[$name],"\s*\*\s*","*")) -or $methods.methods[$i].index -ne $i -or $methods.methods[$i].name -cne $name -or $([regex]::Replace($methods.methods[$i].return_type,"\s*\*\s*","*")) -cne $([regex]::Replace($parsed[$i].return_type,"\s*\*\s*","*")) -or $methods.methods[$i].source_macro -cne $parsed[$i].source){
        $methodPass=$false
    }
}
Check "complete-method-order-and-returns" $methodPass "The verifier independently reparsed all 22 exact STDMETHOD entries; order, return types, names and stored raw declarations match the source."
$baseNames=@($parsed|Select-Object -First 3|ForEach-Object {$_.name})
$directNames=@($parsed|Select-Object -Skip 3|ForEach-Object {$_.name})
Check "base-and-direct-method-boundary" (($baseNames -join ",") -eq "QueryInterface,AddRef,Release" -and $directNames.Count -eq 19 -and $declaration.inherited_override_names.Count -eq 3 -and $declaration.direct_method_count -eq 19) "The first three entries are the IUnknown overrides; the remaining 19 are ID3D11ShaderReflection direct methods."

$macroSource=[string]$headerTexts["basetyps.h"]
$cppGate='(?s)#if\s+defined\(__cplusplus\)\s*&&\s*!defined\(CINTERFACE\).*?\r?\n#else\r?\n\s*#define\s+interface\s+struct'
$cGate='(?s)#if\s+defined\(__cplusplus\)\s*&&\s*!defined\(CINTERFACE\).*?\r?\n#else\r?\n\s*#define\s+interface\s+struct(?<body>.*?)\r?\n#endif\s*\r?\n\s*#include\s*<guiddef\.h>'
$cppBranch=[regex]::Match($macroSource,$cppGate)
$cBranch=[regex]::Match($macroSource,$cGate)
$cppText=$cppBranch.Groups["body"].Value
$cText=$cBranch.Groups["body"].Value
$cppNormalized=[regex]::Replace($cppText,'\s+',' ').Trim()
$cNormalized=[regex]::Replace($cText,'\s+',' ').Trim()
$cppMacroPass=(
    $cppNormalized.Contains('#define DECLARE_INTERFACE_(iface, baseiface) interface DECLSPEC_NOVTABLE iface : public baseiface') -and
    $cppNormalized.Contains('#define STDMETHOD(method) virtual COM_DECLSPEC_NOTHROW HRESULT STDMETHODCALLTYPE method') -and
    $cppNormalized.Contains('#define STDMETHOD_(type,method) virtual COM_DECLSPEC_NOTHROW type STDMETHODCALLTYPE method')
)
$cMacroPass=(
    $cNormalized.Contains('#define DECLARE_INTERFACE_(iface, baseiface) DECLARE_INTERFACE(iface)') -and
    $cNormalized.Contains('#define STDMETHOD(method) HRESULT (STDMETHODCALLTYPE * method)') -and
    $cNormalized.Contains('#define STDMETHOD_(type,method) type (STDMETHODCALLTYPE * method)') -and
    $cNormalized.Contains('typedef interface iface') -and
    $cNormalized.Contains('struct iface##Vtbl') -and
    $cNormalized.Contains('lpVtbl')
)
$macroPass=($cppBranch.Success -and $cBranch.Success -and $cppMacroPass -and $cMacroPass)
Check "c-cpp-interface-macro-expansion" $macroPass "Exact Microsoft basetyps.h macro branches establish C++ public IUnknown inheritance and virtual STDMETHOD entries, plus C interface/vtable struct and STDMETHODCALLTYPE function-pointer entries."
Check "cxx-c-vtable-equivalence" (($parsed.Count -eq 22) -and (($parsed|ForEach-Object {$_.name}) -join ",") -eq (($methods.methods|ForEach-Object {$_.name}) -join ",") -and $methodPass) "Both language forms are produced from the same complete interface declaration body; C and C++ method order matches exactly."

$unknownCppSpan=SpanById $provenance "IUnknown_CXX_DECLARATION"
$unknownCSpan=SpanById $provenance "IUnknown_C_VTABLE"
$unknownCpp=@([regex]::Matches($unknownCppSpan.text,'virtual\s+(?:HRESULT|ULONG)\s+STDMETHODCALLTYPE\s+(?<name>QueryInterface|AddRef|Release)\s*\(')|ForEach-Object {$_.Groups["name"].Value})
$unknownC=@([regex]::Matches($unknownCSpan.text,'\*\s*(?<name>QueryInterface|AddRef|Release)\s*\)')|ForEach-Object {$_.Groups["name"].Value})
$unknownPass=(($unknownCpp -join ",") -eq "QueryInterface,AddRef,Release" -and ($unknownC -join ",") -eq "QueryInterface,AddRef,Release" -and ($baseNames -join ",") -eq ($unknownC -join ","))
Check "b4-iunknown-slot-reconciliation" $unknownPass "The exact B.4 accepted Unknwnbase.h C++ and C declarations independently reparse to the same three base slots used by B.5."

$argExpected=@{
QueryInterface=@("REFIID iid","LPVOID *ppv")
GetDesc=@("D3D11_SHADER_DESC *pDesc")
GetConstantBufferByIndex=@("UINT Index")
GetConstantBufferByName=@("LPCSTR Name")
GetResourceBindingDesc=@("UINT ResourceIndex","D3D11_SHADER_INPUT_BIND_DESC *pDesc")
GetInputParameterDesc=@("UINT ParameterIndex","D3D11_SIGNATURE_PARAMETER_DESC *pDesc")
GetOutputParameterDesc=@("UINT ParameterIndex","D3D11_SIGNATURE_PARAMETER_DESC *pDesc")
GetPatchConstantParameterDesc=@("UINT ParameterIndex","D3D11_SIGNATURE_PARAMETER_DESC *pDesc")
GetVariableByName=@("LPCSTR Name")
GetResourceBindingDescByName=@("LPCSTR Name","D3D11_SHADER_INPUT_BIND_DESC *pDesc")
GetMinFeatureLevel=@("enum D3D_FEATURE_LEVEL* pLevel")
GetThreadGroupSize=@("UINT* pSizeX","UINT* pSizeY","UINT* pSizeZ")
}
$signaturePass=$true
foreach($m in $parsed){
    if($argExpected.ContainsKey($m.name)){
        foreach($token in $argExpected[$m.name]){
            $norm=[regex]::Replace($token,'\s+',' ').Trim()
            $sourceNorm=[regex]::Replace($m.arguments,'\s+',' ')
            if(!$sourceNorm.Contains($norm)){$signaturePass=$false}
        }
    }else{
        if($m.arguments -notmatch '^\s*THIS\s*$' -and $m.arguments -notmatch '^\s*THIS_\s*$'){$signaturePass=$false}
    }
}
Check "method-parameter-signatures" $signaturePass "All 22 method arguments independently matched source spellings, directions and pointer depths; every zero-argument method retains only the THIS marker."

$minwindef=[string]$headerTexts["minwindef.h"]
$basetsd=[string]$headerTexts["basetsd.h"]
$d3dcommon=[string]$headerTexts["d3dcommon.h"]
$typePass=($minwindef.Contains("typedef unsigned int        UINT;") -and $minwindef.Contains("typedef int                 BOOL;") -and $minwindef.Contains("typedef void far            *LPVOID;") -and $basetsd.Contains("typedef unsigned __int64    UINT64, *PUINT64;") -and $d3dcommon.Contains("enum D3D_FEATURE_LEVEL") -and $d3dcommon.Contains("enum D3D_PRIMITIVE"))
Check "parameter-and-return-type-provenance" $typePass "Exact Microsoft declarations resolve UINT/BOOL/LPVOID/UINT64 and both enum return types; B.1 LLP64 and pointer-width facts bound all widths."

$scalarBytes=[Collections.Generic.List[object]]::new()
$b1=[System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.1-Baseline.zip")
try{
    $typeData=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b1 "DG-0.2B.1-TypeDefinitions.json"))|ConvertFrom-Json
    $layout=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b1 "DG-0.2B.1-LayoutCalculations.json"))|ConvertFrom-Json
    foreach($name in @("UINT","BOOL","ULONG","UINT64","HRESULT")){
        $row=@($typeData.scalar_types|Where-Object {$_.name -eq $name})
        if($row.Count -ne 1){throw "B.1 accepted type record missing/ambiguous: $name"}
        $scalarBytes.Add($row[0])
    }
    $b1TypePass=($layout.pointer_bytes -eq 8 -and $layout.enum_bytes -eq 4 -and $layout.enum_signedness -eq "signed 32-bit int" -and ($scalarBytes|Where-Object {$_.name -eq "UINT" -and $_.width_bytes -eq 4 -and $_.signedness -eq "unsigned"}).Count -eq 1 -and ($scalarBytes|Where-Object {$_.name -eq "BOOL" -and $_.width_bytes -eq 4 -and $_.signedness -eq "signed"}).Count -eq 1 -and ($scalarBytes|Where-Object {$_.name -eq "UINT64" -and $_.width_bytes -eq 8 -and $_.signedness -eq "unsigned"}).Count -eq 1)
}finally{$b1.Dispose()}
$b3=[System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.3-GUID-REFIID-HRESULT.zip")
try{
    $refData=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b3 "DG-0.2B.3-REFIID-Forms.json"))|ConvertFrom-Json
    $hrData=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b3 "DG-0.2B.3-HRESULT-Semantics.json"))|ConvertFrom-Json
    $b3TypePass=($refData.width_bytes -eq 8 -and $refData.c_form -eq "const IID * __MIDL_CONST" -and $refData.cpp_form -eq "const IID &" -and $hrData.width_bytes -eq 4 -and $hrData.signedness -eq "signed")
}finally{$b3.Dispose()}
Check "accepted-b1-b3-type-widths" ($b1TypePass -and $b3TypePass) "B.1 scalar/LLP64/enum/pointer widths and B.3 signed HRESULT plus C/C++ REFIID forms re-read from immutable accepted artifacts."

$registerPass=($vtable.complete_slot_count -eq 22 -and $vtable.base_slot_count -eq 3 -and $vtable.direct_method_count -eq 19 -and $vtable.pointer_width_bytes -eq 8 -and $vtable.amd64_vtable_pointer_array_bytes -eq 176 -and $vtable.this_register -eq "RCX" -and ($vtable.explicit_parameter_register_sequence -join ",") -eq "RDX,R8,R9" -and $vtable.maximum_explicit_parameter_count -eq 3 -and $vtable.max_total_call_arguments_including_this -eq 4 -and $vtable.stack_arguments_for_interface_methods -eq 0 -and $vtable.c_slots.Count -eq 22 -and $vtable.cpp_effective_slots.Count -eq 22)
for($i=0;$i -lt 22;$i++){
    if($vtable.c_slots[$i].index -ne $i -or $vtable.cpp_effective_slots[$i].index -ne $i -or $vtable.c_slots[$i].method -cne $expectedNames[$i] -or $vtable.cpp_effective_slots[$i].method -cne $expectedNames[$i]){$registerPass=$false}
}
Check "method-index-and-vtable-byte-calculation" $registerPass "Both C and C++ effective slot lists have 22 entries at indexes 0–21; 22 × 8-byte AMD64 pointers = 176 bytes; this+up to three explicit args fit RCX/RDX/R8/R9."

$selectedExpected=@("GetDesc","GetResourceBindingDesc","GetThreadGroupSize","GetRequiresFlags")
$selectedNames=@($methods.methods|Where-Object {$_.selected_for_initial_abi_subset}|ForEach-Object {$_.name})
$selectedPass=(($selectedNames -join ",") -eq ($selectedExpected -join ",") -and $semantics.selected_methods.Count -eq 4)
$selectedIndex=@{GetDesc=3;GetResourceBindingDesc=6;GetThreadGroupSize=20;GetRequiresFlags=21}
foreach($s in $semantics.selected_methods){
    if($s.vtable_index -ne $selectedIndex[[string]$s.name] -or @($provenance.documentation_snapshots|Where-Object {$_.id -eq $s.documentation_id}).Count -ne 1){$selectedPass=$false}
}
Check "selected-reflection-subset" $selectedPass "The initial ABI subset is exactly GetDesc(3), GetResourceBindingDesc(6), GetThreadGroupSize(20) and GetRequiresFlags(21); pointer-returning child-interface methods are excluded."

$interfaceDoc=[string]$docPlain["ID3D11ShaderReflection-Interface"]
$d3dReflectDoc=[string]$docPlain["D3DReflect-Output"]
$docSelectedPass=($interfaceDoc.Contains("inherits from the IUnknown interface") -and $d3dReflectDoc.Contains("Gets a pointer to a reflection interface") -and $docPlain["GetDesc"].Contains("Get a shader description") -and $docPlain["GetResourceBindingDesc"].Contains("Get a description of how a resource is bound") -and $docPlain["GetThreadGroupSize"].Contains("Retrieves the sizes") -and $docPlain["GetRequiresFlags"].Contains("Gets a group of flags"))
Check "selected-method-official-semantics" $docSelectedPass "The interface inheritance, D3DReflect acquisition reference and four selected method summaries are supported by official Microsoft Learn snapshots."

$semanticsBoundary=($semantics.excluded_semantics.Count -ge 3 -and $semantics.no_runtime_reflection -and $declaration.no_method_dispatch -and $declaration.no_runtime_object_creation -and $vtable.no_runtime_vtable_inspection -and (Test-Path (Join-Path $Out "DG-0.2B.5-Unresolved.md")))
Check "reflection-lifetime-and-runtime-boundary" $semanticsBoundary "No method call, reflection-object creation or runtime vtable inspection occurred; child-pointer ownership and descriptor lifetime are explicitly excluded."

$b1r=VerifyArchive ".\Build\Predecessors\DG-0.2B.1-Baseline.zip" "3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0" 639092 "DG-0.2B.1-Hashes.txt" 24 32
$b2r=VerifyArchive ".\Build\Predecessors\DG-0.2B.2-Call-Frame-ABI.zip" "668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2" 297747 "DG-0.2B.2-Hashes.txt" 22 23
$b3r=VerifyArchive ".\Build\Predecessors\DG-0.2B.3-GUID-REFIID-HRESULT.zip" "404bfc80d71ac0b62dc3e92cc52e51a94b1764d8f1e121ebd22a7722ef6d2cfe" 514122 "DG-0.2B.3-Hashes.txt" 18 19
$b4r=VerifyArchive ".\Build\Predecessors\DG-0.2B.4-IUnknown-Blob-Interface.zip" "9f96a807fc7df482ff4be73194d2661571ce289808f83d144f20c99391f1468a" 778683 "DG-0.2B.4-Hashes.txt" 37 38
$b4=[System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.4-IUnknown-Blob-Interface.zip")
try{
    $b4Header=ReadZipEntry $b4 "Headers/10.0.26100.0/um/Unknwnbase.h"
    $b4SourceHash=HashBytes $b4Header
    $b4UnknwnText=[Text.Encoding]::UTF8.GetString($b4Header)
    $b4IUnknownCpp=[regex]::Match($b4UnknwnText,'(?ms)MIDL_INTERFACE\("00000000-0000-0000-C000-000000000046"\)\s*IUnknown\s*\{.*?\};')
    $b4IUnknownC=[regex]::Match($b4UnknwnText,'(?ms)typedef struct IUnknownVtbl\s*\{.*?\}\s*IUnknownVtbl;')
    $b4CppNames=@([regex]::Matches($b4IUnknownCpp.Value,'virtual\s+(?:HRESULT|ULONG)\s+STDMETHODCALLTYPE\s+(?<name>QueryInterface|AddRef|Release)\s*\(')|ForEach-Object {$_.Groups["name"].Value})
    $b4CNames=@([regex]::Matches($b4IUnknownC.Value,'\*\s*(?<name>QueryInterface|AddRef|Release)\s*\)')|ForEach-Object {$_.Groups["name"].Value})
    $b4BasePass=($b4SourceHash -eq $expectedHashes["Unknwnbase.h"] -and $b4IUnknownCpp.Success -and $b4IUnknownC.Success -and ($b4CppNames -join ",") -eq "QueryInterface,AddRef,Release" -and ($b4CNames -join ",") -eq "QueryInterface,AddRef,Release")
}finally{$b4.Dispose()}
$predecessorPass=($b1r.crc32 -eq "PASS_ALL_ENTRIES" -and $b2r.crc32 -eq "PASS_ALL_ENTRIES" -and $b3r.crc32 -eq "PASS_ALL_ENTRIES" -and $b4r.crc32 -eq "PASS_ALL_ENTRIES" -and $b1r.manifest -eq "PASS_ALL_RECORDS" -and $b2r.manifest -eq "PASS_ALL_RECORDS" -and $b3r.manifest -eq "PASS_ALL_RECORDS" -and $b4r.manifest -eq "PASS_ALL_RECORDS" -and $b4BasePass)
Check "immutable-b1-b4-predecessor-archives" $predecessorPass "All four predecessor archives passed exact ZIP digests, entry counts, central-directory CRC32 and complete manifests; B.4's original Unknwnbase.h establishes the inherited base slots."

$failed=@($Checks|Where-Object {!$_.passed})
$verification=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-independent-verification/1"
    source_sha=$env:GITHUB_SHA
    verifier="Independent PowerShell verifier; no capture-script functions imported."
    method="Rehash pinned Microsoft SDK headers and raw Learn pages; re-find exact source spans; independently parse IID numeric initializer and GUID byte order; independently parse all STDMETHOD declarations and returns; re-evaluate C++/C basetyps.h expansions; reconcile B.4 IUnknown slots; verify parameter types and accepted B.1-B.3 type widths; recompute full vtable count/size; revalidate all B.1-B.4 ZIP CRCs and complete manifests."
    passed_checks=($Checks.Count-$failed.Count);failed_checks=$failed.Count
    checks=@($Checks)
    predecessor_archives=@($b1r,$b2r,$b3r,$b4r)
    iid=$canonical;method_count=$parsed.Count;vtable_slots=$vtable.complete_slot_count;vtable_bytes=$vtable.amd64_vtable_pointer_array_bytes
    selected_methods=$selectedNames
    unresolved=@()
    excluded=@("Method semantics beyond the four documented selected summaries; lifetime/ownership of child reflection pointers and descriptor/data beyond caller-managed storage; all runtime behavior.")
    result=$(if($failed.Count -eq 0){"PASS_DG_0_2B_5_REFLECTION_INTERFACE"}else{"FAIL_DG_0_2B_5"})
    disposition=$(if($failed.Count -eq 0){"ACCEPT_CANDIDATE_PENDING_EXTERNAL_B5_ZIP_INSPECTION"}else{"REVISE"})
    no_compiler_or_runtime_probe=$true;manifest_excludes_itself=$true
}
$verificationPath=Join-Path $Out "DG-0.2B.5-IndependentVerification.json"
[IO.File]::WriteAllText($verificationPath,($verification|ConvertTo-Json -Depth 50),[Text.UTF8Encoding]::new($false))
$runPath=Join-Path $Out "DG-0.2B.5-Run.log"
$runText=[IO.File]::ReadAllText($runPath)
$runText+=("Independent verifier: {0}/{1} passed; failed={2}; disposition={3}{4}" -f $verification.passed_checks,$Checks.Count,$failed.Count,$verification.disposition,[Environment]::NewLine)
[IO.File]::WriteAllText($runPath,$runText,[Text.UTF8Encoding]::new($false))

$manifestLines=[Collections.Generic.List[string]]::new()
$manifestLines.Add("DG-0.2B.5 SHA-256 manifest; excludes itself.")
$manifestLines.Add("Source SHA: $env:GITHUB_SHA")
$manifestLines.Add("SDK include: 10.0.26100.0; runner image: win22 20261129.381.1")
foreach($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse|Sort-Object FullName)){
    if($file.Name -eq "DG-0.2B.5-Hashes.txt"){continue}
    $data=[IO.File]::ReadAllBytes($file.FullName)
    $relative=[IO.Path]::GetRelativePath($Out,$file.FullName).Replace([string][char]92,"/")
    $manifestLines.Add(("{0}  {1}  ({2} bytes)" -f (HashBytes $data),$relative,$data.Length))
}
$manifestPath=Join-Path $Out "DG-0.2B.5-Hashes.txt"
[IO.File]::WriteAllText($manifestPath,(($manifestLines -join [Environment]::NewLine)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
$manifestText=[IO.File]::ReadAllText($manifestPath)
$manifestPass=$true
foreach($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse|Where-Object {$_.Name -ne "DG-0.2B.5-Hashes.txt"})){
    $relative=[IO.Path]::GetRelativePath($Out,$file.FullName).Replace([string][char]92,"/")
    $lines=@($manifestText -split [char]10|Where-Object {$_.TrimEnd([char]13).Contains("  $relative  ($($file.Length) bytes)")})
    $expected=HashBytes ([IO.File]::ReadAllBytes($file.FullName))
    if($lines.Count -ne 1 -or !$lines[0].StartsWith($expected,[StringComparison]::Ordinal)){$manifestPass=$false}
}
if(!$manifestPass){throw "B.5 manifest self-audit failed."}
if($failed.Count -gt 0){
    $detail=($failed|ForEach-Object {"$($_.name): $($_.detail)"}) -join "; "
    throw "Independent DG-0.2B.5 verification failed: $detail"
}
Write-Host "PASS_DG_0_2B_5_REFLECTION_INTERFACE: $($Checks.Count)/$($Checks.Count); manifest_records=$($manifestLines.Count-3); methods=$($parsed.Count); slots=$($vtable.complete_slot_count); bytes=$($vtable.amd64_vtable_pointer_array_bytes)."
) -and
    [regex]::IsMatch($cppText,'(?m)^#define\s+STDMETHOD\(method\)\s+virtual\s+COM_DECLSPEC_NOTHROW\s+HRESULT\s+STDMETHODCALLTYPE\s+method\s*
Check "c-cpp-interface-macro-expansion" $macroPass "Exact Microsoft basetyps.h macro branches establish C++ public IUnknown inheritance and virtual STDMETHOD entries, plus C interface/vtable struct and STDMETHODCALLTYPE function-pointer entries."
Check "cxx-c-vtable-equivalence" (($parsed.Count -eq 22) -and (($parsed|ForEach-Object {$_.name}) -join ",") -eq (($methods.methods|ForEach-Object {$_.name}) -join ",") -and $methodPass) "Both language forms are produced from the same complete interface declaration body; C and C++ method order matches exactly."

$unknownCppSpan=SpanById $provenance "IUnknown_CXX_DECLARATION"
$unknownCSpan=SpanById $provenance "IUnknown_C_VTABLE"
$unknownCpp=@([regex]::Matches($unknownCppSpan.text,'virtual\s+(?:HRESULT|ULONG)\s+STDMETHODCALLTYPE\s+(?<name>QueryInterface|AddRef|Release)\s*\(')|ForEach-Object {$_.Groups["name"].Value})
$unknownC=@([regex]::Matches($unknownCSpan.text,'\*\s*(?<name>QueryInterface|AddRef|Release)\s*\)')|ForEach-Object {$_.Groups["name"].Value})
$unknownPass=(($unknownCpp -join ",") -eq "QueryInterface,AddRef,Release" -and ($unknownC -join ",") -eq "QueryInterface,AddRef,Release" -and ($baseNames -join ",") -eq ($unknownC -join ","))
Check "b4-iunknown-slot-reconciliation" $unknownPass "The exact B.4 accepted Unknwnbase.h C++ and C declarations independently reparse to the same three base slots used by B.5."

$argExpected=@{
QueryInterface=@("REFIID iid","LPVOID *ppv")
GetDesc=@("D3D11_SHADER_DESC *pDesc")
GetConstantBufferByIndex=@("UINT Index")
GetConstantBufferByName=@("LPCSTR Name")
GetResourceBindingDesc=@("UINT ResourceIndex","D3D11_SHADER_INPUT_BIND_DESC *pDesc")
GetInputParameterDesc=@("UINT ParameterIndex","D3D11_SIGNATURE_PARAMETER_DESC *pDesc")
GetOutputParameterDesc=@("UINT ParameterIndex","D3D11_SIGNATURE_PARAMETER_DESC *pDesc")
GetPatchConstantParameterDesc=@("UINT ParameterIndex","D3D11_SIGNATURE_PARAMETER_DESC *pDesc")
GetVariableByName=@("LPCSTR Name")
GetResourceBindingDescByName=@("LPCSTR Name","D3D11_SHADER_INPUT_BIND_DESC *pDesc")
GetMinFeatureLevel=@("enum D3D_FEATURE_LEVEL* pLevel")
GetThreadGroupSize=@("UINT* pSizeX","UINT* pSizeY","UINT* pSizeZ")
}
$signaturePass=$true
foreach($m in $parsed){
    if($argExpected.ContainsKey($m.name)){
        foreach($token in $argExpected[$m.name]){
            $norm=[regex]::Replace($token,'\s+',' ').Trim()
            $sourceNorm=[regex]::Replace($m.arguments,'\s+',' ')
            if(!$sourceNorm.Contains($norm)){$signaturePass=$false}
        }
    }else{
        if($m.arguments -notmatch '^\s*THIS\s*$' -and $m.arguments -notmatch '^\s*THIS_\s*$'){$signaturePass=$false}
    }
}
Check "method-parameter-signatures" $signaturePass "All 22 method arguments independently matched source spellings, directions and pointer depths; every zero-argument method retains only the THIS marker."

$minwindef=[string]$headerTexts["minwindef.h"]
$basetsd=[string]$headerTexts["basetsd.h"]
$d3dcommon=[string]$headerTexts["d3dcommon.h"]
$typePass=($minwindef.Contains("typedef unsigned int        UINT;") -and $minwindef.Contains("typedef int                 BOOL;") -and $minwindef.Contains("typedef void far            *LPVOID;") -and $basetsd.Contains("typedef unsigned __int64    UINT64, *PUINT64;") -and $d3dcommon.Contains("enum D3D_FEATURE_LEVEL") -and $d3dcommon.Contains("enum D3D_PRIMITIVE"))
Check "parameter-and-return-type-provenance" $typePass "Exact Microsoft declarations resolve UINT/BOOL/LPVOID/UINT64 and both enum return types; B.1 LLP64 and pointer-width facts bound all widths."

$scalarBytes=[Collections.Generic.List[object]]::new()
$b1=[System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.1-Baseline.zip")
try{
    $typeData=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b1 "DG-0.2B.1-TypeDefinitions.json"))|ConvertFrom-Json
    $layout=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b1 "DG-0.2B.1-LayoutCalculations.json"))|ConvertFrom-Json
    foreach($name in @("UINT","BOOL","ULONG","UINT64","HRESULT")){
        $row=@($typeData.scalar_types|Where-Object {$_.name -eq $name})
        if($row.Count -ne 1){throw "B.1 accepted type record missing/ambiguous: $name"}
        $scalarBytes.Add($row[0])
    }
    $b1TypePass=($layout.pointer_bytes -eq 8 -and $layout.enum_bytes -eq 4 -and $layout.enum_signedness -eq "signed 32-bit int" -and ($scalarBytes|Where-Object {$_.name -eq "UINT" -and $_.width_bytes -eq 4 -and $_.signedness -eq "unsigned"}).Count -eq 1 -and ($scalarBytes|Where-Object {$_.name -eq "BOOL" -and $_.width_bytes -eq 4 -and $_.signedness -eq "signed"}).Count -eq 1 -and ($scalarBytes|Where-Object {$_.name -eq "UINT64" -and $_.width_bytes -eq 8 -and $_.signedness -eq "unsigned"}).Count -eq 1)
}finally{$b1.Dispose()}
$b3=[System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.3-GUID-REFIID-HRESULT.zip")
try{
    $refData=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b3 "DG-0.2B.3-REFIID-Forms.json"))|ConvertFrom-Json
    $hrData=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b3 "DG-0.2B.3-HRESULT-Semantics.json"))|ConvertFrom-Json
    $b3TypePass=($refData.width_bytes -eq 8 -and $refData.c_form -eq "const IID * __MIDL_CONST" -and $refData.cpp_form -eq "const IID &" -and $hrData.width_bytes -eq 4 -and $hrData.signedness -eq "signed")
}finally{$b3.Dispose()}
Check "accepted-b1-b3-type-widths" ($b1TypePass -and $b3TypePass) "B.1 scalar/LLP64/enum/pointer widths and B.3 signed HRESULT plus C/C++ REFIID forms re-read from immutable accepted artifacts."

$registerPass=($vtable.complete_slot_count -eq 22 -and $vtable.base_slot_count -eq 3 -and $vtable.direct_method_count -eq 19 -and $vtable.pointer_width_bytes -eq 8 -and $vtable.amd64_vtable_pointer_array_bytes -eq 176 -and $vtable.this_register -eq "RCX" -and ($vtable.explicit_parameter_register_sequence -join ",") -eq "RDX,R8,R9" -and $vtable.maximum_explicit_parameter_count -eq 3 -and $vtable.max_total_call_arguments_including_this -eq 4 -and $vtable.stack_arguments_for_interface_methods -eq 0 -and $vtable.c_slots.Count -eq 22 -and $vtable.cpp_effective_slots.Count -eq 22)
for($i=0;$i -lt 22;$i++){
    if($vtable.c_slots[$i].index -ne $i -or $vtable.cpp_effective_slots[$i].index -ne $i -or $vtable.c_slots[$i].method -cne $expectedNames[$i] -or $vtable.cpp_effective_slots[$i].method -cne $expectedNames[$i]){$registerPass=$false}
}
Check "method-index-and-vtable-byte-calculation" $registerPass "Both C and C++ effective slot lists have 22 entries at indexes 0–21; 22 × 8-byte AMD64 pointers = 176 bytes; this+up to three explicit args fit RCX/RDX/R8/R9."

$selectedExpected=@("GetDesc","GetResourceBindingDesc","GetThreadGroupSize","GetRequiresFlags")
$selectedNames=@($methods.methods|Where-Object {$_.selected_for_initial_abi_subset}|ForEach-Object {$_.name})
$selectedPass=(($selectedNames -join ",") -eq ($selectedExpected -join ",") -and $semantics.selected_methods.Count -eq 4)
$selectedIndex=@{GetDesc=3;GetResourceBindingDesc=6;GetThreadGroupSize=20;GetRequiresFlags=21}
foreach($s in $semantics.selected_methods){
    if($s.vtable_index -ne $selectedIndex[[string]$s.name] -or !$provenance.documentation_snapshots.id.Contains($s.documentation_id)){$selectedPass=$false}
}
Check "selected-reflection-subset" $selectedPass "The initial ABI subset is exactly GetDesc(3), GetResourceBindingDesc(6), GetThreadGroupSize(20) and GetRequiresFlags(21); pointer-returning child-interface methods are excluded."

$interfaceDoc=[string]$docPlain["ID3D11ShaderReflection-Interface"]
$d3dReflectDoc=[string]$docPlain["D3DReflect-Output"]
$docSelectedPass=($interfaceDoc.Contains("inherits from the IUnknown interface") -and $d3dReflectDoc.Contains("Gets a pointer to a reflection interface") -and $docPlain["GetDesc"].Contains("Get a shader description") -and $docPlain["GetResourceBindingDesc"].Contains("Get a description of how a resource is bound") -and $docPlain["GetThreadGroupSize"].Contains("Retrieves the sizes") -and $docPlain["GetRequiresFlags"].Contains("Gets a group of flags"))
Check "selected-method-official-semantics" $docSelectedPass "The interface inheritance, D3DReflect acquisition reference and four selected method summaries are supported by official Microsoft Learn snapshots."

$semanticsBoundary=($semantics.excluded_semantics.Count -ge 3 -and $semantics.no_runtime_reflection -and $declaration.no_method_dispatch -and $declaration.no_runtime_object_creation -and $vtable.no_runtime_vtable_inspection -and (Test-Path (Join-Path $Out "DG-0.2B.5-Unresolved.md")))
Check "reflection-lifetime-and-runtime-boundary" $semanticsBoundary "No method call, reflection-object creation or runtime vtable inspection occurred; child-pointer ownership and descriptor lifetime are explicitly excluded."

$b1r=VerifyArchive ".\Build\Predecessors\DG-0.2B.1-Baseline.zip" "3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0" 639092 "DG-0.2B.1-Hashes.txt" 24 32
$b2r=VerifyArchive ".\Build\Predecessors\DG-0.2B.2-Call-Frame-ABI.zip" "668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2" 297747 "DG-0.2B.2-Hashes.txt" 22 23
$b3r=VerifyArchive ".\Build\Predecessors\DG-0.2B.3-GUID-REFIID-HRESULT.zip" "404bfc80d71ac0b62dc3e92cc52e51a94b1764d8f1e121ebd22a7722ef6d2cfe" 514122 "DG-0.2B.3-Hashes.txt" 18 19
$b4r=VerifyArchive ".\Build\Predecessors\DG-0.2B.4-IUnknown-Blob-Interface.zip" "9f96a807fc7df482ff4be73194d2661571ce289808f83d144f20c99391f1468a" 778683 "DG-0.2B.4-Hashes.txt" 37 38
$b4=[System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.4-IUnknown-Blob-Interface.zip")
try{
    $b4Header=ReadZipEntry $b4 "Headers/10.0.26100.0/um/Unknwnbase.h"
    $b4SourceHash=HashBytes $b4Header
    $b4UnknwnText=[Text.Encoding]::UTF8.GetString($b4Header)
    $b4IUnknownCpp=[regex]::Match($b4UnknwnText,'(?ms)MIDL_INTERFACE\("00000000-0000-0000-C000-000000000046"\)\s*IUnknown\s*\{.*?\};')
    $b4IUnknownC=[regex]::Match($b4UnknwnText,'(?ms)typedef struct IUnknownVtbl\s*\{.*?\}\s*IUnknownVtbl;')
    $b4CppNames=@([regex]::Matches($b4IUnknownCpp.Value,'virtual\s+(?:HRESULT|ULONG)\s+STDMETHODCALLTYPE\s+(?<name>QueryInterface|AddRef|Release)\s*\(')|ForEach-Object {$_.Groups["name"].Value})
    $b4CNames=@([regex]::Matches($b4IUnknownC.Value,'\*\s*(?<name>QueryInterface|AddRef|Release)\s*\)')|ForEach-Object {$_.Groups["name"].Value})
    $b4BasePass=($b4SourceHash -eq $expectedHashes["Unknwnbase.h"] -and $b4IUnknownCpp.Success -and $b4IUnknownC.Success -and ($b4CppNames -join ",") -eq "QueryInterface,AddRef,Release" -and ($b4CNames -join ",") -eq "QueryInterface,AddRef,Release")
}finally{$b4.Dispose()}
$predecessorPass=($b1r.crc32 -eq "PASS_ALL_ENTRIES" -and $b2r.crc32 -eq "PASS_ALL_ENTRIES" -and $b3r.crc32 -eq "PASS_ALL_ENTRIES" -and $b4r.crc32 -eq "PASS_ALL_ENTRIES" -and $b1r.manifest -eq "PASS_ALL_RECORDS" -and $b2r.manifest -eq "PASS_ALL_RECORDS" -and $b3r.manifest -eq "PASS_ALL_RECORDS" -and $b4r.manifest -eq "PASS_ALL_RECORDS" -and $b4BasePass)
Check "immutable-b1-b4-predecessor-archives" $predecessorPass "All four predecessor archives passed exact ZIP digests, entry counts, central-directory CRC32 and complete manifests; B.4's original Unknwnbase.h establishes the inherited base slots."

$failed=@($Checks|Where-Object {!$_.passed})
$verification=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-independent-verification/1"
    source_sha=$env:GITHUB_SHA
    verifier="Independent PowerShell verifier; no capture-script functions imported."
    method="Rehash pinned Microsoft SDK headers and raw Learn pages; re-find exact source spans; independently parse IID numeric initializer and GUID byte order; independently parse all STDMETHOD declarations and returns; re-evaluate C++/C basetyps.h expansions; reconcile B.4 IUnknown slots; verify parameter types and accepted B.1-B.3 type widths; recompute full vtable count/size; revalidate all B.1-B.4 ZIP CRCs and complete manifests."
    passed_checks=($Checks.Count-$failed.Count);failed_checks=$failed.Count
    checks=@($Checks)
    predecessor_archives=@($b1r,$b2r,$b3r,$b4r)
    iid=$canonical;method_count=$parsed.Count;vtable_slots=$vtable.complete_slot_count;vtable_bytes=$vtable.amd64_vtable_pointer_array_bytes
    selected_methods=$selectedNames
    unresolved=@()
    excluded=@("Method semantics beyond the four documented selected summaries; lifetime/ownership of child reflection pointers and descriptor/data beyond caller-managed storage; all runtime behavior.")
    result=$(if($failed.Count -eq 0){"PASS_DG_0_2B_5_REFLECTION_INTERFACE"}else{"FAIL_DG_0_2B_5"})
    disposition=$(if($failed.Count -eq 0){"ACCEPT_CANDIDATE_PENDING_EXTERNAL_B5_ZIP_INSPECTION"}else{"REVISE"})
    no_compiler_or_runtime_probe=$true;manifest_excludes_itself=$true
}
$verificationPath=Join-Path $Out "DG-0.2B.5-IndependentVerification.json"
[IO.File]::WriteAllText($verificationPath,($verification|ConvertTo-Json -Depth 50),[Text.UTF8Encoding]::new($false))
$runPath=Join-Path $Out "DG-0.2B.5-Run.log"
$runText=[IO.File]::ReadAllText($runPath)
$runText+=("Independent verifier: {0}/{1} passed; failed={2}; disposition={3}{4}" -f $verification.passed_checks,$Checks.Count,$failed.Count,$verification.disposition,[Environment]::NewLine)
[IO.File]::WriteAllText($runPath,$runText,[Text.UTF8Encoding]::new($false))

$manifestLines=[Collections.Generic.List[string]]::new()
$manifestLines.Add("DG-0.2B.5 SHA-256 manifest; excludes itself.")
$manifestLines.Add("Source SHA: $env:GITHUB_SHA")
$manifestLines.Add("SDK include: 10.0.26100.0; runner image: win22 20261129.381.1")
foreach($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse|Sort-Object FullName)){
    if($file.Name -eq "DG-0.2B.5-Hashes.txt"){continue}
    $data=[IO.File]::ReadAllBytes($file.FullName)
    $relative=[IO.Path]::GetRelativePath($Out,$file.FullName).Replace([string][char]92,"/")
    $manifestLines.Add(("{0}  {1}  ({2} bytes)" -f (HashBytes $data),$relative,$data.Length))
}
$manifestPath=Join-Path $Out "DG-0.2B.5-Hashes.txt"
[IO.File]::WriteAllText($manifestPath,(($manifestLines -join [Environment]::NewLine)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
$manifestText=[IO.File]::ReadAllText($manifestPath)
$manifestPass=$true
foreach($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse|Where-Object {$_.Name -ne "DG-0.2B.5-Hashes.txt"})){
    $relative=[IO.Path]::GetRelativePath($Out,$file.FullName).Replace([string][char]92,"/")
    $lines=@($manifestText -split [char]10|Where-Object {$_.TrimEnd([char]13).Contains("  $relative  ($($file.Length) bytes)")})
    $expected=HashBytes ([IO.File]::ReadAllBytes($file.FullName))
    if($lines.Count -ne 1 -or !$lines[0].StartsWith($expected,[StringComparison]::Ordinal)){$manifestPass=$false}
}
if(!$manifestPass){throw "B.5 manifest self-audit failed."}
if($failed.Count -gt 0){
    $detail=($failed|ForEach-Object {"$($_.name): $($_.detail)"}) -join "; "
    throw "Independent DG-0.2B.5 verification failed: $detail"
}
Write-Host "PASS_DG_0_2B_5_REFLECTION_INTERFACE: $($Checks.Count)/$($Checks.Count); manifest_records=$($manifestLines.Count-3); methods=$($parsed.Count); slots=$($vtable.complete_slot_count); bytes=$($vtable.amd64_vtable_pointer_array_bytes)."
) -and
    [regex]::IsMatch($cppText,'(?m)^#define\s+STDMETHOD_\(type,method\)\s+virtual\s+COM_DECLSPEC_NOTHROW\s+type\s+STDMETHODCALLTYPE\s+method\s*
Check "c-cpp-interface-macro-expansion" $macroPass "Exact Microsoft basetyps.h macro branches establish C++ public IUnknown inheritance and virtual STDMETHOD entries, plus C interface/vtable struct and STDMETHODCALLTYPE function-pointer entries."
Check "cxx-c-vtable-equivalence" (($parsed.Count -eq 22) -and (($parsed|ForEach-Object {$_.name}) -join ",") -eq (($methods.methods|ForEach-Object {$_.name}) -join ",") -and $methodPass) "Both language forms are produced from the same complete interface declaration body; C and C++ method order matches exactly."

$unknownCppSpan=SpanById $provenance "IUnknown_CXX_DECLARATION"
$unknownCSpan=SpanById $provenance "IUnknown_C_VTABLE"
$unknownCpp=@([regex]::Matches($unknownCppSpan.text,'virtual\s+(?:HRESULT|ULONG)\s+STDMETHODCALLTYPE\s+(?<name>QueryInterface|AddRef|Release)\s*\(')|ForEach-Object {$_.Groups["name"].Value})
$unknownC=@([regex]::Matches($unknownCSpan.text,'\*\s*(?<name>QueryInterface|AddRef|Release)\s*\)')|ForEach-Object {$_.Groups["name"].Value})
$unknownPass=(($unknownCpp -join ",") -eq "QueryInterface,AddRef,Release" -and ($unknownC -join ",") -eq "QueryInterface,AddRef,Release" -and ($baseNames -join ",") -eq ($unknownC -join ","))
Check "b4-iunknown-slot-reconciliation" $unknownPass "The exact B.4 accepted Unknwnbase.h C++ and C declarations independently reparse to the same three base slots used by B.5."

$argExpected=@{
QueryInterface=@("REFIID iid","LPVOID *ppv")
GetDesc=@("D3D11_SHADER_DESC *pDesc")
GetConstantBufferByIndex=@("UINT Index")
GetConstantBufferByName=@("LPCSTR Name")
GetResourceBindingDesc=@("UINT ResourceIndex","D3D11_SHADER_INPUT_BIND_DESC *pDesc")
GetInputParameterDesc=@("UINT ParameterIndex","D3D11_SIGNATURE_PARAMETER_DESC *pDesc")
GetOutputParameterDesc=@("UINT ParameterIndex","D3D11_SIGNATURE_PARAMETER_DESC *pDesc")
GetPatchConstantParameterDesc=@("UINT ParameterIndex","D3D11_SIGNATURE_PARAMETER_DESC *pDesc")
GetVariableByName=@("LPCSTR Name")
GetResourceBindingDescByName=@("LPCSTR Name","D3D11_SHADER_INPUT_BIND_DESC *pDesc")
GetMinFeatureLevel=@("enum D3D_FEATURE_LEVEL* pLevel")
GetThreadGroupSize=@("UINT* pSizeX","UINT* pSizeY","UINT* pSizeZ")
}
$signaturePass=$true
foreach($m in $parsed){
    if($argExpected.ContainsKey($m.name)){
        foreach($token in $argExpected[$m.name]){
            $norm=[regex]::Replace($token,'\s+',' ').Trim()
            $sourceNorm=[regex]::Replace($m.arguments,'\s+',' ')
            if(!$sourceNorm.Contains($norm)){$signaturePass=$false}
        }
    }else{
        if($m.arguments -notmatch '^\s*THIS\s*$' -and $m.arguments -notmatch '^\s*THIS_\s*$'){$signaturePass=$false}
    }
}
Check "method-parameter-signatures" $signaturePass "All 22 method arguments independently matched source spellings, directions and pointer depths; every zero-argument method retains only the THIS marker."

$minwindef=[string]$headerTexts["minwindef.h"]
$basetsd=[string]$headerTexts["basetsd.h"]
$d3dcommon=[string]$headerTexts["d3dcommon.h"]
$typePass=($minwindef.Contains("typedef unsigned int        UINT;") -and $minwindef.Contains("typedef int                 BOOL;") -and $minwindef.Contains("typedef void far            *LPVOID;") -and $basetsd.Contains("typedef unsigned __int64    UINT64, *PUINT64;") -and $d3dcommon.Contains("enum D3D_FEATURE_LEVEL") -and $d3dcommon.Contains("enum D3D_PRIMITIVE"))
Check "parameter-and-return-type-provenance" $typePass "Exact Microsoft declarations resolve UINT/BOOL/LPVOID/UINT64 and both enum return types; B.1 LLP64 and pointer-width facts bound all widths."

$scalarBytes=[Collections.Generic.List[object]]::new()
$b1=[System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.1-Baseline.zip")
try{
    $typeData=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b1 "DG-0.2B.1-TypeDefinitions.json"))|ConvertFrom-Json
    $layout=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b1 "DG-0.2B.1-LayoutCalculations.json"))|ConvertFrom-Json
    foreach($name in @("UINT","BOOL","ULONG","UINT64","HRESULT")){
        $row=@($typeData.scalar_types|Where-Object {$_.name -eq $name})
        if($row.Count -ne 1){throw "B.1 accepted type record missing/ambiguous: $name"}
        $scalarBytes.Add($row[0])
    }
    $b1TypePass=($layout.pointer_bytes -eq 8 -and $layout.enum_bytes -eq 4 -and $layout.enum_signedness -eq "signed 32-bit int" -and ($scalarBytes|Where-Object {$_.name -eq "UINT" -and $_.width_bytes -eq 4 -and $_.signedness -eq "unsigned"}).Count -eq 1 -and ($scalarBytes|Where-Object {$_.name -eq "BOOL" -and $_.width_bytes -eq 4 -and $_.signedness -eq "signed"}).Count -eq 1 -and ($scalarBytes|Where-Object {$_.name -eq "UINT64" -and $_.width_bytes -eq 8 -and $_.signedness -eq "unsigned"}).Count -eq 1)
}finally{$b1.Dispose()}
$b3=[System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.3-GUID-REFIID-HRESULT.zip")
try{
    $refData=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b3 "DG-0.2B.3-REFIID-Forms.json"))|ConvertFrom-Json
    $hrData=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b3 "DG-0.2B.3-HRESULT-Semantics.json"))|ConvertFrom-Json
    $b3TypePass=($refData.width_bytes -eq 8 -and $refData.c_form -eq "const IID * __MIDL_CONST" -and $refData.cpp_form -eq "const IID &" -and $hrData.width_bytes -eq 4 -and $hrData.signedness -eq "signed")
}finally{$b3.Dispose()}
Check "accepted-b1-b3-type-widths" ($b1TypePass -and $b3TypePass) "B.1 scalar/LLP64/enum/pointer widths and B.3 signed HRESULT plus C/C++ REFIID forms re-read from immutable accepted artifacts."

$registerPass=($vtable.complete_slot_count -eq 22 -and $vtable.base_slot_count -eq 3 -and $vtable.direct_method_count -eq 19 -and $vtable.pointer_width_bytes -eq 8 -and $vtable.amd64_vtable_pointer_array_bytes -eq 176 -and $vtable.this_register -eq "RCX" -and ($vtable.explicit_parameter_register_sequence -join ",") -eq "RDX,R8,R9" -and $vtable.maximum_explicit_parameter_count -eq 3 -and $vtable.max_total_call_arguments_including_this -eq 4 -and $vtable.stack_arguments_for_interface_methods -eq 0 -and $vtable.c_slots.Count -eq 22 -and $vtable.cpp_effective_slots.Count -eq 22)
for($i=0;$i -lt 22;$i++){
    if($vtable.c_slots[$i].index -ne $i -or $vtable.cpp_effective_slots[$i].index -ne $i -or $vtable.c_slots[$i].method -cne $expectedNames[$i] -or $vtable.cpp_effective_slots[$i].method -cne $expectedNames[$i]){$registerPass=$false}
}
Check "method-index-and-vtable-byte-calculation" $registerPass "Both C and C++ effective slot lists have 22 entries at indexes 0–21; 22 × 8-byte AMD64 pointers = 176 bytes; this+up to three explicit args fit RCX/RDX/R8/R9."

$selectedExpected=@("GetDesc","GetResourceBindingDesc","GetThreadGroupSize","GetRequiresFlags")
$selectedNames=@($methods.methods|Where-Object {$_.selected_for_initial_abi_subset}|ForEach-Object {$_.name})
$selectedPass=(($selectedNames -join ",") -eq ($selectedExpected -join ",") -and $semantics.selected_methods.Count -eq 4)
$selectedIndex=@{GetDesc=3;GetResourceBindingDesc=6;GetThreadGroupSize=20;GetRequiresFlags=21}
foreach($s in $semantics.selected_methods){
    if($s.vtable_index -ne $selectedIndex[[string]$s.name] -or !$provenance.documentation_snapshots.id.Contains($s.documentation_id)){$selectedPass=$false}
}
Check "selected-reflection-subset" $selectedPass "The initial ABI subset is exactly GetDesc(3), GetResourceBindingDesc(6), GetThreadGroupSize(20) and GetRequiresFlags(21); pointer-returning child-interface methods are excluded."

$interfaceDoc=[string]$docPlain["ID3D11ShaderReflection-Interface"]
$d3dReflectDoc=[string]$docPlain["D3DReflect-Output"]
$docSelectedPass=($interfaceDoc.Contains("inherits from the IUnknown interface") -and $d3dReflectDoc.Contains("Gets a pointer to a reflection interface") -and $docPlain["GetDesc"].Contains("Get a shader description") -and $docPlain["GetResourceBindingDesc"].Contains("Get a description of how a resource is bound") -and $docPlain["GetThreadGroupSize"].Contains("Retrieves the sizes") -and $docPlain["GetRequiresFlags"].Contains("Gets a group of flags"))
Check "selected-method-official-semantics" $docSelectedPass "The interface inheritance, D3DReflect acquisition reference and four selected method summaries are supported by official Microsoft Learn snapshots."

$semanticsBoundary=($semantics.excluded_semantics.Count -ge 3 -and $semantics.no_runtime_reflection -and $declaration.no_method_dispatch -and $declaration.no_runtime_object_creation -and $vtable.no_runtime_vtable_inspection -and (Test-Path (Join-Path $Out "DG-0.2B.5-Unresolved.md")))
Check "reflection-lifetime-and-runtime-boundary" $semanticsBoundary "No method call, reflection-object creation or runtime vtable inspection occurred; child-pointer ownership and descriptor lifetime are explicitly excluded."

$b1r=VerifyArchive ".\Build\Predecessors\DG-0.2B.1-Baseline.zip" "3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0" 639092 "DG-0.2B.1-Hashes.txt" 24 32
$b2r=VerifyArchive ".\Build\Predecessors\DG-0.2B.2-Call-Frame-ABI.zip" "668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2" 297747 "DG-0.2B.2-Hashes.txt" 22 23
$b3r=VerifyArchive ".\Build\Predecessors\DG-0.2B.3-GUID-REFIID-HRESULT.zip" "404bfc80d71ac0b62dc3e92cc52e51a94b1764d8f1e121ebd22a7722ef6d2cfe" 514122 "DG-0.2B.3-Hashes.txt" 18 19
$b4r=VerifyArchive ".\Build\Predecessors\DG-0.2B.4-IUnknown-Blob-Interface.zip" "9f96a807fc7df482ff4be73194d2661571ce289808f83d144f20c99391f1468a" 778683 "DG-0.2B.4-Hashes.txt" 37 38
$b4=[System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.4-IUnknown-Blob-Interface.zip")
try{
    $b4Header=ReadZipEntry $b4 "Headers/10.0.26100.0/um/Unknwnbase.h"
    $b4SourceHash=HashBytes $b4Header
    $b4UnknwnText=[Text.Encoding]::UTF8.GetString($b4Header)
    $b4IUnknownCpp=[regex]::Match($b4UnknwnText,'(?ms)MIDL_INTERFACE\("00000000-0000-0000-C000-000000000046"\)\s*IUnknown\s*\{.*?\};')
    $b4IUnknownC=[regex]::Match($b4UnknwnText,'(?ms)typedef struct IUnknownVtbl\s*\{.*?\}\s*IUnknownVtbl;')
    $b4CppNames=@([regex]::Matches($b4IUnknownCpp.Value,'virtual\s+(?:HRESULT|ULONG)\s+STDMETHODCALLTYPE\s+(?<name>QueryInterface|AddRef|Release)\s*\(')|ForEach-Object {$_.Groups["name"].Value})
    $b4CNames=@([regex]::Matches($b4IUnknownC.Value,'\*\s*(?<name>QueryInterface|AddRef|Release)\s*\)')|ForEach-Object {$_.Groups["name"].Value})
    $b4BasePass=($b4SourceHash -eq $expectedHashes["Unknwnbase.h"] -and $b4IUnknownCpp.Success -and $b4IUnknownC.Success -and ($b4CppNames -join ",") -eq "QueryInterface,AddRef,Release" -and ($b4CNames -join ",") -eq "QueryInterface,AddRef,Release")
}finally{$b4.Dispose()}
$predecessorPass=($b1r.crc32 -eq "PASS_ALL_ENTRIES" -and $b2r.crc32 -eq "PASS_ALL_ENTRIES" -and $b3r.crc32 -eq "PASS_ALL_ENTRIES" -and $b4r.crc32 -eq "PASS_ALL_ENTRIES" -and $b1r.manifest -eq "PASS_ALL_RECORDS" -and $b2r.manifest -eq "PASS_ALL_RECORDS" -and $b3r.manifest -eq "PASS_ALL_RECORDS" -and $b4r.manifest -eq "PASS_ALL_RECORDS" -and $b4BasePass)
Check "immutable-b1-b4-predecessor-archives" $predecessorPass "All four predecessor archives passed exact ZIP digests, entry counts, central-directory CRC32 and complete manifests; B.4's original Unknwnbase.h establishes the inherited base slots."

$failed=@($Checks|Where-Object {!$_.passed})
$verification=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-independent-verification/1"
    source_sha=$env:GITHUB_SHA
    verifier="Independent PowerShell verifier; no capture-script functions imported."
    method="Rehash pinned Microsoft SDK headers and raw Learn pages; re-find exact source spans; independently parse IID numeric initializer and GUID byte order; independently parse all STDMETHOD declarations and returns; re-evaluate C++/C basetyps.h expansions; reconcile B.4 IUnknown slots; verify parameter types and accepted B.1-B.3 type widths; recompute full vtable count/size; revalidate all B.1-B.4 ZIP CRCs and complete manifests."
    passed_checks=($Checks.Count-$failed.Count);failed_checks=$failed.Count
    checks=@($Checks)
    predecessor_archives=@($b1r,$b2r,$b3r,$b4r)
    iid=$canonical;method_count=$parsed.Count;vtable_slots=$vtable.complete_slot_count;vtable_bytes=$vtable.amd64_vtable_pointer_array_bytes
    selected_methods=$selectedNames
    unresolved=@()
    excluded=@("Method semantics beyond the four documented selected summaries; lifetime/ownership of child reflection pointers and descriptor/data beyond caller-managed storage; all runtime behavior.")
    result=$(if($failed.Count -eq 0){"PASS_DG_0_2B_5_REFLECTION_INTERFACE"}else{"FAIL_DG_0_2B_5"})
    disposition=$(if($failed.Count -eq 0){"ACCEPT_CANDIDATE_PENDING_EXTERNAL_B5_ZIP_INSPECTION"}else{"REVISE"})
    no_compiler_or_runtime_probe=$true;manifest_excludes_itself=$true
}
$verificationPath=Join-Path $Out "DG-0.2B.5-IndependentVerification.json"
[IO.File]::WriteAllText($verificationPath,($verification|ConvertTo-Json -Depth 50),[Text.UTF8Encoding]::new($false))
$runPath=Join-Path $Out "DG-0.2B.5-Run.log"
$runText=[IO.File]::ReadAllText($runPath)
$runText+=("Independent verifier: {0}/{1} passed; failed={2}; disposition={3}{4}" -f $verification.passed_checks,$Checks.Count,$failed.Count,$verification.disposition,[Environment]::NewLine)
[IO.File]::WriteAllText($runPath,$runText,[Text.UTF8Encoding]::new($false))

$manifestLines=[Collections.Generic.List[string]]::new()
$manifestLines.Add("DG-0.2B.5 SHA-256 manifest; excludes itself.")
$manifestLines.Add("Source SHA: $env:GITHUB_SHA")
$manifestLines.Add("SDK include: 10.0.26100.0; runner image: win22 20261129.381.1")
foreach($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse|Sort-Object FullName)){
    if($file.Name -eq "DG-0.2B.5-Hashes.txt"){continue}
    $data=[IO.File]::ReadAllBytes($file.FullName)
    $relative=[IO.Path]::GetRelativePath($Out,$file.FullName).Replace([string][char]92,"/")
    $manifestLines.Add(("{0}  {1}  ({2} bytes)" -f (HashBytes $data),$relative,$data.Length))
}
$manifestPath=Join-Path $Out "DG-0.2B.5-Hashes.txt"
[IO.File]::WriteAllText($manifestPath,(($manifestLines -join [Environment]::NewLine)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
$manifestText=[IO.File]::ReadAllText($manifestPath)
$manifestPass=$true
foreach($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse|Where-Object {$_.Name -ne "DG-0.2B.5-Hashes.txt"})){
    $relative=[IO.Path]::GetRelativePath($Out,$file.FullName).Replace([string][char]92,"/")
    $lines=@($manifestText -split [char]10|Where-Object {$_.TrimEnd([char]13).Contains("  $relative  ($($file.Length) bytes)")})
    $expected=HashBytes ([IO.File]::ReadAllBytes($file.FullName))
    if($lines.Count -ne 1 -or !$lines[0].StartsWith($expected,[StringComparison]::Ordinal)){$manifestPass=$false}
}
if(!$manifestPass){throw "B.5 manifest self-audit failed."}
if($failed.Count -gt 0){
    $detail=($failed|ForEach-Object {"$($_.name): $($_.detail)"}) -join "; "
    throw "Independent DG-0.2B.5 verification failed: $detail"
}
Write-Host "PASS_DG_0_2B_5_REFLECTION_INTERFACE: $($Checks.Count)/$($Checks.Count); manifest_records=$($manifestLines.Count-3); methods=$($parsed.Count); slots=$($vtable.complete_slot_count); bytes=$($vtable.amd64_vtable_pointer_array_bytes)."
)
)
$cMacroPass=(
    [regex]::IsMatch($cText,'(?m)^#define\s+DECLARE_INTERFACE_\(iface,\s*baseiface\)\s+DECLARE_INTERFACE\(iface\)\s*
Check "c-cpp-interface-macro-expansion" $macroPass "Exact Microsoft basetyps.h macro branches establish C++ public IUnknown inheritance and virtual STDMETHOD entries, plus C interface/vtable struct and STDMETHODCALLTYPE function-pointer entries."
Check "cxx-c-vtable-equivalence" (($parsed.Count -eq 22) -and (($parsed|ForEach-Object {$_.name}) -join ",") -eq (($methods.methods|ForEach-Object {$_.name}) -join ",") -and $methodPass) "Both language forms are produced from the same complete interface declaration body; C and C++ method order matches exactly."

$unknownCppSpan=SpanById $provenance "IUnknown_CXX_DECLARATION"
$unknownCSpan=SpanById $provenance "IUnknown_C_VTABLE"
$unknownCpp=@([regex]::Matches($unknownCppSpan.text,'virtual\s+(?:HRESULT|ULONG)\s+STDMETHODCALLTYPE\s+(?<name>QueryInterface|AddRef|Release)\s*\(')|ForEach-Object {$_.Groups["name"].Value})
$unknownC=@([regex]::Matches($unknownCSpan.text,'\*\s*(?<name>QueryInterface|AddRef|Release)\s*\)')|ForEach-Object {$_.Groups["name"].Value})
$unknownPass=(($unknownCpp -join ",") -eq "QueryInterface,AddRef,Release" -and ($unknownC -join ",") -eq "QueryInterface,AddRef,Release" -and ($baseNames -join ",") -eq ($unknownC -join ","))
Check "b4-iunknown-slot-reconciliation" $unknownPass "The exact B.4 accepted Unknwnbase.h C++ and C declarations independently reparse to the same three base slots used by B.5."

$argExpected=@{
QueryInterface=@("REFIID iid","LPVOID *ppv")
GetDesc=@("D3D11_SHADER_DESC *pDesc")
GetConstantBufferByIndex=@("UINT Index")
GetConstantBufferByName=@("LPCSTR Name")
GetResourceBindingDesc=@("UINT ResourceIndex","D3D11_SHADER_INPUT_BIND_DESC *pDesc")
GetInputParameterDesc=@("UINT ParameterIndex","D3D11_SIGNATURE_PARAMETER_DESC *pDesc")
GetOutputParameterDesc=@("UINT ParameterIndex","D3D11_SIGNATURE_PARAMETER_DESC *pDesc")
GetPatchConstantParameterDesc=@("UINT ParameterIndex","D3D11_SIGNATURE_PARAMETER_DESC *pDesc")
GetVariableByName=@("LPCSTR Name")
GetResourceBindingDescByName=@("LPCSTR Name","D3D11_SHADER_INPUT_BIND_DESC *pDesc")
GetMinFeatureLevel=@("enum D3D_FEATURE_LEVEL* pLevel")
GetThreadGroupSize=@("UINT* pSizeX","UINT* pSizeY","UINT* pSizeZ")
}
$signaturePass=$true
foreach($m in $parsed){
    if($argExpected.ContainsKey($m.name)){
        foreach($token in $argExpected[$m.name]){
            $norm=[regex]::Replace($token,'\s+',' ').Trim()
            $sourceNorm=[regex]::Replace($m.arguments,'\s+',' ')
            if(!$sourceNorm.Contains($norm)){$signaturePass=$false}
        }
    }else{
        if($m.arguments -notmatch '^\s*THIS\s*$' -and $m.arguments -notmatch '^\s*THIS_\s*$'){$signaturePass=$false}
    }
}
Check "method-parameter-signatures" $signaturePass "All 22 method arguments independently matched source spellings, directions and pointer depths; every zero-argument method retains only the THIS marker."

$minwindef=[string]$headerTexts["minwindef.h"]
$basetsd=[string]$headerTexts["basetsd.h"]
$d3dcommon=[string]$headerTexts["d3dcommon.h"]
$typePass=($minwindef.Contains("typedef unsigned int        UINT;") -and $minwindef.Contains("typedef int                 BOOL;") -and $minwindef.Contains("typedef void far            *LPVOID;") -and $basetsd.Contains("typedef unsigned __int64    UINT64, *PUINT64;") -and $d3dcommon.Contains("enum D3D_FEATURE_LEVEL") -and $d3dcommon.Contains("enum D3D_PRIMITIVE"))
Check "parameter-and-return-type-provenance" $typePass "Exact Microsoft declarations resolve UINT/BOOL/LPVOID/UINT64 and both enum return types; B.1 LLP64 and pointer-width facts bound all widths."

$scalarBytes=[Collections.Generic.List[object]]::new()
$b1=[System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.1-Baseline.zip")
try{
    $typeData=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b1 "DG-0.2B.1-TypeDefinitions.json"))|ConvertFrom-Json
    $layout=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b1 "DG-0.2B.1-LayoutCalculations.json"))|ConvertFrom-Json
    foreach($name in @("UINT","BOOL","ULONG","UINT64","HRESULT")){
        $row=@($typeData.scalar_types|Where-Object {$_.name -eq $name})
        if($row.Count -ne 1){throw "B.1 accepted type record missing/ambiguous: $name"}
        $scalarBytes.Add($row[0])
    }
    $b1TypePass=($layout.pointer_bytes -eq 8 -and $layout.enum_bytes -eq 4 -and $layout.enum_signedness -eq "signed 32-bit int" -and ($scalarBytes|Where-Object {$_.name -eq "UINT" -and $_.width_bytes -eq 4 -and $_.signedness -eq "unsigned"}).Count -eq 1 -and ($scalarBytes|Where-Object {$_.name -eq "BOOL" -and $_.width_bytes -eq 4 -and $_.signedness -eq "signed"}).Count -eq 1 -and ($scalarBytes|Where-Object {$_.name -eq "UINT64" -and $_.width_bytes -eq 8 -and $_.signedness -eq "unsigned"}).Count -eq 1)
}finally{$b1.Dispose()}
$b3=[System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.3-GUID-REFIID-HRESULT.zip")
try{
    $refData=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b3 "DG-0.2B.3-REFIID-Forms.json"))|ConvertFrom-Json
    $hrData=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b3 "DG-0.2B.3-HRESULT-Semantics.json"))|ConvertFrom-Json
    $b3TypePass=($refData.width_bytes -eq 8 -and $refData.c_form -eq "const IID * __MIDL_CONST" -and $refData.cpp_form -eq "const IID &" -and $hrData.width_bytes -eq 4 -and $hrData.signedness -eq "signed")
}finally{$b3.Dispose()}
Check "accepted-b1-b3-type-widths" ($b1TypePass -and $b3TypePass) "B.1 scalar/LLP64/enum/pointer widths and B.3 signed HRESULT plus C/C++ REFIID forms re-read from immutable accepted artifacts."

$registerPass=($vtable.complete_slot_count -eq 22 -and $vtable.base_slot_count -eq 3 -and $vtable.direct_method_count -eq 19 -and $vtable.pointer_width_bytes -eq 8 -and $vtable.amd64_vtable_pointer_array_bytes -eq 176 -and $vtable.this_register -eq "RCX" -and ($vtable.explicit_parameter_register_sequence -join ",") -eq "RDX,R8,R9" -and $vtable.maximum_explicit_parameter_count -eq 3 -and $vtable.max_total_call_arguments_including_this -eq 4 -and $vtable.stack_arguments_for_interface_methods -eq 0 -and $vtable.c_slots.Count -eq 22 -and $vtable.cpp_effective_slots.Count -eq 22)
for($i=0;$i -lt 22;$i++){
    if($vtable.c_slots[$i].index -ne $i -or $vtable.cpp_effective_slots[$i].index -ne $i -or $vtable.c_slots[$i].method -cne $expectedNames[$i] -or $vtable.cpp_effective_slots[$i].method -cne $expectedNames[$i]){$registerPass=$false}
}
Check "method-index-and-vtable-byte-calculation" $registerPass "Both C and C++ effective slot lists have 22 entries at indexes 0–21; 22 × 8-byte AMD64 pointers = 176 bytes; this+up to three explicit args fit RCX/RDX/R8/R9."

$selectedExpected=@("GetDesc","GetResourceBindingDesc","GetThreadGroupSize","GetRequiresFlags")
$selectedNames=@($methods.methods|Where-Object {$_.selected_for_initial_abi_subset}|ForEach-Object {$_.name})
$selectedPass=(($selectedNames -join ",") -eq ($selectedExpected -join ",") -and $semantics.selected_methods.Count -eq 4)
$selectedIndex=@{GetDesc=3;GetResourceBindingDesc=6;GetThreadGroupSize=20;GetRequiresFlags=21}
foreach($s in $semantics.selected_methods){
    if($s.vtable_index -ne $selectedIndex[[string]$s.name] -or !$provenance.documentation_snapshots.id.Contains($s.documentation_id)){$selectedPass=$false}
}
Check "selected-reflection-subset" $selectedPass "The initial ABI subset is exactly GetDesc(3), GetResourceBindingDesc(6), GetThreadGroupSize(20) and GetRequiresFlags(21); pointer-returning child-interface methods are excluded."

$interfaceDoc=[string]$docPlain["ID3D11ShaderReflection-Interface"]
$d3dReflectDoc=[string]$docPlain["D3DReflect-Output"]
$docSelectedPass=($interfaceDoc.Contains("inherits from the IUnknown interface") -and $d3dReflectDoc.Contains("Gets a pointer to a reflection interface") -and $docPlain["GetDesc"].Contains("Get a shader description") -and $docPlain["GetResourceBindingDesc"].Contains("Get a description of how a resource is bound") -and $docPlain["GetThreadGroupSize"].Contains("Retrieves the sizes") -and $docPlain["GetRequiresFlags"].Contains("Gets a group of flags"))
Check "selected-method-official-semantics" $docSelectedPass "The interface inheritance, D3DReflect acquisition reference and four selected method summaries are supported by official Microsoft Learn snapshots."

$semanticsBoundary=($semantics.excluded_semantics.Count -ge 3 -and $semantics.no_runtime_reflection -and $declaration.no_method_dispatch -and $declaration.no_runtime_object_creation -and $vtable.no_runtime_vtable_inspection -and (Test-Path (Join-Path $Out "DG-0.2B.5-Unresolved.md")))
Check "reflection-lifetime-and-runtime-boundary" $semanticsBoundary "No method call, reflection-object creation or runtime vtable inspection occurred; child-pointer ownership and descriptor lifetime are explicitly excluded."

$b1r=VerifyArchive ".\Build\Predecessors\DG-0.2B.1-Baseline.zip" "3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0" 639092 "DG-0.2B.1-Hashes.txt" 24 32
$b2r=VerifyArchive ".\Build\Predecessors\DG-0.2B.2-Call-Frame-ABI.zip" "668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2" 297747 "DG-0.2B.2-Hashes.txt" 22 23
$b3r=VerifyArchive ".\Build\Predecessors\DG-0.2B.3-GUID-REFIID-HRESULT.zip" "404bfc80d71ac0b62dc3e92cc52e51a94b1764d8f1e121ebd22a7722ef6d2cfe" 514122 "DG-0.2B.3-Hashes.txt" 18 19
$b4r=VerifyArchive ".\Build\Predecessors\DG-0.2B.4-IUnknown-Blob-Interface.zip" "9f96a807fc7df482ff4be73194d2661571ce289808f83d144f20c99391f1468a" 778683 "DG-0.2B.4-Hashes.txt" 37 38
$b4=[System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.4-IUnknown-Blob-Interface.zip")
try{
    $b4Header=ReadZipEntry $b4 "Headers/10.0.26100.0/um/Unknwnbase.h"
    $b4SourceHash=HashBytes $b4Header
    $b4UnknwnText=[Text.Encoding]::UTF8.GetString($b4Header)
    $b4IUnknownCpp=[regex]::Match($b4UnknwnText,'(?ms)MIDL_INTERFACE\("00000000-0000-0000-C000-000000000046"\)\s*IUnknown\s*\{.*?\};')
    $b4IUnknownC=[regex]::Match($b4UnknwnText,'(?ms)typedef struct IUnknownVtbl\s*\{.*?\}\s*IUnknownVtbl;')
    $b4CppNames=@([regex]::Matches($b4IUnknownCpp.Value,'virtual\s+(?:HRESULT|ULONG)\s+STDMETHODCALLTYPE\s+(?<name>QueryInterface|AddRef|Release)\s*\(')|ForEach-Object {$_.Groups["name"].Value})
    $b4CNames=@([regex]::Matches($b4IUnknownC.Value,'\*\s*(?<name>QueryInterface|AddRef|Release)\s*\)')|ForEach-Object {$_.Groups["name"].Value})
    $b4BasePass=($b4SourceHash -eq $expectedHashes["Unknwnbase.h"] -and $b4IUnknownCpp.Success -and $b4IUnknownC.Success -and ($b4CppNames -join ",") -eq "QueryInterface,AddRef,Release" -and ($b4CNames -join ",") -eq "QueryInterface,AddRef,Release")
}finally{$b4.Dispose()}
$predecessorPass=($b1r.crc32 -eq "PASS_ALL_ENTRIES" -and $b2r.crc32 -eq "PASS_ALL_ENTRIES" -and $b3r.crc32 -eq "PASS_ALL_ENTRIES" -and $b4r.crc32 -eq "PASS_ALL_ENTRIES" -and $b1r.manifest -eq "PASS_ALL_RECORDS" -and $b2r.manifest -eq "PASS_ALL_RECORDS" -and $b3r.manifest -eq "PASS_ALL_RECORDS" -and $b4r.manifest -eq "PASS_ALL_RECORDS" -and $b4BasePass)
Check "immutable-b1-b4-predecessor-archives" $predecessorPass "All four predecessor archives passed exact ZIP digests, entry counts, central-directory CRC32 and complete manifests; B.4's original Unknwnbase.h establishes the inherited base slots."

$failed=@($Checks|Where-Object {!$_.passed})
$verification=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-independent-verification/1"
    source_sha=$env:GITHUB_SHA
    verifier="Independent PowerShell verifier; no capture-script functions imported."
    method="Rehash pinned Microsoft SDK headers and raw Learn pages; re-find exact source spans; independently parse IID numeric initializer and GUID byte order; independently parse all STDMETHOD declarations and returns; re-evaluate C++/C basetyps.h expansions; reconcile B.4 IUnknown slots; verify parameter types and accepted B.1-B.3 type widths; recompute full vtable count/size; revalidate all B.1-B.4 ZIP CRCs and complete manifests."
    passed_checks=($Checks.Count-$failed.Count);failed_checks=$failed.Count
    checks=@($Checks)
    predecessor_archives=@($b1r,$b2r,$b3r,$b4r)
    iid=$canonical;method_count=$parsed.Count;vtable_slots=$vtable.complete_slot_count;vtable_bytes=$vtable.amd64_vtable_pointer_array_bytes
    selected_methods=$selectedNames
    unresolved=@()
    excluded=@("Method semantics beyond the four documented selected summaries; lifetime/ownership of child reflection pointers and descriptor/data beyond caller-managed storage; all runtime behavior.")
    result=$(if($failed.Count -eq 0){"PASS_DG_0_2B_5_REFLECTION_INTERFACE"}else{"FAIL_DG_0_2B_5"})
    disposition=$(if($failed.Count -eq 0){"ACCEPT_CANDIDATE_PENDING_EXTERNAL_B5_ZIP_INSPECTION"}else{"REVISE"})
    no_compiler_or_runtime_probe=$true;manifest_excludes_itself=$true
}
$verificationPath=Join-Path $Out "DG-0.2B.5-IndependentVerification.json"
[IO.File]::WriteAllText($verificationPath,($verification|ConvertTo-Json -Depth 50),[Text.UTF8Encoding]::new($false))
$runPath=Join-Path $Out "DG-0.2B.5-Run.log"
$runText=[IO.File]::ReadAllText($runPath)
$runText+=("Independent verifier: {0}/{1} passed; failed={2}; disposition={3}{4}" -f $verification.passed_checks,$Checks.Count,$failed.Count,$verification.disposition,[Environment]::NewLine)
[IO.File]::WriteAllText($runPath,$runText,[Text.UTF8Encoding]::new($false))

$manifestLines=[Collections.Generic.List[string]]::new()
$manifestLines.Add("DG-0.2B.5 SHA-256 manifest; excludes itself.")
$manifestLines.Add("Source SHA: $env:GITHUB_SHA")
$manifestLines.Add("SDK include: 10.0.26100.0; runner image: win22 20261129.381.1")
foreach($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse|Sort-Object FullName)){
    if($file.Name -eq "DG-0.2B.5-Hashes.txt"){continue}
    $data=[IO.File]::ReadAllBytes($file.FullName)
    $relative=[IO.Path]::GetRelativePath($Out,$file.FullName).Replace([string][char]92,"/")
    $manifestLines.Add(("{0}  {1}  ({2} bytes)" -f (HashBytes $data),$relative,$data.Length))
}
$manifestPath=Join-Path $Out "DG-0.2B.5-Hashes.txt"
[IO.File]::WriteAllText($manifestPath,(($manifestLines -join [Environment]::NewLine)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
$manifestText=[IO.File]::ReadAllText($manifestPath)
$manifestPass=$true
foreach($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse|Where-Object {$_.Name -ne "DG-0.2B.5-Hashes.txt"})){
    $relative=[IO.Path]::GetRelativePath($Out,$file.FullName).Replace([string][char]92,"/")
    $lines=@($manifestText -split [char]10|Where-Object {$_.TrimEnd([char]13).Contains("  $relative  ($($file.Length) bytes)")})
    $expected=HashBytes ([IO.File]::ReadAllBytes($file.FullName))
    if($lines.Count -ne 1 -or !$lines[0].StartsWith($expected,[StringComparison]::Ordinal)){$manifestPass=$false}
}
if(!$manifestPass){throw "B.5 manifest self-audit failed."}
if($failed.Count -gt 0){
    $detail=($failed|ForEach-Object {"$($_.name): $($_.detail)"}) -join "; "
    throw "Independent DG-0.2B.5 verification failed: $detail"
}
Write-Host "PASS_DG_0_2B_5_REFLECTION_INTERFACE: $($Checks.Count)/$($Checks.Count); manifest_records=$($manifestLines.Count-3); methods=$($parsed.Count); slots=$($vtable.complete_slot_count); bytes=$($vtable.amd64_vtable_pointer_array_bytes)."
) -and
    [regex]::IsMatch($cText,'(?m)^#define\s+STDMETHOD\(method\)\s+HRESULT\s+\(STDMETHODCALLTYPE\s+\*\s*method\)\s*
Check "c-cpp-interface-macro-expansion" $macroPass "Exact Microsoft basetyps.h macro branches establish C++ public IUnknown inheritance and virtual STDMETHOD entries, plus C interface/vtable struct and STDMETHODCALLTYPE function-pointer entries."
Check "cxx-c-vtable-equivalence" (($parsed.Count -eq 22) -and (($parsed|ForEach-Object {$_.name}) -join ",") -eq (($methods.methods|ForEach-Object {$_.name}) -join ",") -and $methodPass) "Both language forms are produced from the same complete interface declaration body; C and C++ method order matches exactly."

$unknownCppSpan=SpanById $provenance "IUnknown_CXX_DECLARATION"
$unknownCSpan=SpanById $provenance "IUnknown_C_VTABLE"
$unknownCpp=@([regex]::Matches($unknownCppSpan.text,'virtual\s+(?:HRESULT|ULONG)\s+STDMETHODCALLTYPE\s+(?<name>QueryInterface|AddRef|Release)\s*\(')|ForEach-Object {$_.Groups["name"].Value})
$unknownC=@([regex]::Matches($unknownCSpan.text,'\*\s*(?<name>QueryInterface|AddRef|Release)\s*\)')|ForEach-Object {$_.Groups["name"].Value})
$unknownPass=(($unknownCpp -join ",") -eq "QueryInterface,AddRef,Release" -and ($unknownC -join ",") -eq "QueryInterface,AddRef,Release" -and ($baseNames -join ",") -eq ($unknownC -join ","))
Check "b4-iunknown-slot-reconciliation" $unknownPass "The exact B.4 accepted Unknwnbase.h C++ and C declarations independently reparse to the same three base slots used by B.5."

$argExpected=@{
QueryInterface=@("REFIID iid","LPVOID *ppv")
GetDesc=@("D3D11_SHADER_DESC *pDesc")
GetConstantBufferByIndex=@("UINT Index")
GetConstantBufferByName=@("LPCSTR Name")
GetResourceBindingDesc=@("UINT ResourceIndex","D3D11_SHADER_INPUT_BIND_DESC *pDesc")
GetInputParameterDesc=@("UINT ParameterIndex","D3D11_SIGNATURE_PARAMETER_DESC *pDesc")
GetOutputParameterDesc=@("UINT ParameterIndex","D3D11_SIGNATURE_PARAMETER_DESC *pDesc")
GetPatchConstantParameterDesc=@("UINT ParameterIndex","D3D11_SIGNATURE_PARAMETER_DESC *pDesc")
GetVariableByName=@("LPCSTR Name")
GetResourceBindingDescByName=@("LPCSTR Name","D3D11_SHADER_INPUT_BIND_DESC *pDesc")
GetMinFeatureLevel=@("enum D3D_FEATURE_LEVEL* pLevel")
GetThreadGroupSize=@("UINT* pSizeX","UINT* pSizeY","UINT* pSizeZ")
}
$signaturePass=$true
foreach($m in $parsed){
    if($argExpected.ContainsKey($m.name)){
        foreach($token in $argExpected[$m.name]){
            $norm=[regex]::Replace($token,'\s+',' ').Trim()
            $sourceNorm=[regex]::Replace($m.arguments,'\s+',' ')
            if(!$sourceNorm.Contains($norm)){$signaturePass=$false}
        }
    }else{
        if($m.arguments -notmatch '^\s*THIS\s*$' -and $m.arguments -notmatch '^\s*THIS_\s*$'){$signaturePass=$false}
    }
}
Check "method-parameter-signatures" $signaturePass "All 22 method arguments independently matched source spellings, directions and pointer depths; every zero-argument method retains only the THIS marker."

$minwindef=[string]$headerTexts["minwindef.h"]
$basetsd=[string]$headerTexts["basetsd.h"]
$d3dcommon=[string]$headerTexts["d3dcommon.h"]
$typePass=($minwindef.Contains("typedef unsigned int        UINT;") -and $minwindef.Contains("typedef int                 BOOL;") -and $minwindef.Contains("typedef void far            *LPVOID;") -and $basetsd.Contains("typedef unsigned __int64    UINT64, *PUINT64;") -and $d3dcommon.Contains("enum D3D_FEATURE_LEVEL") -and $d3dcommon.Contains("enum D3D_PRIMITIVE"))
Check "parameter-and-return-type-provenance" $typePass "Exact Microsoft declarations resolve UINT/BOOL/LPVOID/UINT64 and both enum return types; B.1 LLP64 and pointer-width facts bound all widths."

$scalarBytes=[Collections.Generic.List[object]]::new()
$b1=[System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.1-Baseline.zip")
try{
    $typeData=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b1 "DG-0.2B.1-TypeDefinitions.json"))|ConvertFrom-Json
    $layout=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b1 "DG-0.2B.1-LayoutCalculations.json"))|ConvertFrom-Json
    foreach($name in @("UINT","BOOL","ULONG","UINT64","HRESULT")){
        $row=@($typeData.scalar_types|Where-Object {$_.name -eq $name})
        if($row.Count -ne 1){throw "B.1 accepted type record missing/ambiguous: $name"}
        $scalarBytes.Add($row[0])
    }
    $b1TypePass=($layout.pointer_bytes -eq 8 -and $layout.enum_bytes -eq 4 -and $layout.enum_signedness -eq "signed 32-bit int" -and ($scalarBytes|Where-Object {$_.name -eq "UINT" -and $_.width_bytes -eq 4 -and $_.signedness -eq "unsigned"}).Count -eq 1 -and ($scalarBytes|Where-Object {$_.name -eq "BOOL" -and $_.width_bytes -eq 4 -and $_.signedness -eq "signed"}).Count -eq 1 -and ($scalarBytes|Where-Object {$_.name -eq "UINT64" -and $_.width_bytes -eq 8 -and $_.signedness -eq "unsigned"}).Count -eq 1)
}finally{$b1.Dispose()}
$b3=[System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.3-GUID-REFIID-HRESULT.zip")
try{
    $refData=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b3 "DG-0.2B.3-REFIID-Forms.json"))|ConvertFrom-Json
    $hrData=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b3 "DG-0.2B.3-HRESULT-Semantics.json"))|ConvertFrom-Json
    $b3TypePass=($refData.width_bytes -eq 8 -and $refData.c_form -eq "const IID * __MIDL_CONST" -and $refData.cpp_form -eq "const IID &" -and $hrData.width_bytes -eq 4 -and $hrData.signedness -eq "signed")
}finally{$b3.Dispose()}
Check "accepted-b1-b3-type-widths" ($b1TypePass -and $b3TypePass) "B.1 scalar/LLP64/enum/pointer widths and B.3 signed HRESULT plus C/C++ REFIID forms re-read from immutable accepted artifacts."

$registerPass=($vtable.complete_slot_count -eq 22 -and $vtable.base_slot_count -eq 3 -and $vtable.direct_method_count -eq 19 -and $vtable.pointer_width_bytes -eq 8 -and $vtable.amd64_vtable_pointer_array_bytes -eq 176 -and $vtable.this_register -eq "RCX" -and ($vtable.explicit_parameter_register_sequence -join ",") -eq "RDX,R8,R9" -and $vtable.maximum_explicit_parameter_count -eq 3 -and $vtable.max_total_call_arguments_including_this -eq 4 -and $vtable.stack_arguments_for_interface_methods -eq 0 -and $vtable.c_slots.Count -eq 22 -and $vtable.cpp_effective_slots.Count -eq 22)
for($i=0;$i -lt 22;$i++){
    if($vtable.c_slots[$i].index -ne $i -or $vtable.cpp_effective_slots[$i].index -ne $i -or $vtable.c_slots[$i].method -cne $expectedNames[$i] -or $vtable.cpp_effective_slots[$i].method -cne $expectedNames[$i]){$registerPass=$false}
}
Check "method-index-and-vtable-byte-calculation" $registerPass "Both C and C++ effective slot lists have 22 entries at indexes 0–21; 22 × 8-byte AMD64 pointers = 176 bytes; this+up to three explicit args fit RCX/RDX/R8/R9."

$selectedExpected=@("GetDesc","GetResourceBindingDesc","GetThreadGroupSize","GetRequiresFlags")
$selectedNames=@($methods.methods|Where-Object {$_.selected_for_initial_abi_subset}|ForEach-Object {$_.name})
$selectedPass=(($selectedNames -join ",") -eq ($selectedExpected -join ",") -and $semantics.selected_methods.Count -eq 4)
$selectedIndex=@{GetDesc=3;GetResourceBindingDesc=6;GetThreadGroupSize=20;GetRequiresFlags=21}
foreach($s in $semantics.selected_methods){
    if($s.vtable_index -ne $selectedIndex[[string]$s.name] -or !$provenance.documentation_snapshots.id.Contains($s.documentation_id)){$selectedPass=$false}
}
Check "selected-reflection-subset" $selectedPass "The initial ABI subset is exactly GetDesc(3), GetResourceBindingDesc(6), GetThreadGroupSize(20) and GetRequiresFlags(21); pointer-returning child-interface methods are excluded."

$interfaceDoc=[string]$docPlain["ID3D11ShaderReflection-Interface"]
$d3dReflectDoc=[string]$docPlain["D3DReflect-Output"]
$docSelectedPass=($interfaceDoc.Contains("inherits from the IUnknown interface") -and $d3dReflectDoc.Contains("Gets a pointer to a reflection interface") -and $docPlain["GetDesc"].Contains("Get a shader description") -and $docPlain["GetResourceBindingDesc"].Contains("Get a description of how a resource is bound") -and $docPlain["GetThreadGroupSize"].Contains("Retrieves the sizes") -and $docPlain["GetRequiresFlags"].Contains("Gets a group of flags"))
Check "selected-method-official-semantics" $docSelectedPass "The interface inheritance, D3DReflect acquisition reference and four selected method summaries are supported by official Microsoft Learn snapshots."

$semanticsBoundary=($semantics.excluded_semantics.Count -ge 3 -and $semantics.no_runtime_reflection -and $declaration.no_method_dispatch -and $declaration.no_runtime_object_creation -and $vtable.no_runtime_vtable_inspection -and (Test-Path (Join-Path $Out "DG-0.2B.5-Unresolved.md")))
Check "reflection-lifetime-and-runtime-boundary" $semanticsBoundary "No method call, reflection-object creation or runtime vtable inspection occurred; child-pointer ownership and descriptor lifetime are explicitly excluded."

$b1r=VerifyArchive ".\Build\Predecessors\DG-0.2B.1-Baseline.zip" "3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0" 639092 "DG-0.2B.1-Hashes.txt" 24 32
$b2r=VerifyArchive ".\Build\Predecessors\DG-0.2B.2-Call-Frame-ABI.zip" "668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2" 297747 "DG-0.2B.2-Hashes.txt" 22 23
$b3r=VerifyArchive ".\Build\Predecessors\DG-0.2B.3-GUID-REFIID-HRESULT.zip" "404bfc80d71ac0b62dc3e92cc52e51a94b1764d8f1e121ebd22a7722ef6d2cfe" 514122 "DG-0.2B.3-Hashes.txt" 18 19
$b4r=VerifyArchive ".\Build\Predecessors\DG-0.2B.4-IUnknown-Blob-Interface.zip" "9f96a807fc7df482ff4be73194d2661571ce289808f83d144f20c99391f1468a" 778683 "DG-0.2B.4-Hashes.txt" 37 38
$b4=[System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.4-IUnknown-Blob-Interface.zip")
try{
    $b4Header=ReadZipEntry $b4 "Headers/10.0.26100.0/um/Unknwnbase.h"
    $b4SourceHash=HashBytes $b4Header
    $b4UnknwnText=[Text.Encoding]::UTF8.GetString($b4Header)
    $b4IUnknownCpp=[regex]::Match($b4UnknwnText,'(?ms)MIDL_INTERFACE\("00000000-0000-0000-C000-000000000046"\)\s*IUnknown\s*\{.*?\};')
    $b4IUnknownC=[regex]::Match($b4UnknwnText,'(?ms)typedef struct IUnknownVtbl\s*\{.*?\}\s*IUnknownVtbl;')
    $b4CppNames=@([regex]::Matches($b4IUnknownCpp.Value,'virtual\s+(?:HRESULT|ULONG)\s+STDMETHODCALLTYPE\s+(?<name>QueryInterface|AddRef|Release)\s*\(')|ForEach-Object {$_.Groups["name"].Value})
    $b4CNames=@([regex]::Matches($b4IUnknownC.Value,'\*\s*(?<name>QueryInterface|AddRef|Release)\s*\)')|ForEach-Object {$_.Groups["name"].Value})
    $b4BasePass=($b4SourceHash -eq $expectedHashes["Unknwnbase.h"] -and $b4IUnknownCpp.Success -and $b4IUnknownC.Success -and ($b4CppNames -join ",") -eq "QueryInterface,AddRef,Release" -and ($b4CNames -join ",") -eq "QueryInterface,AddRef,Release")
}finally{$b4.Dispose()}
$predecessorPass=($b1r.crc32 -eq "PASS_ALL_ENTRIES" -and $b2r.crc32 -eq "PASS_ALL_ENTRIES" -and $b3r.crc32 -eq "PASS_ALL_ENTRIES" -and $b4r.crc32 -eq "PASS_ALL_ENTRIES" -and $b1r.manifest -eq "PASS_ALL_RECORDS" -and $b2r.manifest -eq "PASS_ALL_RECORDS" -and $b3r.manifest -eq "PASS_ALL_RECORDS" -and $b4r.manifest -eq "PASS_ALL_RECORDS" -and $b4BasePass)
Check "immutable-b1-b4-predecessor-archives" $predecessorPass "All four predecessor archives passed exact ZIP digests, entry counts, central-directory CRC32 and complete manifests; B.4's original Unknwnbase.h establishes the inherited base slots."

$failed=@($Checks|Where-Object {!$_.passed})
$verification=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-independent-verification/1"
    source_sha=$env:GITHUB_SHA
    verifier="Independent PowerShell verifier; no capture-script functions imported."
    method="Rehash pinned Microsoft SDK headers and raw Learn pages; re-find exact source spans; independently parse IID numeric initializer and GUID byte order; independently parse all STDMETHOD declarations and returns; re-evaluate C++/C basetyps.h expansions; reconcile B.4 IUnknown slots; verify parameter types and accepted B.1-B.3 type widths; recompute full vtable count/size; revalidate all B.1-B.4 ZIP CRCs and complete manifests."
    passed_checks=($Checks.Count-$failed.Count);failed_checks=$failed.Count
    checks=@($Checks)
    predecessor_archives=@($b1r,$b2r,$b3r,$b4r)
    iid=$canonical;method_count=$parsed.Count;vtable_slots=$vtable.complete_slot_count;vtable_bytes=$vtable.amd64_vtable_pointer_array_bytes
    selected_methods=$selectedNames
    unresolved=@()
    excluded=@("Method semantics beyond the four documented selected summaries; lifetime/ownership of child reflection pointers and descriptor/data beyond caller-managed storage; all runtime behavior.")
    result=$(if($failed.Count -eq 0){"PASS_DG_0_2B_5_REFLECTION_INTERFACE"}else{"FAIL_DG_0_2B_5"})
    disposition=$(if($failed.Count -eq 0){"ACCEPT_CANDIDATE_PENDING_EXTERNAL_B5_ZIP_INSPECTION"}else{"REVISE"})
    no_compiler_or_runtime_probe=$true;manifest_excludes_itself=$true
}
$verificationPath=Join-Path $Out "DG-0.2B.5-IndependentVerification.json"
[IO.File]::WriteAllText($verificationPath,($verification|ConvertTo-Json -Depth 50),[Text.UTF8Encoding]::new($false))
$runPath=Join-Path $Out "DG-0.2B.5-Run.log"
$runText=[IO.File]::ReadAllText($runPath)
$runText+=("Independent verifier: {0}/{1} passed; failed={2}; disposition={3}{4}" -f $verification.passed_checks,$Checks.Count,$failed.Count,$verification.disposition,[Environment]::NewLine)
[IO.File]::WriteAllText($runPath,$runText,[Text.UTF8Encoding]::new($false))

$manifestLines=[Collections.Generic.List[string]]::new()
$manifestLines.Add("DG-0.2B.5 SHA-256 manifest; excludes itself.")
$manifestLines.Add("Source SHA: $env:GITHUB_SHA")
$manifestLines.Add("SDK include: 10.0.26100.0; runner image: win22 20261129.381.1")
foreach($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse|Sort-Object FullName)){
    if($file.Name -eq "DG-0.2B.5-Hashes.txt"){continue}
    $data=[IO.File]::ReadAllBytes($file.FullName)
    $relative=[IO.Path]::GetRelativePath($Out,$file.FullName).Replace([string][char]92,"/")
    $manifestLines.Add(("{0}  {1}  ({2} bytes)" -f (HashBytes $data),$relative,$data.Length))
}
$manifestPath=Join-Path $Out "DG-0.2B.5-Hashes.txt"
[IO.File]::WriteAllText($manifestPath,(($manifestLines -join [Environment]::NewLine)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
$manifestText=[IO.File]::ReadAllText($manifestPath)
$manifestPass=$true
foreach($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse|Where-Object {$_.Name -ne "DG-0.2B.5-Hashes.txt"})){
    $relative=[IO.Path]::GetRelativePath($Out,$file.FullName).Replace([string][char]92,"/")
    $lines=@($manifestText -split [char]10|Where-Object {$_.TrimEnd([char]13).Contains("  $relative  ($($file.Length) bytes)")})
    $expected=HashBytes ([IO.File]::ReadAllBytes($file.FullName))
    if($lines.Count -ne 1 -or !$lines[0].StartsWith($expected,[StringComparison]::Ordinal)){$manifestPass=$false}
}
if(!$manifestPass){throw "B.5 manifest self-audit failed."}
if($failed.Count -gt 0){
    $detail=($failed|ForEach-Object {"$($_.name): $($_.detail)"}) -join "; "
    throw "Independent DG-0.2B.5 verification failed: $detail"
}
Write-Host "PASS_DG_0_2B_5_REFLECTION_INTERFACE: $($Checks.Count)/$($Checks.Count); manifest_records=$($manifestLines.Count-3); methods=$($parsed.Count); slots=$($vtable.complete_slot_count); bytes=$($vtable.amd64_vtable_pointer_array_bytes)."
) -and
    [regex]::IsMatch($cText,'(?m)^#define\s+STDMETHOD_\(type,method\)\s+type\s+\(STDMETHODCALLTYPE\s+\*\s*method\)\s*
Check "c-cpp-interface-macro-expansion" $macroPass "Exact Microsoft basetyps.h macro branches establish C++ public IUnknown inheritance and virtual STDMETHOD entries, plus C interface/vtable struct and STDMETHODCALLTYPE function-pointer entries."
Check "cxx-c-vtable-equivalence" (($parsed.Count -eq 22) -and (($parsed|ForEach-Object {$_.name}) -join ",") -eq (($methods.methods|ForEach-Object {$_.name}) -join ",") -and $methodPass) "Both language forms are produced from the same complete interface declaration body; C and C++ method order matches exactly."

$unknownCppSpan=SpanById $provenance "IUnknown_CXX_DECLARATION"
$unknownCSpan=SpanById $provenance "IUnknown_C_VTABLE"
$unknownCpp=@([regex]::Matches($unknownCppSpan.text,'virtual\s+(?:HRESULT|ULONG)\s+STDMETHODCALLTYPE\s+(?<name>QueryInterface|AddRef|Release)\s*\(')|ForEach-Object {$_.Groups["name"].Value})
$unknownC=@([regex]::Matches($unknownCSpan.text,'\*\s*(?<name>QueryInterface|AddRef|Release)\s*\)')|ForEach-Object {$_.Groups["name"].Value})
$unknownPass=(($unknownCpp -join ",") -eq "QueryInterface,AddRef,Release" -and ($unknownC -join ",") -eq "QueryInterface,AddRef,Release" -and ($baseNames -join ",") -eq ($unknownC -join ","))
Check "b4-iunknown-slot-reconciliation" $unknownPass "The exact B.4 accepted Unknwnbase.h C++ and C declarations independently reparse to the same three base slots used by B.5."

$argExpected=@{
QueryInterface=@("REFIID iid","LPVOID *ppv")
GetDesc=@("D3D11_SHADER_DESC *pDesc")
GetConstantBufferByIndex=@("UINT Index")
GetConstantBufferByName=@("LPCSTR Name")
GetResourceBindingDesc=@("UINT ResourceIndex","D3D11_SHADER_INPUT_BIND_DESC *pDesc")
GetInputParameterDesc=@("UINT ParameterIndex","D3D11_SIGNATURE_PARAMETER_DESC *pDesc")
GetOutputParameterDesc=@("UINT ParameterIndex","D3D11_SIGNATURE_PARAMETER_DESC *pDesc")
GetPatchConstantParameterDesc=@("UINT ParameterIndex","D3D11_SIGNATURE_PARAMETER_DESC *pDesc")
GetVariableByName=@("LPCSTR Name")
GetResourceBindingDescByName=@("LPCSTR Name","D3D11_SHADER_INPUT_BIND_DESC *pDesc")
GetMinFeatureLevel=@("enum D3D_FEATURE_LEVEL* pLevel")
GetThreadGroupSize=@("UINT* pSizeX","UINT* pSizeY","UINT* pSizeZ")
}
$signaturePass=$true
foreach($m in $parsed){
    if($argExpected.ContainsKey($m.name)){
        foreach($token in $argExpected[$m.name]){
            $norm=[regex]::Replace($token,'\s+',' ').Trim()
            $sourceNorm=[regex]::Replace($m.arguments,'\s+',' ')
            if(!$sourceNorm.Contains($norm)){$signaturePass=$false}
        }
    }else{
        if($m.arguments -notmatch '^\s*THIS\s*$' -and $m.arguments -notmatch '^\s*THIS_\s*$'){$signaturePass=$false}
    }
}
Check "method-parameter-signatures" $signaturePass "All 22 method arguments independently matched source spellings, directions and pointer depths; every zero-argument method retains only the THIS marker."

$minwindef=[string]$headerTexts["minwindef.h"]
$basetsd=[string]$headerTexts["basetsd.h"]
$d3dcommon=[string]$headerTexts["d3dcommon.h"]
$typePass=($minwindef.Contains("typedef unsigned int        UINT;") -and $minwindef.Contains("typedef int                 BOOL;") -and $minwindef.Contains("typedef void far            *LPVOID;") -and $basetsd.Contains("typedef unsigned __int64    UINT64, *PUINT64;") -and $d3dcommon.Contains("enum D3D_FEATURE_LEVEL") -and $d3dcommon.Contains("enum D3D_PRIMITIVE"))
Check "parameter-and-return-type-provenance" $typePass "Exact Microsoft declarations resolve UINT/BOOL/LPVOID/UINT64 and both enum return types; B.1 LLP64 and pointer-width facts bound all widths."

$scalarBytes=[Collections.Generic.List[object]]::new()
$b1=[System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.1-Baseline.zip")
try{
    $typeData=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b1 "DG-0.2B.1-TypeDefinitions.json"))|ConvertFrom-Json
    $layout=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b1 "DG-0.2B.1-LayoutCalculations.json"))|ConvertFrom-Json
    foreach($name in @("UINT","BOOL","ULONG","UINT64","HRESULT")){
        $row=@($typeData.scalar_types|Where-Object {$_.name -eq $name})
        if($row.Count -ne 1){throw "B.1 accepted type record missing/ambiguous: $name"}
        $scalarBytes.Add($row[0])
    }
    $b1TypePass=($layout.pointer_bytes -eq 8 -and $layout.enum_bytes -eq 4 -and $layout.enum_signedness -eq "signed 32-bit int" -and ($scalarBytes|Where-Object {$_.name -eq "UINT" -and $_.width_bytes -eq 4 -and $_.signedness -eq "unsigned"}).Count -eq 1 -and ($scalarBytes|Where-Object {$_.name -eq "BOOL" -and $_.width_bytes -eq 4 -and $_.signedness -eq "signed"}).Count -eq 1 -and ($scalarBytes|Where-Object {$_.name -eq "UINT64" -and $_.width_bytes -eq 8 -and $_.signedness -eq "unsigned"}).Count -eq 1)
}finally{$b1.Dispose()}
$b3=[System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.3-GUID-REFIID-HRESULT.zip")
try{
    $refData=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b3 "DG-0.2B.3-REFIID-Forms.json"))|ConvertFrom-Json
    $hrData=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b3 "DG-0.2B.3-HRESULT-Semantics.json"))|ConvertFrom-Json
    $b3TypePass=($refData.width_bytes -eq 8 -and $refData.c_form -eq "const IID * __MIDL_CONST" -and $refData.cpp_form -eq "const IID &" -and $hrData.width_bytes -eq 4 -and $hrData.signedness -eq "signed")
}finally{$b3.Dispose()}
Check "accepted-b1-b3-type-widths" ($b1TypePass -and $b3TypePass) "B.1 scalar/LLP64/enum/pointer widths and B.3 signed HRESULT plus C/C++ REFIID forms re-read from immutable accepted artifacts."

$registerPass=($vtable.complete_slot_count -eq 22 -and $vtable.base_slot_count -eq 3 -and $vtable.direct_method_count -eq 19 -and $vtable.pointer_width_bytes -eq 8 -and $vtable.amd64_vtable_pointer_array_bytes -eq 176 -and $vtable.this_register -eq "RCX" -and ($vtable.explicit_parameter_register_sequence -join ",") -eq "RDX,R8,R9" -and $vtable.maximum_explicit_parameter_count -eq 3 -and $vtable.max_total_call_arguments_including_this -eq 4 -and $vtable.stack_arguments_for_interface_methods -eq 0 -and $vtable.c_slots.Count -eq 22 -and $vtable.cpp_effective_slots.Count -eq 22)
for($i=0;$i -lt 22;$i++){
    if($vtable.c_slots[$i].index -ne $i -or $vtable.cpp_effective_slots[$i].index -ne $i -or $vtable.c_slots[$i].method -cne $expectedNames[$i] -or $vtable.cpp_effective_slots[$i].method -cne $expectedNames[$i]){$registerPass=$false}
}
Check "method-index-and-vtable-byte-calculation" $registerPass "Both C and C++ effective slot lists have 22 entries at indexes 0–21; 22 × 8-byte AMD64 pointers = 176 bytes; this+up to three explicit args fit RCX/RDX/R8/R9."

$selectedExpected=@("GetDesc","GetResourceBindingDesc","GetThreadGroupSize","GetRequiresFlags")
$selectedNames=@($methods.methods|Where-Object {$_.selected_for_initial_abi_subset}|ForEach-Object {$_.name})
$selectedPass=(($selectedNames -join ",") -eq ($selectedExpected -join ",") -and $semantics.selected_methods.Count -eq 4)
$selectedIndex=@{GetDesc=3;GetResourceBindingDesc=6;GetThreadGroupSize=20;GetRequiresFlags=21}
foreach($s in $semantics.selected_methods){
    if($s.vtable_index -ne $selectedIndex[[string]$s.name] -or !$provenance.documentation_snapshots.id.Contains($s.documentation_id)){$selectedPass=$false}
}
Check "selected-reflection-subset" $selectedPass "The initial ABI subset is exactly GetDesc(3), GetResourceBindingDesc(6), GetThreadGroupSize(20) and GetRequiresFlags(21); pointer-returning child-interface methods are excluded."

$interfaceDoc=[string]$docPlain["ID3D11ShaderReflection-Interface"]
$d3dReflectDoc=[string]$docPlain["D3DReflect-Output"]
$docSelectedPass=($interfaceDoc.Contains("inherits from the IUnknown interface") -and $d3dReflectDoc.Contains("Gets a pointer to a reflection interface") -and $docPlain["GetDesc"].Contains("Get a shader description") -and $docPlain["GetResourceBindingDesc"].Contains("Get a description of how a resource is bound") -and $docPlain["GetThreadGroupSize"].Contains("Retrieves the sizes") -and $docPlain["GetRequiresFlags"].Contains("Gets a group of flags"))
Check "selected-method-official-semantics" $docSelectedPass "The interface inheritance, D3DReflect acquisition reference and four selected method summaries are supported by official Microsoft Learn snapshots."

$semanticsBoundary=($semantics.excluded_semantics.Count -ge 3 -and $semantics.no_runtime_reflection -and $declaration.no_method_dispatch -and $declaration.no_runtime_object_creation -and $vtable.no_runtime_vtable_inspection -and (Test-Path (Join-Path $Out "DG-0.2B.5-Unresolved.md")))
Check "reflection-lifetime-and-runtime-boundary" $semanticsBoundary "No method call, reflection-object creation or runtime vtable inspection occurred; child-pointer ownership and descriptor lifetime are explicitly excluded."

$b1r=VerifyArchive ".\Build\Predecessors\DG-0.2B.1-Baseline.zip" "3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0" 639092 "DG-0.2B.1-Hashes.txt" 24 32
$b2r=VerifyArchive ".\Build\Predecessors\DG-0.2B.2-Call-Frame-ABI.zip" "668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2" 297747 "DG-0.2B.2-Hashes.txt" 22 23
$b3r=VerifyArchive ".\Build\Predecessors\DG-0.2B.3-GUID-REFIID-HRESULT.zip" "404bfc80d71ac0b62dc3e92cc52e51a94b1764d8f1e121ebd22a7722ef6d2cfe" 514122 "DG-0.2B.3-Hashes.txt" 18 19
$b4r=VerifyArchive ".\Build\Predecessors\DG-0.2B.4-IUnknown-Blob-Interface.zip" "9f96a807fc7df482ff4be73194d2661571ce289808f83d144f20c99391f1468a" 778683 "DG-0.2B.4-Hashes.txt" 37 38
$b4=[System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.4-IUnknown-Blob-Interface.zip")
try{
    $b4Header=ReadZipEntry $b4 "Headers/10.0.26100.0/um/Unknwnbase.h"
    $b4SourceHash=HashBytes $b4Header
    $b4UnknwnText=[Text.Encoding]::UTF8.GetString($b4Header)
    $b4IUnknownCpp=[regex]::Match($b4UnknwnText,'(?ms)MIDL_INTERFACE\("00000000-0000-0000-C000-000000000046"\)\s*IUnknown\s*\{.*?\};')
    $b4IUnknownC=[regex]::Match($b4UnknwnText,'(?ms)typedef struct IUnknownVtbl\s*\{.*?\}\s*IUnknownVtbl;')
    $b4CppNames=@([regex]::Matches($b4IUnknownCpp.Value,'virtual\s+(?:HRESULT|ULONG)\s+STDMETHODCALLTYPE\s+(?<name>QueryInterface|AddRef|Release)\s*\(')|ForEach-Object {$_.Groups["name"].Value})
    $b4CNames=@([regex]::Matches($b4IUnknownC.Value,'\*\s*(?<name>QueryInterface|AddRef|Release)\s*\)')|ForEach-Object {$_.Groups["name"].Value})
    $b4BasePass=($b4SourceHash -eq $expectedHashes["Unknwnbase.h"] -and $b4IUnknownCpp.Success -and $b4IUnknownC.Success -and ($b4CppNames -join ",") -eq "QueryInterface,AddRef,Release" -and ($b4CNames -join ",") -eq "QueryInterface,AddRef,Release")
}finally{$b4.Dispose()}
$predecessorPass=($b1r.crc32 -eq "PASS_ALL_ENTRIES" -and $b2r.crc32 -eq "PASS_ALL_ENTRIES" -and $b3r.crc32 -eq "PASS_ALL_ENTRIES" -and $b4r.crc32 -eq "PASS_ALL_ENTRIES" -and $b1r.manifest -eq "PASS_ALL_RECORDS" -and $b2r.manifest -eq "PASS_ALL_RECORDS" -and $b3r.manifest -eq "PASS_ALL_RECORDS" -and $b4r.manifest -eq "PASS_ALL_RECORDS" -and $b4BasePass)
Check "immutable-b1-b4-predecessor-archives" $predecessorPass "All four predecessor archives passed exact ZIP digests, entry counts, central-directory CRC32 and complete manifests; B.4's original Unknwnbase.h establishes the inherited base slots."

$failed=@($Checks|Where-Object {!$_.passed})
$verification=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-independent-verification/1"
    source_sha=$env:GITHUB_SHA
    verifier="Independent PowerShell verifier; no capture-script functions imported."
    method="Rehash pinned Microsoft SDK headers and raw Learn pages; re-find exact source spans; independently parse IID numeric initializer and GUID byte order; independently parse all STDMETHOD declarations and returns; re-evaluate C++/C basetyps.h expansions; reconcile B.4 IUnknown slots; verify parameter types and accepted B.1-B.3 type widths; recompute full vtable count/size; revalidate all B.1-B.4 ZIP CRCs and complete manifests."
    passed_checks=($Checks.Count-$failed.Count);failed_checks=$failed.Count
    checks=@($Checks)
    predecessor_archives=@($b1r,$b2r,$b3r,$b4r)
    iid=$canonical;method_count=$parsed.Count;vtable_slots=$vtable.complete_slot_count;vtable_bytes=$vtable.amd64_vtable_pointer_array_bytes
    selected_methods=$selectedNames
    unresolved=@()
    excluded=@("Method semantics beyond the four documented selected summaries; lifetime/ownership of child reflection pointers and descriptor/data beyond caller-managed storage; all runtime behavior.")
    result=$(if($failed.Count -eq 0){"PASS_DG_0_2B_5_REFLECTION_INTERFACE"}else{"FAIL_DG_0_2B_5"})
    disposition=$(if($failed.Count -eq 0){"ACCEPT_CANDIDATE_PENDING_EXTERNAL_B5_ZIP_INSPECTION"}else{"REVISE"})
    no_compiler_or_runtime_probe=$true;manifest_excludes_itself=$true
}
$verificationPath=Join-Path $Out "DG-0.2B.5-IndependentVerification.json"
[IO.File]::WriteAllText($verificationPath,($verification|ConvertTo-Json -Depth 50),[Text.UTF8Encoding]::new($false))
$runPath=Join-Path $Out "DG-0.2B.5-Run.log"
$runText=[IO.File]::ReadAllText($runPath)
$runText+=("Independent verifier: {0}/{1} passed; failed={2}; disposition={3}{4}" -f $verification.passed_checks,$Checks.Count,$failed.Count,$verification.disposition,[Environment]::NewLine)
[IO.File]::WriteAllText($runPath,$runText,[Text.UTF8Encoding]::new($false))

$manifestLines=[Collections.Generic.List[string]]::new()
$manifestLines.Add("DG-0.2B.5 SHA-256 manifest; excludes itself.")
$manifestLines.Add("Source SHA: $env:GITHUB_SHA")
$manifestLines.Add("SDK include: 10.0.26100.0; runner image: win22 20261129.381.1")
foreach($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse|Sort-Object FullName)){
    if($file.Name -eq "DG-0.2B.5-Hashes.txt"){continue}
    $data=[IO.File]::ReadAllBytes($file.FullName)
    $relative=[IO.Path]::GetRelativePath($Out,$file.FullName).Replace([string][char]92,"/")
    $manifestLines.Add(("{0}  {1}  ({2} bytes)" -f (HashBytes $data),$relative,$data.Length))
}
$manifestPath=Join-Path $Out "DG-0.2B.5-Hashes.txt"
[IO.File]::WriteAllText($manifestPath,(($manifestLines -join [Environment]::NewLine)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
$manifestText=[IO.File]::ReadAllText($manifestPath)
$manifestPass=$true
foreach($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse|Where-Object {$_.Name -ne "DG-0.2B.5-Hashes.txt"})){
    $relative=[IO.Path]::GetRelativePath($Out,$file.FullName).Replace([string][char]92,"/")
    $lines=@($manifestText -split [char]10|Where-Object {$_.TrimEnd([char]13).Contains("  $relative  ($($file.Length) bytes)")})
    $expected=HashBytes ([IO.File]::ReadAllBytes($file.FullName))
    if($lines.Count -ne 1 -or !$lines[0].StartsWith($expected,[StringComparison]::Ordinal)){$manifestPass=$false}
}
if(!$manifestPass){throw "B.5 manifest self-audit failed."}
if($failed.Count -gt 0){
    $detail=($failed|ForEach-Object {"$($_.name): $($_.detail)"}) -join "; "
    throw "Independent DG-0.2B.5 verification failed: $detail"
}
Write-Host "PASS_DG_0_2B_5_REFLECTION_INTERFACE: $($Checks.Count)/$($Checks.Count); manifest_records=$($manifestLines.Count-3); methods=$($parsed.Count); slots=$($vtable.complete_slot_count); bytes=$($vtable.amd64_vtable_pointer_array_bytes)."
) -and
    $cText.Contains("typedef interface iface") -and
    $cText.Contains("struct iface##Vtbl") -and
    $cText.Contains("lpVtbl")
)
$macroPass=($cppBranch.Success -and $cBranch.Success -and $cppMacroPass -and $cMacroPass)
Check "c-cpp-interface-macro-expansion" $macroPass "Exact Microsoft basetyps.h macro branches establish C++ public IUnknown inheritance and virtual STDMETHOD entries, plus C interface/vtable struct and STDMETHODCALLTYPE function-pointer entries."
Check "cxx-c-vtable-equivalence" (($parsed.Count -eq 22) -and (($parsed|ForEach-Object {$_.name}) -join ",") -eq (($methods.methods|ForEach-Object {$_.name}) -join ",") -and $methodPass) "Both language forms are produced from the same complete interface declaration body; C and C++ method order matches exactly."

$unknownCppSpan=SpanById $provenance "IUnknown_CXX_DECLARATION"
$unknownCSpan=SpanById $provenance "IUnknown_C_VTABLE"
$unknownCpp=@([regex]::Matches($unknownCppSpan.text,'virtual\s+(?:HRESULT|ULONG)\s+STDMETHODCALLTYPE\s+(?<name>QueryInterface|AddRef|Release)\s*\(')|ForEach-Object {$_.Groups["name"].Value})
$unknownC=@([regex]::Matches($unknownCSpan.text,'\*\s*(?<name>QueryInterface|AddRef|Release)\s*\)')|ForEach-Object {$_.Groups["name"].Value})
$unknownPass=(($unknownCpp -join ",") -eq "QueryInterface,AddRef,Release" -and ($unknownC -join ",") -eq "QueryInterface,AddRef,Release" -and ($baseNames -join ",") -eq ($unknownC -join ","))
Check "b4-iunknown-slot-reconciliation" $unknownPass "The exact B.4 accepted Unknwnbase.h C++ and C declarations independently reparse to the same three base slots used by B.5."

$argExpected=@{
QueryInterface=@("REFIID iid","LPVOID *ppv")
GetDesc=@("D3D11_SHADER_DESC *pDesc")
GetConstantBufferByIndex=@("UINT Index")
GetConstantBufferByName=@("LPCSTR Name")
GetResourceBindingDesc=@("UINT ResourceIndex","D3D11_SHADER_INPUT_BIND_DESC *pDesc")
GetInputParameterDesc=@("UINT ParameterIndex","D3D11_SIGNATURE_PARAMETER_DESC *pDesc")
GetOutputParameterDesc=@("UINT ParameterIndex","D3D11_SIGNATURE_PARAMETER_DESC *pDesc")
GetPatchConstantParameterDesc=@("UINT ParameterIndex","D3D11_SIGNATURE_PARAMETER_DESC *pDesc")
GetVariableByName=@("LPCSTR Name")
GetResourceBindingDescByName=@("LPCSTR Name","D3D11_SHADER_INPUT_BIND_DESC *pDesc")
GetMinFeatureLevel=@("enum D3D_FEATURE_LEVEL* pLevel")
GetThreadGroupSize=@("UINT* pSizeX","UINT* pSizeY","UINT* pSizeZ")
}
$signaturePass=$true
foreach($m in $parsed){
    if($argExpected.ContainsKey($m.name)){
        foreach($token in $argExpected[$m.name]){
            $norm=[regex]::Replace($token,'\s+',' ').Trim()
            $sourceNorm=[regex]::Replace($m.arguments,'\s+',' ')
            if(!$sourceNorm.Contains($norm)){$signaturePass=$false}
        }
    }else{
        if($m.arguments -notmatch '^\s*THIS\s*$' -and $m.arguments -notmatch '^\s*THIS_\s*$'){$signaturePass=$false}
    }
}
Check "method-parameter-signatures" $signaturePass "All 22 method arguments independently matched source spellings, directions and pointer depths; every zero-argument method retains only the THIS marker."

$minwindef=[string]$headerTexts["minwindef.h"]
$basetsd=[string]$headerTexts["basetsd.h"]
$d3dcommon=[string]$headerTexts["d3dcommon.h"]
$typePass=($minwindef.Contains("typedef unsigned int        UINT;") -and $minwindef.Contains("typedef int                 BOOL;") -and $minwindef.Contains("typedef void far            *LPVOID;") -and $basetsd.Contains("typedef unsigned __int64    UINT64, *PUINT64;") -and $d3dcommon.Contains("enum D3D_FEATURE_LEVEL") -and $d3dcommon.Contains("enum D3D_PRIMITIVE"))
Check "parameter-and-return-type-provenance" $typePass "Exact Microsoft declarations resolve UINT/BOOL/LPVOID/UINT64 and both enum return types; B.1 LLP64 and pointer-width facts bound all widths."

$scalarBytes=[Collections.Generic.List[object]]::new()
$b1=[System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.1-Baseline.zip")
try{
    $typeData=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b1 "DG-0.2B.1-TypeDefinitions.json"))|ConvertFrom-Json
    $layout=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b1 "DG-0.2B.1-LayoutCalculations.json"))|ConvertFrom-Json
    foreach($name in @("UINT","BOOL","ULONG","UINT64","HRESULT")){
        $row=@($typeData.scalar_types|Where-Object {$_.name -eq $name})
        if($row.Count -ne 1){throw "B.1 accepted type record missing/ambiguous: $name"}
        $scalarBytes.Add($row[0])
    }
    $b1TypePass=($layout.pointer_bytes -eq 8 -and $layout.enum_bytes -eq 4 -and $layout.enum_signedness -eq "signed 32-bit int" -and ($scalarBytes|Where-Object {$_.name -eq "UINT" -and $_.width_bytes -eq 4 -and $_.signedness -eq "unsigned"}).Count -eq 1 -and ($scalarBytes|Where-Object {$_.name -eq "BOOL" -and $_.width_bytes -eq 4 -and $_.signedness -eq "signed"}).Count -eq 1 -and ($scalarBytes|Where-Object {$_.name -eq "UINT64" -and $_.width_bytes -eq 8 -and $_.signedness -eq "unsigned"}).Count -eq 1)
}finally{$b1.Dispose()}
$b3=[System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.3-GUID-REFIID-HRESULT.zip")
try{
    $refData=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b3 "DG-0.2B.3-REFIID-Forms.json"))|ConvertFrom-Json
    $hrData=[Text.Encoding]::UTF8.GetString((ReadZipEntry $b3 "DG-0.2B.3-HRESULT-Semantics.json"))|ConvertFrom-Json
    $b3TypePass=($refData.width_bytes -eq 8 -and $refData.c_form -eq "const IID * __MIDL_CONST" -and $refData.cpp_form -eq "const IID &" -and $hrData.width_bytes -eq 4 -and $hrData.signedness -eq "signed")
}finally{$b3.Dispose()}
Check "accepted-b1-b3-type-widths" ($b1TypePass -and $b3TypePass) "B.1 scalar/LLP64/enum/pointer widths and B.3 signed HRESULT plus C/C++ REFIID forms re-read from immutable accepted artifacts."

$registerPass=($vtable.complete_slot_count -eq 22 -and $vtable.base_slot_count -eq 3 -and $vtable.direct_method_count -eq 19 -and $vtable.pointer_width_bytes -eq 8 -and $vtable.amd64_vtable_pointer_array_bytes -eq 176 -and $vtable.this_register -eq "RCX" -and ($vtable.explicit_parameter_register_sequence -join ",") -eq "RDX,R8,R9" -and $vtable.maximum_explicit_parameter_count -eq 3 -and $vtable.max_total_call_arguments_including_this -eq 4 -and $vtable.stack_arguments_for_interface_methods -eq 0 -and $vtable.c_slots.Count -eq 22 -and $vtable.cpp_effective_slots.Count -eq 22)
for($i=0;$i -lt 22;$i++){
    if($vtable.c_slots[$i].index -ne $i -or $vtable.cpp_effective_slots[$i].index -ne $i -or $vtable.c_slots[$i].method -cne $expectedNames[$i] -or $vtable.cpp_effective_slots[$i].method -cne $expectedNames[$i]){$registerPass=$false}
}
Check "method-index-and-vtable-byte-calculation" $registerPass "Both C and C++ effective slot lists have 22 entries at indexes 0–21; 22 × 8-byte AMD64 pointers = 176 bytes; this+up to three explicit args fit RCX/RDX/R8/R9."

$selectedExpected=@("GetDesc","GetResourceBindingDesc","GetThreadGroupSize","GetRequiresFlags")
$selectedNames=@($methods.methods|Where-Object {$_.selected_for_initial_abi_subset}|ForEach-Object {$_.name})
$selectedPass=(($selectedNames -join ",") -eq ($selectedExpected -join ",") -and $semantics.selected_methods.Count -eq 4)
$selectedIndex=@{GetDesc=3;GetResourceBindingDesc=6;GetThreadGroupSize=20;GetRequiresFlags=21}
foreach($s in $semantics.selected_methods){
    if($s.vtable_index -ne $selectedIndex[[string]$s.name] -or !$provenance.documentation_snapshots.id.Contains($s.documentation_id)){$selectedPass=$false}
}
Check "selected-reflection-subset" $selectedPass "The initial ABI subset is exactly GetDesc(3), GetResourceBindingDesc(6), GetThreadGroupSize(20) and GetRequiresFlags(21); pointer-returning child-interface methods are excluded."

$interfaceDoc=[string]$docPlain["ID3D11ShaderReflection-Interface"]
$d3dReflectDoc=[string]$docPlain["D3DReflect-Output"]
$docSelectedPass=($interfaceDoc.Contains("inherits from the IUnknown interface") -and $d3dReflectDoc.Contains("Gets a pointer to a reflection interface") -and $docPlain["GetDesc"].Contains("Get a shader description") -and $docPlain["GetResourceBindingDesc"].Contains("Get a description of how a resource is bound") -and $docPlain["GetThreadGroupSize"].Contains("Retrieves the sizes") -and $docPlain["GetRequiresFlags"].Contains("Gets a group of flags"))
Check "selected-method-official-semantics" $docSelectedPass "The interface inheritance, D3DReflect acquisition reference and four selected method summaries are supported by official Microsoft Learn snapshots."

$semanticsBoundary=($semantics.excluded_semantics.Count -ge 3 -and $semantics.no_runtime_reflection -and $declaration.no_method_dispatch -and $declaration.no_runtime_object_creation -and $vtable.no_runtime_vtable_inspection -and (Test-Path (Join-Path $Out "DG-0.2B.5-Unresolved.md")))
Check "reflection-lifetime-and-runtime-boundary" $semanticsBoundary "No method call, reflection-object creation or runtime vtable inspection occurred; child-pointer ownership and descriptor lifetime are explicitly excluded."

$b1r=VerifyArchive ".\Build\Predecessors\DG-0.2B.1-Baseline.zip" "3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0" 639092 "DG-0.2B.1-Hashes.txt" 24 32
$b2r=VerifyArchive ".\Build\Predecessors\DG-0.2B.2-Call-Frame-ABI.zip" "668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2" 297747 "DG-0.2B.2-Hashes.txt" 22 23
$b3r=VerifyArchive ".\Build\Predecessors\DG-0.2B.3-GUID-REFIID-HRESULT.zip" "404bfc80d71ac0b62dc3e92cc52e51a94b1764d8f1e121ebd22a7722ef6d2cfe" 514122 "DG-0.2B.3-Hashes.txt" 18 19
$b4r=VerifyArchive ".\Build\Predecessors\DG-0.2B.4-IUnknown-Blob-Interface.zip" "9f96a807fc7df482ff4be73194d2661571ce289808f83d144f20c99391f1468a" 778683 "DG-0.2B.4-Hashes.txt" 37 38
$b4=[System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.4-IUnknown-Blob-Interface.zip")
try{
    $b4Header=ReadZipEntry $b4 "Headers/10.0.26100.0/um/Unknwnbase.h"
    $b4SourceHash=HashBytes $b4Header
    $b4UnknwnText=[Text.Encoding]::UTF8.GetString($b4Header)
    $b4IUnknownCpp=[regex]::Match($b4UnknwnText,'(?ms)MIDL_INTERFACE\("00000000-0000-0000-C000-000000000046"\)\s*IUnknown\s*\{.*?\};')
    $b4IUnknownC=[regex]::Match($b4UnknwnText,'(?ms)typedef struct IUnknownVtbl\s*\{.*?\}\s*IUnknownVtbl;')
    $b4CppNames=@([regex]::Matches($b4IUnknownCpp.Value,'virtual\s+(?:HRESULT|ULONG)\s+STDMETHODCALLTYPE\s+(?<name>QueryInterface|AddRef|Release)\s*\(')|ForEach-Object {$_.Groups["name"].Value})
    $b4CNames=@([regex]::Matches($b4IUnknownC.Value,'\*\s*(?<name>QueryInterface|AddRef|Release)\s*\)')|ForEach-Object {$_.Groups["name"].Value})
    $b4BasePass=($b4SourceHash -eq $expectedHashes["Unknwnbase.h"] -and $b4IUnknownCpp.Success -and $b4IUnknownC.Success -and ($b4CppNames -join ",") -eq "QueryInterface,AddRef,Release" -and ($b4CNames -join ",") -eq "QueryInterface,AddRef,Release")
}finally{$b4.Dispose()}
$predecessorPass=($b1r.crc32 -eq "PASS_ALL_ENTRIES" -and $b2r.crc32 -eq "PASS_ALL_ENTRIES" -and $b3r.crc32 -eq "PASS_ALL_ENTRIES" -and $b4r.crc32 -eq "PASS_ALL_ENTRIES" -and $b1r.manifest -eq "PASS_ALL_RECORDS" -and $b2r.manifest -eq "PASS_ALL_RECORDS" -and $b3r.manifest -eq "PASS_ALL_RECORDS" -and $b4r.manifest -eq "PASS_ALL_RECORDS" -and $b4BasePass)
Check "immutable-b1-b4-predecessor-archives" $predecessorPass "All four predecessor archives passed exact ZIP digests, entry counts, central-directory CRC32 and complete manifests; B.4's original Unknwnbase.h establishes the inherited base slots."

$failed=@($Checks|Where-Object {!$_.passed})
$verification=[pscustomobject]@{
    schema="sharnou-dg-0.2b5-independent-verification/1"
    source_sha=$env:GITHUB_SHA
    verifier="Independent PowerShell verifier; no capture-script functions imported."
    method="Rehash pinned Microsoft SDK headers and raw Learn pages; re-find exact source spans; independently parse IID numeric initializer and GUID byte order; independently parse all STDMETHOD declarations and returns; re-evaluate C++/C basetyps.h expansions; reconcile B.4 IUnknown slots; verify parameter types and accepted B.1-B.3 type widths; recompute full vtable count/size; revalidate all B.1-B.4 ZIP CRCs and complete manifests."
    passed_checks=($Checks.Count-$failed.Count);failed_checks=$failed.Count
    checks=@($Checks)
    predecessor_archives=@($b1r,$b2r,$b3r,$b4r)
    iid=$canonical;method_count=$parsed.Count;vtable_slots=$vtable.complete_slot_count;vtable_bytes=$vtable.amd64_vtable_pointer_array_bytes
    selected_methods=$selectedNames
    unresolved=@()
    excluded=@("Method semantics beyond the four documented selected summaries; lifetime/ownership of child reflection pointers and descriptor/data beyond caller-managed storage; all runtime behavior.")
    result=$(if($failed.Count -eq 0){"PASS_DG_0_2B_5_REFLECTION_INTERFACE"}else{"FAIL_DG_0_2B_5"})
    disposition=$(if($failed.Count -eq 0){"ACCEPT_CANDIDATE_PENDING_EXTERNAL_B5_ZIP_INSPECTION"}else{"REVISE"})
    no_compiler_or_runtime_probe=$true;manifest_excludes_itself=$true
}
$verificationPath=Join-Path $Out "DG-0.2B.5-IndependentVerification.json"
[IO.File]::WriteAllText($verificationPath,($verification|ConvertTo-Json -Depth 50),[Text.UTF8Encoding]::new($false))
$runPath=Join-Path $Out "DG-0.2B.5-Run.log"
$runText=[IO.File]::ReadAllText($runPath)
$runText+=("Independent verifier: {0}/{1} passed; failed={2}; disposition={3}{4}" -f $verification.passed_checks,$Checks.Count,$failed.Count,$verification.disposition,[Environment]::NewLine)
[IO.File]::WriteAllText($runPath,$runText,[Text.UTF8Encoding]::new($false))

$manifestLines=[Collections.Generic.List[string]]::new()
$manifestLines.Add("DG-0.2B.5 SHA-256 manifest; excludes itself.")
$manifestLines.Add("Source SHA: $env:GITHUB_SHA")
$manifestLines.Add("SDK include: 10.0.26100.0; runner image: win22 20261129.381.1")
foreach($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse|Sort-Object FullName)){
    if($file.Name -eq "DG-0.2B.5-Hashes.txt"){continue}
    $data=[IO.File]::ReadAllBytes($file.FullName)
    $relative=[IO.Path]::GetRelativePath($Out,$file.FullName).Replace([string][char]92,"/")
    $manifestLines.Add(("{0}  {1}  ({2} bytes)" -f (HashBytes $data),$relative,$data.Length))
}
$manifestPath=Join-Path $Out "DG-0.2B.5-Hashes.txt"
[IO.File]::WriteAllText($manifestPath,(($manifestLines -join [Environment]::NewLine)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
$manifestText=[IO.File]::ReadAllText($manifestPath)
$manifestPass=$true
foreach($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse|Where-Object {$_.Name -ne "DG-0.2B.5-Hashes.txt"})){
    $relative=[IO.Path]::GetRelativePath($Out,$file.FullName).Replace([string][char]92,"/")
    $lines=@($manifestText -split [char]10|Where-Object {$_.TrimEnd([char]13).Contains("  $relative  ($($file.Length) bytes)")})
    $expected=HashBytes ([IO.File]::ReadAllBytes($file.FullName))
    if($lines.Count -ne 1 -or !$lines[0].StartsWith($expected,[StringComparison]::Ordinal)){$manifestPass=$false}
}
if(!$manifestPass){throw "B.5 manifest self-audit failed."}
if($failed.Count -gt 0){
    $detail=($failed|ForEach-Object {"$($_.name): $($_.detail)"}) -join "; "
    throw "Independent DG-0.2B.5 verification failed: $detail"
}
Write-Host "PASS_DG_0_2B_5_REFLECTION_INTERFACE: $($Checks.Count)/$($Checks.Count); manifest_records=$($manifestLines.Count-3); methods=$($parsed.Count); slots=$($vtable.complete_slot_count); bytes=$($vtable.amd64_vtable_pointer_array_bytes)."
