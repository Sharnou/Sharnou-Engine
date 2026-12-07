[CmdletBinding()]
param([string]$OutputDirectory = ".\Build\Evidence\DG-0.2B.3")
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$NL = [Environment]::NewLine
$Log = [Collections.Generic.List[string]]::new()
function Log([string]$Message) {
    $line = "[{0}] {1}" -f [DateTime]::UtcNow.ToString("o"), $Message
    $Log.Add($line); Write-Host $line
}
function HashBytes([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace("-", "").ToLowerInvariant() }
    finally { $sha.Dispose() }
}
function WriteText([string]$Path, [string]$Value) {
    $parent = Split-Path -Parent $Path
    if ($parent -and !(Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    [IO.File]::WriteAllText($Path, $Value, [Text.UTF8Encoding]::new($false))
}
function WriteJson([string]$Path, $Value) { WriteText $Path ($Value | ConvertTo-Json -Depth 30) }
function GetSpan([string]$Id, [string]$Header, [string]$Pattern, $HeaderTexts, $HeaderPaths) {
    $source = [string]$HeaderTexts[$Header]
    $m = [regex]::Match($source, $Pattern)
    if (!$m.Success) { throw "Required source declaration not found: $Id in $Header" }
    $value = $m.Value.TrimEnd([char[]]@(13,10))
    $lineStart = ([regex]::Matches($source.Substring(0, $m.Index), [string][char]10)).Count + 1
    $lineEnd = $lineStart + ([regex]::Matches($value, [string][char]10)).Count
    [pscustomobject]@{
        id=$Id; header=$Header; source_relative_path=$HeaderPaths[$Header]
        extraction="EXACT_SOURCE_MATCH"; line_start=$lineStart; line_end=$lineEnd
        text=$value; sha256_utf8=HashBytes ([Text.Encoding]::UTF8.GetBytes($value))
    }
}
function ConvertToSigned32([uint64]$Value) {
    if ($Value -ge 2147483648) { return [long]$Value - 4294967296 }
    return [long]$Value
}
$Started = [DateTime]::UtcNow
$Out = [IO.Path]::GetFullPath($OutputDirectory)
$HeaderOut = Join-Path $Out "Headers\10.0.26100.0"
New-Item -ItemType Directory -Path $HeaderOut -Force | Out-Null
Log "DG-0.2B.3 read-only Microsoft SDK GUID/IID/REFIID/HRESULT source capture."
Log "No compiler, DLL load, D3DCompiler call, COM dispatch, QueryInterface, GUID comparison API, callback, CPU feature probe, or Engine runtime/source/import/EXE modification."
if ($env:RUNNER_OS -ne "Windows" -or $env:RUNNER_ARCH -ne "X64") { throw "Requires Windows AMD64." }
$os = Get-CimInstance -ClassName Win32_OperatingSystem
if ($os.BuildNumber -ne "20348" -or $env:ImageOS -ne "win22" -or $env:ImageVersion -ne "20261129.381.1") {
    throw "Runner image differs from accepted B.1/B.2 baseline: $($os.BuildNumber), $env:ImageOS $env:ImageVersion"
}
$sdkVersion = "10.0.26100.0"
$pf86 = [Environment]::GetEnvironmentVariable("ProgramFiles(x86)")
$sdkRoot = Join-Path (Join-Path $pf86 "Windows Kits\10\Include") $sdkVersion
if (!(Test-Path -LiteralPath $sdkRoot -PathType Container)) { throw "Pinned Microsoft SDK include directory is unavailable." }
$definitions = @(
    @{ name="basetsd.h"; folder="shared"; relative="shared/basetsd.h"; sha="d35b73f885d7ef7dfd27fce3762c190c1c952a21e10a3945bcb3d1860c673b12" },
    @{ name="guiddef.h"; folder="shared"; relative="shared/guiddef.h"; sha="0c08463fbc5a23a8862e57699e2f30dd14cd3db4a40903e4fca9392a57942dae" },
    @{ name="minwindef.h"; folder="shared"; relative="shared/minwindef.h"; sha="a9cf08be8407a196104124d5ade2308e204e47d3252bcd2ad20d0f2137843d62" },
    @{ name="windef.h"; folder="shared"; relative="shared/windef.h"; sha="040535b19a60264e5fe6971f7cb13cbf24be17abeeaa8acd21e44f5d7dfe8d22" },
    @{ name="winerror.h"; folder="shared"; relative="shared/winerror.h"; sha="4c965127e2ec9019d19edcbfe771a7daf91fe469931d8a7e84a96f51f19a581a" },
    @{ name="d3d11shader.h"; folder="um"; relative="um/d3d11shader.h"; sha="cc5b6359ce97ec951fb117297cc920fedb24665cf60f0536e53ada06e42cdd75" },
    @{ name="d3dcommon.h"; folder="um"; relative="um/d3dcommon.h"; sha="1eae450a81bc357709f07feb724ca5813dde3c3fd8bb44f603f2172ae9e43b04" },
    @{ name="d3dcompiler.h"; folder="um"; relative="um/d3dcompiler.h"; sha="76e944c8dfabb05cfab099fa316b464786a46e60718039290e6f6ed4e3d3937f" },
    @{ name="winnt.h"; folder="um"; relative="um/winnt.h"; sha="797b974b2c95697bcb28a4c1d7ca33d9b0be602b4e0b28118fb1edf770d82d21" }
)
$HeaderTexts = @{}; $HeaderPaths = @{}
$HeaderRecords = [Collections.Generic.List[object]]::new()
foreach ($definition in $definitions) {
    $matches = @(Get-ChildItem -LiteralPath $sdkRoot -Filter $definition.name -File -Recurse -ErrorAction SilentlyContinue |
        Where-Object { $_.FullName -match [regex]::Escape([IO.Path]::DirectorySeparatorChar + $definition.folder + [IO.Path]::DirectorySeparatorChar) } |
        Sort-Object FullName)
    if ($matches.Count -ne 1) { throw "Expected exactly one pinned SDK $($definition.folder)\$($definition.name); found $($matches.Count)." }
    $file = $matches[0]; $bytes = [IO.File]::ReadAllBytes($file.FullName); $sha = HashBytes $bytes
    if ($sha -ne $definition.sha) { throw "Accepted B.1 header bytes changed: $($definition.name), expected $($definition.sha), found $sha" }
    $relative = $definition.relative
    $destination = Join-Path $HeaderOut ($relative.Replace("/", [IO.Path]::DirectorySeparatorChar))
    New-Item -ItemType Directory -Path (Split-Path -Parent $destination) -Force | Out-Null
    [IO.File]::WriteAllBytes($destination, $bytes)
    $HeaderTexts[$definition.name] = [IO.File]::ReadAllText($file.FullName); $HeaderPaths[$definition.name] = $relative
    $HeaderRecords.Add([pscustomobject]@{
        header=$definition.name; source_relative_path=$relative
        evidence_copy=("Headers/10.0.26100.0/" + $relative); byte_length=$bytes.Length
        sha256=$sha; accepted_b1_header_sha256=$definition.sha
        predecessor="DG-0.2B.1 accepted artifact 16073760561"
    })
    Log "PINNED $relative bytes=$($bytes.Length) sha256=$sha"
}
$sdkProducts = @()
foreach ($registryPath in @("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*","HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*")) {
    foreach ($entry in @(Get-ItemProperty -Path $registryPath -ErrorAction SilentlyContinue)) {
        $displayName = $entry.PSObject.Properties["DisplayName"]
        if ($null -ne $displayName -and $displayName.Value -eq "Windows Software Development Kit - Windows 10.0.26100.9457") {
            $version = $entry.PSObject.Properties["DisplayVersion"]
            $publisher = $entry.PSObject.Properties["Publisher"]
            $sdkProducts += [pscustomobject]@{
                display_name=$displayName.Value
                display_version=$(if($null -ne $version){$version.Value}else{$null})
                publisher=$(if($null -ne $publisher){$publisher.Value}else{$null})
                registry_path=$registryPath
            }
        }
    }
}
if ($sdkProducts.Count -lt 1 -or @($sdkProducts | Where-Object {$_.publisher -ne "Microsoft Corporation" -or $_.display_version -ne "10.1.26100.9457"}).Count -gt 0) {
    throw "Exact Microsoft Windows SDK product registration 10.1.26100.9457 was not established."
}
$spans = [Collections.Generic.List[object]]::new()
$spans.Add((GetSpan "GUID_NATIVE_DECLARATION" "guiddef.h" '(?ms)^#else\s*\r?\ntypedef struct _GUID\s*\{.*?\}\s*GUID;\s*\r?\n#endif\s*\r?\n#endif' $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "IID_TYPE_ALIAS" "guiddef.h" '(?m)^typedef GUID IID;\r?\n^typedef IID \*LPIID;\s*$' $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "REFIID_C_CPP_CONDITIONAL" "guiddef.h" '(?ms)^#ifndef _REFIID_DEFINED\s*\r?\n#define _REFIID_DEFINED\s*\r?\n#ifdef __cplusplus\s*\r?\n#define REFIID const IID &\s*\r?\n#else\s*\r?\n#define REFIID const IID \* __MIDL_CONST\s*\r?\n#endif\s*\r?\n#endif' $HeaderTexts $HeaderPaths))
$iidPattern = '(?ms)^// 8d536ca1-0cca-4956-a837-786963755584\s*\r?\ninterface DECLSPEC_UUID\("(?<uuid>[^"]+)"\) ID3D11ShaderReflection;\s*\r?\nDEFINE_GUID\(IID_ID3D11ShaderReflection,\s*(?<args>.*?)\);'
$spans.Add((GetSpan "ID3D11SHADERREFLECTION_IID_DECLARATION" "d3d11shader.h" $iidPattern $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "LONG_TYPEDEF" "winnt.h" '(?m)^typedef long LONG;\s*$' $HeaderTexts $HeaderPaths))
$hresultPattern = '(?ms)^#ifndef _HRESULT_DEFINED\s*\r?\n#define _HRESULT_DEFINED\s*\r?\n#ifdef __midl\s*\r?\ntypedef LONG HRESULT;\s*\r?\n#else\s*\r?\ntypedef _Return_type_success_\(return >= 0\) long HRESULT;\s*\r?\n#endif // __midl\s*\r?\n#endif // !_HRESULT_DEFINED'
$spans.Add((GetSpan "HRESULT_TYPEDEF_CONDITIONAL" "winnt.h" $hresultPattern $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "SUCCEEDED_MACRO" "winerror.h" '(?m)^#define SUCCEEDED\(hr\) \(\(\(HRESULT\)\(hr\)\) >= 0\)\s*$' $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "FAILED_MACRO" "winerror.h" '(?m)^#define FAILED\(hr\) \(\(\(HRESULT\)\(hr\)\) < 0\)\s*$' $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "HRESULT_TYPEDEF_MACRO" "winerror.h" '(?ms)^#ifdef RC_INVOKED\s*\r?\n#define _HRESULT_TYPEDEF_\(_sc\) _sc\s*\r?\n#else // RC_INVOKED\s*\r?\n#define _HRESULT_TYPEDEF_\(_sc\) \(\(HRESULT\)_sc\)\s*\r?\n#endif // RC_INVOKED' $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "E_FAIL_WIN32_GUARD" "winerror.h" '(?m)^#if defined\(_WIN32\) && !defined\(_MAC\)\s*$' $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "E_FAIL_WIN32_VALUE" "winerror.h" '(?m)^#define E_FAIL\s+_HRESULT_TYPEDEF_\(0x80004005L\)\s*$' $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "E_FAIL_NON_WIN32_ALTERNATIVE" "winerror.h" '(?m)^#define E_FAIL\s+_HRESULT_TYPEDEF_\(0x80000008L\)\s*$' $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "S_OK_VALUE" "winerror.h" '(?m)^#define S_OK\s+\(\(HRESULT\)0L\)\s*$' $HeaderTexts $HeaderPaths))
$spans.Add((GetSpan "S_FALSE_VALUE" "winerror.h" '(?m)^#define S_FALSE\s+\(\(HRESULT\)1L\)\s*$' $HeaderTexts $HeaderPaths))
$iidMatch = [regex]::Match($HeaderTexts["d3d11shader.h"], $iidPattern)
if (!$iidMatch.Success) { throw "Could not parse the exact IID initializer." }
$literalMatches = [regex]::Matches($iidMatch.Groups["args"].Value, '0x([0-9a-fA-F]+)')
if ($literalMatches.Count -ne 11) { throw "Expected 11 numeric GUID initializer fields; found $($literalMatches.Count)." }
$values = @($literalMatches | ForEach-Object {[Convert]::ToUInt64($_.Groups[1].Value,16)})
if ($values[0] -gt 4294967295 -or $values[1] -gt 65535 -or $values[2] -gt 65535) { throw "GUID Data1/Data2/Data3 initializer exceeds its declared field width." }
foreach ($value in $values[3..10]) { if ($value -gt 255) { throw "GUID Data4 element exceeds unsigned-char width." } }
$data1 = [uint32]$values[0]; $data2 = [uint16]$values[1]; $data3 = [uint16]$values[2]
$data4 = @($values[3..10] | ForEach-Object {[byte]$_})
if (![BitConverter]::IsLittleEndian) { throw "The Windows AMD64 runner is not little-endian." }
$memory = New-Object byte[] 16
[Array]::Copy([BitConverter]::GetBytes($data1),0,$memory,0,4)
[Array]::Copy([BitConverter]::GetBytes($data2),0,$memory,4,2)
[Array]::Copy([BitConverter]::GetBytes($data3),0,$memory,6,2)
[Array]::Copy([byte[]]$data4,0,$memory,8,8)
$canonical = "{0:X8}-{1:X4}-{2:X4}-{3:X2}{4:X2}-{5}" -f $data1,$data2,$data3,$data4[0],$data4[1],(($data4[2..7] | ForEach-Object {"{0:X2}" -f $_}) -join "")
$memoryHex = (($memory | ForEach-Object {"{0:X2}" -f $_}) -join " ")
$sourceUuid = $iidMatch.Groups["uuid"].Value
if ($sourceUuid.ToUpperInvariant() -ne $canonical) { throw "UUID annotation differs from DEFINE_GUID initializer." }
$guidIdentity = [pscustomobject]@{
    schema="sharnou-dg-0.2b3-guid-identity/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    sdk_include_version=$sdkVersion;data_model="Windows AMD64 LLP64";source_declaration="guiddef.h native non-MIDL branch"
    fields=@(
        [pscustomobject]@{name="Data1";declared_type="unsigned long";signedness="unsigned";width_bytes=4;alignment_bytes=4;offset_bytes=0},
        [pscustomobject]@{name="Data2";declared_type="unsigned short";signedness="unsigned";width_bytes=2;alignment_bytes=2;offset_bytes=4},
        [pscustomobject]@{name="Data3";declared_type="unsigned short";signedness="unsigned";width_bytes=2;alignment_bytes=2;offset_bytes=6},
        [pscustomobject]@{name="Data4";declared_type="unsigned char[8]";signedness="unsigned";width_bytes=8;alignment_bytes=1;offset_bytes=8}
    )
    aggregate_size_bytes=16;aggregate_alignment_bytes=4;internal_padding_bytes=0;tail_padding_bytes=0
    layout_basis="Exact pinned Microsoft declaration plus accepted B.1 AMD64 LLP64 primitive widths."
    source_spans=@("GUID_NATIVE_DECLARATION","IID_TYPE_ALIAS")
    predecessor_b1=@{artifact_id="16073760561";artifact_sha256="3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0";source_sha="41698202aa2de0f0e0b11cd73e8f8f09f4fb58e7";accepted_layout="GUID 16 bytes, alignment 4"}
}
$iidReflection = [pscustomobject]@{
    schema="sharnou-dg-0.2b3-iid-reflection/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    interface="ID3D11ShaderReflection";iid_symbol="IID_ID3D11ShaderReflection"
    source_uuid_annotation=$sourceUuid;canonical_guid_text=$canonical
    fields=@{Data1=("0x{0:X8}" -f $data1);Data2=("0x{0:X4}" -f $data2);Data3=("0x{0:X4}" -f $data3);Data4=@($data4 | ForEach-Object {"0x{0:X2}" -f $_})}
    memory_byte_order="Data1, Data2 and Data3 stored little-endian by field; Data4[0..7] stored in declared sequence. The complete 16-byte value is not reversed."
    memory_bytes_hex=$memoryHex;memory_bytes=@($memory | ForEach-Object {[int]$_})
    guid_initializer_field_count=11;uuid_matches_initializer=($sourceUuid.ToUpperInvariant() -eq $canonical)
    source_span="ID3D11SHADERREFLECTION_IID_DECLARATION"
    sdk_version_caveat="Microsoft d3d11shader.h warns that this IID may change between SDK versions when the reflection API changes. This value is qualified only for SDK 10.0.26100.0."
    no_runtime_iid_lookup=$true;no_com_method_invocation=$true
}
$refiidForms = [pscustomobject]@{
    schema="sharnou-dg-0.2b3-refiid-forms/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    iid_alias_source="typedef GUID IID;";c_form="const IID * __MIDL_CONST";cpp_form="const IID &"
    macro_guard="_REFIID_DEFINED";width_bytes=8;machine_argument_class="INTEGER_OR_POINTER_ADDRESS"
    language_semantics="C uses an explicit pointer; C++ uses a const lvalue reference. For D3DReflect the referred IID address is carried in the AMD64 integer/pointer argument slot."
    b2_accepted_parameter_map=@{
        artifact_id="16076343609";artifact_sha256="668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2"
        source_sha="f750696c13e9c7b67461d67dfcb93f1923985bec"
        original_file="DG-0.2B.2-ParameterLocations.json"
        original_file_sha256="9c917bfbdf326ba3c2bb10334ca8bba00c927a278e89d8f43af01d6f9f57525d"
        function="D3DReflect";parameter_position=3;parameter_name="pInterface";declared_type="REFIID"
        width_bytes=8;register="R8";caller_home_offset="0x10";callee_home_offset="0x18"
    }
    no_reference_binding_probe=$true;no_function_pointer_binding=$true;no_is_equal_iid_call=$true;no_query_interface=$true
    source_span="REFIID_C_CPP_CONDITIONAL"
}
$hresultExamples = @()
foreach ($entry in @(
    @{name="S_OK";hex="00000000";meaning="success status"},
    @{name="S_FALSE";hex="00000001";meaning="nonzero success status"},
    @{name="E_FAIL";hex="80004005";meaning="failure status"}
)) {
    $u = [Convert]::ToUInt64($entry.hex,16); $signed = ConvertToSigned32 $u
    $hresultExamples += [pscustomobject]@{
        name=$entry.name;unsigned_hex=("0x"+$entry.hex);unsigned_value=$u
        signed_int32_value=$signed;succeeded=($signed -ge 0);failed=($signed -lt 0);meaning=$entry.meaning
    }
}
$hresultSemantics = [pscustomobject]@{
    schema="sharnou-dg-0.2b3-hresult-semantics/1";status="SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"
    native_c_cpp_definition="typedef _Return_type_success_(return >= 0) long HRESULT;"
    midl_definition="typedef LONG HRESULT;";long_definition="typedef long LONG;"
    native_alias_reconciliation="Native C/C++ uses annotated signed long HRESULT; LONG is also typedef long. MIDL uses typedef LONG HRESULT. The accepted Windows AMD64 LLP64 baseline establishes long/LONG/HRESULT as signed 32-bit values."
    width_bytes=4;signedness="signed";value_domain="two's-complement signed 32-bit interpretation"
    succeeded_macro="(((HRESULT)(hr)) >= 0)";failed_macro="(((HRESULT)(hr)) < 0)"
    classification_rule="SUCCEEDED is true exactly for nonnegative signed 32-bit values; FAILED is true exactly for negative signed 32-bit values."
    hresult_typedef_macro_normal_compilation="((HRESULT)_sc)";resource_compiler_branch="RC_INVOKED uses the uncast _sc token and is excluded."
    e_fail_windows_branch="0x80004005L";e_fail_non_windows_alternative="0x80000008L"
    e_fail_guard="defined(_WIN32) && !defined(_MAC)";target_branch="Windows AMD64 selects the _WIN32 non-Mac branch."
    examples=$hresultExamples;arithmetic_only=$true;no_target_function_called=$true;no_runtime_hresult_observed=$true
    source_spans=@("LONG_TYPEDEF","HRESULT_TYPEDEF_CONDITIONAL","SUCCEEDED_MACRO","FAILED_MACRO","HRESULT_TYPEDEF_MACRO","E_FAIL_WIN32_GUARD","E_FAIL_WIN32_VALUE","E_FAIL_NON_WIN32_ALTERNATIVE","S_OK_VALUE","S_FALSE_VALUE")
    predecessor_b1=@{artifact_id="16073760561";artifact_sha256="3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0";accepted_LONG_width=4;accepted_HRESULT_width=4}
}
$provenance = [pscustomobject]@{
    schema="sharnou-dg-0.2b3-source-provenance/1";status="MICROSOFT_SDK_SOURCE_CAPTURED"
    captured_utc=$Started.ToString("o");sdk_include_version=$sdkVersion
    runner_image=@{runner_os=$env:RUNNER_OS;runner_arch=$env:RUNNER_ARCH;image_os=$env:ImageOS;image_version=$env:ImageVersion;github_sha=$env:GITHUB_SHA;github_ref=$env:GITHUB_REF;run_id=$env:GITHUB_RUN_ID;run_attempt=$env:GITHUB_RUN_ATTEMPT;os_caption=$os.Caption;os_version=$os.Version;os_build=$os.BuildNumber;os_architecture=$os.OSArchitecture}
    sdk_product_registry=$sdkProducts;selected_headers=@($HeaderRecords);source_spans=@($spans)
    immutable_predecessors=@(
        @{milestone="DG-0.2B.1";source_sha="41698202aa2de0f0e0b11cd73e8f8f09f4fb58e7";run_id="47848969749";artifact_id="16073760561";artifact_sha256="3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0"},
        @{milestone="DG-0.2B.2";source_sha="f750696c13e9c7b67461d67dfcb93f1923985bec";run_id="47856860224";artifact_id="16076343609";artifact_sha256="668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2";parameter_locations_sha256="9c917bfbdf326ba3c2bb10334ca8bba00c927a278e89d8f43af01d6f9f57525d"}
    )
    source_capture_limits=@(
        "Raw source files are copied byte-for-byte from the preinstalled Microsoft Windows SDK tree and matched to accepted B.1 header digests.",
        "No SDK installation, header substitution, compiler, linker, DLL load or target API invocation occurred.",
        "No COM method, QueryInterface, GUID comparison API, callback, CPUID/XGETBV probe or Engine runtime/import/executable modification occurred."
    )
}
$diff = [System.Text.StringBuilder]::new()
[void]$diff.AppendLine("# DG-0.2B.3 — GUID, REFIID and HRESULT source reconciliation")
[void]$diff.AppendLine()
[void]$diff.AppendLine("**Status:** source captured; independent verification and external ZIP inspection pending. This is not an ACCEPT decision.")
[void]$diff.AppendLine("Source revision: $env:GITHUB_SHA; SDK include: $sdkVersion; runner: $($os.Caption) build $($os.BuildNumber), AMD64.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## GUID field layout")
[void]$diff.AppendLine("guiddef.h declares Data1 as unsigned long, Data2/Data3 as unsigned short and Data4 as eight unsigned chars in the native non-MIDL branch. The accepted B.1 LLP64 type baseline gives widths 4/2/2/8. Offsets are 0/4/6/8; aggregate size 16, alignment 4, no internal or tail padding.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## ID3D11ShaderReflection IID")
[void]$diff.AppendLine("The d3d11shader.h interface UUID annotation and DEFINE_GUID(IID_ID3D11ShaderReflection, ...) are tied to the same named interface declaration. Canonical text: $canonical. Native field-storage bytes: $memoryHex.")
[void]$diff.AppendLine("Byte conversion is little-endian for the first three scalar fields only; Data4 remains in declaration order. The entire GUID is not reversed.")
[void]$diff.AppendLine("The pinned Microsoft header itself warns that this IID may change across SDK versions as the reflection API changes; no cross-version promise is made.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## REFIID")
[void]$diff.AppendLine("The exact source macro is C++ const IID & and C const IID * __MIDL_CONST. The B.2 D3DReflect third argument pInterface is an 8-byte address in R8. This evidence does not bind a reference, call IsEqualIID, QueryInterface or dispatch COM.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## HRESULT")
[void]$diff.AppendLine("Native C/C++ uses annotated signed long HRESULT; the MIDL branch says LONG HRESULT, and LONG itself is typedef long LONG. On Windows AMD64 LLP64 the accepted B.1 baseline fixes this as signed 32-bit.")
[void]$diff.AppendLine("SUCCEEDED(hr) compares the HRESULT-cast value >= 0; FAILED(hr) compares it < 0. S_FALSE (1) is a nonzero success. E_FAIL is 0x80004005 on the Windows _WIN32 && !_MAC source branch; the non-Windows alternative is 0x80000008 and is not selected here.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("All examples are integer arithmetic only. No target function result or runtime status was observed.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Hard exclusions")
[void]$diff.AppendLine("No DLL load, D3DCompiler call, COM dispatch, QueryInterface, GUID comparison API, callback, shader compilation, compiler probe, processor feature probe or Engine runtime/source/import/EXE modification.")
$unresolved = @"
# DG-0.2B.3 unresolved items

Semantic source capture completed with no known missing GUID/IID/REFIID/HRESULT fact within the bounded scope. Independent verification and downloaded-artifact ZIP/manifest inspection remain mandatory before ACCEPT. The IID is version-bounded to Microsoft Windows SDK 10.0.26100.0; no cross-version identity claim is made.

No API function, COM method, callback or runtime status was invoked or observed.
"@
WriteJson (Join-Path $Out "DG-0.2B.3-GuidIdentity.json") $guidIdentity
WriteJson (Join-Path $Out "DG-0.2B.3-IID-Reflection.json") $iidReflection
WriteJson (Join-Path $Out "DG-0.2B.3-REFIID-Forms.json") $refiidForms
WriteJson (Join-Path $Out "DG-0.2B.3-HRESULT-Semantics.json") $hresultSemantics
WriteJson (Join-Path $Out "DG-0.2B.3-SourceProvenance.json") $provenance
WriteText (Join-Path $Out "DG-0.2B.3-DeclarationDiff.md") $diff.ToString()
WriteText (Join-Path $Out "DG-0.2B.3-Unresolved.md") $unresolved
Log "Captured $($HeaderRecords.Count) byte-pinned Microsoft headers and $($spans.Count) exact declaration spans."
Log "Derived IID $canonical; native bytes $memoryHex; HRESULT examples S_OK, S_FALSE and E_FAIL."
Log "Capture candidate only. The separate verifier and downloaded artifact inspection decide qualification."
WriteText (Join-Path $Out "DG-0.2B.3-Run.log") (($Log -join $NL) + $NL)
if ($HeaderRecords.Count -ne 9 -or $spans.Count -ne 14) { throw "Unexpected evidence source set or span count." }
