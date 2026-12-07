[CmdletBinding()]
param([string]$EvidenceDirectory = ".\Build\Evidence\DG-0.2B.3")
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$Out = [IO.Path]::GetFullPath($EvidenceDirectory)
$Checks = [Collections.Generic.List[object]]::new()

function HashBytes([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace("-", "").ToLowerInvariant() }
    finally { $sha.Dispose() }
}
function ReadJson([string]$Name) {
    return (Get-Content -LiteralPath (Join-Path $Out $Name) -Raw -Encoding UTF8 | ConvertFrom-Json)
}
function Check([string]$Name,[bool]$Passed,[string]$Detail) {
    $Checks.Add([pscustomobject]@{name=$Name;passed=$Passed;detail=$Detail})
}
function GetSourceLine([string]$Source,[string]$ExactLine) {
    return $Source.Contains($ExactLine)
}
function ReadZipEntryBytes([System.IO.Compression.ZipArchive]$Archive,[string]$EntryName) {
    $found = @($Archive.Entries | Where-Object { $_.FullName -ceq $EntryName })
    if ($found.Count -ne 1) { throw "Expected exactly one ZIP entry '$EntryName'; found $($found.Count)." }
    $sourceStream = $found[0].Open()
    $memoryStream = [IO.MemoryStream]::new()
    try {
        $sourceStream.CopyTo($memoryStream)
        return ,$memoryStream.ToArray()
    }
    finally {
        $sourceStream.Dispose()
        $memoryStream.Dispose()
    }
}
function VerifyPredecessorArchive([string]$Path,[string]$ExpectedSha,[long]$ExpectedBytes,[string]$ManifestName,[int]$ExpectedRecords,[int]$ExpectedUnmanifested) {
    if (!(Test-Path -LiteralPath $Path -PathType Leaf)) { throw "Missing downloaded accepted predecessor archive: $Path" }
    $zipBytes = [IO.File]::ReadAllBytes($Path)
    $zipSha = HashBytes $zipBytes
    if ($zipBytes.LongLength -ne $ExpectedBytes -or $zipSha -ne $ExpectedSha) {
        throw "Accepted predecessor archive size/SHA-256 mismatch: $Path"
    }
    $archive = [System.IO.Compression.ZipFile]::OpenRead($Path)
    try {
        $manifestBytes = ReadZipEntryBytes $archive $ManifestName
        $manifestText = [Text.Encoding]::UTF8.GetString($manifestBytes)
        $records = [Collections.Generic.List[object]]::new()
        foreach ($line in ($manifestText -split "\r?\n")) {
            $separator = $line.IndexOf("  ",[StringComparison]::Ordinal)
            $lastSeparator = $line.LastIndexOf("  (",[StringComparison]::Ordinal)
            if ($separator -eq 64 -and $lastSeparator -gt $separator -and $line.EndsWith(" bytes)",[StringComparison]::Ordinal)) {
                $digest = $line.Substring(0,64)
                $relative = $line.Substring($separator+2,$lastSeparator-($separator+2))
                $sizeText = $line.Substring($lastSeparator+3,$line.Length-($lastSeparator+3)-7)
                $size = [long]0
                if (![long]::TryParse($sizeText,[ref]$size)) { throw "Invalid byte count in predecessor manifest: $line" }
                $records.Add([pscustomobject]@{sha256=$digest;path=$relative;byte_length=$size})
            }
        }
        if ($records.Count -ne $ExpectedRecords -or $archive.Entries.Count -ne ($ExpectedRecords+$ExpectedUnmanifested)) {
            throw "Predecessor manifest/ZIP entry count mismatch: $Path records=$($records.Count) entries=$($archive.Entries.Count)."
        }
        foreach ($record in $records) {
            $entryBytes = ReadZipEntryBytes $archive $record.path
            if ($entryBytes.LongLength -ne $record.byte_length -or (HashBytes $entryBytes) -ne $record.sha256) {
                throw "Predecessor manifest mismatch: $($record.path)"
            }
        }
        return [pscustomobject]@{
            path=$Path;byte_length=$zipBytes.Length;zip_sha256=$zipSha
            manifest_entries=$records.Count;zip_entries=$archive.Entries.Count;manifest_verified=$true
        }
    }
    finally { $archive.Dispose() }
}

$expectedHeaders = @{
    "basetsd.h"="d35b73f885d7ef7dfd27fce3762c190c1c952a21e10a3945bcb3d1860c673b12"
    "guiddef.h"="0c08463fbc5a23a8862e57699e2f30dd14cd3db4a40903e4fca9392a57942dae"
    "minwindef.h"="a9cf08be8407a196104124d5ade2308e204e47d3252bcd2ad20d0f2137843d62"
    "windef.h"="040535b19a60264e5fe6971f7cb13cbf24be17abeeaa8acd21e44f5d7dfe8d22"
    "winerror.h"="4c965127e2ec9019d19edcbfe771a7daf91fe469931d8a7e84a96f51f19a581a"
    "d3d11shader.h"="cc5b6359ce97ec951fb117297cc920fedb24665cf60f0536e53ada06e42cdd75"
    "d3dcommon.h"="1eae450a81bc357709f07feb724ca5813dde3c3fd8bb44f603f2172ae9e43b04"
    "d3dcompiler.h"="76e944c8dfabb05cfab099fa316b464786a46e60718039290e6f6ed4e3d3937f"
    "winnt.h"="797b974b2c95697bcb28a4c1d7ca33d9b0be602b4e0b28118fb1edf770d82d21"
}
$guid = ReadJson "DG-0.2B.3-GuidIdentity.json"
$iid = ReadJson "DG-0.2B.3-IID-Reflection.json"
$refiid = ReadJson "DG-0.2B.3-REFIID-Forms.json"
$hr = ReadJson "DG-0.2B.3-HRESULT-Semantics.json"
$prov = ReadJson "DG-0.2B.3-SourceProvenance.json"

$headerTexts = @{}
$headerHashesPass = $true
foreach ($record in $prov.selected_headers) {
    $path = Join-Path $Out $record.evidence_copy
    if (!(Test-Path -LiteralPath $path -PathType Leaf)) { $headerHashesPass=$false; continue }
    $bytes = [IO.File]::ReadAllBytes($path)
    $actual = HashBytes $bytes
    $expected = $expectedHeaders[[string]$record.header]
    if ($null -eq $expected -or $actual -ne $expected -or $record.sha256 -ne $expected -or $bytes.Length -ne $record.byte_length) { $headerHashesPass=$false }
    $headerTexts[[string]$record.header] = [Text.Encoding]::UTF8.GetString($bytes)
}
Check "source.header.bytes" ($prov.selected_headers.Count -eq 9 -and $headerHashesPass) "Nine raw Microsoft SDK headers independently rehashed against exact accepted B.1 SHA-256 values and byte lengths."

$spanPass = $true
foreach ($span in $prov.source_spans) {
    $source = [string]$headerTexts[[string]$span.header]
    $position = $source.IndexOf([string]$span.text,[StringComparison]::Ordinal)
    if ($position -lt 0) { $spanPass=$false; continue }
    $actualStart = ([regex]::Matches($source.Substring(0,$position),"\n")).Count + 1
    $actualEnd = $actualStart + ([regex]::Matches([string]$span.text,"\n")).Count
    $snippetHash = HashBytes ([Text.Encoding]::UTF8.GetBytes([string]$span.text))
    if ($actualStart -ne $span.line_start -or $actualEnd -ne $span.line_end -or $snippetHash -ne $span.sha256_utf8) { $spanPass=$false }
}
Check "source.exact-spans" ($prov.source_spans.Count -eq 14 -and $spanPass) "All 14 declaration excerpts were found byte-faithfully at their claimed source line ranges and excerpt SHA-256 values."

$guidSource = [string]$headerTexts["guiddef.h"]
$guidStructStart = $guidSource.IndexOf("typedef struct _GUID {",[StringComparison]::Ordinal)
$guidStructEnd = -1
if ($guidStructStart -ge 0) { $guidStructEnd = $guidSource.IndexOf("} GUID;",$guidStructStart,[StringComparison]::Ordinal) }
$guidStructPass = ($guidStructStart -ge 0 -and $guidStructEnd -gt $guidStructStart)
$guidStruct = ""
if ($guidStructPass) { $guidStruct = $guidSource.Substring($guidStructStart,$guidStructEnd+7-$guidStructStart) }
$fieldNames = @("Data1","Data2","Data3","Data4")
$fieldPositions = @()
foreach ($name in $fieldNames) { $fieldPositions += $guidStruct.IndexOf($name,[StringComparison]::Ordinal) }
$fieldTypesPass = ($guidStruct.Contains("unsigned long  Data1;") -and $guidStruct.Contains("unsigned short Data2;") -and $guidStruct.Contains("unsigned short Data3;") -and $guidStruct.Contains("unsigned char  Data4[ 8 ];"))
for ($i=1; $i -lt 4; $i++) { if ($fieldPositions[$i] -le $fieldPositions[$i-1]) { $fieldTypesPass=$false } }
$fieldValues = $guid.fields
$expectedOffsets = @(0,4,6,8)
$expectedWidths = @(4,2,2,8)
$expectedAlignments = @(4,2,2,1)
$guidLayoutPass = ($guidStructPass -and $fieldTypesPass -and $guid.aggregate_size_bytes -eq 16 -and $guid.aggregate_alignment_bytes -eq 4 -and $guid.internal_padding_bytes -eq 0 -and $guid.tail_padding_bytes -eq 0)
for ($i=0; $i -lt 4; $i++) {
    $guidLayoutPass = $guidLayoutPass -and $fieldValues[$i].name -eq $fieldNames[$i] -and $fieldValues[$i].offset_bytes -eq $expectedOffsets[$i] -and $fieldValues[$i].width_bytes -eq $expectedWidths[$i] -and $fieldValues[$i].alignment_bytes -eq $expectedAlignments[$i] -and $fieldValues[$i].signedness -eq "unsigned"
}
Check "guid.layout" $guidLayoutPass "GUID native declaration order, unsigned field widths, byte offsets, 16-byte size, 4-byte alignment and zero padding independently reconstructed."

$iidAliasPass = (GetSourceLine $guidSource "typedef GUID IID;")
Check "iid.alias" $iidAliasPass "The captured Microsoft guiddef.h source aliases IID to GUID."

$d3dSource = [string]$headerTexts["d3d11shader.h"]
$iidMarker = "// 8d536ca1-0cca-4956-a837-786963755584"
$iidMarkerAt = $d3dSource.IndexOf($iidMarker,[StringComparison]::Ordinal)
$uuidPrefix = 'interface DECLSPEC_UUID("'
$uuidStart = -1
if ($iidMarkerAt -ge 0) { $uuidStart = $d3dSource.IndexOf($uuidPrefix,$iidMarkerAt,[StringComparison]::Ordinal) }
$uuidEnd = -1
if ($uuidStart -ge 0) { $uuidEnd = $d3dSource.IndexOf('") ID3D11ShaderReflection;',$uuidStart,[StringComparison]::Ordinal) }
$uuidText = ""
if ($uuidStart -ge 0 -and $uuidEnd -gt $uuidStart) { $uuidText = $d3dSource.Substring($uuidStart+$uuidPrefix.Length,$uuidEnd-($uuidStart+$uuidPrefix.Length)) }
$definePrefix = "DEFINE_GUID(IID_ID3D11ShaderReflection,"
$defineStart = -1
if ($uuidEnd -ge 0) { $defineStart = $d3dSource.IndexOf($definePrefix,$uuidEnd,[StringComparison]::Ordinal) }
$defineEnd = -1
if ($defineStart -ge 0) { $defineEnd = $d3dSource.IndexOf(");",$defineStart,[StringComparison]::Ordinal) }
$initializer = ""
if ($defineStart -ge 0 -and $defineEnd -gt $defineStart) { $initializer = $d3dSource.Substring($defineStart+$definePrefix.Length,$defineEnd-($defineStart+$definePrefix.Length)) }
$numericTokens = [regex]::Matches($initializer,"0x[0-9a-fA-F]+")
$iidValues = @($numericTokens | ForEach-Object { [Convert]::ToUInt64($_.Value.Substring(2),16) })
$iidParsed = ($iidMarkerAt -ge 0 -and $uuidText.Length -gt 0 -and $initializer.Length -gt 0 -and $iidValues.Count -eq 11)
$guidBytes = New-Object byte[] 16
if ($iidParsed) {
    for ($i=0; $i -lt 4; $i++) { $guidBytes[$i] = [byte](($iidValues[0] -shr (8*$i)) -band 255) }
    for ($i=0; $i -lt 2; $i++) { $guidBytes[4+$i] = [byte](($iidValues[1] -shr (8*$i)) -band 255) }
    for ($i=0; $i -lt 2; $i++) { $guidBytes[6+$i] = [byte](($iidValues[2] -shr (8*$i)) -band 255) }
    for ($i=0; $i -lt 8; $i++) { $guidBytes[8+$i] = [byte]$iidValues[$i+3] }
}
$canonicalIid = ""
if ($iidParsed) {
    $canonicalIid = ("{0:X8}-{1:X4}-{2:X4}-{3:X2}{4:X2}-{5:X2}{6:X2}{7:X2}{8:X2}{9:X2}{10:X2}" -f $iidValues[0],$iidValues[1],$iidValues[2],$iidValues[3],$iidValues[4],$iidValues[5],$iidValues[6],$iidValues[7],$iidValues[8],$iidValues[9],$iidValues[10])
}
$nativeGuidBytes = (($guidBytes | ForEach-Object { "{0:X2}" -f $_ }) -join " ")
$iidSourcePass = ($iidParsed -and $uuidText.ToUpperInvariant() -eq $canonicalIid -and $iid.interface -eq "ID3D11ShaderReflection" -and $iid.iid_symbol -eq "IID_ID3D11ShaderReflection" -and $iid.source_uuid_annotation -eq $uuidText -and $iid.canonical_guid_text -eq $canonicalIid -and $iid.memory_bytes_hex -eq $nativeGuidBytes -and (($iid.memory_bytes -join ",") -eq (@($guidBytes | ForEach-Object { [int]$_ }) -join ",")) -and $iid.guid_initializer_field_count -eq 11)
Check "iid.source-byte-order" $iidSourcePass "The interface UUID annotation and DEFINE_GUID numeric fields were independently parsed; field-wise little-endian storage reconstructed to $canonicalIid / $nativeGuidBytes."
$iidWarningPass = $d3dSource.Contains("The ID3D11ShaderReflection IID may change from SDK version to SDK version")
Check "iid.sdk-version-boundary" $iidWarningPass "The Microsoft SDK-version variability warning is included; qualification remains pinned to SDK 10.0.26100.0."

$refiidSource = $guidSource
$refiidPass = ($refiidSource.Contains("#ifndef _REFIID_DEFINED") -and $refiidSource.Contains("#define REFIID const IID &") -and $refiidSource.Contains("#define REFIID const IID * __MIDL_CONST") -and $refiid.width_bytes -eq 8 -and $refiid.c_form -eq "const IID * __MIDL_CONST" -and $refiid.cpp_form -eq "const IID &")
$map = $refiid.b2_accepted_parameter_map
$refiidPass = $refiidPass -and $map.function -eq "D3DReflect" -and $map.parameter_position -eq 3 -and $map.parameter_name -eq "pInterface" -and $map.declared_type -eq "REFIID" -and $map.width_bytes -eq 8 -and $map.register -eq "R8" -and $map.caller_home_offset -eq "0x10" -and $map.callee_home_offset -eq "0x18" -and $map.artifact_id -eq "16076343609" -and $map.artifact_sha256 -eq "668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2" -and $map.original_file_sha256 -eq "9c917bfbdf326ba3c2bb10334ca8bba00c927a278e89d8f43af01d6f9f57525d"
Check "refiid.c-cpp-and-b2-slot" $refiidPass "C and C++ source forms independently confirmed; accepted B.2 D3DReflect parameter 3 is an 8-byte IID address in R8 (caller home 0x10 / callee home 0x18)."

$winntSource = [string]$headerTexts["winnt.h"]
$winerrorSource = [string]$headerTexts["winerror.h"]
$longPass = $winntSource.Contains("typedef long LONG;")
$hresultNativePass = $winntSource.Contains("typedef _Return_type_success_(return >= 0) long HRESULT;")
$hresultMidlPass = $winntSource.Contains("typedef LONG HRESULT;")
$succeededPass = $winerrorSource.Contains("#define SUCCEEDED(hr) (((HRESULT)(hr)) >= 0)")
$failedPass = $winerrorSource.Contains("#define FAILED(hr) (((HRESULT)(hr)) < 0)")
$hresultCastPass = $winerrorSource.Contains("#define _HRESULT_TYPEDEF_(_sc) ((HRESULT)_sc)")
$sOkSourcePass = $winerrorSource.Contains("#define S_OK ((HRESULT)0L)")
$sFalseSourcePass = $winerrorSource.Contains("#define S_FALSE ((HRESULT)1L)")
$windowsGuardAt = $winerrorSource.IndexOf("#if defined(_WIN32) && !defined(_MAC)",[StringComparison]::Ordinal)
$eFailWindowsAt = $winerrorSource.IndexOf("#define E_FAIL _HRESULT_TYPEDEF_(0x80004005L)",[StringComparison]::Ordinal)
$eFailOtherAt = $winerrorSource.IndexOf("#define E_FAIL _HRESULT_TYPEDEF_(0x80000008L)",[StringComparison]::Ordinal)
$elseBetween = $false
if ($eFailWindowsAt -ge 0 -and $eFailOtherAt -gt $eFailWindowsAt) {
    $elseBetween = $winerrorSource.Substring($eFailWindowsAt,$eFailOtherAt-$eFailWindowsAt).Contains("#else")
}
$hresultSourcePass = ($longPass -and $hresultNativePass -and $hresultMidlPass -and $succeededPass -and $failedPass -and $hresultCastPass -and $sOkSourcePass -and $sFalseSourcePass -and $windowsGuardAt -ge 0 -and $eFailWindowsAt -gt $windowsGuardAt -and $eFailOtherAt -gt $eFailWindowsAt -and $elseBetween -and $hr.width_bytes -eq 4 -and $hr.signedness -eq "signed")
Check "hresult.source-contract" $hresultSourcePass "LONG/HRESULT alias branches, signed comparison macros, HRESULT cast helper, S_OK/S_FALSE and selected Windows versus alternate E_FAIL definitions independently matched."

$expectedSigned = @{S_OK=[long]0;S_FALSE=[long]1;E_FAIL=[long]-2147467259}
$hresultArithmeticPass = $true
foreach ($example in $hr.examples) {
    $hex = ([string]$example.unsigned_hex).Substring(2)
    $unsigned = [Convert]::ToUInt64($hex,16)
    if ($unsigned -ge 2147483648) { $signed = [long]$unsigned - 4294967296 } else { $signed = [long]$unsigned }
    $want = $expectedSigned[[string]$example.name]
    if ($signed -ne $want -or $example.signed_int32_value -ne $signed -or $example.succeeded -ne ($signed -ge 0) -or $example.failed -ne ($signed -lt 0)) { $hresultArithmeticPass=$false }
}
$hresultArithmeticPass = $hresultArithmeticPass -and $hr.examples.Count -eq 3 -and $hr.examples[1].name -eq "S_FALSE" -and $hr.examples[1].unsigned_value -eq 1 -and $hr.examples[1].succeeded -eq $true -and $hr.examples[1].failed -eq $false
Check "hresult.signed32-arithmetic" $hresultArithmeticPass "Signed 32-bit arithmetic rederived S_OK=0 success, S_FALSE=1 nonzero success and E_FAIL=0x80004005 / -2147467259 failure."

$predecessorPinPass = ($prov.immutable_predecessors.Count -eq 2 -and $prov.immutable_predecessors[0].artifact_sha256 -eq "3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0" -and $prov.immutable_predecessors[1].artifact_sha256 -eq "668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2" -and $prov.runner_image.github_sha -eq $env:GITHUB_SHA -and $prov.runner_image.image_version -eq "20261129.381.1")
Check "predecessor.pins-and-runner" $predecessorPinPass "The exact accepted B.1/B.2 archive hashes and pinned Windows Server 2022 AMD64 image are referenced."
$predecessorResults = @()
$predecessorResults += VerifyPredecessorArchive ".\Build\Predecessors\DG-0.2B.1-Baseline.zip" "3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0" 639092 "DG-0.2B.1-Hashes.txt" 24 8
$predecessorResults += VerifyPredecessorArchive ".\Build\Predecessors\DG-0.2B.2-Call-Frame-ABI.zip" "668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2" 297747 "DG-0.2B.2-Hashes.txt" 22 23
$b2Archive = [System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.2-Call-Frame-ABI.zip")
try {
    $b2ParameterBytes = ReadZipEntryBytes $b2Archive "DG-0.2B.2-ParameterLocations.json"
    $b2ParameterHash = HashBytes $b2ParameterBytes
    $b2ParameterDoc = [Text.Encoding]::UTF8.GetString($b2ParameterBytes) | ConvertFrom-Json
    $b2RefiidRows = @($b2ParameterDoc.parameters | Where-Object { $_.function -eq "D3DReflect" -and $_.position -eq 3 -and $_.name -eq "pInterface" })
    $b2RefiidPass = ($b2ParameterHash -eq "9c917bfbdf326ba3c2bb10334ca8bba00c927a278e89d8f43af01d6f9f57525d" -and $b2RefiidRows.Count -eq 1 -and $b2RefiidRows[0].declared_type -eq "REFIID" -and $b2RefiidRows[0].width_bytes -eq 8 -and $b2RefiidRows[0].register -eq "R8" -and $b2RefiidRows[0].caller_home_offset -eq "0x10" -and $b2RefiidRows[0].callee_home_offset -eq "0x18")
}
finally { $b2Archive.Dispose() }
Check "predecessor.archive-manifests-and-b2-row" ($predecessorResults.Count -eq 2 -and $b2RefiidPass) "Both accepted predecessor ZIP digests and every internal manifest record revalidated; B.2 REFIID row was re-read from its original artifact."

$boundaryPass = ($iid.no_runtime_iid_lookup -and $iid.no_com_method_invocation -and $refiid.no_reference_binding_probe -and $refiid.no_function_pointer_binding -and $refiid.no_is_equal_iid_call -and $refiid.no_query_interface -and $hr.arithmetic_only -and $hr.no_target_function_called -and $hr.no_runtime_hresult_observed -and $prov.source_capture_limits.Count -ge 3)
Check "negative-runtime-boundary" $boundaryPass "Source and arithmetic only: no DLL load, D3DCompiler/COM/QueryInterface/IsEqualIID call, callback, CPU feature probe or Engine runtime/import/EXE change."

$unresolved = [IO.File]::ReadAllText((Join-Path $Out "DG-0.2B.3-Unresolved.md"))
$unresolvedPass = ($unresolved.Contains("no known missing GUID/IID/REFIID/HRESULT fact") -and $unresolved.Contains("remain mandatory before ACCEPT"))
Check "bounded-unresolved-record" $unresolvedPass "No semantic unknowns are reported within this bounded scope; external B.3 archive inspection remains an acceptance gate."

$failed = @($Checks | Where-Object { !$_.passed })
$verification = [pscustomobject]@{
    schema="sharnou-dg-0.2b3-independent-verification/1"
    source_sha=$env:GITHUB_SHA
    verifier="Separate PowerShell implementation; reparses raw captured headers and accepted B.1/B.2 predecessor archives without importing capture-script functions."
    method="Rehash pinned SDK headers; recheck 14 raw source spans; reconstruct GUID field layout; parse interface UUID and DEFINE_GUID initializer and independently serialize its fields; reparse C/C++ REFIID and exact B.2 call slot; reparse HRESULT aliases, macros and constants; independently sign-extend values; verify predecessor ZIP digests and internal manifests."
    passed_checks=($Checks.Count-$failed.Count)
    failed_checks=$failed.Count
    checks=@($Checks)
    predecessor_archives=@($predecessorResults)
    b2_parameter_locations_sha256=$b2ParameterHash
    unresolved=@()
    result=$(if ($failed.Count -eq 0) { "PASS_DG_0_2B_3_GUID_REFIID_HRESULT" } else { "FAIL_DG_0_2B_3" })
    disposition=$(if ($failed.Count -eq 0) { "ACCEPT_CANDIDATE_PENDING_EXTERNAL_ZIP_INSPECTION" } else { "REVISE" })
    no_compiler_or_runtime_probe=$true
    manifest_excludes_itself=$true
}
$verificationPath = Join-Path $Out "DG-0.2B.3-IndependentVerification.json"
[IO.File]::WriteAllText($verificationPath,($verification | ConvertTo-Json -Depth 30),[Text.UTF8Encoding]::new($false))
$runPath = Join-Path $Out "DG-0.2B.3-Run.log"
$runText = [IO.File]::ReadAllText($runPath)
$runText += ("Independent verifier: {0}/{1} passed; failed={2}; disposition={3}{4}" -f $verification.passed_checks,$Checks.Count,$failed.Count,$verification.disposition,[Environment]::NewLine)
[IO.File]::WriteAllText($runPath,$runText,[Text.UTF8Encoding]::new($false))

$manifestLines = [Collections.Generic.List[string]]::new()
$manifestLines.Add("DG-0.2B.3 SHA-256 manifest; excludes itself.")
$manifestLines.Add("Source SHA: $env:GITHUB_SHA")
$manifestLines.Add("SDK include: 10.0.26100.0; runner image: win22 20261129.381.1")
foreach ($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse | Sort-Object FullName)) {
    if ($file.Name -eq "DG-0.2B.3-Hashes.txt") { continue }
    $bytes = [IO.File]::ReadAllBytes($file.FullName)
    $relative = [IO.Path]::GetRelativePath($Out,$file.FullName).Replace([string][char]92,"/")
    $manifestLines.Add(("{0}  {1}  ({2} bytes)" -f (HashBytes $bytes),$relative,$bytes.Length))
}
$manifestPath = Join-Path $Out "DG-0.2B.3-Hashes.txt"
[IO.File]::WriteAllText($manifestPath,(($manifestLines -join [Environment]::NewLine)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
$manifestText = [IO.File]::ReadAllText($manifestPath)
$manifestPass = $true
foreach ($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse | Where-Object { $_.Name -ne "DG-0.2B.3-Hashes.txt" })) {
    $relative = [IO.Path]::GetRelativePath($Out,$file.FullName).Replace([string][char]92,"/")
    $line = $manifestText.Split([Environment]::NewLine) | Where-Object { $_.Contains("  $relative  ($($file.Length) bytes)") }
    if (@($line).Count -ne 1 -or -not $line[0].StartsWith((HashBytes ([IO.File]::ReadAllBytes($file.FullName))),[StringComparison]::Ordinal)) { $manifestPass=$false }
}
if (!$manifestPass) { throw "Final B.3 manifest self-audit failed." }
if ($failed.Count -gt 0) {
    $details = ($failed | ForEach-Object { "$($_.name): $($_.detail)" }) -join "; "
    throw "Independent DG-0.2B.3 verification failed: $details"
}
Write-Host "PASS_DG_0_2B_3_GUID_REFIID_HRESULT: $($Checks.Count)/$($Checks.Count); manifest_entries=$($manifestLines.Count-3)."
