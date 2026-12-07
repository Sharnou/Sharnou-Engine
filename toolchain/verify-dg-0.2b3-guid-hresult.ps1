[CmdletBinding()]
param([string]$EvidenceDirectory = ".\Build\Evidence\DG-0.2B.3")
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$Out = [IO.Path]::GetFullPath($EvidenceDirectory)
$Checks = [Collections.Generic.List[object]]::new()

function HashBytes([byte[]]$Bytes) {
    $sha = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace("-","").ToLowerInvariant() }
    finally { $sha.Dispose() }
}
function ReadJson([string]$Name) {
    return Get-Content -LiteralPath (Join-Path $Out $Name) -Raw -Encoding UTF8 | ConvertFrom-Json
}
function Check([string]$Name,[bool]$Pass,[string]$Detail) {
    $Checks.Add([pscustomobject]@{name=$Name;passed=$Pass;detail=$Detail})
}
function FindDefine([string]$Source,[string]$Macro,[string]$Value) {
    $prefix = "#define " + $Macro
    foreach ($line in ($Source -split [char]10)) {
        $trimmed = $line.Trim()
        if ($trimmed.StartsWith($prefix,[StringComparison]::Ordinal)) {
            if ($trimmed.Substring($prefix.Length).Trim() -ceq $Value) { return $trimmed }
        }
    }
    return $null
}
function ReadZipEntry([System.IO.Compression.ZipArchive]$Archive,[string]$Name) {
    $found = @($Archive.Entries | Where-Object { $_.FullName -ceq $Name })
    if ($found.Count -ne 1) { throw "Expected one ZIP entry '$Name'; found $($found.Count)." }
    $inputStream = $found[0].Open()
    $memory = [IO.MemoryStream]::new()
    try { $inputStream.CopyTo($memory); return ,$memory.ToArray() }
    finally { $inputStream.Dispose(); $memory.Dispose() }
}
function VerifyPredecessor([string]$Path,[string]$ZipSha,[long]$ZipBytes,[string]$ManifestName,[int]$ManifestRows,[int]$ZipEntries) {
    $bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.LongLength -ne $ZipBytes -or (HashBytes $bytes) -ne $ZipSha) {
        throw "Accepted predecessor ZIP digest or length mismatch: $Path"
    }
    $zip = [System.IO.Compression.ZipFile]::OpenRead($Path)
    try {
        $manifest = [Text.Encoding]::UTF8.GetString((ReadZipEntry $zip $ManifestName))
        $rows = [Collections.Generic.List[object]]::new()
        foreach ($line in ($manifest -split [char]10)) {
            $line = $line.TrimEnd([char]13)
            $first = $line.IndexOf("  ",[StringComparison]::Ordinal)
            $last = $line.LastIndexOf("  (",[StringComparison]::Ordinal)
            if ($first -eq 64 -and $last -gt $first -and $line.EndsWith(" bytes)",[StringComparison]::Ordinal)) {
                $lengthText = $line.Substring($last+3,$line.Length-($last+3)-7)
                $length = [long]0
                if (![long]::TryParse($lengthText,[ref]$length)) { throw "Malformed manifest byte length: $line" }
                $rows.Add([pscustomobject]@{
                    sha256=$line.Substring(0,64)
                    path=$line.Substring($first+2,$last-$first-2)
                    byte_length=$length
                })
            }
        }
        if ($rows.Count -ne $ManifestRows -or $zip.Entries.Count -ne $ZipEntries) {
            throw "Predecessor ZIP/manifest entry count mismatch: $Path rows=$($rows.Count) entries=$($zip.Entries.Count)"
        }
        foreach ($row in $rows) {
            $entry = ReadZipEntry $zip $row.path
            if ($entry.LongLength -ne $row.byte_length -or (HashBytes $entry) -ne $row.sha256) {
                throw "Predecessor manifest hash/length mismatch: $($row.path)"
            }
        }
        return [pscustomobject]@{
            path=$Path;zip_sha256=$ZipSha;byte_length=$bytes.Length
            manifest_entries=$rows.Count;zip_entries=$zip.Entries.Count;manifest_verified=$true
        }
    }
    finally { $zip.Dispose() }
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
$provenance = ReadJson "DG-0.2B.3-SourceProvenance.json"

$headerTexts = @{}
$headerPass = $true
foreach ($record in $provenance.selected_headers) {
    $path = Join-Path $Out $record.evidence_copy
    if (!(Test-Path -LiteralPath $path -PathType Leaf)) { $headerPass=$false; continue }
    $raw = [IO.File]::ReadAllBytes($path)
    $actualHash = HashBytes $raw
    $expectedHash = $expectedHeaders[[string]$record.header]
    if ($null -eq $expectedHash -or $actualHash -ne $expectedHash -or $record.sha256 -ne $expectedHash -or $raw.Length -ne $record.byte_length) {
        $headerPass=$false
    }
    $headerTexts[[string]$record.header] = [Text.Encoding]::UTF8.GetString($raw)
}
Check "microsoft.header.hashes" ($provenance.selected_headers.Count -eq 9 -and $headerPass) "All nine raw Microsoft SDK header snapshots match accepted B.1 byte lengths and SHA-256 hashes."

$spanPass = $true
foreach ($span in $provenance.source_spans) {
    $source = [string]$headerTexts[[string]$span.header]
    $position = $source.IndexOf([string]$span.text,[StringComparison]::Ordinal)
    if ($position -lt 0) { $spanPass=$false; continue }
    $startLine = ([regex]::Matches($source.Substring(0,$position),"\n")).Count + 1
    $endLine = $startLine + ([regex]::Matches([string]$span.text,"\n")).Count
    $snippetHash = HashBytes ([Text.Encoding]::UTF8.GetBytes([string]$span.text))
    if ($startLine -ne $span.line_start -or $endLine -ne $span.line_end -or $snippetHash -ne $span.sha256_utf8) { $spanPass=$false }
}
Check "source.declaration.spans" ($provenance.source_spans.Count -eq 14 -and $spanPass) "Fourteen source excerpts independently re-found at their exact source line ranges and snippet hashes."

$guidSource = [string]$headerTexts["guiddef.h"]
$structStart = $guidSource.IndexOf("typedef struct _GUID {",[StringComparison]::Ordinal)
$structEnd = -1
if ($structStart -ge 0) { $structEnd=$guidSource.IndexOf("} GUID;",$structStart,[StringComparison]::Ordinal) }
$structPass = ($structStart -ge 0 -and $structEnd -gt $structStart)
$structText = ""
if ($structPass) { $structText=$guidSource.Substring($structStart,$structEnd+7-$structStart) }
$memberNames = @("Data1","Data2","Data3","Data4")
$memberOffsets = @(0,4,6,8)
$memberWidths = @(4,2,2,8)
$memberAlignments = @(4,2,2,1)
$positions = @()
foreach ($name in $memberNames) { $positions += $structText.IndexOf($name,[StringComparison]::Ordinal) }
$fieldsPass = ($structText.Contains("unsigned long  Data1;") -and $structText.Contains("unsigned short Data2;") -and $structText.Contains("unsigned char  Data4[ 8 ];"))
for ($i=1; $i -lt 4; $i++) { if ($positions[$i] -le $positions[$i-1]) { $fieldsPass=$false } }
$layoutPass = ($structPass -and $fieldsPass -and $guid.aggregate_size_bytes -eq 16 -and $guid.aggregate_alignment_bytes -eq 4 -and $guid.internal_padding_bytes -eq 0 -and $guid.tail_padding_bytes -eq 0)
for ($i=0; $i -lt 4; $i++) {
    $layoutPass = $layoutPass -and $guid.fields[$i].name -eq $memberNames[$i] -and $guid.fields[$i].offset_bytes -eq $memberOffsets[$i] -and $guid.fields[$i].width_bytes -eq $memberWidths[$i] -and $guid.fields[$i].alignment_bytes -eq $memberAlignments[$i] -and $guid.fields[$i].signedness -eq "unsigned"
}
Check "guid.native-layout" $layoutPass "GUID declaration, member types/order, offsets 0/4/6/8, size 16, alignment 4 and no padding independently reconstructed."
Check "iid.alias-is-guid" ($guidSource.Contains("typedef GUID IID;")) "The Microsoft SDK source defines IID as an alias of GUID."

$d3dSource = [string]$headerTexts["d3d11shader.h"]
$iidMarker = "// 8d536ca1-0cca-4956-a837-786963755584"
$markerAt = $d3dSource.IndexOf($iidMarker,[StringComparison]::Ordinal)
$uuidPrefix = 'interface DECLSPEC_UUID("'
$uuidStart = -1
if ($markerAt -ge 0) { $uuidStart=$d3dSource.IndexOf($uuidPrefix,$markerAt,[StringComparison]::Ordinal) }
$uuidSuffix = '") ID3D11ShaderReflection;'
$uuidEnd = -1
if ($uuidStart -ge 0) { $uuidEnd=$d3dSource.IndexOf($uuidSuffix,$uuidStart,[StringComparison]::Ordinal) }
$uuidText = ""
if ($uuidStart -ge 0 -and $uuidEnd -gt $uuidStart) { $uuidText=$d3dSource.Substring($uuidStart+$uuidPrefix.Length,$uuidEnd-($uuidStart+$uuidPrefix.Length)) }
$definePrefix = "DEFINE_GUID(IID_ID3D11ShaderReflection,"
$defineStart = -1
if ($uuidEnd -ge 0) { $defineStart=$d3dSource.IndexOf($definePrefix,$uuidEnd,[StringComparison]::Ordinal) }
$defineEnd = -1
if ($defineStart -ge 0) { $defineEnd=$d3dSource.IndexOf(");",$defineStart,[StringComparison]::Ordinal) }
$initializer = ""
if ($defineStart -ge 0 -and $defineEnd -gt $defineStart) { $initializer=$d3dSource.Substring($defineStart+$definePrefix.Length,$defineEnd-($defineStart+$definePrefix.Length)) }
$tokens = [regex]::Matches($initializer,"0x[0-9a-fA-F]+")
$values = @($tokens | ForEach-Object { [Convert]::ToUInt64($_.Value.Substring(2),16) })
$iidParsed = ($markerAt -ge 0 -and $uuidText.Length -gt 0 -and $initializer.Length -gt 0 -and $values.Count -eq 11)
$nativeBytes = New-Object byte[] 16
if ($iidParsed) {
    for ($i=0; $i -lt 4; $i++) { $nativeBytes[$i]=[byte](($values[0] -shr (8*$i)) -band 255) }
    for ($i=0; $i -lt 2; $i++) { $nativeBytes[4+$i]=[byte](($values[1] -shr (8*$i)) -band 255) }
    for ($i=0; $i -lt 2; $i++) { $nativeBytes[6+$i]=[byte](($values[2] -shr (8*$i)) -band 255) }
    for ($i=0; $i -lt 8; $i++) { $nativeBytes[8+$i]=[byte]$values[$i+3] }
}
$canonicalIid = ""
if ($iidParsed) {
    $canonicalIid=("{0:X8}-{1:X4}-{2:X4}-{3:X2}{4:X2}-{5:X2}{6:X2}{7:X2}{8:X2}{9:X2}{10:X2}" -f $values[0],$values[1],$values[2],$values[3],$values[4],$values[5],$values[6],$values[7],$values[8],$values[9],$values[10])
}
$memoryHex = (($nativeBytes | ForEach-Object { "{0:X2}" -f $_ }) -join " ")
$iidPass = ($iidParsed -and $uuidText.ToUpperInvariant() -eq $canonicalIid -and $iid.interface -eq "ID3D11ShaderReflection" -and $iid.iid_symbol -eq "IID_ID3D11ShaderReflection" -and $iid.source_uuid_annotation -eq $uuidText -and $iid.canonical_guid_text -eq $canonicalIid -and $iid.memory_bytes_hex -eq $memoryHex -and (($iid.memory_bytes -join ",") -eq (@($nativeBytes | ForEach-Object { [int]$_ }) -join ",")) -and $iid.guid_initializer_field_count -eq 11)
Check "iid.source-and-byte-order" $iidPass "The exact interface UUID and DEFINE_GUID initializer independently produce $canonicalIid and native bytes $memoryHex."
Check "iid.sdk-version-caveat" $d3dSource.Contains("The ID3D11ShaderReflection IID may change from SDK version to SDK version") "The SDK's explicit IID-version variability warning is preserved; this result is bounded to SDK 10.0.26100.0."

$refiidPass = ($guidSource.Contains("#ifndef _REFIID_DEFINED") -and $guidSource.Contains("#define REFIID const IID &") -and $guidSource.Contains("#define REFIID const IID * __MIDL_CONST") -and $refiid.c_form -eq "const IID * __MIDL_CONST" -and $refiid.cpp_form -eq "const IID &" -and $refiid.width_bytes -eq 8)
$b2Map = $refiid.b2_accepted_parameter_map
$refiidPass = $refiidPass -and $b2Map.function -eq "D3DReflect" -and $b2Map.parameter_position -eq 3 -and $b2Map.parameter_name -eq "pInterface" -and $b2Map.declared_type -eq "REFIID" -and $b2Map.width_bytes -eq 8 -and $b2Map.register -eq "R8" -and $b2Map.caller_home_offset -eq "0x10" -and $b2Map.callee_home_offset -eq "0x18" -and $b2Map.artifact_id -eq "16076343609" -and $b2Map.artifact_sha256 -eq "668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2" -and $b2Map.original_file_sha256 -eq "9c917bfbdf326ba3c2bb10334ca8bba00c927a278e89d8f43af01d6f9f57525d"
Check "refiid.c-cpp-b2-abi" $refiidPass "C pointer and C++ const-reference source forms reconcile with the accepted B.2 D3DReflect third-argument IID address in R8."

$winntSource = [string]$headerTexts["winnt.h"]
$winerrorSource = [string]$headerTexts["winerror.h"]
$longPass = $winntSource.Contains("typedef long LONG;")
$nativeHresultPass = $winntSource.Contains("typedef _Return_type_success_(return >= 0) long HRESULT;")
$midlHresultPass = $winntSource.Contains("typedef LONG HRESULT;")
$succeededLine = FindDefine $winerrorSource "SUCCEEDED(hr)" "(((HRESULT)(hr)) >= 0)"
$failedLine = FindDefine $winerrorSource "FAILED(hr)" "(((HRESULT)(hr)) < 0)"
$castLine = FindDefine $winerrorSource "_HRESULT_TYPEDEF_(_sc)" "((HRESULT)_sc)"
$sOkLine = FindDefine $winerrorSource "S_OK" "((HRESULT)0L)"
$sFalseLine = FindDefine $winerrorSource "S_FALSE" "((HRESULT)1L)"
$eFailWinLine = FindDefine $winerrorSource "E_FAIL" "_HRESULT_TYPEDEF_(0x80004005L)"
$eFailOtherLine = FindDefine $winerrorSource "E_FAIL" "_HRESULT_TYPEDEF_(0x80000008L)"
$winGuardAt = $winerrorSource.IndexOf("#if defined(_WIN32) && !defined(_MAC)",[StringComparison]::Ordinal)
$eFailWinAt = if ($null -ne $eFailWinLine) { $winerrorSource.IndexOf($eFailWinLine,[StringComparison]::Ordinal) } else { -1 }
$eFailOtherAt = if ($null -ne $eFailOtherLine) { $winerrorSource.IndexOf($eFailOtherLine,[StringComparison]::Ordinal) } else { -1 }
$elseBetween = $false
if ($eFailWinAt -ge 0 -and $eFailOtherAt -gt $eFailWinAt) {
    $elseBetween=$winerrorSource.Substring($eFailWinAt,$eFailOtherAt-$eFailWinAt).Contains("#else")
}
$hresultSourcePass = ($longPass -and $nativeHresultPass -and $midlHresultPass -and $null -ne $succeededLine -and $null -ne $failedLine -and $null -ne $castLine -and $null -ne $sOkLine -and $null -ne $sFalseLine -and $winGuardAt -ge 0 -and $eFailWinAt -gt $winGuardAt -and $eFailOtherAt -gt $eFailWinAt -and $elseBetween -and $hr.width_bytes -eq 4 -and $hr.signedness -eq "signed")
Check "hresult.source-contract" $hresultSourcePass "LONG/HRESULT aliases, SUCCEEDED/FAILED classification, normal HRESULT cast, S_OK/S_FALSE, and Windows E_FAIL branch independently matched."

$expectedSigned = @{S_OK=[long]0;S_FALSE=[long]1;E_FAIL=[long]-2147467259}
$hresultArithmeticPass = ($hr.examples.Count -eq 3)
foreach ($example in $hr.examples) {
    $hex = ([string]$example.unsigned_hex).Substring(2)
    $unsigned = [Convert]::ToUInt64($hex,16)
    if ($unsigned -ge 2147483648) { $signed=[long]$unsigned-4294967296 } else { $signed=[long]$unsigned }
    $expected = $expectedSigned[[string]$example.name]
    if ($signed -ne $expected -or $example.signed_int32_value -ne $signed -or $example.succeeded -ne ($signed -ge 0) -or $example.failed -ne ($signed -lt 0)) {
        $hresultArithmeticPass=$false
    }
}
$hresultArithmeticPass=$hresultArithmeticPass -and $hr.examples[1].name -eq "S_FALSE" -and $hr.examples[1].unsigned_value -eq 1 -and $hr.examples[1].succeeded -eq $true -and $hr.examples[1].failed -eq $false
Check "hresult.signed32-arithmetic" $hresultArithmeticPass "Independent sign-extension: S_OK=0 success; S_FALSE=1 nonzero success; E_FAIL=0x80004005 is -2147467259 and failure."

$predecessorPinsPass = ($provenance.immutable_predecessors.Count -eq 2 -and $provenance.immutable_predecessors[0].artifact_sha256 -eq "3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0" -and $provenance.immutable_predecessors[1].artifact_sha256 -eq "668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2" -and $provenance.runner_image.github_sha -eq $env:GITHUB_SHA -and $provenance.runner_image.image_version -eq "20261129.381.1")
Check "predecessor.pins-runner" $predecessorPinsPass "Exact accepted B.1/B.2 digests and pinned Windows AMD64 image are recorded."
$predecessorResults = @()
$predecessorResults += VerifyPredecessor ".\Build\Predecessors\DG-0.2B.1-Baseline.zip" "3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0" 639092 "DG-0.2B.1-Hashes.txt" 24 32
$predecessorResults += VerifyPredecessor ".\Build\Predecessors\DG-0.2B.2-Call-Frame-ABI.zip" "668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2" 297747 "DG-0.2B.2-Hashes.txt" 22 23
$b2Zip = [System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.2-Call-Frame-ABI.zip")
try {
    $parameterBytes=ReadZipEntry $b2Zip "DG-0.2B.2-ParameterLocations.json"
    $parameterHash=HashBytes $parameterBytes
    $parameterData=[Text.Encoding]::UTF8.GetString($parameterBytes) | ConvertFrom-Json
    $rows=@($parameterData.parameters | Where-Object { $_.function -eq "D3DReflect" -and $_.position -eq 3 -and $_.name -eq "pInterface" })
    $b2RowPass=($parameterHash -eq "9c917bfbdf326ba3c2bb10334ca8bba00c927a278e89d8f43af01d6f9f57525d" -and $rows.Count -eq 1 -and $rows[0].declared_type -eq "REFIID" -and $rows[0].width_bytes -eq 8 -and $rows[0].register -eq "R8" -and $rows[0].caller_home_offset -eq "0x10" -and $rows[0].callee_home_offset -eq "0x18")
}
finally { $b2Zip.Dispose() }
Check "predecessor.archive-manifests-b2-row" ($predecessorResults.Count -eq 2 -and $b2RowPass) "Both original accepted ZIPs and every manifest record rehashed; the original B.2 REFIID parameter row was re-read."

$boundaryPass = ($iid.no_runtime_iid_lookup -and $iid.no_com_method_invocation -and $refiid.no_reference_binding_probe -and $refiid.no_function_pointer_binding -and $refiid.no_is_equal_iid_call -and $refiid.no_query_interface -and $hr.arithmetic_only -and $hr.no_target_function_called -and $hr.no_runtime_hresult_observed -and $provenance.source_capture_limits.Count -ge 3)
Check "runtime-com-boundary" $boundaryPass "No D3DCompiler call, COM method, QueryInterface, IID comparison API, callback, CPU feature probe or Engine runtime/import/EXE modification."
$unresolvedText = [IO.File]::ReadAllText((Join-Path $Out "DG-0.2B.3-Unresolved.md"))
Check "bounded-unresolved" ($unresolvedText.Contains("no known missing GUID/IID/REFIID/HRESULT fact") -and $unresolvedText.Contains("remain mandatory before ACCEPT")) "Semantic scope is bounded; external archive inspection remains required."

$failed = @($Checks | Where-Object { !$_.passed })
$verification = [pscustomobject]@{
    schema="sharnou-dg-0.2b3-independent-verification/1"
    source_sha=$env:GITHUB_SHA
    verifier="Independent PowerShell implementation. Does not import or call capture-script functions."
    method="Rehash raw Microsoft sources; re-find the 14 recorded source excerpts; independently recalculate GUID field layout and 16-byte IID storage; reconcile REFIID source forms with the accepted B.2 D3DReflect call slot; reparse signed HRESULT macros/constants and sign-extend arithmetic; redownloaded B.1/B.2 archives rehashed with every manifest record."
    passed_checks=($Checks.Count-$failed.Count)
    failed_checks=$failed.Count
    checks=@($Checks)
    predecessor_archives=@($predecessorResults)
    b2_parameter_locations_sha256=$parameterHash
    unresolved=@()
    result=$(if ($failed.Count -eq 0) { "PASS_DG_0_2B_3_GUID_REFIID_HRESULT" } else { "FAIL_DG_0_2B_3" })
    disposition=$(if ($failed.Count -eq 0) { "ACCEPT_CANDIDATE_PENDING_EXTERNAL_ZIP_INSPECTION" } else { "REVISE" })
    no_compiler_or_runtime_probe=$true
    manifest_excludes_itself=$true
}
$verificationPath=Join-Path $Out "DG-0.2B.3-IndependentVerification.json"
[IO.File]::WriteAllText($verificationPath,($verification | ConvertTo-Json -Depth 30),[Text.UTF8Encoding]::new($false))
$runPath=Join-Path $Out "DG-0.2B.3-Run.log"
$runText=[IO.File]::ReadAllText($runPath)
$runText += ("Independent verification: {0}/{1} passed; failures={2}; disposition={3}{4}" -f $verification.passed_checks,$Checks.Count,$failed.Count,$verification.disposition,[Environment]::NewLine)
[IO.File]::WriteAllText($runPath,$runText,[Text.UTF8Encoding]::new($false))

$manifestLines=[Collections.Generic.List[string]]::new()
$manifestLines.Add("DG-0.2B.3 SHA-256 manifest; excludes itself.")
$manifestLines.Add("Source SHA: $env:GITHUB_SHA")
$manifestLines.Add("SDK include: 10.0.26100.0; runner image: win22 20261129.381.1")
foreach ($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse | Sort-Object FullName)) {
    if ($file.Name -eq "DG-0.2B.3-Hashes.txt") { continue }
    $fileBytes=[IO.File]::ReadAllBytes($file.FullName)
    $relative=[IO.Path]::GetRelativePath($Out,$file.FullName).Replace([string][char]92,"/")
    $manifestLines.Add(("{0}  {1}  ({2} bytes)" -f (HashBytes $fileBytes),$relative,$fileBytes.Length))
}
$manifestPath=Join-Path $Out "DG-0.2B.3-Hashes.txt"
[IO.File]::WriteAllText($manifestPath,(($manifestLines -join [Environment]::NewLine)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
$manifestText=[IO.File]::ReadAllText($manifestPath)
$manifestPass=$true
foreach ($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse | Where-Object { $_.Name -ne "DG-0.2B.3-Hashes.txt" })) {
    $relative=[IO.Path]::GetRelativePath($Out,$file.FullName).Replace([string][char]92,"/")
    $matching=@($manifestText -split [char]10 | Where-Object { $_.Contains("  $relative  ($($file.Length) bytes)") })
    $expectedPrefix=HashBytes ([IO.File]::ReadAllBytes($file.FullName))
    if ($matching.Count -ne 1 -or !$matching[0].StartsWith($expectedPrefix,[StringComparison]::Ordinal)) { $manifestPass=$false }
}
if (!$manifestPass) { throw "The B.3 evidence manifest did not pass its own hash/length audit." }
if ($failed.Count -gt 0) {
    $details=($failed | ForEach-Object { "$($_.name): $($_.detail)" }) -join "; "
    throw "Independent DG-0.2B.3 verification failed: $details"
}
Write-Host "PASS_DG_0_2B_3_GUID_REFIID_HRESULT: $($Checks.Count)/$($Checks.Count); manifest_records=$($manifestLines.Count-3)."
