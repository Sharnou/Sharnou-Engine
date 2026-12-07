[CmdletBinding()]
param([string]$EvidenceDirectory = ".\Build\Evidence\DG-0.2B.3")
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$Out = [IO.Path]::GetFullPath($EvidenceDirectory)
$Checks = [Collections.Generic.List[object]]::new()
function HashBytes([byte[]]$Bytes) {
    $h=[Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($h.ComputeHash($Bytes))).Replace("-","").ToLowerInvariant() }
    finally { $h.Dispose() }
}
function ReadJson([string]$Name) {
    return (Get-Content -LiteralPath (Join-Path $Out $Name) -Raw -Encoding UTF8 | ConvertFrom-Json)
}
function Check([string]$Name,[bool]$Passed,[string]$Detail) {
    $Checks.Add([pscustomobject]@{name=$Name;passed=$Passed;detail=$Detail})
}
function GetText([string]$Relative) {
    return [IO.File]::ReadAllText((Join-Path $Out $Relative))
}
function SourcePosition([string]$Text,[string]$Needle) {
    $at=$Text.IndexOf($Needle,[StringComparison]::Ordinal)
    if($at -lt 0){return $null}
    return (([regex]::Matches($Text.Substring(0,$at),[string][char]10)).Count+1)
}
function ParseHex32([string]$Hex) { return [Convert]::ToUInt64($Hex,16) }
function ReadArchiveEntryBytes([System.IO.Compression.ZipArchive]$Archive,[string]$EntryName) {
    $matches=@($Archive.Entries | Where-Object {$_.FullName -ceq $EntryName})
    if($matches.Count -ne 1){throw "Expected exactly one archive entry '$EntryName'; found $($matches.Count)."}
    $entryStream=$matches[0].Open()
    $memoryStream=[IO.MemoryStream]::new()
    try {$entryStream.CopyTo($memoryStream); return ,$memoryStream.ToArray()}
    finally {$entryStream.Dispose();$memoryStream.Dispose()}
}
function VerifyPredecessorArchive([string]$Path,[string]$ExpectedSha,[long]$ExpectedBytes,[string]$ManifestName,[int]$ExpectedRecords) {
    if(!(Test-Path -LiteralPath $Path -PathType Leaf)){throw "Missing downloaded immutable predecessor archive: $Path"}
    $zipBytes=[IO.File]::ReadAllBytes($Path)
    $zipSha=HashBytes $zipBytes
    if($zipBytes.Length -ne $ExpectedBytes -or $zipSha -ne $ExpectedSha){throw "Predecessor archive digest/size mismatch: $Path bytes=$($zipBytes.Length) sha=$zipSha"}
    $archive=[System.IO.Compression.ZipFile]::OpenRead($Path)
    try {
        $manifestBytes=ReadArchiveEntryBytes $archive $ManifestName
        $manifestText=[Text.Encoding]::UTF8.GetString($manifestBytes)
        $records=[Collections.Generic.List[object]]::new()
        foreach($line in ($manifestText -split "\r?\n")){
            $match=[regex]::Match($line,'^(?<hash>[0-9a-f]{64})  (?<path>.+)  \((?<bytes>\d+) bytes\)$')
            if($match.Success){
                $records.Add([pscustomobject]@{
                    hash=$match.Groups["hash"].Value
                    path=$match.Groups["path"].Value
                    bytes=[long]$match.Groups["bytes"].Value
                })
            }
        }
        if($records.Count -ne $ExpectedRecords -or $archive.Entries.Count -ne ($ExpectedRecords+1)){
            throw "Predecessor manifest/ZIP entry count mismatch: $Path records=$($records.Count), entries=$($archive.Entries.Count)."
        }
        foreach($record in $records){
            $entryBytes=ReadArchiveEntryBytes $archive $record.path
            if($entryBytes.LongLength -ne $record.bytes -or (HashBytes $entryBytes) -ne $record.hash){
                throw "Predecessor manifest record mismatch: $($record.path)"
            }
        }
        return [pscustomobject]@{
            path=$Path;byte_length=$zipBytes.Length;zip_sha256=$zipSha
            manifest_entries=$records.Count;zip_entries=$archive.Entries.Count;manifest_verified=$true
        }
    } finally {$archive.Dispose()}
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
$headerTexts=@{}
$headerHashResults=@()
foreach($record in $prov.selected_headers){
    $path=Join-Path $Out $record.evidence_copy
    $ok=Test-Path -LiteralPath $path -PathType Leaf
    $actual=$null
    if($ok){$raw=[IO.File]::ReadAllBytes($path);$actual=HashBytes $raw;$headerTexts[$record.header]=[Text.Encoding]::UTF8.GetString($raw)}
    $expected=$expectedHeaders[$record.header]
    $passed=($ok -and $actual -eq $expected -and $record.sha256 -eq $expected -and $record.byte_length -eq (Get-Item -LiteralPath $path).Length)
    $headerHashResults += $passed
}
Check "source.header.bytes" ($prov.selected_headers.Count -eq 9 -and @($headerHashResults | Where-Object {$_ -eq $false}).Count -eq 0) "Nine captured Microsoft SDK headers independently rehashed against immutable B.1 hashes."
$spanResults=@()
foreach($span in $prov.source_spans){
    $source=[string]$headerTexts[$span.header]
    $actualPos=SourcePosition $source $span.text
    $actualHash=HashBytes ([Text.Encoding]::UTF8.GetBytes([string]$span.text))
    $endLine=$span.line_start + ([regex]::Matches([string]$span.text,[string][char]10)).Count
    $spanResults += ($null -ne $actualPos -and $actualPos -eq $span.line_start -and $endLine -eq $span.line_end -and $actualHash -eq $span.sha256_utf8)
}
Check "source.exact-spans" ($prov.source_spans.Count -eq 14 -and @($spanResults | Where-Object {$_ -eq $false}).Count -eq 0) "All exact source snippets occur at their recorded line spans and their UTF-8 snippet hashes match."
$guidSource=[string]$headerTexts["guiddef.h"]
$guidBranchStart=$guidSource.IndexOf("typedef struct _GUID {")
$guidBranchEnd=-1
if($guidBranchStart -ge 0){$guidBranchEnd=$guidSource.IndexOf("} GUID;",$guidBranchStart)}
$guidBranchSuccess=($guidBranchStart -ge 0 -and $guidBranchEnd -gt $guidBranchStart)
$guidFieldsSource=""
if($guidBranchSuccess){$guidFieldsSource=$guidSource.Substring($guidBranchStart,$guidBranchEnd+7-$guidBranchStart)}
$expectedNames=@("Data1","Data2","Data3","Data4")
$parsedFieldNames=[Collections.Generic.List[string]]::new()
$fieldTypesPass=$true
foreach($sourceLine in ($guidFieldsSource -split "\r?\n")){
    $trimmed=$sourceLine.Trim()
    if($trimmed.StartsWith("unsigned ",[StringComparison]::Ordinal)){
        $matchedName=$null
        foreach($fieldName in $expectedNames){if($trimmed.Contains($fieldName)){$matchedName=$fieldName;break}}
        if($null -eq $matchedName){$fieldTypesPass=$false;continue}
        $parsedFieldNames.Add($matchedName)
        if($matchedName -eq "Data1" -and !$trimmed.StartsWith("unsigned long ",[StringComparison]::Ordinal)){$fieldTypesPass=$false}
        if(($matchedName -eq "Data2" -or $matchedName -eq "Data3") -and !$trimmed.StartsWith("unsigned short ",[StringComparison]::Ordinal)){$fieldTypesPass=$false}
        if($matchedName -eq "Data4" -and (!$trimmed.StartsWith("unsigned char ",[StringComparison]::Ordinal) -or !$trimmed.Contains("[ 8 ]"))){$fieldTypesPass=$false}
    }
}
$fieldValues=$guid.fields
$fieldPass=($guidBranchSuccess -and $fieldTypesPass -and $parsedFieldNames.Count -eq 4 -and (($parsedFieldNames -join ",") -eq ($expectedNames -join ",")) -and $guid.aggregate_size_bytes -eq 16 -and $guid.aggregate_alignment_bytes -eq 4)
$expectedOffsets=@(0,4,6,8);$expectedWidths=@(4,2,2,8);$expectedAlign=@(4,2,2,1)
for($i=0;$i -lt 4;$i++){
    $fieldPass=$fieldPass -and $fieldValues[$i].name -eq $expectedNames[$i] -and $fieldValues[$i].offset_bytes -eq $expectedOffsets[$i] -and $fieldValues[$i].width_bytes -eq $expectedWidths[$i] -and $fieldValues[$i].alignment_bytes -eq $expectedAlign[$i] -and $fieldValues[$i].signedness -eq "unsigned"
}
Check "guid.layout" $fieldPass "The native GUID declaration order, unsigned field widths, offsets, size 16 and alignment 4 were reparsed and recalculated independently."
$guidAlias=[regex]::IsMatch($guidSource,'(?m)^typedef GUID IID;\s*$')
Check "iid.alias" $guidAlias "Microsoft guiddef.h defines IID as a GUID alias."
$d3d=[string]$headerTexts["d3d11shader.h"]
$iidMatch=[regex]::Match($d3d,'(?ms)^//\s*8d536ca1-0cca-4956-a837-786963755584\s*\r?\ninterface DECLSPEC_UUID\("(?<uuid>[^"]+)"\) ID3D11ShaderReflection;\s*\r?\nDEFINE_GUID\(IID_ID3D11ShaderReflection,\s*(?<args>.*?)\);')
$numbers=[regex]::Matches($iidMatch.Groups["args"].Value,'0x([0-9a-fA-F]+)')
$iVals=@($numbers | ForEach-Object {[Convert]::ToUInt64($_.Groups[1].Value,16)})
$iidParsed=($iidMatch.Success -and $numbers.Count -eq 11)
$mem=[byte[]]::new(16)
if($iidParsed){
    for($i=0;$i -lt 4;$i++){$mem[$i]=[byte](($iVals[0] -shr (8*$i)) -band 255)}
    for($i=0;$i -lt 2;$i++){$mem[4+$i]=[byte](($iVals[1] -shr (8*$i)) -band 255)}
    for($i=0;$i -lt 2;$i++){$mem[6+$i]=[byte](($iVals[2] -shr (8*$i)) -band 255)}
    for($i=0;$i -lt 8;$i++){$mem[8+$i]=[byte]$iVals[$i+3]}
}
$canonical=if($iidParsed){('{0:X8}-{1:X4}-{2:X4}-{3:X2}{4:X2}-{5:X2}{6:X2}{7:X2}{8:X2}{9:X2}{10:X2}' -f $iVals[0],$iVals[1],$iVals[2],$iVals[3],$iVals[4],$iVals[5],$iVals[6],$iVals[7],$iVals[8],$iVals[9],$iVals[10])}else{""}
$memoryHex=(($mem | ForEach-Object {"{0:X2}" -f $_}) -join " ")
$iidPass=($iidParsed -and $iidMatch.Groups["uuid"].Value.ToUpperInvariant() -eq $canonical -and $iid.interface -eq "ID3D11ShaderReflection" -and $iid.iid_symbol -eq "IID_ID3D11ShaderReflection" -and $iid.canonical_guid_text -eq $canonical -and $iid.source_uuid_annotation -eq $iidMatch.Groups["uuid"].Value -and $iid.memory_bytes_hex -eq $memoryHex -and (($iid.memory_bytes -join ",") -eq (@($mem | ForEach-Object {[int]$_}) -join ",")) -and $iid.guid_initializer_field_count -eq 11)
$warningPass=$d3d.Contains("The ID3D11ShaderReflection IID may change from SDK version to SDK version")
Check "iid.source-and-byte-order" $iidPass "The actual interface UUID annotation and DEFINE_GUID initializer independently reconstruct to $canonical / $memoryHex."
Check "iid.sdk-version-boundary" $warningPass "The captured Microsoft header's explicit SDK-version variability warning is preserved."
$refiidSource=[string]$headerTexts["guiddef.h"]
$refiidPattern='(?ms)^#ifndef _REFIID_DEFINED\s*\r?\n#define _REFIID_DEFINED\s*\r?\n#ifdef __cplusplus\s*\r?\n#define REFIID const IID &\s*\r?\n#else\s*\r?\n#define REFIID const IID \* __MIDL_CONST\s*\r?\n#endif\s*\r?\n#endif'
$refiidMatch=[regex]::Match($refiidSource,$refiidPattern)
$map=$refiid.b2_accepted_parameter_map
$refiidPass=($refiidMatch.Success -and $refiid.c_form -eq "const IID * __MIDL_CONST" -and $refiid.cpp_form -eq "const IID &" -and $refiid.width_bytes -eq 8 -and $map.function -eq "D3DReflect" -and $map.parameter_position -eq 3 -and $map.parameter_name -eq "pInterface" -and $map.declared_type -eq "REFIID" -and $map.width_bytes -eq 8 -and $map.register -eq "R8" -and $map.artifact_id -eq "16076343609" -and $map.artifact_sha256 -eq "668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2" -and $map.original_file_sha256 -eq "9c917bfbdf326ba3c2bb10334ca8bba00c927a278e89d8f43af01d6f9f57525d")
Check "refiid.source-and-b2-slot" $refiidPass "C/C++ REFIID forms were reparsed; the accepted B.2 third parameter is the IID address in R8."
$winnt=[string]$headerTexts["winnt.h"]
$winerror=[string]$headerTexts["winerror.h"]
$longPass=[regex]::IsMatch($winnt,'(?m)^typedef long LONG;\s*$')
$hresultPass=[regex]::IsMatch($winnt,'(?ms)^#ifndef _HRESULT_DEFINED\s*\r?\n#define _HRESULT_DEFINED\s*\r?\n#ifdef __midl\s*\r?\ntypedef LONG HRESULT;\s*\r?\n#else\s*\r?\ntypedef _Return_type_success_\(return >= 0\) long HRESULT;\s*\r?\n#endif // __midl\s*\r?\n#endif // !_HRESULT_DEFINED')
$successPass=[regex]::IsMatch($winerror,'(?m)^#define SUCCEEDED\(hr\) \(\(\(HRESULT\)\(hr\)\) >= 0\)\s*$')
$failedPass=[regex]::IsMatch($winerror,'(?m)^#define FAILED\(hr\) \(\(\(HRESULT\)\(hr\)\) < 0\)\s*$')
$typedefPass=[regex]::IsMatch($winerror,'(?ms)^#ifdef RC_INVOKED\s*\r?\n#define _HRESULT_TYPEDEF_\(_sc\) _sc\s*\r?\n#else // RC_INVOKED\s*\r?\n#define _HRESULT_TYPEDEF_\(_sc\) \(\(HRESULT\)_sc\)\s*\r?\n#endif // RC_INVOKED')
$eWin=[regex]::Match($winerror,'(?m)^#define E_FAIL\s+_HRESULT_TYPEDEF_\(0x80004005L\)\s*$')
$eAlt=[regex]::Match($winerror,'(?m)^#define E_FAIL\s+_HRESULT_TYPEDEF_\(0x80000008L\)\s*$')
$eGuard=[regex]::Match($winerror,'(?m)^#if defined\(_WIN32\) && !defined\(_MAC\)\s*$')
$sok=[regex]::Match($winerror,'(?m)^#define S_OK\s+\(\(HRESULT\)0L\)\s*$')
$sfalse=[regex]::Match($winerror,'(?m)^#define S_FALSE\s+\(\(HRESULT\)1L\)\s*$')
$elseAfterWindowsEFail=$false
if($eWin.Success -and $eAlt.Success -and $eAlt.Index -gt $eWin.Index){
    $middle=$winerror.Substring($eWin.Index,$eAlt.Index-$eWin.Index)
    $elseAfterWindowsEFail=[regex]::IsMatch($middle,'(?m)^#else\s*
Check "hresult-source-contract" $hresultSourcePass "LONG/HRESULT source branches, signed comparisons, helper macro and selected/alternate HRESULT constants were independently reparsed."
$examplePass=$true
$expectedValues=@{S_OK=[long]0;S_FALSE=[long]1;E_FAIL=[long]-2147467259}
foreach($example in $hr.examples){
    $hexText=([string]$example.unsigned_hex).Substring(2); $u=ParseHex32 $hexText
    if($u -ge 2147483648){$signed=[long]$u-4294967296}else{$signed=[long]$u}
    $want=$expectedValues[[string]$example.name]
    $examplePass=$examplePass -and $signed -eq $want -and $example.signed_int32_value -eq $signed -and $example.succeeded -eq ($signed -ge 0) -and $example.failed -eq ($signed -lt 0)
}
$examplePass=$examplePass -and $expectedValues.S_FALSE -ne 0 -and $hr.examples[1].succeeded -eq $true -and $hr.examples[1].failed -eq $false
Check "hresult-signed-arithmetic" $examplePass "S_OK=0 succeeds; S_FALSE=1 is a nonzero success; E_FAIL=0x80004005 is signed -2147467259 and fails."
$predecessorPass=($prov.immutable_predecessors.Count -eq 2 -and $prov.immutable_predecessors[0].artifact_sha256 -eq "3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0" -and $prov.immutable_predecessors[1].artifact_sha256 -eq "668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2" -and $prov.runner_image.github_sha -eq $env:GITHUB_SHA -and $prov.runner_image.image_version -eq "20261129.381.1")
Check "predecessor-and-runner-pins" $predecessorPass "Accepted B.1/B.2 artifact digests and exact Windows Server 2022 AMD64 image are recorded."
$predecessorArchives=@()
$predecessorArchives+=VerifyPredecessorArchive ".\Build\Predecessors\DG-0.2B.1-Baseline.zip" "3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0" 639092 "DG-0.2B.1-Hashes.txt" 31
$predecessorArchives+=VerifyPredecessorArchive ".\Build\Predecessors\DG-0.2B.2-Call-Frame-ABI.zip" "668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2" 297747 "DG-0.2B.2-Hashes.txt" 22
$previousArchive=[System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.2-Call-Frame-ABI.zip")
try {
    $previousParameterBytes=ReadArchiveEntryBytes $previousArchive "DG-0.2B.2-ParameterLocations.json"
    $previousParameterHash=HashBytes $previousParameterBytes
    $previousParameterDoc=[Text.Encoding]::UTF8.GetString($previousParameterBytes) | ConvertFrom-Json
    $previousRefiid=@($previousParameterDoc.parameters | Where-Object {$_.function -eq "D3DReflect" -and $_.position -eq 3 -and $_.name -eq "pInterface"})
    $previousRefiidPass=($previousParameterHash -eq "9c917bfbdf326ba3c2bb10334ca8bba00c927a278e89d8f43af01d6f9f57525d" -and $previousRefiid.Count -eq 1 -and $previousRefiid[0].declared_type -eq "REFIID" -and $previousRefiid[0].width_bytes -eq 8 -and $previousRefiid[0].register -eq "R8" -and $previousRefiid[0].caller_home_offset -eq "0x10" -and $previousRefiid[0].callee_home_offset -eq "0x18")
} finally {$previousArchive.Dispose()}
Check "predecessor.archive-digests-manifests-and-b2-refiid" ($predecessorArchives.Count -eq 2 -and $previousRefiidPass) "Re-downloaded accepted B.1/B.2 ZIP hashes and every predecessor manifest record revalidated; B.2 D3DReflect REFIID position 3 independently re-parsed from the accepted archive."
$boundaryPass=($iid.no_runtime_iid_lookup -and $iid.no_com_method_invocation -and $refiid.no_reference_binding_probe -and $refiid.no_function_pointer_binding -and $refiid.no_is_equal_iid_call -and $refiid.no_query_interface -and $hr.arithmetic_only -and $hr.no_target_function_called -and $hr.no_runtime_hresult_observed)
Check "negative-runtime-boundary" $boundaryPass "All evidence remains source/arithmetic-only; no runtime, COM, callback or D3DCompiler operation is authorized or recorded."
$unresolved=GetText "DG-0.2B.3-Unresolved.md"
$unresolvedPass=($unresolved -match "no known missing GUID/IID/REFIID/HRESULT fact" -and $unresolved -match "remain mandatory before ACCEPT")
Check "bounded-unresolved-record" $unresolvedPass "No unknown semantic fact is reported in scope; independent artifact inspection remains an acceptance gate."
$failed=@($Checks | Where-Object {!$_.passed})
$verification=[pscustomobject]@{
    schema="sharnou-dg-0.2b3-independent-verification/1";source_sha=$env:GITHUB_SHA
    verifier="Separate PowerShell implementation; reparses raw captured headers and independently reconstructs GUID bytes and signed HRESULT examples."
    method="Rehash every SDK header; revalidate source spans; reparse GUID fields, IID UUID annotation and DEFINE_GUID initializer; rebuild bytes using integer shifts; compare C/C++ REFIID source with accepted B.2 R8 placement; re-evaluate signed HRESULT macros and constants."
    passed_checks=$Checks.Count-$failed.Count;failed_checks=$failed.Count;checks=@($Checks);unresolved=@()
    result=$(if($failed.Count -eq 0){"PASS_DG_0_2B_3_GUID_REFIID_HRESULT"}else{"FAIL_DG_0_2B_3"})
    disposition=$(if($failed.Count -eq 0){"ACCEPT_CANDIDATE_PENDING_EXTERNAL_ZIP_INSPECTION"}else{"REVISE"})
    no_compiler_or_runtime_probe=$true;manifest_excludes_itself=$true
}
$verificationPath=Join-Path $Out "DG-0.2B.3-IndependentVerification.json"
[IO.File]::WriteAllText($verificationPath,($verification | ConvertTo-Json -Depth 30),[Text.UTF8Encoding]::new($false))
$runPath=Join-Path $Out "DG-0.2B.3-Run.log"
$runText=[IO.File]::ReadAllText($runPath)
$runText += ("Independent verifier: {0}/{1} passed; failed={2}; disposition={3}{4}" -f $verification.passed_checks,$Checks.Count,$failed.Count,$verification.disposition,[Environment]::NewLine)
[IO.File]::WriteAllText($runPath,$runText,[Text.UTF8Encoding]::new($false))
$manifestLines=[Collections.Generic.List[string]]::new()
$manifestLines.Add("DG-0.2B.3 SHA-256 manifest; excludes itself.")
$manifestLines.Add("Source SHA: $env:GITHUB_SHA")
$manifestLines.Add("SDK include: 10.0.26100.0; runner image: win22 20261129.381.1")
foreach($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse | Sort-Object FullName)){
    if($file.Name -eq "DG-0.2B.3-Hashes.txt"){continue}
    $bytes=[IO.File]::ReadAllBytes($file.FullName)
    $relative = [IO.Path]::GetRelativePath($Out, $file.FullName).Replace([string][char]92, '/')
    $manifestLines.Add(("{0}  {1}  ({2} bytes)" -f (HashBytes $bytes),$relative,$bytes.Length))
}
[IO.File]::WriteAllText((Join-Path $Out "DG-0.2B.3-Hashes.txt"),(($manifestLines -join [Environment]::NewLine)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
$manifestText=GetText "DG-0.2B.3-Hashes.txt"
$manifestOk=$true
foreach($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse | Where-Object {$_.Name -ne "DG-0.2B.3-Hashes.txt"})){
    $relative = [IO.Path]::GetRelativePath($Out, $file.FullName).Replace([string][char]92, '/')
    $line=[regex]::Escape($relative)
    if($manifestText -notmatch ("(?m)^[0-9a-f]{64}\s+"+$line+"\s+\("+$file.Length+" bytes\)$")){$manifestOk=$false}
}
if(!$manifestOk){throw "Final SHA-256 manifest failed self-audit."}
if($failed.Count -gt 0){
    $details=($failed | ForEach-Object {"$($_.name): $($_.detail)"}) -join "; "
    throw "Independent DG-0.2B.3 verification failed: $details"
}
Write-Host "PASS_DG_0_2B_3_GUID_REFIID_HRESULT: $($Checks.Count)/$($Checks.Count); manifest entries=$($manifestLines.Count-3)."
)
}
$hresultSourcePass=($longPass -and $hresultPass -and $successPass -and $failedPass -and $typedefPass -and $eWin.Success -and $eAlt.Success -and $eGuard.Success -and $eGuard.Index -lt $eWin.Index -and $elseAfterWindowsEFail -and $sok.Success -and $sfalse.Success -and $hr.width_bytes -eq 4 -and $hr.signedness -eq "signed")
Check "hresult-source-contract" $hresultSourcePass "LONG/HRESULT source branches, signed comparisons, helper macro and selected/alternate HRESULT constants were independently reparsed."
$examplePass=$true
$expectedValues=@{S_OK=[long]0;S_FALSE=[long]1;E_FAIL=[long]-2147467259}
foreach($example in $hr.examples){
    $hexText=([string]$example.unsigned_hex).Substring(2); $u=ParseHex32 $hexText
    if($u -ge 2147483648){$signed=[long]$u-4294967296}else{$signed=[long]$u}
    $want=$expectedValues[[string]$example.name]
    $examplePass=$examplePass -and $signed -eq $want -and $example.signed_int32_value -eq $signed -and $example.succeeded -eq ($signed -ge 0) -and $example.failed -eq ($signed -lt 0)
}
$examplePass=$examplePass -and $expectedValues.S_FALSE -ne 0 -and $hr.examples[1].succeeded -eq $true -and $hr.examples[1].failed -eq $false
Check "hresult-signed-arithmetic" $examplePass "S_OK=0 succeeds; S_FALSE=1 is a nonzero success; E_FAIL=0x80004005 is signed -2147467259 and fails."
$predecessorPass=($prov.immutable_predecessors.Count -eq 2 -and $prov.immutable_predecessors[0].artifact_sha256 -eq "3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0" -and $prov.immutable_predecessors[1].artifact_sha256 -eq "668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2" -and $prov.runner_image.github_sha -eq $env:GITHUB_SHA -and $prov.runner_image.image_version -eq "20261129.381.1")
Check "predecessor-and-runner-pins" $predecessorPass "Accepted B.1/B.2 artifact digests and exact Windows Server 2022 AMD64 image are recorded."
$boundaryPass=($iid.no_runtime_iid_lookup -and $iid.no_com_method_invocation -and $refiid.no_reference_binding_probe -and $refiid.no_function_pointer_binding -and $refiid.no_is_equal_iid_call -and $refiid.no_query_interface -and $hr.arithmetic_only -and $hr.no_target_function_called -and $hr.no_runtime_hresult_observed)
Check "negative-runtime-boundary" $boundaryPass "All evidence remains source/arithmetic-only; no runtime, COM, callback or D3DCompiler operation is authorized or recorded."
$unresolved=GetText "DG-0.2B.3-Unresolved.md"
$unresolvedPass=($unresolved -match "no known missing GUID/IID/REFIID/HRESULT fact" -and $unresolved -match "remain mandatory before ACCEPT")
Check "bounded-unresolved-record" $unresolvedPass "No unknown semantic fact is reported in scope; independent artifact inspection remains an acceptance gate."
$failed=@($Checks | Where-Object {!$_.passed})
$verification=[pscustomobject]@{
    schema="sharnou-dg-0.2b3-independent-verification/1";source_sha=$env:GITHUB_SHA
    verifier="Separate PowerShell implementation; reparses raw captured headers and independently reconstructs GUID bytes and signed HRESULT examples."
    method="Rehash every SDK header; revalidate source spans; reparse GUID fields, IID UUID annotation and DEFINE_GUID initializer; rebuild bytes using integer shifts; compare C/C++ REFIID source with accepted B.2 R8 placement; re-evaluate signed HRESULT macros and constants."
    passed_checks=$Checks.Count-$failed.Count;failed_checks=$failed.Count;checks=@($Checks);unresolved=@()
    result=$(if($failed.Count -eq 0){"PASS_DG_0_2B_3_GUID_REFIID_HRESULT"}else{"FAIL_DG_0_2B_3"})
    disposition=$(if($failed.Count -eq 0){"ACCEPT_CANDIDATE_PENDING_EXTERNAL_ZIP_INSPECTION"}else{"REVISE"})
    no_compiler_or_runtime_probe=$true;manifest_excludes_itself=$true
}
$verificationPath=Join-Path $Out "DG-0.2B.3-IndependentVerification.json"
[IO.File]::WriteAllText($verificationPath,($verification | ConvertTo-Json -Depth 30),[Text.UTF8Encoding]::new($false))
$runPath=Join-Path $Out "DG-0.2B.3-Run.log"
$runText=[IO.File]::ReadAllText($runPath)
$runText += ("Independent verifier: {0}/{1} passed; failed={2}; disposition={3}{4}" -f $verification.passed_checks,$Checks.Count,$failed.Count,$verification.disposition,[Environment]::NewLine)
[IO.File]::WriteAllText($runPath,$runText,[Text.UTF8Encoding]::new($false))
$manifestLines=[Collections.Generic.List[string]]::new()
$manifestLines.Add("DG-0.2B.3 SHA-256 manifest; excludes itself.")
$manifestLines.Add("Source SHA: $env:GITHUB_SHA")
$manifestLines.Add("SDK include: 10.0.26100.0; runner image: win22 20261129.381.1")
foreach($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse | Sort-Object FullName)){
    if($file.Name -eq "DG-0.2B.3-Hashes.txt"){continue}
    $bytes=[IO.File]::ReadAllBytes($file.FullName)
    $relative = [IO.Path]::GetRelativePath($Out, $file.FullName).Replace([string][char]92, '/')
    $manifestLines.Add(("{0}  {1}  ({2} bytes)" -f (HashBytes $bytes),$relative,$bytes.Length))
}
[IO.File]::WriteAllText((Join-Path $Out "DG-0.2B.3-Hashes.txt"),(($manifestLines -join [Environment]::NewLine)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
$manifestText=GetText "DG-0.2B.3-Hashes.txt"
$manifestOk=$true
foreach($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse | Where-Object {$_.Name -ne "DG-0.2B.3-Hashes.txt"})){
    $relative = [IO.Path]::GetRelativePath($Out, $file.FullName).Replace([string][char]92, '/')
    $line=[regex]::Escape($relative)
    if($manifestText -notmatch ("(?m)^[0-9a-f]{64}\s+"+$line+"\s+\("+$file.Length+" bytes\)$")){$manifestOk=$false}
}
if(!$manifestOk){throw "Final SHA-256 manifest failed self-audit."}
if($failed.Count -gt 0){
    $details=($failed | ForEach-Object {"$($_.name): $($_.detail)"}) -join "; "
    throw "Independent DG-0.2B.3 verification failed: $details"
}
Write-Host "PASS_DG_0_2B_3_GUID_REFIID_HRESULT: $($Checks.Count)/$($Checks.Count); manifest entries=$($manifestLines.Count-3)."
)
            if($match.Success){$records.Add([pscustomobject]@{hash=$match.Groups["hash"].Value;path=$match.Groups["path"].Value;bytes=[long]$match.Groups["bytes"].Value})}
        }
        if($records.Count -ne $ExpectedRecords -or $archive.Entries.Count -ne ($ExpectedRecords+1)){
            throw "Predecessor manifest/ZIP entry count mismatch: $Path records=$($records.Count), entries=$($archive.Entries.Count)."
        }
        foreach($record in $records){
            $entryBytes=ReadArchiveEntryBytes $archive $record.path
            if($entryBytes.LongLength -ne $record.bytes -or (HashBytes $entryBytes) -ne $record.hash){
                throw "Predecessor manifest record mismatch: $($record.path)"
            }
        }
        [pscustomobject]@{path=$Path;byte_length=$zipBytes.Length;zip_sha256=$zipSha;manifest_entries=$records.Count;zip_entries=$archive.Entries.Count;manifest_verified=$true}
    } finally {$archive.Dispose()}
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
$headerTexts=@{}
$headerHashResults=@()
foreach($record in $prov.selected_headers){
    $path=Join-Path $Out $record.evidence_copy
    $ok=Test-Path -LiteralPath $path -PathType Leaf
    $actual=$null
    if($ok){$raw=[IO.File]::ReadAllBytes($path);$actual=HashBytes $raw;$headerTexts[$record.header]=[Text.Encoding]::UTF8.GetString($raw)}
    $expected=$expectedHeaders[$record.header]
    $passed=($ok -and $actual -eq $expected -and $record.sha256 -eq $expected -and $record.byte_length -eq (Get-Item -LiteralPath $path).Length)
    $headerHashResults += $passed
}
Check "source.header.bytes" ($prov.selected_headers.Count -eq 9 -and @($headerHashResults | Where-Object {$_ -eq $false}).Count -eq 0) "Nine captured Microsoft SDK headers independently rehashed against immutable B.1 hashes."
$spanResults=@()
foreach($span in $prov.source_spans){
    $source=[string]$headerTexts[$span.header]
    $actualPos=SourcePosition $source $span.text
    $actualHash=HashBytes ([Text.Encoding]::UTF8.GetBytes([string]$span.text))
    $endLine=$span.line_start + ([regex]::Matches([string]$span.text,[string][char]10)).Count
    $spanResults += ($null -ne $actualPos -and $actualPos -eq $span.line_start -and $endLine -eq $span.line_end -and $actualHash -eq $span.sha256_utf8)
}
Check "source.exact-spans" ($prov.source_spans.Count -eq 14 -and @($spanResults | Where-Object {$_ -eq $false}).Count -eq 0) "All exact source snippets occur at their recorded line spans and their UTF-8 snippet hashes match."
$guidSource=[string]$headerTexts["guiddef.h"]
$guidBranchStart=$guidSource.IndexOf("typedef struct _GUID {",[StringComparison]::Ordinal)
$guidBranchEnd=if($guidBranchStart -ge 0){$guidSource.IndexOf("} GUID;", $guidBranchStart,[StringComparison]::Ordinal)}else{-1}
$guidBranchSuccess=($guidBranchStart -ge 0 -and $guidBranchEnd -gt $guidBranchStart)
$guidFieldsSource=if($guidBranchSuccess){$guidSource.Substring($guidBranchStart,$guidBranchEnd+7-$guidBranchStart)}else{""}

$fieldPattern='(?m)^\s*unsigned (long|short|char)\s+(Data[1234])\s*(\[\s*8\s*\])?\s*;\s*$'
$fieldMatches=[regex]::Matches($guidFieldsSource,$fieldPattern)
$parsedFieldNames=@($fieldMatches | ForEach-Object {$_.Groups[2].Value})
$expectedNames=@("Data1","Data2","Data3","Data4")
$fieldValues=$guid.fields
$fieldPass=($guidBranchSuccess -and $fieldMatches.Count -eq 4 -and (($parsedFieldNames -join ",") -eq ($expectedNames -join ",")) -and $guid.aggregate_size_bytes -eq 16 -and $guid.aggregate_alignment_bytes -eq 4)
$expectedOffsets=@(0,4,6,8);$expectedWidths=@(4,2,2,8);$expectedAlign=@(4,2,2,1)
for($i=0;$i -lt 4;$i++){
    $fieldPass=$fieldPass -and $fieldValues[$i].name -eq $expectedNames[$i] -and $fieldValues[$i].offset_bytes -eq $expectedOffsets[$i] -and $fieldValues[$i].width_bytes -eq $expectedWidths[$i] -and $fieldValues[$i].alignment_bytes -eq $expectedAlign[$i] -and $fieldValues[$i].signedness -eq "unsigned"
}
Check "guid.layout" $fieldPass "The native GUID declaration order, unsigned field widths, offsets, size 16 and alignment 4 were reparsed and recalculated independently."
$guidAlias=[regex]::IsMatch($guidSource,'(?m)^typedef GUID IID;\s*$')
Check "iid.alias" $guidAlias "Microsoft guiddef.h defines IID as a GUID alias."
$d3d=[string]$headerTexts["d3d11shader.h"]
$iidMatch=[regex]::Match($d3d,'(?ms)^//\s*8d536ca1-0cca-4956-a837-786963755584\s*\r?\ninterface DECLSPEC_UUID\("(?<uuid>[^"]+)"\) ID3D11ShaderReflection;\s*\r?\nDEFINE_GUID\(IID_ID3D11ShaderReflection,\s*(?<args>.*?)\);')
$numbers=[regex]::Matches($iidMatch.Groups["args"].Value,'0x([0-9a-fA-F]+)')
$iVals=@($numbers | ForEach-Object {[Convert]::ToUInt64($_.Groups[1].Value,16)})
$iidParsed=($iidMatch.Success -and $numbers.Count -eq 11)
$mem=[byte[]]::new(16)
if($iidParsed){
    for($i=0;$i -lt 4;$i++){$mem[$i]=[byte](($iVals[0] -shr (8*$i)) -band 255)}
    for($i=0;$i -lt 2;$i++){$mem[4+$i]=[byte](($iVals[1] -shr (8*$i)) -band 255)}
    for($i=0;$i -lt 2;$i++){$mem[6+$i]=[byte](($iVals[2] -shr (8*$i)) -band 255)}
    for($i=0;$i -lt 8;$i++){$mem[8+$i]=[byte]$iVals[$i+3]}
}
$canonical=if($iidParsed){('{0:X8}-{1:X4}-{2:X4}-{3:X2}{4:X2}-{5:X2}{6:X2}{7:X2}{8:X2}{9:X2}{10:X2}' -f $iVals[0],$iVals[1],$iVals[2],$iVals[3],$iVals[4],$iVals[5],$iVals[6],$iVals[7],$iVals[8],$iVals[9],$iVals[10])}else{""}
$memoryHex=(($mem | ForEach-Object {"{0:X2}" -f $_}) -join " ")
$iidPass=($iidParsed -and $iidMatch.Groups["uuid"].Value.ToUpperInvariant() -eq $canonical -and $iid.interface -eq "ID3D11ShaderReflection" -and $iid.iid_symbol -eq "IID_ID3D11ShaderReflection" -and $iid.canonical_guid_text -eq $canonical -and $iid.source_uuid_annotation -eq $iidMatch.Groups["uuid"].Value -and $iid.memory_bytes_hex -eq $memoryHex -and (($iid.memory_bytes -join ",") -eq (@($mem | ForEach-Object {[int]$_}) -join ",")) -and $iid.guid_initializer_field_count -eq 11)
$warningPass=$d3d.Contains("The ID3D11ShaderReflection IID may change from SDK version to SDK version")
Check "iid.source-and-byte-order" $iidPass "The actual interface UUID annotation and DEFINE_GUID initializer independently reconstruct to $canonical / $memoryHex."
Check "iid.sdk-version-boundary" $warningPass "The captured Microsoft header's explicit SDK-version variability warning is preserved."
$refiidSource=[string]$headerTexts["guiddef.h"]
$refiidPattern='(?ms)^#ifndef _REFIID_DEFINED\s*\r?\n#define _REFIID_DEFINED\s*\r?\n#ifdef __cplusplus\s*\r?\n#define REFIID const IID &\s*\r?\n#else\s*\r?\n#define REFIID const IID \* __MIDL_CONST\s*\r?\n#endif\s*\r?\n#endif'
$refiidMatch=[regex]::Match($refiidSource,$refiidPattern)
$map=$refiid.b2_accepted_parameter_map
$refiidPass=($refiidMatch.Success -and $refiid.c_form -eq "const IID * __MIDL_CONST" -and $refiid.cpp_form -eq "const IID &" -and $refiid.width_bytes -eq 8 -and $map.function -eq "D3DReflect" -and $map.parameter_position -eq 3 -and $map.parameter_name -eq "pInterface" -and $map.declared_type -eq "REFIID" -and $map.width_bytes -eq 8 -and $map.register -eq "R8" -and $map.artifact_id -eq "16076343609" -and $map.artifact_sha256 -eq "668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2" -and $map.original_file_sha256 -eq "9c917bfbdf326ba3c2bb10334ca8bba00c927a278e89d8f43af01d6f9f57525d")
Check "refiid.source-and-b2-slot" $refiidPass "C/C++ REFIID forms were reparsed; the accepted B.2 third parameter is the IID address in R8."
$winnt=[string]$headerTexts["winnt.h"]
$winerror=[string]$headerTexts["winerror.h"]
$longPass=[regex]::IsMatch($winnt,'(?m)^typedef long LONG;\s*$')
$hresultPass=[regex]::IsMatch($winnt,'(?ms)^#ifndef _HRESULT_DEFINED\s*\r?\n#define _HRESULT_DEFINED\s*\r?\n#ifdef __midl\s*\r?\ntypedef LONG HRESULT;\s*\r?\n#else\s*\r?\ntypedef _Return_type_success_\(return >= 0\) long HRESULT;\s*\r?\n#endif // __midl\s*\r?\n#endif // !_HRESULT_DEFINED')
$successPass=[regex]::IsMatch($winerror,'(?m)^#define SUCCEEDED\(hr\) \(\(\(HRESULT\)\(hr\)\) >= 0\)\s*$')
$failedPass=[regex]::IsMatch($winerror,'(?m)^#define FAILED\(hr\) \(\(\(HRESULT\)\(hr\)\) < 0\)\s*$')
$typedefPass=[regex]::IsMatch($winerror,'(?ms)^#ifdef RC_INVOKED\s*\r?\n#define _HRESULT_TYPEDEF_\(_sc\) _sc\s*\r?\n#else // RC_INVOKED\s*\r?\n#define _HRESULT_TYPEDEF_\(_sc\) \(\(HRESULT\)_sc\)\s*\r?\n#endif // RC_INVOKED')
$eWin=[regex]::Match($winerror,'(?m)^#define E_FAIL\s+_HRESULT_TYPEDEF_\(0x80004005L\)\s*$')
$eAlt=[regex]::Match($winerror,'(?m)^#define E_FAIL\s+_HRESULT_TYPEDEF_\(0x80000008L\)\s*$')
$eGuard=[regex]::Match($winerror,'(?m)^#if defined\(_WIN32\) && !defined\(_MAC\)\s*$')
$sok=[regex]::Match($winerror,'(?m)^#define S_OK\s+\(\(HRESULT\)0L\)\s*$')
$sfalse=[regex]::Match($winerror,'(?m)^#define S_FALSE\s+\(\(HRESULT\)1L\)\s*$')
$elseAfterWindowsEFail=$false
if($eWin.Success -and $eAlt.Success -and $eAlt.Index -gt $eWin.Index){
    $middle=$winerror.Substring($eWin.Index,$eAlt.Index-$eWin.Index)
    $elseAfterWindowsEFail=[regex]::IsMatch($middle,'(?m)^#else\s*
Check "hresult-source-contract" $hresultSourcePass "LONG/HRESULT source branches, signed comparisons, helper macro and selected/alternate HRESULT constants were independently reparsed."
$examplePass=$true
$expectedValues=@{S_OK=[long]0;S_FALSE=[long]1;E_FAIL=[long]-2147467259}
foreach($example in $hr.examples){
    $hexText=([string]$example.unsigned_hex).Substring(2); $u=ParseHex32 $hexText
    if($u -ge 2147483648){$signed=[long]$u-4294967296}else{$signed=[long]$u}
    $want=$expectedValues[[string]$example.name]
    $examplePass=$examplePass -and $signed -eq $want -and $example.signed_int32_value -eq $signed -and $example.succeeded -eq ($signed -ge 0) -and $example.failed -eq ($signed -lt 0)
}
$examplePass=$examplePass -and $expectedValues.S_FALSE -ne 0 -and $hr.examples[1].succeeded -eq $true -and $hr.examples[1].failed -eq $false
Check "hresult-signed-arithmetic" $examplePass "S_OK=0 succeeds; S_FALSE=1 is a nonzero success; E_FAIL=0x80004005 is signed -2147467259 and fails."
$predecessorPass=($prov.immutable_predecessors.Count -eq 2 -and $prov.immutable_predecessors[0].artifact_sha256 -eq "3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0" -and $prov.immutable_predecessors[1].artifact_sha256 -eq "668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2" -and $prov.runner_image.github_sha -eq $env:GITHUB_SHA -and $prov.runner_image.image_version -eq "20261129.381.1")
Check "predecessor-and-runner-pins" $predecessorPass "Accepted B.1/B.2 artifact digests and exact Windows Server 2022 AMD64 image are recorded."
$boundaryPass=($iid.no_runtime_iid_lookup -and $iid.no_com_method_invocation -and $refiid.no_reference_binding_probe -and $refiid.no_function_pointer_binding -and $refiid.no_is_equal_iid_call -and $refiid.no_query_interface -and $hr.arithmetic_only -and $hr.no_target_function_called -and $hr.no_runtime_hresult_observed)
Check "negative-runtime-boundary" $boundaryPass "All evidence remains source/arithmetic-only; no runtime, COM, callback or D3DCompiler operation is authorized or recorded."
$unresolved=GetText "DG-0.2B.3-Unresolved.md"
$unresolvedPass=($unresolved -match "no known missing GUID/IID/REFIID/HRESULT fact" -and $unresolved -match "remain mandatory before ACCEPT")
Check "bounded-unresolved-record" $unresolvedPass "No unknown semantic fact is reported in scope; independent artifact inspection remains an acceptance gate."
$failed=@($Checks | Where-Object {!$_.passed})
$verification=[pscustomobject]@{
    schema="sharnou-dg-0.2b3-independent-verification/1";source_sha=$env:GITHUB_SHA
    verifier="Separate PowerShell implementation; reparses raw captured headers and independently reconstructs GUID bytes and signed HRESULT examples."
    method="Rehash every SDK header; revalidate source spans; reparse GUID fields, IID UUID annotation and DEFINE_GUID initializer; rebuild bytes using integer shifts; compare C/C++ REFIID source with accepted B.2 R8 placement; re-evaluate signed HRESULT macros and constants."
    passed_checks=$Checks.Count-$failed.Count;failed_checks=$failed.Count;checks=@($Checks);unresolved=@()
    result=$(if($failed.Count -eq 0){"PASS_DG_0_2B_3_GUID_REFIID_HRESULT"}else{"FAIL_DG_0_2B_3"})
    disposition=$(if($failed.Count -eq 0){"ACCEPT_CANDIDATE_PENDING_EXTERNAL_ZIP_INSPECTION"}else{"REVISE"})
    no_compiler_or_runtime_probe=$true;manifest_excludes_itself=$true
}
$verificationPath=Join-Path $Out "DG-0.2B.3-IndependentVerification.json"
[IO.File]::WriteAllText($verificationPath,($verification | ConvertTo-Json -Depth 30),[Text.UTF8Encoding]::new($false))
$runPath=Join-Path $Out "DG-0.2B.3-Run.log"
$runText=[IO.File]::ReadAllText($runPath)
$runText += ("Independent verifier: {0}/{1} passed; failed={2}; disposition={3}{4}" -f $verification.passed_checks,$Checks.Count,$failed.Count,$verification.disposition,[Environment]::NewLine)
[IO.File]::WriteAllText($runPath,$runText,[Text.UTF8Encoding]::new($false))
$manifestLines=[Collections.Generic.List[string]]::new()
$manifestLines.Add("DG-0.2B.3 SHA-256 manifest; excludes itself.")
$manifestLines.Add("Source SHA: $env:GITHUB_SHA")
$manifestLines.Add("SDK include: 10.0.26100.0; runner image: win22 20261129.381.1")
foreach($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse | Sort-Object FullName)){
    if($file.Name -eq "DG-0.2B.3-Hashes.txt"){continue}
    $bytes=[IO.File]::ReadAllBytes($file.FullName)
    $relative = [IO.Path]::GetRelativePath($Out, $file.FullName).Replace([string][char]92, '/')
    $manifestLines.Add(("{0}  {1}  ({2} bytes)" -f (HashBytes $bytes),$relative,$bytes.Length))
}
[IO.File]::WriteAllText((Join-Path $Out "DG-0.2B.3-Hashes.txt"),(($manifestLines -join [Environment]::NewLine)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
$manifestText=GetText "DG-0.2B.3-Hashes.txt"
$manifestOk=$true
foreach($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse | Where-Object {$_.Name -ne "DG-0.2B.3-Hashes.txt"})){
    $relative = [IO.Path]::GetRelativePath($Out, $file.FullName).Replace([string][char]92, '/')
    $line=[regex]::Escape($relative)
    if($manifestText -notmatch ("(?m)^[0-9a-f]{64}\s+"+$line+"\s+\("+$file.Length+" bytes\)$")){$manifestOk=$false}
}
if(!$manifestOk){throw "Final SHA-256 manifest failed self-audit."}
if($failed.Count -gt 0){
    $details=($failed | ForEach-Object {"$($_.name): $($_.detail)"}) -join "; "
    throw "Independent DG-0.2B.3 verification failed: $details"
}
Write-Host "PASS_DG_0_2B_3_GUID_REFIID_HRESULT: $($Checks.Count)/$($Checks.Count); manifest entries=$($manifestLines.Count-3)."
)
}
$hresultSourcePass=($longPass -and $hresultPass -and $successPass -and $failedPass -and $typedefPass -and $eWin.Success -and $eAlt.Success -and $eGuard.Success -and $eGuard.Index -lt $eWin.Index -and $elseAfterWindowsEFail -and $sok.Success -and $sfalse.Success -and $hr.width_bytes -eq 4 -and $hr.signedness -eq "signed")
Check "hresult-source-contract" $hresultSourcePass "LONG/HRESULT source branches, signed comparisons, helper macro and selected/alternate HRESULT constants were independently reparsed."
$examplePass=$true
$expectedValues=@{S_OK=[long]0;S_FALSE=[long]1;E_FAIL=[long]-2147467259}
foreach($example in $hr.examples){
    $hexText=([string]$example.unsigned_hex).Substring(2); $u=ParseHex32 $hexText
    if($u -ge 2147483648){$signed=[long]$u-4294967296}else{$signed=[long]$u}
    $want=$expectedValues[[string]$example.name]
    $examplePass=$examplePass -and $signed -eq $want -and $example.signed_int32_value -eq $signed -and $example.succeeded -eq ($signed -ge 0) -and $example.failed -eq ($signed -lt 0)
}
$examplePass=$examplePass -and $expectedValues.S_FALSE -ne 0 -and $hr.examples[1].succeeded -eq $true -and $hr.examples[1].failed -eq $false
Check "hresult-signed-arithmetic" $examplePass "S_OK=0 succeeds; S_FALSE=1 is a nonzero success; E_FAIL=0x80004005 is signed -2147467259 and fails."
$predecessorPass=($prov.immutable_predecessors.Count -eq 2 -and $prov.immutable_predecessors[0].artifact_sha256 -eq "3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0" -and $prov.immutable_predecessors[1].artifact_sha256 -eq "668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2" -and $prov.runner_image.github_sha -eq $env:GITHUB_SHA -and $prov.runner_image.image_version -eq "20261129.381.1")
Check "predecessor-and-runner-pins" $predecessorPass "Accepted B.1/B.2 artifact digests and exact Windows Server 2022 AMD64 image are recorded."
$boundaryPass=($iid.no_runtime_iid_lookup -and $iid.no_com_method_invocation -and $refiid.no_reference_binding_probe -and $refiid.no_function_pointer_binding -and $refiid.no_is_equal_iid_call -and $refiid.no_query_interface -and $hr.arithmetic_only -and $hr.no_target_function_called -and $hr.no_runtime_hresult_observed)
Check "negative-runtime-boundary" $boundaryPass "All evidence remains source/arithmetic-only; no runtime, COM, callback or D3DCompiler operation is authorized or recorded."
$unresolved=GetText "DG-0.2B.3-Unresolved.md"
$unresolvedPass=($unresolved -match "no known missing GUID/IID/REFIID/HRESULT fact" -and $unresolved -match "remain mandatory before ACCEPT")
Check "bounded-unresolved-record" $unresolvedPass "No unknown semantic fact is reported in scope; independent artifact inspection remains an acceptance gate."
$failed=@($Checks | Where-Object {!$_.passed})
$verification=[pscustomobject]@{
    schema="sharnou-dg-0.2b3-independent-verification/1";source_sha=$env:GITHUB_SHA
    verifier="Separate PowerShell implementation; reparses raw captured headers and independently reconstructs GUID bytes and signed HRESULT examples."
    method="Rehash every SDK header; revalidate source spans; reparse GUID fields, IID UUID annotation and DEFINE_GUID initializer; rebuild bytes using integer shifts; compare C/C++ REFIID source with accepted B.2 R8 placement; re-evaluate signed HRESULT macros and constants."
    passed_checks=$Checks.Count-$failed.Count;failed_checks=$failed.Count;checks=@($Checks);unresolved=@()
    result=$(if($failed.Count -eq 0){"PASS_DG_0_2B_3_GUID_REFIID_HRESULT"}else{"FAIL_DG_0_2B_3"})
    disposition=$(if($failed.Count -eq 0){"ACCEPT_CANDIDATE_PENDING_EXTERNAL_ZIP_INSPECTION"}else{"REVISE"})
    no_compiler_or_runtime_probe=$true;manifest_excludes_itself=$true
}
$verificationPath=Join-Path $Out "DG-0.2B.3-IndependentVerification.json"
[IO.File]::WriteAllText($verificationPath,($verification | ConvertTo-Json -Depth 30),[Text.UTF8Encoding]::new($false))
$runPath=Join-Path $Out "DG-0.2B.3-Run.log"
$runText=[IO.File]::ReadAllText($runPath)
$runText += ("Independent verifier: {0}/{1} passed; failed={2}; disposition={3}{4}" -f $verification.passed_checks,$Checks.Count,$failed.Count,$verification.disposition,[Environment]::NewLine)
[IO.File]::WriteAllText($runPath,$runText,[Text.UTF8Encoding]::new($false))
$manifestLines=[Collections.Generic.List[string]]::new()
$manifestLines.Add("DG-0.2B.3 SHA-256 manifest; excludes itself.")
$manifestLines.Add("Source SHA: $env:GITHUB_SHA")
$manifestLines.Add("SDK include: 10.0.26100.0; runner image: win22 20261129.381.1")
foreach($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse | Sort-Object FullName)){
    if($file.Name -eq "DG-0.2B.3-Hashes.txt"){continue}
    $bytes=[IO.File]::ReadAllBytes($file.FullName)
    $relative = [IO.Path]::GetRelativePath($Out, $file.FullName).Replace([string][char]92, '/')
    $manifestLines.Add(("{0}  {1}  ({2} bytes)" -f (HashBytes $bytes),$relative,$bytes.Length))
}
[IO.File]::WriteAllText((Join-Path $Out "DG-0.2B.3-Hashes.txt"),(($manifestLines -join [Environment]::NewLine)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
$manifestText=GetText "DG-0.2B.3-Hashes.txt"
$manifestOk=$true
foreach($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse | Where-Object {$_.Name -ne "DG-0.2B.3-Hashes.txt"})){
    $relative = [IO.Path]::GetRelativePath($Out, $file.FullName).Replace([string][char]92, '/')
    $line=[regex]::Escape($relative)
    if($manifestText -notmatch ("(?m)^[0-9a-f]{64}\s+"+$line+"\s+\("+$file.Length+" bytes\)$")){$manifestOk=$false}
}
if(!$manifestOk){throw "Final SHA-256 manifest failed self-audit."}
if($failed.Count -gt 0){
    $details=($failed | ForEach-Object {"$($_.name): $($_.detail)"}) -join "; "
    throw "Independent DG-0.2B.3 verification failed: $details"
}
Write-Host "PASS_DG_0_2B_3_GUID_REFIID_HRESULT: $($Checks.Count)/$($Checks.Count); manifest entries=$($manifestLines.Count-3)."
