[CmdletBinding()]
param([string]$EvidenceDirectory = ".\Build\Evidence\DG-0.2B.4")
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$Out = [IO.Path]::GetFullPath($EvidenceDirectory)
$Checks = [Collections.Generic.List[object]]::new()

function HashBytes([byte[]]$Bytes) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace("-","").ToLowerInvariant() }
    finally { $sha.Dispose() }
}
function ReadJson([string]$Name) {
    return Get-Content -LiteralPath (Join-Path $Out $Name) -Raw -Encoding UTF8 | ConvertFrom-Json
}
function GetGitTreeBlobSha1([string]$RelativePath) {
    $repoRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
    $spec="HEAD:$RelativePath"
    $output=(& git -C $repoRoot rev-parse --verify $spec 2>&1 | Out-String).Trim()
    if($LASTEXITCODE -ne 0 -or $output -notmatch "^[0-9a-fA-F]{40}$"){
        throw "Could not resolve exact Git tree blob identity for $RelativePath : $output"
    }
    return $output.ToLowerInvariant()
}
function Check([string]$Name,[bool]$Pass,[string]$Detail) {
    $Checks.Add([pscustomobject]@{name=$Name;passed=$Pass;detail=$Detail})
}
function GetSpanById($Provenance,[string]$Id) {
    $found=@($Provenance.source_spans | Where-Object {$_.id -ceq $Id})
    if($found.Count -ne 1){throw "Expected one source span $Id; found $($found.Count)."}
    return $found[0]
}
function ReadZipEntry([System.IO.Compression.ZipArchive]$Archive,[string]$Name) {
    $found=@($Archive.Entries | Where-Object {$_.FullName -ceq $Name})
    if($found.Count -ne 1){throw "Expected one archive entry '$Name'; found $($found.Count)."}
    $input=$found[0].Open()
    $memory=[IO.MemoryStream]::new()
    try {$input.CopyTo($memory);return ,$memory.ToArray()}
    finally {$input.Dispose();$memory.Dispose()}
}
function ComputeCrc32([byte[]]$Bytes) {
    [uint32]$crc=4294967295
    foreach($byteValue in $Bytes){
        $crc=[uint32]($crc -bxor [uint32]$byteValue)
        for($bit=0;$bit -lt 8;$bit++){
            if(($crc -band [uint32]1) -ne 0){
                $crc=[uint32](($crc -shr 1) -bxor [uint32]3988292384)
            } else {
                $crc=[uint32]($crc -shr 1)
            }
        }
    }
    return [uint32]($crc -bxor [uint32]4294967295)
}
function GetZipCentralCrcMap([byte[]]$ZipBytes) {
    $eocd=-1
    $lower=[Math]::Max(0,$ZipBytes.Length-65557)
    for($i=$ZipBytes.Length-22;$i -ge $lower;$i--){
        if($ZipBytes[$i] -eq 0x50 -and $ZipBytes[$i+1] -eq 0x4B -and $ZipBytes[$i+2] -eq 0x05 -and $ZipBytes[$i+3] -eq 0x06){$eocd=$i;break}
    }
    if($eocd -lt 0){throw "ZIP end-of-central-directory record not found."}
    $entryCount=[BitConverter]::ToUInt16($ZipBytes,$eocd+10)
    $centralOffset=[BitConverter]::ToUInt32($ZipBytes,$eocd+16)
    $position=[int]$centralOffset
    $map=@{}
    for($index=0;$index -lt $entryCount;$index++){
        if($ZipBytes[$position] -ne 0x50 -or $ZipBytes[$position+1] -ne 0x4B -or $ZipBytes[$position+2] -ne 0x01 -or $ZipBytes[$position+3] -ne 0x02){
            throw "Invalid ZIP central directory signature at entry $index."
        }
        $crc=[BitConverter]::ToUInt32($ZipBytes,$position+16)
        $nameLength=[BitConverter]::ToUInt16($ZipBytes,$position+28)
        $extraLength=[BitConverter]::ToUInt16($ZipBytes,$position+30)
        $commentLength=[BitConverter]::ToUInt16($ZipBytes,$position+32)
        $name=[Text.Encoding]::UTF8.GetString($ZipBytes,$position+46,$nameLength)
        if($map.ContainsKey($name)){throw "Duplicate ZIP central-directory path: $name"}
        $map[$name]=$crc
        $position += 46+$nameLength+$extraLength+$commentLength
    }
    return $map
}
function VerifyArchive([string]$Path,[string]$ExpectedSha,[long]$ExpectedBytes,[string]$ManifestName,[int]$ExpectedManifestRecords,[int]$ExpectedZipEntries) {
    if(!(Test-Path -LiteralPath $Path -PathType Leaf)){throw "Missing accepted predecessor ZIP: $Path"}
    $zipBytes=[IO.File]::ReadAllBytes($Path)
    $zipSha=HashBytes $zipBytes
    if($zipBytes.LongLength -ne $ExpectedBytes -or $zipSha -ne $ExpectedSha){throw "Accepted predecessor ZIP size/SHA mismatch: $Path"}
    $crcMap=GetZipCentralCrcMap $zipBytes
    $archive=[System.IO.Compression.ZipFile]::OpenRead($Path)
    try{
        if($archive.Entries.Count -ne $ExpectedZipEntries -or $crcMap.Count -ne $ExpectedZipEntries){
            throw "Predecessor ZIP entry count mismatch: $Path"
        }
        $crcPass=$true
        foreach($entry in $archive.Entries){
            $data=ReadZipEntry $archive $entry.FullName
            if(!$crcMap.ContainsKey($entry.FullName) -or (ComputeCrc32 $data) -ne [uint32]$crcMap[$entry.FullName]){
                $crcPass=$false
                throw "ZIP CRC32 mismatch: $($entry.FullName)"
            }
        }
        $manifestBytes=ReadZipEntry $archive $ManifestName
        $manifest=[Text.Encoding]::UTF8.GetString($manifestBytes)
        $records=[Collections.Generic.List[object]]::new()
        foreach($rawLine in ($manifest -split [char]10)){
            $line=$rawLine.TrimEnd([char]13)
            $first=$line.IndexOf("  ",[StringComparison]::Ordinal)
            $last=$line.LastIndexOf("  (",[StringComparison]::Ordinal)
            if($first -eq 64 -and $last -gt $first -and $line.EndsWith(" bytes)",[StringComparison]::Ordinal)){
                $sizeText=$line.Substring($last+3,$line.Length-($last+3)-7)
                [long]$size=0
                if(![long]::TryParse($sizeText,[ref]$size)){throw "Invalid manifest size: $line"}
                $records.Add([pscustomobject]@{
                    sha256=$line.Substring(0,64)
                    path=$line.Substring($first+2,$last-$first-2)
                    byte_length=$size
                })
            }
        }
        if($records.Count -ne $ExpectedManifestRecords){throw "Predecessor manifest record count mismatch: $Path found=$($records.Count)."}
        foreach($record in $records){
            $data=ReadZipEntry $archive $record.path
            if($data.LongLength -ne $record.byte_length -or (HashBytes $data) -ne $record.sha256){
                throw "Predecessor manifest record failed: $($record.path)"
            }
        }
        return [pscustomobject]@{
            path=$Path;byte_length=$zipBytes.Length;zip_sha256=$zipSha
            zip_entries=$archive.Entries.Count;manifest_records=$records.Count
            zip_crc32="PASS_ALL_ENTRIES";manifest="PASS_ALL_RECORDS"
        }
    } finally {$archive.Dispose()}
}
function GetPlainHtml([string]$Html) {
    $plain=[regex]::Replace($Html,'(?is)<script\b.*?</script>|<style\b.*?</style>',' ')
    $plain=[regex]::Replace($plain,'(?s)<[^>]+>',' ')
    $plain=[Net.WebUtility]::HtmlDecode($plain)
    return [regex]::Replace($plain,'\s+',' ').Trim()
}

$expectedBaseline = @{
    "basetsd.h"="d35b73f885d7ef7dfd27fce3762c190c1c952a21e10a3945bcb3d1860c673b12"
    "guiddef.h"="0c08463fbc5a23a8862e57699e2f30dd14cd3db4a40903e4fca9392a57942dae"
    "minwindef.h"="a9cf08be8407a196104124d5ade2308e204e47d3252bcd2ad20d0f2137843d62"
    "windef.h"="040535b19a60264e5fe6971f7cb13cbf24be17abeeaa8acd21e44f5d7dfe8d22"
    "winerror.h"="4c965127e2ec9019d19edcbfe771a7daf91fe469931d8a7e84a96f51f19a581a"
    "d3dcommon.h"="1eae450a81bc357709f07feb724ca5813dde3c3fd8bb44f603f2172ae9e43b04"
    "d3dcompiler.h"="76e944c8dfabb05cfab099fa316b464786a46e60718039290e6f6ed4e3d3937f"
    "winnt.h"="797b974b2c95697bcb28a4c1d7ca33d9b0be602b4e0b28118fb1edf770d82d21"
}
$unknownDecl=ReadJson "DG-0.2B.4-IUnknown-Declaration.json"
$unknownVtable=ReadJson "DG-0.2B.4-IUnknown-VTable.json"
$blob=ReadJson "DG-0.2B.4-Blob-Interface.json"
$lifetime=ReadJson "DG-0.2B.4-Blob-Lifetime.json"
$provenance=ReadJson "DG-0.2B.4-SourceProvenance.json"

# Bind the independently verified evidence to the exact capture/verifier/workflow source blobs.
$execution=ReadJson "DG-0.2B.4-ExecutionProvenance.json"
$repoRoot=[IO.Path]::GetFullPath((Join-Path $PSScriptRoot ".."))
$repoPrefix=$repoRoot.TrimEnd([char[]]@([char]92,[char]47))+[IO.Path]::DirectorySeparatorChar
$expectedExecutionPaths=@(
    ".github/workflows/dg-0-2b4-iunknown-blob.yml",
    "toolchain/capture-dg-0.2b4-iunknown-blob.ps1",
    "toolchain/verify-dg-0.2b4-iunknown-blob.ps1"
)
$executionPass=($execution.schema -ceq "sharnou-dg-0.2b4-execution-provenance/1" -and
    $execution.source_sha -ceq $env:GITHUB_SHA -and
    $execution.runner_image -ceq $provenance.runner_image.image_os -and
    $execution.runner_image_version -ceq $provenance.runner_image.image_version -and
    $execution.runner_architecture -ceq $provenance.runner_image.runner_arch -and
    @($execution.files).Count -eq $expectedExecutionPaths.Count)
$actualExecutionPaths=@($execution.files | ForEach-Object {[string]$_.path} | Sort-Object)
if(($actualExecutionPaths -join "|") -cne (($expectedExecutionPaths | Sort-Object) -join "|")){$executionPass=$false}
$seenExecutionPaths=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach($record in @($execution.files)){
    $relative=[string]$record.path
    if([string]::IsNullOrWhiteSpace($relative) -or $relative.StartsWith("/") -or $relative.Contains("\") -or
       @($relative.Split("/")) -contains ".." -or !$seenExecutionPaths.Add($relative)){
        $executionPass=$false
        continue
    }
    $filePath=[IO.Path]::GetFullPath((Join-Path $repoRoot $relative.Replace("/",[IO.Path]::DirectorySeparatorChar)))
    if(!$filePath.StartsWith($repoPrefix,[StringComparison]::OrdinalIgnoreCase) -or !(Test-Path -LiteralPath $filePath -PathType Leaf)){
        $executionPass=$false
        continue
    }
    $raw=[IO.File]::ReadAllBytes($filePath)
    if($raw.LongLength -ne [long]$record.byte_length -or
       (HashBytes $raw) -cne ([string]$record.sha256).ToLowerInvariant() -or
       (GetGitTreeBlobSha1 $relative) -cne ([string]$record.git_blob_sha1).ToLowerInvariant()){
        $executionPass=$false
    }
}
Check "execution.source-identities" $executionPass "Exact source SHA, three expected workflow/capture/verifier paths, file byte lengths, SHA-256 hashes and independently recomputed Git blob SHA-1 identities."

$headerTexts=@{}
$headerPass=$true
foreach($record in $provenance.selected_headers){
    $path=Join-Path $Out $record.evidence_copy
    if(!(Test-Path -LiteralPath $path -PathType Leaf)){$headerPass=$false;continue}
    $raw=[IO.File]::ReadAllBytes($path)
    $actual=HashBytes $raw
    if($actual -ne $record.sha256 -or $raw.Length -ne $record.byte_length){$headerPass=$false}
    if($expectedBaseline.ContainsKey([string]$record.header) -and $actual -ne $expectedBaseline[[string]$record.header]){$headerPass=$false}
    $headerTexts[[string]$record.header]=[Text.Encoding]::UTF8.GetString($raw)
}
Check "headers.rehashed" ($headerPass -and $provenance.selected_headers.Count -ge 12) "Every captured raw SDK header rehashed and byte-sized; B.1/B.3 immutable header digests remain exact."

$spanPass=$true
foreach($span in $provenance.source_spans){
    $source=[string]$headerTexts[[string]$span.header]
    $at=$source.IndexOf([string]$span.text,[StringComparison]::Ordinal)
    if($at -lt 0){$spanPass=$false;continue}
    $start=([regex]::Matches($source.Substring(0,$at),"\n")).Count+1
    $end=$start+([regex]::Matches([string]$span.text,"\n")).Count
    if($start -ne $span.line_start -or $end -ne $span.line_end -or (HashBytes ([Text.Encoding]::UTF8.GetBytes([string]$span.text))) -ne $span.sha256_utf8){$spanPass=$false}
}
Check "source.spans-and-hashes" ($spanPass -and $provenance.source_spans.Count -ge 14) "All exact Microsoft declaration, alias and ABI type spans independently re-found at their line positions and excerpt digests."

$docPass=$true
$docPlain=@{}
foreach($doc in $provenance.documentation_snapshots){
    $path=Join-Path $Out $doc.evidence_copy
    if($doc.http_status -ne 200 -or !(Test-Path -LiteralPath $path -PathType Leaf)){$docPass=$false;continue}
    $raw=[IO.File]::ReadAllBytes($path)
    if($raw.Length -ne $doc.byte_length -or (HashBytes $raw) -ne $doc.sha256){$docPass=$false}
    $plain=GetPlainHtml ([Text.Encoding]::UTF8.GetString($raw))
    if(!$plain.Contains([string]$doc.excerpt_anchor)){$docPass=$false}
    if(!(HashBytes ([Text.Encoding]::UTF8.GetBytes([string]$doc.excerpt_text)) -eq $doc.excerpt_sha256_utf8)){$docPass=$false}
    $docPlain[[string]$doc.id]=$plain
}
Check "microsoft-learn.snapshots" ($docPass -and $provenance.documentation_snapshots.Count -eq 11) "All 11 official Microsoft Learn raw HTML snapshots retain HTTP 200 provenance, hashes, byte lengths and the required excerpt anchors."

$unknownCppSpan=GetSpanById $provenance "IUNKNOWN_CPP_DECLARATION"
$unknownCppAltSpan=GetSpanById $provenance "IUNKNOWN_CPP_DECLARATION_ALT"
$unknownCppBaseSpan=GetSpanById $provenance "IUNKNOWN_CPP_DECLARATION_BASE"
$unknownCppBaseAltSpan=GetSpanById $provenance "IUNKNOWN_CPP_DECLARATION_BASE_ALT"
$unknownCppVariantSpans=@($unknownCppSpan,$unknownCppAltSpan,$unknownCppBaseSpan,$unknownCppBaseAltSpan)
$variantRecords=@($unknownDecl.cpp_source_variants)
$variantPass=($variantRecords.Count -eq 4)
$expectedVariantIds=@("IUNKNOWN_CPP_DECLARATION","IUNKNOWN_CPP_DECLARATION_ALT","IUNKNOWN_CPP_DECLARATION_BASE","IUNKNOWN_CPP_DECLARATION_BASE_ALT")
for($vi=0;$vi -lt $expectedVariantIds.Count;$vi++){
    $span=$unknownCppVariantSpans[$vi]
    $record=@($variantRecords | Where-Object {$_.source_span_id -ceq $expectedVariantIds[$vi]})
    $variantNames=@([regex]::Matches([string]$span.text,'virtual\s+(?:HRESULT|ULONG)\s+STDMETHODCALLTYPE\s+(?<name>QueryInterface|AddRef|Release)\s*\(') | ForEach-Object {$_.Groups["name"].Value})
    if($record.Count -ne 1 -or
       ($variantNames -join ",") -cne "QueryInterface,AddRef,Release" -or
       $record[0].iid_uuid -cne "00000000-0000-0000-C000-000000000046" -or
       ($record[0].method_order -join ",") -cne ($variantNames -join ",") -or
       $record[0].header -cne $span.header -or
       $record[0].line_start -ne $span.line_start -or
       $record[0].sha256_utf8 -cne $span.sha256_utf8){
        $variantPass=$false
    }
}
if($variantRecords.Count -ne 4 -or
   @($variantRecords | Where-Object {$_.header -ceq "unknwn.h"}).Count -ne 2 -or
   @($variantRecords | Where-Object {$_.header -ceq "unknwnbase.h"}).Count -ne 2){
    $variantPass=$false
}
Check "iunknown.cpp-conditional-variants" $variantPass "All four mutually exclusive IUnknown C++ declaration blocks across canonical Unknwn.h and Unknwnbase.h are independently span-rehashed and reconcile to the same IID and three-method order."

$unknownCSpan=GetSpanById $provenance "IUNKNOWN_C_VTABLE"
$unknownInterfaceSpan=GetSpanById $provenance "IUNKNOWN_C_INTERFACE_POINTER"
$unknownCppNames=@([regex]::Matches([string]$unknownCppSpan.text,'virtual\s+(?:HRESULT|ULONG)\s+STDMETHODCALLTYPE\s+(?<name>QueryInterface|AddRef|Release)\s*\(') | ForEach-Object {$_.Groups["name"].Value})
$unknownCNames=@([regex]::Matches([string]$unknownCSpan.text,'\*\s*(?<name>QueryInterface|AddRef|Release)\s*\)') | ForEach-Object {$_.Groups["name"].Value})
$unknownCppPass=(($unknownCppNames -join ",") -eq "QueryInterface,AddRef,Release" -and ($unknownCNames -join ",") -eq "QueryInterface,AddRef,Release" -and $unknownCppSpan.text.Contains('00000000-0000-0000-C000-000000000046') -and $unknownInterfaceSpan.text.Contains("IUnknownVtbl") -and $unknownDecl.iid_uuid -eq "00000000-0000-0000-C000-000000000046")
Check "iunknown.cpp-c-vtable" $unknownCppPass "Separate C++ and C IUnknown declarations both independently reparse to QueryInterface, AddRef, Release and the standard Microsoft IID."

$blobCppSpan=GetSpanById $provenance "ID3D10BLOB_CPP_INHERITANCE_AND_METHODS"
$blobCSpan=GetSpanById $provenance "ID3D10BLOB_C_VTABLE"
$blobInterfaceSpan=GetSpanById $provenance "ID3D10BLOB_C_INTERFACE_POINTER"
$blobAliasSpan=GetSpanById $provenance "ID3DBLOB_TYPEDEF_ALIAS"
$iidAliasSpan=GetSpanById $provenance "IID_ID3DBLOB_SYMBOL_ALIAS"
$blobCppNames=@([regex]::Matches([string]$blobCppSpan.text,'virtual\s+(?:HRESULT|ULONG|LPVOID|SIZE_T)\s+STDMETHODCALLTYPE\s+(?<name>GetBufferPointer|GetBufferSize)\s*\(') | ForEach-Object {$_.Groups["name"].Value})
$blobCNames=@([regex]::Matches([string]$blobCSpan.text,'\*\s*(?<name>QueryInterface|AddRef|Release|GetBufferPointer|GetBufferSize)\s*\)') | ForEach-Object {$_.Groups["name"].Value})
$blobSourcePass=(($blobCppNames -join ",") -eq "GetBufferPointer,GetBufferSize" -and ($blobCNames -join ",") -eq "QueryInterface,AddRef,Release,GetBufferPointer,GetBufferSize" -and $blobCppSpan.text.Contains("ID3D10Blob : public IUnknown") -and $blobCppSpan.text.Contains("LPVOID STDMETHODCALLTYPE GetBufferPointer") -and $blobCppSpan.text.Contains("SIZE_T STDMETHODCALLTYPE GetBufferSize") -and $blobInterfaceSpan.text.Contains("ID3D10BlobVtbl") -and $blobAliasSpan.text.Trim() -eq "typedef ID3D10Blob ID3DBlob;" -and $iidAliasSpan.text.Trim() -eq "#define IID_ID3DBlob IID_ID3D10Blob")
Check "blob.interface-complete" $blobSourcePass "C++ inheritance, all inherited C vtable entries, direct method order, C interface pointer, ID3DBlob typedef and IID alias independently parsed."

$ulongSpan=GetSpanById $provenance "ULONG_UNSIGNED_LONG_ALIAS"
$sizeSpan=GetSpanById $provenance "SIZE_T_ULONG_PTR_ALIAS"
$lpvoidSpan=GetSpanById $provenance "LPVOID_VOID_POINTER_ALIAS"
$ulongPtrSpan=GetSpanById $provenance "ULONG_PTR_WIN64_BRANCH"
$stdcallSpan=GetSpanById $provenance "STDMETHODCALLTYPE_WINDOWS_BRANCH"
$hresultSpan=GetSpanById $provenance "HRESULT_SIGNED_ALIAS"
$d3dCompileSpan=GetSpanById $provenance "D3DCOMPILE_OUTPUT_BLOBS"
$typePass=($ulongSpan.text.Trim() -eq "typedef unsigned long ULONG;" -and $sizeSpan.text.Trim() -eq "typedef ULONG_PTR SIZE_T, *PSIZE_T;" -and $lpvoidSpan.text -match 'typedef void far\s+\*LPVOID;' -and $ulongPtrSpan.text.Contains("unsigned __int64 ULONG_PTR") -and $stdcallSpan.text.Contains("#define STDMETHODCALLTYPE       __stdcall") -and $hresultSpan.text.Contains("typedef _Return_type_success_(return >= 0) long HRESULT;") -and $d3dCompileSpan.text.Contains("ID3DBlob** ppCode") -and $d3dCompileSpan.text.Contains("ID3DBlob** ppErrorMsgs"))
Check "type-and-call-convention-provenance" $typePass "ULONG, SIZE_T, LPVOID, Win64 ULONG_PTR, HRESULT, STDMETHODCALLTYPE and D3DCompile ID3DBlob** output declarations rechecked against exact Microsoft source."

$unknownSlots=@($unknownCppNames).Count
$blobSlots=@($blobCNames).Count
$unknownBytes=$unknownSlots*8
$blobBytes=$blobSlots*8
$vtablePass=($unknownDecl.methods.Count -eq 3 -and $unknownVtable.slot_count -eq 3 -and $unknownVtable.calculated_amd64_vtable_array_bytes -eq $unknownBytes -and $unknownVtable.pointer_slot_width_bytes -eq 8 -and $blob.methods.Count -eq 5 -and $blob.slot_count -eq 5 -and $blob.calculated_amd64_vtable_array_bytes -eq $blobBytes -and $blob.pointer_slot_width_bytes -eq 8 -and $blob.methods[3].index -eq 3 -and $blob.methods[4].index -eq 4)
Check "vtable.index-slot-arithmetic" ($vtablePass -and $unknownBytes -eq 24 -and $blobBytes -eq 40) "IUnknown has three 8-byte function-pointer slots (24 bytes); ID3D10Blob has five (40 bytes), with buffer accessors at indices 3 and 4."

$docIUnknown=[string]$docPlain["IUnknown-Interface"]
$docAddRef=[string]$docPlain["IUnknown-AddRef"]
$docRelease=[string]$docPlain["IUnknown-Release"]
$docReference=[string]$docPlain["COM-Reference-Counting"]
$docLifetime=[string]$docPlain["COM-Managing-Lifetime"]
$docCoding=[string]$docPlain["COM-Coding-Practices"]
$docBlob=[string]$docPlain["ID3D10Blob-Interface"]
$docPointer=[string]$docPlain["ID3D10Blob-GetBufferPointer"]
$docSize=[string]$docPlain["ID3D10Blob-GetBufferSize"]
$docCompile=[string]$docPlain["D3DCompile-Outputs"]
$docSample=[string]$docPlain["HowToCompileShader-Release"]
$ownershipPass=($docIUnknown.Contains("first entries in the vtable") -and $docAddRef.Contains("copy of an interface pointer") -and $docRelease.Contains("no longer need to use an interface pointer") -and $docReference.Contains("responsible for incrementing the reference count") -and $docLifetime.Contains("call Release") -and $docCoding.Contains("Dereferencing an interface pointer after Release") -and $docBlob.Contains("inherits from the IUnknown interface") -and $docBlob.Contains("ID3DBlob interface is type-defined") -and $docPointer.Contains("Gets a pointer to the data") -and $docSize.Contains("bytes") -and $docCompile.Contains("ID3DBlob") -and $docSample.Contains("Release"))
Check "official-documentation-claims" $ownershipPass "Official Microsoft documentation supports vtable base ordering, reference-count rules, blob inheritance/alias, accessor result meaning, byte-size unit and release of returned output blobs."

$excludedPointerLifetime=([string]$lifetime.buffer_access.pointer_validity_beyond_owner_lifetime).StartsWith("EXCLUDED_NOT_SPECIFIED",[StringComparison]::Ordinal)
$boundaryPass=($lifetime.unresolved.Count -eq 0 -and $lifetime.excluded_edges.Count -ge 1 -and $excludedPointerLifetime -and $lifetime.no_runtime_blob_creation -and $lifetime.no_runtime_blob_release -and $lifetime.no_buffer_pointer_call -and $lifetime.no_buffer_dereference -and $unknownDecl.no_runtime_queryinterface -and $unknownDecl.no_addref_release_calls -and $blob.no_runtime_vtable_inspection)
Check "bounded-lifetime-and-negative-runtime" $boundaryPass "COM interface ownership is covered; raw buffer pointer validity after final Release is explicitly excluded; no COM/blob/compiler/runtime call or mutation occurred."

$b1=VerifyArchive ".\Build\Predecessors\DG-0.2B.1-Baseline.zip" "3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0" 639092 "DG-0.2B.1-Hashes.txt" 24 32
$b2=VerifyArchive ".\Build\Predecessors\DG-0.2B.2-Call-Frame-ABI.zip" "668eb3214cd235aa7da3fe62d4606fe26549ed61ab35745e43df3c4e943f5df2" 297747 "DG-0.2B.2-Hashes.txt" 22 23
$b3=VerifyArchive ".\Build\Predecessors\DG-0.2B.3-GUID-REFIID-HRESULT.zip" "404bfc80d71ac0b62dc3e92cc52e51a94b1764d8f1e121ebd22a7722ef6d2cfe" 514122 "DG-0.2B.3-Hashes.txt" 18 19
$b1Zip=[System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.1-Baseline.zip")
try {
    $layoutBytes=ReadZipEntry $b1Zip "DG-0.2B.1-LayoutCalculations.json"
    $layout=[Text.Encoding]::UTF8.GetString($layoutBytes) | ConvertFrom-Json
    $typeBytes=ReadZipEntry $b1Zip "DG-0.2B.1-TypeDefinitions.json"
    $typeData=[Text.Encoding]::UTF8.GetString($typeBytes) | ConvertFrom-Json
    $ulongType=@($typeData.scalar_types | Where-Object {$_.name -eq "ULONG"})
    $b1TypePass=($layout.pointer_bytes -eq 8 -and $layout.long_bytes -eq 4 -and $ulongType.Count -eq 1 -and $ulongType[0].width_bytes -eq 4 -and $ulongType[0].signedness -eq "unsigned")
} finally {$b1Zip.Dispose()}
$b3Zip=[System.IO.Compression.ZipFile]::OpenRead(".\Build\Predecessors\DG-0.2B.3-GUID-REFIID-HRESULT.zip")
try {
    $hrBytes=ReadZipEntry $b3Zip "DG-0.2B.3-HRESULT-Semantics.json"
    $hrData=[Text.Encoding]::UTF8.GetString($hrBytes) | ConvertFrom-Json
    $refBytes=ReadZipEntry $b3Zip "DG-0.2B.3-REFIID-Forms.json"
    $refData=[Text.Encoding]::UTF8.GetString($refBytes) | ConvertFrom-Json
    $b3TypePass=($hrData.width_bytes -eq 4 -and $hrData.signedness -eq "signed" -and $refData.width_bytes -eq 8 -and $refData.c_form -eq "const IID * __MIDL_CONST" -and $refData.cpp_form -eq "const IID &")
} finally {$b3Zip.Dispose()}
Check "immutable-predecessors-and-baseline-types" ($b1.manifest -eq "PASS_ALL_RECORDS" -and $b2.manifest -eq "PASS_ALL_RECORDS" -and $b3.manifest -eq "PASS_ALL_RECORDS" -and $b1.zip_crc32 -eq "PASS_ALL_ENTRIES" -and $b2.zip_crc32 -eq "PASS_ALL_ENTRIES" -and $b3.zip_crc32 -eq "PASS_ALL_ENTRIES" -and $b1TypePass -and $b3TypePass) "B.1/B.2/B.3 original ZIP SHA digests, central-directory CRC32 values and all manifests revalidated; pointer, ULONG, HRESULT and REFIID accepted facts re-read from predecessor artifacts."

$failed=@($Checks | Where-Object {!$_.passed})
$verification=[pscustomobject]@{
    schema="sharnou-dg-0.2b4-independent-verification/2"
    source_sha=$env:GITHUB_SHA
    verifier="Separate PowerShell implementation; no capture-script functions are imported."
    method="Independently rehash captured SDK headers and official Microsoft Learn HTML; re-find declaration spans; reparse IUnknown and ID3D10Blob method order and aliases; reconcile accepted type-width facts; recalculate vtable sizes; verify documentation claims; recompute central-directory CRC32 and full predecessor artifact SHA/manifests."
    passed_checks=($Checks.Count-$failed.Count)
    failed_checks=$failed.Count
    checks=@($Checks)
    predecessor_archives=@($b1,$b2,$b3)
    unresolved=@()
    excluded=@("Formal raw GetBufferPointer LPVOID validity after the owning blob's final Release is not stated by captured official documentation and is excluded.")
    disposition=$(if($failed.Count -eq 0){"ACCEPT_CANDIDATE_PENDING_EXTERNAL_B4_ZIP_INSPECTION"}else{"REVISE"})
    result=$(if($failed.Count -eq 0){"PASS_DG_0_2B_4_IUNKNOWN_BLOB"}else{"FAIL_DG_0_2B_4"})
    no_compiler_or_runtime_probe=$true
    manifest_excludes_itself=$true
}
$verificationPath=Join-Path $Out "DG-0.2B.4-IndependentVerification.json"
[IO.File]::WriteAllText($verificationPath,($verification | ConvertTo-Json -Depth 40),[Text.UTF8Encoding]::new($false))
$runPath=Join-Path $Out "DG-0.2B.4-Run.log"
$runText=[IO.File]::ReadAllText($runPath)
$runText += ("Independent verifier: {0}/{1} passed; failures={2}; disposition={3}{4}" -f $verification.passed_checks,$Checks.Count,$failed.Count,$verification.disposition,[Environment]::NewLine)
[IO.File]::WriteAllText($runPath,$runText,[Text.UTF8Encoding]::new($false))

$manifestLines=[Collections.Generic.List[string]]::new()
$manifestLines.Add("DG-0.2B.4 SHA-256 manifest; excludes itself.")
$manifestLines.Add("Source SHA: $env:GITHUB_SHA")
$manifestLines.Add("SDK include: 10.0.26100.0; runner image: win22 20261207.389.1")
foreach($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse | Sort-Object FullName)){
    if($file.Name -eq "DG-0.2B.4-Hashes.txt"){continue}
    $bytes=[IO.File]::ReadAllBytes($file.FullName)
    $relative=[IO.Path]::GetRelativePath($Out,$file.FullName).Replace([string][char]92,"/")
    $manifestLines.Add(("{0}  {1}  ({2} bytes)" -f (HashBytes $bytes),$relative,$bytes.Length))
}
$manifestPath=Join-Path $Out "DG-0.2B.4-Hashes.txt"
[IO.File]::WriteAllText($manifestPath,(($manifestLines -join [Environment]::NewLine)+[Environment]::NewLine),[Text.UTF8Encoding]::new($false))
$manifestText=[IO.File]::ReadAllText($manifestPath)
$manifestPass=$true
foreach($file in @(Get-ChildItem -LiteralPath $Out -File -Recurse | Where-Object {$_.Name -ne "DG-0.2B.4-Hashes.txt"})){
    $relative=[IO.Path]::GetRelativePath($Out,$file.FullName).Replace([string][char]92,"/")
    $matches=@($manifestText -split [char]10 | Where-Object { $_.TrimEnd([char]13).Contains("  $relative  ($($file.Length) bytes)") })
    $expected=HashBytes ([IO.File]::ReadAllBytes($file.FullName))
    if($matches.Count -ne 1 -or !$matches[0].StartsWith($expected,[StringComparison]::Ordinal)){$manifestPass=$false}
}
if(!$manifestPass){throw "B.4 final manifest did not pass self-audit."}
if($failed.Count -gt 0){
    $details=($failed | ForEach-Object {"$($_.name): $($_.detail)"}) -join "; "
    throw "Independent DG-0.2B.4 verification failed: $details"
}
Write-Host "PASS_DG_0_2B_4_IUNKNOWN_BLOB: $($Checks.Count)/$($Checks.Count); manifest_records=$($manifestLines.Count-3)."
