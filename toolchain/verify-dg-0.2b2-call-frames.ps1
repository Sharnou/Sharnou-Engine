[CmdletBinding()]
param([string]$EvidenceDirectory = ".\Build\Evidence\DG-0.2B.2")
Set-StrictMode -Version Latest
$ErrorActionPreference="Stop"
$root=[IO.Path]::GetFullPath($EvidenceDirectory)
$checks=[Collections.Generic.List[object]]::new()
$failures=[Collections.Generic.List[string]]::new()
function Check([string]$name,[bool]$ok,[string]$detail){$checks.Add([pscustomobject]@{name=$name;passed=$ok;detail=$detail});if(!$ok){$failures.Add("$name : $detail")};Write-Host ("[{0}] {1}: {2}" -f $(if($ok){"PASS"}else{"FAIL"}),$name,$detail)}
function Sha([byte[]]$b){$a=[Security.Cryptography.SHA256]::Create();try{return ([BitConverter]::ToString($a.ComputeHash($b))).Replace("-","").ToLowerInvariant()}finally{$a.Dispose()}}
function ShaText([string]$s){return Sha ([Text.Encoding]::UTF8.GetBytes($s))}
function ReadJson([string]$name){$p=Join-Path $root $name;if(!(Test-Path -LiteralPath $p -PathType Leaf)){throw "Missing evidence JSON $name"};return (Get-Content -LiteralPath $p -Raw -Encoding UTF8|ConvertFrom-Json)}
function ReadBytes([string]$relative){$p=Join-Path $root ($relative -replace '/',[IO.Path]::DirectorySeparatorChar);if(!(Test-Path -LiteralPath $p -PathType Leaf)){throw "Missing evidence file $relative"};return [IO.File]::ReadAllBytes($p)}
function LineAt([string]$text,[int]$offset){return 1+([regex]::Matches($text.Substring(0,$offset),[string][char]10)).Count}
function SplitIndependent([string]$body){
    $result=[Collections.Generic.List[string]]::new();$depth=0;$start=0
    for($i=0;$i -lt $body.Length;$i++){
        if($body[$i] -eq '('){$depth++}
        elseif($body[$i] -eq ')'){$depth--;if($depth -lt 0){throw "Unbalanced close parenthesis in prototype"}}
        elseif($body[$i] -eq ',' -and $depth -eq 0){$result.Add($body.Substring($start,$i-$start).Trim());$start=$i+1}
    }
    if($depth -ne 0){throw "Unbalanced open parenthesis in prototype"}
    $last=$body.Substring($start).Trim();if($last){$result.Add($last)}
    return @($result.ToArray())
}
function IndependentParameter([string]$raw,[int]$index,[string]$fn){
    $n=[regex]::Match($raw,'(?<name>[A-Za-z_][A-Za-z0-9_]*)\s*$')
    if(!$n.Success){throw "Verifier could not identify $fn parameter $index name"}
    $name=$n.Groups["name"].Value;$left=$raw.Substring(0,$n.Index).TrimEnd()
    $t=[regex]::Match($left,'(?<type>(?:CONST\s+)?(?:D3D_SHADER_MACRO|ID3DInclude|ID3DBlob|LPCVOID|SIZE_T|LPCSTR|REFIID|D3D_BLOB_PART|UINT|void)\s*(?:\*+)?)\s*$')
    if(!$t.Success){throw "Verifier could not identify $fn.$name declaration type"}
    $type=($t.Groups["type"].Value -replace '\s+',' ' -replace '\s*\*','*').Trim()
    $sal=$left.Substring(0,$t.Index).Trim()
    if(!$sal){throw "Verifier found no SAL annotation for $fn.$name"}
    $width=0;$signed="";$depth=0;$const="";$c=$null;$cpp=$null
    switch($type){
        "LPCVOID" {$width=8;$signed="not-applicable-pointer";$depth=1;$const="pointer to const void"}
        "LPCSTR" {$width=8;$signed="not-applicable-pointer";$depth=1;$const="pointer to const CHAR"}
        "SIZE_T" {$width=8;$signed="unsigned";$depth=0;$const="value"}
        "CONST D3D_SHADER_MACRO*" {$width=8;$signed="not-applicable-pointer";$depth=1;$const="pointer to const D3D_SHADER_MACRO"}
        "ID3DInclude*" {$width=8;$signed="not-applicable-pointer";$depth=1;$const="mutable interface pointer"}
        "ID3DBlob**" {$width=8;$signed="not-applicable-pointer";$depth=2;$const="pointer to interface pointer"}
        "void**" {$width=8;$signed="not-applicable-pointer";$depth=2;$const="pointer to void pointer"}
        "REFIID" {$width=8;$signed="not-applicable-address";$depth=1;$const="const IID address";$c="const IID * __MIDL_CONST";$cpp="const IID &"}
        "D3D_BLOB_PART" {$width=4;$signed="signed-enum";$depth=0;$const="value"}
        "UINT" {$width=4;$signed="unsigned";$depth=0;$const="value"}
        default {throw "Verifier has no independent type contract for $type"}
    }
    $direction="UNRESOLVED";if($sal -match '(?i)_Out'){$direction="OUT"}elseif($sal -match '(?i)_In'){$direction="IN"}
    return [pscustomobject]@{function=$fn;position=$index;name=$name;declared_type=$type;sal_annotation=$sal;sal_direction=$direction;width_bytes=$width;signedness=$signed;pointer_depth=$depth;constness=$const;refiid_c_form=$c;refiid_cpp_form=$cpp}
}

$functionDoc=ReadJson "DG-0.2B.2-FunctionDeclarations.json"
$parameterDoc=ReadJson "DG-0.2B.2-ParameterLocations.json"
$areaDoc=ReadJson "DG-0.2B.2-CallAreaCalculations.json"
$registerDoc=ReadJson "DG-0.2B.2-RegisterPreservation.json"
$sourceDoc=ReadJson "DG-0.2B.2-SourceProvenance.json"
$b1=ReadJson "DG-0.2B.2-B1-Baseline.json"

# Exact accepted predecessor and pinned Windows SDK/runner.
Check "b1.predecessor" ($b1.accepted -eq $true -and $b1.source_revision -eq "41698202aa2de0f0e0b11cd73e8f8f09f4fb58e7" -and $b1.artifact_id -eq "16073760561" -and $b1.artifact_sha256 -eq "3afcdd5c67460005d5417fce735acb228c884421bfc6140e910e46d00fc130b0") "Accepted B.1 source and artifact digest are immutable inputs"
$runner=$sourceDoc.runner_image
Check "runner.amd64" ($runner.runner_os -eq "Windows" -and $runner.runner_arch -eq "X64" -and $runner.os_build -eq "20348" -and $runner.image_os -eq "win22" -and $runner.image_version -eq "20261129.381.1") "Pinned Windows Server 2022 AMD64 hosted image"
Check "sdk.registration" ($sourceDoc.sdk_include_version -eq "10.0.26100.0" -and @($sourceDoc.matched_microsoft_sdk_product|Where-Object {$_.publisher -eq "Microsoft Corporation" -and $_.display_name -eq "Windows Software Development Kit - Windows 10.0.26100.9457"}).Count -eq 1) "Exact Microsoft SDK include and product registration"

# Immutable B.1 Microsoft source headers.
$expectedHeaders=@{
"d3dcompiler.h"="76e944c8dfabb05cfab099fa316b464786a46e60718039290e6f6ed4e3d3937f"
"d3dcommon.h"="1eae450a81bc357709f07feb724ca5813dde3c3fd8bb44f603f2172ae9e43b04"
"guiddef.h"="0c08463fbc5a23a8862e57699e2f30dd14cd3db4a40903e4fca9392a57942dae"
"minwindef.h"="a9cf08be8407a196104124d5ade2308e204e47d3252bcd2ad20d0f2137843d62"
"windef.h"="040535b19a60264e5fe6971f7cb13cbf24be17abeeaa8acd21e44f5d7dfe8d22"
"basetsd.h"="d35b73f885d7ef7dfd27fce3762c190c1c952a21e10a3945bcb3d1860c673b12"
"winnt.h"="797b974b2c95697bcb28a4c1d7ca33d9b0be602b4e0b28118fb1edf770d82d21"
}
$headerMap=@{};$headerBad=0
foreach($h in $sourceDoc.immutable_b1_headers){
    $bytes=ReadBytes $h.evidence_copy;$sha=Sha $bytes
    if($bytes.Length -ne [int]$h.byte_length -or $sha -ne [string]$h.sha256 -or $sha -ne $expectedHeaders[[string]$h.header]){$headerBad++}
    $headerMap[[string]$h.header]=[Text.Encoding]::UTF8.GetString($bytes)
}
Check "b1.header.bytes" ($headerBad -eq 0 -and $sourceDoc.immutable_b1_headers.Count -eq 7) "Seven raw SDK headers rehashed against B.1 source bytes"

# Microsoft Learn HTML source snapshots and exact excerpt hashes.
$pageBad=0
foreach($page in $sourceDoc.microsoft_learn_pages){
    $bytes=ReadBytes $page.file
    if($bytes.Length -ne [int]$page.byte_length -or (Sha $bytes) -ne [string]$page.sha256 -or [int]$page.http_status -ne 200){$pageBad++;continue}
    $html=[Text.Encoding]::UTF8.GetString($bytes)
    $plain=[Net.WebUtility]::HtmlDecode([regex]::Replace($html,'(?is)<script\b.*?</script>|<style\b.*?</style>',' '))
    $plain=[regex]::Replace($plain,'(?s)<[^>]+>',' ');$plain=[regex]::Replace($plain,'\s+',' ').Trim();$plain=[regex]::Replace($plain,'\s+([,.;:])','$1')
    foreach($ex in $page.verified_excerpts){$phrase=([regex]::Replace([string]$ex.text,'\s+',' ').Trim());if((ShaText ([string]$ex.text)) -ne [string]$ex.sha256_utf8 -or !$plain.Contains($phrase)){$pageBad++}}
}
Check "microsoft.learn.snapshots" ($pageBad -eq 0 -and $sourceDoc.microsoft_learn_pages.Count -eq 5) "Five first-party Microsoft Learn snapshots and excerpt hashes revalidated"

# WINAPI and REFIID source definitions.
$win=$functionDoc.winapi_source_block;$winText=[string]$headerMap["minwindef.h"]
$wi=$winText.IndexOf([string]$win.text,[StringComparison]::Ordinal)
$winOk=$wi -ge 0
if($winOk){$winOk=(LineAt $winText $wi) -eq [int]$win.line_start -and (ShaText ([string]$win.text)) -eq [string]$win.sha256_utf8 -and [string]$win.text -match '(?s)#elif \(_MSC_VER >= 800\).*?#define WINAPI\s+__stdcall'}
Check "winapi.source.branch" $winOk "Exact Microsoft minwindef.h branch defines WINAPI as __stdcall"
$riid=$functionDoc.refiid_source_block;$guidText=[string]$headerMap["guiddef.h"]
$ri=$guidText.IndexOf([string]$riid.text,[StringComparison]::Ordinal)
$riidOk=$ri -ge 0
if($riidOk){$riidOk=(LineAt $guidText $ri) -eq [int]$riid.line_start -and (ShaText ([string]$riid.text)) -eq "eb04b0ed6e8e4c55fbe37361db07c818a859570a00a457aaaa48370e8c60e57e" -and [string]$riid.text -match '(?s)#ifdef __cplusplus.*const IID &.*#else.*const IID \* __MIDL_CONST'}
Check "refiid.source.forms" $riidOk "Accepted C++ const IID reference / C const IID pointer forms remain unchanged"

# Independently reparse all six source prototypes, including SAL and each type contract.
$required=@("D3DPreprocess","D3DCompile","D3DReflect","D3DGetBlobPart","D3DStripShader","D3DDisassemble")
$counts=@{D3DPreprocess=7;D3DCompile=11;D3DReflect=4;D3DGetBlobPart=5;D3DStripShader=4;D3DDisassemble=5}
$expectedProto=@{
D3DPreprocess="9df17be7e517b51343da47847171880d45a4a9b7595b9614fa41525dbd0f15cf"
D3DCompile="98539d8a8e17f9bb39c318efda8425d5f4fd244c400f77c46f9a976b1ec9203e"
D3DReflect="7d77b77585d7ba0c44fdccc924a85ff98cb14c8e496dcec11493aacb35dc9b82"
D3DGetBlobPart="cd8a3aef904deb173931ee10ac68b0f22debeea78baff466e39597cf0de160bc"
D3DStripShader="fcc4b57254ebc87161104d553eb19092a8212864d200af64f0cdf40678449df5"
D3DDisassemble="354dcedf03823bff58304eb4f7668f5c3e3cd2ec6b8857d18f0ccfb04694b0c8"
}
$mapsBad=0;$independentParams=[Collections.Generic.List[object]]::new()
foreach($fn in $functionDoc.functions){
    $name=[string]$fn.name
    if($name -notin $required -or !$counts.ContainsKey($name)){$mapsBad++;continue}
    if([int]$fn.parameter_count -ne $counts[$name] -or $fn.return_type -ne "HRESULT" -or [int]$fn.return_width_bytes -ne 4 -or $fn.return_signedness -ne "signed" -or $fn.return_register -ne "EAX" -or $fn.containing_register -ne "RAX" -or $fn.unused_upper_RAX_bits -ne "UNDEFINED"){$mapsBad++}
    if((ShaText ([string]$fn.prototype_text)) -ne $expectedProto[$name] -or $fn.source_sha256_utf8 -ne $expectedProto[$name]){$mapsBad++}
    $src=[string]$headerMap["d3dcompiler.h"]
    $at=$src.IndexOf([string]$fn.prototype_text,[StringComparison]::Ordinal)
    if($at -lt 0){$mapsBad++;continue}
    $sourceEnd=LineAt $src ($at+[int]$fn.prototype_text.Length-1)
    if((LineAt $src $at) -ne [int]$fn.source_line_start -or $sourceEnd -ne [int]$fn.source_line_end){$mapsBad++}
    $match=[regex]::Match([string]$fn.prototype_text,'(?s)\b'+[regex]::Escape($name)+'\s*\((?<body>.*?)\)\s*;')
    if(!$match.Success){$mapsBad++;continue}
    $raw=SplitIndependent $match.Groups["body"].Value
    if($raw.Count -ne $counts[$name] -or $fn.parameters.Count -ne $raw.Count){$mapsBad++;continue}
    $registers=@("RCX","RDX","R8","R9")
    for($i=0;$i -lt $raw.Count;$i++){
        $p=IndependentParameter $raw[$i] ($i+1) $name
        $captured=$fn.parameters[$i]
        if($p.sal_direction -eq "UNRESOLVED" -or $captured.name -ne $p.name -or $captured.declared_type -ne $p.declared_type -or $captured.sal_annotation -ne $p.sal_annotation -or $captured.sal_direction -ne $p.sal_direction -or [int]$captured.width_bytes -ne $p.width_bytes -or $captured.signedness -ne $p.signedness -or [int]$captured.pointer_depth -ne $p.pointer_depth -or $captured.constness -ne $p.constness -or $captured.refiid_c_form -ne $p.refiid_c_form -or $captured.refiid_cpp_form -ne $p.refiid_cpp_form){$mapsBad++}
        if($p.position -le 4){
            $reg=$registers[$p.position-1]
            if($captured.location_kind -ne "INTEGER_REGISTER" -or $captured.register -ne $reg -or $captured.caller_home_offset -ne ("0x{0:X2}" -f (($p.position-1)*8)) -or $captured.callee_home_offset -ne ("0x{0:X2}" -f (8+($p.position-1)*8)) -or $null -ne $captured.caller_pre_call_stack_offset -or $null -ne $captured.callee_entry_stack_offset){$mapsBad++}
        }else{
            $caller=0x20+($p.position-5)*8;$callee=$caller+8
            if($captured.location_kind -ne "STACK_ARGUMENT" -or $null -ne $captured.register -or $captured.caller_pre_call_stack_offset -ne ("0x{0:X2}" -f $caller) -or $captured.callee_entry_stack_offset -ne ("0x{0:X2}" -f $callee)){$mapsBad++}
        }
        $independentParams.Add($p)
    }
}
if($functionDoc.functions.Count -ne 6 -or $parameterDoc.parameters.Count -ne $independentParams.Count){$mapsBad++}
else{
    for($i=0;$i -lt $independentParams.Count;$i++){
        $a=$parameterDoc.parameters[$i];$b=$independentParams[$i]
        if($a.function -ne $b.function -or $a.position -ne $b.position -or $a.name -ne $b.name -or $a.declared_type -ne $b.declared_type -or $a.sal_annotation -ne $b.sal_annotation -or $a.sal_direction -ne $b.sal_direction -or [int]$a.width_bytes -ne $b.width_bytes -or [int]$a.pointer_depth -ne $b.pointer_depth){$mapsBad++}
    }
}
Check "six.prototype.maps" ($mapsBad -eq 0) "Reparsed all six accepted prototypes and independently reconstructed $($independentParams.Count) parameter maps"

# Independently recalculate the caller/callee stack model and outgoing areas.
$areaBad=0
$expectedAreas=@{D3DPreprocess=@(56,64);D3DCompile=@(88,96);D3DReflect=@(32,32);D3DGetBlobPart=@(40,48);D3DStripShader=@(32,32);D3DDisassemble=@(40,48)}
foreach($fn in $functionDoc.functions){
    $n=[int]$counts[[string]$fn.name];$stack=[Math]::Max(0,$n-4);$raw=32+8*$stack;$rounded=[int]([Math]::Ceiling($raw/16.0)*16)
    $rows=@($areaDoc.functions|Where-Object {$_.function -eq $fn.name})
    if($rows.Count -ne 1){$areaBad++;continue}
    $a=$rows[0];$e=$expectedAreas[[string]$fn.name]
    if([int]$a.parameter_count -ne $n -or [int]$a.stack_argument_count -ne $stack -or [int]$a.shadow_home_bytes -ne 32 -or [int]$a.stack_argument_bytes -ne (8*$stack) -or [int]$a.raw_outgoing_bytes -ne $raw -or [int]$a.outgoing_bytes_rounded_to_16 -ne $rounded -or [int]$a.tail_alignment_padding_bytes -ne ($rounded-$raw) -or [int]$a.caller_pre_call_rsp_alignment -ne 16 -or [int]$a.callee_entry_rsp_mod16 -ne 8 -or $a.caller_arg5_offset -ne "0x20" -or $a.callee_arg5_offset -ne "0x28" -or $raw -ne $e[0] -or $rounded -ne $e[1]){$areaBad++}
}
$caller=$areaDoc.caller_pre_call_layout;$callee=$areaDoc.callee_entry_layout
if($areaDoc.formula -ne "align_up_16(32 + 8 * max(parameter_count - 4, 0))" -or $caller.shadow_home -ne "[RSP+0x00..0x1F]" -or $caller.first_stack_argument -ne "[RSP+0x20]" -or [int]$caller.call_site_rsp_mod16 -ne 0 -or $callee.return_address -ne "[RSP+0x00..0x07]" -or $callee.shadow_home -ne "[RSP+0x08..0x27]" -or $callee.first_stack_argument -ne "[RSP+0x28]" -or [int]$callee.entry_rsp_mod16 -ne 8){$areaBad++}
Check "stack-and-area-arithmetic" ($areaBad -eq 0 -and $areaDoc.functions.Count -eq 6) "32-byte home area, caller/callee offsets, eight-byte slots, 16-byte alignment and all six outgoing sizes"

# Scoped legacy AMD64 register-preservation sets.
$volatile=@("RAX","RCX","RDX","R8","R9","R10","R11","XMM0","XMM1","XMM2","XMM3","XMM4","XMM5")
$nonvolatile=@("RBX","RBP","RDI","RSI","RSP","R12","R13","R14","R15","XMM6","XMM7","XMM8","XMM9","XMM10","XMM11","XMM12","XMM13","XMM14","XMM15")
$regBad=0
$volatileDiff=@(Compare-Object -ReferenceObject $volatile -DifferenceObject @($registerDoc.caller_volatile))
$nonvolatileDiff=@(Compare-Object -ReferenceObject $nonvolatile -DifferenceObject @($registerDoc.callee_nonvolatile))
if($volatileDiff.Count -ne 0){$regBad++}
if($nonvolatileDiff.Count -ne 0){$regBad++}
if($registerDoc.vector_state.preserved_low_128 -ne "XMM6-XMM15" -or $registerDoc.vector_state.volatile_upper -notmatch "YMM0-YMM15.*ZMM0-ZMM15"){$regBad++}
if(@($registerDoc.excluded_features|Where-Object {$_ -match "APX" -and $_ -match "not inferred"}).Count -ne 1 -or @($registerDoc.excluded_features|Where-Object {$_ -match "CPUID/XGETBV"}).Count -ne 1){$regBad++}
Check "register-preservation" ($regBad -eq 0) "Volatile/nonvolatile GPR/XMM sets, YMM/ZMM upper-half volatility, APX and feature-probe exclusions"
Check "negative-runtime-boundary" ($functionDoc.compiler_or_runtime_probes -eq $false -and $registerDoc.excluded_features.Count -ge 3 -and $sourceDoc.limits.Count -ge 3) "No compiler/assembler, DLL/API/COM/callback, CPUID/XGETBV or Engine runtime modifications"

$passed=$failures.Count -eq 0
$verification=[pscustomobject]@{
 schema="sharnou-dg-0.2b2-independent-verification/1"
 source_sha=$functionDoc.source_sha
 verifier="Separate PowerShell implementation; reparses the accepted B.1 prototypes and independently reconstructs parameter placement and outgoing areas."
 method="Rehash accepted B.1 headers and Microsoft Learn HTML snapshots; verify exact WINAPI/REFIID source spans; independently split and parse prototypes; rebuild SAL/type/width/pointer/const contracts; recalculate register and stack locations; independently calculate outgoing sizes and compare register preservation sets."
 compiler_or_runtime_probe=$false
 passed_checks=@($checks|Where-Object {$_.passed}).Count
 failed_checks=@($checks|Where-Object {!$_.passed}).Count
 checks=@($checks)
 unresolved=@($failures)
 result=$(if($passed){"PASS_DG_0_2B_2_BOUNDED_CALL_FRAME_ABI"}else{"FAIL_DG_0_2B_2"})
 disposition=$(if($passed){"ACCEPT_CANDIDATE_PENDING_EXTERNAL_ZIP_INSPECTION"}else{"REVISE_OR_DEFER"})
}
$verifyPath=Join-Path $root "DG-0.2B.2-IndependentVerification.json"
[IO.File]::WriteAllText($verifyPath,($verification|ConvertTo-Json -Depth 45),[Text.UTF8Encoding]::new($false))
if($passed){
 $unresolved=@(
 "# DG-0.2B.2 unresolved items","",
 "**Independent verifier:** PASS for the bounded Windows x64 call-frame scope.","",
 "No unresolved prototype, parameter placement, caller/callee offset, minimum outgoing call area, 32-byte shadow-space, stack-alignment, HRESULT return-register or scoped legacy register-preservation fact remains.","",
 "**Disposition:** ACCEPT CANDIDATE only. External artifact ZIP inspection and SHA-256 reconciliation remain mandatory before milestone acceptance.","",
 "Excluded: compiler-produced assembly/probes, DLL loading, D3DCompiler calls, COM dispatch, callback execution, Engine runtime/import/EXE modification, processor-feature probes, APX, feature-dependent AVX-512 additions, AMX, Windows 10/11 compatibility, redistribution and loader-safety claims."
 )
}else{
 $unresolved=@("# DG-0.2B.2 unresolved items","","**REVISE / DEFER.** Independent verification found inconsistencies:","",@($failures|ForEach-Object {"- $_"}),"","No B.3 or later milestone is authorized.")
}
[IO.File]::WriteAllLines((Join-Path $root "DG-0.2B.2-Unresolved.md"),[string[]]$unresolved,[Text.UTF8Encoding]::new($false))
$log=Join-Path $root "DG-0.2B.2-Run.log"
Add-Content -LiteralPath $log ("[{0}] Independent verifier {1}; passed={2}; failed={3}." -f [DateTime]::UtcNow.ToString("o"),$verification.result,$verification.passed_checks,$verification.failed_checks)
$manifest=[Collections.Generic.List[string]]::new()
$manifest.Add("DG-0.2B.2 SHA-256 manifest; excludes itself to avoid self-referential digest.")
foreach($file in (Get-ChildItem -LiteralPath $root -File -Recurse|Sort-Object FullName)){
 if($file.Name -eq "DG-0.2B.2-Hashes.txt"){continue}
 $relative=$file.FullName.Substring($root.Length).TrimStart([char]'\',[char]'/').Replace('\','/')
 $manifest.Add(("{0}  {1}  ({2} bytes)" -f (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant(),$relative,$file.Length))
}
[IO.File]::WriteAllLines((Join-Path $root "DG-0.2B.2-Hashes.txt"),[string[]]$manifest,[Text.UTF8Encoding]::new($false))
if(!$passed){exit 1}
Write-Host "DG-0.2B.2 independent verifier PASS; external ZIP inspection remains mandatory."
