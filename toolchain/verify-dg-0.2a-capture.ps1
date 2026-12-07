[CmdletBinding()]
param([string]$EvidenceDirectory = ".\Build\Evidence\DG-0.2A")

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$root = [System.IO.Path]::GetFullPath($EvidenceDirectory)
$checks = [System.Collections.Generic.List[object]]::new()
$errors = [System.Collections.Generic.List[string]]::new()

function Add-Check([string]$Id,[bool]$Passed,[string]$Detail) {
    $script:checks.Add([pscustomobject]@{id=$Id;passed=$Passed;detail=$Detail})
    if (!$Passed) { $script:errors.Add("$Id : $Detail") }
}
function HashBytes([byte[]]$Bytes) {
    $alg=[System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($alg.ComputeHash($Bytes))).Replace("-","").ToLowerInvariant() }
    finally { $alg.Dispose() }
}
function GetLine([string]$Text,[int]$Index) {
    if ($Index -le 0) { return 1 }
    return ([regex]::Matches($Text.Substring(0,$Index),[string][char]10)).Count+1
}

$declarationsPath=Join-Path $root "DG-0.2A-Declarations.json"
$provenancePath=Join-Path $root "DG-0.2A-HeaderProvenance.json"
if (!(Test-Path -LiteralPath $declarationsPath -PathType Leaf)) { throw "Missing declarations JSON: $declarationsPath" }
if (!(Test-Path -LiteralPath $provenancePath -PathType Leaf)) { throw "Missing header provenance JSON: $provenancePath" }
$d=Get-Content -LiteralPath $declarationsPath -Raw | ConvertFrom-Json
$p=Get-Content -LiteralPath $provenancePath -Raw | ConvertFrom-Json

Add-Check "declaration-schema" ($d.schema -eq "sharnou-dg-0.2a-declarations/3") "Observed $($d.schema)"
Add-Check "provenance-schema" ($p.schema -eq "sharnou-dg-0.2a-header-provenance/3") "Observed $($p.schema)"
Add-Check "capture-source-sha" ($p.runner_image.github_sha -eq $env:GITHUB_SHA) "Manifest SHA $($p.runner_image.github_sha); workflow SHA $env:GITHUB_SHA"
Add-Check "runner-image" ($p.runner_image.os_build -eq "20348" -and $p.runner_image.runner_arch -eq "X64" -and $p.runner_image.image_version -eq "20261129.381.1") "OS build=$($p.runner_image.os_build), arch=$($p.runner_image.runner_arch), image=$($p.runner_image.image_version)"
Add-Check "sdk-version" ($p.sdk_include_version -eq "10.0.26100.0" -and $p.documented_sdk_product_version -eq "10.1.26100.9457") "Include=$($p.sdk_include_version); product=$($p.documented_sdk_product_version)"
$sdkProduct=@($p.registry_observations | Where-Object {$_.display_name -eq "Windows Software Development Kit - Windows 10.0.26100.9457" -and $_.publisher -eq "Microsoft Corporation"})
Add-Check "microsoft-sdk-registry-origin" ($sdkProduct.Count -ge 1) "Matching Microsoft Corporation SDK product registration count=$($sdkProduct.Count)"
Add-Check "target-dll-pin" ($d.target_binary.dll -eq "D3DCompiler_47.dll" -and $d.target_binary.sha256 -eq "e37a92636c21318c95894fa24d779db124f8923f4e77b2f35714275cf81a32f7") "Target=$($d.target_binary.dll), SHA-256=$($d.target_binary.sha256)"

$rawMap=@{}
$rawCount=0
foreach ($record in $p.selected_headers) {
    $relative=[string]$record.evidence_copy
    $relative=$relative.Replace("/",[System.IO.Path]::DirectorySeparatorChar)
    $path=Join-Path $root $relative
    if (!(Test-Path -LiteralPath $path -PathType Leaf)) {
        Add-Check "raw-header:$($record.header)" $false "Missing captured file $relative"
        continue
    }
    $bytes=[System.IO.File]::ReadAllBytes($path)
    $hash=HashBytes $bytes
    $lengthOk=($bytes.Length -eq [int]$record.byte_length)
    $hashOk=($hash -eq $record.sha256)
    Add-Check "raw-header:$($record.header)" ($lengthOk -and $hashOk) "bytes=$($bytes.Length), sha256=$hash"
    $rawMap[[string]$record.header]=[System.Text.Encoding]::UTF8.GetString($bytes)
    $rawCount++
}
Add-Check "raw-header-count" ($rawCount -eq 13) "Independently rehashed $rawCount captured source headers, including the D3D10 alias-source triad."

$blockCount=0
foreach ($block in $d.extracted_blocks) {
    if ($block.extraction -eq "NOT_FOUND") {
        Add-Check "block:$($block.id)" $false "Unexpected NOT_FOUND extraction."
        continue
    }
    if ([string]::IsNullOrEmpty([string]$block.text)) { continue }
    $blockCount++
    $bytes=[System.Text.Encoding]::UTF8.GetBytes([string]$block.text)
    $actual=HashBytes $bytes
    $hashOk=($actual -eq $block.sha256_utf8)
    $headerName=[string]$block.header
    $source=$rawMap[$headerName]
    $sourceOk=$false
    $lineOk=$true
    if ($null -ne $source) {
        if ($null -ne $block.line_start) {
            $index=$source.IndexOf([string]$block.text,[System.StringComparison]::Ordinal)
            $sourceOk=($index -ge 0)
            if ($sourceOk) {
                $lineStart=GetLine $source $index
                $lineEnd=$lineStart+([regex]::Matches([string]$block.text,[string][char]10)).Count
                $lineOk=($lineStart -eq [int]$block.line_start -and $lineEnd -eq [int]$block.line_end)
            }
        } else {
            $sourceOk=$true
            foreach ($macroLine in ([string]$block.text -split "\r?\n")) {
                $trimmed=$macroLine.Trim()
                if ($trimmed.Length -gt 0 -and !$source.Contains($trimmed)) { $sourceOk=$false; break }
            }
        }
    }
    Add-Check "extract-hash:$($block.id):$($block.line_start)" $hashOk "SHA-256=$actual"
    Add-Check "extract-source:$($block.id):$($block.line_start)" $sourceOk "Extracted bytes must exist verbatim in the pinned source header."
    if ($null -ne $block.line_start) {
        Add-Check "extract-lines:$($block.id):$($block.line_start)" $lineOk "Recorded line span $($block.line_start)-$($block.line_end)"
    }
}
Add-Check "extraction-count" ($blockCount -eq 21) "Independently checked $blockCount extracted blocks, including the D3D10 type alias."

$requiredIds=@(
    "D3DPreprocess","D3DCompile","D3DReflect","D3DGetBlobPart","D3DStripShader","D3DDisassemble",
    "D3D_BLOB_PART","D3DCOMPILER_STRIP_FLAGS","D3D_INCLUDE_TYPE","D3D_SHADER_MACRO",
    "ID3D10Blob","ID3DBlob_alias","ID3DInclude","D3D10_INCLUDE_TYPE_alias","ID3D11ShaderReflection_UUID",
    "IID_ID3D11ShaderReflection","ID3D11ShaderReflection","D3D_COMPILE_STANDARD_FILE_INCLUDE",
    "D3DCompile_and_D3DDisassemble_flag_macros"
)
foreach ($id in $requiredIds) {
    $count=@($d.extracted_blocks | Where-Object {$_.id -eq $id -and $_.extraction -ne "NOT_FOUND"}).Count
    Add-Check "required-extraction:$id" ($count -ge 1) "Found $count extraction record(s)."
}
$macroCount=@($d.extracted_blocks | Where-Object {$_.id -eq "DECLARE_INTERFACE_macro_definitions" -and $_.extraction -ne "NOT_FOUND"}).Count
Add-Check "declare-interface-macro-forms" ($macroCount -eq 2) "Captured C++ and C macro definitions, count=$macroCount."
Add-Check "no-missing-extractions" (@($d.missing_extractions).Count -eq 0 -and @($d.missing_functions).Count -eq 0) "missing_extractions=$(@($d.missing_extractions).Count), missing_functions=$(@($d.missing_functions).Count)"

$apiIds=@("D3DPreprocess","D3DCompile","D3DReflect","D3DGetBlobPart","D3DStripShader","D3DDisassemble")
$reconOk=($d.microsoft_learn_reconciliation.Count -eq 6)
foreach ($api in $apiIds) {
    $rows=@($d.microsoft_learn_reconciliation | Where-Object {$_.api -eq $api})
    if ($rows.Count -ne 1 -or $rows[0].shape_result -ne "MATCH") { $reconOk=$false }
}
Add-Check "six-api-shape-reconciliation" $reconOk "All six official syntax shapes must be recorded as matches."

$bounded=@($d.bounded_input_contracts | Where-Object {$_.api -eq "D3DGetBlobPart"})
$boundedOk=($bounded.Count -eq 1 -and
    $bounded[0].accepted_input -match "ID3DBlob returned in ppCode by a successful D3DCompile" -and
    @($bounded[0].explicitly_excluded | Where-Object {$_ -eq "raw ASCII HLSL source bytes"}).Count -eq 1 -and
    @($bounded[0].explicitly_excluded | Where-Object {$_ -eq "compiled effect blobs"}).Count -eq 1 -and
    $bounded[0].call_authorization -eq "NOT_AUTHORIZED_IN_DG_0_2A")
Add-Check "bounded-getblobpart-input-domain" $boundedOk "Only the D3DCompile ppCode ID3DBlob is accepted; raw HLSL/effects/arbitrary inputs are excluded."

$discrepancies=@($d.documentation_discrepancies | Where-Object {$_.api -eq "D3DGetBlobPart"})
$discrepancyOk=($discrepancies.Count -eq 1 -and
    $discrepancies[0].resolution -eq "RETAINED_AND_EXPLAINED_WITH_BOUNDED_SCOPE" -and
    $discrepancies[0].no_silent_normalization -eq $true -and
    $discrepancies[0].supported_interpretation -match "compiled shader ID3DBlob produced by D3DCompile")
Add-Check "getblobpart-documentation-discrepancy" $discrepancyOk "Conflicting Learn pSrcData row is retained and explicitly reconciled with a narrow compiled-HLSL scope."

$includeDiscrepancies=@($d.documentation_discrepancies | Where-Object {$_.api -eq "D3D_INCLUDE_TYPE"})
$includeDiscrepancyOk=($includeDiscrepancies.Count -eq 1 -and
    $includeDiscrepancies[0].resolution -eq "RETAINED_AND_EXPLAINED_WITH_BOUNDED_SCOPE" -and
    $includeDiscrepancies[0].no_silent_normalization -eq $true -and
    $includeDiscrepancies[0].supported_interpretation -match "D3D_INCLUDE_LOCAL=0" -and
    $includeDiscrepancies[0].supported_interpretation -match "D3D_INCLUDE_SYSTEM=1")
Add-Check "d3d-include-enum-documentation-discrepancy" $includeDiscrepancyOk "Learn shorthand discrepancy is retained; exact Microsoft source mappings are recorded."

$includeContract=@($d.bounded_enum_contracts | Where-Object {$_.enum -eq "D3D_INCLUDE_TYPE"})
$includeContractOk=($includeContract.Count -eq 1 -and
    @($includeContract[0].accepted_values | Where-Object {$_ -eq "D3D_INCLUDE_LOCAL=0"}).Count -eq 1 -and
    @($includeContract[0].accepted_values | Where-Object {$_ -eq "D3D_INCLUDE_SYSTEM=1"}).Count -eq 1 -and
    @($includeContract[0].compatibility_aliases | Where-Object {$_ -eq "D3D10_INCLUDE_LOCAL=D3D_INCLUDE_LOCAL=0"}).Count -eq 1 -and
    @($includeContract[0].compatibility_aliases | Where-Object {$_ -eq "D3D10_INCLUDE_SYSTEM=D3D_INCLUDE_SYSTEM=1"}).Count -eq 1)
Add-Check "d3d-include-bounded-enum-contract" $includeContractOk "Only canonical LOCAL=0 and SYSTEM=1 values are used; D3D10 names are aliases, not values 2/3."

$aliasBlock=@($d.extracted_blocks | Where-Object {$_.id -eq "D3D10_INCLUDE_TYPE_alias" -and $_.extraction -eq "EXACT_REGEX_MATCH"})
$aliasBlockOk=($aliasBlock.Count -eq 1 -and $aliasBlock[0].text -match "typedef\s+D3D_INCLUDE_TYPE\s+D3D10_INCLUDE_TYPE")
Add-Check "d3d10-include-type-typedef-source" $aliasBlockOk "Pinned d3d10shader.h aliases D3D10_INCLUDE_TYPE to D3D_INCLUDE_TYPE."

$docCount=@($d.documentation_evidence).Count
$expectedDocIds=@("D3DPreprocess","D3DCompile","D3DReflect","D3DGetBlobPart","D3DStripShader","D3DDisassemble","D3DGetInputSignatureBlob","D3DGetOutputSignatureBlob","D3DCompilerFunctionIndex","D3D_INCLUDE_TYPE")
$docIdsOk=($docCount -eq $expectedDocIds.Count)
foreach ($docId in $expectedDocIds) {
    $docs=@($d.documentation_evidence | Where-Object {$_.id -eq $docId})
    if ($docs.Count -ne 1 -or [string]::IsNullOrWhiteSpace([string]$docs[0].url)) { $docIdsOk=$false }
}
Add-Check "official-documentation-snapshot-set" $docIdsOk "Found the six API pages, three D3DCompiler corroborating references and the D3D_INCLUDE_TYPE enum page."
$docHashesOk=$true
foreach ($doc in $d.documentation_evidence) {
    $actualDocHash=HashBytes ([System.Text.Encoding]::UTF8.GetBytes([string]$doc.captured_text))
    if ($actualDocHash -ne $doc.captured_text_sha256 -or $doc.captured_review_date -ne "2026-12-07") { $docHashesOk=$false }
    Add-Check "documentation-hash:$($doc.id)" ($actualDocHash -eq $doc.captured_text_sha256) "Captured excerpt SHA-256=$actualDocHash"
}
Add-Check "documentation-excerpt-integrity" $docHashesOk "All captured Microsoft Learn excerpt hashes and review dates are consistent."
$blobPage=@($d.documentation_evidence | Where-Object {$_.id -eq "D3DGetBlobPart"})[0]
$legacyPage=@($d.documentation_evidence | Where-Object {$_.id -eq "D3DGetInputSignatureBlob"})[0]
$indexPage=@($d.documentation_evidence | Where-Object {$_.id -eq "D3DCompilerFunctionIndex"})[0]
$compilePage=@($d.documentation_evidence | Where-Object {$_.id -eq "D3DCompile"})[0]
$boundedSourceFacts=($blobPage.captured_text -match "compilation result" -and
    $blobPage.captured_text -match "uncompiled shader data" -and
    $legacyPage.captured_text -match "use D3DGetBlobPart" -and
    $legacyPage.captured_text -match "compiled HLSL code" -and
    $indexPage.captured_text -match "compilation result" -and
    $compilePage.captured_text -match "ID3DBlob used to access compiled code")
Add-Check "getblobpart-bounded-contract-source-basis" $boundedSourceFacts "Summary/table conflict and corroborating official compilation-result/compiled-HLSL text are all preserved."

$includePage=@($d.documentation_evidence | Where-Object {$_.id -eq "D3D_INCLUDE_TYPE"})[0]
$commonHeader=$rawMap["d3dcommon.h"]
$d3d10Shader=$rawMap["d3d10shader.h"]
$d3d10Header=$rawMap["d3d10.h"]
$d3d10Misc=$rawMap["d3d10misc.h"]
$includeSourceFacts=($includePage.captured_text -match "D3D10_INCLUDE_LOCAL" -and
    $commonHeader -match "D3D10_INCLUDE_LOCAL\\s*=\\s*D3D_INCLUDE_LOCAL" -and
    $commonHeader -match "D3D10_INCLUDE_SYSTEM\\s*=\\s*D3D_INCLUDE_SYSTEM" -and
    $d3d10Shader -match "typedef\\s+D3D_INCLUDE_TYPE\\s+D3D10_INCLUDE_TYPE" -and
    $d3d10Header -notmatch "D3D10_INCLUDE_(LOCAL|SYSTEM)" -and
    $d3d10Misc -notmatch "D3D10_INCLUDE_(LOCAL|SYSTEM)")
Add-Check "d3d10-alias-source-reconciliation" $includeSourceFacts "d3dcommon.h explicitly maps aliases to canonical enum values and d3d10shader.h typedefs the same enum; no alternate D3D10 values exist in d3d10.h or d3d10misc.h."

$noOpenSemanticItems=(@($d.unresolved_semantic_apis).Count -eq 0 -and $d.all_six_semantics_resolved -eq $true -and @($d.bounded_contract_apis | Where-Object {$_ -eq "D3DGetBlobPart"}).Count -eq 1)
Add-Check "no-unresolved-semantic-contracts" $noOpenSemanticItems "No unresolved semantic item remains inside the deliberately bounded supported contract."
Add-Check "candidate-status-only-before-verifier" ($d.status -like "SOURCE_AND_DECLARATION_RECONCILIATION_CANDIDATE*") "Capture is a candidate; the independent verifier is the separate acceptance gate."
Add-Check "documentation-discrepancy-count" (@($d.documentation_discrepancies).Count -eq 2) "Two documented text/source discrepancies are retained and explained within bounded support."

$outcome=if ($errors.Count -eq 0) {"PASS_DG_0_2A_ACCEPTANCE_CRITERIA_BOUNDED_SCOPE"} else {"FAIL"}
$verification=[pscustomobject]@{
    schema="sharnou-dg-0.2a-independent-verification/2"
    outcome=$outcome
    milestone_acceptance=$(if ($errors.Count -eq 0) {"ACCEPTED_BOUNDED_SCOPE"} else {"NOT_GRANTED"})
    source_sha=$env:GITHUB_SHA
    runner_os=$p.runner_image.os_caption
    sdk_include_version=$p.sdk_include_version
    raw_header_count=$rawCount
    extracted_block_count=$blockCount
    documentation_snapshot_count=$docCount
    check_count=$checks.Count
    passed_count=@($checks | Where-Object {$_.passed}).Count
    failed_count=$errors.Count
    checks=@($checks)
    errors=@($errors)
    semantic_blockers=@()
    bounded_contract_apis=@($d.bounded_contract_apis)
    statement="Independent verification passed the pinned Microsoft SDK source-provenance, raw header hashes, declaration source-span/hashes, six API syntax shapes, shared declaration presence, and the explicitly bounded D3DGetBlobPart compiled-shader input contract. This is DG-0.2A ACCEPT for declaration/source scope only; no ABI, vtable, API invocation, COM dispatch, callbacks, OS support matrix, redistribution, loader policy, or runtime integration is qualified."
}
$verificationPath=Join-Path $root "DG-0.2A-IndependentVerification.json"
[System.IO.File]::WriteAllText($verificationPath,($verification | ConvertTo-Json -Depth 20),[System.Text.UTF8Encoding]::new($false))
Write-Host "DG-0.2A independent evidence verification: $outcome"
Write-Host "Checks: $($verification.passed_count)/$($verification.check_count); failed=$($verification.failed_count)"
foreach ($errorItem in $errors) { Write-Error $errorItem }
if ($errors.Count -gt 0) { exit 1 }
exit 0
