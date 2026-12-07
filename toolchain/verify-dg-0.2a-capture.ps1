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

Add-Check "declaration-schema" ($d.schema -eq "sharnou-dg-0.2a-declarations/2") "Observed $($d.schema)"
Add-Check "provenance-schema" ($p.schema -eq "sharnou-dg-0.2a-header-provenance/2") "Observed $($p.schema)"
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
Add-Check "raw-header-count" ($rawCount -eq 10) "Independently rehashed $rawCount captured source headers."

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
Add-Check "extraction-count" ($blockCount -eq 20) "Independently checked $blockCount extracted blocks."

$requiredIds=@(
    "D3DPreprocess","D3DCompile","D3DReflect","D3DGetBlobPart","D3DStripShader","D3DDisassemble",
    "D3D_BLOB_PART","D3DCOMPILER_STRIP_FLAGS","D3D_INCLUDE_TYPE","D3D_SHADER_MACRO",
    "ID3D10Blob","ID3DBlob_alias","ID3DInclude","ID3D11ShaderReflection_UUID",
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
$disputed=@($d.microsoft_learn_reconciliation | Where-Object {$_.semantic_result -ne "MATCH"} | Select-Object -ExpandProperty api)
$disputeOk=($disputed.Count -eq 1 -and $disputed[0] -eq "D3DGetBlobPart")
Add-Check "documented-semantic-stop-condition" $disputeOk "Expected one explicit unresolved semantic item: D3DGetBlobPart."
Add-Check "no-acceptance-overclaim" ($d.status -like "REVISE*") "Evidence status is $($d.status), not ACCEPT."

$outcome=if ($errors.Count -eq 0) {"PASS_EVIDENCE_INTEGRITY_NOT_MILESTONE_ACCEPTANCE"} else {"FAIL"}
$verification=[pscustomobject]@{
    schema="sharnou-dg-0.2a-independent-verification/1"
    outcome=$outcome
    milestone_acceptance="NOT_GRANTED"
    source_sha=$env:GITHUB_SHA
    runner_os=$p.runner_image.os_caption
    sdk_include_version=$p.sdk_include_version
    raw_header_count=$rawCount
    extracted_block_count=$blockCount
    check_count=$checks.Count
    passed_count=@($checks | Where-Object {$_.passed}).Count
    failed_count=$errors.Count
    checks=@($checks)
    errors=@($errors)
    semantic_blockers=@($disputed)
    statement="This verifier checks captured-source integrity, source-span traceability, extraction completeness, and evidence status. It does not resolve Microsoft documentation semantics, prove ABI, invoke D3DCompiler, or accept DG-0.2A."
}
$verificationPath=Join-Path $root "DG-0.2A-IndependentVerification.json"
[System.IO.File]::WriteAllText($verificationPath,($verification | ConvertTo-Json -Depth 20),[System.Text.UTF8Encoding]::new($false))
Write-Host "DG-0.2A independent evidence verification: $outcome"
Write-Host "Checks: $($verification.passed_count)/$($verification.check_count); failed=$($verification.failed_count)"
foreach ($errorItem in $errors) { Write-Error $errorItem }
if ($errors.Count -gt 0) { exit 1 }
exit 0
