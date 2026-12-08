[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][string]$CandidateRoot,
 [Parameter(Mandatory=$true)][string]$ReviewOutput
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$failures=[Collections.Generic.List[string]]::new()
$checks=[ordered]@{}
function Add-Check([string]$Name,[bool]$Pass,[string]$Why) {
 $script:checks[$Name]=$Pass
 if(-not $Pass){$script:failures.Add($Why)}
}
function Hash-File([string]$Path){(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
function Read-Json([string]$Path){Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json}
function Safe-Path([string]$Root,[string]$Relative){
 if([IO.Path]::IsPathRooted($Relative) -or $Relative.Split('/') -contains '..'){throw "Unsafe artifact path: $Relative"}
 [IO.Path]::GetFullPath((Join-Path $Root ($Relative.Replace('/',[IO.Path]::DirectorySeparatorChar))))
}
$CandidateRoot=[IO.Path]::GetFullPath($CandidateRoot)
$ReviewOutput=[IO.Path]::GetFullPath($ReviewOutput)
New-Item -ItemType Directory -Path (Split-Path -Parent $ReviewOutput) -Force | Out-Null
try{
 $evidenceRel='Build/Evidence/DG-0.2C.1/REA.5'
 $evidence=Join-Path $CandidateRoot $evidenceRel
 $manifestPath=Join-Path $evidence 'evidence-manifest.tsv'
 $manifest=@{}
 if(-not(Test-Path -LiteralPath $manifestPath -PathType Leaf)){throw 'Candidate evidence manifest is missing.'}
 foreach($line in Get-Content -LiteralPath $manifestPath -Encoding UTF8){
  if([string]::IsNullOrWhiteSpace($line)){continue}
  $row=$line.Split([char]9,3)
  if($row.Count -ne 3 -or $row[0] -notmatch '^[0-9a-f]{64}$' -or $row[1] -notmatch '^\d+$'){Add-Check 'manifest_rows_well_formed' $false "Malformed manifest row: $line";continue}
  if($manifest.ContainsKey($row[2])){Add-Check 'manifest_paths_unique' $false "Duplicate manifest path: $($row[2])"}
  $manifest[$row[2]]=[ordered]@{sha=$row[0];size=[long]$row[1]}
 }
 $allFilesMatch=$true
 foreach($kv in $manifest.GetEnumerator()){
  $path=Safe-Path $CandidateRoot $kv.Key
  if(-not(Test-Path -LiteralPath $path -PathType Leaf)){$allFilesMatch=$false;continue}
  $item=Get-Item -LiteralPath $path
  if($item.Length -ne $kv.Value.size -or (Hash-File $path) -ne $kv.Value.sha){$allFilesMatch=$false}
  if($item.Extension -in @('.dll','.exe')){Add-Check 'no_binary_implementation_in_design_stage' $false "Unexpected implementation binary in REA.5 package: $($kv.Key)"}
 }
 Add-Check 'manifest_file_hashes_and_sizes' $allFilesMatch 'One or more manifest file hashes/sizes did not match.'
 Add-Check 'manifest_nonempty' ($manifest.Count -ge 5) 'Candidate manifest unexpectedly small.'

 $actual=@()
 foreach($rootRel in @('docs/Design/REA5-Sharnou-Shader-Compiler-Replacement.md','tests/rea5',$evidenceRel)){
  $rootPath=Join-Path $CandidateRoot $rootRel
  if(Test-Path -LiteralPath $rootPath -PathType Leaf){
   $actual+= $rootRel
  }elseif(Test-Path -LiteralPath $rootPath -PathType Container){
   foreach($f in Get-ChildItem -LiteralPath $rootPath -Force -File -Recurse){
    $actual+= $f.FullName.Substring($CandidateRoot.Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\','/')
   }
  }
 }
 $actual=@($actual | Where-Object {$_ -ne "$evidenceRel/evidence-manifest.tsv"} | Sort-Object -Unique)
 $listed=@($manifest.Keys | Sort-Object -Unique)
 Add-Check 'inventory_closed' (($actual -join [string][char]10) -ceq ($listed -join [string][char]10)) 'Candidate manifest is not closed against design, tests and evidence files.'

 $validation=Read-Json (Join-Path $evidence 'REA5-design-validation.json')
 $baseline=Read-Json (Join-Path $CandidateRoot 'tests/rea5/REA5-Evidence-Baseline.json')
 $checks.baseline_and_validation_present=$true
 Add-Check 'candidate_validation_pass' ($validation.status -eq 'PASS_DESIGN_CANDIDATE_VALIDATION' -and $validation.failure_count -eq 0 -and $validation.milestone_acceptance -eq $false) 'Candidate validation record is not a clean static pass.'
 Add-Check 'candidate_is_design_only' ($validation.implementation_started -eq $false -and $validation.dll_built -eq $false -and $validation.engine_source_or_binary_modified -eq $false) 'Candidate package claims an implementation or Engine modification.'
 Add-Check 'baseline_rea4_artifact_binding' ($baseline.predecessor.runtime_artifact_id -eq 16123193446 -and $baseline.predecessor.runtime_artifact_sha256 -eq '52fdefeb533268d85efde000eca3d64e8deeecd76466b41c0984e1a03be875f5' -and $baseline.status -eq 'DESIGN_CANDIDATE_NOT_QUALIFIED') 'Candidate is not bound to the accepted REA.4 package or is incorrectly pre-accepted.'
 Add-Check 'no_unapproved_top_level_files' (@($manifest.Keys | Where-Object {$_ -notmatch '^(docs/Design/REA5-Sharnou-Shader-Compiler-Replacement\.md|tests/rea5/|Build/Evidence/DG-0\.2C\.1/REA\.5/)'}).Count -eq 0) 'Package includes files outside the REA.5 design scope.'

 $failed=@($checks.Values | Where-Object {$_ -eq $false}).Count
 $result=[ordered]@{
  schema='sharnou-dg-0.2c1-rea5-independent-package-review/1'
  review_disposition=if($failed -eq 0){'PASS_STRUCTURAL_DESIGN_PACKAGE_PENDING_FINAL_EVIDENCE_DISPOSITION'}else{'REVISE_OR_DEFER'}
  checks=$checks
  check_count=$checks.Count
  failure_count=$failed
  failures=@($failures)
  milestone_acceptance=$false
  implementation_qualified=$false
  reviewed_at_utc=[DateTime]::UtcNow.ToString('o')
 }
}catch{
 $result=[ordered]@{
  schema='sharnou-dg-0.2c1-rea5-independent-package-review/1'
  review_disposition='REVISE_OR_DEFER'
  checks=$checks
  failures=@($failures)+$_.Exception.Message
  milestone_acceptance=$false
  implementation_qualified=$false
  reviewed_at_utc=[DateTime]::UtcNow.ToString('o')
 }
}
$result | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $ReviewOutput -Encoding UTF8
Write-Host "REA.5 independent package review: $($result.review_disposition)"
if($result.review_disposition -eq 'REVISE_OR_DEFER'){exit 1}
exit 0