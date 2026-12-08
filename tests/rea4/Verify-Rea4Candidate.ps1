param(
 [Parameter(Mandatory=$true)][string]$EvidenceRoot,
 [Parameter(Mandatory=$true)][string]$RepositorySnapshotRoot,
 [Parameter(Mandatory=$true)][string]$ReviewOutput
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$failures=[Collections.Generic.List[string]]::new()
$checks=[ordered]@{}
function Fail([string]$Text) { $script:failures.Add($Text) }
function Read-Json([string]$Path) {
 if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
 return (Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json)
}
function Hash-Path([string]$Path) { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
function Safe-Path([string]$Root,[string]$Relative) {
 if ([IO.Path]::IsPathRooted($Relative) -or $Relative.Contains('..')) { throw "Unsafe package path: $Relative" }
 return [IO.Path]::GetFullPath((Join-Path $Root ($Relative.Replace('/',[IO.Path]::DirectorySeparatorChar))))
}
$EvidenceRoot=[IO.Path]::GetFullPath($EvidenceRoot)
$RepositorySnapshotRoot=[IO.Path]::GetFullPath($RepositorySnapshotRoot)
$ReviewOutput=[IO.Path]::GetFullPath($ReviewOutput)
New-Item -ItemType Directory -Path (Split-Path -Parent $ReviewOutput) -Force | Out-Null
try {
 $manifestPath=Join-Path $EvidenceRoot 'evidence-manifest.tsv'
 $manifest=@{}
 if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { Fail 'Evidence manifest missing.' }
 else {
  foreach ($line in (Get-Content -LiteralPath $manifestPath -Encoding UTF8)) {
   if ([string]::IsNullOrWhiteSpace($line)) { continue }
   $p=$line.Split([char]9,3)
   if ($p.Count -ne 3 -or $p[0] -notmatch '^[0-9a-f]{64}$' -or $p[1] -notmatch '^\d+$') { Fail "Malformed manifest row: $line"; continue }
   if ($manifest.ContainsKey($p[2])) { Fail "Duplicate manifest path: $($p[2])" }
   $manifest[$p[2]]=[ordered]@{sha256=$p[0];size=[long]$p[1]}
  }
 }
 $manifestOk=$true
 foreach ($kv in $manifest.GetEnumerator()) {
  $path=Safe-Path $RepositorySnapshotRoot $kv.Key
  if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { Fail "Manifest entry missing: $($kv.Key)"; $manifestOk=$false; continue }
  $item=Get-Item -LiteralPath $path
  if ($item.Length -ne $kv.Value.size -or (Hash-Path $path) -ne $kv.Value.sha256) { Fail "Manifest hash/size mismatch: $($kv.Key)"; $manifestOk=$false }
  if ($kv.Key -match '(^|/)D3DCompiler_47\.dll$') { Fail 'Original target DLL bytes must not be included.'; $manifestOk=$false }
 }
 $checks.manifest_files_match=$manifestOk
 $actual=@()
 foreach ($rootName in @('tests/rea4','Build/Evidence/DG-0.2C.1/REA.4')) {
  $rootPath=Join-Path $RepositorySnapshotRoot $rootName
  if (Test-Path -LiteralPath $rootPath) {
   foreach ($f in (Get-ChildItem -LiteralPath $rootPath -Force -File -Recurse)) {
    $rel=$f.FullName.Substring($RepositorySnapshotRoot.Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\','/')
    if ($rel -ne 'Build/Evidence/DG-0.2C.1/REA.4/evidence-manifest.tsv') { $actual += $rel }
   }
  }
 }
 $checks.inventory_closed=(($manifest.Keys | Sort-Object) -join [string][char]10) -ceq ((@($actual | Sort-Object)) -join [string][char]10)
 if (-not $checks.inventory_closed) { Fail 'Evidence manifest inventory is not closed.' }

 $gate=Read-Json (Join-Path $EvidenceRoot 'GateJob/specimen-gate.json')
 $pg=Read-Json (Join-Path $EvidenceRoot 'runner-gate/specimen-gate.json')
 $cg=Read-Json (Join-Path $EvidenceRoot 'child/specimen-gate.json')
 $parent=Read-Json (Join-Path $EvidenceRoot 'parent-supervision.json')
 $runtime=Read-Json (Join-Path $EvidenceRoot 'child/runtime-environment.json')
 $summary=Read-Json (Join-Path $EvidenceRoot 'child/runtime-summary.json')
 $done=Read-Json (Join-Path $EvidenceRoot 'child/child-completion.json')
 $corpus=Read-Json (Join-Path $RepositorySnapshotRoot 'tests/rea4/corpus.json')
 $abi=Read-Json (Join-Path $RepositorySnapshotRoot 'tests/rea4/abi-crosscheck.json')

 $gates=@($gate,$pg,$cg)
 $checks.all_three_specimen_gates_passed=($gates.Count -eq 3 -and @($gates | Where-Object {
  $_.status -ne 'PASS_EXACT_SPECIMEN_IDENTITY' -or $_.sha256 -ne 'e37a92636c21318c95894fa24d779db124f8923f4e77b2f35714275cf81a32f7' -or
  $_.file_size_bytes -ne 4575232 -or $_.pe.machine -ne '0x8664' -or $_.pe.optional_header_magic -ne '0x020B'
 }).Count -eq 0)
 if (-not $checks.all_three_specimen_gates_passed) { Fail 'One or more exact specimen identity gates failed or are missing.' }
 $checks.parent_child_passed=($null -ne $parent -and $parent.status -eq 'PASS_CHILD_EXITED_ZERO' -and -not $parent.child_timed_out -and $parent.child_exit_code -eq 0 -and $parent.captured_case_log_lines -eq 8)
 $runnerLogPath=Join-Path $EvidenceRoot 'runner.log'
 $runnerLogText=if (Test-Path -LiteralPath $runnerLogPath -PathType Leaf) { Get-Content -LiteralPath $runnerLogPath -Raw -Encoding UTF8 } else { '' }
 $runnerLogIds=@([regex]::Matches($runnerLogText,'REA4_CASE id=([a-z0-9-]+)') | ForEach-Object { $_.Groups[1].Value })
 $parentLogIds=if ($null -ne $parent) { @([regex]::Matches([string]$parent.child_stdout,'REA4_CASE id=([a-z0-9-]+)') | ForEach-Object { $_.Groups[1].Value }) } else { @() }
 $checks.runner_log_complete=($runnerLogIds.Count -eq 8 -and $parentLogIds.Count -eq 8 -and (($runnerLogIds | Sort-Object) -join '|') -ceq (($parentLogIds | Sort-Object) -join '|'))
 if (-not $checks.runner_log_complete) { Fail 'Runner log does not contain the exact eight per-case lines mirrored by parent supervision.' }
 $checks.child_completion_passed=($null -ne $done -and $done.status -eq 'PASS_CHILD_COMPLETED' -and $done.target_library_freed -eq $true)
 $checks.loaded_module_binding_passed=($null -ne $runtime -and $runtime.specimen.sha256 -eq 'e37a92636c21318c95894fa24d779db124f8923f4e77b2f35714275cf81a32f7' -and
  [string]::Equals($runtime.loaded_module_path,'C:\Windows\System32\D3DCompiler_47.dll',[StringComparison]::OrdinalIgnoreCase) -and
  $runtime.d3dcompile_export_pointer_nonnull -eq $true -and $null -eq $runtime.module_snapshot_before.enumeration_error -and $null -eq $runtime.module_snapshot_after.enumeration_error)
 if (-not $checks.loaded_module_binding_passed) { Fail 'Loaded module path or module snapshot evidence is incomplete.' }
 $checks.corpus_and_abi_bound_to_rea3=($null -ne $corpus -and $null -ne $abi -and
  $corpus.specimen.sha256 -eq 'e37a92636c21318c95894fa24d779db124f8923f4e77b2f35714275cf81a32f7' -and
  $corpus.source_commit -eq '20fe676ea7f733a6e7013eab5f5277fb29c2627e' -and
  $abi.accepted_predecessor.source_commit -eq '20fe676ea7f733a6e7013eab5f5277fb29c2627e' -and
  $abi.accepted_predecessor.candidate_bundle_sha256 -eq 'c10e77cf245773642c46ed042f07ad0d564d521eea91efbb8492cea1c3cd2d7d')
 if (-not $checks.corpus_and_abi_bound_to_rea3) { Fail 'Frozen corpus/ABI cross-check does not pin accepted REA.3.' }
 if ($null -ne $corpus) {
  foreach ($i in $corpus.inputs) {
   $path=Join-Path $RepositorySnapshotRoot "tests/rea4/$($i.path)"
   if (-not (Test-Path -LiteralPath $path) -or (Get-Item -LiteralPath $path).Length -ne $i.size_bytes -or (Hash-Path $path) -ne $i.sha256) { Fail "Frozen shader input mismatch: $($i.path)" }
  }
 }
 if ($null -eq $summary) {
  $pending=[ordered]@{schema='sharnou-dg-0.2c1-rea4-independent-review/1';review_disposition='DEFER_RUNTIME_EVIDENCE_INCOMPLETE_OR_NOT_EXECUTED';checks=$checks;failures=@($failures);milestone_acceptance=$false;reviewed_at_utc=[DateTime]::UtcNow.ToString('o')}
  $pending | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $ReviewOutput -Encoding UTF8
  Write-Host 'REA.4 review: DEFER_RUNTIME_EVIDENCE_INCOMPLETE_OR_NOT_EXECUTED'
  exit 0
 }
 $checks.runtime_summary_pass=($null -ne $summary -and $summary.status -eq 'PASS_RUNTIME_CORPUS' -and $summary.case_count -eq 8 -and $summary.d3dcompile_invocations -eq 8 -and $summary.dll_loads -eq 1)
 $checks.safety_boundary_clear=($null -ne $summary -and $summary.com_activation -eq $false -and $summary.registry_changes -eq $false -and
  $summary.dll_registration -eq $false -and $summary.engine_source_or_binary_modified -eq $false -and
  $summary.sharnou_rbx_abi_modified -eq $false -and $summary.arbitrary_dll_search -eq $false -and
  $summary.compiler_or_engine_build -eq $false -and $summary.callback_or_include_handler -eq $false -and $summary.unauthorized_exports -eq $false)
 if (-not $checks.runtime_summary_pass) { Fail 'Complete eight-case runtime summary is not PASS.' }
 if (-not $checks.safety_boundary_clear) { Fail 'Runtime summary reports an unsafe action or is incomplete.' }

 $caseFailuresBefore=$failures.Count
 $expected=@($corpus.cases); $observed=@($summary.observed_case_ids)
 $checks.case_set_exact=($expected.Count -eq 8 -and (($expected | Sort-Object) -join '|') -ceq (($observed | Sort-Object) -join '|'))
 if (-not $checks.case_set_exact) { Fail 'Observed case IDs do not equal the frozen eight-case list.' }
 foreach ($id in $expected) {
  $case=Read-Json (Join-Path $EvidenceRoot "child/cases/$id.json")
  if ($null -eq $case) { Fail "Case record missing: $id"; continue }
  if ($case.argument_count -ne 11 -or $case.source_size_bytes -le 0 -or $case.source_sha256 -notmatch '^[0-9a-f]{64}$') { Fail "Call/input tuple incomplete: $id" }
  foreach ($name in @('pSrcData','SrcDataSize','pSourceName','pDefines','pInclude','pEntrypoint','pTarget','Flags1','Flags2','ppCode','ppErrorMsgs')) {
   if ($null -eq $case.argument_tuple.PSObject.Properties[$name]) { Fail "Call tuple missing $name for $id" }
  }
  foreach ($out in @('ppCode','ppErrorMsgs')) {
   $b=$case.$out
   if ($b.pointer_present -and (-not $b.release_called -or $b.release_attempt_count -ne 1 -or -not $b.read_ok -or $b.release_error)) { Fail "Blob read/release ledger invalid: $id/$out" }
   if (-not $b.pointer_present -and ($b.release_called -or $b.release_attempt_count -ne 0)) { Fail "Release recorded for null pointer: $id/$out" }
   if ($b.pointer_present) {
    $blobPath=Join-Path (Join-Path $EvidenceRoot 'child') ($b.output_path.Replace('/',[IO.Path]::DirectorySeparatorChar))
    if (-not (Test-Path -LiteralPath $blobPath) -or (Get-Item -LiteralPath $blobPath).Length -ne $b.size_bytes -or (Hash-Path $blobPath) -ne $b.sha256) { Fail "Output blob bytes/hash mismatch: $id/$out" }
   }
  }
  if (-not $case.release_balance_ok -or -not $case.expectation_met) { Fail "Case failed expected HRESULT or balanced-release test: $id" }
  if ($id -eq 'macro-ps-001') {
   if ($case.macro_array.Count -ne 2 -or $case.macro_array[0].Name -ne 'REA4_TINT_MODE' -or $case.macro_array[0].Definition -ne '7' -or
    $null -ne $case.macro_array[1].Name -or $null -ne $case.macro_array[1].Definition -or [string]::IsNullOrWhiteSpace($case.macro_consumption_proof)) { Fail 'Macro probe is missing macro, terminator or consumption proof.' }
  }
  if ($id -eq 'negative-missing-entrypoint-001' -and $case.succeeded) { Fail 'Negative missing-entrypoint probe unexpectedly succeeded.' }
 }
 $checks.cases_outputs_and_release_ledgers_valid=($failures.Count -eq $caseFailuresBefore)
 $checks.repeatability_valid=($null -ne $summary -and $summary.repeatability.Count -eq 2 -and @($summary.repeatability | Where-Object { -not $_.stable -or $_.repetitions -ne 3 }).Count -eq 0)
 if (-not $checks.repeatability_valid) { Fail 'VS/PS triple-repeat output consistency did not pass.' }

 $disposition=if ($null -ne $gate -and $gate.status -eq 'STOP_AND_DEFER' -and $null -eq $summary) {'DEFER'} elseif ($failures.Count -eq 0 -and @($checks.Values | Where-Object { $_ -eq $false }).Count -eq 0) {'PASS_STRUCTURAL_REVIEW_PENDING_FINAL_EVIDENCE_DISPOSITION'} else {'REVISE_OR_DEFER'}
 $result=[ordered]@{schema='sharnou-dg-0.2c1-rea4-independent-review/1';review_disposition=$disposition;checks=$checks;failures=@($failures);milestone_acceptance=$false;scope_note='Separate Windows job checks the downloaded evidence file manifest, frozen inputs, exact case set, output bytes and hashes, reference-release records, ABI cross-check and runtime declaration. A separate evidence disposition is still required.';reviewed_at_utc=[DateTime]::UtcNow.ToString('o')}
} catch {
 $result=[ordered]@{schema='sharnou-dg-0.2c1-rea4-independent-review/1';review_disposition='REVISE_OR_DEFER';checks=$checks;failures=@($failures)+$_.Exception.Message;milestone_acceptance=$false;reviewed_at_utc=[DateTime]::UtcNow.ToString('o')}
}
$result | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $ReviewOutput -Encoding UTF8
Write-Host "REA.4 review: $($result.review_disposition)"
if ($result.review_disposition -eq 'REVISE_OR_DEFER') { exit 1 }
exit 0