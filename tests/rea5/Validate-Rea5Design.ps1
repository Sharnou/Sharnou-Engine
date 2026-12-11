[CmdletBinding()]
param(
 [Parameter(Mandatory=$true)][string]$RepositoryRoot,
 [Parameter(Mandatory=$true)][string]$Rea4BaselineRoot,
 [Parameter(Mandatory=$true)][string]$EvidenceRoot,
 [Parameter(Mandatory=$true)][string]$ExpectedHead
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
$failures=[Collections.Generic.List[string]]::new()
$checks=[ordered]@{}
function Add-Check([string]$Name,[bool]$Pass,[string]$Why) {
 $script:checks[$Name]=$Pass
 if (-not $Pass) { $script:failures.Add($Why) }
}
function Hash-File([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
function Read-Json([string]$Path) { Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json }
function Resolve-Under([string]$Root,[string]$Relative) {
 if ([IO.Path]::IsPathRooted($Relative) -or $Relative.Split('/') -contains '..') { throw "Unsafe manifest path: $Relative" }
 [IO.Path]::GetFullPath((Join-Path $Root ($Relative.Replace('/',[IO.Path]::DirectorySeparatorChar))))
}
$RepositoryRoot=[IO.Path]::GetFullPath($RepositoryRoot)
$Rea4BaselineRoot=[IO.Path]::GetFullPath($Rea4BaselineRoot)
$EvidenceRoot=[IO.Path]::GetFullPath($EvidenceRoot)
New-Item -ItemType Directory -Path $EvidenceRoot -Force | Out-Null
try {
 $designPath=Join-Path $RepositoryRoot 'docs/Design/REA5-Sharnou-Shader-Compiler-Replacement.md'
 $baselinePath=Join-Path $RepositoryRoot 'tests/rea5/REA5-Evidence-Baseline.json'
 $design=Get-Content -LiteralPath $designPath -Raw -Encoding UTF8
 $baseline=Read-Json $baselinePath
 $apiPath=Join-Path $RepositoryRoot 'tests/rea5/REA5-API-Contract.json'
 $api=Read-Json $apiPath
 $tracePath=Join-Path $RepositoryRoot 'tests/rea5/REA5-Traceability.json'
 $trace=Read-Json $tracePath
 Add-Check 'traceability_json_present' (Test-Path -LiteralPath $tracePath -PathType Leaf) 'REA.4-to-REA.5 traceability JSON missing.'
 Add-Check 'traceability_all_required_inputs' ($trace.predecessor.issue -eq 15 -and $trace.source_inputs.Count -eq 3 -and $trace.dxbc_golden_fixtures.Count -eq 3 -and $trace.required_rea6_exit_evidence.Count -ge 8 -and $trace.status -eq 'DESIGN_CANDIDATE_NOT_QUALIFIED') 'Traceability record is incomplete or incorrectly pre-qualified.'
 Add-Check 'traceability_pins_expected_golden_outputs' ($trace.dxbc_golden_fixtures[0].sha256 -eq '7a2e3dcf057fc0f01142b63b97500e9500d7e9dc2286400ca69cd21d5de72de0' -and $trace.dxbc_golden_fixtures[1].sha256 -eq '7482265bfb7af6eafb97ea0b0df7fffbc08a23782aad1b17659211dfc191a7a2' -and $trace.dxbc_golden_fixtures[2].sha256 -eq 'e2333ade4948b08b89f13a7594fb5973972ddc6f9b501142b210cee1e969c6fa') 'Traceability does not pin the three accepted REA.4 output hashes.'
 Add-Check 'api_contract_json_present' (Test-Path -LiteralPath $apiPath -PathType Leaf) 'Versioned API contract JSON missing.'
 Add-Check 'api_contract_schema_v2' ($api.schema -eq 'sharnou-dg-0.2c1-rea5-api-contract/2') 'Machine-readable API contract is not the revised four-slot schema version.'
 Add-Check 'api_contract_four_slot_abi' ($api.shared_export_abi.parameters.Count -eq 4 -and $api.shared_export_abi.parameters[0].register -eq 'RCX' -and $api.shared_export_abi.parameters[1].register -eq 'EDX' -and $api.shared_export_abi.parameters[2].register -eq 'R8' -and $api.shared_export_abi.parameters[3].register -eq 'R9D' -and $api.shared_export_abi.stack.stack_passed_arguments -eq 0 -and $api.shared_export_abi.source_language_signature -match 'string request, string response') 'API contract does not fit the evidenced two-string/four-GP-slot Sharnou DLL ABI.'
 Add-Check 'api_request_response_layouts_pinned' ($api.compile_function.request_header_bytes -eq 80 -and $api.compile_function.response_header_bytes -eq 40 -and $api.compile_function.macro_record.bytes -eq 16 -and $api.compile_function.request_header_fields[17].offset -eq 68 -and $api.compile_function.response_header_fields[9].offset -eq 36) 'SHNQ1/SHNR1 fixed layouts or macro table structure are inconsistent.'
 Add-Check 'no_com_blob_or_allocator_crossing' ($api.shared_export_abi.ownership.response_caller_owned -eq $true -and $api.shared_export_abi.ownership.com_object_returned -eq $false -and $api.shared_export_abi.ownership.allocator_crossing_dll_boundary -eq $false -and $api.non_goals -contains 'ID3DBlob/COM result objects') 'API contract reintroduces a cross-DLL object or allocator lifetime.'
 Add-Check 'capabilities_layout_112_bytes' ($api.capabilities_function.response_bytes -eq 112 -and $api.capabilities_function.response_fields[18].offset -eq 72 -and $api.capabilities_function.response_fields[19].offset -eq 80 -and $api.capabilities_function.response_fields[19].name -eq 'BuildId') 'Capabilities structure offsets/size are inconsistent.'
 Add-Check 'api_exports_are_distinct' ($api.library.dll_name -eq 'SharnouShaderCompiler.dll' -and $api.library.exports -contains 'ShnCompileHlslV1' -and $api.library.forbidden_exports -contains 'D3DCompile') 'API contract does not establish distinct Sharnou DLL/export identity.'
 Add-Check 'api_runtime_boundary_preserved' ($api.independence.no_d3dcompiler_import_or_delay_import -eq $true -and $api.independence.no_d3dcompiler_loadlibrary_or_getprocaddress -eq $true -and $api.independence.windows_runtime_dependencies_retained -eq $true -and $api.independence.os_independence_not_required -eq $true) 'API contract weakens the independence or Windows runtime boundary.'
 Add-Check 'design_document_present' (Test-Path -LiteralPath $designPath -PathType Leaf) 'Design document missing.'
 Add-Check 'baseline_json_present' (Test-Path -LiteralPath $baselinePath -PathType Leaf) 'Pinned REA.4 baseline missing.'
 Add-Check 'expected_exact_head' ($ExpectedHead -match '^[0-9a-f]{40}$') 'Workflow source head is not a full Git commit SHA.'
 Add-Check 'baseline_predecessor_exact' ($baseline.predecessor.issue -eq 15 -and $baseline.predecessor.state -eq 'closed' -and $baseline.predecessor.disposition -eq 'ACCEPT_BOUNDED' -and $baseline.predecessor.source_head -eq '3e7c2fc11ee843fad0f6191250d4fcb23b4fa4c4' -and $baseline.predecessor.workflow_run_id -eq 47962046112) 'Baseline does not pin the accepted REA.4 predecessor.'
 Add-Check 'runtime_artifact_digest_pinned' ($baseline.predecessor.runtime_artifact_id -eq 16123193446 -and $baseline.predecessor.runtime_artifact_sha256 -eq '52fdefeb533268d85efde000eca3d64e8deeecd76466b41c0984e1a03be875f5') 'Accepted REA.4 runtime artifact digest mismatch.'
 Add-Check 'specimen_identity_pinned' ($baseline.specimen.sha256 -eq 'e37a92636c21318c95894fa24d779db124f8923f4e77b2f35714275cf81a32f7' -and $baseline.specimen.size_bytes -eq 4575232 -and $baseline.specimen.machine -eq '0x8664' -and $baseline.specimen.pe_magic -eq '0x020B') 'Specimen baseline does not match accepted REA.2 identity.'
 $compilerDllEvidencePath=Join-Path $RepositoryRoot 'tests/rea5/REA5-Compiler-DLL-Capability-Evidence.json'
 $compilerDllEvidence=Read-Json $compilerDllEvidencePath
 $compilerDllArtifactEntry=@($compilerDllEvidence.github_artifact.entries | Where-Object { $_.path -eq 'Sharnou.dll' }) | Select-Object -First 1
 Add-Check 'compiler_dll_capability_evidence_json_present' (Test-Path -LiteralPath $compilerDllEvidencePath -PathType Leaf) 'Independent compiler DLL capability reinspection record is missing.'
 Add-Check 'compiler_dll_evidence_reinspection_consistent' ($compilerDllEvidence.status -eq 'PASS_BOUNDED_SYNTHETIC_DLL_EXPORT_AND_HOST_INVOCATION' -and $compilerDllEvidence.github_artifact.expected_sha256 -eq $compilerDllEvidence.github_artifact.independently_downloaded_sha256 -and $compilerDllEvidence.github_artifact.zip_crc -eq 'PASS' -and $null -ne $compilerDllArtifactEntry -and $compilerDllArtifactEntry.sha256 -eq $baseline.existing_sharnou_compiler_dll_capability.dll.sha256 -and $compilerDllEvidence.dll_pe_inspection.export_count -eq 13 -and $compilerDllEvidence.dll_pe_inspection.import_directory_rva -eq '0x00000000' -and $compilerDllEvidence.dll_pe_inspection.import_directory_size -eq '0x00000000') 'Compiler DLL capability reinspection record is inconsistent with the pinned artifact.'
 Add-Check 'existing_compiler_dll_evidence_pinned' ($baseline.existing_sharnou_compiler_dll_capability.source_head -eq '54d8641a68bf59c6fe583a8a54592aea63b76096' -and $baseline.existing_sharnou_compiler_dll_capability.workflow_run_id -eq 47190008723 -and $baseline.existing_sharnou_compiler_dll_capability.tests.pe_dll_export_profile.passed -eq 26 -and $baseline.existing_sharnou_compiler_dll_capability.tests.power_shell_51_host_invocation.passed -eq 33 -and $baseline.existing_sharnou_compiler_dll_capability.dll.sha256 -eq '0455aaa4d42f8497c84fb52d1bf6b0ce972e14e7ccd66811b35090ad429f4bbf' -and $baseline.existing_sharnou_compiler_dll_capability.dll.export_count -eq 13 -and $baseline.existing_sharnou_compiler_dll_capability.qualified_abi_shape.integer_gp_argument_slots -eq 4 -and $baseline.existing_sharnou_compiler_dll_capability.qualified_abi_shape.fifth_or_stack_parameters_supported -eq $false) 'Historical Sharnou synthetic DLL capability evidence is absent or inaccurately generalized.'
 Add-Check 'compiler_dll_reinspection_pinned' ($baseline.existing_sharnou_compiler_dll_capability.artifact.sha256 -eq '114ca84d0bf5aae799cdddcb64449ec6e61717a1b2a25be244d112ff065eaaf9' -and $baseline.existing_sharnou_compiler_dll_capability.artifact.zip_crc -eq 'PASS' -and $baseline.existing_sharnou_compiler_dll_capability.dll.import_directory_rva -eq '0x00000000' -and $baseline.existing_sharnou_compiler_dll_capability.dll.import_directory_size -eq '0x00000000') 'Historical synthetic DLL package digest/PE import inspection did not match.'
 Add-Check 'target_windows_baseline_pinned' ($baseline.environment.os -eq 'Windows Server 2022 Datacenter' -and $baseline.environment.build -eq '20348' -and $baseline.environment.arch -eq 'AMD64') 'Windows environment baseline incomplete.'
 Add-Check 'engine_source_inputs_pinned' ($baseline.source.engine_shader.size_bytes -eq 603 -and $baseline.source.engine_shader.sha256 -eq 'fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1' -and $baseline.source.macro_probe.size_bytes -eq 357 -and $baseline.source.macro_probe.sha256 -eq '4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f') 'Engine HLSL or macro fixture bytes are not pinned.'
 Add-Check 'four_runtime_outcomes_pinned' ($baseline.compile_observations.Count -eq 4 -and $baseline.compile_observations[0].sha256 -eq '7a2e3dcf057fc0f01142b63b97500e9500d7e9dc2286400ca69cd21d5de72de0' -and $baseline.compile_observations[1].sha256 -eq '7482265bfb7af6eafb97ea0b0df7fffbc08a23782aad1b17659211dfc191a7a2' -and $baseline.compile_observations[2].sha256 -eq 'e2333ade4948b08b89f13a7594fb5973972ddc6f9b501142b210cee1e969c6fa' -and $baseline.compile_observations[3].diagnostics_sha256 -eq 'c3aa071929a578de9b1ee28bb251d336e8c9668bb8aefba5c021c29ab02fc4ac') 'One or more accepted REA.4 output hashes differ.'
 Add-Check 'distinct_dll_identity_and_exports' ($baseline.design_decisions.dll_name -eq 'SharnouShaderCompiler.dll' -and $baseline.design_decisions.exports -contains 'ShnCompileHlslV1' -and $baseline.design_decisions.exports -notcontains 'D3DCompile') 'Replacement identity/export policy is not distinct.'
 Add-Check 'amd64_windows_only_scope' ($baseline.design_decisions.windows_policy -match 'Windows AMD64' -and $baseline.design_decisions.windows_policy -match 'no OS-independence') 'Windows runtime boundary is unclear.'
 Add-Check 'toolchain_exclusions_recorded' ($baseline.design_decisions.build_toolchain -match 'No MSVC' -and $baseline.design_decisions.build_toolchain -match ('C' + 'Make') -and $baseline.design_decisions.build_toolchain -match 'third-party') 'Rejected toolchain substitutions are not excluded.'
 Add-Check 'final_engine_imports_deferred' ($baseline.design_decisions.engine_import_table -match 'DEFERRED') 'Final Engine import-table scope is improperly promoted.'
 Add-Check 'design_risks_explicit' ($baseline.unresolved.dxbc_digest_algorithm -match 'Not established' -and $baseline.unresolved.sm5_token_semantics -match 'Only fixture' -and $baseline.unresolved.sharnou_compiler_shader_implementation -match 'Not established' -and $baseline.unresolved.sharnou_compiler_exact_head_requalification -match 'historical' -and $baseline.unresolved.sharnou_compiler_workspace_strategy -match 'Not qualified' -and $baseline.unresolved.d3d11_shader_acceptance -match 'Not tested') 'One or more hard feasibility risks are not recorded.'
 foreach($required in @('SharnouShaderCompiler.dll','ShnCompileHlslV1','ShnGetShaderCompilerCapabilitiesV1','SHNQ1','SHNR1','DXBC','CreateVertexShader','CreatePixelShader','D3DCompiler_47.dll','DEFERRED','REA.6','OS-independence','SharnouRbxAbi.dll')) {
  Add-Check ("design_mentions_"+($required -replace '[^A-Za-z0-9]','_')) ($design.Contains($required)) "Design document is missing the required term or boundary: $required"
 }

 # Validate the accepted REA.4 artifact extracted by actions/download-artifact.
 $manifestPath=Join-Path $Rea4BaselineRoot 'Build/Evidence/DG-0.2C.1/REA.4/evidence-manifest.tsv'
 $manifestOk=$true; $manifestRows=@()
 if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { $manifestOk=$false; Add-Check 'rea4_manifest_present' $false 'Downloaded REA.4 manifest missing.' }
 else {
  foreach($line in Get-Content -LiteralPath $manifestPath -Encoding UTF8) {
   if ([string]::IsNullOrWhiteSpace($line)) { continue }
   $row=$line.Split([char]9,3)
   if($row.Count -ne 3 -or $row[0] -notmatch '^[0-9a-f]{64}$' -or $row[1] -notmatch '^\d+$') { $manifestOk=$false; continue }
   $manifestRows+=,[pscustomobject]@{sha=$row[0];size=[long]$row[1];path=$row[2]}
   $path=Resolve-Under $Rea4BaselineRoot $row[2]
   if(-not (Test-Path -LiteralPath $path -PathType Leaf)) { $manifestOk=$false; continue }
   $item=Get-Item -LiteralPath $path
   if($item.Length -ne [long]$row[1] -or (Hash-File $path) -ne $row[0]) { $manifestOk=$false }
  }
  Add-Check 'rea4_manifest_all_files_hash_and_size' $manifestOk 'A file from accepted REA.4 artifact does not match its pinned manifest.'
  Add-Check 'rea4_manifest_expected_count' ($manifestRows.Count -eq 33) 'Accepted REA.4 artifact manifest did not contain 33 entries.'
 }
 $runtimeRoot=Join-Path $Rea4BaselineRoot 'Build/Evidence/DG-0.2C.1/REA.4/child'
 $summary=Read-Json (Join-Path $runtimeRoot 'runtime-summary.json')
 $environment=Read-Json (Join-Path $runtimeRoot 'runtime-environment.json')
 $completion=Read-Json (Join-Path $runtimeRoot 'child-completion.json')
 $parent=Read-Json (Join-Path $Rea4BaselineRoot 'Build/Evidence/DG-0.2C.1/REA.4/parent-supervision.json')
 Add-Check 'rea4_runtime_summary_pass' ($summary.status -eq 'PASS_RUNTIME_CORPUS' -and $summary.case_count -eq 8 -and $summary.d3dcompile_invocations -eq 8 -and $summary.source_commit -eq '3e7c2fc11ee843fad0f6191250d4fcb23b4fa4c4') 'Accepted REA.4 runtime summary is incomplete or mismatched.'
 Add-Check 'rea4_environment_exact' ($environment.specimen.sha256 -eq $baseline.specimen.sha256 -and $environment.loaded_module_path -eq $baseline.specimen.path -and $environment.process_architecture_amd64 -eq $true -and $environment.os.build -eq '20348') 'Accepted REA.4 runtime environment does not match pinned specimen/build.'
 Add-Check 'rea4_child_ownership_completion' ($completion.status -eq 'PASS_CHILD_COMPLETED' -and $completion.target_library_freed -eq $true -and $completion.all_returned_blob_references_released -eq $true -and $parent.status -eq 'PASS_CHILD_EXITED_ZERO' -and $parent.captured_case_log_lines -eq 8) 'Accepted REA.4 child/process ownership records are not complete.'
 Add-Check 'no_specimen_dll_in_evidence_package' (@($manifestRows | Where-Object { $_.path -match 'D3DCompiler_47\.dll$' }).Count -eq 0) 'The original DLL bytes were incorrectly included in predecessor evidence.'

 # Parse all three frozen DXBC bytecode fixtures and verify the actual chunk directory.
 $fixtureSpecs=@(
  @{name='baseline-vs-001';file='baseline-vs-001.code.bin';size=1152;sha='7a2e3dcf057fc0f01142b63b97500e9500d7e9dc2286400ca69cd21d5de72de0';chunks=@('RDEF','ISGN','OSGN','SHEX','STAT')},
  @{name='baseline-ps-001';file='baseline-ps-001.code.bin';size=1336;sha='7482265bfb7af6eafb97ea0b0df7fffbc08a23782aad1b17659211dfc191a7a2';chunks=@('RDEF','ISGN','OSGN','SHEX','STAT')},
  @{name='macro-ps-001';file='macro-ps-001.code.bin';size=488;sha='e2333ade4948b08b89f13a7594fb5973972ddc6f9b501142b210cee1e969c6fa';chunks=@('RDEF','ISGN','OSGN','SHEX','STAT')}
 )
 $dxbcOk=$true
 foreach($fx in $fixtureSpecs) {
  $p=Join-Path $runtimeRoot "outputs/$($fx.file)"
  if(-not (Test-Path -LiteralPath $p -PathType Leaf)) { $dxbcOk=$false; continue }
  $bytes=[IO.File]::ReadAllBytes($p)
  if($bytes.Length -ne $fx.size -or (Hash-File $p) -ne $fx.sha -or [Text.Encoding]::ASCII.GetString($bytes,0,4) -ne 'DXBC') { $dxbcOk=$false; continue }
  $version=[BitConverter]::ToUInt32($bytes,20)
  $total=[BitConverter]::ToUInt32($bytes,24)
  $count=[BitConverter]::ToUInt32($bytes,28)
  if($version -ne 1 -or $total -ne $bytes.Length -or $count -ne 5 -or $bytes.Length -lt (32+4*$count)) { $dxbcOk=$false; continue }
  $tags=@()
  for($i=0;$i -lt $count;$i++) {
   $off=[BitConverter]::ToUInt32($bytes,32+4*$i)
   if($off -gt ($bytes.Length-8)) { $dxbcOk=$false; continue }
   $tag=[Text.Encoding]::ASCII.GetString($bytes,[int]$off,4)
   $chunkSize=[BitConverter]::ToUInt32($bytes,[int]$off+4)
   if($chunkSize -gt ($bytes.Length-[int]$off-8)) { $dxbcOk=$false }
   $tags+= $tag
  }
  if(($tags -join ',') -ne ($fx.chunks -join ',')) { $dxbcOk=$false }
 }
 Add-Check 'rea4_dxbc_fixtures_hash_and_container_header' $dxbcOk 'At least one accepted DXBC fixture does not match its header/chunk baseline.'

 # Ensure the candidate branch only contains design/test/workflow changes, not Engine or ABI edits.
 $changed=@(& git -C $RepositoryRoot diff --name-only '3e7c2fc11ee843fad0f6191250d4fcb23b4fa4c4' 'HEAD')
 $allowed=$true
 foreach($path in $changed) {
  if(-not ($path.StartsWith('docs/Design/REA5-') -or $path.StartsWith('tests/rea5/') -or $path -eq '.github/workflows/dg-0-2c1-rea5-design.yml')) { $allowed=$false }
 }
 Add-Check 'no_engine_or_existing_abi_changes' $allowed 'Design branch includes a change outside REA.5 design/test/workflow paths.'

 $falseCount=@($checks.Values | Where-Object { $_ -eq $false }).Count
 $result=[ordered]@{
  schema='sharnou-dg-0.2c1-rea5-design-validation/1'
  status=if($falseCount -eq 0){'PASS_DESIGN_CANDIDATE_VALIDATION'}else{'REVISE_OR_DEFER'}
  source_head=$ExpectedHead
  predecessor_source_head=$baseline.predecessor.source_head
  check_count=$checks.Count;pass_count=($checks.Count-$falseCount);failure_count=$falseCount
  checks=$checks;failures=@($failures)
  milestone_acceptance=$false
  implementation_started=$false
  dll_built=$false
  engine_source_or_binary_modified=$false
  reviewed_scope='Static design candidate plus independently rechecked downloaded REA.4 predecessor evidence and binary DXBC container framing. No compiler implementation or D3D11 shader-creation acceptance is claimed.'
  reviewed_at_utc=[DateTime]::UtcNow.ToString('o')
 }
} catch {
 $result=[ordered]@{
  schema='sharnou-dg-0.2c1-rea5-design-validation/1';status='REVISE_OR_DEFER';source_head=$ExpectedHead
  check_count=$checks.Count
  pass_count=(@($checks.Values | Where-Object { $_ -eq $true }).Count)
  failure_count=(@($checks.Values | Where-Object { $_ -eq $false }).Count + 1)
  checks=$checks;failures=@($failures)+$_.Exception.Message;milestone_acceptance=$false
  implementation_started=$false;dll_built=$false;engine_source_or_binary_modified=$false
  reviewed_at_utc=[DateTime]::UtcNow.ToString('o')
 }
}
$out=Join-Path $EvidenceRoot 'REA5-design-validation.json'
$result | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath $out -Encoding UTF8
Write-Host "REA.5 design validation: $($result.status); checks=$($result.check_count); failures=$($result.failure_count)"
if($result.status -ne 'PASS_DESIGN_CANDIDATE_VALIDATION') { exit 1 }
exit 0