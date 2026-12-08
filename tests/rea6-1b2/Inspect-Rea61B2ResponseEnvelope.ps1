[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$PackageZip,[Parameter(Mandatory=$true)][string]$EngineRoot,[Parameter(Mandatory=$true)][string]$ReviewOutput)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$checks=[Collections.Generic.List[object]]::new()
function Check([string]$Name,[bool]$Passed,[string]$Detail=''){$checks.Add([pscustomobject]@{name=$Name;passed=$Passed;detail=$Detail});if(-not $Passed){throw "Independent E1 review failed: $Name $Detail"}}
function Sha([byte[]]$Bytes){$h=[Security.Cryptography.SHA256]::Create();try{return ([BitConverter]::ToString($h.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant()}finally{$h.Dispose()}}
function GitValue([string]$Repo,[string[]]$Args){$v=& git -C $Repo @Args;if($LASTEXITCODE-ne 0){throw ('git failed: '+($Args -join ' '))};return ([string]$v).Trim()}
function U32Hex([long]$Value){
 if($Value-lt 0 -or $Value-gt 2147483647){throw 'Golden field outside nonnegative int32 range'}
 [uint64]$v=$Value;[byte[]]$b=[byte[]]::new(4)
 for($i=0;$i-lt 4;$i++){$b[$i]=[byte]($v%256);$v=[uint64][math]::Floor($v/256)}
 return ([BitConverter]::ToString($b)).Replace('-','')
}
function HeaderHex($V){if(@($V.fields).Count-ne 9){throw 'Golden header field count mismatch'};$s='';foreach($n in $V.fields){$s+=U32Hex ([long]$n)};return $s}
try{
 $zip=[IO.Compression.ZipFile]::OpenRead([IO.Path]::GetFullPath($PackageZip));$entries=@{}
 try{
  foreach($e in $zip.Entries){$name=$e.FullName.Replace('\','/');if($entries.ContainsKey($name)){throw "Duplicate ZIP member $name"};$st=$e.Open();$ms=[IO.MemoryStream]::new();try{$st.CopyTo($ms);$entries[$name]=$ms.ToArray()}finally{$ms.Dispose();$st.Dispose()}}
 }finally{$zip.Dispose()}
 Check 'Candidate ZIP read/decompressed' ($entries.Count-gt 0)
 Check 'Closed manifest present' ($entries.ContainsKey('evidence-manifest.tsv'))
 $manifest=@{}
 foreach($line in ([Text.Encoding]::UTF8.GetString([byte[]]$entries['evidence-manifest.tsv']) -split '\r?\n'|Where-Object{$_})){
  $parts=$line.Split([char]9,3);if($parts.Count-ne 3 -or $parts[0]-notmatch '^[0-9a-f]{64}$' -or $parts[1]-notmatch '^\d+$'){throw 'Malformed manifest row'}
  if($manifest.ContainsKey($parts[2])){throw "Duplicate manifest path $($parts[2])"};$manifest[$parts[2]]=[pscustomobject]@{sha=$parts[0];size=[int64]$parts[1]}
 }
 $members=@($entries.Keys|Where-Object{$_-ne 'evidence-manifest.tsv'})
 Check 'Manifest closes over all package members' ($members.Count-eq $manifest.Count)
 foreach($n in $members){Check ("Manifest row "+$n) ($manifest.ContainsKey($n));[byte[]]$b=$entries[$n];Check ("Manifest hash/size "+$n) ((Sha $b)-eq $manifest[$n].sha -and $b.Length-eq $manifest[$n].size)}
 foreach($n in @('PrimaryReport.json','REA6.1B.2-Response-Envelope-v1.json','REA6.1B.2-Native-Response-Envelope-v1.md','REA6.1B.2-Lexer-Contract.json','REA6.1B.2-Lexer-Corpus.json','Phase0-Provenance.json','REA6.1B.2-LE-Serializer-Phase0.md','REA6.1B.2-LE-U32-Serializer-Probe.sharnou','engine_shader.hlsl','macro_probe.hlsl','.gitattributes')){Check ("Required package member "+$n) ($entries.ContainsKey($n))}
 $report=[Text.Encoding]::UTF8.GetString([byte[]]$entries['PrimaryReport.json'])|ConvertFrom-Json
 $c=[Text.Encoding]::UTF8.GetString([byte[]]$entries['REA6.1B.2-Response-Envelope-v1.json'])|ConvertFrom-Json
 $lex=[Text.Encoding]::UTF8.GetString([byte[]]$entries['REA6.1B.2-Lexer-Contract.json'])|ConvertFrom-Json
 $corpus=[Text.Encoding]::UTF8.GetString([byte[]]$entries['REA6.1B.2-Lexer-Corpus.json'])|ConvertFrom-Json
 $prov=[Text.Encoding]::UTF8.GetString([byte[]]$entries['Phase0-Provenance.json'])|ConvertFrom-Json
 $head=GitValue $EngineRoot @('rev-parse','HEAD')
 Check 'Exact Engine head matches candidate report' ($head-eq $report.engine_head)
 Check 'Accepted Compiler pin matches v1 contract' ($report.accepted_compiler_pin-eq '2ab1ff8b90d4329e3b784ea023d3b3f8179e4794' -and $c.accepted_compiler_commit-eq $report.accepted_compiler_pin)
 Check 'Primary report does not claim a frozen contract or lexer' ($report.disposition-eq 'PASS_RESPONSE_ENVELOPE_SPECIFICATION_CANDIDATE' -and -not $report.response_contract_frozen -and -not $report.native_lexer_implemented -and -not $report.lexical_vectors_executed)
 Check 'Accepted lexical contract and corpus identity' ($lex.schema-eq $c.accepted_lexer_contract_schema -and $corpus.schema-eq $c.accepted_lexer_corpus_schema)
 Check 'Accepted corpus remains 22 vectors, 10 positive / 12 negative' (@($corpus.cases).Count-eq 22 -and @($corpus.cases|Where-Object{$_.class-eq 'token_success'}).Count-eq 10 -and @($corpus.cases|Where-Object{$_.class-eq 'lexical_rejection'}).Count-eq 12)
 Check 'Header layout is 36 bytes / nine u32 LE fields' ($c.header.size_bytes-eq 36 -and $c.header.fields.Count-eq 9 -and $c.header.field_width_bits-eq 32 -and $c.header.byte_order-eq 'little-endian' -and $c.header.magic_u32-eq 827082835)
 Check 'Nine field offsets are exact' ((@($c.header.fields|ForEach-Object{$_.offset}) -join ',')-eq '0,4,8,12,16,20,24,28,32')
 Check '24-byte token ABI remains unchanged' ($c.token_records.offset_bytes-eq 36 -and $c.token_records.record_size_bytes-eq 24 -and ($c.token_records.fields_in_order -join ',')-eq 'kind,flags,source_byte_offset,source_byte_length,line,column')
 Check 'Source/token/payload limits are exact' ($c.resource_limits.source_bytes_max-eq 1048576 -and $c.resource_limits.token_records_max_including_eof-eq 100000 -and $c.resource_limits.maximum_token_record_payload_bytes-eq 2400000 -and $c.resource_limits.maximum_response_payload_bytes-eq 4194304)
 Check 'Transport codes have null-before-capacity precedence' ($c.transport_returns.success_response-eq 0 -and $c.transport_returns.null_input_or_output_pointer-eq -1 -and $c.transport_returns.output_capacity_below_header-eq -2 -and $c.transport_returns.unexpected_bounded_write_failure-eq -3 -and $c.transport_returns.precedence.Count-eq 3)
 Check 'Two-pass and success-header-commit-last requirements' ($c.processing_protocol.algorithm-eq 'Two pass, with full capacity preflight.' -and $c.processing_protocol.success_pass_2.Contains('header last') -and $c.processing_protocol.write_failure.Contains('return -3'))
 $map=@{SHN_LEX_INVALID_CHARACTER=1;SHN_LEX_INVALID_NUMBER=2;SHN_LEX_UNTERMINATED_COMMENT=3;SHN_LEX_NON_ASCII_SOURCE=4}
 foreach($d in $c.diagnostic_mapping){Check ("Diagnostic mapping "+$d.code) ($map.ContainsKey([string]$d.code) -and $map[[string]$d.code]-eq $d.kind -and @($lex.diagnostics|Where-Object{$_.code-eq $d.code}).Count-eq 1)}
 Check 'All four lexical diagnostics mapped once' (@($c.diagnostic_mapping).Count-eq 4 -and @($lex.diagnostics).Count-eq 4)
 foreach($case in @($corpus.cases|Where-Object{$_.class-eq 'lexical_rejection'})){ $code=[string]$case.expected.diagnostic;Check ("Corpus diagnostic mapping "+$case.id) ($mapping.ContainsKey($code) -and $case.expected.byte_offset-ge 0 -and $case.expected.byte_length-gt 0 -and $case.expected.line-ge 1 -and $case.expected.column-ge 1) }
  foreach($case in @($corpus.cases|Where-Object{$_.class-eq 'token_success'})){
   $hashOk=([string]$case.expected.token_record_sha256) -match '^[0-9a-f]{64}$'
   $countOk=($case.expected.token_count_including_eof -ge 1 -and $case.expected.token_count_including_eof -le 100000)
   Check ("Positive token golden structure "+$case.id) ($countOk -and $case.expected.eof_once -and $hashOk)
  }
 Check 'Four exact 36-byte golden headers' (@($c.golden_header_vectors).Count-eq 4)
 foreach($v in $c.golden_header_vectors){$hex=HeaderHex $v;Check ("Golden byte recomputation "+$v.name) ($v.byte_count-eq 36 -and $v.bytes_hex-eq $hex -and $hex.Length-eq 72)}
 $vm=@{};foreach($v in $c.golden_header_vectors){$vm[$v.name]=$v}
 Check 'Success golden has exactly one EOF' ($vm['success-one-EOF'].fields[2]-eq 0 -and $vm['success-one-EOF'].fields[3]-eq 1 -and ($vm['success-one-EOF'].fields[4..8] -join ',')-eq '0,0,0,0,0')
 Check 'Lexical failure golden has zero tokens and exact diagnostic tuple' ($vm['lexical-invalid-character-at-byte-zero'].fields[2]-eq 1 -and $vm['lexical-invalid-character-at-byte-zero'].fields[3]-eq 0 -and ($vm['lexical-invalid-character-at-byte-zero'].fields[4..8] -join ',')-eq '1,0,1,1,1')
 Check 'Resource goldens have zero token and diagnostic fields' (($vm['resource-source-too-large'].fields[2..8] -join ',')-eq '2,0,0,0,0,0,0' -and ($vm['resource-output-capacity-short-for-records'].fields[2..8] -join ',')-eq '2,0,0,0,0,0,0')
 Check 'Phase 0 evidence references unchanged' ($prov.run_id-eq 47986973844 -and $prov.engine_head-eq 'b73fb0dd9705ab3a2d8505644d4693c2d9e26028' -and $prov.compiler_head-eq '2ab1ff8b90d4329e3b784ea023d3b3f8179e4794' -and $prov.candidate_artifact_sha256-eq '1c2b57cec660f66eeec51cac9f89eb273677aeac50e6f612e06f7ec495681780' -and $prov.independent_review_artifact_sha256-eq '2ceb4f74c3e4397a7d1413868b0a555ba10d4e7182ce9b317c3f198959997a3c')
 Check 'Frozen engine source bytes match expected hash/size' ((Sha ([byte[]]$entries['engine_shader.hlsl']))-eq 'fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1' -and $entries['engine_shader.hlsl'].Length-eq 603)
 Check 'Frozen macro source bytes match expected hash/size' ((Sha ([byte[]]$entries['macro_probe.hlsl']))-eq '4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f' -and $entries['macro_probe.hlsl'].Length-eq 357)
 foreach($p in $report.accepted_blobs){Check ("Accepted source blob "+$p.path) ((GitValue $EngineRoot @('rev-parse',('HEAD:'+$p.path))) -eq $p.blob)}
 $result=[ordered]@{schema='rea61b2-response-envelope-independent-review/1';disposition='PASS_INDEPENDENT_DOWNLOADED_RESPONSE_CONTRACT_REVIEW';checks=$checks.ToArray();check_count=$checks.Count;passed=$checks.Count;failed=0;response_contract_frozen_candidate=$true;native_lexer_implemented=$false;lexical_vectors_executed=$false}
 New-Item -ItemType Directory -Path (Split-Path -Parent $ReviewOutput) -Force|Out-Null
 [IO.File]::WriteAllText($ReviewOutput,($result|ConvertTo-Json -Depth 16),[Text.UTF8Encoding]::new($false))
 Write-Host ("Independent E1 response-envelope review {0}/{0}" -f $checks.Count)
}catch{
 New-Item -ItemType Directory -Path (Split-Path -Parent $ReviewOutput) -Force|Out-Null
 $bad=[ordered]@{schema='rea61b2-response-envelope-independent-review/1';disposition='REVISE_INDEPENDENT_RESPONSE_CONTRACT_REVIEW_FAILED';checks=$checks.ToArray();check_count=$checks.Count;passed=@($checks|Where-Object{$_.passed}).Count;failed=1;error=[string]$_.Exception.Message;response_contract_frozen_candidate=$false;native_lexer_implemented=$false}
 [IO.File]::WriteAllText($ReviewOutput,($bad|ConvertTo-Json -Depth 16),[Text.UTF8Encoding]::new($false))
 throw
}
) }
 Check 'Four exact 36-byte golden headers' (@($c.golden_header_vectors).Count-eq 4)
 foreach($v in $c.golden_header_vectors){$hex=HeaderHex $v;Check ("Golden byte recomputation "+$v.name) ($v.byte_count-eq 36 -and $v.bytes_hex-eq $hex -and $hex.Length-eq 72)}
 $vm=@{};foreach($v in $c.golden_header_vectors){$vm[$v.name]=$v}
 Check 'Success golden has exactly one EOF' ($vm['success-one-EOF'].fields[2]-eq 0 -and $vm['success-one-EOF'].fields[3]-eq 1 -and ($vm['success-one-EOF'].fields[4..8] -join ',')-eq '0,0,0,0,0')
 Check 'Lexical failure golden has zero tokens and exact diagnostic tuple' ($vm['lexical-invalid-character-at-byte-zero'].fields[2]-eq 1 -and $vm['lexical-invalid-character-at-byte-zero'].fields[3]-eq 0 -and ($vm['lexical-invalid-character-at-byte-zero'].fields[4..8] -join ',')-eq '1,0,1,1,1')
 Check 'Resource goldens have zero token and diagnostic fields' (($vm['resource-source-too-large'].fields[2..8] -join ',')-eq '2,0,0,0,0,0,0' -and ($vm['resource-output-capacity-short-for-records'].fields[2..8] -join ',')-eq '2,0,0,0,0,0,0')
 Check 'Phase 0 evidence references unchanged' ($prov.run_id-eq 47986973844 -and $prov.engine_head-eq 'b73fb0dd9705ab3a2d8505644d4693c2d9e26028' -and $prov.compiler_head-eq '2ab1ff8b90d4329e3b784ea023d3b3f8179e4794' -and $prov.candidate_artifact_sha256-eq '1c2b57cec660f66eeec51cac9f89eb273677aeac50e6f612e06f7ec495681780' -and $prov.independent_review_artifact_sha256-eq '2ceb4f74c3e4397a7d1413868b0a555ba10d4e7182ce9b317c3f198959997a3c')
 Check 'Frozen engine source bytes match expected hash/size' ((Sha ([byte[]]$entries['engine_shader.hlsl']))-eq 'fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1' -and $entries['engine_shader.hlsl'].Length-eq 603)
 Check 'Frozen macro source bytes match expected hash/size' ((Sha ([byte[]]$entries['macro_probe.hlsl']))-eq '4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f' -and $entries['macro_probe.hlsl'].Length-eq 357)
 foreach($p in $report.accepted_blobs){Check ("Accepted source blob "+$p.path) ((GitValue $EngineRoot @('rev-parse',('HEAD:'+$p.path))) -eq $p.blob)}
 $result=[ordered]@{schema='rea61b2-response-envelope-independent-review/1';disposition='PASS_INDEPENDENT_DOWNLOADED_RESPONSE_CONTRACT_REVIEW';checks=$checks.ToArray();check_count=$checks.Count;passed=$checks.Count;failed=0;response_contract_frozen_candidate=$true;native_lexer_implemented=$false;lexical_vectors_executed=$false}
 New-Item -ItemType Directory -Path (Split-Path -Parent $ReviewOutput) -Force|Out-Null
 [IO.File]::WriteAllText($ReviewOutput,($result|ConvertTo-Json -Depth 16),[Text.UTF8Encoding]::new($false))
 Write-Host ("Independent E1 response-envelope review {0}/{0}" -f $checks.Count)
}catch{
 New-Item -ItemType Directory -Path (Split-Path -Parent $ReviewOutput) -Force|Out-Null
 $bad=[ordered]@{schema='rea61b2-response-envelope-independent-review/1';disposition='REVISE_INDEPENDENT_RESPONSE_CONTRACT_REVIEW_FAILED';checks=$checks.ToArray();check_count=$checks.Count;passed=@($checks|Where-Object{$_.passed}).Count;failed=1;error=[string]$_.Exception.Message;response_contract_frozen_candidate=$false;native_lexer_implemented=$false}
 [IO.File]::WriteAllText($ReviewOutput,($bad|ConvertTo-Json -Depth 16),[Text.UTF8Encoding]::new($false))
 throw
}
