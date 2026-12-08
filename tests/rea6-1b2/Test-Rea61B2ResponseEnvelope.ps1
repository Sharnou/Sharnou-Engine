[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$EngineRoot,[Parameter(Mandatory=$true)][string]$EvidenceRoot)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$EngineRoot=[IO.Path]::GetFullPath($EngineRoot);$EvidenceRoot=[IO.Path]::GetFullPath($EvidenceRoot)
$root=Join-Path $EvidenceRoot 'candidate';New-Item -ItemType Directory -Path $root -Force|Out-Null
$checks=[Collections.Generic.List[object]]::new()
function Check([string]$Name,[bool]$Passed,[string]$Detail=''){$checks.Add([pscustomobject]@{name=$Name;passed=$Passed;detail=$Detail});if(-not $Passed){throw "E1 validation failed: $Name $Detail"}}
function GitValue([string]$Repo,[string[]]$Args){$v=& git -C $Repo @Args;if($LASTEXITCODE-ne 0){throw ('git failed: '+($Args -join ' '))};return ([string]$v).Trim()}
function HashFile([string]$Path){return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
function U32Hex([long]$Value){
 if($Value-lt 0 -or $Value-gt 2147483647){throw "u32 field outside supported nonnegative int32 range: $Value"}
 [uint64]$v=$Value;[byte[]]$b=[byte[]]::new(4)
 for($i=0;$i-lt 4;$i++){$b[$i]=[byte]($v%256);$v=[uint64][math]::Floor($v/256)}
 return ([BitConverter]::ToString($b)).Replace('-','')
}
function HeaderHex($Vector){
 if(@($Vector.fields).Count-ne 9){throw "Golden '$($Vector.name)' must have 9 fields"}
 $s='';foreach($n in $Vector.fields){$s+=U32Hex ([long]$n)};return $s
}
try{
 $head=GitValue $EngineRoot @('rev-parse','HEAD')
 $expected=@{
  'tests/rea6-1b2/REA6.1B.2-Lexer-Contract.json'='f337576204d06726cddb3a6cef5f7a3b48c770b2';
  'tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json'='02a0ee8daa291e560890ebfb3e25865205bb5bec';
  'docs/Implementation/REA6.1B.2-LE-Serializer-Phase0.md'='b89061ae999b59f04021af85a6d1c3e8454d5620';
  'tests/rea6-1b2/REA6.1B.2-LE-U32-Serializer-Probe.sharnou'='36672928a349943dea29587c2361e27430f6ac37';
  'tests/rea4/engine_shader.hlsl'='33bd48b65d01a6c2755c857b1afd29d98df137de';
  'tests/rea4/macro_probe.hlsl'='778cbdb5e91ea18b4f92c50c772e7059941b3508';
  'tests/rea4/.gitattributes'='9cece8e905c0ce40f820a276edeee47879ad29d9'
 }
 foreach($p in $expected.Keys){Check ("Pinned accepted blob "+$p) ((GitValue $EngineRoot @('rev-parse',('HEAD:'+$p))) -eq $expected[$p])}
 $jsonPath=Join-Path $EngineRoot 'tests/rea6-1b2/REA6.1B.2-Response-Envelope-v1.json'
 $docPath=Join-Path $EngineRoot 'docs/Implementation/REA6.1B.2-Native-Response-Envelope-v1.md'
 $lexPath=Join-Path $EngineRoot 'tests/rea6-1b2/REA6.1B.2-Lexer-Contract.json'
 $corpusPath=Join-Path $EngineRoot 'tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json'
 $contract=Get-Content -LiteralPath $jsonPath -Raw|ConvertFrom-Json
 $lex=Get-Content -LiteralPath $lexPath -Raw|ConvertFrom-Json
 $corpus=Get-Content -LiteralPath $corpusPath -Raw|ConvertFrom-Json
 Check 'Accepted lexer contract schema' ($lex.schema-eq 'sharnou-rea6-1b2-byte-lexer-contract/1')
 Check 'Accepted lexer corpus schema' ($corpus.schema-eq 'sharnou-rea6-1b2-byte-lexer-corpus/1')
 Check 'Accepted corpus is exactly 22 vectors' (@($corpus.cases).Count-eq 22)
 Check 'Accepted corpus split is 10 positive and 12 negative' (@($corpus.cases|Where-Object{$_.class-eq 'token_success'}).Count-eq 10 -and @($corpus.cases|Where-Object{$_.class-eq 'lexical_rejection'}).Count-eq 12)
 Check 'Response envelope schema/version' ($contract.schema-eq 'sharnou-rea61b2-native-response-envelope/1' -and $contract.contract_version-eq 1)
 Check 'Response contract binds accepted lexer schemas' ($contract.accepted_lexer_contract_schema-eq $lex.schema -and $contract.accepted_lexer_corpus_schema-eq $corpus.schema)
 Check 'Compiler pin remains exact' ($contract.accepted_compiler_commit-eq '2ab1ff8b90d4329e3b784ea023d3b3f8179e4794')
 Check 'Header is 36 bytes, 9 x u32 LE, SHL1' ($contract.header.size_bytes-eq 36 -and $contract.header.fields.Count-eq 9 -and $contract.header.field_width_bits-eq 32 -and $contract.header.byte_order-eq 'little-endian' -and $contract.header.magic_u32-eq 827082835 -and $contract.header.magic_ascii-eq 'SHL1')
 Check 'Header offsets are consecutive' ((@($contract.header.fields|ForEach-Object{$_.offset}) -join ',')-eq '0,4,8,12,16,20,24,28,32')
 Check 'Token record ABI unchanged' ($contract.token_records.offset_bytes-eq 36 -and $contract.token_records.record_size_bytes-eq 24 -and ($contract.token_records.fields_in_order -join ',')-eq 'kind,flags,source_byte_offset,source_byte_length,line,column')
 Check 'Resource bounds match accepted lexical contract' ($contract.resource_limits.source_bytes_max-eq $lex.input_contract.maximum_source_bytes -and $contract.resource_limits.token_records_max_including_eof-eq $lex.token_record.maximum_records_including_eof -and $contract.resource_limits.token_record_size_bytes-eq $lex.token_record.byte_size -and $contract.resource_limits.maximum_response_payload_bytes-eq $lex.input_contract.maximum_response_payload_bytes -and $contract.resource_limits.maximum_token_record_payload_bytes-eq ($lex.token_record.maximum_records_including_eof*$lex.token_record.byte_size))
 Check 'Transport return values and precedence' ($contract.transport_returns.success_response-eq 0 -and $contract.transport_returns.null_input_or_output_pointer-eq -1 -and $contract.transport_returns.output_capacity_below_header-eq -2 -and $contract.transport_returns.unexpected_bounded_write_failure-eq -3 -and $contract.transport_returns.precedence.Count-eq 3)
 Check 'Two-pass algorithm and commit-last rule' ($contract.processing_protocol.algorithm-eq 'Two pass, with full capacity preflight.' -and $contract.processing_protocol.success_pass_2.Contains('header last') -and $contract.processing_protocol.write_failure.Contains('return -3'))
 $dmap=@{SHN_LEX_INVALID_CHARACTER=1;SHN_LEX_INVALID_NUMBER=2;SHN_LEX_UNTERMINATED_COMMENT=3;SHN_LEX_NON_ASCII_SOURCE=4}
 foreach($d in $contract.diagnostic_mapping){Check ("Accepted diagnostic maps "+$d.code) ($dmap.ContainsKey([string]$d.code) -and $dmap[[string]$d.code]-eq $d.kind -and @($lex.diagnostics|Where-Object{$_.code-eq $d.code}).Count-eq 1)}
 Check 'All four lexical diagnostics are mapped' (@($contract.diagnostic_mapping).Count-eq 4 -and @($lex.diagnostics).Count-eq 4)
 foreach($case in @($corpus.cases|Where-Object{$_.class-eq 'lexical_rejection'})){ $code=[string]$case.expected.diagnostic;Check ("Corpus diagnostic contract binding "+$case.id) ($dmap.ContainsKey($code) -and $case.expected.byte_offset-ge 0 -and $case.expected.byte_length-gt 0 -and $case.expected.line-ge 1 -and $case.expected.column-ge 1) }
  foreach($case in @($corpus.cases|Where-Object{$_.class-eq 'token_success'})){
   $hashOk=([string]$case.expected.token_record_sha256) -match '^[0-9a-f]{64}$'
   $countOk=($case.expected.token_count_including_eof -ge 1 -and $case.expected.token_count_including_eof -le 100000)
   Check ("Positive token golden shape "+$case.id) ($countOk -and $case.expected.eof_once -and $hashOk)
  }
 Check 'Success and failure count semantics' ($contract.status_semantics.'0'.token_count-eq '1..100000' -and $contract.status_semantics.'1'.token_count-eq 0 -and $contract.status_semantics.'2'.token_count-eq 0)
 Check 'Four exact golden headers are present' (@($contract.golden_header_vectors).Count-eq 4)
 foreach($v in $contract.golden_header_vectors){$hex=HeaderHex $v;Check ("Recomputed 36-byte golden "+$v.name) ($v.byte_count-eq 36 -and $v.bytes_hex-eq $hex -and $hex.Length-eq 72 -and $v.fields[0]-eq 827082835 -and $v.fields[1]-eq 36)}
 $vm=@{};foreach($v in $contract.golden_header_vectors){$vm[$v.name]=$v}
 Check 'Success golden has exactly one EOF and no diagnostic' ($vm['success-one-EOF'].fields[2]-eq 0 -and $vm['success-one-EOF'].fields[3]-eq 1 -and ($vm['success-one-EOF'].fields[4..8] -join ',')-eq '0,0,0,0,0')
 Check 'Lexical golden has zero records and byte-zero diagnostic' ($vm['lexical-invalid-character-at-byte-zero'].fields[2]-eq 1 -and $vm['lexical-invalid-character-at-byte-zero'].fields[3]-eq 0 -and ($vm['lexical-invalid-character-at-byte-zero'].fields[4..8] -join ',')-eq '1,0,1,1,1')
 Check 'Both resource goldens have status 2, zero records and zero diagnostics' (($vm['resource-source-too-large'].fields[2..8] -join ',')-eq '2,0,0,0,0,0,0' -and ($vm['resource-output-capacity-short-for-records'].fields[2..8] -join ',')-eq '2,0,0,0,0,0,0')
 Check 'Phase 0 prior evidence is pinned' ($contract.prior_serializer_feasibility.workflow_run_id-eq 47986973844 -and $contract.prior_serializer_feasibility.primary_candidate_artifact_sha256-eq '1c2b57cec660f66eeec51cac9f89eb273677aeac50e6f612e06f7ec495681780' -and $contract.prior_serializer_feasibility.independent_review_artifact_sha256-eq '2ceb4f74c3e4397a7d1413868b0a555ba10d4e7182ce9b317c3f198959997a3c')
 $engineSource=Join-Path $EngineRoot 'tests/rea4/engine_shader.hlsl';$macroSource=Join-Path $EngineRoot 'tests/rea4/macro_probe.hlsl'
 Check 'Frozen Engine HLSL source bytes' ((Get-Item $engineSource).Length-eq 603 -and (HashFile $engineSource)-eq 'fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1')
 Check 'Frozen macro HLSL source bytes' ((Get-Item $macroSource).Length-eq 357 -and (HashFile $macroSource)-eq '4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f')
 $pins=[ordered]@{}
 foreach($p in $expected.Keys){$pins[$p]=$expected[$p]}
 $pins['tests/rea6-1b2/REA6.1B.2-Response-Envelope-v1.json']=GitValue $EngineRoot @('rev-parse','HEAD:tests/rea6-1b2/REA6.1B.2-Response-Envelope-v1.json')
 $pins['docs/Implementation/REA6.1B.2-Native-Response-Envelope-v1.md']=GitValue $EngineRoot @('rev-parse','HEAD:docs/Implementation/REA6.1B.2-Native-Response-Envelope-v1.md')
 $copies=@(
  @{src=$lexPath;dst='REA6.1B.2-Lexer-Contract.json'},
  @{src=$corpusPath;dst='REA6.1B.2-Lexer-Corpus.json'},
  @{src=$jsonPath;dst='REA6.1B.2-Response-Envelope-v1.json'},
  @{src=$docPath;dst='REA6.1B.2-Native-Response-Envelope-v1.md'},
  @{src=(Join-Path $EngineRoot 'docs/Implementation/REA6.1B.2-LE-Serializer-Phase0.md');dst='REA6.1B.2-LE-Serializer-Phase0.md'},
  @{src=(Join-Path $EngineRoot 'tests/rea6-1b2/REA6.1B.2-LE-U32-Serializer-Probe.sharnou');dst='REA6.1B.2-LE-U32-Serializer-Probe.sharnou'},
  @{src=$engineSource;dst='engine_shader.hlsl'},
  @{src=$macroSource;dst='macro_probe.hlsl'},
  @{src=(Join-Path $EngineRoot 'tests/rea4/.gitattributes');dst='.gitattributes'}
 )
 foreach($x in $copies){Copy-Item -LiteralPath $x.src -Destination (Join-Path $root $x.dst) -Force}
 Copy-Item -LiteralPath $PSCommandPath -Destination (Join-Path $root 'Test-Rea61B2ResponseEnvelope.ps1') -Force
 $prov=[ordered]@{schema='sharnou-rea61b2-phase0-provenance/1';run_id=47986973844;engine_head='b73fb0dd9705ab3a2d8505644d4693c2d9e26028';compiler_head='2ab1ff8b90d4329e3b784ea023d3b3f8179e4794';candidate_artifact_sha256='1c2b57cec660f66eeec51cac9f89eb273677aeac50e6f612e06f7ec495681780';independent_review_artifact_sha256='2ceb4f74c3e4397a7d1413868b0a555ba10d4e7182ce9b317c3f198959997a3c';native_probe_dll_sha256='2678de31d2cd9e8e9033bf9a04fb7b01f6c084ca354140c42affa6ae6b7d82e7';inherited_compiler_checks=93;independent_review_checks=83;disposition='ACCEPT_SERIALIZER_FEASIBILITY_ONLY'}
 [IO.File]::WriteAllText((Join-Path $root 'Phase0-Provenance.json'),($prov|ConvertTo-Json -Depth 10),[Text.UTF8Encoding]::new($false))
 $report=[ordered]@{schema='rea61b2-response-envelope-primary/1';disposition='PASS_RESPONSE_ENVELOPE_SPECIFICATION_CANDIDATE';engine_head=$head;accepted_compiler_pin='2ab1ff8b90d4329e3b784ea023d3b3f8179e4794';accepted_blobs=@($pins.GetEnumerator()|ForEach-Object{[pscustomobject]@{path=$_.Key;blob=$_.Value}});check_count=$checks.Count;passed=$checks.Count;failed=0;checks=$checks.ToArray();response_contract_frozen=$false;native_lexer_implemented=$false;lexical_vectors_executed=$false}
 [IO.File]::WriteAllText((Join-Path $root 'PrimaryReport.json'),($report|ConvertTo-Json -Depth 16),[Text.UTF8Encoding]::new($false))
 $manifest=Join-Path $root 'evidence-manifest.tsv';$rows=[Collections.Generic.List[string]]::new()
 foreach($f in (Get-ChildItem -LiteralPath $root -File -Recurse|Sort-Object FullName)){
  $rel=$f.FullName.Substring($root.Length).TrimStart([char[]]@('\','/')).Replace('\','/')
  $row=@((HashFile $f.FullName),[string]$f.Length,$rel) -join [char]9
  $rows.Add($row)
 }
 [IO.File]::WriteAllLines($manifest,$rows.ToArray(),[Text.UTF8Encoding]::new($false))
 $zipPath=Join-Path $EvidenceRoot 'REA6.1B.2-Response-Envelope-Candidate.zip'
 if(Test-Path $zipPath){Remove-Item $zipPath -Force}
 [IO.Compression.ZipFile]::CreateFromDirectory($root,$zipPath,[IO.Compression.CompressionLevel]::Optimal,$false)
 $summary=[ordered]@{schema='rea61b2-response-envelope-candidate-artifact/1';engine_head=$head;candidate_bytes=(Get-Item $zipPath).Length;candidate_sha256=(HashFile $zipPath);inner_members=(Get-ChildItem -LiteralPath $root -File -Recurse).Count}
 [IO.File]::WriteAllText((Join-Path $EvidenceRoot 'CandidateSummary.json'),($summary|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
 Write-Host ("E1 response-envelope candidate created; checks={0}; sha256={1}" -f $checks.Count,$summary.candidate_sha256)
}catch{
 New-Item -ItemType Directory -Path $EvidenceRoot -Force|Out-Null
 [IO.File]::WriteAllText((Join-Path $EvidenceRoot 'PrimaryFailure.txt'),[string]$_.Exception.Message,[Text.UTF8Encoding]::new($false))
 throw
}
) }
 Check 'Success and failure count semantics' ($contract.status_semantics.'0'.token_count-eq '1..100000' -and $contract.status_semantics.'1'.token_count-eq 0 -and $contract.status_semantics.'2'.token_count-eq 0)
 Check 'Four exact golden headers are present' (@($contract.golden_header_vectors).Count-eq 4)
 foreach($v in $contract.golden_header_vectors){$hex=HeaderHex $v;Check ("Recomputed 36-byte golden "+$v.name) ($v.byte_count-eq 36 -and $v.bytes_hex-eq $hex -and $hex.Length-eq 72 -and $v.fields[0]-eq 827082835 -and $v.fields[1]-eq 36)}
 $vm=@{};foreach($v in $contract.golden_header_vectors){$vm[$v.name]=$v}
 Check 'Success golden has exactly one EOF and no diagnostic' ($vm['success-one-EOF'].fields[2]-eq 0 -and $vm['success-one-EOF'].fields[3]-eq 1 -and ($vm['success-one-EOF'].fields[4..8] -join ',')-eq '0,0,0,0,0')
 Check 'Lexical golden has zero records and byte-zero diagnostic' ($vm['lexical-invalid-character-at-byte-zero'].fields[2]-eq 1 -and $vm['lexical-invalid-character-at-byte-zero'].fields[3]-eq 0 -and ($vm['lexical-invalid-character-at-byte-zero'].fields[4..8] -join ',')-eq '1,0,1,1,1')
 Check 'Both resource goldens have status 2, zero records and zero diagnostics' (($vm['resource-source-too-large'].fields[2..8] -join ',')-eq '2,0,0,0,0,0,0' -and ($vm['resource-output-capacity-short-for-records'].fields[2..8] -join ',')-eq '2,0,0,0,0,0,0')
 Check 'Phase 0 prior evidence is pinned' ($contract.prior_serializer_feasibility.workflow_run_id-eq 47986973844 -and $contract.prior_serializer_feasibility.primary_candidate_artifact_sha256-eq '1c2b57cec660f66eeec51cac9f89eb273677aeac50e6f612e06f7ec495681780' -and $contract.prior_serializer_feasibility.independent_review_artifact_sha256-eq '2ceb4f74c3e4397a7d1413868b0a555ba10d4e7182ce9b317c3f198959997a3c')
 $engineSource=Join-Path $EngineRoot 'tests/rea4/engine_shader.hlsl';$macroSource=Join-Path $EngineRoot 'tests/rea4/macro_probe.hlsl'
 Check 'Frozen Engine HLSL source bytes' ((Get-Item $engineSource).Length-eq 603 -and (HashFile $engineSource)-eq 'fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1')
 Check 'Frozen macro HLSL source bytes' ((Get-Item $macroSource).Length-eq 357 -and (HashFile $macroSource)-eq '4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f')
 $pins=[ordered]@{}
 foreach($p in $expected.Keys){$pins[$p]=$expected[$p]}
 $pins['tests/rea6-1b2/REA6.1B.2-Response-Envelope-v1.json']=GitValue $EngineRoot @('rev-parse','HEAD:tests/rea6-1b2/REA6.1B.2-Response-Envelope-v1.json')
 $pins['docs/Implementation/REA6.1B.2-Native-Response-Envelope-v1.md']=GitValue $EngineRoot @('rev-parse','HEAD:docs/Implementation/REA6.1B.2-Native-Response-Envelope-v1.md')
 $copies=@(
  @{src=$lexPath;dst='REA6.1B.2-Lexer-Contract.json'},
  @{src=$corpusPath;dst='REA6.1B.2-Lexer-Corpus.json'},
  @{src=$jsonPath;dst='REA6.1B.2-Response-Envelope-v1.json'},
  @{src=$docPath;dst='REA6.1B.2-Native-Response-Envelope-v1.md'},
  @{src=(Join-Path $EngineRoot 'docs/Implementation/REA6.1B.2-LE-Serializer-Phase0.md');dst='REA6.1B.2-LE-Serializer-Phase0.md'},
  @{src=(Join-Path $EngineRoot 'tests/rea6-1b2/REA6.1B.2-LE-U32-Serializer-Probe.sharnou');dst='REA6.1B.2-LE-U32-Serializer-Probe.sharnou'},
  @{src=$engineSource;dst='engine_shader.hlsl'},
  @{src=$macroSource;dst='macro_probe.hlsl'},
  @{src=(Join-Path $EngineRoot 'tests/rea4/.gitattributes');dst='.gitattributes'}
 )
 foreach($x in $copies){Copy-Item -LiteralPath $x.src -Destination (Join-Path $root $x.dst) -Force}
 Copy-Item -LiteralPath $PSCommandPath -Destination (Join-Path $root 'Test-Rea61B2ResponseEnvelope.ps1') -Force
 $prov=[ordered]@{schema='sharnou-rea61b2-phase0-provenance/1';run_id=47986973844;engine_head='b73fb0dd9705ab3a2d8505644d4693c2d9e26028';compiler_head='2ab1ff8b90d4329e3b784ea023d3b3f8179e4794';candidate_artifact_sha256='1c2b57cec660f66eeec51cac9f89eb273677aeac50e6f612e06f7ec495681780';independent_review_artifact_sha256='2ceb4f74c3e4397a7d1413868b0a555ba10d4e7182ce9b317c3f198959997a3c';native_probe_dll_sha256='2678de31d2cd9e8e9033bf9a04fb7b01f6c084ca354140c42affa6ae6b7d82e7';inherited_compiler_checks=93;independent_review_checks=83;disposition='ACCEPT_SERIALIZER_FEASIBILITY_ONLY'}
 [IO.File]::WriteAllText((Join-Path $root 'Phase0-Provenance.json'),($prov|ConvertTo-Json -Depth 10),[Text.UTF8Encoding]::new($false))
 $report=[ordered]@{schema='rea61b2-response-envelope-primary/1';disposition='PASS_RESPONSE_ENVELOPE_SPECIFICATION_CANDIDATE';engine_head=$head;accepted_compiler_pin='2ab1ff8b90d4329e3b784ea023d3b3f8179e4794';accepted_blobs=@($pins.GetEnumerator()|ForEach-Object{[pscustomobject]@{path=$_.Key;blob=$_.Value}});check_count=$checks.Count;passed=$checks.Count;failed=0;checks=$checks.ToArray();response_contract_frozen=$false;native_lexer_implemented=$false;lexical_vectors_executed=$false}
 [IO.File]::WriteAllText((Join-Path $root 'PrimaryReport.json'),($report|ConvertTo-Json -Depth 16),[Text.UTF8Encoding]::new($false))
 $manifest=Join-Path $root 'evidence-manifest.tsv';$rows=[Collections.Generic.List[string]]::new()
 foreach($f in (Get-ChildItem -LiteralPath $root -File -Recurse|Sort-Object FullName)){
  $rel=$f.FullName.Substring($root.Length).TrimStart([char[]]@('\','/')).Replace('\','/')
  $row=@((HashFile $f.FullName),[string]$f.Length,$rel) -join [char]9
  $rows.Add($row)
 }
 [IO.File]::WriteAllLines($manifest,$rows,[Text.UTF8Encoding]::new($false))
 $zipPath=Join-Path $EvidenceRoot 'REA6.1B.2-Response-Envelope-Candidate.zip'
 if(Test-Path $zipPath){Remove-Item $zipPath -Force}
 [IO.Compression.ZipFile]::CreateFromDirectory($root,$zipPath,[IO.Compression.CompressionLevel]::Optimal,$false)
 $summary=[ordered]@{schema='rea61b2-response-envelope-candidate-artifact/1';engine_head=$head;candidate_bytes=(Get-Item $zipPath).Length;candidate_sha256=(HashFile $zipPath);inner_members=(Get-ChildItem -LiteralPath $root -File -Recurse).Count}
 [IO.File]::WriteAllText((Join-Path $EvidenceRoot 'CandidateSummary.json'),($summary|ConvertTo-Json -Depth 8),[Text.UTF8Encoding]::new($false))
 Write-Host ("E1 response-envelope candidate created; checks={0}; sha256={1}" -f $checks.Count,$summary.candidate_sha256)
}catch{
 New-Item -ItemType Directory -Path $EvidenceRoot -Force|Out-Null
 [IO.File]::WriteAllText((Join-Path $EvidenceRoot 'PrimaryFailure.txt'),[string]$_.Exception.Message,[Text.UTF8Encoding]::new($false))
 throw
}
