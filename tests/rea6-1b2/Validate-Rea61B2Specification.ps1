[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$EngineRoot,[Parameter(Mandatory=$true)][string]$EvidenceRoot)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$EngineRoot=[IO.Path]::GetFullPath($EngineRoot)
$EvidenceRoot=[IO.Path]::GetFullPath($EvidenceRoot)
$root=Join-Path $EvidenceRoot 'candidate'
$caseRoot=Join-Path $root 'materialized-cases'
New-Item -ItemType Directory -Path $root,$caseRoot -Force|Out-Null
$utf8=[Text.UTF8Encoding]::new($false)
$B1Base='474423f282c155122dbc05d1f783cd86ea9bf74f'
$B1CompilerPin='2ab1ff8b90d4329e3b784ea023d3b3f8179e4794'

function Get-Sha256Bytes([byte[]]$Bytes) {
 $sha=[Security.Cryptography.SHA256]::Create()
 try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant() }
 finally { $sha.Dispose() }
}
function Get-Sha256File([string]$Path) { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
function Get-GitValue([string[]]$GitArgs) {
 $value=& git -C $EngineRoot @GitArgs
 if($LASTEXITCODE-ne 0){throw ('Git failed: '+($GitArgs -join ' '))}
 return ([string]$value).Trim()
}
function Convert-HexBytes([string]$Hex) {
 if(($Hex.Length%2)-ne 0 -or $Hex -notmatch '^[0-9A-Fa-f]*$'){throw 'Invalid hex_bytes source.'}
 $bytes=[byte[]]::new($Hex.Length/2)
 for($i=0;$i-lt $bytes.Length;$i++){$bytes[$i]=[Convert]::ToByte($Hex.Substring($i*2,2),16)}
 return ,$bytes
}
function Write-Manifest([string]$Directory) {
 $manifest=Join-Path $Directory 'evidence-manifest.tsv'
 $rows=[Collections.Generic.List[string]]::new()
 foreach($file in (Get-ChildItem -LiteralPath $Directory -File -Recurse|Sort-Object FullName)){
  if($file.FullName-eq $manifest){continue}
  $relative=$file.FullName.Substring($Directory.Length).TrimStart([char[]]@([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar)).Replace('\','/')
  $rows.Add((Get-Sha256File $file.FullName)+[char]9+[string]$file.Length+[char]9+$relative)
 }
 [IO.File]::WriteAllText($manifest,($rows -join [Environment]::NewLine)+[Environment]::NewLine,$utf8)
 return $rows.Count
}
try {
 if($env:RUNNER_OS-ne 'Windows' -or $env:RUNNER_ARCH-ne 'X64' -or -not [Environment]::Is64BitProcess){throw 'Windows AMD64 process required.'}
 if([Environment]::OSVersion.Version.Build-ne 20348){throw 'Expected Windows Server 2022 build 20348.'}
 $head=Git @('rev-parse','HEAD')
 if($head-ne $env:GITHUB_SHA){throw 'Engine HEAD is not exact workflow commit.'}
 & git -C $EngineRoot merge-base --is-ancestor $B1Base $head
 if($LASTEXITCODE-ne 0){throw 'Accepted B.1 base is not an ancestor of this B.2 branch.'}
 $origin=Git @('remote','get-url','origin')
 if($origin-notmatch 'Sharnou/Sharnou-Engine'){throw 'Unexpected Engine repository origin.'}

 $expectedBlobs=[ordered]@{
  'docs/Implementation/REA6.1-HLSL-Subset-Specification.md'='fee60c7f72d451c6480a6faa586cd744534c8882'
  'tests/rea6-1/REA6.1-HLSL-Subset.json'='79e9d4539341e0acbcf4f207dd0899267662c21d'
  'tests/rea6-1/REA6.1-Corpus.json'='30818ebec6945ef15d6585e52c5f815e1f84899d'
  'tests/rea4/engine_shader.hlsl'='33bd48b65d01a6c2755c857b1afd29d98df137de'
  'tests/rea4/macro_probe.hlsl'='778cbdb5e91ea18b4f92c50c772e7059941b3508'
  'tests/rea4/.gitattributes'='9cece8e905c0ce40f820a276edeee47879ad29d9'
 }
 $pinned=[Collections.Generic.List[object]]::new()
 foreach($path in $expectedBlobs.Keys){
  $actual=Git @('rev-parse',('HEAD:'+$path))
  if($actual-ne $expectedBlobs[$path]){throw "Accepted predecessor blob changed: $path"}
  $pinned.Add([pscustomobject]@{path=$path;blob=$actual;expected=$expectedBlobs[$path];matches=$true})
 }
 $changed=@(& git -C $EngineRoot diff --name-only ($B1Base+'...HEAD'))
 if($LASTEXITCODE-ne 0){throw 'Could not enumerate B.2 branch changes.'}
 $changed=@($changed|Where-Object{$_})
 $allowed=@(
  'docs/Implementation/REA6.1B.2-Byte-Lexer-Specification.md',
  'tests/rea6-1b2/REA6.1B.2-Lexer-Contract.json',
  'tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json',
  'tests/rea6-1b2/Validate-Rea61B2Specification.ps1',
  'tests/rea6-1b2/Inspect-Rea61B2Package.ps1',
  '.github/workflows/dg-0-2c1-rea6-1b2-byte-lexer-spec.yml'
 )
 foreach($path in $changed){if($allowed-notcontains $path){throw "Out-of-scope B.2 branch change: $path"}}
 if($changed.Count-ne $allowed.Count){throw "Expected exactly six specification-only files; found $($changed.Count)."}

 $contractPath=Join-Path $EngineRoot 'tests/rea6-1b2/REA6.1B.2-Lexer-Contract.json'
 $corpusPath=Join-Path $EngineRoot 'tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json'
 $contract=Get-Content -LiteralPath $contractPath -Raw|ConvertFrom-Json
 $corpus=Get-Content -LiteralPath $corpusPath -Raw|ConvertFrom-Json
 if($contract.schema-ne 'sharnou-rea6-1b2-byte-lexer-contract/1' -or $contract.status-ne 'SPECIFICATION_CANDIDATE_NOT_IMPLEMENTATION'){throw 'B.2 contract schema/state mismatch.'}
 if($corpus.schema-ne 'sharnou-rea6-1b2-byte-lexer-corpus/1' -or $corpus.status-ne 'SPECIFICATION_CANDIDATE_NOT_IMPLEMENTATION'){throw 'B.2 corpus schema/state mismatch.'}
 if($contract.accepted_engine_base-ne $B1Base -or $contract.accepted_compiler_pin-ne $B1CompilerPin){throw 'B.2 predecessor pins mismatch.'}
 if($contract.token_record.byte_size-ne 24 -or $contract.token_record.maximum_records_including_eof-ne 100000 -or $contract.token_record.maximum_token_payload_bytes-ne 2400000){throw 'B.2 token record constants mismatch.'}
 if(($contract.token_record.maximum_records_including_eof*$contract.token_record.byte_size)-gt $contract.input_contract.maximum_response_payload_bytes){throw 'Token record capacity exceeds response payload.'}
 $kinds=@($contract.token_kinds)
 if($kinds.Count-ne 23 -or @($kinds.id|Sort-Object -Unique).Count-ne 23 -or @($kinds.name|Sort-Object -Unique).Count-ne 23){throw 'Token kind inventory not unique.'}
 for($i=0;$i-lt 23;$i++){if(@($kinds|Where-Object{$_.id-eq $i}).Count-ne 1){throw "Token kind ID $i missing."}}
 $diagnosticCodes=@($contract.diagnostics|%{$_.code})
 $expectedDiagnostics=@('SHN_LEX_INVALID_CHARACTER','SHN_LEX_INVALID_NUMBER','SHN_LEX_UNTERMINATED_COMMENT','SHN_LEX_NON_ASCII_SOURCE')
 if((@($diagnosticCodes|Sort-Object)-join '|')-ne (@($expectedDiagnostics|Sort-Object)-join '|')){throw 'B.2 changed the accepted REA6.1 lexical diagnostic set.'}
 if($corpus.token_contract_schema-ne $contract.schema -or -not $corpus.original_rea61_corpus_is_immutable){throw 'B.2 corpus schema or immutable-parent assertion mismatch.'}
 if($corpus.cases.Count-ne 22 -or @($corpus.cases.id|Sort-Object -Unique).Count-ne 22){throw 'Expected 22 unique lexical corpus cases.'}
 $successCount=@($corpus.cases|Where-Object{$_.class-eq 'token_success'}).Count
 $rejectCount=@($corpus.cases|Where-Object{$_.class-eq 'lexical_rejection'}).Count
 if($successCount-ne 10 -or $rejectCount-ne 12){throw "Expected 10 token successes and 12 lexical rejects; got $successCount/$rejectCount."}

 $sourcePaths=@{engine_hlsl='tests/rea4/engine_shader.hlsl';macro_hlsl='tests/rea4/macro_probe.hlsl'}
 $sourceBytes=@{}
 foreach($id in $sourcePaths.Keys){
  [byte[]]$bytes=[IO.File]::ReadAllBytes((Join-Path $EngineRoot $sourcePaths[$id]))
  $binding=$corpus.source_bindings.$id
  if($bytes.Length-ne $binding.bytes -or (Get-Sha256Bytes $bytes)-ne $binding.sha256){throw "Frozen source binding mismatch: $id"}
  $sourceBytes[$id]=$bytes
  [IO.File]::WriteAllBytes((Join-Path $root ($id+'.hlsl')),$bytes)
 }
 Copy-Item (Join-Path $EngineRoot 'docs/Implementation/REA6.1-HLSL-Subset-Specification.md') (Join-Path $root 'accepted-REA6.1-specification.md') -Force
 Copy-Item (Join-Path $EngineRoot 'tests/rea6-1/REA6.1-HLSL-Subset.json') (Join-Path $root 'REA6.1-HLSL-Subset.json') -Force
 Copy-Item (Join-Path $EngineRoot 'tests/rea6-1/REA6.1-Corpus.json') (Join-Path $root 'REA6.1-Corpus.json') -Force
 Copy-Item $contractPath (Join-Path $root 'REA6.1B.2-Lexer-Contract.json') -Force
 Copy-Item $corpusPath (Join-Path $root 'REA6.1B.2-Lexer-Corpus.json') -Force
 Copy-Item (Join-Path $EngineRoot 'docs/Implementation/REA6.1B.2-Byte-Lexer-Specification.md') (Join-Path $root 'REA6.1B.2-Byte-Lexer-Specification.md') -Force

 $caseIndex=[Collections.Generic.List[object]]::new()
 foreach($case in $corpus.cases){
  [byte[]]$bytes=@()
  switch([string]$case.source.kind){
   'frozen'{$id=[string]$case.source.id;if(-not $sourceBytes.ContainsKey($id)){throw "Unknown frozen source ID in $($case.id)"};$bytes=[byte[]]$sourceBytes[$id]}
   'inline_ascii'{$text=[string]$case.source.text;foreach($ch in $text.ToCharArray()){if([int]$ch-gt 127){throw "Non-ASCII inline source in $($case.id)"}};$bytes=[Text.Encoding]::ASCII.GetBytes($text)}
   'hex_bytes'{$bytes=Convert-HexBytes ([string]$case.source.hex)}
   default{throw "Unknown source kind in $($case.id)"}
  }
  $relative='materialized-cases/'+$case.id+'.bin'
  $diskPath=Join-Path $root ($relative.Replace('/',[IO.Path]::DirectorySeparatorChar))
  [IO.File]::WriteAllBytes($diskPath,$bytes)
  if($case.class-eq 'token_success'){
   if($case.expected.token_count_including_eof-lt 1 -or $case.expected.token_count_including_eof-gt $contract.token_record.maximum_records_including_eof){throw "Golden count outside token limit: $($case.id)"}
   if($case.expected.token_record_sha256-notmatch '^[0-9a-f]{64}$' -or -not $case.expected.eof_once){throw "Invalid token golden: $($case.id)"}
  } elseif($case.class-eq 'lexical_rejection'){
   if($diagnosticCodes-notcontains $case.expected.diagnostic){throw "Unknown lexical diagnostic in $($case.id)"}
   if($case.expected.byte_offset-lt 0 -or $case.expected.byte_length-lt 1 -or $case.expected.line-lt 1 -or $case.expected.column-lt 1){throw "Invalid diagnostic span/position: $($case.id)"}
   if(($case.expected.byte_offset+$case.expected.byte_length)-gt $bytes.Length){throw "Diagnostic span exceeds input: $($case.id)"}
  } else {throw "Unknown corpus class: $($case.id)"}
  $caseIndex.Add([pscustomobject]@{id=$case.id;class=$case.class;bytes=$bytes.Length;sha256=(Get-Sha256Bytes $bytes);materialized_path=$relative;expected=$case.expected})
 }
 [IO.File]::WriteAllText((Join-Path $root 'CaseMaterializationIndex.json'),($caseIndex.ToArray()|ConvertTo-Json -Depth 16),$utf8)
 [IO.File]::WriteAllText((Join-Path $root 'SourceIdentity.json'),([ordered]@{
  engine_head=$head;accepted_b1_base=$B1Base;accepted_compiler_pin=$B1CompilerPin;accepted_predecessor_blobs=$pinned.ToArray()
  frozen_sources=@(
   @{id='engine_hlsl';path='tests/rea4/engine_shader.hlsl';bytes=603;sha256='fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1';blob='33bd48b65d01a6c2755c857b1afd29d98df137de'},
   @{id='macro_hlsl';path='tests/rea4/macro_probe.hlsl';bytes=357;sha256='4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f';blob='778cbdb5e91ea18b4f92c50c772e7059941b3508'}
  )
  lexer_implementation_started=$false;parser_implementation_started=$false;original_rea61_corpus_modified=$false
 }|ConvertTo-Json -Depth 16),$utf8)
 $report=[ordered]@{
  schema='sharnou-rea61b2-specification-primary/1';disposition='PASS_SPECIFICATION_CORPUS_CANDIDATE'
  engine_head=$head;accepted_b1_base=$B1Base;accepted_compiler_pin=$B1CompilerPin
  source_pin_count=$pinned.Count;lexical_case_count=$caseIndex.Count;token_success_count=$successCount;lexical_rejection_count=$rejectCount
  token_record_bytes=$contract.token_record.byte_size;maximum_token_records=$contract.token_record.maximum_records_including_eof
  maximum_token_payload_bytes=$contract.token_record.maximum_token_payload_bytes
  lexer_implementation_started=$false;lexer_behavior_qualified=$false;parser_implementation_started=$false;parser_corpus_executed=$false;dxbc_qualified=$false
 }
 [IO.File]::WriteAllText((Join-Path $root 'PrimaryReport.json'),($report|ConvertTo-Json -Depth 16),$utf8)
 $manifestCount=Write-Manifest $root
 $zipPath=Join-Path $EvidenceRoot 'REA6.1B.2-Specification-Candidate.zip'
 if(Test-Path -LiteralPath $zipPath){Remove-Item -LiteralPath $zipPath -Force}
 [IO.Compression.ZipFile]::CreateFromDirectory($root,$zipPath,[IO.Compression.CompressionLevel]::Optimal,$false)
 Write-Host ("B.2 specification candidate: {0}; manifest entries={1}; sha256={2}" -f $zipPath,$manifestCount,(Get-Sha256File $zipPath))
} finally {
    # Specification validation does not emit or load a native DLL.
}
