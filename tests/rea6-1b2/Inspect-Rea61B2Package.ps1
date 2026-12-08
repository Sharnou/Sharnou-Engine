[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$PackageZip,[Parameter(Mandatory=$true)][string]$EngineRoot,[Parameter(Mandatory=$true)][string]$ReviewOutput)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$checks=[Collections.Generic.List[object]]::new()
function Check([string]$Name,[bool]$Passed,[string]$Detail=''){
 $checks.Add([pscustomobject]@{name=$Name;passed=$Passed;detail=$Detail})
 if(-not $Passed){throw "Independent review failed: $Name; $Detail"}
}
function Sha([byte[]]$Bytes){
 $sha=[Security.Cryptography.SHA256]::Create()
 try{return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant()}
 finally{$sha.Dispose()}
}
function HexBytes([string]$Hex){
 if(($Hex.Length%2)-ne 0 -or $Hex-notmatch '^[0-9A-Fa-f]*$'){throw 'Invalid corpus hex bytes.'}
 $bytes=[byte[]]::new($Hex.Length/2)
 for($i=0;$i-lt $bytes.Length;$i++){$bytes[$i]=[Convert]::ToByte($Hex.Substring($i*2,2),16)}
 return ,$bytes
}
try{
 if(-not [Environment]::Is64BitOperatingSystem -or -not [Environment]::Is64BitProcess){throw 'Independent reviewer requires 64-bit Windows.'}
 $entries=@{}
 $zip=[IO.Compression.ZipFile]::OpenRead([IO.Path]::GetFullPath($PackageZip))
 try{
  foreach($entry in $zip.Entries){
   $name=$entry.FullName.Replace('\','/')
   if($entries.ContainsKey($name)){throw "Duplicate ZIP member after path normalization: $name"}
   $stream=$entry.Open();$memory=[IO.MemoryStream]::new()
   try{$stream.CopyTo($memory);$entries[$name]=$memory.ToArray()}
   finally{$memory.Dispose();$stream.Dispose()}
  }
 }finally{$zip.Dispose()}
 Check 'All ZIP members fully decompressed and CRC-read' ($entries.Count-gt 0)
 if(-not $entries.ContainsKey('evidence-manifest.tsv')){throw 'Downloaded candidate has no manifest.'}
 $rows=@{}
 foreach($line in ([Text.Encoding]::UTF8.GetString([byte[]]$entries['evidence-manifest.tsv']) -split '\r?\n'|Where-Object{$_})){
  $parts=$line.Split([char]9,3)
  if($parts.Count-ne 3 -or $parts[0]-notmatch '^[0-9a-f]{64}$' -or $parts[1]-notmatch '^\d+$'){throw 'Malformed evidence-manifest row.'}
  if($rows.ContainsKey($parts[2])){throw "Duplicate manifest path: $($parts[2])"}
  $rows[$parts[2]]=[pscustomobject]@{sha=$parts[0];size=[int64]$parts[1]}
 }
 $members=@($entries.Keys|Where-Object{$_-ne 'evidence-manifest.tsv'})
 Check 'Manifest closes over every downloaded file' ($members.Count-eq $rows.Count)
 foreach($path in $members){
  if(-not $rows.ContainsKey($path)){throw "Unmanifested member $path"}
  [byte[]]$bytes=$entries[$path]
  Check ("Manifest SHA-256 and size: "+$path) ((Sha $bytes)-eq $rows[$path].sha -and $bytes.Length-eq $rows[$path].size)
 }
 $report=[Text.Encoding]::UTF8.GetString([byte[]]$entries['PrimaryReport.json'])|ConvertFrom-Json
 $identity=[Text.Encoding]::UTF8.GetString([byte[]]$entries['SourceIdentity.json'])|ConvertFrom-Json
 $contract=[Text.Encoding]::UTF8.GetString([byte[]]$entries['REA6.1B.2-Lexer-Contract.json'])|ConvertFrom-Json
 $corpus=[Text.Encoding]::UTF8.GetString([byte[]]$entries['REA6.1B.2-Lexer-Corpus.json'])|ConvertFrom-Json
 $index=[Text.Encoding]::UTF8.GetString([byte[]]$entries['CaseMaterializationIndex.json'])|ConvertFrom-Json
 $head=(& git -C $EngineRoot rev-parse HEAD).Trim()
 Check 'Exact Engine head matches primary report and accepted B.1 base' ($head-eq $report.engine_head -and $report.accepted_b1_base-eq '474423f282c155122dbc05d1f783cd86ea9bf74f')
 foreach($row in $identity.accepted_predecessor_blobs){
  $actual=(& git -C $EngineRoot rev-parse ('HEAD:'+$row.path)).Trim()
  Check ("Immutable predecessor blob: "+$row.path) ($actual-eq $row.blob -and $actual-eq $row.expected)
 }
 Check 'Token contract has exact 24-byte six-u32 layout' ($contract.schema-eq 'sharnou-rea6-1b2-byte-lexer-contract/1' -and $contract.token_record.byte_size-eq 24 -and $contract.token_record.fields_in_order.Count-eq 6)
 Check 'Token IDs are unique and contiguous 0..22' ($contract.token_kinds.Count-eq 23 -and @($contract.token_kinds.id|Sort-Object -Unique).Count-eq 23 -and @($contract.token_kinds.name|Sort-Object -Unique).Count-eq 23)
 Check 'Only the four existing lexical diagnostics are used' ((@($contract.diagnostics.code|Sort-Object)-join '|')-eq 'SHN_LEX_INVALID_CHARACTER|SHN_LEX_INVALID_NUMBER|SHN_LEX_NON_ASCII_SOURCE|SHN_LEX_UNTERMINATED_COMMENT')
 Check 'Token capacity is below response payload limit' ($contract.token_record.maximum_records_including_eof-eq 100000 -and ($contract.token_record.maximum_records_including_eof*$contract.token_record.byte_size)-eq 2400000 -and $contract.token_record.maximum_token_payload_bytes-le $contract.token_record.maximum_response_payload_bytes)
 Check 'Corpus binds contract and leaves parent corpus immutable' ($corpus.token_contract_schema-eq $contract.schema -and $corpus.original_rea61_corpus_is_immutable)
 Check 'Corpus contains 22 unique cases: 10 success, 12 reject' ($corpus.cases.Count-eq 22 -and $index.Count-eq 22 -and @($corpus.cases.id|Sort-Object -Unique).Count-eq 22 -and @($index.id|Sort-Object -Unique).Count-eq 22 -and @($index|Where-Object{$_.class-eq 'token_success'}).Count-eq 10 -and @($index|Where-Object{$_.class-eq 'lexical_rejection'}).Count-eq 12)
 $engine=[byte[]]$entries['engine_hlsl.hlsl'];$macro=[byte[]]$entries['macro_hlsl.hlsl']
 Check 'Frozen HLSL input bytes are exact' ($engine.Length-eq 603 -and (Sha $engine)-eq 'fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1' -and $macro.Length-eq 357 -and (Sha $macro)-eq '4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f')
 $sourceMap=@{engine_hlsl=$engine;macro_hlsl=$macro}
 foreach($row in $index){
  $path=[string]$row.materialized_path
  if(-not $entries.ContainsKey($path)){throw "Materialized case missing: $path"}
  [byte[]]$bytes=$entries[$path]
  Check ("Materialized case digest/size: "+$row.id) ($bytes.Length-eq $row.bytes -and (Sha $bytes)-eq $row.sha256)
  $case=$corpus.cases|Where-Object{$_.id-eq $row.id}|Select-Object -First 1
  switch([string]$case.source.kind){
   'frozen'{[byte[]]$expected=$sourceMap[[string]$case.source.id]}
   'inline_ascii'{
    $text=[string]$case.source.text
    foreach($ch in $text.ToCharArray()){if([int]$ch-gt 127){throw "Non-ASCII inline source $($row.id)"}}
    [byte[]]$expected=[Text.Encoding]::ASCII.GetBytes($text)
   }
   'hex_bytes'{[byte[]]$expected=HexBytes ([string]$case.source.hex)}
   default{throw "Unknown case source type: $($row.id)"}
  }
  Check ("Source rematerializes exactly: "+$row.id) ($expected.Length-eq $bytes.Length -and (Sha $expected)-eq (Sha $bytes))
  if($case.class-eq 'token_success'){
   Check ("Golden token digest schema: "+$row.id) ($case.expected.token_count_including_eof-ge 1 -and $case.expected.token_count_including_eof-le $contract.token_record.maximum_records_including_eof -and $case.expected.token_record_sha256-match '^[0-9a-f]{64}$' -and $case.expected.eof_once)
  }else{
   Check ("Golden diagnostic schema: "+$row.id) (($contract.diagnostics.code-contains $case.expected.diagnostic) -and $case.expected.byte_offset-ge 0 -and $case.expected.byte_length-ge 1 -and $case.expected.line-ge 1 -and $case.expected.column-ge 1)
  }
 }
 Check 'No lexer/parser/DXBC execution is claimed' (-not $report.lexer_implementation_started -and -not $report.lexer_behavior_qualified -and -not $report.parser_implementation_started -and -not $report.parser_corpus_executed -and -not $report.dxbc_qualified)
 $result=[ordered]@{schema='sharnou-rea61b2-specification-independent-review/1';disposition='PASS_INDEPENDENT_DOWNLOADED_SPECIFICATION_REVIEW';checks=$checks.ToArray();check_count=$checks.Count;passed=$checks.Count;failed=0;lexer_implementation_qualified=$false;parser_implementation_qualified=$false;dxbc_qualified=$false}
 [IO.File]::WriteAllText($ReviewOutput,($result|ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))
 Write-Host ("Independent B.2 specification review: {0}/{0} checks passed." -f $checks.Count)
}catch{
 $failure=[ordered]@{schema='sharnou-rea61b2-specification-independent-review/1';disposition='REVISE_INDEPENDENT_SPECIFICATION_REVIEW_FAILED';checks=$checks.ToArray();check_count=$checks.Count;passed=@($checks|Where-Object{$_.passed}).Count;failed=1;error=[string]$_.Exception.Message;lexer_implementation_qualified=$false;parser_implementation_qualified=$false;dxbc_qualified=$false}
 [IO.File]::WriteAllText($ReviewOutput,($failure|ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))
 throw
}
