param(
 [ValidateSet('Validate','Execute','Inspect')][string]$Phase,
 [Parameter(Mandatory=$true)][string]$EngineRoot,
 [Parameter(Mandatory=$true)][string]$CompilerRoot,
 [Parameter(Mandatory=$true)][string]$EvidenceRoot,
 [string]$ValidatedRoot,
 [string]$PackageZip,
 [string]$Phase1Package
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$EngineRoot=[IO.Path]::GetFullPath($EngineRoot)
$CompilerRoot=[IO.Path]::GetFullPath($CompilerRoot)
$EvidenceRoot=[IO.Path]::GetFullPath($EvidenceRoot)
$script:head=[string]$env:GITHUB_SHA
. (Join-Path $PSScriptRoot 'REA6.1B.2-E3.5-B.Core.ps1')
. (Join-Path $PSScriptRoot 'REA6.1B.2-E3.5-B.Matrix.ps1')
function VerifyPlatform {
 if($env:RUNNER_OS-ne 'Windows' -or $env:RUNNER_ARCH-ne 'X64' -or -not [Environment]::Is64BitOperatingSystem -or -not [Environment]::Is64BitProcess -or [Environment]::OSVersion.Version.Build-ne 20348){throw 'Requires Windows Server 2022 build 20348 AMD64 x64 process.'}
}
function VerifyEnginePins {
 $actual=(& git -C $EngineRoot rev-parse HEAD).Trim()
 if($actual-ne $script:head -or -not $script:head){throw "Checkout does not equal GITHUB_SHA: $actual"}
 foreach($a in @($script:aHead,$script:e34)){& git -C $EngineRoot merge-base --is-ancestor $a $script:head;if($LASTEXITCODE-ne 0){throw "Required ancestor missing: $a"}}
 $pins=[ordered]@{
  'docs/Implementation/REA6.1B.2-Byte-Lexer-Specification.md'='9dda2201278926827ca2eb70adc452b47baa0b13'
  'tests/rea6-1b2/REA6.1B.2-Lexer-Contract.json'='f337576204d06726cddb3a6cef5f7a3b48c770b2'
  'tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json'='02a0ee8daa291e560890ebfb3e25865205bb5bec'
  'docs/Implementation/REA6.1B.2-Native-Response-Envelope-v1.md'='4ade25b5eb85c73da2054852eb9e110bdb67b305'
  'tests/rea6-1b2/REA6.1B.2-Response-Envelope-v1.json'='757bcec391ad4409bad00b2b11bb3bd1aec3bc92'
  'tests/rea6-1b2/e3-2/REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json'='cc3582e27c454570530cf370e472b001343bc017'
  'tests/rea6-1b2/e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Cases.json'='8d6351773aeee31c3b46d8fecc97785fce149d46'
  'tests/rea6-1b2/e3-4/REA6.1B.2-E3.4-Punctuation-Operators-Directives-Cases.json'='859f15d7aa1a51db3616dd627e903e334f0439ee'
  'tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Lexer-Response-Probe.sharnou'='e378cfb55afb80235c96c005eb5993a8992a658c'
  'tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Production-Response-Cases.json'='df8936c9ac6c9cff0d479753247c07bc4154202c'
  'docs/Implementation/REA6.1B.2-E3.5-Production-Token-Serialization-and-Response-Envelope-Integration.md'='f0280c70910cfb200bf0f26d72c9c7a2690e8e92'
  'tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Production-Token-Response-Qualification.json'='f38f6fc01d3cbc13f6ed3bd76cb4d3e86abdca33'
  'tests/rea4/engine_shader.hlsl'='fd331b721448aaf2769d4b2f8ee37ecb7a446309f4a03c8e992419b3c2e28df1'
  'tests/rea4/macro_probe.hlsl'='4a1d079337d04dc46f395076c1ea3f57472aeb41664488603a4251b87908029f'
 }
 $ids=[Collections.Generic.List[object]]::new()
 foreach($p in $pins.Keys){
  $path=Join-Path $EngineRoot ($p.Replace('/',[IO.Path]::DirectorySeparatorChar))
  if(-not(Test-Path $path -PathType Leaf)){throw "Missing frozen Engine input: $p"}
  $blob=(& git -C $EngineRoot hash-object -- $path).Trim()
  if($blob-ne $pins[$p]){throw "Pinned Engine blob differs: $p"}
  $ids.Add([pscustomobject]@{path=$p;blob=$blob})
 }
 $diffArgs=@('diff','--quiet',$script:aHead,$script:head,'--')+@($pins.Keys)
 & git -C $EngineRoot @diffArgs
 if($LASTEXITCODE-ne 0){throw 'Frozen inputs changed between accepted A head and B head.'}
 $comp=(& git -C $CompilerRoot rev-parse HEAD).Trim()
 if($comp-ne $script:compiler){throw "Compiler checkout pin mismatch: $comp"}
 $tree=@(& git -C $CompilerRoot ls-tree -r $script:compiler)
 if(@($tree|Where-Object{([string]$_)-match ('\s'+[regex]::Escape($script:compilerSrcBlob)+'\s')}).Count-ne 1){throw 'Pinned Compiler source blob is not uniquely present.'}
 return [pscustomobject]@{engine_head=$actual;accepted_a_head=$script:aHead;e34_anchor=$script:e34;compiler_head=$comp;compiler_source_blob=$script:compilerSrcBlob;frozen_inputs=$ids.ToArray()}
}
function GetAInputs {
 if(-not $env:GITHUB_TOKEN){throw 'GITHUB_TOKEN unavailable; cannot download exact A artifacts.'}
 $headers=@{Authorization="Bearer $env:GITHUB_TOKEN";Accept='application/vnd.github+json';'X-GitHub-Api-Version'='2022-11-28'}
 $base='https://api.github.com/repos/Sharnou/Sharnou-Engine'
 $run=Invoke-RestMethod -Uri "$base/actions/runs/$($script:aRun)" -Headers $headers
 if($run.id-ne $script:aRun -or $run.run_attempt-ne 1 -or $run.conclusion-ne 'success' -or $run.head_sha-ne $script:aHead -or $run.head_branch-ne 'implementation/dg-0.2c1-rea6-1b2-byte-lexer-20261208'){throw 'Exact A run identity or conclusion mismatch.'}
 $jobs=Invoke-RestMethod -Uri "$base/actions/runs/$($script:aRun)/jobs?per_page=100" -Headers $headers
 $okJobs=@($jobs.jobs|Where-Object{$_.status-eq 'completed' -and $_.conclusion-eq 'success'})
 if($okJobs.Count-ne 2){throw 'A primary and independent jobs are not both successful.'}
 $items=@(
  [pscustomobject]@{id=$script:aPrimary;name='REA6.1B.2-E3.5-A-compile-evidence';outer=$script:aPrimaryOuter;outerSize=104398;inner='REA6.1B.2-E3.5-A-Candidate.zip';innerSha=$script:aCandidate;innerSize=109238;manifest='evidence-manifest.tsv';rows=21},
  [pscustomobject]@{id=$script:aReview;name='REA6.1B.2-E3.5-A-independent-review';outer=$script:aReviewOuter;outerSize=6328;inner='REA6.1B.2-E3.5-A-independent-review.zip';innerSha=$script:aReviewZip;innerSize=6497;manifest='review-manifest.tsv';rows=3}
 )
 $got=[ordered]@{artifacts=[Collections.Generic.List[object]]::new()}
 foreach($it in $items){
  $meta=Invoke-RestMethod -Uri "$base/actions/artifacts/$($it.id)" -Headers $headers
  if($meta.id-ne $it.id -or $meta.name-ne $it.name -or $meta.size_in_bytes-ne $it.outerSize -or $meta.expired -or (($meta.digest -replace '^sha256:','') -ne $it.outer)){throw "A artifact metadata mismatch $($it.id)"}
  $file=Join-Path $EvidenceRoot ("A-$($it.id).zip")
  Invoke-WebRequest -Uri $meta.archive_download_url -Headers $headers -OutFile $file -UseBasicParsing
  [byte[]]$outer=ReadBytes $file
  if($outer.Length-ne $it.outerSize -or (HashBytes $outer)-ne $it.outer){throw "A outer artifact bytes mismatch $($it.id)"}
  $outerMap=ReadZip $outer
  if($outerMap.Count-ne 1 -or -not $outerMap.ContainsKey($it.inner)){throw "Unexpected A outer ZIP entries $($it.id)"}
  [byte[]]$inner=$outerMap[$it.inner]
  if($inner.Length-ne $it.innerSize -or (HashBytes $inner)-ne $it.innerSha){throw "A nested ZIP digest mismatch $($it.id)"}
  $map=ReadZip $inner
  $null=CheckManifest $map $it.manifest $it.rows
  if($it.id-eq $script:aPrimary){
   $report=ReadJsonBytes $map['PrimaryReport.json']
   if($report.engine_head-ne $script:aHead -or $report.compiler_head-ne $script:compiler -or $report.dll_sha256-ne $script:dllSha -or $report.dll_bytes-ne $script:dllBytes -or $report.export_name-ne $script:export -or $report.native_smoke_invocations-ne 13 -or $report.native_smoke_passed-ne 13 -or -not $report.e3_5_a_compile_pe_qualified -or -not $report.e3_5_a_native_smoke_qualified -or $report.full_221_matrix_performed){throw 'A primary report does not prove accepted bounded scope.'}
   if((HashBytes $map['SharnouRea61B2LexerResponseV1.dll'])-ne $script:dllSha){throw 'A actual DLL payload hash mismatch.'}
   $got.primary=$map;$got.primaryZip=$inner;$got.primaryReport=$report
  }else{
   $review=ReadJsonBytes $map['IndependentReview.json']
   if($review.workflow_run_id-ne $script:aRun -or $review.engine_head-ne $script:aHead -or $review.primary_candidate_zip_sha256-ne $script:aCandidate -or $review.downloaded_dll_sha256-ne $script:dllSha -or $review.downloaded_dll_bytes-ne $script:dllBytes -or $review.native_smoke_invocations-ne 13 -or $review.independent_native_smoke_replay-ne '13/13' -or $review.failed-ne 0 -or $review.full_221_matrix_performed){throw 'A independent review contents are not the accepted downloaded DLL replay.'}
   $got.review=$map;$got.reviewZip=$inner;$got.reviewReport=$review
  }
  $got.artifacts.Add([pscustomobject]@{id=$it.id;name=$it.name;outer_bytes=$outer.Length;outer_sha256=(HashBytes $outer);inner_bytes=$inner.Length;inner_sha256=(HashBytes $inner);inner_name=$it.inner})
 }
 return [pscustomobject]$got
}
function VerifyDirectoryManifest([string]$Root){
 $manifest=Join-Path $Root 'evidence-manifest.tsv'
 if(-not(Test-Path $manifest -PathType Leaf)){throw 'Phase1 directory manifest is missing.'}
 $lines=@([IO.File]::ReadAllLines($manifest)|Where-Object{$_})
 $seen=@{}
 foreach($line in $lines){
  $p=@($line -split ([string][char]9),3)
  if($p.Count-ne 3 -or $p[0]-notmatch '^[0-9a-f]{64}
 $report=ReadJson (Join-Path $Root 'Phase1Validation.json')
 $rows=VerifyDirectoryManifest $Root
 if(-not $ZipPath -or -not(Test-Path $ZipPath -PathType Leaf)){throw 'Phase1 validation ZIP package is missing.'}
 $zipMap=ReadZip (ReadBytes $ZipPath)
 $zipRows=CheckManifest $zipMap 'evidence-manifest.tsv'
 if($zipRows-ne $rows){throw 'Phase1 ZIP manifest and uploaded directory disagree.'}
 foreach($rel in $zipMap.Keys){if($rel-eq 'evidence-manifest.tsv'){continue};$path=Join-Path $Root ($rel.Replace('/',[IO.Path]::DirectorySeparatorChar));if(-not(Test-Path $path) -or -not(EqBytes ([byte[]]$zipMap[$rel]) (ReadBytes $path))){throw "Phase1 ZIP payload differs from transported folder: $rel"}}
 if($report.disposition-ne 'PASS_E3_5B_PHASE1_VALIDATION_ONLY' -or -not $report.validation_passed -or $report.native_invocations-ne 0 -or $report.engine_head-ne $script:head){throw 'Phase1 validation artifact invalid or for another head.'}
 if((HashFile (Join-Path $Root 'A-DLL.dll'))-ne $script:dllSha -or (HashFile (Join-Path $Root 'A-primary-outer.zip'))-ne $script:aPrimaryOuter -or (HashFile (Join-Path $Root 'A-review-outer.zip'))-ne $script:aReviewOuter){throw 'Phase1 A artifact bytes changed.'}
 $p=ReadZip (ReadBytes (Join-Path $Root 'A-primary-outer.zip'))
 $r=ReadZip (ReadBytes (Join-Path $Root 'A-review-outer.zip'))
 if($p.Count-ne 1 -or $r.Count-ne 1 -or (HashBytes $p['REA6.1B.2-E3.5-A-Candidate.zip'])-ne $script:aCandidate -or (HashBytes $r['REA6.1B.2-E3.5-A-independent-review.zip'])-ne $script:aReviewZip){throw 'Phase1 nested A package identities invalid.'}
 $pm=ReadZip $p['REA6.1B.2-E3.5-A-Candidate.zip'];$rm=ReadZip $r['REA6.1B.2-E3.5-A-independent-review.zip']
 $null=CheckManifest $pm 'evidence-manifest.tsv' 21;$null=CheckManifest $rm 'review-manifest.tsv' 3
 if((HashBytes $pm['SharnouRea61B2LexerResponseV1.dll'])-ne $script:dllSha -or -not(EqBytes $pm['SharnouRea61B2LexerResponseV1.dll'] (ReadBytes (Join-Path $Root 'A-DLL.dll')))){throw 'Phase1 exact A DLL not preserved.'}
 return $report
}
function CreateClosedPackage([string]$Root,[string]$ZipPath){
 $manifest=Join-Path $Root 'evidence-manifest.tsv';if(Test-Path $manifest){Remove-Item $manifest -Force}
 $prefix=$Root.TrimEnd([char[]]@('\','/'))+[IO.Path]::DirectorySeparatorChar;$rows=[Collections.Generic.List[string]]::new()
 foreach($f in (Get-ChildItem -LiteralPath $Root -File -Recurse|Sort-Object FullName)){
  if($f.FullName-eq $manifest){continue};$rel=$f.FullName.Substring($prefix.Length).Replace('\','/')
  if($rel.StartsWith('/') -or @($rel.Split('/')|Where-Object{$_-eq '..'}).Count){throw "Unsafe path $rel"}
  $rows.Add(('{0}{1}{2}{1}{3}' -f (HashFile $f.FullName),[char]9,$f.Length,$rel))
 }
 [IO.File]::WriteAllLines($manifest,[string[]]$rows.ToArray(),$utf8)
 if(Test-Path $ZipPath){Remove-Item $ZipPath -Force}
 [IO.Compression.ZipFile]::CreateFromDirectory($Root,$ZipPath,[IO.Compression.CompressionLevel]::Optimal,$false)
 $map=ReadZip (ReadBytes $ZipPath);$n=CheckManifest $map 'evidence-manifest.tsv' $rows.Count
 return [pscustomobject]@{path=$ZipPath;bytes=(Get-Item $ZipPath).Length;sha256=(HashFile $ZipPath);manifest_rows=$n}
}
function ValidateDelegate{
 $dt=NewDelegateType;$params=$dt.GetMethod('Invoke').GetParameters()
 Check 'ABI delegate has Int32 return and exact [IntPtr,u32,IntPtr,u32] parameters' ($dt.GetMethod('Invoke').ReturnType-eq [int] -and $params.Count-eq 4 -and $params[0].ParameterType-eq [IntPtr] -and $params[1].ParameterType-eq [UInt32] -and $params[2].ParameterType-eq [IntPtr] -and $params[3].ParameterType-eq [UInt32])
 $one=NewGuardedSpan ([byte[]]@(1)) 1 $true;$two=NewGuardedSpan ([byte[]]::new(0)) 60 $false
 $a=[uint64]$one.data.ToInt64();$b=[uint64]$two.data.ToInt64()
 Check 'Non-null Win64 probe pointers are above 4 GiB and allocation ranges disjoint' ($a-gt 4294967295 -and $b-gt 4294967295 -and ($one.base.ToInt64()+$one.size-le $two.base.ToInt64() -or $two.base.ToInt64()+$two.size-le $one.base.ToInt64()))
 foreach($v in $script:allocations){[Runtime.InteropServices.Marshal]::FreeHGlobal($v.base)};$script:allocations.Clear()
}
function VerifyPhase1Inputs([string]$Root,[string]$ZipPath){
 foreach($f in @('A-primary-outer.zip','A-review-outer.zip','A-candidate.zip','A-review.zip','A-DLL.dll','A-PrimaryReport.json','A-IndependentReview.json','A-pe-audit.json','A-unwind-audit.json','A-source.sharnou','Phase1Validation.json','frozen-input-identities.json','projection-overlay-register.json','prepared-221-call-matrix.json')){
  if(-not(Test-Path (Join-Path $Root $f) -PathType Leaf)){throw "Phase1 file missing: $f"}
 }
 $null=VerifyPhase1 $Root $ZipPath
}
function RunValidate{
 VerifyPlatform
 New-Item -ItemType Directory -Path $EvidenceRoot -Force|Out-Null
 $identity=VerifyEnginePins
 $a=GetAInputs
 $root=Join-Path $EvidenceRoot 'phase1';if(Test-Path $root){Remove-Item $root -Recurse -Force};New-Item -ItemType Directory -Path $root -Force|Out-Null
 Copy-Item (Join-Path $EvidenceRoot "A-$($script:aPrimary).zip") (Join-Path $root 'A-primary-outer.zip')
 Copy-Item (Join-Path $EvidenceRoot "A-$($script:aReview).zip") (Join-Path $root 'A-review-outer.zip')
 WriteBytes (Join-Path $root 'A-candidate.zip') $a.primaryZip
 WriteBytes (Join-Path $root 'A-review.zip') $a.reviewZip
 WriteBytes (Join-Path $root 'A-DLL.dll') $a.primary['SharnouRea61B2LexerResponseV1.dll']
 WriteBytes (Join-Path $root 'A-PrimaryReport.json') $a.primary['PrimaryReport.json']
 WriteBytes (Join-Path $root 'A-IndependentReview.json') $a.review['IndependentReview.json']
 WriteBytes (Join-Path $root 'A-pe-audit.json') $a.primary['pe-audit.json']
 WriteBytes (Join-Path $root 'A-unwind-audit.json') $a.primary['unwind-audit.json']
 WriteBytes (Join-Path $root 'A-source.sharnou') $a.primary['REA6.1B.2-E3.5-Lexer-Response-Probe.sharnou']
 Check 'A primary 21-row and reviewer 3-row closed manifests independently verified' ($a.primary.ContainsKey('evidence-manifest.tsv') -and $a.review.ContainsKey('review-manifest.tsv'))
 Check 'Exact accepted A DLL identity verified' ((HashFile (Join-Path $root 'A-DLL.dll'))-eq $script:dllSha)
 $matrix=BuildAllCases $root
 Check 'E3 event-corpus reconstruction produces 81 rows, 80 raw inputs, nine overlays and 267 tokens' ($matrix.projection.cases.Count-eq 81 -and $matrix.projection.overlays.Count-eq 9 -and $matrix.projection.success-eq 54 -and $matrix.projection.diagnostics-eq 27 -and $matrix.projection.records-eq 267)
 Check 'B.2 corpus expands to 22 normative vectors' (@($matrix.cases|Where-Object{$_.lane-eq 'B2'}).Count-eq 44)
 Check 'Runner validates full 221-call plan without making native calls' ($matrix.cases.Count-eq 221)
 ValidateDelegate
 $dry=Join-Path $EvidenceRoot 'dry';if(Test-Path $dry){Remove-Item $dry -Recurse -Force};New-Item -ItemType Directory -Path $dry -Force|Out-Null
 WriteBytes (Join-Path $dry 'manifest-probe.txt') ([Text.Encoding]::UTF8.GetBytes('closed package probe'))
 $dryZip=Join-Path $EvidenceRoot 'dry.zip';$dryResult=CreateClosedPackage $dry $dryZip
 Check 'Evidence package creation, round-trip and closed manifest validated' ($dryResult.manifest_rows-eq 1)
 WriteJson (Join-Path $root 'frozen-input-identities.json') $identity
 WriteJson (Join-Path $root 'projection-overlay-register.json') $matrix.projection.overlays
 $summary=@($matrix.cases|ForEach-Object{[pscustomobject]@{lane=$_.lane;case_id=$_.case_id;mode=$_.mode;input_path=$_.input_path;input_sha256=$_.input_sha256;input_bytes=$_.input_length;capacity=$_.capacity;expected_return=$_.expected_return;expected_header_fields=$_.expected_header_fields;expected_token_count=$_.expected_token_count;expected_token_sha256=$_.expected_token_sha256;expected_written_length=$_.expected_written_length}})
 WriteJson (Join-Path $root 'prepared-221-call-matrix.json') $summary
 $report=[ordered]@{schema='rea61b2-e35b-phase1-validation/1';disposition='PASS_E3_5B_PHASE1_VALIDATION_ONLY';validation_passed=$true;engine_head=$script:head;accepted_a_head=$script:aHead;compiler_head=$identity.compiler_head;a_run_id=$script:aRun;a_primary_artifact_id=$script:aPrimary;a_independent_review_artifact_id=$script:aReview;a_primary_outer_sha256=$script:aPrimaryOuter;a_review_outer_sha256=$script:aReviewOuter;a_candidate_sha256=$script:aCandidate;a_review_package_sha256=$script:aReviewZip;a_dll_sha256=$script:dllSha;a_dll_bytes=$script:dllBytes;primary_manifest_rows=21;review_manifest_rows=3;projection_rows=81;projection_unique_raw=80;overlays=9;projection_success=54;projection_diagnostics=27;projection_token_records=267;b2_vectors=22;native_calls_planned=221;native_invocations=0;checks=$script:checks.ToArray();check_count=$script:checks.Count;passed=@($script:checks|Where-Object{$_.passed}).Count;failed=0;package_dry_run=$dryResult}
 WriteJson (Join-Path $root 'Phase1Validation.json') $report
 $phase1Zip=Join-Path $EvidenceRoot 'REA6.1B.2-E3.5-B-Phase1-Validation.zip'
 $phase1Package=CreateClosedPackage $root $phase1Zip
 Write-Host "E3.5-B PHASE 1 PASS: runner and workflow inputs validated; native_invocations=0."
}
function RunExecute{
 VerifyPlatform
 if(-not $ValidatedRoot){throw 'Execute requires ValidatedRoot.'}
 VerifyPhase1Inputs $ValidatedRoot $Phase1Package
 $identity=VerifyEnginePins
 $candidate=Join-Path $EvidenceRoot 'candidate';if(Test-Path $candidate){Remove-Item $candidate -Recurse -Force};New-Item -ItemType Directory -Path $candidate -Force|Out-Null
 Get-ChildItem -LiteralPath $ValidatedRoot -File -Recurse|ForEach-Object{$rel=$_.FullName.Substring($ValidatedRoot.TrimEnd('\').Length).TrimStart('\');$dst=Join-Path $candidate $rel;New-Item -ItemType Directory -Path (Split-Path -Parent $dst) -Force|Out-Null;Copy-Item $_.FullName $dst}
 if((HashFile (Join-Path $candidate 'A-DLL.dll'))-ne $script:dllSha){throw 'A DLL changed during phase1-to-phase2 handoff.'}
 RunSuite 'pe-dll-exports' 'Tests/Test-PeDllExports.ps1' 26 $CompilerRoot $candidate
 RunSuite 'pe-dll-host-invocation' 'Tests/Test-PeDllHostInvocation.ps1' 33 $CompilerRoot $candidate
 RunSuite 'string-pointer-length-abi' 'Tests/Test-StringPointerLengthAbi.ps1' 11 $CompilerRoot $candidate
 RunSuite 'stage7a' 'Test.ps1' 23 $CompilerRoot $candidate
 $total=0;foreach($s in $script:suites){$total+=$s.passed}
 Check 'Pinned Compiler regression suites pass exactly 93/93' ($total-eq 93 -and $script:suites.Count-eq 4) "$total/93"
 $matrix=BuildAllCases $candidate
 WriteJson (Join-Path $candidate 'projection-overlay-reconstruction.json') $matrix.projection.overlays
 $script:interop=NewInterop;$dt=NewDelegateType
 $script:module=[IntPtr]$script:interop.GetMethod('LoadLibraryW').Invoke($null,[object[]]@((Join-Path $candidate 'A-DLL.dll')))
 if($script:module-eq [IntPtr]::Zero){throw 'LoadLibraryW failed on exact A DLL.'}
 $addr=[IntPtr]$script:interop.GetMethod('GetProcAddress').Invoke($null,[object[]]@($script:module,$script:export))
 if($addr-eq [IntPtr]::Zero){throw 'Required Sharnou export missing from exact A DLL.'}
 $script:delegate=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($addr,$dt)
 Check 'Loaded exact A DLL and resolved named native export' ($script:module-ne [IntPtr]::Zero -and $addr-ne [IntPtr]::Zero)
 $idx=0;foreach($c in $matrix.cases){$idx++;$row=InvokeCase $c $idx $candidate;$script:ledger.Add($row)}
 Check 'Exactly 221 native calls passed' ($idx-eq 221 -and $script:ledger.Count-eq 221)
 Check 'No pointer/source/guard/tail failures in any call' (@($script:ledger|Where-Object{-not $_.passed -or -not $_.source_immutable -or -not $_.input_guard_preserved -or -not $_.output_guard_preserved -or -not $_.unused_output_tail_untouched}).Count-eq 0)
 $allAddresses=@(@($script:ledger|ForEach-Object{$_.input_pointer,$_.output_pointer}|Where-Object{$_-ne 'NULL'})|Sort-Object -Unique)
 $expectedAddresses=@($script:ledger|Where-Object{$_.input_pointer-ne 'NULL'}).Count+@($script:ledger|Where-Object{$_.output_pointer-ne 'NULL'}).Count
 Check 'Every non-null pointer belongs to a fresh allocation' ($allAddresses.Count-eq $expectedAddresses) "unique=$($allAddresses.Count) expected=$expectedAddresses"
 WriteJson (Join-Path $candidate 'native-call-ledger.json') $script:ledger.ToArray()
 WriteJson (Join-Path $candidate 'compiler-suite-results.json') $script:suites.ToArray()
 $report=[ordered]@{schema='rea61b2-e35b-primary-report/1';disposition='PASS_E3_5B_PRIMARY_PENDING_DOWNLOADED_PACKAGE_INSPECTION';engine_head=$script:head;accepted_a_head=$script:aHead;e34_anchor=$script:e34;compiler_head=$identity.compiler_head;runner_os='Windows Server 2022';runner_build=[Environment]::OSVersion.Version.Build;architecture='AMD64';is_64bit_process=[Environment]::Is64BitProcess;a_run_id=$script:aRun;a_primary_artifact_id=$script:aPrimary;a_independent_review_artifact_id=$script:aReview;dll_sha256=(HashFile (Join-Path $candidate 'A-DLL.dll'));dll_bytes=(Get-Item (Join-Path $candidate 'A-DLL.dll')).Length;export=$script:export;compiler_regressions='93/93';native_execution_performed=$true;normative_calls=44;projection_calls=162;boundary_calls=15;native_invocations=$script:ledger.Count;projection_rows=81;projection_unique_raw=80;overlay_count=9;projection_success=54;projection_diagnostics=27;projection_tokens=267;checks=$script:checks.ToArray();check_count=$script:checks.Count;passed=@($script:checks|Where-Object{$_.passed}).Count;failed=0;e3_5_b_primary_qualified=$false;e3_5_accepted=$false;e3_aggregate_accepted=$false;e4_authorized=$false}
 WriteJson (Join-Path $candidate 'PrimaryReport.json') $report
 $zip=Join-Path $EvidenceRoot 'REA6.1B.2-E3.5-Candidate.zip';$pkg=CreateClosedPackage $candidate $zip
 Write-Host "E3.5-B PRIMARY PHASE 2 PASS: 221/221; candidate SHA256=$($pkg.sha256); manifest_rows=$($pkg.manifest_rows)"
}
function InspectCall($Entry,$Case,[string]$Root){
 if($Entry.lane-ne $Case.lane -or $Entry.case_id-ne $Case.case_id -or $Entry.mode-ne $Case.mode -or $Entry.input_sha256-ne $Case.input_sha256 -or $Entry.input_path-ne $Case.input_path){throw "Ledger identity mismatch: $($Entry.index)"}
 if($Entry.transport_return-ne $Case.expected_return -or $Entry.expected_transport_return-ne $Case.expected_return -or $Entry.output_capacity-ne $Case.capacity -or -not $Entry.passed -or -not $Entry.source_immutable -or -not $Entry.input_guard_preserved -or -not $Entry.output_guard_preserved -or -not $Entry.unused_output_tail_untouched -or -not $Entry.input_output_ranges_disjoint){throw "Call status/invariant mismatch $($Entry.index)"}
 if(($Entry.input_pointer-ne 'NULL' -and -not $Entry.input_pointer_above_4gib) -or ($Entry.output_pointer-ne 'NULL' -and -not $Entry.output_pointer_above_4gib)){throw "Low pointer in ledger $($Entry.index)"}
 $srcPath=Join-Path $Root ($Case.input_path.Replace('/',[IO.Path]::DirectorySeparatorChar))
 if(-not(Test-Path $srcPath) -or (HashFile $srcPath)-ne $Case.input_sha256){throw "Input bytes mismatch $($Entry.index)"}
 $outPath=Join-Path $Root ($Entry.output_path.Replace('/',[IO.Path]::DirectorySeparatorChar))
 if(-not(Test-Path $outPath) -or (HashFile $outPath)-ne $Entry.output_sha256){throw "Response evidence file mismatch $($Entry.index)"}
 [byte[]]$actual=ReadBytes $outPath
 if($actual.Length-ne $Case.capacity -or $Entry.output_file_bytes-ne $actual.Length){throw "Response allocation size mismatch $($Entry.index)"}
 for($i=$Case.expected_written_length;$i-lt $actual.Length;$i++){if($actual[$i]-ne 0xA5){throw "Output tail sentinel mismatch $($Entry.index)"}}
 if($Case.expected_class-eq 'no-write'){
  if(@($actual|Where-Object{$_-ne 0xA5}).Count-gt 0){throw "No-write call changed output $($Entry.index)"}
 }elseif($Case.expected_class-eq 'b2_success'){
  [uint32[]]$h=ReadHeader $actual
  if(($h-join ',')-ne ($Case.expected_header_fields-join ',') -or $h[3]-ne $Case.expected_token_count){throw "B2 response header mismatch $($Entry.index)"}
  [byte[]]$records=[byte[]]::new([int]$h[3]*24);[Array]::Copy($actual,36,$records,0,$records.Length)
  if((HashBytes $records)-ne $Case.expected_token_sha256 -or (HashBytes $records)-ne $Entry.actual_token_sha256 -or $actual.Length-ne (36+$records.Length)){throw "B2 24-byte token record digest mismatch $($Entry.index)"}
 }elseif($Case.expected_written_length-gt 0){
  [byte[]]$prefix=[byte[]]::new($Case.expected_written_length);[Array]::Copy($actual,0,$prefix,0,$prefix.Length)
  if(-not(EqBytes $prefix $Case.expected_written_bytes)){throw "Native bytes diverge from reconstructed expected response $($Entry.index)"}
  if($prefix.Length-ge 36){[uint32[]]$h=ReadHeader $prefix;if(($h-join ',')-ne ($Case.expected_header_fields-join ',')){throw "Header mismatch $($Entry.index)"}}
 }
 return $true
}
function RunInspect{
 if(-not $PackageZip -or -not(Test-Path $PackageZip -PathType Leaf)){throw 'Downloaded B candidate ZIP is missing.'}
 $bytes=ReadBytes $PackageZip;$map=ReadZip $bytes;$manifestRows=CheckManifest $map 'evidence-manifest.tsv'
 $root=Join-Path $EvidenceRoot 'inspection';if(Test-Path $root){Remove-Item $root -Recurse -Force};New-Item -ItemType Directory -Path $root -Force|Out-Null;WriteMap $map $root
 $report=ReadJson (Join-Path $root 'PrimaryReport.json')
 if($report.engine_head-ne $script:head -or $report.native_invocations-ne 221 -or -not $report.native_execution_performed -or $report.failed-ne 0 -or $report.compiler_regressions-ne '93/93'){throw 'Candidate report does not match exact-head 221-call qualification.'}
 if($report.dll_sha256-ne $script:dllSha -or $report.dll_bytes-ne $script:dllBytes -or (HashFile (Join-Path $root 'A-DLL.dll'))-ne $script:dllSha){throw 'Downloaded candidate DLL is not byte-identical to A.'}
 if((HashFile (Join-Path $root 'A-primary-outer.zip'))-ne $script:aPrimaryOuter -or (HashFile (Join-Path $root 'A-review-outer.zip'))-ne $script:aReviewOuter){throw 'Candidate carries altered A artifacts.'}
 $null=VerifyEnginePins
 $temp=Join-Path $EvidenceRoot 'expected-reconstruction';if(Test-Path $temp){Remove-Item $temp -Recurse -Force};New-Item -ItemType Directory -Path $temp -Force|Out-Null
 $matrix=BuildAllCases $temp
 $ledger=ReadJson (Join-Path $root 'native-call-ledger.json')
 if($ledger.Count-ne 221){throw "Call ledger does not contain 221 rows: $($ledger.Count)"}
 $expected=@{};foreach($c in $matrix.cases){$expected["$($c.lane)|$($c.case_id)|$($c.mode)"]=$c}
 $seen=@{}
 foreach($row in $ledger){
  $key="$($row.lane)|$($row.case_id)|$($row.mode)"
  if($seen.ContainsKey($key) -or -not $expected.ContainsKey($key)){throw "Duplicate/unexpected call ledger key $key"}
  $seen[$key]=$true
  $null=InspectCall $row $expected[$key] $root
 }
 if($seen.Count-ne 221){throw 'Not every required invocation has been inspected.'}
 $b2=@($ledger|Where-Object{$_.lane-eq 'B2'}).Count;$pr=@($ledger|Where-Object{$_.lane-eq 'PROJECTION'}).Count;$bd=@($ledger|Where-Object{$_.lane-eq 'BOUNDARY'}).Count
 if($b2-ne 44 -or $pr-ne 162 -or $bd-ne 15){throw "Lane split wrong: $b2/$pr/$bd"}
 $ptrs=@(@($ledger|ForEach-Object{$_.input_pointer,$_.output_pointer}|Where-Object{$_-ne 'NULL'})|Sort-Object -Unique)
 $expectedPtrs=@($ledger|Where-Object{$_.input_pointer-ne 'NULL'}).Count+@($ledger|Where-Object{$_.output_pointer-ne 'NULL'}).Count
 if($ptrs.Count-ne $expectedPtrs){throw 'Pointer addresses were reused across B invocation set.'}
 $final=[ordered]@{schema='rea61b2-e35b-downloaded-inspection/1';disposition='ACCEPT_E3_5B_PRIMARY_LANE';engine_head=$script:head;package_sha256=(HashBytes $bytes);package_bytes=$bytes.Length;manifest_rows=$manifestRows;dll_sha256=$script:dllSha;dll_bytes=$script:dllBytes;native_invocations=221;normative_calls=$b2;projection_calls=$pr;boundary_calls=$bd;unique_pointer_allocations=$ptrs.Count;checks=@('Exact B SHA and closed manifest','Actual downloaded DLL identical to A','221/221 raw output files and ledger rows reconciled','44 B2 calls checked against normative corpus digests','162 projection calls checked against reconstructed original events and overlays','15 transport/resource boundary calls checked','Pointer/source/guard/tail evidence checked');check_count=7;passed=7;failed=0;e3_5_b_primary_qualified=$true;e3_5_accepted=$false;e3_aggregate_accepted=$false;e4_authorized=$false;next_gate='E3.5-C independent downloaded-package 221-call replay'}
 WriteJson (Join-Path $EvidenceRoot 'E3.5-B-Downloaded-Package-Inspection.json') $final
 Write-Host "E3.5-B ACCEPT: exact downloaded package inspection passed 221/221; manifest=$manifestRows; DLL=$script:dllSha"
}
try{
 New-Item -ItemType Directory -Path $EvidenceRoot -Force|Out-Null
 if($Phase-eq 'Validate'){RunValidate}
 elseif($Phase-eq 'Execute'){RunExecute}
 elseif($Phase-eq 'Inspect'){RunInspect}
}catch{
 $failure=[ordered]@{schema='rea61b2-e35b-runner-failure/1';phase=$Phase;disposition='REVISE_OR_DEFER';error=[string]$_.Exception.Message;exception_type=$_.Exception.GetType().FullName;line=[int]$_.InvocationInfo.ScriptLineNumber;engine_head=$script:head;native_invocations=$script:ledger.Count;checks=$script:checks.ToArray();failed=1}
 try{WriteJson (Join-Path $EvidenceRoot "$Phase-Failure.json") $failure}catch{}
 Write-Error ("E3.5-B $Phase failed: "+$_.Exception.Message)
 exit 1
}finally{
 if($script:module-ne [IntPtr]::Zero -and $script:interop){try{$null=$script:interop.GetMethod('FreeLibrary').Invoke($null,[object[]]@($script:module))}catch{}}
 foreach($v in $script:allocations){try{[Runtime.InteropServices.Marshal]::FreeHGlobal($v.base)}catch{}}
} -or $p[1]-notmatch '^\d+
 $report=ReadJson (Join-Path $Root 'Phase1Validation.json')
 if($report.disposition-ne 'PASS_E3_5B_PHASE1_VALIDATION_ONLY' -or -not $report.validation_passed -or $report.native_invocations-ne 0 -or $report.engine_head-ne $script:head){throw 'Phase1 validation artifact invalid or for another head.'}
 if((HashFile (Join-Path $Root 'A-DLL.dll'))-ne $script:dllSha -or (HashFile (Join-Path $Root 'A-primary-outer.zip'))-ne $script:aPrimaryOuter -or (HashFile (Join-Path $Root 'A-review-outer.zip'))-ne $script:aReviewOuter){throw 'Phase1 A artifact bytes changed.'}
 $p=ReadZip (ReadBytes (Join-Path $Root 'A-primary-outer.zip'))
 $r=ReadZip (ReadBytes (Join-Path $Root 'A-review-outer.zip'))
 if($p.Count-ne 1 -or $r.Count-ne 1 -or (HashBytes $p['REA6.1B.2-E3.5-A-Candidate.zip'])-ne $script:aCandidate -or (HashBytes $r['REA6.1B.2-E3.5-A-independent-review.zip'])-ne $script:aReviewZip){throw 'Phase1 nested A package identities invalid.'}
 $pm=ReadZip $p['REA6.1B.2-E3.5-A-Candidate.zip'];$rm=ReadZip $r['REA6.1B.2-E3.5-A-independent-review.zip']
 $null=CheckManifest $pm 'evidence-manifest.tsv' 21;$null=CheckManifest $rm 'review-manifest.tsv' 3
 if((HashBytes $pm['SharnouRea61B2LexerResponseV1.dll'])-ne $script:dllSha -or -not(EqBytes $pm['SharnouRea61B2LexerResponseV1.dll'] (ReadBytes (Join-Path $Root 'A-DLL.dll')))){throw 'Phase1 exact A DLL not preserved.'}
 return $report
}
function CreateClosedPackage([string]$Root,[string]$ZipPath){
 $manifest=Join-Path $Root 'evidence-manifest.tsv';if(Test-Path $manifest){Remove-Item $manifest -Force}
 $prefix=$Root.TrimEnd([char[]]@('\','/'))+[IO.Path]::DirectorySeparatorChar;$rows=[Collections.Generic.List[string]]::new()
 foreach($f in (Get-ChildItem -LiteralPath $Root -File -Recurse|Sort-Object FullName)){
  if($f.FullName-eq $manifest){continue};$rel=$f.FullName.Substring($prefix.Length).Replace('\','/')
  if($rel.StartsWith('/') -or @($rel.Split('/')|Where-Object{$_-eq '..'}).Count){throw "Unsafe path $rel"}
  $rows.Add(('{0}{1}{2}{1}{3}' -f (HashFile $f.FullName),[char]9,$f.Length,$rel))
 }
 [IO.File]::WriteAllLines($manifest,[string[]]$rows.ToArray(),$utf8)
 if(Test-Path $ZipPath){Remove-Item $ZipPath -Force}
 [IO.Compression.ZipFile]::CreateFromDirectory($Root,$ZipPath,[IO.Compression.CompressionLevel]::Optimal,$false)
 $map=ReadZip (ReadBytes $ZipPath);$n=CheckManifest $map 'evidence-manifest.tsv' $rows.Count
 return [pscustomobject]@{path=$ZipPath;bytes=(Get-Item $ZipPath).Length;sha256=(HashFile $ZipPath);manifest_rows=$n}
}
function ValidateDelegate{
 $dt=NewDelegateType;$params=$dt.GetMethod('Invoke').GetParameters()
 Check 'ABI delegate has Int32 return and exact [IntPtr,u32,IntPtr,u32] parameters' ($dt.GetMethod('Invoke').ReturnType-eq [int] -and $params.Count-eq 4 -and $params[0].ParameterType-eq [IntPtr] -and $params[1].ParameterType-eq [UInt32] -and $params[2].ParameterType-eq [IntPtr] -and $params[3].ParameterType-eq [UInt32])
 $one=NewGuardedSpan ([byte[]]@(1)) 1 $true;$two=NewGuardedSpan ([byte[]]::new(0)) 60 $false
 $a=[uint64]$one.data.ToInt64();$b=[uint64]$two.data.ToInt64()
 Check 'Non-null Win64 probe pointers are above 4 GiB and allocation ranges disjoint' ($a-gt 4294967295 -and $b-gt 4294967295 -and ($one.base.ToInt64()+$one.size-le $two.base.ToInt64() -or $two.base.ToInt64()+$two.size-le $one.base.ToInt64()))
 foreach($v in $script:allocations){[Runtime.InteropServices.Marshal]::FreeHGlobal($v.base)};$script:allocations.Clear()
}
function VerifyPhase1Inputs([string]$Root){
 foreach($f in @('A-primary-outer.zip','A-review-outer.zip','A-candidate.zip','A-review.zip','A-DLL.dll','A-PrimaryReport.json','A-IndependentReview.json','A-pe-audit.json','A-unwind-audit.json','A-source.sharnou','Phase1Validation.json','frozen-input-identities.json','projection-overlay-register.json','prepared-221-call-matrix.json')){
  if(-not(Test-Path (Join-Path $Root $f) -PathType Leaf)){throw "Phase1 file missing: $f"}
 }
 $null=VerifyPhase1 $Root
}
function RunValidate{
 VerifyPlatform
 New-Item -ItemType Directory -Path $EvidenceRoot -Force|Out-Null
 $identity=VerifyEnginePins
 $a=GetAInputs
 $root=Join-Path $EvidenceRoot 'phase1';if(Test-Path $root){Remove-Item $root -Recurse -Force};New-Item -ItemType Directory -Path $root -Force|Out-Null
 Copy-Item (Join-Path $EvidenceRoot "A-$($script:aPrimary).zip") (Join-Path $root 'A-primary-outer.zip')
 Copy-Item (Join-Path $EvidenceRoot "A-$($script:aReview).zip") (Join-Path $root 'A-review-outer.zip')
 WriteBytes (Join-Path $root 'A-candidate.zip') $a.primaryZip
 WriteBytes (Join-Path $root 'A-review.zip') $a.reviewZip
 WriteBytes (Join-Path $root 'A-DLL.dll') $a.primary['SharnouRea61B2LexerResponseV1.dll']
 WriteBytes (Join-Path $root 'A-PrimaryReport.json') $a.primary['PrimaryReport.json']
 WriteBytes (Join-Path $root 'A-IndependentReview.json') $a.review['IndependentReview.json']
 WriteBytes (Join-Path $root 'A-pe-audit.json') $a.primary['pe-audit.json']
 WriteBytes (Join-Path $root 'A-unwind-audit.json') $a.primary['unwind-audit.json']
 WriteBytes (Join-Path $root 'A-source.sharnou') $a.primary['REA6.1B.2-E3.5-Lexer-Response-Probe.sharnou']
 Check 'A primary 21-row and reviewer 3-row closed manifests independently verified' ($a.primary.ContainsKey('evidence-manifest.tsv') -and $a.review.ContainsKey('review-manifest.tsv'))
 Check 'Exact accepted A DLL identity verified' ((HashFile (Join-Path $root 'A-DLL.dll'))-eq $script:dllSha)
 $matrix=BuildAllCases $root
 Check 'E3 event-corpus reconstruction produces 81 rows, 80 raw inputs, nine overlays and 267 tokens' ($matrix.projection.cases.Count-eq 81 -and $matrix.projection.overlays.Count-eq 9 -and $matrix.projection.success-eq 54 -and $matrix.projection.diagnostics-eq 27 -and $matrix.projection.records-eq 267)
 Check 'B.2 corpus expands to 22 normative vectors' (@($matrix.cases|Where-Object{$_.lane-eq 'B2'}).Count-eq 44)
 Check 'Runner validates full 221-call plan without making native calls' ($matrix.cases.Count-eq 221)
 ValidateDelegate
 $dry=Join-Path $EvidenceRoot 'dry';if(Test-Path $dry){Remove-Item $dry -Recurse -Force};New-Item -ItemType Directory -Path $dry -Force|Out-Null
 WriteBytes (Join-Path $dry 'manifest-probe.txt') ([Text.Encoding]::UTF8.GetBytes('closed package probe'))
 $dryZip=Join-Path $EvidenceRoot 'dry.zip';$dryResult=CreateClosedPackage $dry $dryZip
 Check 'Evidence package creation, round-trip and closed manifest validated' ($dryResult.manifest_rows-eq 1)
 WriteJson (Join-Path $root 'frozen-input-identities.json') $identity
 WriteJson (Join-Path $root 'projection-overlay-register.json') $matrix.projection.overlays
 $summary=@($matrix.cases|ForEach-Object{[pscustomobject]@{lane=$_.lane;case_id=$_.case_id;mode=$_.mode;input_path=$_.input_path;input_sha256=$_.input_sha256;input_bytes=$_.input_length;capacity=$_.capacity;expected_return=$_.expected_return;expected_header_fields=$_.expected_header_fields;expected_token_count=$_.expected_token_count;expected_token_sha256=$_.expected_token_sha256;expected_written_length=$_.expected_written_length}})
 WriteJson (Join-Path $root 'prepared-221-call-matrix.json') $summary
 $report=[ordered]@{schema='rea61b2-e35b-phase1-validation/1';disposition='PASS_E3_5B_PHASE1_VALIDATION_ONLY';validation_passed=$true;engine_head=$script:head;accepted_a_head=$script:aHead;compiler_head=$identity.compiler_head;a_run_id=$script:aRun;a_primary_artifact_id=$script:aPrimary;a_independent_review_artifact_id=$script:aReview;a_primary_outer_sha256=$script:aPrimaryOuter;a_review_outer_sha256=$script:aReviewOuter;a_candidate_sha256=$script:aCandidate;a_review_package_sha256=$script:aReviewZip;a_dll_sha256=$script:dllSha;a_dll_bytes=$script:dllBytes;primary_manifest_rows=21;review_manifest_rows=3;projection_rows=81;projection_unique_raw=80;overlays=9;projection_success=54;projection_diagnostics=27;projection_token_records=267;b2_vectors=22;native_calls_planned=221;native_invocations=0;checks=$script:checks.ToArray();check_count=$script:checks.Count;passed=@($script:checks|Where-Object{$_.passed}).Count;failed=0;package_dry_run=$dryResult}
 WriteJson (Join-Path $root 'Phase1Validation.json') $report
 Write-Host "E3.5-B PHASE 1 PASS: runner and workflow inputs validated; native_invocations=0."
}
function RunExecute{
 VerifyPlatform
 if(-not $ValidatedRoot){throw 'Execute requires ValidatedRoot.'}
 VerifyPhase1Inputs $ValidatedRoot
 $identity=VerifyEnginePins
 $candidate=Join-Path $EvidenceRoot 'candidate';if(Test-Path $candidate){Remove-Item $candidate -Recurse -Force};New-Item -ItemType Directory -Path $candidate -Force|Out-Null
 Get-ChildItem -LiteralPath $ValidatedRoot -File -Recurse|ForEach-Object{$rel=$_.FullName.Substring($ValidatedRoot.TrimEnd('\').Length).TrimStart('\');$dst=Join-Path $candidate $rel;New-Item -ItemType Directory -Path (Split-Path -Parent $dst) -Force|Out-Null;Copy-Item $_.FullName $dst}
 if((HashFile (Join-Path $candidate 'A-DLL.dll'))-ne $script:dllSha){throw 'A DLL changed during phase1-to-phase2 handoff.'}
 RunSuite 'pe-dll-exports' 'Tests/Test-PeDllExports.ps1' 26 $CompilerRoot $candidate
 RunSuite 'pe-dll-host-invocation' 'Tests/Test-PeDllHostInvocation.ps1' 33 $CompilerRoot $candidate
 RunSuite 'string-pointer-length-abi' 'Tests/Test-StringPointerLengthAbi.ps1' 11 $CompilerRoot $candidate
 RunSuite 'stage7a' 'Test.ps1' 23 $CompilerRoot $candidate
 $total=0;foreach($s in $script:suites){$total+=$s.passed}
 Check 'Pinned Compiler regression suites pass exactly 93/93' ($total-eq 93 -and $script:suites.Count-eq 4) "$total/93"
 $matrix=BuildAllCases $candidate
 WriteJson (Join-Path $candidate 'projection-overlay-reconstruction.json') $matrix.projection.overlays
 $script:interop=NewInterop;$dt=NewDelegateType
 $script:module=[IntPtr]$script:interop.GetMethod('LoadLibraryW').Invoke($null,[object[]]@((Join-Path $candidate 'A-DLL.dll')))
 if($script:module-eq [IntPtr]::Zero){throw 'LoadLibraryW failed on exact A DLL.'}
 $addr=[IntPtr]$script:interop.GetMethod('GetProcAddress').Invoke($null,[object[]]@($script:module,$script:export))
 if($addr-eq [IntPtr]::Zero){throw 'Required Sharnou export missing from exact A DLL.'}
 $script:delegate=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($addr,$dt)
 Check 'Loaded exact A DLL and resolved named native export' ($script:module-ne [IntPtr]::Zero -and $addr-ne [IntPtr]::Zero)
 $idx=0;foreach($c in $matrix.cases){$idx++;$row=InvokeCase $c $idx $candidate;$script:ledger.Add($row)}
 Check 'Exactly 221 native calls passed' ($idx-eq 221 -and $script:ledger.Count-eq 221)
 Check 'No pointer/source/guard/tail failures in any call' (@($script:ledger|Where-Object{-not $_.passed -or -not $_.source_immutable -or -not $_.input_guard_preserved -or -not $_.output_guard_preserved -or -not $_.unused_output_tail_untouched}).Count-eq 0)
 $allAddresses=@(@($script:ledger|ForEach-Object{$_.input_pointer,$_.output_pointer}|Where-Object{$_-ne 'NULL'})|Sort-Object -Unique)
 $expectedAddresses=@($script:ledger|Where-Object{$_.input_pointer-ne 'NULL'}).Count+@($script:ledger|Where-Object{$_.output_pointer-ne 'NULL'}).Count
 Check 'Every non-null pointer belongs to a fresh allocation' ($allAddresses.Count-eq $expectedAddresses) "unique=$($allAddresses.Count) expected=$expectedAddresses"
 WriteJson (Join-Path $candidate 'native-call-ledger.json') $script:ledger.ToArray()
 WriteJson (Join-Path $candidate 'compiler-suite-results.json') $script:suites.ToArray()
 $report=[ordered]@{schema='rea61b2-e35b-primary-report/1';disposition='PASS_E3_5B_PRIMARY_PENDING_DOWNLOADED_PACKAGE_INSPECTION';engine_head=$script:head;accepted_a_head=$script:aHead;e34_anchor=$script:e34;compiler_head=$identity.compiler_head;runner_os='Windows Server 2022';runner_build=[Environment]::OSVersion.Version.Build;architecture='AMD64';is_64bit_process=[Environment]::Is64BitProcess;a_run_id=$script:aRun;a_primary_artifact_id=$script:aPrimary;a_independent_review_artifact_id=$script:aReview;dll_sha256=(HashFile (Join-Path $candidate 'A-DLL.dll'));dll_bytes=(Get-Item (Join-Path $candidate 'A-DLL.dll')).Length;export=$script:export;compiler_regressions='93/93';native_execution_performed=$true;normative_calls=44;projection_calls=162;boundary_calls=15;native_invocations=$script:ledger.Count;projection_rows=81;projection_unique_raw=80;overlay_count=9;projection_success=54;projection_diagnostics=27;projection_tokens=267;checks=$script:checks.ToArray();check_count=$script:checks.Count;passed=@($script:checks|Where-Object{$_.passed}).Count;failed=0;e3_5_b_primary_qualified=$false;e3_5_accepted=$false;e3_aggregate_accepted=$false;e4_authorized=$false}
 WriteJson (Join-Path $candidate 'PrimaryReport.json') $report
 $zip=Join-Path $EvidenceRoot 'REA6.1B.2-E3.5-Candidate.zip';$pkg=CreateClosedPackage $candidate $zip
 Write-Host "E3.5-B PRIMARY PHASE 2 PASS: 221/221; candidate SHA256=$($pkg.sha256); manifest_rows=$($pkg.manifest_rows)"
}
function InspectCall($Entry,$Case,[string]$Root){
 if($Entry.lane-ne $Case.lane -or $Entry.case_id-ne $Case.case_id -or $Entry.mode-ne $Case.mode -or $Entry.input_sha256-ne $Case.input_sha256 -or $Entry.input_path-ne $Case.input_path){throw "Ledger identity mismatch: $($Entry.index)"}
 if($Entry.transport_return-ne $Case.expected_return -or $Entry.expected_transport_return-ne $Case.expected_return -or $Entry.output_capacity-ne $Case.capacity -or -not $Entry.passed -or -not $Entry.source_immutable -or -not $Entry.input_guard_preserved -or -not $Entry.output_guard_preserved -or -not $Entry.unused_output_tail_untouched -or -not $Entry.input_output_ranges_disjoint){throw "Call status/invariant mismatch $($Entry.index)"}
 if(($Entry.input_pointer-ne 'NULL' -and -not $Entry.input_pointer_above_4gib) -or ($Entry.output_pointer-ne 'NULL' -and -not $Entry.output_pointer_above_4gib)){throw "Low pointer in ledger $($Entry.index)"}
 $srcPath=Join-Path $Root ($Case.input_path.Replace('/',[IO.Path]::DirectorySeparatorChar))
 if(-not(Test-Path $srcPath) -or (HashFile $srcPath)-ne $Case.input_sha256){throw "Input bytes mismatch $($Entry.index)"}
 $outPath=Join-Path $Root ($Entry.output_path.Replace('/',[IO.Path]::DirectorySeparatorChar))
 if(-not(Test-Path $outPath) -or (HashFile $outPath)-ne $Entry.output_sha256){throw "Response evidence file mismatch $($Entry.index)"}
 [byte[]]$actual=ReadBytes $outPath
 if($actual.Length-ne $Case.capacity -or $Entry.output_file_bytes-ne $actual.Length){throw "Response allocation size mismatch $($Entry.index)"}
 for($i=$Case.expected_written_length;$i-lt $actual.Length;$i++){if($actual[$i]-ne 0xA5){throw "Output tail sentinel mismatch $($Entry.index)"}}
 if($Case.expected_class-eq 'no-write'){
  if(@($actual|Where-Object{$_-ne 0xA5}).Count-gt 0){throw "No-write call changed output $($Entry.index)"}
 }elseif($Case.expected_class-eq 'b2_success'){
  [uint32[]]$h=ReadHeader $actual
  if(($h-join ',')-ne ($Case.expected_header_fields-join ',') -or $h[3]-ne $Case.expected_token_count){throw "B2 response header mismatch $($Entry.index)"}
  [byte[]]$records=[byte[]]::new([int]$h[3]*24);[Array]::Copy($actual,36,$records,0,$records.Length)
  if((HashBytes $records)-ne $Case.expected_token_sha256 -or (HashBytes $records)-ne $Entry.actual_token_sha256 -or $actual.Length-ne (36+$records.Length)){throw "B2 24-byte token record digest mismatch $($Entry.index)"}
 }elseif($Case.expected_written_length-gt 0){
  [byte[]]$prefix=[byte[]]::new($Case.expected_written_length);[Array]::Copy($actual,0,$prefix,0,$prefix.Length)
  if(-not(EqBytes $prefix $Case.expected_written_bytes)){throw "Native bytes diverge from reconstructed expected response $($Entry.index)"}
  if($prefix.Length-ge 36){[uint32[]]$h=ReadHeader $prefix;if(($h-join ',')-ne ($Case.expected_header_fields-join ',')){throw "Header mismatch $($Entry.index)"}}
 }
 return $true
}
function RunInspect{
 if(-not $PackageZip -or -not(Test-Path $PackageZip -PathType Leaf)){throw 'Downloaded B candidate ZIP is missing.'}
 $bytes=ReadBytes $PackageZip;$map=ReadZip $bytes;$manifestRows=CheckManifest $map 'evidence-manifest.tsv'
 $root=Join-Path $EvidenceRoot 'inspection';if(Test-Path $root){Remove-Item $root -Recurse -Force};New-Item -ItemType Directory -Path $root -Force|Out-Null;WriteMap $map $root
 $report=ReadJson (Join-Path $root 'PrimaryReport.json')
 if($report.engine_head-ne $script:head -or $report.native_invocations-ne 221 -or -not $report.native_execution_performed -or $report.failed-ne 0 -or $report.compiler_regressions-ne '93/93'){throw 'Candidate report does not match exact-head 221-call qualification.'}
 if($report.dll_sha256-ne $script:dllSha -or $report.dll_bytes-ne $script:dllBytes -or (HashFile (Join-Path $root 'A-DLL.dll'))-ne $script:dllSha){throw 'Downloaded candidate DLL is not byte-identical to A.'}
 if((HashFile (Join-Path $root 'A-primary-outer.zip'))-ne $script:aPrimaryOuter -or (HashFile (Join-Path $root 'A-review-outer.zip'))-ne $script:aReviewOuter){throw 'Candidate carries altered A artifacts.'}
 $null=VerifyEnginePins
 $temp=Join-Path $EvidenceRoot 'expected-reconstruction';if(Test-Path $temp){Remove-Item $temp -Recurse -Force};New-Item -ItemType Directory -Path $temp -Force|Out-Null
 $matrix=BuildAllCases $temp
 $ledger=ReadJson (Join-Path $root 'native-call-ledger.json')
 if($ledger.Count-ne 221){throw "Call ledger does not contain 221 rows: $($ledger.Count)"}
 $expected=@{};foreach($c in $matrix.cases){$expected["$($c.lane)|$($c.case_id)|$($c.mode)"]=$c}
 $seen=@{}
 foreach($row in $ledger){
  $key="$($row.lane)|$($row.case_id)|$($row.mode)"
  if($seen.ContainsKey($key) -or -not $expected.ContainsKey($key)){throw "Duplicate/unexpected call ledger key $key"}
  $seen[$key]=$true
  $null=InspectCall $row $expected[$key] $root
 }
 if($seen.Count-ne 221){throw 'Not every required invocation has been inspected.'}
 $b2=@($ledger|Where-Object{$_.lane-eq 'B2'}).Count;$pr=@($ledger|Where-Object{$_.lane-eq 'PROJECTION'}).Count;$bd=@($ledger|Where-Object{$_.lane-eq 'BOUNDARY'}).Count
 if($b2-ne 44 -or $pr-ne 162 -or $bd-ne 15){throw "Lane split wrong: $b2/$pr/$bd"}
 $ptrs=@(@($ledger|ForEach-Object{$_.input_pointer,$_.output_pointer}|Where-Object{$_-ne 'NULL'})|Sort-Object -Unique)
 $expectedPtrs=@($ledger|Where-Object{$_.input_pointer-ne 'NULL'}).Count+@($ledger|Where-Object{$_.output_pointer-ne 'NULL'}).Count
 if($ptrs.Count-ne $expectedPtrs){throw 'Pointer addresses were reused across B invocation set.'}
 $final=[ordered]@{schema='rea61b2-e35b-downloaded-inspection/1';disposition='ACCEPT_E3_5B_PRIMARY_LANE';engine_head=$script:head;package_sha256=(HashBytes $bytes);package_bytes=$bytes.Length;manifest_rows=$manifestRows;dll_sha256=$script:dllSha;dll_bytes=$script:dllBytes;native_invocations=221;normative_calls=$b2;projection_calls=$pr;boundary_calls=$bd;unique_pointer_allocations=$ptrs.Count;checks=@('Exact B SHA and closed manifest','Actual downloaded DLL identical to A','221/221 raw output files and ledger rows reconciled','44 B2 calls checked against normative corpus digests','162 projection calls checked against reconstructed original events and overlays','15 transport/resource boundary calls checked','Pointer/source/guard/tail evidence checked');check_count=7;passed=7;failed=0;e3_5_b_primary_qualified=$true;e3_5_accepted=$false;e3_aggregate_accepted=$false;e4_authorized=$false;next_gate='E3.5-C independent downloaded-package 221-call replay'}
 WriteJson (Join-Path $EvidenceRoot 'E3.5-B-Downloaded-Package-Inspection.json') $final
 Write-Host "E3.5-B ACCEPT: exact downloaded package inspection passed 221/221; manifest=$manifestRows; DLL=$script:dllSha"
}
try{
 New-Item -ItemType Directory -Path $EvidenceRoot -Force|Out-Null
 if($Phase-eq 'Validate'){RunValidate}
 elseif($Phase-eq 'Execute'){RunExecute}
 elseif($Phase-eq 'Inspect'){RunInspect}
}catch{
 $failure=[ordered]@{schema='rea61b2-e35b-runner-failure/1';phase=$Phase;disposition='REVISE_OR_DEFER';error=[string]$_.Exception.Message;exception_type=$_.Exception.GetType().FullName;line=[int]$_.InvocationInfo.ScriptLineNumber;engine_head=$script:head;native_invocations=$script:ledger.Count;checks=$script:checks.ToArray();failed=1}
 try{WriteJson (Join-Path $EvidenceRoot "$Phase-Failure.json") $failure}catch{}
 Write-Error ("E3.5-B $Phase failed: "+$_.Exception.Message)
 exit 1
}finally{
 if($script:module-ne [IntPtr]::Zero -and $script:interop){try{$null=$script:interop.GetMethod('FreeLibrary').Invoke($null,[object[]]@($script:module))}catch{}}
 foreach($v in $script:allocations){try{[Runtime.InteropServices.Marshal]::FreeHGlobal($v.base)}catch{}}
}){throw "Malformed phase1 manifest row: $line"}
  $rel=$p[2].Replace('/',[IO.Path]::DirectorySeparatorChar)
  if([IO.Path]::IsPathRooted($rel) -or @($rel.Split([IO.Path]::DirectorySeparatorChar)|Where-Object{$_ -eq '..'}).Count){throw "Unsafe phase1 path $rel"}
  if($seen.ContainsKey($p[2])){throw "Duplicate phase1 manifest path $rel"}
  $path=Join-Path $Root $rel
  if(-not(Test-Path $path -PathType Leaf) -or (Get-Item $path).Length -ne [int64]$p[1] -or (HashFile $path)-ne $p[0]){throw "Phase1 manifest size/hash mismatch: $rel"}
  $seen[$p[2]]=$true
 }
 $actual=@(Get-ChildItem -LiteralPath $Root -File -Recurse|Where-Object{$_.FullName-ne $manifest})
 if($actual.Count-ne $seen.Count){throw 'Phase1 directory manifest is not closed.'}
 foreach($f in $actual){$rel=$f.FullName.Substring($Root.TrimEnd('\').Length).TrimStart('\').Replace('\','/');if(-not $seen.ContainsKey($rel)){throw "Unmanifested phase1 payload: $rel"}}
 return $seen.Count
}
function VerifyPhase1([string]$Root,[string]$ZipPath){
 $report=ReadJson (Join-Path $Root 'Phase1Validation.json')
 if($report.disposition-ne 'PASS_E3_5B_PHASE1_VALIDATION_ONLY' -or -not $report.validation_passed -or $report.native_invocations-ne 0 -or $report.engine_head-ne $script:head){throw 'Phase1 validation artifact invalid or for another head.'}
 if((HashFile (Join-Path $Root 'A-DLL.dll'))-ne $script:dllSha -or (HashFile (Join-Path $Root 'A-primary-outer.zip'))-ne $script:aPrimaryOuter -or (HashFile (Join-Path $Root 'A-review-outer.zip'))-ne $script:aReviewOuter){throw 'Phase1 A artifact bytes changed.'}
 $p=ReadZip (ReadBytes (Join-Path $Root 'A-primary-outer.zip'))
 $r=ReadZip (ReadBytes (Join-Path $Root 'A-review-outer.zip'))
 if($p.Count-ne 1 -or $r.Count-ne 1 -or (HashBytes $p['REA6.1B.2-E3.5-A-Candidate.zip'])-ne $script:aCandidate -or (HashBytes $r['REA6.1B.2-E3.5-A-independent-review.zip'])-ne $script:aReviewZip){throw 'Phase1 nested A package identities invalid.'}
 $pm=ReadZip $p['REA6.1B.2-E3.5-A-Candidate.zip'];$rm=ReadZip $r['REA6.1B.2-E3.5-A-independent-review.zip']
 $null=CheckManifest $pm 'evidence-manifest.tsv' 21;$null=CheckManifest $rm 'review-manifest.tsv' 3
 if((HashBytes $pm['SharnouRea61B2LexerResponseV1.dll'])-ne $script:dllSha -or -not(EqBytes $pm['SharnouRea61B2LexerResponseV1.dll'] (ReadBytes (Join-Path $Root 'A-DLL.dll')))){throw 'Phase1 exact A DLL not preserved.'}
 return $report
}
function CreateClosedPackage([string]$Root,[string]$ZipPath){
 $manifest=Join-Path $Root 'evidence-manifest.tsv';if(Test-Path $manifest){Remove-Item $manifest -Force}
 $prefix=$Root.TrimEnd([char[]]@('\','/'))+[IO.Path]::DirectorySeparatorChar;$rows=[Collections.Generic.List[string]]::new()
 foreach($f in (Get-ChildItem -LiteralPath $Root -File -Recurse|Sort-Object FullName)){
  if($f.FullName-eq $manifest){continue};$rel=$f.FullName.Substring($prefix.Length).Replace('\','/')
  if($rel.StartsWith('/') -or @($rel.Split('/')|Where-Object{$_-eq '..'}).Count){throw "Unsafe path $rel"}
  $rows.Add(('{0}{1}{2}{1}{3}' -f (HashFile $f.FullName),[char]9,$f.Length,$rel))
 }
 [IO.File]::WriteAllLines($manifest,[string[]]$rows.ToArray(),$utf8)
 if(Test-Path $ZipPath){Remove-Item $ZipPath -Force}
 [IO.Compression.ZipFile]::CreateFromDirectory($Root,$ZipPath,[IO.Compression.CompressionLevel]::Optimal,$false)
 $map=ReadZip (ReadBytes $ZipPath);$n=CheckManifest $map 'evidence-manifest.tsv' $rows.Count
 return [pscustomobject]@{path=$ZipPath;bytes=(Get-Item $ZipPath).Length;sha256=(HashFile $ZipPath);manifest_rows=$n}
}
function ValidateDelegate{
 $dt=NewDelegateType;$params=$dt.GetMethod('Invoke').GetParameters()
 Check 'ABI delegate has Int32 return and exact [IntPtr,u32,IntPtr,u32] parameters' ($dt.GetMethod('Invoke').ReturnType-eq [int] -and $params.Count-eq 4 -and $params[0].ParameterType-eq [IntPtr] -and $params[1].ParameterType-eq [UInt32] -and $params[2].ParameterType-eq [IntPtr] -and $params[3].ParameterType-eq [UInt32])
 $one=NewGuardedSpan ([byte[]]@(1)) 1 $true;$two=NewGuardedSpan ([byte[]]::new(0)) 60 $false
 $a=[uint64]$one.data.ToInt64();$b=[uint64]$two.data.ToInt64()
 Check 'Non-null Win64 probe pointers are above 4 GiB and allocation ranges disjoint' ($a-gt 4294967295 -and $b-gt 4294967295 -and ($one.base.ToInt64()+$one.size-le $two.base.ToInt64() -or $two.base.ToInt64()+$two.size-le $one.base.ToInt64()))
 foreach($v in $script:allocations){[Runtime.InteropServices.Marshal]::FreeHGlobal($v.base)};$script:allocations.Clear()
}
function VerifyPhase1Inputs([string]$Root){
 foreach($f in @('A-primary-outer.zip','A-review-outer.zip','A-candidate.zip','A-review.zip','A-DLL.dll','A-PrimaryReport.json','A-IndependentReview.json','A-pe-audit.json','A-unwind-audit.json','A-source.sharnou','Phase1Validation.json','frozen-input-identities.json','projection-overlay-register.json','prepared-221-call-matrix.json')){
  if(-not(Test-Path (Join-Path $Root $f) -PathType Leaf)){throw "Phase1 file missing: $f"}
 }
 $null=VerifyPhase1 $Root
}
function RunValidate{
 VerifyPlatform
 New-Item -ItemType Directory -Path $EvidenceRoot -Force|Out-Null
 $identity=VerifyEnginePins
 $a=GetAInputs
 $root=Join-Path $EvidenceRoot 'phase1';if(Test-Path $root){Remove-Item $root -Recurse -Force};New-Item -ItemType Directory -Path $root -Force|Out-Null
 Copy-Item (Join-Path $EvidenceRoot "A-$($script:aPrimary).zip") (Join-Path $root 'A-primary-outer.zip')
 Copy-Item (Join-Path $EvidenceRoot "A-$($script:aReview).zip") (Join-Path $root 'A-review-outer.zip')
 WriteBytes (Join-Path $root 'A-candidate.zip') $a.primaryZip
 WriteBytes (Join-Path $root 'A-review.zip') $a.reviewZip
 WriteBytes (Join-Path $root 'A-DLL.dll') $a.primary['SharnouRea61B2LexerResponseV1.dll']
 WriteBytes (Join-Path $root 'A-PrimaryReport.json') $a.primary['PrimaryReport.json']
 WriteBytes (Join-Path $root 'A-IndependentReview.json') $a.review['IndependentReview.json']
 WriteBytes (Join-Path $root 'A-pe-audit.json') $a.primary['pe-audit.json']
 WriteBytes (Join-Path $root 'A-unwind-audit.json') $a.primary['unwind-audit.json']
 WriteBytes (Join-Path $root 'A-source.sharnou') $a.primary['REA6.1B.2-E3.5-Lexer-Response-Probe.sharnou']
 Check 'A primary 21-row and reviewer 3-row closed manifests independently verified' ($a.primary.ContainsKey('evidence-manifest.tsv') -and $a.review.ContainsKey('review-manifest.tsv'))
 Check 'Exact accepted A DLL identity verified' ((HashFile (Join-Path $root 'A-DLL.dll'))-eq $script:dllSha)
 $matrix=BuildAllCases $root
 Check 'E3 event-corpus reconstruction produces 81 rows, 80 raw inputs, nine overlays and 267 tokens' ($matrix.projection.cases.Count-eq 81 -and $matrix.projection.overlays.Count-eq 9 -and $matrix.projection.success-eq 54 -and $matrix.projection.diagnostics-eq 27 -and $matrix.projection.records-eq 267)
 Check 'B.2 corpus expands to 22 normative vectors' (@($matrix.cases|Where-Object{$_.lane-eq 'B2'}).Count-eq 44)
 Check 'Runner validates full 221-call plan without making native calls' ($matrix.cases.Count-eq 221)
 ValidateDelegate
 $dry=Join-Path $EvidenceRoot 'dry';if(Test-Path $dry){Remove-Item $dry -Recurse -Force};New-Item -ItemType Directory -Path $dry -Force|Out-Null
 WriteBytes (Join-Path $dry 'manifest-probe.txt') ([Text.Encoding]::UTF8.GetBytes('closed package probe'))
 $dryZip=Join-Path $EvidenceRoot 'dry.zip';$dryResult=CreateClosedPackage $dry $dryZip
 Check 'Evidence package creation, round-trip and closed manifest validated' ($dryResult.manifest_rows-eq 1)
 WriteJson (Join-Path $root 'frozen-input-identities.json') $identity
 WriteJson (Join-Path $root 'projection-overlay-register.json') $matrix.projection.overlays
 $summary=@($matrix.cases|ForEach-Object{[pscustomobject]@{lane=$_.lane;case_id=$_.case_id;mode=$_.mode;input_path=$_.input_path;input_sha256=$_.input_sha256;input_bytes=$_.input_length;capacity=$_.capacity;expected_return=$_.expected_return;expected_header_fields=$_.expected_header_fields;expected_token_count=$_.expected_token_count;expected_token_sha256=$_.expected_token_sha256;expected_written_length=$_.expected_written_length}})
 WriteJson (Join-Path $root 'prepared-221-call-matrix.json') $summary
 $report=[ordered]@{schema='rea61b2-e35b-phase1-validation/1';disposition='PASS_E3_5B_PHASE1_VALIDATION_ONLY';validation_passed=$true;engine_head=$script:head;accepted_a_head=$script:aHead;compiler_head=$identity.compiler_head;a_run_id=$script:aRun;a_primary_artifact_id=$script:aPrimary;a_independent_review_artifact_id=$script:aReview;a_primary_outer_sha256=$script:aPrimaryOuter;a_review_outer_sha256=$script:aReviewOuter;a_candidate_sha256=$script:aCandidate;a_review_package_sha256=$script:aReviewZip;a_dll_sha256=$script:dllSha;a_dll_bytes=$script:dllBytes;primary_manifest_rows=21;review_manifest_rows=3;projection_rows=81;projection_unique_raw=80;overlays=9;projection_success=54;projection_diagnostics=27;projection_token_records=267;b2_vectors=22;native_calls_planned=221;native_invocations=0;checks=$script:checks.ToArray();check_count=$script:checks.Count;passed=@($script:checks|Where-Object{$_.passed}).Count;failed=0;package_dry_run=$dryResult}
 WriteJson (Join-Path $root 'Phase1Validation.json') $report
 Write-Host "E3.5-B PHASE 1 PASS: runner and workflow inputs validated; native_invocations=0."
}
function RunExecute{
 VerifyPlatform
 if(-not $ValidatedRoot){throw 'Execute requires ValidatedRoot.'}
 VerifyPhase1Inputs $ValidatedRoot
 $identity=VerifyEnginePins
 $candidate=Join-Path $EvidenceRoot 'candidate';if(Test-Path $candidate){Remove-Item $candidate -Recurse -Force};New-Item -ItemType Directory -Path $candidate -Force|Out-Null
 Get-ChildItem -LiteralPath $ValidatedRoot -File -Recurse|ForEach-Object{$rel=$_.FullName.Substring($ValidatedRoot.TrimEnd('\').Length).TrimStart('\');$dst=Join-Path $candidate $rel;New-Item -ItemType Directory -Path (Split-Path -Parent $dst) -Force|Out-Null;Copy-Item $_.FullName $dst}
 if((HashFile (Join-Path $candidate 'A-DLL.dll'))-ne $script:dllSha){throw 'A DLL changed during phase1-to-phase2 handoff.'}
 RunSuite 'pe-dll-exports' 'Tests/Test-PeDllExports.ps1' 26 $CompilerRoot $candidate
 RunSuite 'pe-dll-host-invocation' 'Tests/Test-PeDllHostInvocation.ps1' 33 $CompilerRoot $candidate
 RunSuite 'string-pointer-length-abi' 'Tests/Test-StringPointerLengthAbi.ps1' 11 $CompilerRoot $candidate
 RunSuite 'stage7a' 'Test.ps1' 23 $CompilerRoot $candidate
 $total=0;foreach($s in $script:suites){$total+=$s.passed}
 Check 'Pinned Compiler regression suites pass exactly 93/93' ($total-eq 93 -and $script:suites.Count-eq 4) "$total/93"
 $matrix=BuildAllCases $candidate
 WriteJson (Join-Path $candidate 'projection-overlay-reconstruction.json') $matrix.projection.overlays
 $script:interop=NewInterop;$dt=NewDelegateType
 $script:module=[IntPtr]$script:interop.GetMethod('LoadLibraryW').Invoke($null,[object[]]@((Join-Path $candidate 'A-DLL.dll')))
 if($script:module-eq [IntPtr]::Zero){throw 'LoadLibraryW failed on exact A DLL.'}
 $addr=[IntPtr]$script:interop.GetMethod('GetProcAddress').Invoke($null,[object[]]@($script:module,$script:export))
 if($addr-eq [IntPtr]::Zero){throw 'Required Sharnou export missing from exact A DLL.'}
 $script:delegate=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($addr,$dt)
 Check 'Loaded exact A DLL and resolved named native export' ($script:module-ne [IntPtr]::Zero -and $addr-ne [IntPtr]::Zero)
 $idx=0;foreach($c in $matrix.cases){$idx++;$row=InvokeCase $c $idx $candidate;$script:ledger.Add($row)}
 Check 'Exactly 221 native calls passed' ($idx-eq 221 -and $script:ledger.Count-eq 221)
 Check 'No pointer/source/guard/tail failures in any call' (@($script:ledger|Where-Object{-not $_.passed -or -not $_.source_immutable -or -not $_.input_guard_preserved -or -not $_.output_guard_preserved -or -not $_.unused_output_tail_untouched}).Count-eq 0)
 $allAddresses=@(@($script:ledger|ForEach-Object{$_.input_pointer,$_.output_pointer}|Where-Object{$_-ne 'NULL'})|Sort-Object -Unique)
 $expectedAddresses=@($script:ledger|Where-Object{$_.input_pointer-ne 'NULL'}).Count+@($script:ledger|Where-Object{$_.output_pointer-ne 'NULL'}).Count
 Check 'Every non-null pointer belongs to a fresh allocation' ($allAddresses.Count-eq $expectedAddresses) "unique=$($allAddresses.Count) expected=$expectedAddresses"
 WriteJson (Join-Path $candidate 'native-call-ledger.json') $script:ledger.ToArray()
 WriteJson (Join-Path $candidate 'compiler-suite-results.json') $script:suites.ToArray()
 $report=[ordered]@{schema='rea61b2-e35b-primary-report/1';disposition='PASS_E3_5B_PRIMARY_PENDING_DOWNLOADED_PACKAGE_INSPECTION';engine_head=$script:head;accepted_a_head=$script:aHead;e34_anchor=$script:e34;compiler_head=$identity.compiler_head;runner_os='Windows Server 2022';runner_build=[Environment]::OSVersion.Version.Build;architecture='AMD64';is_64bit_process=[Environment]::Is64BitProcess;a_run_id=$script:aRun;a_primary_artifact_id=$script:aPrimary;a_independent_review_artifact_id=$script:aReview;dll_sha256=(HashFile (Join-Path $candidate 'A-DLL.dll'));dll_bytes=(Get-Item (Join-Path $candidate 'A-DLL.dll')).Length;export=$script:export;compiler_regressions='93/93';native_execution_performed=$true;normative_calls=44;projection_calls=162;boundary_calls=15;native_invocations=$script:ledger.Count;projection_rows=81;projection_unique_raw=80;overlay_count=9;projection_success=54;projection_diagnostics=27;projection_tokens=267;checks=$script:checks.ToArray();check_count=$script:checks.Count;passed=@($script:checks|Where-Object{$_.passed}).Count;failed=0;e3_5_b_primary_qualified=$false;e3_5_accepted=$false;e3_aggregate_accepted=$false;e4_authorized=$false}
 WriteJson (Join-Path $candidate 'PrimaryReport.json') $report
 $zip=Join-Path $EvidenceRoot 'REA6.1B.2-E3.5-Candidate.zip';$pkg=CreateClosedPackage $candidate $zip
 Write-Host "E3.5-B PRIMARY PHASE 2 PASS: 221/221; candidate SHA256=$($pkg.sha256); manifest_rows=$($pkg.manifest_rows)"
}
function InspectCall($Entry,$Case,[string]$Root){
 if($Entry.lane-ne $Case.lane -or $Entry.case_id-ne $Case.case_id -or $Entry.mode-ne $Case.mode -or $Entry.input_sha256-ne $Case.input_sha256 -or $Entry.input_path-ne $Case.input_path){throw "Ledger identity mismatch: $($Entry.index)"}
 if($Entry.transport_return-ne $Case.expected_return -or $Entry.expected_transport_return-ne $Case.expected_return -or $Entry.output_capacity-ne $Case.capacity -or -not $Entry.passed -or -not $Entry.source_immutable -or -not $Entry.input_guard_preserved -or -not $Entry.output_guard_preserved -or -not $Entry.unused_output_tail_untouched -or -not $Entry.input_output_ranges_disjoint){throw "Call status/invariant mismatch $($Entry.index)"}
 if(($Entry.input_pointer-ne 'NULL' -and -not $Entry.input_pointer_above_4gib) -or ($Entry.output_pointer-ne 'NULL' -and -not $Entry.output_pointer_above_4gib)){throw "Low pointer in ledger $($Entry.index)"}
 $srcPath=Join-Path $Root ($Case.input_path.Replace('/',[IO.Path]::DirectorySeparatorChar))
 if(-not(Test-Path $srcPath) -or (HashFile $srcPath)-ne $Case.input_sha256){throw "Input bytes mismatch $($Entry.index)"}
 $outPath=Join-Path $Root ($Entry.output_path.Replace('/',[IO.Path]::DirectorySeparatorChar))
 if(-not(Test-Path $outPath) -or (HashFile $outPath)-ne $Entry.output_sha256){throw "Response evidence file mismatch $($Entry.index)"}
 [byte[]]$actual=ReadBytes $outPath
 if($actual.Length-ne $Case.capacity -or $Entry.output_file_bytes-ne $actual.Length){throw "Response allocation size mismatch $($Entry.index)"}
 for($i=$Case.expected_written_length;$i-lt $actual.Length;$i++){if($actual[$i]-ne 0xA5){throw "Output tail sentinel mismatch $($Entry.index)"}}
 if($Case.expected_class-eq 'no-write'){
  if(@($actual|Where-Object{$_-ne 0xA5}).Count-gt 0){throw "No-write call changed output $($Entry.index)"}
 }elseif($Case.expected_class-eq 'b2_success'){
  [uint32[]]$h=ReadHeader $actual
  if(($h-join ',')-ne ($Case.expected_header_fields-join ',') -or $h[3]-ne $Case.expected_token_count){throw "B2 response header mismatch $($Entry.index)"}
  [byte[]]$records=[byte[]]::new([int]$h[3]*24);[Array]::Copy($actual,36,$records,0,$records.Length)
  if((HashBytes $records)-ne $Case.expected_token_sha256 -or (HashBytes $records)-ne $Entry.actual_token_sha256 -or $actual.Length-ne (36+$records.Length)){throw "B2 24-byte token record digest mismatch $($Entry.index)"}
 }elseif($Case.expected_written_length-gt 0){
  [byte[]]$prefix=[byte[]]::new($Case.expected_written_length);[Array]::Copy($actual,0,$prefix,0,$prefix.Length)
  if(-not(EqBytes $prefix $Case.expected_written_bytes)){throw "Native bytes diverge from reconstructed expected response $($Entry.index)"}
  if($prefix.Length-ge 36){[uint32[]]$h=ReadHeader $prefix;if(($h-join ',')-ne ($Case.expected_header_fields-join ',')){throw "Header mismatch $($Entry.index)"}}
 }
 return $true
}
function RunInspect{
 if(-not $PackageZip -or -not(Test-Path $PackageZip -PathType Leaf)){throw 'Downloaded B candidate ZIP is missing.'}
 $bytes=ReadBytes $PackageZip;$map=ReadZip $bytes;$manifestRows=CheckManifest $map 'evidence-manifest.tsv'
 $root=Join-Path $EvidenceRoot 'inspection';if(Test-Path $root){Remove-Item $root -Recurse -Force};New-Item -ItemType Directory -Path $root -Force|Out-Null;WriteMap $map $root
 $report=ReadJson (Join-Path $root 'PrimaryReport.json')
 if($report.engine_head-ne $script:head -or $report.native_invocations-ne 221 -or -not $report.native_execution_performed -or $report.failed-ne 0 -or $report.compiler_regressions-ne '93/93'){throw 'Candidate report does not match exact-head 221-call qualification.'}
 if($report.dll_sha256-ne $script:dllSha -or $report.dll_bytes-ne $script:dllBytes -or (HashFile (Join-Path $root 'A-DLL.dll'))-ne $script:dllSha){throw 'Downloaded candidate DLL is not byte-identical to A.'}
 if((HashFile (Join-Path $root 'A-primary-outer.zip'))-ne $script:aPrimaryOuter -or (HashFile (Join-Path $root 'A-review-outer.zip'))-ne $script:aReviewOuter){throw 'Candidate carries altered A artifacts.'}
 $null=VerifyEnginePins
 $temp=Join-Path $EvidenceRoot 'expected-reconstruction';if(Test-Path $temp){Remove-Item $temp -Recurse -Force};New-Item -ItemType Directory -Path $temp -Force|Out-Null
 $matrix=BuildAllCases $temp
 $ledger=ReadJson (Join-Path $root 'native-call-ledger.json')
 if($ledger.Count-ne 221){throw "Call ledger does not contain 221 rows: $($ledger.Count)"}
 $expected=@{};foreach($c in $matrix.cases){$expected["$($c.lane)|$($c.case_id)|$($c.mode)"]=$c}
 $seen=@{}
 foreach($row in $ledger){
  $key="$($row.lane)|$($row.case_id)|$($row.mode)"
  if($seen.ContainsKey($key) -or -not $expected.ContainsKey($key)){throw "Duplicate/unexpected call ledger key $key"}
  $seen[$key]=$true
  $null=InspectCall $row $expected[$key] $root
 }
 if($seen.Count-ne 221){throw 'Not every required invocation has been inspected.'}
 $b2=@($ledger|Where-Object{$_.lane-eq 'B2'}).Count;$pr=@($ledger|Where-Object{$_.lane-eq 'PROJECTION'}).Count;$bd=@($ledger|Where-Object{$_.lane-eq 'BOUNDARY'}).Count
 if($b2-ne 44 -or $pr-ne 162 -or $bd-ne 15){throw "Lane split wrong: $b2/$pr/$bd"}
 $ptrs=@(@($ledger|ForEach-Object{$_.input_pointer,$_.output_pointer}|Where-Object{$_-ne 'NULL'})|Sort-Object -Unique)
 $expectedPtrs=@($ledger|Where-Object{$_.input_pointer-ne 'NULL'}).Count+@($ledger|Where-Object{$_.output_pointer-ne 'NULL'}).Count
 if($ptrs.Count-ne $expectedPtrs){throw 'Pointer addresses were reused across B invocation set.'}
 $final=[ordered]@{schema='rea61b2-e35b-downloaded-inspection/1';disposition='ACCEPT_E3_5B_PRIMARY_LANE';engine_head=$script:head;package_sha256=(HashBytes $bytes);package_bytes=$bytes.Length;manifest_rows=$manifestRows;dll_sha256=$script:dllSha;dll_bytes=$script:dllBytes;native_invocations=221;normative_calls=$b2;projection_calls=$pr;boundary_calls=$bd;unique_pointer_allocations=$ptrs.Count;checks=@('Exact B SHA and closed manifest','Actual downloaded DLL identical to A','221/221 raw output files and ledger rows reconciled','44 B2 calls checked against normative corpus digests','162 projection calls checked against reconstructed original events and overlays','15 transport/resource boundary calls checked','Pointer/source/guard/tail evidence checked');check_count=7;passed=7;failed=0;e3_5_b_primary_qualified=$true;e3_5_accepted=$false;e3_aggregate_accepted=$false;e4_authorized=$false;next_gate='E3.5-C independent downloaded-package 221-call replay'}
 WriteJson (Join-Path $EvidenceRoot 'E3.5-B-Downloaded-Package-Inspection.json') $final
 Write-Host "E3.5-B ACCEPT: exact downloaded package inspection passed 221/221; manifest=$manifestRows; DLL=$script:dllSha"
}
try{
 New-Item -ItemType Directory -Path $EvidenceRoot -Force|Out-Null
 if($Phase-eq 'Validate'){RunValidate}
 elseif($Phase-eq 'Execute'){RunExecute}
 elseif($Phase-eq 'Inspect'){RunInspect}
}catch{
 $failure=[ordered]@{schema='rea61b2-e35b-runner-failure/1';phase=$Phase;disposition='REVISE_OR_DEFER';error=[string]$_.Exception.Message;exception_type=$_.Exception.GetType().FullName;line=[int]$_.InvocationInfo.ScriptLineNumber;engine_head=$script:head;native_invocations=$script:ledger.Count;checks=$script:checks.ToArray();failed=1}
 try{WriteJson (Join-Path $EvidenceRoot "$Phase-Failure.json") $failure}catch{}
 Write-Error ("E3.5-B $Phase failed: "+$_.Exception.Message)
 exit 1
}finally{
 if($script:module-ne [IntPtr]::Zero -and $script:interop){try{$null=$script:interop.GetMethod('FreeLibrary').Invoke($null,[object[]]@($script:module))}catch{}}
 foreach($v in $script:allocations){try{[Runtime.InteropServices.Marshal]::FreeHGlobal($v.base)}catch{}}
}