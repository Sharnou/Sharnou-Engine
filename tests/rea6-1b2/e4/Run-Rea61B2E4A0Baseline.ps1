[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)][string]$CompilerRoot,
  [Parameter(Mandatory=$true)][string]$EngineRoot,
  [Parameter(Mandatory=$true)][string]$EvidenceRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$Base='8913099892c2e88aeb18813b726f5a2a7f5990b6'
$CompilerPin='915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
$SourcePath='tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Lexer-Response-Probe.sharnou'
$SourceBlob='e378cfb55afb80235c96c005eb5993a8992a658c'
$Export='SharnouRea61B2LexerResponseV1'
$DllName='SharnouRea61B2LexerResponseV1.dll'
$A0=Join-Path $EvidenceRoot 'E4-A0'
$CandidateZip=Join-Path $A0 'E3.5-A/REA6.1B.2-E3.5-A-Candidate.zip'
$Utf8=[Text.UTF8Encoding]::new($false)
$Checks=[Collections.Generic.List[object]]::new()
New-Item -ItemType Directory -Path $A0 -Force | Out-Null

function Check([string]$Name,[bool]$Passed,[string]$Detail='') {
  $Checks.Add([pscustomobject]@{name=$Name;passed=$Passed;detail=$Detail})
  if(-not $Passed){throw "E4-A.0 failed: $Name $Detail"}
}
function Get-GitValue([string]$Root,[string[]]$Args) {
  $V=& git.exe -C $Root @Args
  if($LASTEXITCODE-ne 0){throw "git failed: $($Args -join ' ')"}
  return ([string]$V).Trim()
}
function HashBytes([byte[]]$Bytes) {
  $S=[Security.Cryptography.SHA256]::Create()
  try{return ([BitConverter]::ToString($S.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant()}
  finally{$S.Dispose()}
}
function ReadZip([string]$Path) {
  $Zip=[IO.Compression.ZipFile]::OpenRead($Path)
  try {
    $Map=@{}
    foreach($E in $Zip.Entries) {
      if($E.FullName.EndsWith('/') -or $E.FullName.StartsWith('/') -or $E.FullName.Contains('\') -or @($E.FullName.Split('/')|Where-Object{$_ -eq '..'}).Count){throw "Unsafe ZIP path $($E.FullName)"}
      if($Map.ContainsKey($E.FullName)){throw "Duplicate ZIP path $($E.FullName)"}
      $S=$E.Open();$M=[IO.MemoryStream]::new()
      try{$S.CopyTo($M);[byte[]]$B=$M.ToArray()}finally{$S.Dispose();$M.Dispose()}
      $Map[$E.FullName]=$B
    }
    return $Map
  } finally {$Zip.Dispose()}
}
function VerifyManifest([hashtable]$Map) {
  if(-not $Map.ContainsKey('evidence-manifest.tsv')){throw 'Candidate manifest missing'}
  $Rows=[Text.Encoding]::UTF8.GetString([byte[]]$Map['evidence-manifest.tsv']) -split '\r?\n' | Where-Object{$_}
  $Seen=@{}
  foreach($Row in $Rows) {
    $P=$Row -split ([string][char]9),3
    if($P.Count-ne 3 -or $P[0]-notmatch '^[0-9a-f]{64}$' -or $P[1]-notmatch '^\d+$'){throw 'Malformed candidate manifest row'}
    if($Seen.ContainsKey($P[2]) -or -not $Map.ContainsKey($P[2])){throw "Duplicate or missing manifest member $($P[2])"}
    [byte[]]$Payload=$Map[$P[2]]
    if($Payload.Length-ne [int64]$P[1] -or (HashBytes $Payload)-ne $P[0]){throw "Candidate manifest hash/size mismatch: $($P[2])"}
    $Seen[$P[2]]=$true
  }
  $Members=@($Map.Keys|Where-Object{$_ -cne 'evidence-manifest.tsv'})
  if($Members.Count-ne $Seen.Count){throw 'Candidate package manifest is not closed'}
  foreach($Member in $Members){if(-not $Seen.ContainsKey($Member)){throw "Unmanifested candidate member $Member"}}
  return $Rows.Count
}
function InspectDirectories([byte[]]$B) {
  if($B.Length-lt 512 -or $B[0]-ne 0x4D -or $B[1]-ne 0x5A){throw 'DLL MZ header absent'}
  $Pe=[int][BitConverter]::ToInt32($B,0x3C)
  if([BitConverter]::ToUInt32($B,$Pe)-ne 0x00004550){throw 'PE signature invalid'}
  $Machine=[BitConverter]::ToUInt16($B,$Pe+4)
  $Opt=$Pe+24
  if($Machine-ne 0x8664 -or [BitConverter]::ToUInt16($B,$Opt)-ne 0x020B){throw 'Not AMD64 PE32+'}
  $Count=[int][BitConverter]::ToUInt16($B,$Pe+6)
  $SectionTable=$Opt+[int][BitConverter]::ToUInt16($B,$Pe+20)
  $ZeroDirectories=[Collections.Generic.List[string]]::new()
  foreach($Index in @(1,9,11,12,13,14)) {
    $Rva=[BitConverter]::ToUInt32($B,$Opt+112+8*$Index)
    $Size=[BitConverter]::ToUInt32($B,$Opt+116+8*$Index)
    if($Rva-ne 0 -or $Size-ne 0){throw "Prohibited PE directory index $Index is nonzero"}
    $ZeroDirectories.Add([string]$Index)
  }
  $IdataCount=0
  for($I=0;$I-lt $Count;$I++){
    $H=$SectionTable+40*$I
    $Name=[Text.Encoding]::ASCII.GetString($B,$H,8).Trim([char[]]@(0))
    if($Name-eq '.idata'){
      $IdataCount++
      $RawSize=[int][BitConverter]::ToUInt32($B,$H+16)
      $RawPtr=[int][BitConverter]::ToUInt32($B,$H+20)
      for($J=0;$J-lt $RawSize;$J++){if($B[$RawPtr+$J]-ne 0){throw "Nonzero .idata byte $J"}}
    }
  }
  if($IdataCount-ne 1){throw 'Expected exactly one .idata section'}
  return [pscustomobject]@{architecture='AMD64';pe32plus=$true;zero_data_directory_indices=$ZeroDirectories.ToArray();idata_section_zeroed=$true;section_count=$Count}
}
try {
  $EngineHead=Get-GitValue $EngineRoot @('rev-parse','HEAD')
  $CompilerHead=Get-GitValue $CompilerRoot @('rev-parse','HEAD')
  $Version=[Environment]::OSVersion.Version
  $Runtime=[ordered]@{
    runner_os=$env:RUNNER_OS;runner_arch=$env:RUNNER_ARCH;windows_version=$Version.ToString();windows_build=$Version.Build
    powershell_version=$PSVersionTable.PSVersion.ToString();powershell_edition=$PSVersionTable.PSEdition
    clr_version=$PSVersionTable.CLRVersion.ToString();process_64_bit=[Environment]::Is64BitProcess;os_64_bit=[Environment]::Is64BitOperatingSystem
    no_runtime_setup_actions=$true;no_package_installations=$true
  }
  Check 'Engine checkout exactly matches GITHUB_SHA' ($EngineHead-eq $env:GITHUB_SHA) $EngineHead
  & git.exe -C $EngineRoot merge-base --is-ancestor $Base $EngineHead
  Check 'Engine source descends from accepted E3 Aggregate base' ($LASTEXITCODE-eq 0) $Base
  Check 'Compiler checkout matches pinned commit' ($CompilerHead-eq $CompilerPin) $CompilerHead
  Check 'Pre-provisioned Windows Server 2022 AMD64 runner' ($env:RUNNER_OS-eq 'Windows' -and $env:RUNNER_ARCH-eq 'X64' -and $Version.Build-eq 20348 -and [Environment]::Is64BitProcess -and [Environment]::Is64BitOperatingSystem) ($Runtime|ConvertTo-Json -Compress)
  $EnginePins=[ordered]@{
    'docs/Implementation/REA6.1B.2-E4-Integrated-Lexer-Qualification.md'='ae7c21626f03528d9c7766222153d096ce5210b8'
    'tests/rea6-1b2/e4/REA6.1B.2-E4-Qualification-Matrix.json'='c20ee8d21191b6cb5e5cb3a910da93366f90abbd'
    'docs/Implementation/REA6.1B.3-Preprocessor-Qualification-Gate.md'='10766755cf0985b3c057f12f2c3724e1374d8000'
    'tests/rea6-1b2/b3/REA6.1B.3-Preprocessor-Qualification-Matrix.json'='6a2776f3337cd388037199c602f9eb55ee838f78'
    'docs/Implementation/REA6.1B.2-Byte-Lexer-Specification.md'='9dda2201278926827ca2eb70adc452b47baa0b13'
    'tests/rea6-1b2/REA6.1B.2-Lexer-Contract.json'='f337576204d06726cddb3a6cef5f7a3b48c770b2'
    'tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json'='02a0ee8daa291e560890ebfb3e25865205bb5bec'
    'tests/rea6-1b2/REA6.1B.2-Response-Envelope-v1.json'='757bcec391ad4409bad00b2b11bb3bd1aec3bc92'
    'docs/Implementation/REA6.1-HLSL-Subset-Specification.md'='fee60c7f72d451c6480a6faa586cd744534c8882'
    'tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Lexer-Response-Probe.sharnou'='e378cfb55afb80235c96c005eb5993a8992a658c'
    'tests/rea6-1b2/e3-5/Run-Rea61B2E35FixtureCompile.ps1'='d3e396be4ce27003c28f3e549077928fea9d278a'
    'tests/rea6-1b2/e3-5/Invoke-Rea61B2E35NativeSmoke.ps1'='8de783286f67aa0603235ab37d156a34bf419667'
    'tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Production-Response-Cases.json'='df8936c9ac6c9cff0d479753247c07bc4154202c'
    'tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Production-Token-Response-Qualification.json'='f38f6fc01d3cbc13f6ed3bd76cb4d3e86abdca33'
    'tests/rea4/engine_shader.hlsl'='33bd48b65d01a6c2755c857b1afd29d98df137de'
    'tests/rea4/macro_probe.hlsl'='778cbdb5e91ea18b4f92c50c772e7059941b3508'
  }
  foreach($Path in $EnginePins.Keys){
    $Actual=Get-GitValue $EngineRoot @('rev-parse',('HEAD:'+$Path))
    Check ("Frozen Engine blob "+$Path) ($Actual-eq $EnginePins[$Path]) $Actual
  }
  $CompilerPins=[ordered]@{
    'README.md'='cb43aaddc6a11438e74e8bd93deca5118f38e215'
    'Stage0/SharnouCompiler.ps1'='23d0dd2a99093f25abae5cc4bf1829f7f0e6a469'
    'Tools/SharnouPEVerify.ps1'='42e547b1059e53e4b0ea0887bba7bfe9cddbbbec'
    'Tests/Test-PeDllExports.ps1'='a70e34cba094497484c706a4df9dd3f3e9baa7ff'
    'Tests/Test-PeDllHostInvocation.ps1'='edf838ad48246b7468e1469bea575866e8c56198'
    'Tests/Test-StringPointerLengthAbi.ps1'='2493ace307478e5bdbef105caf002d1b021253ae'
    'Test.ps1'='699eb04aefdf1149aa5807107ce351f8c2aae676'
  }
  foreach($Path in $CompilerPins.Keys){
    $Actual=Get-GitValue $CompilerRoot @('rev-parse',('HEAD:'+$Path))
    Check ("Pinned Compiler blob "+$Path) ($Actual-eq $CompilerPins[$Path]) $Actual
  }
  $Source=Join-Path $EngineRoot $SourcePath
  $SourceHash=HashFile $Source
  $SourceText=[IO.File]::ReadAllText($Source)
  $Declaration="export fn $Export(string input_source, string output_response)"
  Check 'Accepted E3.5 source contains the single frozen export declaration' (([regex]::Matches($SourceText,'(?m)^\s*export\s+fn\s+')).Count-eq 1 -and $SourceText.Contains($Declaration)) $Export
  Check 'Both String null checks precede source reads and output writes' ($SourceText.IndexOf('sh_string_is_null(input_source)')-ge 0 -and $SourceText.IndexOf('sh_string_is_null(output_response)')-ge 0 -and $SourceText.IndexOf('sh_string_is_null(input_source)') -lt $SourceText.IndexOf('sh_span_read_u8_at') -and $SourceText.IndexOf('sh_string_is_null(output_response)') -lt $SourceText.IndexOf('sh_span_write_u8')) $SourceHash

  $Changed=@(& git.exe -C $EngineRoot diff --name-only $Base $EngineHead)
  if($LASTEXITCODE-ne 0){throw 'Could not inspect E3-to-E4-A change list'}
  $Unexpected=@($Changed|Where-Object{$_-notmatch '^(docs/Implementation/REA6\.1B\.[23]-|tests/rea6-1b2/(e4|b3)/|\.github/workflows/rea6-1b2-e4-a0-baseline\.yml$)'})
  Check 'Only E4/B3 planning and E4-A.0 harness/workflow files differ from E3 base' ($Unexpected.Count-eq 0) ($Unexpected -join ';')

  $E35Root=Join-Path $A0 'E3.5-A'
  & (Join-Path $EngineRoot 'tests/rea6-1b2/e3-5/Run-Rea61B2E35FixtureCompile.ps1') -CompilerRoot $CompilerRoot -EngineRoot $EngineRoot -EvidenceRoot $E35Root
  if(-not(Test-Path -LiteralPath $CandidateZip -PathType Leaf)){throw 'E3.5-A baseline runner did not emit candidate ZIP'}
  $Entries=ReadZip $CandidateZip
  $ManifestRows=VerifyManifest $Entries
  foreach($N in @('PrimaryReport.json','native-smoke-results.json',$DllName)){if(-not $Entries.ContainsKey($N)){throw "E3.5-A package missing $N"}}
  $Primary=[Text.Encoding]::UTF8.GetString([byte[]]$Entries['PrimaryReport.json'])|ConvertFrom-Json
  $Smoke=[Text.Encoding]::UTF8.GetString([byte[]]$Entries['native-smoke-results.json'])|ConvertFrom-Json
  Check 'Pinned Compiler regressions pass exactly 93/93' ($Primary.inherited_compiler_regressions-eq '93/93' -and $Primary.failed-eq 0 -and $Primary.check_count-eq $Primary.passed) '26+33+11+23'
  Check 'Separate E3.5-A native smoke passes exactly 13/13' ($Smoke.native_execution_performed-eq $true -and $Smoke.call_count-eq 13 -and $Smoke.passed-eq 13 -and $Smoke.failed-eq 0 -and $Smoke.full_221_matrix_performed-eq $false) '13 calls are not counted in E4 48-call ledger'
  [byte[]]$Dll=[byte[]]$Entries[$DllName]
  $Pe=InspectDirectories $Dll
  Check 'PE data directories and .idata establish no-import runtime profile' ($Pe.zero_data_directory_indices.Count-eq 6 -and $Pe.idata_section_zeroed) 'Import/TLS/Bound/IAT/Delay/CLR all zero'
  $PeAudit=[Text.Encoding]::UTF8.GetString([byte[]]$Entries['pe-audit.json'])|ConvertFrom-Json
  Check 'Actual PE audit binds exact candidate export and unwind metadata' ($PeAudit.exports.Count-eq 1 -and $PeAudit.exports[0].name-eq $Export -and $PeAudit.runtimeFunctionCount-gt 0) $PeAudit.exports[0].name

  $Report=[ordered]@{
    schema='sharnou-rea61b2-e4-a0-baseline-preflight/1';disposition='PASS_E4_A0_BASELINE_PREFLIGHT';milestone='E4-A.0'
    engine_head=$EngineHead;accepted_e3_base=$Base;compiler_head=$CompilerHead;compiler_pin=$CompilerPin
    production_source=@{path=$SourcePath;git_blob=$SourceBlob;sha256=$SourceHash}
    product=@{dll_filename=$DllName;export_name=$Export;export_module_identity='Sharnou.dll';dll_sha256=(HashBytes $Dll);dll_bytes=$Dll.Length}
    runner=$Runtime
    e35a_baseline=@{candidate_zip_sha256=(HashFile $CandidateZip);candidate_zip_bytes=(Get-Item $CandidateZip).Length;manifest_rows=$ManifestRows;compiler_regressions='93/93';smoke_calls=13;smoke_passed=13}
    pe_runtime_profile=$Pe;checks=$Checks.ToArray();check_count=$Checks.Count;passed=@($Checks|Where-Object{$_.passed}).Count;failed=0
    e4_a0_passed=$true;e4_a0_native_observations=13;e4_a0_smoke_counted_in_e4_primary_48=$false
    e4_a_primary_48_executed=$false;e4_b_independent_48_replays_executed=$false
    e3_aggregate_accepted=$true;b2_aggregate_accepted=$false;b3_authorized=$false
  }
  [IO.File]::WriteAllText((Join-Path $A0 'E4-A0-Report.json'),($Report|ConvertTo-Json -Depth 32),$Utf8)
  [IO.File]::WriteAllText((Join-Path $A0 'Runtime-Profile.json'),($Runtime|ConvertTo-Json -Depth 16),$Utf8)
  [IO.File]::WriteAllText((Join-Path $A0 'PE-Runtime-Profile.json'),($Pe|ConvertTo-Json -Depth 32),$Utf8)
  [IO.File]::WriteAllText((Join-Path $A0 'E3.5-A-Candidate-SHA256.txt'),(HashFile $CandidateZip),$Utf8)
  Write-Host ("E4-A.0 BASELINE PASS {0}/{0}; DLL_SHA256={1}" -f $Checks.Count,(HashBytes $Dll))
}
catch{
  $Failure=[ordered]@{
    schema='sharnou-rea61b2-e4-a0-baseline-preflight/1';disposition='REVISE_E4_A0_BASELINE_PREFLIGHT_FAILED';milestone='E4-A.0'
    error=[string]$_.Exception.Message;exception_type=$_.Exception.GetType().FullName;script_line=[int]$_.InvocationInfo.ScriptLineNumber
    checks=$Checks.ToArray();check_count=$Checks.Count;passed=@($Checks|Where-Object{$_.passed}).Count;failed=1
    e4_a0_passed=$false;e4_a_primary_48_executed=$false;e4_b_independent_48_replays_executed=$false
    e3_aggregate_accepted=$true;b2_aggregate_accepted=$false;b3_authorized=$false
  }
  try{[IO.File]::WriteAllText((Join-Path $A0 'E4-A0-Failure.json'),($Failure|ConvertTo-Json -Depth 24),$Utf8)}catch{}
  Write-Error ("E4-A.0 failed: "+$_.Exception.Message)
  exit 1
}
