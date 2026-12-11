[CmdletBinding()]
param(
 [string]$CompilerRoot,
 [string]$A1Source,
 [string]$A2Source,
 [string]$A3Source,
 [string]$ProbeSource,
 [string]$ProductionSource,
 [string]$BaselineSource,
 [string]$EvidenceRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$CompilerPin='915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
$A1Blob='450791a6932b6ddfbee0ef39f0013f04fc882c31'
$A2Blob='190411da865fb3eaea250ec7de26b5027f352999'
$A3Blob='f64ab87b01e089870cda365ee58670e5e35346bb'
$ProbeBlob='ae1add9b4c18ec2e0b4569bad42cd45e5bda8a8c'
$ProductionBlob='b1f7427fe4154b0fa2b834ab1f2b1c50e78db53c'
$BaselineBlob='4f7fa39c7ee53861134f3150905aad449a46acf5'
$BaselineSha='9e49c084fc5bf86362f1631ffa1db846b1463f0c6f83f793db55c2a7af14cbed'
$compiler=Join-Path $CompilerRoot 'Stage0\SharnouCompiler.ps1'
$verifier=Join-Path $CompilerRoot 'Tools\SharnouPEVerify.ps1'
if(-not [Environment]::Is64BitProcess -or $env:RUNNER_OS-ne 'Windows'){throw 'B3-A3 requires 64-bit Windows.'}
if(-not [BitConverter]::IsLittleEndian){throw 'B3-A3 requires little-endian.'}
foreach($p in @($A1Source,$A2Source,$A3Source,$ProbeSource,$ProductionSource,$BaselineSource)){if(-not(Test-Path -LiteralPath $p -PathType Leaf)){throw "Missing B3-A3 input: $p"}}
function Sha([byte[]]$b){$h=[Security.Cryptography.SHA256]::Create();try{return ([BitConverter]::ToString($h.ComputeHash($b))).Replace('-','').ToLowerInvariant()}finally{$h.Dispose()}}
function FileSha([string]$p){$s=[IO.File]::OpenRead($p);$h=[Security.Cryptography.SHA256]::Create();try{return ([BitConverter]::ToString($h.ComputeHash($s))).Replace('-','').ToLowerInvariant()}finally{$h.Dispose();$s.Dispose()}}
function GitValue([string]$root,[string[]]$Arguments){$old=Get-Location;try{Set-Location $root;$v=& git.exe @Arguments 2>&1;if($LASTEXITCODE-ne 0){throw "git.exe failed $($Arguments -join ' '): $($v -join ' ')" };return (($v|Out-String).Trim())}finally{Set-Location $old}}
function Check([string]$name,[bool]$ok,[string]$detail=''){ $script:checks.Add([pscustomobject]@{name=$name;result=$(if($ok){'PASS'}else{'FAIL'});detail=$detail});if(-not$ok){$script:failures.Add($name+': '+$detail)}}
function Equal([byte[]]$a,[byte[]]$b){if($null-eq$a-or$null-eq$b-or$a.Length-ne$b.Length){return $false};for($i=0;$i-lt$a.Length;$i++){if($a[$i]-ne$b[$i]){return $false}};return $true}
function RvaOffset([byte[]]$image,[object[]]$sections,[UInt32]$rva){
 foreach($s in $sections){if($rva-ge$s.va-and$rva-lt($s.va+[Math]::Max($s.vs,$s.rs))){$delta=[UInt64]$rva-[UInt64]$s.va;if($delta-ge$s.rs){throw 'RVA maps to virtual-only data.'};$o=[UInt64]$s.raw+$delta;if($o-ge$image.Length){throw 'RVA lies outside image.'};return [int]$o}}
 throw 'Unmapped RVA.'
}
$script:checks=[Collections.Generic.List[object]]::new()
$script:failures=[Collections.Generic.List[string]]::new()
$null=New-Item -ItemType Directory -Force -Path $EvidenceRoot
$build=Join-Path $EvidenceRoot 'native';$null=New-Item -ItemType Directory -Force -Path $build
$repoRoot=$env:GITHUB_WORKSPACE
$engineHead=GitValue $repoRoot @('rev-parse','HEAD')
$compilerHead=GitValue $CompilerRoot @('rev-parse','HEAD')
$stageBlob=GitValue $CompilerRoot @('rev-parse','HEAD:Stage0/SharnouCompiler.ps1')
Check 'Engine checkout equals workflow head' ($engineHead-eq$env:GITHUB_SHA) $engineHead
Check 'Exact E4-C ancestor retained' ((GitValue $repoRoot @('merge-base','HEAD','2d96f2525d7d57cb4ba0a141af34af666472c701'))-eq'2d96f2525d7d57cb4ba0a141af34af666472c701') ''
Check 'Pinned Sharnou Compiler commit' ($compilerHead-eq$CompilerPin) $compilerHead
Check 'Pinned Compiler Stage0 blob' ($stageBlob-eq'23d0dd2a99093f25abae5cc4bf1829f7f0e6a469') $stageBlob
$a1=[IO.File]::ReadAllBytes($A1Source);$a2=[IO.File]::ReadAllBytes($A2Source);$a3=[IO.File]::ReadAllBytes($A3Source)
$probe=[IO.File]::ReadAllBytes($ProbeSource);$production=[IO.File]::ReadAllBytes($ProductionSource);$baseline=[IO.File]::ReadAllBytes($BaselineSource)
$a1Text=[IO.File]::ReadAllText($A1Source);$a2Text=[IO.File]::ReadAllText($A2Source);$a3Text=[IO.File]::ReadAllText($A3Source)
$probeText=[IO.File]::ReadAllText($ProbeSource);$productionText=[IO.File]::ReadAllText($ProductionSource);$baselineText=[IO.File]::ReadAllText($BaselineSource)
Check 'A1 source Git blob pin' ((GitValue $repoRoot @('rev-parse','HEAD:tests/rea6-1b2/b3/a1/B3A1-EnvelopeProbe.sharnou'))-eq$A1Blob) $A1Blob
Check 'A2 source Git blob pin' ((GitValue $repoRoot @('rev-parse','HEAD:tests/rea6-1b2/b3/a2/B3A2-MacroSource.sharnou'))-eq$A2Blob) $A2Blob
Check 'A3 source Git blob pin' ((GitValue $repoRoot @('rev-parse','HEAD:tests/rea6-1b2/b3/a3/B3A3-ConditionalProjection.sharnou'))-eq$A3Blob) $A3Blob
Check 'A3 probe Git blob pin' ((GitValue $repoRoot @('rev-parse','HEAD:tests/rea6-1b2/b3/a3/B3A3-ConditionalProjectionProbe.sharnou'))-eq$ProbeBlob) $ProbeBlob
Check 'A3 candidate Git blob pin' ((GitValue $repoRoot @('rev-parse','HEAD:tests/rea6-1b2/b3/a3/production/B3A3-Production-Candidate.sharnou'))-eq$ProductionBlob) $ProductionBlob
Check 'Accepted E4-A baseline Git blob pin' ((GitValue $repoRoot @('rev-parse','HEAD:tests/rea6-1b2/e4/Sharnou-E4A-Lexer.sharnou'))-eq$BaselineBlob) $BaselineBlob
Check 'Accepted E4-A baseline file SHA-256' ((Sha $baseline)-eq$BaselineSha) (Sha $baseline)
$prefixEnd=$a1Text.IndexOf('export fn B3A1Validate(');$lexerStart=$baselineText.IndexOf('export fn Lexer(')
if($prefixEnd-lt 0-or$lexerStart-lt 0){throw 'Private helper composition boundary not found.'}
$prefix=$a1Text.Substring(0,$prefixEnd)
$nl=[string][char]10
$expectedProbe=$prefix+$a2Text+$a3Text+$nl+'export fn B3A3Validate(string input, string output) {'+$nl+'    return B3A3Analyze(input, output);'+$nl+'}'+$nl
$expectedCandidate=$prefix+$baselineText.Substring(0,$lexerStart)+$a2Text+$a3Text+$nl+$baselineText.Substring($lexerStart)
Check 'A3 probe is exact A1+A2+A3 private code plus one probe export' ($probeText-ceq$expectedProbe) ''
Check 'A3 candidate is exact baseline Lexer source plus A1/A2/A3 private helpers' ($productionText-ceq$expectedCandidate) ''
Check 'A3 probe has exactly one B3A3Validate export' (([regex]::Matches($probeText,'(?m)^\s*export\s+fn\s+')).Count-eq 1-and$probeText.Contains('export fn B3A3Validate(')) ''
Check 'A3 candidate retains only original Lexer export' (([regex]::Matches($productionText,'(?m)^\s*export\s+fn\s+')).Count-eq 1-and$productionText.Contains('export fn Lexer(')) ''
Check 'A3 candidate has no public A3 test wrapper' (-not$productionText.Contains('export fn B3A3Validate(')) ''

$allFunctions=[regex]::Matches($a3Text,'(?m)^\s*fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)')
$slotRows=@()
foreach($fm in $allFunctions){$slots=0;if(-not [string]::IsNullOrWhiteSpace($fm.Groups[2].Value)){foreach($p in $fm.Groups[2].Value.Split(',')){$pt=$p.Trim();if($pt-match'^string\s+'){$slots+=2}elseif($pt-match'^int\s+'){$slots+=1}else{$slots=99}}};$slotRows+=[pscustomobject]@{function=$fm.Groups[1].Value;win64_argument_slots=$slots}}
Check 'Every A3 helper stays within four Win64 argument slots' ($allFunctions.Count-ge 8-and@($slotRows|Where-Object{$_.win64_argument_slots-gt4}).Count-eq0) ($slotRows|ConvertTo-Json -Compress)

$dll=Join-Path $build 'B3A3-ConditionalProjectionProbe.dll'
$productionDll=Join-Path $build 'Sharnou-A3-Candidate.dll'
$compileLog=Join-Path $build 'probe-compile.log';$old=Get-Location
try{Set-Location $CompilerRoot;$o=& $compiler -Source $ProbeSource -Output $dll -OutputKind DynamicLibrary *>&1;$o|Out-File -LiteralPath $compileLog -Encoding utf8;if(-not(Test-Path -LiteralPath $dll -PathType Leaf)){throw "Compiler emitted no A3 test DLL: $($o -join ' ') "}}finally{Set-Location $old}
$candidateCompileLog=Join-Path $build 'candidate-compile.log';$old=Get-Location
try{Set-Location $CompilerRoot;$o=& $compiler -Source $ProductionSource -Output $productionDll -OutputKind DynamicLibrary *>&1;$o|Out-File -LiteralPath $candidateCompileLog -Encoding utf8;if(-not(Test-Path -LiteralPath $productionDll -PathType Leaf)){throw "Compiler emitted no A3 candidate: $($o -join ' ') "}}finally{Set-Location $old}
$peLog=Join-Path $build 'probe-pe.log';$old=Get-Location
try{Set-Location $CompilerRoot;$o=& $verifier -Path $dll -ImageKind DynamicLibrary *>&1;$o|Out-File -LiteralPath $peLog -Encoding utf8;if(($o-join [Environment]::NewLine)-notmatch 'PE verifier: PASS'){throw 'A3 probe PE verification failed.'}}finally{Set-Location $old}
$candidatePeLog=Join-Path $build 'candidate-pe.log';$old=Get-Location
try{Set-Location $CompilerRoot;$o=& $verifier -Path $productionDll -ImageKind DynamicLibrary *>&1;$o|Out-File -LiteralPath $candidatePeLog -Encoding utf8;if(($o-join [Environment]::NewLine)-notmatch 'PE verifier: PASS'){throw 'A3 production candidate PE verification failed.'}}finally{Set-Location $old}

function Inspect-Image([string]$path,[string]$expectedExport,[string]$sidecarPath){
 $bytes=[IO.File]::ReadAllBytes($path);$pe=[BitConverter]::ToInt32($bytes,0x3c)
 $machine=[BitConverter]::ToUInt16($bytes,$pe+4);$sectionsCount=[BitConverter]::ToUInt16($bytes,$pe+6);$chars=[BitConverter]::ToUInt16($bytes,$pe+22);$optSize=[BitConverter]::ToUInt16($bytes,$pe+20);$opt=$pe+24;$magic=[BitConverter]::ToUInt16($bytes,$opt)
 $dirs=[BitConverter]::ToUInt32($bytes,$opt+108)
 $exportRva=[BitConverter]::ToUInt32($bytes,$opt+112);$exportSize=[BitConverter]::ToUInt32($bytes,$opt+116)
 $impRva=[BitConverter]::ToUInt32($bytes,$opt+120);$impSize=[BitConverter]::ToUInt32($bytes,$opt+124)
 $excRva=[BitConverter]::ToUInt32($bytes,$opt+136);$excSize=[BitConverter]::ToUInt32($bytes,$opt+140)
 $tlsRva=[BitConverter]::ToUInt32($bytes,$opt+184);$tlsSize=[BitConverter]::ToUInt32($bytes,$opt+188)
 $boundRva=[BitConverter]::ToUInt32($bytes,$opt+200);$boundSize=[BitConverter]::ToUInt32($bytes,$opt+204)
 $iatRva=[BitConverter]::ToUInt32($bytes,$opt+208);$iatSize=[BitConverter]::ToUInt32($bytes,$opt+212)
 $delayRva=[BitConverter]::ToUInt32($bytes,$opt+216);$delaySize=[BitConverter]::ToUInt32($bytes,$opt+220)
 $clrRva=[BitConverter]::ToUInt32($bytes,$opt+224);$clrSize=[BitConverter]::ToUInt32($bytes,$opt+228)
 $sectionsStart=$opt+$optSize;$sections=@()
 for($i=0;$i-lt$sectionsCount;$i++){$x=$sectionsStart+$i*40;$sections+=[pscustomobject]@{name=[Text.Encoding]::ASCII.GetString($bytes,$x,8).Trim([char]0);vs=[BitConverter]::ToUInt32($bytes,$x+8);va=[BitConverter]::ToUInt32($bytes,$x+12);rs=[BitConverter]::ToUInt32($bytes,$x+16);raw=[BitConverter]::ToUInt32($bytes,$x+20)}}
 $names=@()
 if($exportRva-gt0-and$exportSize-ge40){$eo=RvaOffset $bytes $sections $exportRva;$fc=[BitConverter]::ToUInt32($bytes,$eo+20);$nc=[BitConverter]::ToUInt32($bytes,$eo+24);$na=[BitConverter]::ToUInt32($bytes,$eo+32);$oa=[BitConverter]::ToUInt32($bytes,$eo+36);for($i=0;$i-lt$nc;$i++){$nr=[BitConverter]::ToUInt32($bytes,(RvaOffset $bytes $sections $na)+$i*4);$at=RvaOffset $bytes $sections $nr;$end=$at;while($end-lt$bytes.Length-and$bytes[$end]-ne0){$end++};if($end-ge$bytes.Length){throw 'Unterminated export name.'};$names+=[Text.Encoding]::ASCII.GetString($bytes,$at,$end-$at)}}
 $idata=$sections|Where-Object name -eq '.idata'|Select-Object -First 1
 $idataZero=$false;$idataBytes=0
 if($null-ne$idata){$idataBytes=$idata.rs;$id=$bytes[[int]$idata.raw..([int]($idata.raw+$idata.rs-1))];$idataZero=(@($id|Where-Object{$_-ne0}).Count-eq0)}
 $pdata=$sections|Where-Object name -eq '.pdata'|Select-Object -First 1
 $xdata=$sections|Where-Object name -eq '.xdata'|Select-Object -First 1
 $xbytes=[byte[]]@();$side=[byte[]]@()
 if($null-ne$xdata){$xbytes=[byte[]]::new([int]$xdata.vs);[Buffer]::BlockCopy($bytes,[int]$xdata.raw,$xbytes,0,[int]$xdata.vs)}
 if(-not(Test-Path -LiteralPath $sidecarPath)){throw "Missing unwind sidecar: $sidecarPath"}
 $side=[IO.File]::ReadAllBytes($sidecarPath)
 $zeroDirs=(($impRva-bor$impSize-bor$iatRva-bor$iatSize-bor$tlsRva-bor$tlsSize-bor$boundRva-bor$boundSize-bor$delayRva-bor$delaySize-bor$clrRva-bor$clrSize)-eq0)
 Check "$expectedExport image is AMD64 PE32+ DLL" ($machine-eq0x8664-and$magic-eq0x20b-and($chars-band0x2000)-ne0) "machine=$machine magic=$magic"
 Check "$expectedExport image export table contains only $expectedExport" ($names.Count-eq1-and$names[0]-eq$expectedExport) ($names-join ',')
 Check "$expectedExport image has zero import/IAT/TLS/bound/delay/CLR directories" $zeroDirs "import=$impRva/$impSize IAT=$iatRva/$iatSize TLS=$tlsRva/$tlsSize bound=$boundRva/$boundSize delay=$delayRva/$delaySize CLR=$clrRva/$clrSize"
 Check "$expectedExport image has a 512-byte zero .idata section" ($null-ne$idata-and$idataBytes-eq512-and$idataZero) "idata=$idataBytes zero=$idataZero"
 Check "$expectedExport image exception directory maps to .pdata" ($null-ne$pdata-and$excRva-eq$pdata.va-and$excSize-eq$pdata.vs-and$excSize-gt0-and$excSize%12-eq0) "exception=$excRva/$excSize pdata=$($pdata.va)/$($pdata.vs)"
 Check "$expectedExport image .xdata exactly matches binary unwind sidecar" ($null-ne$xdata-and(Equal $xbytes $side)) "xdata=$($xbytes.Length) sidecar=$($side.Length)"
 return [ordered]@{bytes=$bytes.Length;sha256=(FileSha $path);exports=$names;sections=@($sections|ForEach-Object name);import_directory=@($impRva,$impSize);iat_directory=@($iatRva,$iatSize);tls_directory=@($tlsRva,$tlsSize);bound_import_directory=@($boundRva,$boundSize);delay_import_directory=@($delayRva,$delaySize);clr_directory=@($clrRva,$clrSize);idata_bytes=$idataBytes;idata_zero=$idataZero;exception_directory=@($excRva,$excSize);runtime_function_count=if($excSize%12-eq0){[int]($excSize/12)}else{0};xdata_bytes=$xbytes.Length;xdata_sha256=(Sha $xbytes);unwind_sidecar_bytes=$side.Length;unwind_sidecar_sha256=(Sha $side)}
}

$probeAudit=Inspect-Image $dll 'B3A3Validate' ($dll+'.unwindinfo.bin')
$candidateAudit=Inspect-Image $productionDll 'Lexer' ($productionDll+'.unwindinfo.bin')
if($candidateAudit.runtime_function_count-le22){$script:failures.Add('Candidate runtime-function count did not exceed accepted E4-C 13 plus A1/A2 source extension.')}
Copy-Item -LiteralPath $A1Source -Destination (Join-Path $EvidenceRoot 'B3A1-Helper-Source.sharnou') -Force
Copy-Item -LiteralPath $A2Source -Destination (Join-Path $EvidenceRoot 'B3A2-MacroSource.sharnou') -Force
Copy-Item -LiteralPath $A3Source -Destination (Join-Path $EvidenceRoot 'B3A3-ConditionalProjection.sharnou') -Force
Copy-Item -LiteralPath $ProbeSource -Destination (Join-Path $EvidenceRoot 'B3A3-ConditionalProjectionProbe.sharnou') -Force
Copy-Item -LiteralPath $ProductionSource -Destination (Join-Path $EvidenceRoot 'B3A3-Production-Candidate.sharnou') -Force
Copy-Item -LiteralPath $BaselineSource -Destination (Join-Path $EvidenceRoot 'Sharnou-E4A-Lexer-Baseline.sharnou') -Force
Copy-Item -LiteralPath $dll -Destination (Join-Path $EvidenceRoot 'B3A3-ConditionalProjectionProbe.dll') -Force
Copy-Item -LiteralPath $productionDll -Destination (Join-Path $EvidenceRoot 'Sharnou-A3-Candidate.dll') -Force
Copy-Item -LiteralPath $compileLog -Destination (Join-Path $EvidenceRoot 'probe-compile.log') -Force
Copy-Item -LiteralPath $candidateCompileLog -Destination (Join-Path $EvidenceRoot 'candidate-compile.log') -Force
Copy-Item -LiteralPath $peLog -Destination (Join-Path $EvidenceRoot 'probe-pe.log') -Force
Copy-Item -LiteralPath $candidatePeLog -Destination (Join-Path $EvidenceRoot 'candidate-pe.log') -Force
$workflowSource=Join-Path $repoRoot '.github\workflows\rea6-1b3-b3-a3-conditional-projection.yml'
if(-not(Test-Path -LiteralPath $workflowSource -PathType Leaf)){throw 'B3-A3 workflow source missing before evidence packaging.'}
Copy-Item -LiteralPath $workflowSource -Destination (Join-Path $EvidenceRoot 'rea6-1b3-b3-a3-conditional-projection.yml') -Force
$report=[ordered]@{
 schema='sharnou-rea61b3-b3-a3-native-build-qualification/0'
 disposition=$(if($script:failures.Count-eq0){'BUILD_PASS_NOT_QUALIFIED'}else{'REVISE'})
 ancestry=[ordered]@{e4c_source_ancestor='2d96f2525d7d57cb4ba0a141af34af666472c701';a2_accepted_documentation_commit='65a61469a1019a4a715fe8422b5bb9223db41d67';engine_commit=$engineHead;compiler_commit=$compilerHead;stage0_blob=$stageBlob}
 runner=[ordered]@{os=$env:RUNNER_OS;arch=$env:RUNNER_ARCH;name=$env:RUNNER_NAME;run_id=$env:GITHUB_RUN_ID;attempt=$env:GITHUB_RUN_ATTEMPT}
 sources=[ordered]@{
  a1=[ordered]@{bytes=$a1.Length;sha256=(Sha $a1);git_blob=$A1Blob}
  a2=[ordered]@{bytes=$a2.Length;sha256=(Sha $a2);git_blob=$A2Blob}
  a3=[ordered]@{bytes=$a3.Length;sha256=(Sha $a3);git_blob=$A3Blob}
  probe=[ordered]@{bytes=$probe.Length;sha256=(Sha $probe);git_blob=$ProbeBlob}
  candidate=[ordered]@{bytes=$production.Length;sha256=(Sha $production);git_blob=$ProductionBlob}
  baseline=[ordered]@{bytes=$baseline.Length;sha256=(Sha $baseline);git_blob=$BaselineBlob}
 }
 probe=$probeAudit;candidate=$candidateAudit
 checks=$script:checks.ToArray();check_count=$script:checks.Count;pass_count=@($script:checks|Where-Object result -eq 'PASS').Count;fail_count=@($script:checks|Where-Object result -eq 'FAIL').Count
 failures=$script:failures.ToArray()
 boundary='Only the isolated B3A3Validate test DLL was loaded in this build-only stage. The E4-C product DLL was not modified, loaded or called. The A3 candidate was compiled and inspected but not loaded or called. No Lexer export integration is included.'
 limitations=@('This run verifies source composition, native compilation and PE/unwind boundaries only.','No A3 native test matrix or runtime behavior is qualified by this build-only run.','No conditional evaluator or projection acceptance is claimed.')
}
$report|ConvertTo-Json -Depth 12|Set-Content -LiteralPath (Join-Path $EvidenceRoot 'B3A3-Build-Report.json') -Encoding utf8
$manifest=@();foreach($f in (Get-ChildItem -LiteralPath $EvidenceRoot -File -Recurse|Sort-Object FullName)){$rel=$f.FullName.Substring($EvidenceRoot.Length).TrimStart('\','/');$manifest+=('{0}  {1}  {2}' -f $f.Length,(FileSha $f.FullName),$rel)}
$manifest|Set-Content -LiteralPath (Join-Path $EvidenceRoot 'B3A3-SHA256SUMS.txt') -Encoding utf8
if($script:failures.Count-ne0){throw "B3-A3 build qualification has $($script:failures.Count) failed checks: $($script:failures -join '; ')"}
$zip=Join-Path (Split-Path $EvidenceRoot -Parent) 'REA6.1B.3-B3-A3-Build-Evidence.zip'
if(Test-Path -LiteralPath $zip){Remove-Item -LiteralPath $zip -Force}
[IO.Compression.ZipFile]::CreateFromDirectory($EvidenceRoot,$zip,[IO.Compression.CompressionLevel]::Optimal,$false)
Write-Host ("B3-A3 BUILD PASS {0} checks; runtime qualification NOT PERFORMED; {1}" -f $script:checks.Count,$zip) -ForegroundColor Green
