[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$CompilerRoot,
    [Parameter(Mandatory=$true)][string]$EvidenceRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem

$EngineRoot=$env:GITHUB_WORKSPACE
$ExpectedBase='2d96f2525d7d57cb4ba0a141af34af666472c701'
$CompilerPin='915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
$CompilerStage0Blob='23d0dd2a99093f25abae5cc4bf1829f7f0e6a469'
$AcceptedE4DllSha='00d27b7e3f1719bafff28c3b8c8a1598595aa0aa90f4b53d5216704448598d7f'
$AcceptedE4SourceSha='9e49c084fc5bf86362f1631ffa1db846b1463f0c6f83f793db55c2a7af14cbed'
$AcceptedE4SourceBlob='4f7fa39c7ee53861134f3150905aad449a46acf5'
$A1Blob='450791a6932b6ddfbee0ef39f0013f04fc882c31'
$A2Blob='190411da865fb3eaea250ec7de26b5027f352999'
$A3Blob='f64ab87b01e089870cda365ee58670e5e35346bb'

if($env:RUNNER_OS -ne 'Windows' -or $env:RUNNER_ARCH -ne 'X64' -or
   -not [Environment]::Is64BitOperatingSystem -or -not [Environment]::Is64BitProcess) {
    throw 'B3-A4 qualification requires Windows AMD64.'
}
if(-not [BitConverter]::IsLittleEndian){throw 'B3-A4 requires little-endian execution.'}

$script:checks=[Collections.Generic.List[object]]::new()
$script:failures=[Collections.Generic.List[string]]::new()
$script:suites=[Collections.Generic.List[object]]::new()
function HashBytes([byte[]]$bytes){
    $h=[Security.Cryptography.SHA256]::Create()
    try{return ([BitConverter]::ToString($h.ComputeHash($bytes))).Replace('-','').ToLowerInvariant()}
    finally{$h.Dispose()}
}
function HashFile([string]$path){
    $s=[IO.File]::OpenRead($path);$h=[Security.Cryptography.SHA256]::Create()
    try{return ([BitConverter]::ToString($h.ComputeHash($s))).Replace('-','').ToLowerInvariant()}
    finally{$h.Dispose();$s.Dispose()}
}
function GitValue([string]$root,[string[]]$argsList){
    $v=& git -C $root @argsList 2>&1
    if($LASTEXITCODE -ne 0){throw "git failed: $($argsList -join ' ') :: $($v -join ' ')"}
    return (($v|Out-String).Trim())
}
function Check([string]$name,[bool]$ok,[string]$detail=''){
    $script:checks.Add([pscustomobject]@{name=$name;result=$(if($ok){'PASS'}else{'FAIL'});detail=$detail})
    if(-not $ok){$script:failures.Add("$name :: $detail")}
}
function RvaOffset([byte[]]$image,[object[]]$sections,[UInt32]$rva){
    foreach($section in $sections){
        $span=[UInt64][Math]::Max([UInt64]$section.virtual_size,[UInt64]$section.raw_size)
        if([UInt64]$rva -ge [UInt64]$section.virtual_address -and [UInt64]$rva -lt ([UInt64]$section.virtual_address+$span)){
            $delta=[UInt64]$rva-[UInt64]$section.virtual_address
            if($delta -ge [UInt64]$section.raw_size){throw "RVA $rva maps only to virtual data"}
            $offset=[UInt64]$section.raw_pointer+$delta
            if($offset -ge [UInt64]$image.Length){throw "RVA $rva maps outside image"}
            return [int]$offset
        }
    }
    throw "Unmapped PE RVA: $rva"
}
function InspectImage([string]$path,[string]$sidecar,[string]$expectedExport){
    [byte[]]$image=[IO.File]::ReadAllBytes($path)
    if($image.Length -lt 512 -or $image[0] -ne 0x4D -or $image[1] -ne 0x5A){throw "Invalid DOS image: $path"}
    $pe=[BitConverter]::ToInt32($image,0x3C)
    if($pe -lt 0 -or $pe+24 -ge $image.Length -or [BitConverter]::ToUInt32($image,$pe) -ne 0x4550){throw "Invalid PE header: $path"}
    $machine=[BitConverter]::ToUInt16($image,$pe+4)
    $sectionsCount=[BitConverter]::ToUInt16($image,$pe+6)
    $characteristics=[BitConverter]::ToUInt16($image,$pe+22)
    $optionalSize=[BitConverter]::ToUInt16($image,$pe+20)
    $opt=$pe+24
    $magic=[BitConverter]::ToUInt16($image,$opt)
    $directoryCount=[BitConverter]::ToUInt32($image,$opt+108)
    if($magic -ne 0x20B -or $directoryCount -lt 15){throw 'Expected a PE32+ image with complete data directory table.'}
    $dirs=@{}
    foreach($i in @(0,1,3,9,11,12,13,14)){
        $dirs[$i]=@([BitConverter]::ToUInt32($image,$opt+112+$i*8),[BitConverter]::ToUInt32($image,$opt+116+$i*8))
    }
    $sectionOffset=$opt+$optionalSize
    $sections=@()
    for($i=0;$i -lt $sectionsCount;$i++){
        $at=$sectionOffset+$i*40
        if($at+40 -gt $image.Length){throw 'Truncated section table.'}
        $sections += [pscustomobject]@{
            name=[Text.Encoding]::ASCII.GetString($image,$at,8).Trim([char]0)
            virtual_size=[BitConverter]::ToUInt32($image,$at+8)
            virtual_address=[BitConverter]::ToUInt32($image,$at+12)
            raw_size=[BitConverter]::ToUInt32($image,$at+16)
            raw_pointer=[BitConverter]::ToUInt32($image,$at+20)
        }
    }
    $exports=@()
    $exportRva=$dirs[0][0];$exportSize=$dirs[0][1]
    if($exportRva -gt 0 -and $exportSize -ge 40){
        $ex=RvaOffset $image $sections $exportRva
        $functionCount=[BitConverter]::ToUInt32($image,$ex+20)
        $nameCount=[BitConverter]::ToUInt32($image,$ex+24)
        $nameArray=[BitConverter]::ToUInt32($image,$ex+32)
        $ordinalArray=[BitConverter]::ToUInt32($image,$ex+36)
        $nameAt=RvaOffset $image $sections $nameArray
        $ordinalAt=RvaOffset $image $sections $ordinalArray
        for($i=0;$i -lt $nameCount;$i++){
            $nameRva=[BitConverter]::ToUInt32($image,$nameAt+$i*4)
            $at=RvaOffset $image $sections $nameRva
            $end=$at
            while($end -lt $image.Length -and $image[$end] -ne 0){$end++}
            if($end -ge $image.Length){throw 'Unterminated PE export name.'}
            $ordinal=[BitConverter]::ToUInt16($image,$ordinalAt+$i*2)
            if($ordinal -ge $functionCount){throw 'PE export ordinal outside function table.'}
            $exports += [pscustomobject]@{name=[Text.Encoding]::ASCII.GetString($image,$at,$end-$at);ordinal=$ordinal}
        }
    }
    $forbidden=@(1,9,11,12,13,14)
    $zeroDirectories=$true
    foreach($i in $forbidden){if($dirs[$i][0] -ne 0 -or $dirs[$i][1] -ne 0){$zeroDirectories=$false}}
    $idata=$sections|Where-Object name -eq '.idata'|Select-Object -First 1
    $idataZero=$false
    if($null -ne $idata -and $idata.raw_size -eq 512){
        $idataZero=$true
        for($i=0;$i -lt $idata.raw_size;$i++){
            if($image[[int]$idata.raw_pointer+$i] -ne 0){$idataZero=$false;break}
        }
    }
    $pdata=$sections|Where-Object name -eq '.pdata'|Select-Object -First 1
    $xdata=$sections|Where-Object name -eq '.xdata'|Select-Object -First 1
    $exceptionRva=$dirs[3][0];$exceptionSize=$dirs[3][1]
    $unwindMatch=$false
    if($null -ne $xdata -and (Test-Path -LiteralPath $sidecar -PathType Leaf)){
        [byte[]]$embedded=[byte[]]::new([int]$xdata.virtual_size)
        [Buffer]::BlockCopy($image,[int]$xdata.raw_pointer,$embedded,0,$embedded.Length)
        [byte[]]$side=[IO.File]::ReadAllBytes($sidecar)
        $unwindMatch=($embedded.Length -eq $side.Length -and (HashBytes $embedded) -eq (HashBytes $side))
    }
    $amd64=($machine -eq 0x8664 -and ($characteristics -band 0x2000) -ne 0)
    Check "$expectedExport image is AMD64 PE32+ DLL" ($amd64 -and $magic -eq 0x20B) "machine=$machine magic=$magic characteristics=$characteristics"
    Check "$expectedExport is the only public export" ($exports.Count -eq 1 -and $exports[0].name -ceq $expectedExport) (($exports|ConvertTo-Json -Compress))
    Check "$expectedExport has zero import/IAT/TLS/bound/delay/CLR directories" $zeroDirectories ''
    Check "$expectedExport has exactly 512 zero .idata bytes" ($null -ne $idata -and $idata.raw_size -eq 512 -and $idataZero) "idata_size=$($idata.raw_size); all_zero=$idataZero"
    Check "$expectedExport exception directory maps to .pdata" ($null -ne $pdata -and $exceptionRva -eq $pdata.virtual_address -and $exceptionSize -eq $pdata.virtual_size -and $exceptionSize -gt 0 -and $exceptionSize%12 -eq 0) "exception=$exceptionRva/$exceptionSize pdata=$($pdata.virtual_address)/$($pdata.virtual_size)"
    Check "$expectedExport .xdata matches unwind sidecar" $unwindMatch "sidecar=$sidecar; xdata=$($xdata.virtual_size)"
    return [ordered]@{
        bytes=$image.Length;sha256=(HashBytes $image);machine=$machine;pe32plus=$magic
        characteristics=$characteristics;exports=@($exports);sections=@($sections|ForEach-Object name)
        exception_directory=$dirs[3];runtime_function_count=[int]($exceptionSize/12)
        zero_forbidden_directories=$zeroDirectories;idata_bytes=if($null -ne $idata){$idata.raw_size}else{0}
        idata_zero=$idataZero;xdata_bytes=if($null -ne $xdata){$xdata.virtual_size}else{0}
        unwind_sidecar_match=$unwindMatch
    }
}
function RunSuite([string]$name,[string]$relative,[int]$expected){
    $path=Join-Path $CompilerRoot ($relative.Replace('/',[IO.Path]::DirectorySeparatorChar))
    if(-not(Test-Path -LiteralPath $path -PathType Leaf)){throw "Missing pinned compiler test suite: $relative"}
    Push-Location $CompilerRoot
    try{$global:LASTEXITCODE=0;$output=@(& $path *>&1);$exit=[int]$global:LASTEXITCODE}finally{Pop-Location}
    $text=(($output|ForEach-Object{[string]$_}) -join [Environment]::NewLine)
    $log=Join-Path $EvidenceRoot ("compiler-"+$name+".log")
    [IO.File]::WriteAllText($log,$text,[Text.UTF8Encoding]::new($false))
    $pass=@($output|Where-Object{([string]$_) -match '^\s*PASS:'}).Count
    $fail=@($output|Where-Object{([string]$_) -match '^\s*FAIL:'}).Count
    if($name -eq 'stage7a'){
        $m=[regex]::Match($text,'Stage 7A tests:\s+(\d+) passed,\s+(\d+) failed,\s+(\d+) total\.')
        if($m.Success){$pass=[int]$m.Groups[1].Value;$fail=[int]$m.Groups[2].Value}
    }
    Check "Pinned Compiler suite $name passes $expected tests" ($exit -eq 0 -and $pass -eq $expected -and $fail -eq 0) "passed=$pass expected=$expected failed=$fail exit=$exit"
    return [pscustomobject]@{name=$name;expected=$expected;passed=$pass;failed=$fail;exit_code=$exit;log=[IO.Path]::GetFileName($log)}
}

$null=New-Item -ItemType Directory -Force -Path $EvidenceRoot
$repoHead=GitValue $EngineRoot @('rev-parse','HEAD')
$compilerHead=GitValue $CompilerRoot @('rev-parse','HEAD')
$baseAncestor=GitValue $EngineRoot @('merge-base','HEAD',$ExpectedBase)
Check 'A4 production branch is descended from the exact accepted E4-C source' ($baseAncestor -eq $ExpectedBase) "merge-base=$baseAncestor"
Check 'A4 build uses exact accepted compiler commit' ($compilerHead -eq $CompilerPin) $compilerHead
$stageBlob=GitValue $CompilerRoot @('rev-parse','HEAD:Stage0/SharnouCompiler.ps1')
Check 'A4 compiler Stage0 source is exact accepted blob' ($stageBlob -eq $CompilerStage0Blob) $stageBlob

$base=Join-Path $EngineRoot 'tests\rea6-1b2\e4\Sharnou-E4A-Lexer.sharnou'
$a1Full=Join-Path $EngineRoot 'tests\rea6-1b2\b3\a4\prerequisites\B3A1-EnvelopeProbe.sharnou'
$a1Prefix=Join-Path $EngineRoot 'tests\rea6-1b2\b3\a4\prerequisites\B3A1-Envelope-Helpers.sharnou'
$a2=Join-Path $EngineRoot 'tests\rea6-1b2\b3\a4\prerequisites\B3A2-Macro-Source.sharnou'
$a3=Join-Path $EngineRoot 'tests\rea6-1b2\b3\a4\prerequisites\B3A3-Conditional-Projection.sharnou'
$candidatePath=Join-Path $EngineRoot 'tests\rea6-1b2\b3\a4\production\B3A4-Lexer-Integration-Candidate.sharnou'
foreach($p in @($base,$a1Full,$a1Prefix,$a2,$a3,$candidatePath)){if(-not(Test-Path -LiteralPath $p -PathType Leaf)){throw "Required A4 source missing: $p"}}

$baseBytes=[IO.File]::ReadAllBytes($base);$baseText=[IO.File]::ReadAllText($base)
$a1FullText=[IO.File]::ReadAllText($a1Full);$a1PrefixText=[IO.File]::ReadAllText($a1Prefix)
$a2Text=[IO.File]::ReadAllText($a2);$a3Text=[IO.File]::ReadAllText($a3)
$candidateText=[IO.File]::ReadAllText($candidatePath)
Check 'Accepted E4-C source bytes retain exact SHA-256' ((HashBytes $baseBytes) -eq $AcceptedE4SourceSha) (HashBytes $baseBytes)
$baseBlob=GitValue $EngineRoot @('rev-parse','HEAD:tests/rea6-1b2/e4/Sharnou-E4A-Lexer.sharnou')
Check 'Accepted E4-C source Git blob remains exact' ($baseBlob -eq $AcceptedE4SourceBlob) $baseBlob
$a1Export=$a1FullText.IndexOf('export fn B3A1Validate(')
$lexerStart=$baseText.IndexOf('export fn Lexer(string input_source, string output_response) {')
if($a1Export -lt 0 -or $lexerStart -lt 0){throw 'A1 or E4 source composition boundary missing.'}
$computedA1Prefix=$a1FullText.Substring(0,$a1Export)
Check 'A1 private helper prefix exactly matches copied prerequisite' ($computedA1Prefix -ceq $a1PrefixText) ''
Check 'A1 full source blob matches accepted A1 input' ((GitValue $EngineRoot @('rev-parse','HEAD:tests/rea6-1b2/b3/a4/prerequisites/B3A1-EnvelopeProbe.sharnou')) -eq $A1Blob) $A1Blob
Check 'A2 helper source Git blob matches accepted A2 input' ((GitValue $EngineRoot @('rev-parse','HEAD:tests/rea6-1b2/b3/a4/prerequisites/B3A2-Macro-Source.sharnou')) -eq $A2Blob) $A2Blob
Check 'A3 helper source Git blob matches accepted A3 input' ((GitValue $EngineRoot @('rev-parse','HEAD:tests/rea6-1b2/b3/a4/prerequisites/B3A3-Conditional-Projection.sharnou')) -eq $A3Blob) $A3Blob
Check 'A1 private prefix has no exported test wrapper' (-not $a1PrefixText.Contains('export fn '))
Check 'A2 and A3 sources have no public export declarations' (([regex]::Matches($a2Text,'(?m)^\s*export\s+fn\s+')).Count -eq 0 -and ([regex]::Matches($a3Text,'(?m)^\s*export\s+fn\s+')).Count -eq 0)

$baselineLexer=$baseText.Substring($lexerStart)
$legacyStart=$baselineLexer.IndexOf('            if (source_length > 1048576) {')
$legacyEnd=$baselineLexer.LastIndexOf(([string][char]10+'    return result;'))
if($legacyStart -lt 0 -or $legacyEnd -lt $legacyStart){throw 'Exact E4-C legacy lexer branch not found.'}
$legacyBlock=$baselineLexer.Substring($legacyStart,$legacyEnd-$legacyStart)
$expectedLexer=@'
export fn Lexer(string input_source, string output_response) {
    // Preserve the original two-pointer null observation and response-capacity order.
    let input_is_null = sh_string_is_null(input_source);
    let output_is_null = sh_string_is_null(output_response);
    let pointer_is_null = 0;
    let result = -3;
    let output_capacity = 0;
    let source_length = 0;
    let is_shnp1 = 0;
    let tag_byte_0 = 0;
    let tag_byte_1 = 0;
    let tag_byte_2 = 0;
    let tag_byte_3 = 0;
    let tag_byte_4 = 0;

    // Keep the established legacy lexer state and return behavior unchanged.
    let write_a = 0;
    let write_b = 0;
    let write_c = 0;
    let write_d = 0;
    let write_e = 0;
    let write_f = 0;
    let write_g = 0;
    let write_h = 0;
    let write_i = 0;
    let preflight_bytes = -3;
    let token_count = 0;
    let full_response_bytes = 0;
    let resource_rejected = 0;
    let emitted_bytes = -3;

    if (input_is_null == 1) { pointer_is_null = 1; }
    if (output_is_null == 1) { pointer_is_null = 1; }
    if (pointer_is_null == 1) {
        result = -1;
    } else {
        output_capacity = sh_string_length(output_response);
        if (output_capacity < 36) {
            result = -2;
        } else {
            // This is the first input-length observation. Tag reads are gated by >=5.
            source_length = sh_string_length(input_source);
            if (source_length >= 5) {
                tag_byte_0 = sh_span_read_u8_at(input_source, 0);
                tag_byte_1 = sh_span_read_u8_at(input_source, 1);
                tag_byte_2 = sh_span_read_u8_at(input_source, 2);
                tag_byte_3 = sh_span_read_u8_at(input_source, 3);
                tag_byte_4 = sh_span_read_u8_at(input_source, 4);
                if (tag_byte_0 == 0) {
                    if (tag_byte_1 == 83) {
                        if (tag_byte_2 == 72) {
                            if (tag_byte_3 == 78) {
                                if (tag_byte_4 == 80) { is_shnp1 = 1; }
                            }
                        }
                    }
                }
            }
            if (is_shnp1 == 1) {
                // A tagged request must bypass the legacy one-megabyte raw-source guard.
                // B3A3Analyze owns the frozen SHNP1 envelope, macro, source and SHP1 phases.
                result = B3A3Analyze(input_source, output_response);
            } else {
                // Every non-tagged request follows the byte-identical accepted E4-C path.
'@ + ([string][char]10) + $legacyBlock + @'

            }
        }
    }
    return result;
}
'@
$nl=[string][char]10
$expectedCandidate=$computedA1Prefix+$baseText.Substring(0,$lexerStart)+$a2Text+$a3Text+$nl+$expectedLexer
Check 'A4 candidate is exact E4-C prefix plus accepted A1/A2/A3 private helpers and the Lexer dispatcher' ($candidateText -ceq $expectedCandidate) ''
Check 'A4 candidate retains exactly one export named Lexer' (([regex]::Matches($candidateText,'(?m)^\s*export\s+fn\s+')).Count -eq 1 -and $candidateText.Contains('export fn Lexer(string input_source, string output_response)')) ''
Check 'A4 candidate exposes no private B3 validation wrapper' (-not $candidateText.Contains('export fn B3A1Validate(') -and -not $candidateText.Contains('export fn B3A3Validate(')) ''
Check 'A4 tag reads are gated by source length at least five' ($candidateText.Contains('if (source_length >= 5)') -and $candidateText.IndexOf('if (source_length >= 5)') -lt $candidateText.IndexOf('sh_span_read_u8_at(input_source, 0)')) ''
Check 'A4 recognizes only the exact 00 53 48 4E 50 prefix' ($candidateText.Contains('if (tag_byte_0 == 0)') -and $candidateText.Contains('if (tag_byte_1 == 83)') -and $candidateText.Contains('if (tag_byte_2 == 72)') -and $candidateText.Contains('if (tag_byte_3 == 78)') -and $candidateText.Contains('if (tag_byte_4 == 80)')) ''
Check 'A4 SHNP1 dispatch precedes the inherited 1 MiB raw-source guard' ($candidateText.IndexOf('result = B3A3Analyze(input_source, output_response);') -lt $candidateText.IndexOf('if (source_length > 1048576)')) ''
Check 'A4 contains the unchanged E4-C legacy branch byte sequence' ($candidateText.Contains($legacyBlock)) ''
Check 'A4 product source has no foreign module or symbol loader' (-not ($candidateText -match '(?im)\b(LoadLibrary[AW]?|GetProcAddress|NativeLibrary::Load|DllImportAttribute|Assembly\.Load)\b')) ''

$compilerScript=Join-Path $CompilerRoot 'Stage0\SharnouCompiler.ps1'
$peVerifier=Join-Path $CompilerRoot 'Tools\SharnouPEVerify.ps1'
if(-not(Test-Path -LiteralPath $compilerScript -PathType Leaf) -or -not(Test-Path -LiteralPath $peVerifier -PathType Leaf)){throw 'Missing pinned Sharnou Compiler entrypoint or PE verifier.'}
$buildDir=Join-Path $EvidenceRoot 'native'
$null=New-Item -ItemType Directory -Force -Path $buildDir
$baselineDll=Join-Path $buildDir 'Sharnou-E4C-Control.dll'
$candidateDll=Join-Path $buildDir 'Sharnou-A4-Lexer-Candidate.dll'
$old=Get-Location
try{
    Set-Location $CompilerRoot
    $o=& $compilerScript -Source $base -Output $baselineDll -OutputKind DynamicLibrary *>&1
    $o|Out-File -LiteralPath (Join-Path $EvidenceRoot 'baseline-compiler-build.log') -Encoding utf8
    if(-not(Test-Path -LiteralPath $baselineDll -PathType Leaf)){throw "Compiler emitted no E4-C control image: $($o -join ' ')"}
}finally{Set-Location $old}
try{
    Set-Location $CompilerRoot
    $o=& $compilerScript -Source $candidatePath -Output $candidateDll -OutputKind DynamicLibrary *>&1
    $o|Out-File -LiteralPath (Join-Path $EvidenceRoot 'a4-compiler-build.log') -Encoding utf8
    if(-not(Test-Path -LiteralPath $candidateDll -PathType Leaf)){throw "Compiler emitted no A4 candidate image: $($o -join ' ')"}
}finally{Set-Location $old}
$baselineSha=HashFile $baselineDll
Check 'Rebuilt E4-C control DLL exactly reproduces accepted product hash' ($baselineSha -eq $AcceptedE4DllSha) $baselineSha

try{
    Set-Location $CompilerRoot
    $o=& $peVerifier -Path $baselineDll -ImageKind DynamicLibrary *>&1
    $o|Out-File -LiteralPath (Join-Path $EvidenceRoot 'baseline-pe-verifier.log') -Encoding utf8
    if(($o -join [Environment]::NewLine) -notmatch 'PE verifier: PASS'){throw 'E4-C control image PE verifier failed.'}
    $o=& $peVerifier -Path $candidateDll -ImageKind DynamicLibrary *>&1
    $o|Out-File -LiteralPath (Join-Path $EvidenceRoot 'a4-pe-verifier.log') -Encoding utf8
    if(($o -join [Environment]::NewLine) -notmatch 'PE verifier: PASS'){throw 'A4 candidate image PE verifier failed.'}
}finally{Set-Location $old}

$baselineAudit=InspectImage $baselineDll ($baselineDll+'.unwindinfo.bin') 'Lexer'
$candidateAudit=InspectImage $candidateDll ($candidateDll+'.unwindinfo.bin') 'Lexer'
Check 'A4 integrated DLL preserves the one-export zero-import product boundary' ($candidateAudit.exports.Count -eq 1 -and $candidateAudit.exports[0].name -eq 'Lexer' -and $candidateAudit.zero_forbidden_directories -and $candidateAudit.idata_zero) ''

$regressions=@()
$regressions+=RunSuite 'pe-dll-exports' 'Tests/Test-PeDllExports.ps1' 26
$regressions+=RunSuite 'pe-dll-host-invocation' 'Tests/Test-PeDllHostInvocation.ps1' 33
$regressions+=RunSuite 'string-pointer-length-abi' 'Tests/Test-StringPointerLengthAbi.ps1' 11
$regressions+=RunSuite 'stage7a' 'Test.ps1' 23
$suiteTotal=0
foreach($suite in $regressions){$suiteTotal+=[int]$suite.passed}
Check 'Pinned Sharnou Compiler regression suites pass 93/93' ($suiteTotal -eq 93 -and $regressions.Count -eq 4) "$suiteTotal/93"

foreach($pair in @(
    @($base,(Join-Path $EvidenceRoot 'Sharnou-E4C-Lexer-Baseline.sharnou')),
    @($a1Full,(Join-Path $EvidenceRoot 'B3A1-EnvelopeProbe.sharnou')),
    @($a2,(Join-Path $EvidenceRoot 'B3A2-MacroSource.sharnou')),
    @($a3,(Join-Path $EvidenceRoot 'B3A3-ConditionalProjection.sharnou')),
    @($candidatePath,(Join-Path $EvidenceRoot 'B3A4-Lexer-Integration-Candidate.sharnou')),
    @($baselineDll,(Join-Path $EvidenceRoot 'Sharnou-E4C-Control.dll')),
    @($candidateDll,(Join-Path $EvidenceRoot 'Sharnou-A4-Lexer-Candidate.dll')),
    @(($baselineDll+'.unwindinfo.bin'),(Join-Path $EvidenceRoot 'Sharnou-E4C-Control.dll.unwindinfo.bin')),
    @(($candidateDll+'.unwindinfo.bin'),(Join-Path $EvidenceRoot 'Sharnou-A4-Lexer-Candidate.dll.unwindinfo.bin'))
)){
    Copy-Item -LiteralPath $pair[0] -Destination $pair[1] -Force
}

$report=[ordered]@{
    schema='sharnou-rea61b3-b3-a4-build-qualification/1'
    disposition='BUILD_PASS_NOT_QUALIFIED'
    ancestry=[ordered]@{engine_commit=$repoHead;e4c_base=$ExpectedBase;compiler_commit=$compilerHead;compiler_stage0_blob=$stageBlob}
    source=[ordered]@{
        baseline_blob=$baseBlob;baseline_sha256=(HashBytes $baseBytes);a1_blob=$A1Blob;a2_blob=$A2Blob;a3_blob=$A3Blob
        candidate_blob=(GitValue $EngineRoot @('rev-parse','HEAD:tests/rea6-1b2/b3/a4/production/B3A4-Lexer-Integration-Candidate.sharnou'))
        candidate_bytes=(Get-Item $candidatePath).Length;candidate_sha256=(HashFile $candidatePath)
    }
    baseline=[ordered]@{bytes=(Get-Item $baselineDll).Length;sha256=$baselineSha;pe=$baselineAudit}
    candidate=[ordered]@{bytes=(Get-Item $candidateDll).Length;sha256=(HashFile $candidateDll);pe=$candidateAudit}
    compiler_regressions=$regressions
    runner=[ordered]@{os=$env:RUNNER_OS;arch=$env:RUNNER_ARCH;name=$env:RUNNER_NAME;run_id=$env:GITHUB_RUN_ID;attempt=$env:GITHUB_RUN_ATTEMPT}
    checks=$script:checks.ToArray();check_count=$script:checks.Count
    pass_count=@($script:checks|Where-Object result -eq 'PASS').Count
    fail_count=@($script:checks|Where-Object result -eq 'FAIL').Count
    failures=$script:failures.ToArray()
    boundary='Static composition/build/PE stage only. Neither DLL was loaded or called in this stage. The only export is the original Lexer. The accepted E4-C control source is compiled unchanged; A4 modifies dispatch only before the legacy 1 MiB guard. Frozen 97-case B3 and 48-case E4 B.2 runtime tests are separate gates.'
}
$reportPath=Join-Path $EvidenceRoot 'B3A4-Build-Report.json'
$report|ConvertTo-Json -Depth 16|Set-Content -LiteralPath $reportPath -Encoding utf8
$manifest=@()
foreach($f in (Get-ChildItem -LiteralPath $EvidenceRoot -File -Recurse|Sort-Object FullName)){
    $rel=$f.FullName.Substring($EvidenceRoot.Length).TrimStart('\','/')
    $manifest+=('{0}  {1}  {2}' -f $f.Length,(HashFile $f.FullName),$rel)
}
$manifest|Set-Content -LiteralPath (Join-Path $EvidenceRoot 'B3A4-SHA256SUMS.txt') -Encoding utf8
if($script:failures.Count -ne 0){throw "B3-A4 build qualification has $($script:failures.Count) failures: $($script:failures -join '; ')"} 
$zip=Join-Path (Split-Path $EvidenceRoot -Parent) 'REA6.1B.3-B3-A4-Build-Evidence.zip'
if(Test-Path -LiteralPath $zip){Remove-Item -LiteralPath $zip -Force}
[IO.Compression.ZipFile]::CreateFromDirectory($EvidenceRoot,$zip,[IO.Compression.CompressionLevel]::Optimal,$false)
Write-Host ("B3-A4 BUILD PASS {0}/{1} static checks, Compiler 93/93; runtime qualification not performed; {2}" -f $report.pass_count,$report.check_count,$zip) -ForegroundColor Green
