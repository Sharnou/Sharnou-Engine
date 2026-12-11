[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$EvidenceRoot,
    [Parameter(Mandatory=$true)][string]$FrozenCorpusPath,
    [Parameter(Mandatory=$true)][string]$ReviewOutput
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem

$ExpectedPrimaryRun='48772670730'
$ExpectedEngineHead='d7215cc313926bc38ebd97aa7278bdbda1ac1008'
$ExpectedCompiler='915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
$ExpectedBase='2d96f2525d7d57cb4ba0a141af34af666472c701'
$ExpectedCorpusSha='78491fab6b9c1173d665ef03c4691e6d009c23638867e026299b2cb238f87bad'
$ExpectedCandidateSha='e0be96eb3cdd1347b6564eb2b9582d9b3a6cbf64275948f69e493e97e97754b7'
$ExpectedBaselineSha='00d27b7e3f1719bafff28c3b8c8a1598595aa0aa90f4b53d5216704448598d7f'
$ExpectedSourceSha='97c7396d8da616f09bd066dc35f3ba031704325396139f1b091589f60e8baa77'

if($env:RUNNER_OS -ne 'Windows' -or $env:RUNNER_ARCH -ne 'X64' -or
   -not [Environment]::Is64BitProcess -or -not [BitConverter]::IsLittleEndian){
    throw 'A4 independent review requires little-endian Windows AMD64.'
}
$utf8=[Text.UTF8Encoding]::new($false)
$script:checks=[Collections.Generic.List[object]]::new()
$script:failures=[Collections.Generic.List[string]]::new()
$script:allocations=[Collections.Generic.List[IntPtr]]::new()
$script:loadedModules=[Collections.Generic.List[IntPtr]]::new()
$script:reviewLedger=[Collections.Generic.List[object]]::new()

function HashBytes([AllowNull()][AllowEmptyCollection()][byte[]]$data){
    if($null -eq $data){$data=[byte[]]::new(0)}
    [byte[]]$normalized=$data
    $h=[Security.Cryptography.SHA256]::Create()
    try{
        [byte[]]$digest=$h.ComputeHash([byte[]]$normalized)
        return ([BitConverter]::ToString($digest)).Replace('-','').ToLowerInvariant()
    }finally{$h.Dispose()}
}
function HashFile([string]$path){return (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()}
function BytesEqual([byte[]]$a,[byte[]]$b){
    if($null -eq $a -or $null -eq $b){return ($null -eq $a -and $null -eq $b)}
    if($a.Length -ne $b.Length){return $false}
    for($i=0;$i -lt $a.Length;$i++){if($a[$i] -ne $b[$i]){return $false}}
    return $true
}
function Check([string]$name,[bool]$passed,[string]$detail=''){
    $script:checks.Add([pscustomobject]@{name=$name;passed=$passed;detail=$detail})
    if(-not $passed){$script:failures.Add("$name :: $detail")}
}
function New-Span([byte[]]$payload,[int]$capacity,[byte]$fill){
    if($capacity -lt 0){throw 'Negative native span capacity.'}
    if($null -eq $payload){$payload=[byte[]]@()}
    if($payload.Length -gt $capacity){throw "Payload length $($payload.Length) exceeds capacity $capacity."}
    $raw=[Runtime.InteropServices.Marshal]::AllocHGlobal([Math]::Max(2,$capacity+2))
    $script:allocations.Add($raw)
    [Runtime.InteropServices.Marshal]::WriteByte($raw,0,[byte]0xA5)
    for($i=0;$i -lt $capacity;$i++){
        $value=$fill
        if($i -lt $payload.Length){$value=$payload[$i]}
        [Runtime.InteropServices.Marshal]::WriteByte($raw,$i+1,[byte]$value)
    }
    [Runtime.InteropServices.Marshal]::WriteByte($raw,$capacity+1,[byte]0x5A)
    return [pscustomobject]@{base=$raw;data=[IntPtr]::Add($raw,1);capacity=$capacity}
}
function Read-Span([object]$span){
    $out=[byte[]]::new($span.capacity)
    for($i=0;$i -lt $span.capacity;$i++){$out[$i]=[Runtime.InteropServices.Marshal]::ReadByte($span.data,$i)}
    return ,$out
}
function Check-Guards([object]$span){
    return ([Runtime.InteropServices.Marshal]::ReadByte($span.base,0)-eq 0xA5 -and
            [Runtime.InteropServices.Marshal]::ReadByte($span.base,$span.capacity+1)-eq 0x5A)
}
function Free-Span([object]$span){
    if($null -eq $span){return}
    try{[Runtime.InteropServices.Marshal]::FreeHGlobal($span.base)}catch{}
    $script:allocations.Remove($span.base)|Out-Null
}
function Free-All{
    foreach($module in $script:loadedModules){try{[Runtime.InteropServices.NativeLibrary]::Free($module)}catch{}}
    $script:loadedModules.Clear()
    foreach($allocation in $script:allocations){try{[Runtime.InteropServices.Marshal]::FreeHGlobal($allocation)}catch{}}
    $script:allocations.Clear()
}
function New-NativeDelegateType{
    $an=[Reflection.AssemblyName]::new('B3A4_Independent_Lexer_Delegate')
    $ab=[Reflection.Emit.AssemblyBuilder]::DefineDynamicAssembly($an,[Reflection.Emit.AssemblyBuilderAccess]::Run)
    $mb=$ab.DefineDynamicModule('Review')
    $tb=$mb.DefineType('LexerCall',[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Class -bor [Reflection.TypeAttributes]::Sealed,[MulticastDelegate])
    $ctorAttrs=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::RTSpecialName
    $ctor=$tb.DefineConstructor($ctorAttrs,[Reflection.CallingConventions]::Standard,[Type[]]@([object],[IntPtr]))
    $ctor.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
    $invokeAttrs=[Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::Virtual
    $invoke=$tb.DefineMethod('Invoke',$invokeAttrs,[int],[Type[]]@([IntPtr],[UInt32],[IntPtr],[UInt32]))
    $invoke.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
    $attrCtor=[Runtime.InteropServices.UnmanagedFunctionPointerAttribute].GetConstructor([Type[]]@([Runtime.InteropServices.CallingConvention]))
    $tb.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($attrCtor,[object[]]@([Runtime.InteropServices.CallingConvention]::Winapi)))
    return $tb.CreateType()
}
function Verify-Manifest([string]$name){
    $path=Join-Path $EvidenceRoot $name
    if(-not(Test-Path -LiteralPath $path -PathType Leaf)){Check "$name exists" $false 'missing';return}
    $rows=[IO.File]::ReadAllLines($path)
    $seen=0;$errors=[Collections.Generic.List[string]]::new()
    foreach($row in $rows){
        if([string]::IsNullOrWhiteSpace($row)){continue}
        if($row -notmatch '^(\d+)\s{2}([0-9a-f]{64})\s{2}(.+)$'){$errors.Add("malformed: $row");continue}
        $length=[Int64]$Matches[1];$sha=$Matches[2];$relative=$Matches[3].Replace('/',[IO.Path]::DirectorySeparatorChar)
        $file=Join-Path $EvidenceRoot $relative
        if(-not(Test-Path -LiteralPath $file -PathType Leaf)){$errors.Add("missing: $relative");continue}
        $info=Get-Item -LiteralPath $file;$actual=HashFile $file
        if($info.Length -ne $length -or $actual -ne $sha){$errors.Add("mismatch: $relative bytes=$($info.Length) sha=$actual");continue}
        $seen++
    }
    Check "$name validates every listed file" ($errors.Count -eq 0 -and $seen -eq $rows.Count) "verified=$seen entries=$($rows.Count); errors=$($errors -join '; ')"
}
function Rva-Offset([byte[]]$image,[object[]]$sections,[UInt32]$rva){
    foreach($section in $sections){
        $span=[UInt64][Math]::Max([UInt64]$section.virtualSize,[UInt64]$section.rawSize)
        if([UInt64]$rva -ge [UInt64]$section.virtualAddress -and [UInt64]$rva -lt ([UInt64]$section.virtualAddress+$span)){
            $delta=[UInt64]$rva-[UInt64]$section.virtualAddress
            if($delta -ge [UInt64]$section.rawSize){throw "PE RVA $rva falls in virtual-only region."}
            $offset=[UInt64]$section.rawPointer+$delta
            if($offset -ge [UInt64]$image.Length){throw "PE RVA $rva lies outside image."}
            return [int]$offset
        }
    }
    throw "Unmapped PE RVA $rva"
}
function Inspect-PE([string]$path,[string]$sidecar,[string]$expectedExport){
    [byte[]]$image=[IO.File]::ReadAllBytes($path)
    if($image.Length -lt 512 -or $image[0] -ne 0x4D -or $image[1] -ne 0x5A){throw "Invalid MZ header: $path"}
    $pe=[BitConverter]::ToInt32($image,0x3C)
    if($pe -lt 0 -or $pe+24 -ge $image.Length -or [BitConverter]::ToUInt32($image,$pe) -ne 0x4550){throw "Invalid PE signature: $path"}
    $machine=[BitConverter]::ToUInt16($image,$pe+4)
    $sectionCount=[BitConverter]::ToUInt16($image,$pe+6)
    $characteristics=[BitConverter]::ToUInt16($image,$pe+22)
    $optionalSize=[BitConverter]::ToUInt16($image,$pe+20)
    $opt=$pe+24;$magic=[BitConverter]::ToUInt16($image,$opt)
    $directoryCount=[BitConverter]::ToUInt32($image,$opt+108)
    if($magic -ne 0x20B -or $directoryCount -lt 15){throw "Not a complete PE32+ image: $path"}
    $directories=@{}
    foreach($i in @(0,1,3,9,11,12,13,14)){
        $directories[$i]=@([BitConverter]::ToUInt32($image,$opt+112+$i*8),[BitConverter]::ToUInt32($image,$opt+116+$i*8))
    }
    $sections=@()
    $sectionBase=$opt+$optionalSize
    for($i=0;$i -lt $sectionCount;$i++){
        $at=$sectionBase+$i*40
        if($at+40 -gt $image.Length){throw 'PE section table truncated.'}
        $sections += [pscustomobject]@{
            name=[Text.Encoding]::ASCII.GetString($image,$at,8).Trim([char]0)
            virtualSize=[BitConverter]::ToUInt32($image,$at+8)
            virtualAddress=[BitConverter]::ToUInt32($image,$at+12)
            rawSize=[BitConverter]::ToUInt32($image,$at+16)
            rawPointer=[BitConverter]::ToUInt32($image,$at+20)
        }
    }
    $exportNames=@()
    $expRva=$directories[0][0];$expSize=$directories[0][1]
    if($expRva -gt 0 -and $expSize -ge 40){
        $exp=Rva-Offset $image $sections $expRva
        $functionCount=[BitConverter]::ToUInt32($image,$exp+20)
        $nameCount=[BitConverter]::ToUInt32($image,$exp+24)
        $nameRva=[BitConverter]::ToUInt32($image,$exp+32)
        $ordinalRva=[BitConverter]::ToUInt32($image,$exp+36)
        $nameOffset=Rva-Offset $image $sections $nameRva
        $ordinalOffset=Rva-Offset $image $sections $ordinalRva
        for($i=0;$i -lt $nameCount;$i++){
            $rva=[BitConverter]::ToUInt32($image,$nameOffset+$i*4)
            $at=Rva-Offset $image $sections $rva;$end=$at
            while($end -lt $image.Length -and $image[$end] -ne 0){$end++}
            if($end -ge $image.Length){throw 'Export name unterminated.'}
            $ordinal=[BitConverter]::ToUInt16($image,$ordinalOffset+$i*2)
            if($ordinal -ge $functionCount){throw 'Export ordinal outside function table.'}
            $exportNames += [Text.Encoding]::ASCII.GetString($image,$at,$end-$at)
        }
    }
    $noImports=$true
    foreach($i in @(1,9,11,12,13,14)){if($directories[$i][0] -ne 0 -or $directories[$i][1] -ne 0){$noImports=$false}}
    $idata=$sections|Where-Object name -eq '.idata'|Select-Object -First 1
    $idataZero=$false
    if($null -ne $idata -and $idata.rawSize -eq 512){
        $idataZero=$true
        for($i=0;$i -lt $idata.rawSize;$i++){if($image[[int]$idata.rawPointer+$i] -ne 0){$idataZero=$false;break}}
    }
    $pdata=$sections|Where-Object name -eq '.pdata'|Select-Object -First 1
    $xdata=$sections|Where-Object name -eq '.xdata'|Select-Object -First 1
    $exceptionRva=$directories[3][0];$exceptionSize=$directories[3][1]
    $xdataMatch=$false
    if($null -ne $xdata -and (Test-Path -LiteralPath $sidecar -PathType Leaf)){
        [byte[]]$embedded=[byte[]]::new([int]$xdata.virtualSize)
        [Buffer]::BlockCopy($image,[int]$xdata.rawPointer,$embedded,0,$embedded.Length)
        [byte[]]$side=[IO.File]::ReadAllBytes($sidecar)
        $xdataMatch=(HashBytes $embedded) -eq (HashBytes $side)
    }
    Check "$expectedExport PE is AMD64 DLL/PE32+" ($machine -eq 0x8664 -and $magic -eq 0x20B -and ($characteristics -band 0x2000) -ne 0) "machine=$machine magic=$magic chars=$characteristics"
    Check "$expectedExport export table contains one exact export" ($exportNames.Count -eq 1 -and $exportNames[0] -ceq $expectedExport) ($exportNames -join ',')
    Check "$expectedExport import/IAT/TLS/bound/delay/CLR directories are zero" $noImports ''
    Check "$expectedExport .idata section is exactly 512 zero bytes" ($null -ne $idata -and $idata.rawSize -eq 512 -and $idataZero) "size=$($idata.rawSize);zero=$idataZero"
    Check "$expectedExport exception table maps exactly to .pdata" ($null -ne $pdata -and $exceptionRva -eq $pdata.virtualAddress -and $exceptionSize -eq $pdata.virtualSize -and $exceptionSize -gt 0 -and $exceptionSize%12 -eq 0) "rva=$exceptionRva;size=$exceptionSize"
    Check "$expectedExport embedded .xdata matches unwind sidecar" $xdataMatch ''
    return [pscustomobject]@{
        bytes=$image.Length;sha256=(HashBytes $image);machine=$machine;magic=$magic
        exports=$exportNames;sections=@($sections|ForEach-Object name)
        import_directories_zero=$noImports;idata_zero=$idataZero
        exception_rva=$exceptionRva;exception_bytes=$exceptionSize;runtime_function_count=[int]($exceptionSize/12)
        xdata_bytes=if($null -ne $xdata){$xdata.virtualSize}else{0};xdata_sidecar_match=$xdataMatch
    }
}
function Make-NativeCall([System.Delegate]$native,[byte[]]$inputBytes,[bool]$nullInput,[bool]$nullOutput,[int]$outputCapacity,[byte]$outputFill){
    $inputSpan=$null;$outputSpan=$null
    try{
        if(-not $nullInput){$inputSpan=New-Span $inputBytes $inputBytes.Length 0xCC}
        if(-not $nullOutput){$outputSpan=New-Span ([byte[]]@()) $outputCapacity $outputFill}
        $inputPointer=if($nullInput){[IntPtr]::Zero}else{$inputSpan.data}
        $outputPointer=if($nullOutput){[IntPtr]::Zero}else{$outputSpan.data}
        $inputLength=[UInt32]$inputBytes.Length
        [byte[]]$inputBefore=[byte[]]::new(0)
        if(-not $nullInput){$inputBefore=Read-Span $inputSpan}
        $return=[int]$native.Invoke($inputPointer,$inputLength,$outputPointer,[UInt32]$outputCapacity)
        [byte[]]$output=[byte[]]::new(0)
        if(-not $nullOutput){$output=Read-Span $outputSpan}
        [byte[]]$inputAfter=[byte[]]::new(0)
        if(-not $nullInput){$inputAfter=Read-Span $inputSpan}
        $inputImmutable=if($nullInput){$true}else{BytesEqual $inputBefore $inputAfter}
        $guards=($nullInput -or (Check-Guards $inputSpan)) -and ($nullOutput -or (Check-Guards $outputSpan))
        $tailClean=$true
        if(-not $nullOutput){
            for($i=0;$i -lt $output.Length;$i++){
                if($output[$i] -ne $outputFill){$tailClean=$false;break}
            }
        }
        return [pscustomobject]@{
            return_code=$return;output=$output;input_immutable=$inputImmutable;guards=$guards
            output_initialized=$tailClean
            input_pointer=$(if($nullInput){[IntPtr]::Zero}else{$inputSpan.data})
            output_pointer=$(if($nullOutput){[IntPtr]::Zero}else{$outputSpan.data})
        }
    }finally{
        if($null -ne $inputSpan){Free-Span $inputSpan}
        if($null -ne $outputSpan){Free-Span $outputSpan}
    }
}

$null=New-Item -ItemType Directory -Path $ReviewOutput -Force
try{
    $nativeReportPath=Join-Path $EvidenceRoot 'B3A4-Native-Report.json'
    $buildReportPath=Join-Path $EvidenceRoot 'B3A4-Build-Report.json'
    $b3PrimaryLedgerPath=Join-Path $EvidenceRoot 'b3-native\B3A4-97-Case-Ledger.json'
    $b2BaselineLedgerPath=Join-Path $EvidenceRoot 'b2-e4c-control\B2-E4C-48-Call-Ledger.json'
    $b2CandidateLedgerPath=Join-Path $EvidenceRoot 'b2-a4-candidate\B2-A4-48-Call-Ledger.json'
    $preparedMatrixPath=Join-Path $EvidenceRoot 'b2-matrix\prepared-48-call-matrix.json'
    foreach($p in @($nativeReportPath,$buildReportPath,$b3PrimaryLedgerPath,$b2BaselineLedgerPath,$b2CandidateLedgerPath,$preparedMatrixPath)){
        if(-not(Test-Path -LiteralPath $p -PathType Leaf)){throw "Missing primary evidence component: $p"}
    }
    Verify-Manifest 'B3A4-SHA256SUMS.txt'
    Verify-Manifest 'B3A4-Native-SHA256SUMS.txt'

    $build=Get-Content -LiteralPath $buildReportPath -Raw|ConvertFrom-Json -Depth 25
    $nativeReport=Get-Content -LiteralPath $nativeReportPath -Raw|ConvertFrom-Json -Depth 25
    $primaryB3Ledger=Get-Content -LiteralPath $b3PrimaryLedgerPath -Raw|ConvertFrom-Json -Depth 25
    $primaryB2Base=Get-Content -LiteralPath $b2BaselineLedgerPath -Raw|ConvertFrom-Json -Depth 25
    $primaryB2Candidate=Get-Content -LiteralPath $b2CandidateLedgerPath -Raw|ConvertFrom-Json -Depth 25
    $preparedMatrix=Get-Content -LiteralPath $preparedMatrixPath -Raw|ConvertFrom-Json -Depth 25
    $corpus=Get-Content -LiteralPath $FrozenCorpusPath -Raw|ConvertFrom-Json -Depth 30
    Check 'Frozen B3-0 corpus file SHA matches accepted corpus digest' ((HashFile $FrozenCorpusPath) -eq $ExpectedCorpusSha) (HashFile $FrozenCorpusPath)
    Check 'Frozen B3-0 corpus contains 97 unique ACCEPTed cases' ($corpus.cases.Count -eq 97 -and @($corpus.cases|ForEach-Object case_id|Sort-Object -Unique).Count -eq 97 -and @($corpus.cases|Where-Object c2_disposition -ne 'ACCEPT').Count -eq 0) "count=$($corpus.cases.Count)"
    Check 'Primary report and build report are pinned to exact reviewed run/head/compiler' (
        $nativeReport.runner.run_id -eq $ExpectedPrimaryRun -and $build.runner.run_id -eq $ExpectedPrimaryRun -and
        $nativeReport.ancestry.engine_commit -eq $ExpectedEngineHead -and $build.ancestry.engine_commit -eq $ExpectedEngineHead -and
        $nativeReport.ancestry.compiler_commit -eq $ExpectedCompiler -and $build.ancestry.compiler_commit -eq $ExpectedCompiler
    ) "run=$($nativeReport.runner.run_id); head=$($nativeReport.ancestry.engine_commit); compiler=$($nativeReport.ancestry.compiler_commit)"
    Check 'Primary B3-A4 native lane reports 97/97 B3 and 48/48 B.2 parity' ($nativeReport.disposition -eq 'PRIMARY_NATIVE_PASS_PENDING_INDEPENDENT_REVIEW' -and $nativeReport.b3.passed -eq 97 -and $nativeReport.b2.passed -eq 48 -and $nativeReport.b2.byte_identical) "disposition=$($nativeReport.disposition)"
    Check 'Primary reports 165/165 checks with zero failures' ($nativeReport.check_count -eq 165 -and $nativeReport.pass_count -eq 165 -and $nativeReport.fail_count -eq 0) "pass=$($nativeReport.pass_count); fail=$($nativeReport.fail_count)"
    Check 'Build lane reports 38/38 checks and 93/93 Compiler regression controls' ($build.disposition -eq 'BUILD_PASS_NOT_QUALIFIED' -and $build.check_count -eq 38 -and $build.pass_count -eq 38 -and $build.fail_count -eq 0 -and ($build.compiler_regressions|Measure-Object -Property passed -Sum).Sum -eq 93) ''
    Check 'Primary and build DLL hashes agree with pinned E4-C and A4 images' ($nativeReport.candidate.sha256 -eq $ExpectedCandidateSha -and $nativeReport.baseline.sha256 -eq $ExpectedBaselineSha -and $build.candidate.sha256 -eq $ExpectedCandidateSha -and $build.baseline.sha256 -eq $ExpectedBaselineSha) "candidate=$($nativeReport.candidate.sha256); baseline=$($nativeReport.baseline.sha256)"
    Check 'Primary reports all 97 B3 IDs and 48 B.2 rows as PASS' ($primaryB3Ledger.Count -eq 97 -and @($primaryB3Ledger|Where-Object disposition -ne 'PASS').Count -eq 0 -and $primaryB2Base.Count -eq 48 -and $primaryB2Candidate.Count -eq 48 -and @($primaryB2Base|Where-Object {-not $_.passed}).Count -eq 0 -and @($primaryB2Candidate|Where-Object {-not $_.passed}).Count -eq 0) ''
    Check 'Prepared B.2 matrix contains exact 48 calls with 22/10/8/5/2/1 lane decomposition' ($preparedMatrix.Count -eq 48 -and @($preparedMatrix|Where-Object lane -eq 'B2_CORPUS').Count -eq 22 -and @($preparedMatrix|Where-Object lane -eq 'B2_SHORT_CAPACITY').Count -eq 10 -and @($preparedMatrix|Where-Object lane -eq 'EXTENSION').Count -eq 8 -and @($preparedMatrix|Where-Object lane -eq 'TRANSPORT').Count -eq 5 -and @($preparedMatrix|Where-Object lane -eq 'HIGH_ADDRESS').Count -eq 2 -and @($preparedMatrix|Where-Object lane -eq 'MAX_TOKEN_SHORT_CAPACITY').Count -eq 1) ''

    $candidate=Join-Path $EvidenceRoot 'native\Sharnou-A4-Lexer-Candidate.dll'
    $baseline=Join-Path $EvidenceRoot 'native\Sharnou-E4C-Control.dll'
    $candidateSidecar=$candidate+'.unwindinfo.bin'
    $baselineSidecar=$baseline+'.unwindinfo.bin'
    Check 'Downloaded A4 candidate DLL hash is exact' ((HashFile $candidate) -eq $ExpectedCandidateSha) (HashFile $candidate)
    Check 'Downloaded accepted E4-C control DLL hash is exact' ((HashFile $baseline) -eq $ExpectedBaselineSha) (HashFile $baseline)
    $candidatePE=Inspect-PE $candidate $candidateSidecar 'Lexer'
    $baselinePE=Inspect-PE $baseline $baselineSidecar 'Lexer'

    $isolatedRoot=Join-Path $env:RUNNER_TEMP 'B3A4-Independent-Isolated'
    if(Test-Path -LiteralPath $isolatedRoot){Remove-Item -LiteralPath $isolatedRoot -Recurse -Force}
    $candidateDir=Join-Path $isolatedRoot 'A4'
    $baselineDir=Join-Path $isolatedRoot 'E4C'
    $null=New-Item -ItemType Directory -Force -Path $candidateDir,$baselineDir
    $candidateOnly=Join-Path $candidateDir 'Sharnou.dll'
    $baselineOnly=Join-Path $baselineDir 'Sharnou.dll'
    Copy-Item -LiteralPath $candidate -Destination $candidateOnly
    Copy-Item -LiteralPath $baseline -Destination $baselineOnly
    $candidateFiles=@(Get-ChildItem -LiteralPath $candidateDir -Force)
    $baselineFiles=@(Get-ChildItem -LiteralPath $baselineDir -Force)
    Check 'Independent A4 load directory contains only Sharnou.dll' ($candidateFiles.Count -eq 1 -and $candidateFiles[0].Name -eq 'Sharnou.dll') ''
    Check 'Independent E4-C load directory contains only Sharnou.dll' ($baselineFiles.Count -eq 1 -and $baselineFiles[0].Name -eq 'Sharnou.dll') ''
    Check 'Independent copies retain exact candidate and baseline hashes' ((HashFile $candidateOnly) -eq $ExpectedCandidateSha -and (HashFile $baselineOnly) -eq $ExpectedBaselineSha) ''

    $delegateType=New-NativeDelegateType
    $nativeCandidate=[IntPtr][Runtime.InteropServices.NativeLibrary]::Load([string]$candidateOnly)
    $nativeBaseline=[IntPtr][Runtime.InteropServices.NativeLibrary]::Load([string]$baselineOnly)
    $script:loadedModules.Add($nativeCandidate);$script:loadedModules.Add($nativeBaseline)
    $candidateAddress=[IntPtr][Runtime.InteropServices.NativeLibrary]::GetExport($nativeCandidate,'Lexer')
    $baselineAddress=[IntPtr][Runtime.InteropServices.NativeLibrary]::GetExport($nativeBaseline,'Lexer')
    if($candidateAddress -eq [IntPtr]::Zero -or $baselineAddress -eq [IntPtr]::Zero){throw 'Unable to resolve existing Lexer export.'}
    $candidateDelegate=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($candidateAddress,$delegateType)
    $baselineDelegate=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($baselineAddress,$delegateType)
    Check 'Only the established Lexer export was resolved from each DLL' ($candidateAddress -ne [IntPtr]::Zero -and $baselineAddress -ne [IntPtr]::Zero) ''

    # Independent exact replay of all frozen tagged SHNP1 requests through the integrated A4 Lexer export.
    $independentB3=[Collections.Generic.List[object]]::new()
    $b3Out=Join-Path $ReviewOutput 'b3-responses'
    $null=New-Item -ItemType Directory -Force -Path $b3Out
    $idx=0
    foreach($case in $corpus.cases){
        $idx++
        [byte[]]$request=[Convert]::FromBase64String([string]$case.request.base64)
        [byte[]]$expected=[Convert]::FromBase64String([string]$case.response.base64)
        if($request.Length -ne [int]$case.request.bytes -or (HashBytes $request) -ne $case.request.sha256){throw "Independent B3 request bytes/hash mismatch: $($case.case_id)"}
        if($expected.Length -ne [int]$case.response.bytes -or (HashBytes $expected) -ne $case.response.sha256){throw "Independent B3 expected response bytes/hash mismatch: $($case.case_id)"}
        $capacity=[int]$case.response.bytes
        if($null -ne $case.request.capacity){$capacity=[int]$case.request.capacity}
        $result=Make-NativeCall $candidateDelegate $request $false $false $capacity 0xA5
        $actual=[byte[]]$result.output
        $prefix=[byte[]]::new($expected.Length)
        if($expected.Length -gt 0){[Buffer]::BlockCopy($actual,0,$prefix,0,$expected.Length)}
        $exact=BytesEqual $prefix $expected
        $tailClean=$true
        for($i=$expected.Length;$i -lt $actual.Length;$i++){if($actual[$i] -ne 0xA5){$tailClean=$false;break}}
        $returnOk=($result.return_code -eq [int]$case.response.transport_return)
        $ok=$exact -and $tailClean -and $returnOk -and $result.input_immutable -and $result.guards
        if(-not $ok){throw "Independent B3 case failed $($case.case_id): ret=$($result.return_code); exact=$exact; tail=$tailClean; immutable=$($result.input_immutable); guards=$($result.guards)"}
        $responsePath=Join-Path $b3Out ('{0:D3}-{1}.bin' -f $idx,$case.case_id)
        [IO.File]::WriteAllBytes($responsePath,$prefix)
        $independentB3.Add([pscustomobject]@{
            index=$idx;case_id=$case.case_id;population=$case.population
            request_bytes=$request.Length;request_sha256=$case.request.sha256
            output_capacity=$capacity;native_return=$result.return_code;expected_return=$case.response.transport_return
            response_bytes=$prefix.Length;response_sha256=(HashBytes $prefix)
            exact_expected_response=$exact;output_tail_untouched=$tailClean
            input_immutable=$result.input_immutable;guards_preserved=$result.guards;disposition='PASS'
        })
    }
    Check 'Independent A4 Lexer replay passes all 97 frozen tagged B3 cases' ($independentB3.Count -eq 97 -and @($independentB3|Where-Object disposition -ne 'PASS').Count -eq 0) "$($independentB3.Count)/97"
    $independentB3.ToArray()|ConvertTo-Json -Depth 20|Set-Content -LiteralPath (Join-Path $ReviewOutput 'B3A4-Independent-B3-97-Case-Ledger.json') -Encoding utf8

    # Independent replay of the 48 frozen E4-C B.2 cases, using separately prepared exact inputs.
    $independentB2=[Collections.Generic.List[object]]::new()
    $b2Out=Join-Path $ReviewOutput 'b2-responses'
    $null=New-Item -ItemType Directory -Force -Path $b2Out
    $index=0
    foreach($vector in $preparedMatrix){
        $index++
        $inputPath=Join-Path (Join-Path $EvidenceRoot 'b2-matrix') $vector.input_path
        [byte[]]$inputBytes= [IO.File]::ReadAllBytes($inputPath)
        if($inputBytes.Length -ne [int]$vector.input_bytes -or (HashBytes $inputBytes) -ne $vector.input_sha256){throw "Independent B2 input bytes/hash mismatch: $($vector.case_id)"}
        $nullInput=[bool]$vector.null_input
        $nullOutput=[bool]$vector.null_output
        $capacity=[int]$vector.capacity
        $baselineResult=Make-NativeCall $baselineDelegate $inputBytes $nullInput $nullOutput $capacity 0xA5
        $candidateResult=Make-NativeCall $candidateDelegate $inputBytes $nullInput $nullOutput $capacity 0xA5
        $expectedReturn=[int]$vector.expected_return
        $baselineReturnOk=$baselineResult.return_code -eq $expectedReturn
        $candidateReturnOk=$candidateResult.return_code -eq $expectedReturn
        $sameOutput=BytesEqual $baselineResult.output $candidateResult.output
        $candidateHash=HashBytes $candidateResult.output
        $baselineHash=HashBytes $baselineResult.output
        $expectedLength=[int]$vector.expected_written_length
        $shapeOk=$true
        if($nullOutput){
            $shapeOk=($candidateResult.output.Length -eq 0 -and $baselineResult.output.Length -eq 0 -and $expectedLength -eq 0)
        }elseif($vector.expected_class -eq 'no-write'){
            $shapeOk=($candidateResult.output.Length -eq $capacity -and $baselineResult.output.Length -eq $capacity -and $candidateResult.output.Length -ge 0)
            for($i=0;$i -lt $candidateResult.output.Length;$i++){
                if($candidateResult.output[$i] -ne 0xA5 -or $baselineResult.output[$i] -ne 0xA5){$shapeOk=$false;break}
            }
        }elseif($vector.expected_class -eq 'header'){
            $shapeOk=($expectedLength -eq 36 -and $candidateResult.output.Length -eq $capacity -and $baselineResult.output.Length -eq $capacity)
            for($i=0;$i -lt $capacity;$i++){
                if($i -lt 36){continue}
                if($candidateResult.output[$i] -ne 0xA5 -or $baselineResult.output[$i] -ne 0xA5){$shapeOk=$false;break}
            }
            if($shapeOk){
                for($field=0;$field -lt 9;$field++){
                    $value=[BitConverter]::ToUInt32($candidateResult.output,$field*4)
                    if($value -ne [UInt32]$vector.expected_header_fields[$field]){$shapeOk=$false;break}
                }
            }
        }elseif($vector.expected_class -eq 'b2_success'){
            $shapeOk=($candidateResult.output.Length -eq $capacity -and $expectedLength -eq $capacity -and $capacity -ge 36)
            if($shapeOk){
                for($field=0;$field -lt 9;$field++){
                    $value=[BitConverter]::ToUInt32($candidateResult.output,$field*4)
                    if($value -ne [UInt32]$vector.expected_header_fields[$field]){$shapeOk=$false;break}
                }
                $payload=[byte[]]::new($capacity-36)
                [Buffer]::BlockCopy($candidateResult.output,36,$payload,0,$payload.Length)
                if((HashBytes $payload) -ne $vector.expected_token_sha256){$shapeOk=$false}
            }
        }
        $pointerHigh=$true
        if(-not $nullInput -and $baselineResult.input_pointer.ToInt64() -le 0xFFFFFFFFL){$pointerHigh=$false}
        if(-not $nullOutput -and $baselineResult.output_pointer.ToInt64() -le 0xFFFFFFFFL){$pointerHigh=$false}
        $guards=$baselineResult.guards -and $candidateResult.guards
        $immutable=$baselineResult.input_immutable -and $candidateResult.input_immutable
        $ok=$baselineReturnOk -and $candidateReturnOk -and $sameOutput -and $shapeOk -and $pointerHigh -and $guards -and $immutable
        if(-not $ok){throw "Independent B2 parity failure $($vector.case_id): baseline=$($baselineResult.return_code); A4=$($candidateResult.return_code); exact=$sameOutput; shape=$shapeOk; pointerHigh=$pointerHigh; guards=$guards; immutable=$immutable"}
        $responsePath=Join-Path $b2Out ('{0:D3}-{1}.bin' -f $index,$vector.case_id)
        [IO.File]::WriteAllBytes($responsePath,$candidateResult.output)
        $independentB2.Add([pscustomobject]@{
            index=$index;lane=$vector.lane;case_id=$vector.case_id;mode=$vector.mode
            input_bytes=$input.Length;input_sha256=$vector.input_sha256;capacity=$capacity
            expected_return=$expectedReturn;baseline_return=$baselineResult.return_code;candidate_return=$candidateResult.return_code
            baseline_output_bytes=$baselineResult.output.Length;candidate_output_bytes=$candidateResult.output.Length
            baseline_output_sha256=$baselineHash;candidate_output_sha256=$candidateHash
            exact_baseline_candidate_bytes=$sameOutput;expected_shape_valid=$shapeOk
            pointers_above_4gib=$pointerHigh;guards_preserved=$guards;input_immutable=$immutable
            disposition='PASS'
        })
    }
    Check 'Independent E4-C/A4 Lexer replay passes all 48 inherited B.2 controls with exact parity' ($independentB2.Count -eq 48 -and @($independentB2|Where-Object disposition -ne 'PASS').Count -eq 0) "$($independentB2.Count)/48"
    $independentB2.ToArray()|ConvertTo-Json -Depth 20|Set-Content -LiteralPath (Join-Path $ReviewOutput 'B3A4-Independent-B2-48-Case-Ledger.json') -Encoding utf8

    $report=[ordered]@{
        schema='sharnou-rea61b3-b3-a4-independent-downloaded-artifact-review/1'
        disposition=$(if($script:failures.Count -eq 0){'INDEPENDENT_REVIEW_PASS'}else{'REVISE'})
        primary=[ordered]@{run_id=$ExpectedPrimaryRun;engine_commit=$ExpectedEngineHead;compiler_commit=$ExpectedCompiler;candidate_sha256=$ExpectedCandidateSha;baseline_sha256=$ExpectedBaselineSha;corpus_sha256=$ExpectedCorpusSha}
        source_provenance=[ordered]@{e4c_base=$ExpectedBase;candidate_source_sha256=$build.source.candidate_sha256;candidate_source_blob=$build.source.candidate_blob;a1_blob=$build.source.a1_blob;a2_blob=$build.source.a2_blob;a3_blob=$build.source.a3_blob;baseline_source_blob=$build.source.baseline_blob}
        pe_reinspection=[ordered]@{candidate=$candidatePE;baseline=$baselinePE}
        independent_runtime=[ordered]@{
            b3=[ordered]@{cases=$independentB3.Count;passed=@($independentB3|Where-Object disposition -eq 'PASS').Count;core=@($independentB3|Where-Object population -eq 'B3O_CORE').Count;b3re=@($independentB3|Where-Object population -eq 'B3RE_CANDIDATE').Count}
            b2=[ordered]@{cases=$independentB2.Count;passed=@($independentB2|Where-Object disposition -eq 'PASS').Count;byte_identical=(@($independentB2|Where-Object {-not $_.exact_baseline_candidate_bytes}).Count -eq 0)}
        }
        check_count=$script:checks.Count;pass_count=@($script:checks|Where-Object passed).Count;fail_count=@($script:checks|Where-Object {-not $_.passed}).Count
        checks=$script:checks.ToArray();failures=$script:failures.ToArray()
        boundary='The primary Actions artifact was downloaded by a separate workflow run. Its two manifests were independently replayed. The reviewer independently inspected the actual PE images and loaded only the isolated E4-C control and A4 integrated candidate DLLs. The existing Lexer export was resolved from each. The 97 frozen SHNP1 requests were independently replayed through A4; the 48 B.2 cases were independently replayed against both DLLs and compared byte-for-byte. No test wrapper, extra export, sidecar runtime dependency, or E4-C product DLL modification occurred.'
    }
    $report|ConvertTo-Json -Depth 30|Set-Content -LiteralPath (Join-Path $ReviewOutput 'B3A4-Independent-Review-Report.json') -Encoding utf8
    $script:checks.ToArray()|ConvertTo-Json -Depth 15|Set-Content -LiteralPath (Join-Path $ReviewOutput 'B3A4-Independent-Review-Checks.json') -Encoding utf8
    $reviewManifest=@()
    foreach($file in (Get-ChildItem -LiteralPath $ReviewOutput -File -Recurse|Sort-Object FullName|Where-Object Name -ne 'B3A4-Independent-Review-SHA256SUMS.txt')){
        $relative=$file.FullName.Substring($ReviewOutput.Length).TrimStart('\','/')
        $reviewManifest+=('{0}  {1}  {2}' -f $file.Length,(HashFile $file.FullName),$relative)
    }
    $reviewManifest|Set-Content -LiteralPath (Join-Path $ReviewOutput 'B3A4-Independent-Review-SHA256SUMS.txt') -Encoding utf8
    if($script:failures.Count -gt 0){throw "Independent B3-A4 review found $($script:failures.Count) discrepancies: $($script:failures -join '; ')"}
    $zip=Join-Path (Split-Path $ReviewOutput -Parent) 'REA6.1B.3-B3-A4-Independent-Review.zip'
    if(Test-Path -LiteralPath $zip){Remove-Item -LiteralPath $zip -Force}
    [IO.Compression.ZipFile]::CreateFromDirectory($ReviewOutput,$zip,[IO.Compression.CompressionLevel]::Optimal,$false)
    Write-Host ("B3-A4 INDEPENDENT REVIEW PASS: B3 {0}/97; B.2 {1}/48; checks {2}/{2}; {3}" -f $independentB3.Count,$independentB2.Count,$script:checks.Count,$zip) -ForegroundColor Green
} finally {
    Free-All
}
