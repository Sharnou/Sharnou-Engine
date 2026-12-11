[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$EvidenceRoot,
    [Parameter(Mandatory=$true)][string]$ReviewOutput
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ExpectedEngineCommit = '2342ebefce0b0f5b220edc4f8321b90b4547bcf5'
$ExpectedCompilerCommit = '915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
$ExpectedNativeRun = '48768309281'
$ExpectedInnerZipSha256 = '79935eea1b0ef223aa45de90d2f0fd918ca353170f94c5cd8124a924f7c51d6b'
$ExpectedProbeSha256 = '9c3db908b8f0c49726fe2d1165cefaf0e3df21f08192240c04b82befc16f90af'
$ExpectedCandidateSha256 = '7b840f47d441ec135b408c8b2da4e38eae8509bdad4dd1bb8bd1c108295a34f4'

if (-not [Environment]::Is64BitProcess -or $env:RUNNER_OS -ne 'Windows') { throw 'Independent review requires 64-bit Windows.' }
if (-not (Test-Path -LiteralPath $EvidenceRoot -PathType Container)) { throw "Downloaded evidence directory is missing: $EvidenceRoot" }
$script:checks = [Collections.Generic.List[object]]::new()
$script:failures = [Collections.Generic.List[string]]::new()
$script:ledger = [Collections.Generic.List[object]]::new()
$script:allocations = [Collections.Generic.List[IntPtr]]::new()
$script:module = [IntPtr]::Zero

function Hash-Bytes([byte[]]$bytes) {
    $h = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($h.ComputeHash($bytes))).Replace('-','').ToLowerInvariant() }
    finally { $h.Dispose() }
}
function Hash-File([string]$path) {
    $stream = [IO.File]::OpenRead($path)
    $h = [Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($h.ComputeHash($stream))).Replace('-','').ToLowerInvariant() }
    finally { $h.Dispose(); $stream.Dispose() }
}
function Hex-Bytes([byte[]]$bytes) { return ([BitConverter]::ToString($bytes)).Replace('-','').ToLowerInvariant() }
function Bytes-Equal([byte[]]$left, [byte[]]$right) {
    if ($null -eq $left -or $null -eq $right -or $left.Length -ne $right.Length) { return $false }
    for ($i=0; $i -lt $left.Length; $i++) { if ($left[$i] -ne $right[$i]) { return $false } }
    return $true
}
function Check([string]$name, [bool]$ok, [string]$detail='') {
    $script:checks.Add([pscustomobject]@{name=$name;result=$(if($ok){'PASS'}else{'FAIL'});detail=$detail})
    if (-not $ok) { $script:failures.Add($name + ': ' + $detail) }
}
function Verify-Manifest([string]$manifestName) {
    $manifestPath = Join-Path $EvidenceRoot $manifestName
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) { Check "$manifestName exists" $false 'missing'; return }
    $rows = [IO.File]::ReadAllLines($manifestPath)
    $ok = 0; $bad = [Collections.Generic.List[string]]::new()
    foreach ($row in $rows) {
        if ([string]::IsNullOrWhiteSpace($row)) { continue }
        if ($row -notmatch '^(\d+)\s{2}([0-9a-f]{64})\s{2}(.+)$') { $bad.Add("malformed: $row"); continue }
        $expectedBytes = [Int64]$Matches[1]; $expectedHash = $Matches[2]; $relative = $Matches[3].Replace('/','\')
        $path = Join-Path $EvidenceRoot $relative
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { $bad.Add("missing: $relative"); continue }
        $info = Get-Item -LiteralPath $path
        $actualHash = Hash-File $path
        if ($info.Length -ne $expectedBytes -or $actualHash -ne $expectedHash) { $bad.Add("mismatch: $relative bytes=$($info.Length) sha=$actualHash") }
        else { $ok++ }
    }
    Check "$manifestName verifies every listed file" ($bad.Count -eq 0 -and $ok -eq $rows.Count) "verified=$ok entries=$($rows.Count); errors=$($bad -join '; ')"
}
function New-DelegateAssembly([string]$name) {
    $assemblyName = [Reflection.AssemblyName]::new($name)
    $method = [Reflection.Emit.AssemblyBuilder].GetMethod('DefineDynamicAssembly',[Reflection.BindingFlags]::Public -bor [Reflection.BindingFlags]::Static,$null,[Type[]]@([Reflection.AssemblyName],[Reflection.Emit.AssemblyBuilderAccess]),$null)
    if ($null -ne $method) { return $method.Invoke($null,[object[]]@($assemblyName,[Reflection.Emit.AssemblyBuilderAccess]::Run)) }
    return [AppDomain]::CurrentDomain.DefineDynamicAssembly($assemblyName,[Reflection.Emit.AssemblyBuilderAccess]::Run)
}
function Make-NativeDelegateType {
    $ab = New-DelegateAssembly 'B3A3IndependentReviewDelegate'
    $moduleBuilder = $ab.DefineDynamicModule('ReviewModule')
    $typeBuilder = $moduleBuilder.DefineType('B3A3IndependentNativeCall',[Reflection.TypeAttributes]::Public -bor [Reflection.TypeAttributes]::Class -bor [Reflection.TypeAttributes]::Sealed,[MulticastDelegate])
    $ctorAttrs = [Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::RTSpecialName
    $ctor = $typeBuilder.DefineConstructor($ctorAttrs,[Reflection.CallingConventions]::Standard,[Type[]]@([object],[IntPtr]))
    $ctor.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
    $invokeAttrs = [Reflection.MethodAttributes]::Public -bor [Reflection.MethodAttributes]::HideBySig -bor [Reflection.MethodAttributes]::Virtual
    $invoke = $typeBuilder.DefineMethod('Invoke',$invokeAttrs,[int],[Type[]]@([IntPtr],[UInt32],[IntPtr],[UInt32]))
    $invoke.SetImplementationFlags([Reflection.MethodImplAttributes]::Runtime -bor [Reflection.MethodImplAttributes]::Managed)
    $attributeCtor = [Runtime.InteropServices.UnmanagedFunctionPointerAttribute].GetConstructor([Type[]]@([Runtime.InteropServices.CallingConvention]))
    $typeBuilder.SetCustomAttribute([Reflection.Emit.CustomAttributeBuilder]::new($attributeCtor,[object[]]@([Runtime.InteropServices.CallingConvention]::Winapi)))
    return $typeBuilder.CreateType()
}
function New-GuardedSpan([int]$count, [byte]$fill) {
    $raw = [Runtime.InteropServices.Marshal]::AllocHGlobal([Math]::Max(2,$count+2))
    $script:allocations.Add($raw)
    [Runtime.InteropServices.Marshal]::WriteByte($raw,0,[byte]0xA5)
    for ($i=0; $i -lt $count; $i++) { [Runtime.InteropServices.Marshal]::WriteByte($raw,$i+1,$fill) }
    [Runtime.InteropServices.Marshal]::WriteByte($raw,$count+1,[byte]0x5A)
    return [pscustomobject]@{raw=$raw;pointer=[IntPtr]::Add($raw,1);length=$count}
}
function Write-Span([object]$span, [byte[]]$bytes) {
    for ($i=0; $i -lt $bytes.Length; $i++) { [Runtime.InteropServices.Marshal]::WriteByte($span.pointer,$i,$bytes[$i]) }
}
function Read-Span([object]$span) {
    $bytes = [byte[]]::new($span.length)
    for ($i=0; $i -lt $span.length; $i++) { $bytes[$i] = [Runtime.InteropServices.Marshal]::ReadByte($span.pointer,$i) }
    return ,$bytes
}
function Build-Request([byte[]]$source, [string]$macroText, [bool]$withMacro) {
    $macroName = [byte[]]@(); $macroDefinition = [byte[]]@(); $macroCount = 0
    if ($withMacro) {
        $macroCount = 1
        $macroName = [Text.Encoding]::ASCII.GetBytes('REA4_TINT_MODE')
        $macroDefinition = [Text.Encoding]::ASCII.GetBytes($macroText)
    }
    $sourceOffset = 64 + (16*$macroCount)
    $nameOffset = $sourceOffset + $source.Length
    $definitionOffset = $nameOffset + $macroName.Length
    $requestBytes = $definitionOffset + $macroDefinition.Length
    $tableOffset = if ($macroCount -eq 0) { 0 } else { 64 }
    $stride = if ($macroCount -eq 0) { 0 } else { 16 }
    $memory = [IO.MemoryStream]::new(); $writer = [IO.BinaryWriter]::new($memory)
    try {
        $writer.Write([UInt32]0x504E4853); $writer.Write([UInt32]64); $writer.Write([UInt32]65536)
        $writer.Write([UInt32]0); $writer.Write([UInt32]$requestBytes); $writer.Write([UInt32]$sourceOffset)
        $writer.Write([UInt32]$source.Length); $writer.Write([UInt32]$tableOffset); $writer.Write([UInt32]$macroCount)
        $writer.Write([UInt32]$stride)
        1..6 | ForEach-Object { $writer.Write([UInt32]0) }
        if ($macroCount -eq 1) {
            $writer.Write([UInt32]$nameOffset); $writer.Write([UInt32]$macroName.Length)
            $writer.Write([UInt32]$definitionOffset); $writer.Write([UInt32]$macroDefinition.Length)
        }
        $writer.Write($source)
        if ($macroCount -eq 1) { $writer.Write($macroName); $writer.Write($macroDefinition) }
        $writer.Flush()
        $body = $memory.ToArray()
    } finally { $writer.Dispose(); $memory.Dispose() }
    $outer = [byte[]]::new($body.Length+1); $outer[0]=0
    [Buffer]::BlockCopy($body,0,$outer,1,$body.Length)
    return ,$outer
}
function Build-Response([int]$code, [int]$offset, [int]$length, [int]$line, [int]$column, [byte[]]$payload, [int]$required=-1) {
    if ($required -lt 0) { $required = 36 + $payload.Length }
    $memory = [IO.MemoryStream]::new(); $writer = [IO.BinaryWriter]::new($memory)
    try {
        $writer.Write([UInt32]0x31504853); $writer.Write([UInt32]36); $writer.Write([UInt32]$code)
        $writer.Write([UInt32]$offset); $writer.Write([UInt32]$length); $writer.Write([UInt32]$line)
        $writer.Write([UInt32]$column); $writer.Write([UInt32]$payload.Length); $writer.Write([UInt32]$required)
        if ($payload.Length -gt 0) { $writer.Write($payload) }
        $writer.Flush()
        return ,$memory.ToArray()
    } finally { $writer.Dispose(); $memory.Dispose() }
}
function Make-LineDiagnostic([byte[]]$source, [int]$at) {
    $first = $at
    while ($first -gt 0 -and $source[$first-1] -ne 10) { $first-- }
    $last = $at
    while ($last -lt $source.Length -and $source[$last] -ne 10) { $last++ }
    $lineNo = 1
    for ($i=0; $i -lt $at; $i++) { if ($source[$i] -eq 10) { $lineNo++ } }
    return [pscustomobject]@{offset=$at;length=($last-$at);line=$lineNo;column=($at-$first+1)}
}
function Mask-Projection([byte[]]$source, [int[]]$retainedLines) {
    $result = [byte[]]::new($source.Length); $lineNo = 1; $start = 0
    while ($start -lt $source.Length) {
        $end = $start
        while ($end -lt $source.Length -and $source[$end] -ne 10) { $end++ }
        $retain = ($retainedLines -contains $lineNo)
        for ($p=$start; $p -lt $end; $p++) {
            if ($retain) { $result[$p]=$source[$p] }
            elseif ($source[$p] -eq 13) { $result[$p]=13 }
            else { $result[$p]=32 }
        }
        if ($end -lt $source.Length) { $result[$end]=10; $start=$end+1; $lineNo++ }
        else { $start=$source.Length }
    }
    return ,$result
}
function Add-SuccessCase([string]$id, [string]$text, [int[]]$retainedLines, [string]$macro='7', [bool]$includeMacro=$true) {
    $src = [Text.Encoding]::ASCII.GetBytes($text)
    $payload = Mask-Projection $src $retainedLines
    $expected = Build-Response 0 0 0 0 0 $payload
    $script:cases.Add([pscustomobject]@{id=$id;source=$src;macro=$macro;include_macro=$includeMacro;expected=$expected;code=0;retained_lines=$retainedLines})
}
function Add-LineErrorCase([string]$id, [string]$text, [int]$hashAt, [int]$code, [byte[]]$message, [string]$macro='7', [bool]$includeMacro=$true) {
    $src = [Text.Encoding]::ASCII.GetBytes($text)
    $diag = Make-LineDiagnostic $src $hashAt
    $expected = Build-Response $code $diag.offset $diag.length $diag.line $diag.column $message
    $script:cases.Add([pscustomobject]@{id=$id;source=$src;macro=$macro;include_macro=$includeMacro;expected=$expected;code=$code;diagnostic=$diag})
}
function Add-EndErrorCase([string]$id, [string]$text, [byte[]]$message) {
    $src = [Text.Encoding]::ASCII.GetBytes($text)
    $lineNo = 1
    foreach ($b in $src) { if ($b -eq 10) { $lineNo++ } }
    $diag = [pscustomobject]@{offset=$src.Length;length=0;line=$lineNo;column=1}
    $expected = Build-Response 4098 $diag.offset 0 $diag.line $diag.column $message
    $script:cases.Add([pscustomobject]@{id=$id;source=$src;macro='7';include_macro=$true;expected=$expected;code=4098;diagnostic=$diag})
}
function Invoke-TestCase([object]$case, [System.Delegate]$native) {
    $request = Build-Request $case.source $case.macro $case.include_macro
    $input = New-GuardedSpan $request.Length 0
    $capacity = $case.expected.Length + 13
    $output = New-GuardedSpan $capacity 0xA5
    try {
        Write-Span $input $request
        $before = Read-Span $input
        $ret = [int]$native.Invoke($input.pointer,[UInt32]$input.length,$output.pointer,[UInt32]$output.length)
        $actual = Read-Span $output
        $responsePrefix = [byte[]]::new($case.expected.Length)
        [Buffer]::BlockCopy($actual,0,$responsePrefix,0,$responsePrefix.Length)
        $tailClean = $true
        for ($i=$case.expected.Length; $i -lt $actual.Length; $i++) { if ($actual[$i] -ne 0xA5) { $tailClean=$false; break } }
        $inputClean = Bytes-Equal (Read-Span $input) $before
        $guards = ([Runtime.InteropServices.Marshal]::ReadByte($input.raw,0) -eq 0xA5 -and [Runtime.InteropServices.Marshal]::ReadByte($input.raw,$input.length+1) -eq 0x5A -and [Runtime.InteropServices.Marshal]::ReadByte($output.raw,0) -eq 0xA5 -and [Runtime.InteropServices.Marshal]::ReadByte($output.raw,$output.length+1) -eq 0x5A)
        $equal = Bytes-Equal $responsePrefix $case.expected
        $ok = ($ret -eq 0 -and $equal -and $tailClean -and $inputClean -and $guards)
        Check "Native vector $($case.id)" $ok "ret=$ret expected=$(Hash-Bytes $case.expected) actual=$(Hash-Bytes $responsePrefix) tail=$tailClean input=$inputClean guards=$guards"
        $script:ledger.Add([pscustomobject]@{id=$case.id;request_bytes=$request.Length;request_sha256=(Hash-Bytes $request);source_bytes=$case.source.Length;expected_response_sha256=(Hash-Bytes $case.expected);actual_response_sha256=(Hash-Bytes $responsePrefix);expected_response_hex=(Hex-Bytes $case.expected);actual_response_hex=(Hex-Bytes $responsePrefix);native_return=$ret;tail_clean=$tailClean;input_immutable=$inputClean;guards=$guards;disposition=$(if($ok){'PASS'}else{'REVISE'})})
    } finally {
        # The enclosing finally releases the native allocations in deterministic order.
    }
}
function Rva-ToOffset([byte[]]$image, [object[]]$sections, [UInt32]$rva) {
    foreach ($section in $sections) {
        $span = [Math]::Max([UInt64]$section.virtual_size,[UInt64]$section.raw_size)
        if ([UInt64]$rva -ge [UInt64]$section.virtual_address -and [UInt64]$rva -lt ([UInt64]$section.virtual_address + $span)) {
            $delta = [UInt64]$rva - [UInt64]$section.virtual_address
            if ($delta -ge [UInt64]$section.raw_size) { throw 'PE RVA maps only to virtual data.' }
            $offset = [UInt64]$section.raw_offset + $delta
            if ($offset -ge [UInt64]$image.Length) { throw 'PE RVA maps outside file.' }
            return [int]$offset
        }
    }
    throw "Unmapped PE RVA $rva"
}
function Inspect-Image([string]$path, [string]$expectedExport, [string]$sidecar) {
    $image = [IO.File]::ReadAllBytes($path)
    if ($image.Length -lt 512 -or $image[0] -ne 0x4D -or $image[1] -ne 0x5A) { throw "Invalid PE DOS header: $path" }
    $pe = [BitConverter]::ToUInt32($image,0x3C)
    if ($pe + 24 -ge $image.Length -or [BitConverter]::ToUInt32($image,[int]$pe) -ne 0x00004550) { throw "Invalid PE signature: $path" }
    $machine=[BitConverter]::ToUInt16($image,[int]$pe+4); $sectionCount=[BitConverter]::ToUInt16($image,[int]$pe+6)
    $optionalSize=[BitConverter]::ToUInt16($image,[int]$pe+20); $characteristics=[BitConverter]::ToUInt16($image,[int]$pe+22)
    $optional=[int]$pe+24; $magic=[BitConverter]::ToUInt16($image,$optional)
    $directoryCount=[BitConverter]::ToUInt32($image,$optional+108)
    if ($directoryCount -lt 15) { throw 'PE has insufficient data-directory entries.' }
    $directory=@{}
    foreach ($index in @(0,1,3,9,11,12,13,14)) {
        $directory[$index]=@([BitConverter]::ToUInt32($image,$optional+112+$index*8),[BitConverter]::ToUInt32($image,$optional+116+$index*8))
    }
    $sectionBase=$optional+$optionalSize; $sections=@()
    for ($i=0; $i -lt $sectionCount; $i++) {
        $at=$sectionBase+$i*40
        $sections += [pscustomobject]@{
            name=[Text.Encoding]::ASCII.GetString($image,$at,8).Trim([char]0)
            virtual_size=[BitConverter]::ToUInt32($image,$at+8)
            virtual_address=[BitConverter]::ToUInt32($image,$at+12)
            raw_size=[BitConverter]::ToUInt32($image,$at+16)
            raw_offset=[BitConverter]::ToUInt32($image,$at+20)
        }
    }
    $exports=@()
    $exportRva=$directory[0][0]; $exportSize=$directory[0][1]
    if ($exportRva -gt 0 -and $exportSize -ge 40) {
        $exportAt=Rva-ToOffset $image $sections $exportRva
        $nameCount=[BitConverter]::ToUInt32($image,$exportAt+24)
        $nameArrayRva=[BitConverter]::ToUInt32($image,$exportAt+32)
        $nameArrayAt=Rva-ToOffset $image $sections $nameArrayRva
        for ($i=0; $i -lt $nameCount; $i++) {
            $nameRva=[BitConverter]::ToUInt32($image,$nameArrayAt+$i*4)
            $nameAt=Rva-ToOffset $image $sections $nameRva
            $end=$nameAt
            while ($end -lt $image.Length -and $image[$end] -ne 0) { $end++ }
            if ($end -ge $image.Length) { throw 'PE export name lacks NUL terminator.' }
            $exports += [Text.Encoding]::ASCII.GetString($image,$nameAt,$end-$nameAt)
        }
    }
    $forbidden=@(1,9,11,12,13,14)
    $noDependencies=$true
    foreach ($index in $forbidden) { if ($directory[$index][0] -ne 0 -or $directory[$index][1] -ne 0) { $noDependencies=$false } }
    $idata=$sections | Where-Object name -eq '.idata' | Select-Object -First 1
    $idataZero=$false
    if ($null -ne $idata -and $idata.raw_size -eq 512) {
        $idataZero=$true
        for ($i=0; $i -lt $idata.raw_size; $i++) { if ($image[[int]$idata.raw_offset+$i] -ne 0) { $idataZero=$false; break } }
    }
    $pdata=$sections | Where-Object name -eq '.pdata' | Select-Object -First 1
    $xdata=$sections | Where-Object name -eq '.xdata' | Select-Object -First 1
    $exceptionRva=$directory[3][0]; $exceptionSize=$directory[3][1]
    $unwindMatch=$false
    if ($null -ne $xdata -and (Test-Path -LiteralPath $sidecar -PathType Leaf)) {
        $embedded=[byte[]]::new([int]$xdata.virtual_size)
        [Buffer]::BlockCopy($image,[int]$xdata.raw_offset,$embedded,0,$embedded.Length)
        $side=[IO.File]::ReadAllBytes($sidecar)
        $unwindMatch=Bytes-Equal $embedded $side
    }
    Check "$expectedExport PE is AMD64 PE32+ DLL" ($machine -eq 0x8664 -and $magic -eq 0x20B -and ($characteristics -band 0x2000) -ne 0) "machine=$machine magic=$magic chars=$characteristics"
    Check "$expectedExport is the only export" ($exports.Count -eq 1 -and $exports[0] -eq $expectedExport) ($exports -join ',')
    Check "$expectedExport has no import/IAT/TLS/bound/delay/CLR directories" $noDependencies ''
    Check "$expectedExport has exactly 512 zero .idata bytes" ($null -ne $idata -and $idata.raw_size -eq 512 -and $idataZero) "idata_size=$($idata.raw_size) zero=$idataZero"
    Check "$expectedExport exception directory maps exactly to .pdata" ($null -ne $pdata -and $exceptionRva -eq $pdata.virtual_address -and $exceptionSize -eq $pdata.virtual_size -and $exceptionSize -gt 0 -and $exceptionSize%12 -eq 0) "exception=$exceptionRva/$exceptionSize pdata=$($pdata.virtual_address)/$($pdata.virtual_size)"
    Check "$expectedExport embedded .xdata equals binary unwind sidecar" $unwindMatch ''
    return [pscustomobject]@{bytes=$image.Length;sha256=(Hash-Bytes $image);exports=$exports;sections=@($sections|ForEach-Object name);exception_rva=$exceptionRva;exception_bytes=$exceptionSize;runtime_function_count=[int]($exceptionSize/12);no_dependencies=$noDependencies;idata_zero=$idataZero;unwind_match=$unwindMatch}
}

$probePath=Join-Path $EvidenceRoot 'B3A3-ConditionalProjectionProbe.dll'
$candidatePath=Join-Path $EvidenceRoot 'Sharnou-A3-Candidate.dll'
$buildPath=Join-Path $EvidenceRoot 'B3A3-Build-Report.json'
$nativePath=Join-Path $EvidenceRoot 'B3A3-Native-Report.json'
$ledgerPath=Join-Path $EvidenceRoot 'B3A3-Native-Case-Ledger.json'
$innerZip=Join-Path (Split-Path $EvidenceRoot -Parent) 'REA6.1B.3-B3-A3-Native-Evidence.zip'
$null=New-Item -ItemType Directory -Force -Path $ReviewOutput

try {
    Check 'Evidence is pinned to exact primary native run' ((Test-Path -LiteralPath $nativePath) -and (Test-Path -LiteralPath $buildPath) -and (Test-Path -LiteralPath $ledgerPath)) ''
    Verify-Manifest 'B3A3-SHA256SUMS.txt'
    Verify-Manifest 'B3A3-Native-SHA256SUMS.txt'
    Check 'Downloaded evidence ZIP has pinned SHA-256' ((Test-Path -LiteralPath $innerZip) -and (Hash-File $innerZip) -eq $ExpectedInnerZipSha256) $(if(Test-Path -LiteralPath $innerZip){Hash-File $innerZip}else{'missing'})
    Check 'Probe DLL hash matches pinned production artifact' ((Test-Path -LiteralPath $probePath) -and (Hash-File $probePath) -eq $ExpectedProbeSha256) $(if(Test-Path -LiteralPath $probePath){Hash-File $probePath}else{'missing'})
    Check 'Candidate DLL hash matches pinned production artifact' ((Test-Path -LiteralPath $candidatePath) -and (Hash-File $candidatePath) -eq $ExpectedCandidateSha256) $(if(Test-Path -LiteralPath $candidatePath){Hash-File $candidatePath}else{'missing'})

    $build=Get-Content -LiteralPath $buildPath -Raw | ConvertFrom-Json -Depth 20
    $nativeReport=Get-Content -LiteralPath $nativePath -Raw | ConvertFrom-Json -Depth 20
    $recordedLedger=Get-Content -LiteralPath $ledgerPath -Raw | ConvertFrom-Json -Depth 20
    Check 'Static build lane is 29/29 PASS, without claiming runtime' ($build.disposition -eq 'BUILD_PASS_NOT_QUALIFIED' -and $build.pass_count -eq 29 -and $build.fail_count -eq 0) "disposition=$($build.disposition); pass=$($build.pass_count); fail=$($build.fail_count)"
    Check 'Primary native lane is 63/63 PASS and remains pending independent review' ($nativeReport.disposition -eq 'PRIMARY_NATIVE_PASS_PENDING_INDEPENDENT_REVIEW' -and $nativeReport.pass_count -eq 63 -and $nativeReport.fail_count -eq 0) "disposition=$($nativeReport.disposition); pass=$($nativeReport.pass_count); fail=$($nativeReport.fail_count)"
    Check 'Native primary evidence reports 53/53 exact cases' ($nativeReport.corpus.total_cases -eq 53 -and $nativeReport.corpus.accepted_cases -eq 53 -and $recordedLedger.Count -eq 53) "report=$($nativeReport.corpus.accepted_cases)/$($nativeReport.corpus.total_cases); ledger=$($recordedLedger.Count)"
    Check 'Engine and compiler commits match pinned ancestry' ($nativeReport.ancestry.engine_commit -eq $ExpectedEngineCommit -and $nativeReport.ancestry.compiler_commit -eq $ExpectedCompilerCommit -and $build.ancestry.e4c_source_ancestor -eq '2d96f2525d7d57cb4ba0a141af34af666472c701') "engine=$($nativeReport.ancestry.engine_commit); compiler=$($nativeReport.ancestry.compiler_commit)"
    Check 'Native primary run ID is exact' ($nativeReport.runner.run_id -eq $ExpectedNativeRun -and $build.runner.run_id -eq $ExpectedNativeRun) "native=$($nativeReport.runner.run_id); build=$($build.runner.run_id)"
    Check 'No source or DLL content was changed between reports' ($nativeReport.ancestry.probe_sha256 -eq $ExpectedProbeSha256 -and $nativeReport.ancestry.candidate_sha256 -eq $ExpectedCandidateSha256 -and $build.sources.a3.git_blob -eq 'f64ab87b01e089870cda365ee58670e5e35346bb') ''
    $buildAudit=Inspect-Image $probePath 'B3A3Validate' (Join-Path $EvidenceRoot 'native\B3A3-ConditionalProjectionProbe.dll.unwindinfo.bin')
    $candidateAudit=Inspect-Image $candidatePath 'Lexer' (Join-Path $EvidenceRoot 'native\Sharnou-A3-Candidate.dll.unwindinfo.bin')
    Check 'A3 candidate retains original Lexer-only API without A3 public export' ($candidateAudit.exports.Count -eq 1 -and $candidateAudit.exports[0] -eq 'Lexer') ''

    $lf=[char]10; $cr=[char]13; $tab=[char]9
    $badStructure=[Text.Encoding]::ASCII.GetBytes('invalid conditional structure')
    $badMacro=[Text.Encoding]::ASCII.GetBytes('invalid macro table')
    $unsupported=[Text.Encoding]::ASCII.GetBytes('unsupported directive')

    $script:cases=[Collections.Generic.List[object]]::new()
    Add-SuccessCase 'IF_EQ_TRUE_AND_ELSE' ("#if REA4_TINT_MODE == 7"+$lf+"LEFT"+$lf+"#else"+$lf+"RIGHT"+$lf+"#endif"+$lf+"TAIL"+$lf) @(2,6)
    Add-SuccessCase 'IF_EQ_FALSE_AND_ELSE' ("#if REA4_TINT_MODE == 8"+$lf+"LEFT"+$lf+"#else"+$lf+"RIGHT"+$lf+"#endif"+$lf+"TAIL"+$lf) @(4,6)
    Add-SuccessCase 'IF_NE_TRUE' ("#if REA4_TINT_MODE != 8"+$lf+"YES"+$lf+"#else"+$lf+"NO"+$lf+"#endif"+$lf) @(2)
    Add-SuccessCase 'IF_NE_FALSE' ("#if REA4_TINT_MODE != 7"+$lf+"YES"+$lf+"#else"+$lf+"NO"+$lf+"#endif"+$lf) @(4)
    Add-SuccessCase 'IFNDEF_UNDEFINED' ("#ifndef NEVER_DEFINED"+$lf+"YES"+$lf+"#else"+$lf+"NO"+$lf+"#endif"+$lf) @(2)
    Add-SuccessCase 'IFNDEF_DEFINED' ("#ifndef REA4_TINT_MODE"+$lf+"NO"+$lf+"#else"+$lf+"YES"+$lf+"#endif"+$lf) @(4)
    Add-SuccessCase 'IFNDEF_ADMITTED_NAME_WITHOUT_DEFINITION' ("#ifndef REA4_TINT_MODE"+$lf+"YES"+$lf+"#else"+$lf+"NO"+$lf+"#endif"+$lf) @(2) '7' $false
    Add-SuccessCase 'NESTED_CONDITIONAL_BRANCHES' ("#if REA4_TINT_MODE == 7"+$lf+"A"+$lf+"#if REA4_TINT_MODE == 8"+$lf+"B"+$lf+"#else"+$lf+"C"+$lf+"#endif"+$lf+"#else"+$lf+"D"+$lf+"#endif"+$lf+"TAIL") @(2,6,11)
    Add-SuccessCase 'INACTIVE_PARENT_STILL_PARSES_NESTED_STACK' ("#if REA4_TINT_MODE == 8"+$lf+"D0"+$lf+"#if REA4_TINT_MODE == 7"+$lf+"D1"+$lf+"#else"+$lf+"D2"+$lf+"#endif"+$lf+"#else"+$lf+"LIVE"+$lf+"#endif"+$lf+"TAIL"+$lf) @(9,11)
    Add-SuccessCase 'INACTIVE_ERROR_WITH_MESSAGE_IS_IGNORED' ("#if REA4_TINT_MODE == 8"+$lf+"#error ignored while false"+$lf+"#else"+$lf+"LIVE"+$lf+"#endif"+$lf) @(4)
    Add-SuccessCase 'WHITESPACE_PREFIX_AND_CRLF' ((' '+$tab+[char]11+[char]12+$cr+'#if REA4_TINT_MODE == 7'+$cr+$lf+$tab+'ACTIVE'+$cr+$lf+'#else'+$cr+$lf+'INACTIVE'+$cr+$lf+'#endif'+$cr+$lf)) @(2)
    Add-SuccessCase 'NONLEADING_HASH_IS_SOURCE_TEXT' ("float x; #if REA4_TINT_MODE == 7"+$lf+'"#error is data"'+$lf) @(1,2)
    Add-SuccessCase 'LEADING_ZERO_DECIMAL' ("#if REA4_TINT_MODE == 0000007"+$lf+"SEVEN"+$lf+"#endif") @(2) '0000000007'
    Add-SuccessCase 'INT32_MAX_DECIMAL' ("#if REA4_TINT_MODE == 2147483647"+$lf+"MAX"+$lf+"#endif") @(2) '2147483647'
    Add-SuccessCase 'EMPTY_SOURCE_PRESERVES_ZERO_LENGTH' '' @()
    Add-SuccessCase 'VT_FF_HT_PREFIX' ([char]11+[char]12+$tab+' '+'#if REA4_TINT_MODE != 8'+$lf+'ACTIVE'+$lf+'#endif') @(2)
    Add-SuccessCase 'NO_FINAL_LF_ACTIVE_SOURCE' 'single active line' @(1)
    $nested32=(('#if REA4_TINT_MODE == 7'+$lf)*32)+'INSIDE'+$lf+(('#endif'+$lf)*32)+'AFTER'
    Add-SuccessCase 'MAXIMUM_NESTING_32' $nested32 @(33,66)

    $unsupportedSource="#if REA4_TINT_MODE == 8"+$lf+'#include "hidden.h"'+$lf+'#endif'
    Add-LineErrorCase 'UNSUPPORTED_INCLUDE_IN_INACTIVE_PARENT' $unsupportedSource ([Text.Encoding]::ASCII.GetByteCount("#if REA4_TINT_MODE == 8"+$lf)) 4097 $unsupported
    Add-LineErrorCase 'UNSUPPORTED_IFDEF' '#ifdef REA4_TINT_MODE' 0 4097 $unsupported
    Add-LineErrorCase 'UNSUPPORTED_ELIF' '#elif REA4_TINT_MODE == 7' 0 4097 $unsupported
    Add-LineErrorCase 'IF_UNKNOWN_IDENTIFIER_IS_MACRO_ERROR' ("#if UNKNOWN_FLAG == 7"+$lf+'X'+$lf+'#endif') 0 4099 $badMacro
    Add-LineErrorCase 'IF_MACRO_MISSING_DEFINITION_IS_MACRO_ERROR' ("#if REA4_TINT_MODE == 7"+$lf+'X'+$lf+'#endif') 0 4099 $badMacro '7' $false
    Add-LineErrorCase 'IF_SINGLE_EQUALS_REJECTED' '#if REA4_TINT_MODE = 7' 0 4098 $badStructure
    Add-LineErrorCase 'IF_TRIPLE_EQUALS_REJECTED' '#if REA4_TINT_MODE === 7' 0 4098 $badStructure
    Add-LineErrorCase 'IF_DECIMAL_OVERFLOW_REJECTED' '#if REA4_TINT_MODE == 2147483648' 0 4098 $badStructure
    Add-LineErrorCase 'ELSE_TRAILING_TOKEN_REJECTED' ("#if REA4_TINT_MODE == 7"+$lf+'A'+$lf+'#else trailing') ([Text.Encoding]::ASCII.GetByteCount("#if REA4_TINT_MODE == 7"+$lf+'A'+$lf)) 4098 $badStructure
    Add-LineErrorCase 'DUPLICATE_ELSE_REJECTED' ("#if REA4_TINT_MODE == 7"+$lf+'#else'+$lf+'#else'+$lf) ([Text.Encoding]::ASCII.GetByteCount("#if REA4_TINT_MODE == 7"+$lf+'#else'+$lf)) 4098 $badStructure
    Add-LineErrorCase 'ERROR_EMPTY_MESSAGE_REJECTED' '#error' 0 4098 $badStructure
    Add-LineErrorCase 'ERROR_REQUIRES_HORIZONTAL_SEPARATOR' ('#error'+[char]11+'bad') 0 4098 $badStructure
    Add-LineErrorCase 'INACTIVE_EMPTY_ERROR_REJECTED' ("#if REA4_TINT_MODE == 8"+$lf+'#error'+$lf+'#endif'+$lf) ([Text.Encoding]::ASCII.GetByteCount("#if REA4_TINT_MODE == 8"+$lf)) 4098 $badStructure
    Add-LineErrorCase 'CR_DOES_NOT_END_DIRECTIVE' ('#if REA4_TINT_MODE == 7'+$cr+'X'+$lf) 0 4098 $badStructure
    $depth33=(('#if REA4_TINT_MODE == 7'+$lf)*33)
    $depth33Offset=[Text.Encoding]::ASCII.GetByteCount(('#if REA4_TINT_MODE == 7'+$lf)*32)
    Add-LineErrorCase 'DEPTH_33_REJECTED' $depth33 $depth33Offset 4098 $badStructure
    Add-EndErrorCase 'UNMATCHED_IF_AT_EOF' '#if REA4_TINT_MODE == 7' $badStructure
    $opaque='message'+[char]9+'bytes  '
    Add-LineErrorCase 'ACTIVE_ERROR_OPAQUE_MESSAGE_BYTES' ('#error'+$tab+$opaque) 0 4100 ([Text.Encoding]::ASCII.GetBytes($opaque))
    $tabbed=([char]9+'#error'+$tab+'eof')
    Add-LineErrorCase 'ACTIVE_ERROR_TAB_BYTE_COLUMN' $tabbed 1 4100 ([Text.Encoding]::ASCII.GetBytes('eof'))

    $delegateType=Make-NativeDelegateType
    $isolatedRoot=Join-Path $env:RUNNER_TEMP 'B3A3-Independent-Review-Isolated'
    if (Test-Path -LiteralPath $isolatedRoot) { Remove-Item -LiteralPath $isolatedRoot -Recurse -Force }
    $null=New-Item -ItemType Directory -Force -Path $isolatedRoot
    $isolatedDll=Join-Path $isolatedRoot 'B3A3-ConditionalProjectionProbe.dll'
    Copy-Item -LiteralPath $probePath -Destination $isolatedDll
    $isolatedItems=@(Get-ChildItem -LiteralPath $isolatedRoot -Force)
    Check 'Independent runtime isolation contains only exact probe DLL' ($isolatedItems.Count -eq 1 -and $isolatedItems[0].Name -eq 'B3A3-ConditionalProjectionProbe.dll') ''
    Check 'Independent isolated DLL matches downloaded binary hash' ((Hash-File $isolatedDll) -eq $ExpectedProbeSha256) (Hash-File $isolatedDll)
    $script:module=[IntPtr][Runtime.InteropServices.NativeLibrary]::Load([string]$isolatedDll)
    $entry=[IntPtr][Runtime.InteropServices.NativeLibrary]::GetExport($script:module,'B3A3Validate')
    $native=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($entry,$delegateType)
    foreach ($case in $script:cases) { Invoke-TestCase $case $native }

    $capacitySource=[Text.Encoding]::ASCII.GetBytes("#if REA4_TINT_MODE == 7"+$lf+'OK'+$lf+'#endif')
    $capacityRequest=Build-Request $capacitySource '7' $true
    $capacityRequired=36+$capacitySource.Length
    $capacity=$capacityRequired-1
    $ci=New-GuardedSpan $capacityRequest.Length 0; Write-Span $ci $capacityRequest; $co=New-GuardedSpan $capacity 0xA5
    $beforeInput=Read-Span $ci; $beforeTail=Read-Span $co
    $capacityReturn=[int]$native.Invoke($ci.pointer,[UInt32]$ci.length,$co.pointer,[UInt32]$co.length)
    $capacityData=Read-Span $co
    $expectedCapacity=Build-Response 1 0 0 0 0 ([byte[]]@()) $capacityRequired
    $capacityHeader=[byte[]]::new(36); [Buffer]::BlockCopy($capacityData,0,$capacityHeader,0,36)
    $capacityTailClean=$true
    for($i=36;$i-lt$capacityData.Length;$i++){if($capacityData[$i]-ne0xA5){$capacityTailClean=$false;break}}
    $capacityInputClean=Bytes-Equal (Read-Span $ci) $beforeInput
    $capacityGuards=([Runtime.InteropServices.Marshal]::ReadByte($ci.raw,0)-eq0xA5-and[Runtime.InteropServices.Marshal]::ReadByte($ci.raw,$ci.length+1)-eq0x5A-and[Runtime.InteropServices.Marshal]::ReadByte($co.raw,0)-eq0xA5-and[Runtime.InteropServices.Marshal]::ReadByte($co.raw,$co.length+1)-eq0x5A)
    Check 'Independent one-byte-short capacity returns exact SHP1 resource header without tail writes' ($capacityReturn-eq0-and(Bytes-Equal $capacityHeader $expectedCapacity)-and$capacityTailClean-and$capacityInputClean-and$capacityGuards) "ret=$capacityReturn required=$capacityRequired capacity=$capacity tail_clean=$capacityTailClean input_clean=$capacityInputClean guards=$capacityGuards"
    $nullOutput=New-GuardedSpan 36 0xA5; $nullBefore=Read-Span $nullOutput
    $nullOutputRet=[int]$native.Invoke($ci.pointer,[UInt32]$ci.length,[IntPtr]::Zero,[UInt32]0)
    Check 'Independent null output pointer is rejected without input mutation' ($nullOutputRet-eq-1-and(Bytes-Equal (Read-Span $ci) $beforeInput)) "ret=$nullOutputRet"
    $nullInputRet=[int]$native.Invoke([IntPtr]::Zero,[UInt32]0,$nullOutput.pointer,[UInt32]36)
    Check 'Independent null input pointer is rejected without output mutation' ($nullInputRet-eq-1-and(Bytes-Equal (Read-Span $nullOutput) $nullBefore)) "ret=$nullInputRet"
    $legacy=[Text.Encoding]::ASCII.GetBytes('LEGACY')
    $legacyInput=New-GuardedSpan $legacy.Length 0; Write-Span $legacyInput $legacy
    $legacyOut=New-GuardedSpan 36 0xA5; $legacyBefore=Read-Span $legacyOut
    $legacyRet=[int]$native.Invoke($legacyInput.pointer,[UInt32]$legacyInput.length,$legacyOut.pointer,[UInt32]36)
    Check 'Independent legacy dispatch sentinel preserves caller output' ($legacyRet-eq-3-and(Bytes-Equal (Read-Span $legacyOut) $legacyBefore)) "ret=$legacyRet"

    $report=[ordered]@{
        schema='sharnou-rea61b3-b3-a3-independent-downloaded-artifact-review/1'
        disposition=$(if($script:failures.Count-eq0){'INDEPENDENT_REVIEW_PASS'}else{'REVISE'})
        downloaded_artifact=[ordered]@{primary_run=$ExpectedNativeRun;engine_commit=$ExpectedEngineCommit;inner_zip_sha256=(Hash-File $innerZip);probe_sha256=(Hash-File $probePath);candidate_sha256=(Hash-File $candidatePath)}
        source_ancestry=[ordered]@{engine_commit=$build.ancestry.engine_commit;compiler_commit=$build.ancestry.compiler_commit;a1_blob=$build.sources.a1.git_blob;a2_blob=$build.sources.a2.git_blob;a3_blob=$build.sources.a3.git_blob;e4a_baseline_blob=$build.sources.baseline.git_blob}
        static_reinspection=[ordered]@{probe=$buildAudit;candidate=$candidateAudit}
        independent_runtime=[ordered]@{case_count=$script:cases.Count;accepted_cases=@($script:ledger|Where-Object disposition -eq 'PASS').Count;loaded_export='B3A3Validate';isolated_directory_only=$true;product_candidate_loaded=$false}
        check_count=$script:checks.Count
        pass_count=@($script:checks|Where-Object result -eq 'PASS').Count
        fail_count=@($script:checks|Where-Object result -eq 'FAIL').Count
        checks=$script:checks.ToArray()
        failures=$script:failures.ToArray()
        boundary='Downloaded native and build evidence was independently hash-checked and independently PE-inspected. Only the isolated B3A3Validate probe DLL was loaded and called. The A3 candidate DLL was inspected, never loaded or called. E4-C product DLL was never modified, loaded, or called. No Lexer export integration is included.'
        limitations=@('This review is scoped to B3-A3 and does not qualify lexer export integration.','The independent runtime matrix is separate from the primary 53-case matrix and re-executes 36 additional exact-response cases.','The native probe is isolated; the candidate DLL is not invoked.')
    }
    $reportPath=Join-Path $ReviewOutput 'B3A3-Independent-Review-Report.json'
    $report|ConvertTo-Json -Depth 18|Set-Content -LiteralPath $reportPath -Encoding utf8
    $script:ledger.ToArray()|ConvertTo-Json -Depth 14|Set-Content -LiteralPath (Join-Path $ReviewOutput 'B3A3-Independent-Review-Ledger.json') -Encoding utf8
    $manifest=[Collections.Generic.List[string]]::new()
    foreach($file in (Get-ChildItem -LiteralPath $ReviewOutput -File -Recurse | Sort-Object FullName)){
        $relative=$file.FullName.Substring($ReviewOutput.Length).TrimStart('\','/')
        $manifest.Add(('{0}  {1}  {2}' -f $file.Length,(Hash-File $file.FullName),$relative))
    }
    $manifest.ToArray()|Set-Content -LiteralPath (Join-Path $ReviewOutput 'B3A3-Independent-Review-SHA256SUMS.txt') -Encoding utf8
    if($script:failures.Count-ne0){throw "Independent B3-A3 review failed: $($script:failures.Count) discrepancies: $($script:failures -join '; ')"}
    $reviewZip=Join-Path (Split-Path $ReviewOutput -Parent) 'REA6.1B.3-B3-A3-Independent-Review.zip'
    if(Test-Path -LiteralPath $reviewZip){Remove-Item -LiteralPath $reviewZip -Force}
    [IO.Compression.ZipFile]::CreateFromDirectory($ReviewOutput,$reviewZip,[IO.Compression.CompressionLevel]::Optimal,$false)
    Write-Host ("INDEPENDENT B3-A3 REVIEW PASS: {0}/{1} independently replayed cases, {2}/{3} checks; {4}" -f @($script:ledger|Where-Object disposition -eq 'PASS').Count,$script:cases.Count,$report.pass_count,$report.check_count,$reviewZip) -ForegroundColor Green
} finally {
    if($script:module-ne[IntPtr]::Zero){try{[Runtime.InteropServices.NativeLibrary]::Free($script:module)}catch{}}
    foreach($pointer in $script:allocations){if($pointer-ne[IntPtr]::Zero){try{[Runtime.InteropServices.Marshal]::FreeHGlobal($pointer)}catch{}}}
}
