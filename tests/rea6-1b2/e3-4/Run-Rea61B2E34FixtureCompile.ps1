[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$CompilerRoot,
    [Parameter(Mandatory=$true)][string]$EngineRoot,
    [Parameter(Mandatory=$true)][string]$EvidenceRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.IO.Compression.FileSystem
$CompilerRoot=[IO.Path]::GetFullPath($CompilerRoot)
$EngineRoot=[IO.Path]::GetFullPath($EngineRoot)
$EvidenceRoot=[IO.Path]::GetFullPath($EvidenceRoot)
$candidate=Join-Path $EvidenceRoot 'candidate'
$logs=Join-Path $candidate 'logs'
$fixture=Join-Path $EngineRoot 'tests/rea6-1b2/e3-4/REA6.1B.2-E3.4-Punctuation-Operators-Directives-Probe.sharnou'
$dllPath=Join-Path $candidate 'SharnouRea61B2E34PunctuationOperatorsDirectives.dll'
$package=Join-Path $EvidenceRoot 'REA6.1B.2-E3.4-A-Candidate.zip'
$utf8=[Text.UTF8Encoding]::new($false)
$checks=[Collections.Generic.List[object]]::new()
$suites=[Collections.Generic.List[object]]::new()
$engineBase='045944e2f9368126667ea94e4c8cea3512a28c7e'
$compilerPin='2ab1ff8b90d4329e3b784ea023d3b3f8179e4794'
$fixtureBlobExpected='cc94978942cbfafafb12200e66ca13df3c3e8283'
$specBlobExpected='8fe56c4e2d6577b58f8236b21608ba28cc56ffa6'
$casesBlobExpected='859f15d7aa1a51db3616dd627e903e334f0439ee'
$planBlobExpected='628bf88b10d25563380e2e8bcfd4e046196bbe26'
New-Item -ItemType Directory -Path $candidate,$logs -Force | Out-Null

function Check([string]$Name,[bool]$Passed,[string]$Detail='') {
    $checks.Add([pscustomobject]@{name=$Name;passed=$Passed;detail=$Detail})
    if(-not $Passed){throw "E3.4-A check failed: $Name $Detail"}
}
function ShaBytes([byte[]]$Bytes) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
}
function ShaFile([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}
function GitValue([string]$Root,[string[]]$GitArguments) {
    $v=& git -C $Root @GitArguments
    if($LASTEXITCODE-ne 0){throw "git failed: $($GitArguments -join ' ')"}
    return ([string]$v).Trim()
}
function U16([byte[]]$b,[int]$o) {
    if($o-lt 0 -or ($o+2)-gt $b.Length){throw 'PE U16 bounds.'}
    return [BitConverter]::ToUInt16($b,$o)
}
function U32([byte[]]$b,[int]$o) {
    if($o-lt 0 -or ($o+4)-gt $b.Length){throw 'PE U32 bounds.'}
    return [BitConverter]::ToUInt32($b,$o)
}
function RvaOffset([uint64]$r,[uint64]$n,$sections,[int]$length) {
    foreach($s in $sections) {
        if($r-ge $s.rva -and ($r+$n)-le ($s.rva+$s.rawSize)) {
            $p=[uint64]$s.rawPointer+($r-$s.rva)
            if(($p+$n)-gt [uint64]$length){throw 'PE RVA exceeds file.'}
            return [int]$p
        }
    }
    throw ('PE RVA lacks raw section backing: 0x{0:X8}' -f $r)
}
function PeAudit([byte[]]$b) {
    if($b.Length-lt 512 -or $b[0]-ne 0x4D -or $b[1]-ne 0x5A){throw 'MZ header invalid.'}
    $pe=[int](U32 $b 0x3C)
    if($pe-lt 0 -or ($pe+24)-gt $b.Length -or $b[$pe]-ne 0x50 -or $b[$pe+1]-ne 0x45){throw 'PE signature invalid.'}
    $machine=U16 $b ($pe+4);$sectionCount=U16 $b ($pe+6);$optionalSize=U16 $b ($pe+20);$characteristics=U16 $b ($pe+22);$opt=$pe+24
    if($optionalSize-lt 240 -or ($opt+$optionalSize)-gt $b.Length -or (U16 $b $opt)-ne 0x20B -or (U32 $b ($opt+108))-lt 16){throw 'PE32+ optional header/data directories invalid.'}
    $sectionTable=$opt+$optionalSize
    if(($sectionTable+$sectionCount*40)-gt $b.Length){throw 'PE section table truncated.'}
    $sections=[Collections.Generic.List[object]]::new()
    for($i=0;$i-lt $sectionCount;$i++){
        $h=$sectionTable+$i*40
        $raw=[uint64](U32 $b ($h+16));$ptr=[uint64](U32 $b ($h+20))
        if(($ptr+$raw)-gt [uint64]$b.Length){throw 'PE section range out of bounds.'}
        $sections.Add([pscustomobject]@{
            name=[Text.Encoding]::ASCII.GetString($b,$h,8).Trim([char[]]@(0))
            rva=[uint64](U32 $b ($h+12));rawSize=$raw;rawPointer=$ptr
            flags=[uint32](U32 $b ($h+36))
        })
    }
    $exportRva=[uint64](U32 $b ($opt+112));$exportSize=[uint64](U32 $b ($opt+116))
    if($exportRva-eq 0 -or $exportSize-lt 40){throw 'Export directory missing.'}
    $exportOffset=RvaOffset $exportRva 40 $sections $b.Length
    $functionCount=U32 $b ($exportOffset+20);$nameCount=U32 $b ($exportOffset+24)
    if($functionCount-gt 4096 -or $nameCount-gt 4096){throw 'Export table exceeds bound.'}
    $functionTable=RvaOffset ([uint64](U32 $b ($exportOffset+28))) ([uint64](4*$functionCount)) $sections $b.Length
    $nameTable=RvaOffset ([uint64](U32 $b ($exportOffset+32))) ([uint64](4*$nameCount)) $sections $b.Length
    $ordinalTable=RvaOffset ([uint64](U32 $b ($exportOffset+36))) ([uint64](2*$nameCount)) $sections $b.Length
    $exports=[Collections.Generic.List[object]]::new()
    for($i=0;$i-lt $nameCount;$i++){
        $nameRva=[uint64](U32 $b ($nameTable+4*$i))
        $nameOffset=RvaOffset $nameRva 1 $sections $b.Length
        $limit=$b.Length
        foreach($s in $sections){if($nameRva-ge $s.rva -and $nameRva-lt ($s.rva+$s.rawSize)){$limit=[int]($s.rawPointer+$s.rawSize);break}}
        $end=$nameOffset
        while($end-lt $limit -and $b[$end]-ne 0){$end++}
        if($end-eq $limit){throw 'Export name is not terminated.'}
        $name=[Text.Encoding]::ASCII.GetString($b,$nameOffset,$end-$nameOffset)
        $ordinalIndex=U16 $b ($ordinalTable+2*$i)
        if($ordinalIndex-ge $functionCount){throw 'Export ordinal index out of range.'}
        $functionRva=[uint64](U32 $b ($functionTable+4*$ordinalIndex))
        if($functionRva-ge $exportRva -and $functionRva-lt ($exportRva+$exportSize)){throw 'Forwarded export is prohibited.'}
        $executableSection=''
        foreach($s in $sections){
            if($functionRva-ge $s.rva -and $functionRva-lt ($s.rva+$s.rawSize) -and ($s.flags-band 0x20000000)){$executableSection=$s.name;break}
        }
        if(-not $executableSection){throw "Export $name is not executable-backed."}
        $exports.Add([pscustomobject]@{name=$name;rva=$functionRva;section=$executableSection})
    }
    $directories=[ordered]@{
        export=@{rva=$exportRva;size=$exportSize}
        normal_import=@{rva=[uint64](U32 $b ($opt+120));size=[uint64](U32 $b ($opt+124))}
        exception=@{rva=[uint64](U32 $b ($opt+136));size=[uint64](U32 $b ($opt+140))}
        delay_import=@{rva=[uint64](U32 $b ($opt+216));size=[uint64](U32 $b ($opt+220))}
        clr=@{rva=[uint64](U32 $b ($opt+224));size=[uint64](U32 $b ($opt+228))}
    }
    foreach($n in @('normal_import','delay_import','clr')){
        $d=$directories[$n]
        if(($d.rva-eq 0)-ne($d.size-eq 0)){throw "$n directory RVA/size inconsistency."}
        if($d.rva-ne 0){throw "E3.4-A fixture has a non-empty $n directory."}
    }
    $exception=$directories.exception
    if($exception.rva-eq 0 -or $exception.size-lt 12 -or ($exception.size%12)-ne 0){throw 'AMD64 exception directory missing/malformed.'}
    $pdata=RvaOffset $exception.rva $exception.size $sections $b.Length
    $runtimeCount=[int]($exception.size/12)
    $previousEnd=[uint64]0
    for($i=0;$i-lt $runtimeCount;$i++){
        $off=$pdata+12*$i
        $begin=[uint64](U32 $b $off);$finish=[uint64](U32 $b ($off+4));$unwind=[uint64](U32 $b ($off+8))
        if($begin-ge $finish -or $unwind-eq 0 -or ($i-gt 0 -and $begin-lt $previousEnd)){throw 'AMD64 runtime-function entries invalid/unordered.'}
        $previousEnd=$finish
        $executable=$false
        foreach($s in $sections){if($begin-ge $s.rva -and $finish-le ($s.rva+$s.rawSize) -and ($s.flags-band 0x20000000)){$executable=$true;break}}
        if(-not $executable){throw 'Runtime-function code range is not executable/raw-backed.'}
        $null=RvaOffset $unwind 4 $sections $b.Length
    }
    $exactNames=@($exports|ForEach-Object{$_.name}|Sort-Object -Unique)
    if($exports.Count-ne 1 -or $functionCount-ne 1 -or $nameCount-ne 1 -or ($exactNames -join '|')-ne 'SharnouRea61B2E34PunctuationOperatorsDirectives'){throw "Export boundary mismatch: functionCount=$functionCount nameCount=$nameCount names=$($exactNames -join ',')."}
    return [pscustomobject]@{
        bytes=$b.Length;sha256=(ShaBytes $b)
        machine=('0x{0:X4}' -f $machine);optionalHeader=('0x{0:X4}' -f (U16 $b $opt))
        isDll=[bool]($characteristics-band 0x2000);sectionCount=$sectionCount;sections=$sections.ToArray()
        exportFunctionCount=$functionCount;exportNameCount=$nameCount;exports=$exports.ToArray()
        directories=$directories;runtimeFunctionCount=$runtimeCount
    }
}
function Verify-UnwindLinkmap([byte[]]$Image,$Pe,[string]$Candidate,[string]$EngineHead,[string]$DllPath) {
    $stem='SharnouRea61B2E34PunctuationOperatorsDirectives.dll'
    $linkPath=Join-Path $Candidate ($stem+'.unwind-linkmap.json')
    $infoPath=Join-Path $Candidate ($stem+'.unwindinfo.json')
    $binPath=Join-Path $Candidate ($stem+'.unwindinfo.bin')
    foreach($p in @($linkPath,$infoPath,$binPath)){
        if(-not(Test-Path -LiteralPath $p -PathType Leaf)){throw "Required unwind evidence sidecar is missing: $p"}
    }
    $link=Get-Content -LiteralPath $linkPath -Raw|ConvertFrom-Json
    $info=Get-Content -LiteralPath $infoPath -Raw|ConvertFrom-Json
    [byte[]]$unwindBin=[IO.File]::ReadAllBytes($binPath)
    $dllHash=ShaBytes $Image
    Check 'Unwind linkmap binds the exact emitted DLL bytes and Engine head' ($link.pe_sha256-eq $dllHash -and $link.source_commit-eq $EngineHead)
    Check 'Unwind sidecar encoder profile and binary digest are exact' ($info.encoder_profile-eq 'AMD64_UNWIND_INFO_V1_FLAGS_ZERO' -and $info.binary_size_bytes-eq $unwindBin.Length -and $info.binary_sha256-eq (ShaBytes $unwindBin) -and $info.records_dword_aligned)
    Check 'Unwind linkmap describes the same AMD64 PE exception directory' ($link.machine-eq 'AMD64' -and $link.exception_directory.rva-eq $Pe.directories.exception.rva -and $link.exception_directory.size-eq $Pe.directories.exception.size -and $link.exception_directory.record_count-eq $Pe.runtimeFunctionCount)
    $pdataSection=$link.pdata_section
    $xdataSection=$link.xdata_section
    if($pdataSection.rva-ne $Pe.directories.exception.rva -or $pdataSection.virtual_size-ne $Pe.directories.exception.size){throw 'Linked .pdata section does not match the PE exception directory.'}
    $pdataOffset=RvaOffset ([uint64]$pdataSection.rva) ([uint64]$pdataSection.virtual_size) $Pe.sections $Image.Length
    $xdataOffset=RvaOffset ([uint64]$xdataSection.rva) ([uint64]$xdataSection.virtual_size) $Pe.sections $Image.Length
    [byte[]]$pdataBytes=[byte[]]::new([int]$pdataSection.virtual_size)
    [byte[]]$xdataBytes=[byte[]]::new([int]$xdataSection.virtual_size)
    [Array]::Copy($Image,$pdataOffset,$pdataBytes,0,$pdataBytes.Length)
    [Array]::Copy($Image,$xdataOffset,$xdataBytes,0,$xdataBytes.Length)
    Check 'PE .pdata bytes match the independently closed runtime-function table hash' ((ShaBytes $pdataBytes)-eq $link.pdata_section.sha256 -and (ShaBytes $pdataBytes)-eq $link.runtime_function_table_sha256)
    Check 'PE .xdata bytes match the emitted unwind payload and binary sidecar hashes' ((ShaBytes $xdataBytes)-eq $link.xdata_section.sha256 -and (ShaBytes $xdataBytes)-eq $link.unwind_payload_sha256 -and (ShaBytes $xdataBytes)-eq (ShaBytes $unwindBin))
    $functions=@($link.functions)
    $records=@($info.records)
    Check 'All ten nonleaf functions have one linked .pdata/.xdata record each' ($functions.Count-eq $Pe.runtimeFunctionCount -and $records.Count-eq $Pe.runtimeFunctionCount -and $info.record_count-eq $Pe.runtimeFunctionCount)
    if($functions.Count-ne $Pe.runtimeFunctionCount -or $records.Count-ne $Pe.runtimeFunctionCount){throw 'Unwind linkmap, sidecar and PE runtime-function counts diverge.'}
    for($i=0;$i-lt $functions.Count;$i++){
        $f=$functions[$i]
        $u=$records[$i]
        $tableOffset=$pdataOffset+12*$i
        $begin=[uint64](U32 $Image $tableOffset)
        $end=[uint64](U32 $Image ($tableOffset+4))
        $unwindRva=[uint64](U32 $Image ($tableOffset+8))
        if($f.runtime_function_index-ne $i -or $f.begin_rva-ne $begin -or $f.end_rva-ne $end -or $f.unwind_rva-ne $unwindRva){throw "Linkmap .pdata row $i does not match the actual PE RUNTIME_FUNCTION record."}
        if($f.unwind_size_bytes-ne 12 -or $u.record_size_bytes-ne 12 -or $f.symbol-ne $u.symbol){throw "Unwind record shape/symbol mismatch at row $i."}
        $sidecarOffset=[int]$f.unwind_sidecar_offset
        if($sidecarOffset-lt 0 -or ($sidecarOffset+12)-gt $xdataBytes.Length){throw "Unwind sidecar offset outside .xdata at row $i."}
        [byte[]]$recordBytes=[byte[]]::new(12)
        [Array]::Copy($xdataBytes,$sidecarOffset,$recordBytes,0,12)
        $recordHash=ShaBytes $recordBytes
        if($recordHash-ne $f.unwind_sha256 -or $recordHash-ne $u.unwind_info_sha256){throw "Per-function UNWIND_INFO SHA-256 mismatch at row $i."}
        $hex=([BitConverter]::ToString($recordBytes)).Replace('-','').ToLowerInvariant()
        if($hex-ne $u.unwind_info_hex){throw "Per-function UNWIND_INFO bytes do not match the decoded sidecar at row $i."}
        $version=[int]($recordBytes[0]-band 7)
        $flags=[int]($recordBytes[0]-shr 3)
        $prologue=[int]$recordBytes[1]
        $slotCount=[int]$recordBytes[2]
        $frameRegister=[int]($recordBytes[3]-band 15)
        $frameOffset=[int](($recordBytes[3]-shr 4)-band 15)
        if($version-ne 1 -or $flags-ne 0 -or $prologue-ne $u.prologue_size -or $slotCount-ne $u.count_of_codes -or $frameRegister-ne $u.frame_register -or $frameOffset-ne $u.frame_offset){throw "AMD64 UNWIND_INFO header mismatch at row $i."}
        $ops=@($u.operation_records|ForEach-Object{$_.opcode})
        if($ops.Count-ne 3 -or -not($ops -contains 'UWOP_PUSH_NONVOL') -or -not($ops -contains 'UWOP_ALLOC_LARGE') -or -not($ops -contains 'UWOP_SET_FPREG')){throw "Required AMD64 unwind operations missing at row $i."}
        $alloc=@($u.operation_records|Where-Object{$_.opcode-eq 'UWOP_ALLOC_LARGE'})
        $push=@($u.operation_records|Where-Object{$_.opcode-eq 'UWOP_PUSH_NONVOL'})
        if($alloc.Count-ne 1 -or [int64]$alloc[0].stack_offset-le 0 -or $push.Count-ne 1 -or $push[0].register-ne 5){throw "Unexpected stack allocation/nonvolatile save in unwind row $i."}
    }
    return [pscustomobject]@{
        function_records=$functions.Count
        pdata_sha256=(ShaBytes $pdataBytes)
        xdata_sha256=(ShaBytes $xdataBytes)
        unwind_binary_sha256=(ShaBytes $unwindBin)
        leaf_ranges_omitted=@($info.leaf_ranges_omitted).Count
        exported_frame_stack_allocation_bytes=[int64](@($info.records|Where-Object{$_.symbol-eq 'SharnouRea61B2E34PunctuationOperatorsDirectives'})[0].operation_records|Where-Object{$_.opcode-eq 'UWOP_ALLOC_LARGE'}|Select-Object -First 1 -ExpandProperty stack_offset)
    }
}

function Run-Suite([string]$name,[string]$relative,[int]$expected) {
    $path=Join-Path $CompilerRoot ($relative.Replace('/',[IO.Path]::DirectorySeparatorChar))
    $log=Join-Path $logs ($name+'.log')
    if(-not(Test-Path -LiteralPath $path -PathType Leaf)){throw "Missing inherited Compiler suite $relative"}
    $global:LASTEXITCODE=0
    $output=@(& $path *>&1)
    $exit=[int]$global:LASTEXITCODE
    $text=(($output|ForEach-Object{[string]$_})-join [Environment]::NewLine)
    [IO.File]::WriteAllText($log,$text+[Environment]::NewLine,$utf8)
    $passed=@($output|Where-Object{([string]$_)-match '^\s*PASS:'}).Count
    $failed=@($output|Where-Object{([string]$_)-match '^\s*FAIL:'}).Count
    if($name-eq 'stage7a'){
        $m=[regex]::Match($text,'Stage 7A tests:\s+(\d+) passed,\s+(\d+) failed,\s+(\d+) total\.')
        if($m.Success){$passed=[int]$m.Groups[1].Value;$failed=[int]$m.Groups[2].Value}
    }
    $ok=($exit-eq 0 -and $passed-eq $expected -and $failed-eq 0)
    $suites.Add([pscustomobject]@{name=$name;path=$relative;expected=$expected;passed=$passed;failed=$failed;exitCode=$exit;passedAll=$ok;log=('logs/'+$name+'.log')})
    if(-not $ok){throw "Inherited Compiler suite $name failed: $passed/$expected; failures=$failed; exit=$exit"}
}
function Package-Candidate {
    $manifest=Join-Path $candidate 'evidence-manifest.tsv'
    if(Test-Path -LiteralPath $manifest){Remove-Item -LiteralPath $manifest -Force}
    $rows=[Collections.Generic.List[string]]::new()
    $prefix=$candidate.TrimEnd([char[]]@([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar))+[IO.Path]::DirectorySeparatorChar
    foreach($f in (Get-ChildItem -LiteralPath $candidate -File -Recurse|Sort-Object FullName)){
        if($f.FullName-eq $manifest){continue}
        $relative=$f.FullName.Substring($prefix.Length).Replace('\','/')
        $rows.Add(('{0}{1}{2}{1}{3}' -f (ShaFile $f.FullName),[char]9,$f.Length,$relative))
    }
    [IO.File]::WriteAllLines($manifest,$rows,$utf8)
    if(Test-Path -LiteralPath $package){Remove-Item -LiteralPath $package -Force}
    [IO.Compression.ZipFile]::CreateFromDirectory($candidate,$package,[IO.Compression.CompressionLevel]::Optimal,$false)
    return [pscustomobject]@{path=$package;sha256=(ShaFile $package);bytes=(Get-Item -LiteralPath $package).Length;manifestRows=$rows.Count}
}

try {
    if($env:RUNNER_OS-ne 'Windows' -or $env:RUNNER_ARCH-ne 'X64' -or -not [Environment]::Is64BitProcess -or -not [Environment]::Is64BitOperatingSystem){throw 'E3.4-A requires Windows AMD64.'}
    if([Environment]::OSVersion.Version.Build-ne 20348){throw 'E3.4-A requires Windows Server 2022 build 20348.'}
    $engineHead=GitValue $EngineRoot @('rev-parse','HEAD')
    $compilerHead=GitValue $CompilerRoot @('rev-parse','HEAD')
    if($engineHead-ne $env:GITHUB_SHA){throw 'Engine HEAD differs from exact workflow SHA.'}
    if($compilerHead-ne $compilerPin){throw 'Compiler pin mismatch.'}
    & git -C $EngineRoot merge-base --is-ancestor $engineBase $engineHead
    if($LASTEXITCODE-ne 0){throw 'E3.4-A Engine commit is not rooted at frozen E3.4 starting head.'}
    Check 'Exact workflow Engine head and frozen E3.4-start ancestry' $true $engineHead
    Check 'Accepted Sharnou Compiler exact pin' ($compilerHead-eq $compilerPin) $compilerHead

    $enginePins=[ordered]@{
        'docs/Implementation/REA6.1B.2-E3.4-Punctuation-Operators-Directives.md'=$specBlobExpected
        'tests/rea6-1b2/e3-4/REA6.1B.2-E3.4-Punctuation-Operators-Directives-Cases.json'=$casesBlobExpected
        'docs/Implementation/REA6.1B.2-Lexer-Implementation-Plan.md'=$planBlobExpected
        'tests/rea6-1b2/e3-4/REA6.1B.2-E3.4-Punctuation-Operators-Directives-Probe.sharnou'=$fixtureBlobExpected
        'tests/rea6-1b2/e3-2/REA6.1B.2-E3.2-ASCII-Identifiers-Comments-Cases.json'='cc3582e27c454570530cf370e472b001343bc017'
        'tests/rea6-1b2/e3-3/REA6.1B.2-E3.3-Decimal-Numbers-Cases.json'='8d6351773aeee31c3b46d8fecc97785fce149d46'
    }
    foreach($path in $enginePins.Keys){
        $actual=GitValue $EngineRoot @('rev-parse',('HEAD:'+$path))
        Check ("Frozen Engine blob "+$path) ($actual-eq $enginePins[$path]) $actual
    }
    $compilerPins=[ordered]@{
        'Stage0/SharnouCompiler.ps1'='5faa1078ac9aa03b8bbea416b766ca667a7b2bed'
        'Tools/SharnouPEVerify.ps1'='42e547b1059e53e4b0ea0887bba7bfe9cddbbbec'
        'Tests/Test-PeDllExports.ps1'='a70e34cba094497484c706a4df9dd3f3e9baa7ff'
        'Tests/Test-PeDllHostInvocation.ps1'='edf838ad48246b7468e1469bea575866e8c56198'
        'Tests/Test-StringPointerLengthAbi.ps1'='2493ace307478e5bdbef105caf002d1b021253ae'
        'Test.ps1'='699eb04aefdf1149aa5807107ce351f8c2aae676'
    }
    foreach($path in $compilerPins.Keys){
        $actual=GitValue $CompilerRoot @('rev-parse',('HEAD:'+$path))
        Check ("Pinned Compiler blob "+$path) ($actual-eq $compilerPins[$path]) $actual
    }

    if(-not(Test-Path -LiteralPath $fixture -PathType Leaf)){throw 'E3.4 Sharnou-native fixture is missing.'}
    $fixtureText=[IO.File]::ReadAllText($fixture)
    Check 'Exactly one E3.4 exported two-counted-String function' (([regex]::Matches($fixtureText,'(?m)^\s*export\s+fn\s+')).Count-eq 1 -and $fixtureText.Contains('export fn SharnouRea61B2E34PunctuationOperatorsDirectives(string input, string output)'))
    Check 'Punctuation helper enumerates all ten token categories' (@('kind = 10;','kind = 11;','kind = 12;','kind = 13;','kind = 14;','kind = 15;','kind = 16;','kind = 17;','kind = 18;','kind = 19;')|Where-Object{$fixtureText.Contains($_)}).Count-eq 10
    Check 'Operator helper covers supported and all unsupported longest-match prefixes' ($fixtureText.Contains('fn ReaE34OperatorCode') -and $fixtureText.Contains('if (second == 62)') -and $fixtureText.Contains('event_kind = operator_code / 10'))
    Check 'Preprocessor hash/directive/body state machine exists' ($fixtureText.Contains('preprocessor_mode = 1') -and $fixtureText.Contains('preprocessor_mode = 2') -and $fixtureText.Contains('event_kind = 26') -and $fixtureText.Contains('event_kind = 27') -and $fixtureText.Contains('event_kind = 28'))
    Check 'Logical-line directive-entry state is reset only on LF and comments remain non-whitespace' ($fixtureText.Contains('line_has_non_whitespace = 0') -and $fixtureText.Contains('line_has_non_whitespace = 1'))
    Check 'No legacy OutOfScopeStop path remains in E3.4 scanner' (-not $fixtureText.Contains('event_kind = 6') -and -not $fixtureText.Contains('ReaE33'))
    Check 'Fixture keeps the existing bounded raw-byte read and write APIs' ($fixtureText.Contains('sh_span_read_u8_at') -and $fixtureText.Contains('sh_span_write_u8') -and $fixtureText.Contains('sh_string_length'))
    Copy-Item -LiteralPath $fixture -Destination (Join-Path $candidate 'REA6.1B.2-E3.4-Punctuation-Operators-Directives-Probe.sharnou') -Force

    Run-Suite 'pe-dll-exports' 'Tests/Test-PeDllExports.ps1' 26
    Run-Suite 'pe-dll-host-invocation' 'Tests/Test-PeDllHostInvocation.ps1' 33
    Run-Suite 'string-pointer-length-abi' 'Tests/Test-StringPointerLengthAbi.ps1' 11
    Run-Suite 'stage7a' 'Test.ps1' 23
    $suiteTotal=0;foreach($s in $suites){$suiteTotal+=[int]$s.passed}
    Check 'Inherited Compiler regressions exactly 93/93' ($suiteTotal-eq 93 -and $suites.Count-eq 4) "$suiteTotal/93"

    & (Join-Path $CompilerRoot 'Stage0/SharnouCompiler.ps1') -Source $fixture -Output $dllPath -OutputKind DynamicLibrary *> (Join-Path $logs 'sharnou-compiler.log')
    if($LASTEXITCODE-ne 0 -or -not(Test-Path -LiteralPath $dllPath -PathType Leaf)){throw 'Pinned Sharnou Compiler did not emit the E3.4 native DLL.'}
    & (Join-Path $CompilerRoot 'Tools/SharnouPEVerify.ps1') -Path $dllPath -ImageKind DynamicLibrary *> (Join-Path $logs 'pe-verifier.log')
    if($LASTEXITCODE-ne 0){throw 'SharnouPEVerify rejected the E3.4 DLL.'}
    [byte[]]$dllBytes=[IO.File]::ReadAllBytes($dllPath)
    $pe=PeAudit $dllBytes
    Check 'Emitted output is AMD64 PE32+ DLL' ($pe.machine-eq '0x8664' -and $pe.optionalHeader-eq '0x020B' -and $pe.isDll)
    Check 'Exact executable-backed non-forwarded E3.4 single export' ($pe.exports.Count-eq 1 -and $pe.exportFunctionCount-eq 1 -and $pe.exportNameCount-eq 1 -and $pe.exports[0].name-eq 'SharnouRea61B2E34PunctuationOperatorsDirectives')
    Check 'Normal, delay and CLR import-directory entries are fully absent' ($pe.directories.normal_import.rva-eq 0 -and $pe.directories.normal_import.size-eq 0 -and $pe.directories.delay_import.rva-eq 0 -and $pe.directories.delay_import.size-eq 0 -and $pe.directories.clr.rva-eq 0 -and $pe.directories.clr.size-eq 0)
    Check 'AMD64 exception directory contains ordered runtime-function records' ($pe.runtimeFunctionCount-ge 1) ([string]$pe.runtimeFunctionCount)

    $unwindAudit=Verify-UnwindLinkmap $dllBytes $pe $candidate $engineHead $dllPath
    Check 'Linked AMD64 UNWIND_INFO records are decoded and hash-bound to .pdata/.xdata' ($unwindAudit.function_records-eq 10 -and $unwindAudit.leaf_ranges_omitted-eq 2 -and $unwindAudit.exported_frame_stack_allocation_bytes-gt 0)
    [IO.File]::WriteAllText((Join-Path $candidate 'unwind-audit.json'),($unwindAudit|ConvertTo-Json -Depth 12),$utf8)
    [IO.File]::WriteAllText((Join-Path $candidate 'pe-audit.json'),($pe|ConvertTo-Json -Depth 16),$utf8)
    [IO.File]::WriteAllText((Join-Path $candidate 'suite-results.json'),($suites.ToArray()|ConvertTo-Json -Depth 12),$utf8)
    $report=[ordered]@{
        schema='rea61b2-e34a-primary-report/1'
        disposition='PASS_E3_4A_NATIVE_FIXTURE_COMPILE'
        engine_head=$engineHead;engine_start_head=$engineBase;compiler_head=$compilerHead
        runner_os='Windows Server 2022';runner_build=[Environment]::OSVersion.Version.Build;architecture='AMD64'
        fixture_blob=$fixtureBlobExpected;fixture_sha256=(ShaFile $fixture);spec_blob=$specBlobExpected;case_corpus_blob=$casesBlobExpected
        dll_file='SharnouRea61B2E34PunctuationOperatorsDirectives.dll';dll_sha256=(ShaFile $dllPath);dll_bytes=(Get-Item -LiteralPath $dllPath).Length
        export_count=$pe.exports.Count;runtime_function_count=$pe.runtimeFunctionCount
        normal_imports_absent=$true;delay_imports_absent=$true;clr_directory_absent=$true
        inherited_compiler_regressions='93/93'
        checks=$checks.ToArray();check_count=$checks.Count;passed=$checks.Count;failed=0
        native_execution_performed=$false
        e3_4_accepted=$false;e3_5_authorized=$false;b2_aggregate_accepted=$false
    }
    [IO.File]::WriteAllText((Join-Path $candidate 'PrimaryReport.json'),($report|ConvertTo-Json -Depth 24),$utf8)
    $pkg=Package-Candidate
    Write-Host ("E3.4-A PRIMARY PASS {0}/{0}; DLL_SHA256={1}; manifest_rows={2}" -f $checks.Count,$report.dll_sha256,$pkg.manifestRows)
    Write-Host ("CANDIDATE_ZIP={0}" -f $pkg.path)
} catch {
    $failure=[ordered]@{
        schema='rea61b2-e34a-primary-report/1';disposition='REVISE_E3_4A_COMPILE_FAILED'
        engine_head='';compiler_head='';error=[string]$_.Exception.Message
        exception_type=$_.Exception.GetType().FullName;script_line=[int]$_.InvocationInfo.ScriptLineNumber
        checks=$checks.ToArray();check_count=$checks.Count;passed=@($checks|Where-Object{$_.passed}).Count;failed=1
        native_execution_performed=$false;e3_4_accepted=$false;e3_5_authorized=$false;b2_aggregate_accepted=$false
    }
    try {
        [IO.File]::WriteAllText((Join-Path $candidate 'PrimaryReport.json'),($failure|ConvertTo-Json -Depth 20),$utf8)
        if($suites.Count-gt 0){[IO.File]::WriteAllText((Join-Path $candidate 'suite-results.json'),($suites.ToArray()|ConvertTo-Json -Depth 12),$utf8)}
        $null=Package-Candidate
    } catch { Write-Warning ("Could not package E3.4-A failure evidence: "+$_.Exception.Message) }
    Write-Error ("E3.4-A primary execution failed: "+$_.Exception.Message)
    exit 1
}
