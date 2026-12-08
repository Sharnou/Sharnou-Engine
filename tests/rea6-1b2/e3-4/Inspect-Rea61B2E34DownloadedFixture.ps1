[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$PackageZip,
    [Parameter(Mandatory=$true)][string]$CompilerRoot,
    [Parameter(Mandatory=$true)][string]$EngineRoot,
    [Parameter(Mandatory=$true)][string]$ReviewOutput
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem
$PackageZip=[IO.Path]::GetFullPath($PackageZip)
$CompilerRoot=[IO.Path]::GetFullPath($CompilerRoot)
$EngineRoot=[IO.Path]::GetFullPath($EngineRoot)
$ReviewOutput=[IO.Path]::GetFullPath($ReviewOutput)
$checks=[Collections.Generic.List[object]]::new()
$temp=Join-Path ([IO.Path]::GetTempPath()) ('REA61B2E34AReview-'+[guid]::NewGuid().ToString('N'))
$compilerPin='2ab1ff8b90d4329e3b784ea023d3b3f8179e4794'
$engineBase='045944e2f9368126667ea94e4c8cea3512a28c7e'
$fixturePath='tests/rea6-1b2/e3-4/REA6.1B.2-E3.4-Punctuation-Operators-Directives-Probe.sharnou'
function Check([string]$Name,[bool]$Passed,[string]$Detail='') {
    $checks.Add([pscustomobject]@{name=$Name;passed=$Passed;detail=$Detail})
    if(-not $Passed){throw "Independent E3.4-A review failed: $Name $Detail"}
}
function ShaFile([string]$Path){return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()}
function GitValue([string]$Root,[string[]]$GitArguments) {
    $v=& git -C $Root @GitArguments
    if($LASTEXITCODE-ne 0){throw "git failed: $($GitArguments -join ' ')"}
    return ([string]$v).Trim()
}
function U16([byte[]]$b,[int]$o){if($o-lt 0 -or ($o+2)-gt $b.Length){throw 'Reviewer PE U16 bounds.'};return [BitConverter]::ToUInt16($b,$o)}
function U32([byte[]]$b,[int]$o){if($o-lt 0 -or ($o+4)-gt $b.Length){throw 'Reviewer PE U32 bounds.'};return [BitConverter]::ToUInt32($b,$o)}
function MapRva([uint64]$r,[uint64]$n,$s,[int]$length){
    foreach($x in $s){if($r-ge $x.rva -and ($r+$n)-le ($x.rva+$x.rawSize)){$p=[uint64]$x.rawPointer+($r-$x.rva);if(($p+$n)-gt [uint64]$length){throw 'Reviewer RVA exceeds file.'};return [int]$p}}
    throw 'Reviewer RVA is not section-backed.'
}
function ReviewPe([byte[]]$b){
    if($b.Length-lt 512 -or $b[0]-ne 0x4D -or $b[1]-ne 0x5A){throw 'Reviewer MZ invalid.'}
    $pe=[int](U32 $b 0x3C)
    if($b[$pe]-ne 0x50 -or $b[$pe+1]-ne 0x45){throw 'Reviewer PE signature invalid.'}
    $machine=U16 $b ($pe+4);$count=U16 $b ($pe+6);$optsize=U16 $b ($pe+20);$chars=U16 $b ($pe+22);$opt=$pe+24
    if((U16 $b $opt)-ne 0x20B -or $optsize-lt 240){throw 'Reviewer optional header is not PE32+.'}
    $sectionAt=$opt+$optsize;$sections=@()
    for($i=0;$i-lt $count;$i++){
        $h=$sectionAt+40*$i
        $sections+=@([pscustomobject]@{name=[Text.Encoding]::ASCII.GetString($b,$h,8).Trim([char[]]@(0));rva=[uint64](U32 $b ($h+12));rawSize=[uint64](U32 $b ($h+16));rawPointer=[uint64](U32 $b ($h+20));flags=[uint32](U32 $b ($h+36))})
    }
    $er=[uint64](U32 $b ($opt+112));$es=[uint64](U32 $b ($opt+116))
    if($er-eq 0 -or $es-lt 40){throw 'Reviewer export directory missing.'}
    $eo=MapRva $er 40 $sections $b.Length
    $fc=U32 $b ($eo+20);$nc=U32 $b ($eo+24)
    $fo=MapRva ([uint64](U32 $b ($eo+28))) ([uint64](4*$fc)) $sections $b.Length
    $no=MapRva ([uint64](U32 $b ($eo+32))) ([uint64](4*$nc)) $sections $b.Length
    $oo=MapRva ([uint64](U32 $b ($eo+36))) ([uint64](2*$nc)) $sections $b.Length
    $names=@()
    for($i=0;$i-lt $nc;$i++){
        $nr=[uint64](U32 $b ($no+4*$i));$np=MapRva $nr 1 $sections $b.Length;$limit=$b.Length
        foreach($s in $sections){if($nr-ge $s.rva -and $nr-lt ($s.rva+$s.rawSize)){$limit=[int]($s.rawPointer+$s.rawSize);break}}
        $end=$np;while($end-lt $limit -and $b[$end]-ne 0){$end++}
        if($end-eq $limit){throw 'Reviewer export string unterminated.'}
        $name=[Text.Encoding]::ASCII.GetString($b,$np,$end-$np)
        $ord=U16 $b ($oo+2*$i);if($ord-ge $fc){throw 'Reviewer export ordinal invalid.'}
        $fr=[uint64](U32 $b ($fo+4*$ord))
        if($fr-ge $er -and $fr-lt ($er+$es)){throw 'Reviewer detected forwarder.'}
        $exec=$false;foreach($s in $sections){if($fr-ge $s.rva -and $fr-lt ($s.rva+$s.rawSize) -and ($s.flags-band 0x20000000)){$exec=$true;break}}
        if(-not $exec){throw 'Reviewer export is not executable-backed.'}
        $names+=@($name)
    }
    $imports=[ordered]@{
        normal_rva=[uint64](U32 $b ($opt+120));normal_size=[uint64](U32 $b ($opt+124))
        delay_rva=[uint64](U32 $b ($opt+216));delay_size=[uint64](U32 $b ($opt+220))
        clr_rva=[uint64](U32 $b ($opt+224));clr_size=[uint64](U32 $b ($opt+228))
        exception_rva=[uint64](U32 $b ($opt+136));exception_size=[uint64](U32 $b ($opt+140))
    }
    foreach($n in @('normal','delay','clr')){
        $r=[uint64]$imports[$n+'_rva'];$z=[uint64]$imports[$n+'_size']
        if($r-ne 0 -or $z-ne 0){throw "Reviewer found $n imports."}
    }
    if($imports.exception_rva-eq 0 -or $imports.exception_size-lt 12 -or ($imports.exception_size%12)-ne 0){throw 'Reviewer AMD64 exception directory invalid.'}
    $pdata=MapRva $imports.exception_rva $imports.exception_size $sections $b.Length
    $runtime=[int]($imports.exception_size/12)
    $prior=[uint64]0
    for($i=0;$i-lt $runtime;$i++){
        $p=$pdata+12*$i;$begin=[uint64](U32 $b $p);$end=[uint64](U32 $b ($p+4));$unwind=[uint64](U32 $b ($p+8))
        if($begin-ge $end -or $unwind-eq 0 -or ($i-gt 0 -and $begin-lt $prior)){throw 'Reviewer runtime-function order invalid.'}
        $prior=$end;$null=MapRva $unwind 4 $sections $b.Length
    }
    if($machine-ne 0x8664 -or $optsize-lt 240 -or -not($chars-band 0x2000)){throw 'Reviewer PE AMD64/DLL identity invalid.'}
    if($fc-ne 1 -or $nc-ne 1 -or $names.Count-ne 1 -or $names[0]-ne 'SharnouRea61B2E34PunctuationOperatorsDirectives'){throw 'Reviewer exact one-export identity mismatch.'}
    return [pscustomobject]@{bytes=$b.Length;machine=('0x{0:X4}' -f $machine);optionalHeader=('0x{0:X4}' -f (U16 $b $opt));exportFunctionCount=$fc;exportNameCount=$nc;exports=$names;imports=$imports;runtimeFunctionCount=$runtime}
}
try{
    if(-not(Test-Path -LiteralPath $PackageZip -PathType Leaf)){throw 'Downloaded primary package is missing.'}
    New-Item -ItemType Directory -Path $temp -Force|Out-Null
    [IO.Compression.ZipFile]::ExtractToDirectory($PackageZip,$temp)
    $manifest=Join-Path $temp 'evidence-manifest.tsv'
    if(-not(Test-Path -LiteralPath $manifest -PathType Leaf)){throw 'Candidate manifest missing.'}
    $entries=[Collections.Generic.List[object]]::new()
    $manifestPaths=[Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach($line in [IO.File]::ReadAllLines($manifest)){
        $parts=$line.Split([char]9)
        if($parts.Count-ne 3){throw 'Candidate manifest row must have SHA256, byte size, relative path.'}
        $rel=$parts[2].Replace('/',[IO.Path]::DirectorySeparatorChar)
        if([IO.Path]::IsPathRooted($rel) -or ($rel.Split([IO.Path]::DirectorySeparatorChar) -contains '..')){throw 'Manifest contains an unsafe relative path.'}
        if(-not $manifestPaths.Add($rel)){throw "Duplicate manifest path: $rel"}
        $path=Join-Path $temp $rel
        if(-not(Test-Path -LiteralPath $path -PathType Leaf)){throw "Manifest member missing: $($parts[2])"}
        $item=Get-Item -LiteralPath $path
        $hash=ShaFile $path
        if($hash-ne $parts[0].ToLowerInvariant() -or $item.Length-ne [int64]$parts[1]){throw "Manifest hash/size mismatch: $($parts[2])"}
        $entries.Add([pscustomobject]@{path=$parts[2];sha256=$hash;bytes=$item.Length})
    }
    $actualFiles=@(Get-ChildItem -LiteralPath $temp -File -Recurse|Where-Object{$_.FullName-ne $manifest})
    if($entries.Count-ne $actualFiles.Count){throw 'Manifest row count does not close over package files.'}
    $tempPrefix=$temp.TrimEnd([char[]]@([IO.Path]::DirectorySeparatorChar,[IO.Path]::AltDirectorySeparatorChar))+[IO.Path]::DirectorySeparatorChar
    foreach($actual in $actualFiles){$actualRel=$actual.FullName.Substring($tempPrefix.Length);if(-not $manifestPaths.Contains($actualRel)){throw "Unmanifested package member: $actualRel"}}
    Check 'Every downloaded manifest row rehashed and size-verified' ($entries.Count-ge 5) ("rows="+$entries.Count)
    $reportPath=Join-Path $temp 'PrimaryReport.json'
    if(-not(Test-Path -LiteralPath $reportPath -PathType Leaf)){throw 'Primary report is missing.'}
    $primary=Get-Content -LiteralPath $reportPath -Raw|ConvertFrom-Json
    if($primary.disposition-ne 'PASS_E3_4A_NATIVE_FIXTURE_COMPILE' -or $primary.native_execution_performed-ne $false -or $primary.inherited_compiler_regressions-ne '93/93'){throw 'Primary report does not represent a complete E3.4-A compile-only pass.'}
    $suiteFile=Join-Path $temp 'suite-results.json'
    if(-not(Test-Path -LiteralPath $suiteFile -PathType Leaf)){throw 'Inherited Compiler suite records are missing.'}
    $suiteDocument=Get-Content -LiteralPath $suiteFile -Raw|ConvertFrom-Json
    $suiteRows=[Collections.Generic.List[object]]::new()
    foreach($item in $suiteDocument){
        if($item -is [array]){
            foreach($nested in $item){$suiteRows.Add($nested)}
        } else {
            $suiteRows.Add($item)
        }
    }
    $suitePassed=0
    foreach($row in $suiteRows){
        $suitePassed+=[int]$row.passed
        if(-not $row.passedAll){throw "Primary inherited suite did not pass: $($row.name)"}
    }
    if($suiteRows.Count-ne 4 -or $suitePassed-ne 93){throw "Inherited Compiler suite artifact total is not 93/93: $suitePassed/$($suiteRows.Count)."}
    $engineHead=GitValue $EngineRoot @('rev-parse','HEAD')
    $compilerHead=GitValue $CompilerRoot @('rev-parse','HEAD')
    if($engineHead-ne $primary.engine_head -or $compilerHead-ne $compilerPin -or $primary.compiler_head-ne $compilerPin){throw 'Reviewer exact Engine/Compiler heads do not match primary report.'}
    & git -C $EngineRoot merge-base --is-ancestor $engineBase $engineHead
    if($LASTEXITCODE-ne 0){throw 'Reviewer Engine head does not descend from frozen E3.4 baseline.'}
    if($engineHead-ne $env:GITHUB_SHA){throw 'Independent reviewer checkout does not match exact workflow SHA.'}
    $fixtureSource=Join-Path $EngineRoot $fixturePath
    $fixtureBlob=GitValue $EngineRoot @('rev-parse',('HEAD:'+$fixturePath))
    $fixtureCopy=Join-Path $temp 'REA6.1B.2-E3.4-Punctuation-Operators-Directives-Probe.sharnou'
    if($fixtureBlob-ne $primary.fixture_blob -or (ShaFile $fixtureSource)-ne $primary.fixture_sha256 -or (ShaFile $fixtureCopy)-ne $primary.fixture_sha256){throw 'Downloaded candidate fixture source does not match exact Engine source.'}
    Check 'Candidate fixture SHA/blob match exact Engine checkout' $true $fixtureBlob
    $dll=Join-Path $temp ([string]$primary.dll_file)
    if(-not(Test-Path -LiteralPath $dll -PathType Leaf)){throw 'Candidate native DLL missing.'}
    if((ShaFile $dll)-ne $primary.dll_sha256 -or (Get-Item -LiteralPath $dll).Length-ne [int64]$primary.dll_bytes){throw 'Candidate native DLL digest/size differs from primary report.'}
    $pe=ReviewPe ([IO.File]::ReadAllBytes($dll))
    Check 'Independent downloaded PE is AMD64 PE32+ DLL with exact one executable-backed export' ($pe.machine-eq '0x8664' -and $pe.optionalHeader-eq '0x020B' -and $pe.exportFunctionCount-eq 1 -and $pe.exportNameCount-eq 1)
    Check 'Independent downloaded PE has empty normal/delay/CLR import directories' ($pe.imports.normal_rva-eq 0 -and $pe.imports.normal_size-eq 0 -and $pe.imports.delay_rva-eq 0 -and $pe.imports.delay_size-eq 0 -and $pe.imports.clr_rva-eq 0 -and $pe.imports.clr_size-eq 0)
    Check 'Independent downloaded PE has valid AMD64 runtime-function directory' ($pe.runtimeFunctionCount-ge 1) ([string]$pe.runtimeFunctionCount)
    & (Join-Path $CompilerRoot 'Tools/SharnouPEVerify.ps1') -Path $dll -ImageKind DynamicLibrary *> (Join-Path $temp 'review-pe-verifier.log')
    if($LASTEXITCODE-ne 0){throw 'Independent SharnouPEVerify failed on downloaded candidate DLL.'}
    Check 'Pinned SharnouPEVerify independently accepts the downloaded DLL' $true 'PASS'
    $review=[ordered]@{
        schema='rea61b2-e34a-independent-review/1'
        disposition='PASS_E3_4A_DOWNLOADED_FIXTURE_REVIEW'
        engine_head=$engineHead;compiler_head=$compilerHead
        package_sha256=(ShaFile $PackageZip);primary_dll_sha256=$primary.dll_sha256
        manifest_rows=$entries.Count;downloaded_dll_bytes=(Get-Item -LiteralPath $dll).Length
        pe_audit=$pe;checks=$checks.ToArray();check_count=$checks.Count;passed=$checks.Count;failed=0
        native_execution_performed=$false;e3_4_accepted=$false;e3_5_authorized=$false;b2_aggregate_accepted=$false
    }
    [IO.File]::WriteAllText($ReviewOutput,($review|ConvertTo-Json -Depth 20),[Text.UTF8Encoding]::new($false))
    Write-Host ("E3.4-A INDEPENDENT REVIEW PASS {0}/{0}; manifest_rows={1}" -f $checks.Count,$entries.Count)
} catch {
    $failure=[ordered]@{
        schema='rea61b2-e34a-independent-review/1';disposition='REVISE_E3_4A_DOWNLOADED_REVIEW_FAILED'
        error=[string]$_.Exception.Message;script_line=[int]$_.InvocationInfo.ScriptLineNumber
        checks=$checks.ToArray();check_count=$checks.Count;passed=@($checks|Where-Object{$_.passed}).Count;failed=1
        native_execution_performed=$false;e3_4_accepted=$false;e3_5_authorized=$false;b2_aggregate_accepted=$false
    }
    [IO.File]::WriteAllText($ReviewOutput,($failure|ConvertTo-Json -Depth 16),[Text.UTF8Encoding]::new($false))
    Write-Error ("Independent E3.4-A review failed: "+$_.Exception.Message)
    exit 1
} finally {
    if(Test-Path -LiteralPath $temp){Remove-Item -LiteralPath $temp -Recurse -Force}
}
