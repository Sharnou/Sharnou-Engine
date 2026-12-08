[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$CandidateRoot,
    [Parameter(Mandatory=$true)][string]$CompilerRoot,
    [Parameter(Mandatory=$true)][string]$ReviewOutput
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$failures = New-Object 'System.Collections.Generic.List[string]'
$checks = New-Object 'System.Collections.Generic.List[object]'
$candidate = [IO.Path]::GetFullPath($CandidateRoot)
$compiler = [IO.Path]::GetFullPath($CompilerRoot)
$out = [IO.Path]::GetFullPath($ReviewOutput)
function Check([string]$Name,[bool]$Passed,[string]$Detail='') {
    $checks.Add([pscustomobject]@{name=$Name;passed=$Passed;detail=$Detail})
    if (-not $Passed) { $failures.Add($Name + ': ' + $Detail) }
}
function Hash([string]$Path) { (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
function U16([byte[]]$b,[int]$o) { if($o -lt 0 -or ($o+2) -gt $b.Length){throw 'U16 out of bounds'};[BitConverter]::ToUInt16($b,$o) }
function U32([byte[]]$b,[int]$o) { if($o -lt 0 -or ($o+4) -gt $b.Length){throw 'U32 out of bounds'};[BitConverter]::ToUInt32($b,$o) }
function RvaOffset([uint64]$r,[uint64]$n,$sections,[int]$len) {
    foreach($s in $sections){if($r -ge $s.rva -and ($r+$n) -le ($s.rva+$s.rawSize)){$o=[uint64]$s.rawPointer+($r-$s.rva);if(($o+$n) -gt $len){throw 'RVA past file'};return [int]$o}}
    throw ('Unmapped RVA 0x{0:X8}' -f $r)
}
function AsciiZ([byte[]]$b,[int]$o,[int]$end) {
    if($o -lt 0 -or $end -gt $b.Length -or $o -ge $end){throw 'Invalid string span'}
    $x=New-Object System.Text.StringBuilder
    for($i=$o;$i -lt $end;$i++){if($b[$i] -eq 0){return $x.ToString()};if($b[$i] -gt 127){throw 'Non-ASCII export/import name'};[void]$x.Append([char]$b[$i])}
    throw 'Unterminated PE name'
}
function IndependentPeReview([string]$Path) {
    [byte[]]$b=[IO.File]::ReadAllBytes($Path)
    if($b.Length -lt 512 -or $b[0] -ne 0x4D -or $b[1] -ne 0x5A){throw 'MZ missing'}
    $pe=[int](U32 $b 0x3C)
    if($b[$pe] -ne 0x50 -or $b[$pe+1] -ne 0x45){throw 'PE signature missing'}
    $machine=U16 $b ($pe+4);$count=U16 $b ($pe+6);$optBytes=U16 $b ($pe+20);$chars=U16 $b ($pe+22);$opt=$pe+24
    if((U16 $b $opt) -ne 0x20B){throw 'Not PE32+'}
    $sections=New-Object 'System.Collections.Generic.List[object]'
    for($i=0;$i -lt $count;$i++){$h=$opt+$optBytes+($i*40);$sections.Add([pscustomobject]@{name=[Text.Encoding]::ASCII.GetString($b,$h,8).Trim([char[]]@(0));rva=[uint64](U32 $b ($h+12));rawSize=[uint64](U32 $b ($h+16));rawPointer=[uint64](U32 $b ($h+20));flags=[uint32](U32 $b ($h+36))})}
    $er=[uint64](U32 $b ($opt+112));$es=[uint64](U32 $b ($opt+116));$eo=RvaOffset $er 40 $sections $b.Length
    $base=U32 $b ($eo+16);$fc=U32 $b ($eo+20);$nc=U32 $b ($eo+24)
    $fo=RvaOffset ([uint64](U32 $b ($eo+28))) ([uint64]4*$fc) $sections $b.Length
    $no=RvaOffset ([uint64](U32 $b ($eo+32))) ([uint64]4*$nc) $sections $b.Length
    $oo=RvaOffset ([uint64](U32 $b ($eo+36))) ([uint64]2*$nc) $sections $b.Length
    $ex=New-Object 'System.Collections.Generic.List[object]'
    for($i=0;$i -lt $nc;$i++){
        $nr=[uint64](U32 $b ($no+$i*4));$nx=RvaOffset $nr 1 $sections $b.Length;$lim=$b.Length
        foreach($s in $sections){if($nr -ge $s.rva -and $nr -lt ($s.rva+$s.rawSize)){$lim=[int]($s.rawPointer+$s.rawSize);break}}
        $name=AsciiZ $b $nx $lim;$oi=U16 $b ($oo+$i*2);if($oi -ge $fc){throw 'Invalid ordinal index'}
        $fr=[uint64](U32 $b ($fo+$oi*4));if($fr -ge $er -and $fr -lt ($er+$es)){throw 'Forwarded export found'}
        $xe=$false;foreach($s in $sections){if($fr -ge $s.rva -and $fr -lt ($s.rva+$s.rawSize) -and (($s.flags -band 0x20000000) -ne 0)){$xe=$true}}
        if(-not $xe){throw "Export $name is not backed by executable section bytes"}
        $ex.Add([pscustomobject]@{name=$name;ordinal=[uint32]($base+$oi);rva=('0x{0:X8}' -f $fr)})
    }
    [pscustomobject]@{bytes=$b.Length;machine=('0x{0:X4}' -f $machine);optionalHeader=('0x{0:X4}' -f (U16 $b $opt));isDll=(($chars -band 0x2000)-ne 0);exportFunctionCount=$fc;exportNameCount=$nc;exports=@($ex)}
}
try {
    $manifest=Join-Path $candidate 'evidence-manifest.tsv'
    $reportPath=Join-Path $candidate 'candidate/REA6-Compiler-Capability.json'
    $dll=Join-Path $candidate 'candidate/SharnouShaderCompiler.dll'
    $fixture=Join-Path $candidate 'candidate/REA6-Export-Probe.sharnou'
    Check 'candidate manifest exists' (Test-Path -LiteralPath $manifest -PathType Leaf)
    Check 'candidate report exists' (Test-Path -LiteralPath $reportPath -PathType Leaf)
    Check 'actual DLL exists in downloaded package' (Test-Path -LiteralPath $dll -PathType Leaf)
    Check 'exact fixture exists in downloaded package' (Test-Path -LiteralPath $fixture -PathType Leaf)
    if ((Test-Path $manifest) -and (Test-Path $reportPath) -and (Test-Path $dll) -and (Test-Path $fixture)) {
        $rows=@{}
        foreach($line in [IO.File]::ReadAllLines($manifest)){
            $parts=$line.Split([char]9,3)
            if($parts.Count -ne 3 -or $parts[0] -notmatch '^[0-9a-f]{64}$' -or $parts[1] -notmatch '^\d+$' -or -not $parts[2]){throw 'Malformed manifest row'}
            if($rows.ContainsKey($parts[2])){throw ('Duplicate manifest path '+$parts[2])}
            $rows[$parts[2]]=[pscustomobject]@{sha=$parts[0];bytes=[int64]$parts[1]}
        }
        $actual=Get-ChildItem -LiteralPath $candidate -File -Recurse
        Check 'manifest is closed over every downloaded candidate file' ($actual.Count -eq $rows.Count)
        foreach($file in $actual){
            $rel=$file.FullName.Substring($candidate.Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\','/')
            if(-not $rows.ContainsKey($rel)){Check ('manifest includes '+$rel) $false 'Missing row';continue}
            Check ('hash/size '+$rel) ((Hash $file.FullName) -eq $rows[$rel].sha -and [int64]$file.Length -eq $rows[$rel].bytes) ('Expected '+$rows[$rel].sha+'/'+$rows[$rel].bytes)
        }
        $r=Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
        Check 'REA6.0 exact compiler source head in report' ($r.compiler_source_head -eq '3e7d0217ab40f48404d91a00fcd04c31c10c0e01')
        Check 'Engine exact head bound in report' ($r.engine_source_head -match '^[0-9a-f]{40}$')
        Check 'reported Windows AMD64 runner' ($r.runner.os -eq 'Windows' -and $r.runner.architecture -eq 'X64' -and $r.runner.windows_build -eq 20348 -and $r.runner.is64BitProcess)
        $expectedSuites=@{'pe-dll-exports'=26;'pe-dll-host-invocation'=33;'string-pointer-length-abi'=11;'stage7a'=23}
        foreach($suite in $r.inherited_suites){$want=$expectedSuites[[string]$suite.name];Check ('inherited suite '+$suite.name) ($null -ne $want -and $suite.succeeded -and $suite.passed -eq $want -and $suite.failed -eq 0 -and $suite.exitCode -eq 0) "passed=$($suite.passed) failed=$($suite.failed) exit=$($suite.exitCode)"}
        Check 'four inherited suites are present' ($r.inherited_suites.Count -eq 4)
        Check 'report status is exact-head pass' ($r.status -eq 'PASS_REA6_0_EXACT_HEAD_COMPILER_AND_EXPORT_ABI')
        Check 'actual PE hash/size matches report' ((Hash $dll) -eq $r.compiler_probe.output_sha256 -and [int64](Get-Item $dll).Length -eq [int64]$r.compiler_probe.output_bytes)
        Check 'fixture hash matches report' ((Hash $fixture) -eq $r.compiler_probe.fixture_sha256)
        Check 'fresh PE has no original compiler import or forwarder' ($r.compiler_probe.forbidden_original_compiler_dependency -eq $false)
        Check 'caller-owned output and signed return were observed' ($r.compiler_probe.runtime.compileResult -eq -31 -and $r.compiler_probe.runtime.capabilitiesResult -eq 57 -and $r.compiler_probe.runtime.outputByteAfterWrite -eq 90 -and $r.compiler_probe.runtime.outputByteAfterZeroCapacity -eq 17 -and $r.compiler_probe.runtime.freed)
        $pe=IndependentPeReview $dll
        Check 'independent raw-byte PE identity' ($pe.machine -eq '0x8664' -and $pe.optionalHeader -eq '0x020B' -and $pe.isDll -and $pe.exportFunctionCount -eq 2 -and $pe.exportNameCount -eq 2)
        $names=@($pe.exports | ForEach-Object {$_.name} | Sort-Object)
        Check 'independent exact export names' (($names -join '|') -eq 'ShnCompileHlslV1|ShnGetShaderCompilerCapabilitiesV1')
        Check 'export ordinals and RVAs independently recorded' (@($pe.exports | Where-Object {$_.ordinal -gt 0 -and $_.rva -match '^0x[0-9A-F]{8}$'}).Count -eq 2)
        $compilerHead=(& git -C $compiler rev-parse HEAD).Trim()
        Check 'independent review checks exact Compiler checkout' ($compilerHead -eq '3e7d0217ab40f48404d91a00fcd04c31c10c0e01')
        $expectedBlobs=[ordered]@{
            'Stage0/SharnouCompiler.ps1'='9e3e4ccf97fced2c93ce43a46db767ca624882ce'
            'Tools/SharnouPEVerify.ps1'='42e547b1059e53e4b0ea0887bba7bfe9cddbbbec'
            'Tests/Test-PeDllExports.ps1'='a70e34cba094497484c706a4df9dd3f3e9baa7ff'
            'Tests/Test-PeDllHostInvocation.ps1'='edf838ad48246b7468e1469bea575866e8c56198'
            'Tests/Test-StringPointerLengthAbi.ps1'='2493ace307478e5bdbef105caf002d1b021253ae'
            'Test.ps1'='699eb04aefdf1149aa5807107ce351f8c2aae676'
            'Tests/Test-Stage7A.ps1'='80d8df1c9a6da7c8fb6f2b414c2929f07ba44804'
        }
        foreach($p in $expectedBlobs.Keys){$actualBlob=(& git -C $compiler rev-parse ('HEAD:'+ $p)).Trim();Check ('source blob '+$p) ($actualBlob -eq $expectedBlobs[$p]) $actualBlob}
        $verifier=Join-Path $compiler 'Tools/SharnouPEVerify.ps1'
        & $verifier -Path $dll -ImageKind DynamicLibrary | Out-Null
        Check 'separate Sharnou PE verifier accepts the downloaded DLL' ($? -eq $true)
        $forbidden=Select-String -Path $fixture -Pattern 'D3DCompile|D3DCompiler_47\.dll|LoadLibrary|GetProcAddress' -AllMatches
        Check 'fixture contains no original DLL delegation/dynamic loader tokens' ($null -eq $forbidden)
        $candidateBinaries=@(Get-ChildItem -LiteralPath $candidate -Recurse -File | Where-Object {$_.Extension -in @('.dll','.exe')})
        Check 'artifact contains only the newly named DLL binary' ($candidateBinaries.Count -eq 1 -and $candidateBinaries[0].Name -eq 'SharnouShaderCompiler.dll')
    }
} catch {
    $failures.Add('Independent review exception: ' + $_.Exception.Message)
}
$disposition=if($failures.Count -eq 0){'PASS_STRUCTURAL_AND_RUNTIME_PACKAGE_REVIEW_PENDING_FINAL_DISPOSITION'}else{'FAIL_INDEPENDENT_PACKAGE_REVIEW'}
$review=[ordered]@{
    schema='sharnou-rea6-independent-package-review/1'
    review_disposition=$disposition
    checks=@($checks)
    check_count=$checks.Count
    passed=@($checks|Where-Object {$_.passed}).Count
    failed=$failures.Count
    failures=@($failures)
    milestone_acceptance=$false
    implementation_qualified=$false
}
New-Item -ItemType Directory -Path (Split-Path -Parent $out) -Force | Out-Null
[IO.File]::WriteAllText($out,($review|ConvertTo-Json -Depth 25)+[Environment]::NewLine,(New-Object System.Text.UTF8Encoding($false)))
Write-Host ("REA6.0 independent package review: " + $disposition + " checks=" + $checks.Count + " failures=" + $failures.Count)
if($failures.Count -ne 0){exit 1}
