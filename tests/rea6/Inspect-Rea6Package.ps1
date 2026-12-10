[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$CandidateRoot,
    [Parameter(Mandatory=$true)][string]$CompilerRoot,
    [Parameter(Mandatory=$true)][string]$EngineHead,
    [Parameter(Mandatory=$true)][string]$ReviewOutput
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$checks = New-Object 'System.Collections.Generic.List[object]'
$failures = New-Object 'System.Collections.Generic.List[string]'
$candidate = [IO.Path]::GetFullPath($CandidateRoot)
$compiler = [IO.Path]::GetFullPath($CompilerRoot)
$out = [IO.Path]::GetFullPath($ReviewOutput)

function Add-Check([string]$Name, [bool]$Passed, [string]$Detail = '') {
    $checks.Add([pscustomobject]@{name=$Name; passed=$Passed; detail=$Detail})
    if (-not $Passed) { $failures.Add($Name + ': ' + $Detail) }
}
function Get-Hash([string]$Path) {
    return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
}
function Read-U16([byte[]]$Bytes, [int]$Offset) {
    if ($Offset -lt 0 -or ($Offset + 2) -gt $Bytes.Length) { throw 'PE UInt16 read is out of bounds.' }
    return [BitConverter]::ToUInt16($Bytes, $Offset)
}
function Read-U32([byte[]]$Bytes, [int]$Offset) {
    if ($Offset -lt 0 -or ($Offset + 4) -gt $Bytes.Length) { throw 'PE UInt32 read is out of bounds.' }
    return [BitConverter]::ToUInt32($Bytes, $Offset)
}
function Read-U64([byte[]]$Bytes, [int]$Offset) {
    if ($Offset -lt 0 -or ($Offset + 8) -gt $Bytes.Length) { throw 'PE UInt64 read is out of bounds.' }
    return [BitConverter]::ToUInt64($Bytes, $Offset)
}
function Convert-RvaToOffset([uint64]$Rva, [uint64]$Size, [object[]]$Sections, [int]$FileLength) {
    foreach ($section in $Sections) {
        $sectionEnd = [uint64]$section.rva + [uint64]$section.rawSize
        if ($Rva -ge [uint64]$section.rva -and ($Rva + $Size) -le $sectionEnd) {
            $offset = [uint64]$section.rawPointer + ($Rva - [uint64]$section.rva)
            if (($offset + $Size) -gt [uint64]$FileLength) { throw 'PE RVA mapping exceeds file length.' }
            return [int]$offset
        }
    }
    throw ('PE RVA is not backed by raw section bytes: 0x{0:X8}' -f $Rva)
}
function Read-AsciiZ([byte[]]$Bytes, [int]$Offset, [int]$Limit) {
    if ($Offset -lt 0 -or $Limit -gt $Bytes.Length -or $Offset -ge $Limit) { throw 'PE ASCII string bounds are invalid.' }
    $builder = New-Object System.Text.StringBuilder
    for ($i = $Offset; $i -lt $Limit; $i++) {
        if ($Bytes[$i] -eq 0) { return $builder.ToString() }
        if ($Bytes[$i] -gt 127) { throw 'PE export/import name is not ASCII.' }
        [void]$builder.Append([char]$Bytes[$i])
    }
    throw 'PE export/import string is not terminated inside its section.'
}
function Get-PeImports([byte[]]$Bytes, [int]$OptionalOffset, [int]$DirectoryIndex, [int]$DescriptorBytes, [bool]$IsDelayImport, [object[]]$Sections, [uint64]$ImageBase) {
    $entryOffset = $OptionalOffset + 112 + ($DirectoryIndex * 8)
    $directoryRva = [uint64](Read-U32 $Bytes $entryOffset)
    $directorySize = [uint64](Read-U32 $Bytes ($entryOffset + 4))
    $names = New-Object 'System.Collections.Generic.List[string]'
    if ($directoryRva -eq 0 -and $directorySize -eq 0) { return $names.ToArray() }
    if ($directoryRva -eq 0 -or $directorySize -lt [uint64]$DescriptorBytes -or $directorySize -gt 65536) { throw 'PE import directory has an invalid RVA or size.' }
    $cursor = Convert-RvaToOffset $directoryRva ([uint64]$DescriptorBytes) $Sections $Bytes.Length
    $directoryEnd = [int][Math]::Min([int64]$Bytes.Length, ([int64]$cursor + [int64]$directorySize))
    $maximumDescriptors = [int][Math]::Floor($directorySize / [uint64]$DescriptorBytes)
    if ($maximumDescriptors -gt 1024) { throw 'PE import descriptor count exceeds the independent parser bound.' }
    $terminated = $false
    for ($descriptorIndex = 0; $descriptorIndex -lt $maximumDescriptors; $descriptorIndex++) {
        if (($cursor + $DescriptorBytes) -gt $directoryEnd) { break }
        $allZero = $true
        for ($field = 0; $field -lt ($DescriptorBytes / 4); $field++) {
            if ((Read-U32 $Bytes ($cursor + ($field * 4))) -ne 0) { $allZero = $false; break }
        }
        if ($allZero) { $terminated = $true; break }
        if ($IsDelayImport) {
            $attributes = Read-U32 $Bytes $cursor
            $rawName = [uint64](Read-U32 $Bytes ($cursor + 4))
            if (($attributes -band 1) -ne 0) {
                $nameRva = $rawName
            } else {
                if ($rawName -lt $ImageBase) { throw 'Delay import VA-form module name precedes the image base.' }
                $nameRva = $rawName - $ImageBase
            }
        } else {
            $nameRva = [uint64](Read-U32 $Bytes ($cursor + 12))
        }
        $nameOffset = Convert-RvaToOffset $nameRva 1 $Sections $Bytes.Length
        $nameLimit = $Bytes.Length
        foreach ($section in $Sections) {
            if ($nameRva -ge [uint64]$section.rva -and $nameRva -lt ([uint64]$section.rva + [uint64]$section.rawSize)) {
                $nameLimit = [int]([uint64]$section.rawPointer + [uint64]$section.rawSize)
                break
            }
        }
        $names.Add((Read-AsciiZ $Bytes $nameOffset $nameLimit))
        $cursor += $DescriptorBytes
    }
    if (-not $terminated) { throw 'PE import descriptor list lacks an in-bounds all-zero terminator.' }
    return $names.ToArray()
}
function Inspect-PeBytes([string]$Path) {
    [byte[]]$bytes = [IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -lt 512 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) { throw 'Candidate DLL lacks a bounded MZ header.' }
    $peOffset = [int](Read-U32 $bytes 0x3C)
    if ($peOffset -lt 0 -or ($peOffset + 24) -gt $bytes.Length) { throw 'Candidate DLL PE header offset is outside the file.' }
    if ($bytes[$peOffset] -ne 0x50 -or $bytes[$peOffset+1] -ne 0x45 -or $bytes[$peOffset+2] -ne 0 -or $bytes[$peOffset+3] -ne 0) { throw 'Candidate DLL PE signature is invalid.' }
    $machine = Read-U16 $bytes ($peOffset + 4)
    $sectionCount = Read-U16 $bytes ($peOffset + 6)
    $optionalBytes = Read-U16 $bytes ($peOffset + 20)
    $characteristics = Read-U16 $bytes ($peOffset + 22)
    $optionalOffset = $peOffset + 24
    if ($optionalBytes -lt 240 -or ($optionalOffset + $optionalBytes) -gt $bytes.Length) { throw 'Candidate DLL optional-header bounds are invalid.' }
    $optionalMagic = Read-U16 $bytes $optionalOffset
    if ($optionalMagic -ne 0x20B) { throw 'Candidate DLL is not PE32+.' }
    if ((Read-U32 $bytes ($optionalOffset + 108)) -lt 16) { throw 'Candidate DLL data-directory table is incomplete.' }
    $imageBase = Read-U64 $bytes ($optionalOffset + 24)
    $sectionTable = $optionalOffset + $optionalBytes
    $sections = New-Object 'System.Collections.Generic.List[object]'
    for ($i = 0; $i -lt $sectionCount; $i++) {
        $header = $sectionTable + ($i * 40)
        if (($header + 40) -gt $bytes.Length) { throw 'Candidate DLL section table is truncated.' }
        $rawSize = [uint64](Read-U32 $bytes ($header + 16))
        $rawPointer = [uint64](Read-U32 $bytes ($header + 20))
        if (($rawPointer + $rawSize) -gt [uint64]$bytes.Length) { throw 'Candidate DLL section raw range exceeds file length.' }
        $sections.Add([pscustomobject]@{
            name=[Text.Encoding]::ASCII.GetString($bytes, $header, 8).Trim([char[]]@(0))
            rva=[uint64](Read-U32 $bytes ($header + 12))
            rawSize=$rawSize
            rawPointer=$rawPointer
            flags=[uint32](Read-U32 $bytes ($header + 36))
        })
    }
    if ($machine -ne 0x8664 -or (($characteristics -band 0x2000) -eq 0)) { throw 'Candidate image is not an AMD64 IMAGE_FILE_DLL.' }
    $exportRva = [uint64](Read-U32 $bytes ($optionalOffset + 112))
    $exportSize = [uint64](Read-U32 $bytes ($optionalOffset + 116))
    if ($exportRva -eq 0 -or $exportSize -lt 40) { throw 'Candidate DLL export directory is absent or truncated.' }
    $sectionArray = $sections.ToArray()
    $exportOffset = Convert-RvaToOffset $exportRva 40 $sectionArray $bytes.Length
    $ordinalBase = Read-U32 $bytes ($exportOffset + 16)
    $functionCount = Read-U32 $bytes ($exportOffset + 20)
    $nameCount = Read-U32 $bytes ($exportOffset + 24)
    if ($functionCount -gt 4096 -or $nameCount -gt 4096) { throw 'Candidate DLL export table exceeds the parser bounds.' }
    $functionOffset = Convert-RvaToOffset ([uint64](Read-U32 $bytes ($exportOffset + 28))) ([uint64]4 * $functionCount) $sectionArray $bytes.Length
    $nameOffset = Convert-RvaToOffset ([uint64](Read-U32 $bytes ($exportOffset + 32))) ([uint64]4 * $nameCount) $sectionArray $bytes.Length
    $ordinalOffset = Convert-RvaToOffset ([uint64](Read-U32 $bytes ($exportOffset + 36))) ([uint64]2 * $nameCount) $sectionArray $bytes.Length
    $exports = New-Object 'System.Collections.Generic.List[object]'
    for ($i = 0; $i -lt $nameCount; $i++) {
        $nameRva = [uint64](Read-U32 $bytes ($nameOffset + ($i * 4)))
        $nameRawOffset = Convert-RvaToOffset $nameRva 1 $sectionArray $bytes.Length
        $nameLimit = $bytes.Length
        foreach ($section in $sections) {
            if ($nameRva -ge $section.rva -and $nameRva -lt ($section.rva + $section.rawSize)) {
                $nameLimit = [int]($section.rawPointer + $section.rawSize)
                break
            }
        }
        $name = Read-AsciiZ $bytes $nameRawOffset $nameLimit
        $ordinalIndex = Read-U16 $bytes ($ordinalOffset + ($i * 2))
        if ($ordinalIndex -ge $functionCount) { throw 'Candidate DLL export ordinal index exceeds the EAT.' }
        $functionRva = [uint64](Read-U32 $bytes ($functionOffset + ([int]$ordinalIndex * 4)))
        if ($functionRva -ge $exportRva -and $functionRva -lt ($exportRva + $exportSize)) { throw ('Forwarded export detected: ' + $name) }
        $executableSection = ''
        foreach ($section in $sections) {
            if ($functionRva -ge $section.rva -and $functionRva -lt ($section.rva + $section.rawSize) -and (($section.flags -band 0x20000000) -ne 0)) {
                $executableSection = [string]$section.name
                break
            }
        }
        if (-not $executableSection) { throw ('Export has no executable raw-section backing: ' + $name) }
        $exports.Add([pscustomobject]@{
            name=$name
            ordinal=[uint32]($ordinalBase + $ordinalIndex)
            rva=('0x{0:X8}' -f $functionRva)
            section=$executableSection
        })
    }
    $normalImports = @(Get-PeImports $bytes $optionalOffset 1 20 $false $sectionArray $imageBase)
    $delayImports = @(Get-PeImports $bytes $optionalOffset 13 32 $true $sectionArray $imageBase)
    return [pscustomobject]@{
        bytes=$bytes.Length
        machine=('0x{0:X4}' -f $machine)
        optionalHeader=('0x{0:X4}' -f $optionalMagic)
        isDll=(($characteristics -band 0x2000) -ne 0)
        exportFunctionCount=$functionCount
        exportNameCount=$nameCount
        exports=$exports.ToArray()
        normalImports=$normalImports
        delayImports=$delayImports
        sections=$sectionArray
    }
}

try {
    $manifestPath = Join-Path $candidate 'evidence-manifest.tsv'
    $reportPath = Join-Path $candidate 'candidate/REA6-Compiler-Capability.json'
    $dllPath = Join-Path $candidate 'candidate/SharnouShaderCompiler.dll'
    $fixturePath = Join-Path $candidate 'candidate/REA6-Export-Probe.sharnou'
    Add-Check 'Candidate manifest exists' (Test-Path -LiteralPath $manifestPath -PathType Leaf)
    Add-Check 'Candidate report exists' (Test-Path -LiteralPath $reportPath -PathType Leaf)
    Add-Check 'Actual candidate DLL exists' (Test-Path -LiteralPath $dllPath -PathType Leaf)
    Add-Check 'Exact source fixture exists' (Test-Path -LiteralPath $fixturePath -PathType Leaf)
    if ((Test-Path -LiteralPath $manifestPath -PathType Leaf) -and (Test-Path -LiteralPath $reportPath -PathType Leaf) -and (Test-Path -LiteralPath $dllPath -PathType Leaf) -and (Test-Path -LiteralPath $fixturePath -PathType Leaf)) {
        $manifestRows = @{}
        foreach ($line in [IO.File]::ReadAllLines($manifestPath)) {
            $parts = $line.Split([char]9, 3)
            if ($parts.Count -ne 3 -or $parts[0] -notmatch '^[0-9a-f]{64}$' -or $parts[1] -notmatch '^\d+$' -or -not $parts[2]) { throw 'Manifest row is malformed.' }
            if ($manifestRows.ContainsKey($parts[2])) { throw ('Duplicate manifest path: ' + $parts[2]) }
            $manifestRows[$parts[2]] = [pscustomobject]@{sha=$parts[0]; bytes=[int64]$parts[1]}
        }
        $actualFiles = @(Get-ChildItem -LiteralPath $candidate -File -Recurse | Where-Object { $_.FullName -ne $manifestPath })
        Add-Check 'Manifest is closed over every evidence file except itself' ($actualFiles.Count -eq $manifestRows.Count)
        foreach ($file in $actualFiles) {
            $relative = $file.FullName.Substring($candidate.Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\', '/')
            if (-not $manifestRows.ContainsKey($relative)) {
                Add-Check ('Manifest has row for ' + $relative) $false 'Manifest row missing.'
                continue
            }
            $expected = $manifestRows[$relative]
            Add-Check ('SHA-256 and byte count: ' + $relative) ((Get-Hash $file.FullName) -eq $expected.sha -and [int64]$file.Length -eq $expected.bytes) ('expected ' + $expected.sha + '/' + $expected.bytes)
        }
        $report = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
        Add-Check 'Exact pinned Compiler HEAD in report' ($report.compiler_source_head -eq '915ca1cfd9b6bd2644744a6964cdb5319ebf4e67')
        Add-Check 'Compiler repository identity in report' ($report.compiler_repository -eq 'Sharnou/Sharnou-Compiler' -and $report.compiler_origin -match 'Sharnou/Sharnou-Compiler')
        Add-Check 'Exact Engine qualification workflow head in report' ($report.engine_source_head -eq $EngineHead -and $EngineHead -match '^[0-9a-f]{40}
        $expectedSuites = @{ 'pe-dll-exports'=26; 'pe-dll-host-invocation'=33; 'string-pointer-length-abi'=11; 'stage7a'=23 }
        foreach ($suite in $report.inherited_suites) {
            $expectedPasses = $expectedSuites[[string]$suite.name]
            Add-Check ('Inherited suite: ' + $suite.name) ($null -ne $expectedPasses -and $suite.succeeded -and $suite.passed -eq $expectedPasses -and $suite.failed -eq 0 -and $suite.exitCode -eq 0) ('passed=' + $suite.passed + '; failed=' + $suite.failed + '; exit=' + $suite.exitCode)
        }
        Add-Check 'All four inherited suites are present' ($report.inherited_suites.Count -eq 4)
        Add-Check 'Primary report records exact-head capability pass' ($report.status -eq 'PASS_REA6_0_EXACT_HEAD_COMPILER_AND_EXPORT_ABI')
        Add-Check 'Primary report has no diagnostic failures' ($report.diagnostics.Count -eq 0)
        Add-Check 'Actual candidate DLL hash and bytes match report' ((Get-Hash $dllPath) -eq $report.compiler_probe.output_sha256 -and [int64](Get-Item -LiteralPath $dllPath).Length -eq [int64]$report.compiler_probe.output_bytes)
        Add-Check 'Fixture hash matches primary report' ((Get-Hash $fixturePath) -eq $report.compiler_probe.fixture_sha256)
        $runtime = $report.compiler_probe.runtime
        $runtimePass = ($runtime.loaded -and $runtime.compileExportResolved -and $runtime.capabilitiesExportResolved -and $runtime.compileResult -eq -31 -and $runtime.capabilitiesResult -eq 58 -and $runtime.zeroCapacityResult -eq 56 -and $runtime.outputByteAfterWrite -eq 90 -and $runtime.outputByteAfterZeroCapacity -eq 17 -and $runtime.requestPointerAbove4GiB -and $runtime.responsePointerAbove4GiB -and $runtime.freed)
        Add-Check 'Live Win64 calls prove both exports, signed EAX, caller buffer, capacity and unload' $runtimePass ('compile=' + $runtime.compileResult + '; capabilities=' + $runtime.capabilitiesResult + '; zero-capacity=' + $runtime.zeroCapacityResult)
        $pe = Inspect-PeBytes $dllPath
        Add-Check 'Independent raw PE identity is AMD64 PE32+ DLL' ($pe.machine -eq '0x8664' -and $pe.optionalHeader -eq '0x020B' -and $pe.isDll)
        Add-Check 'Independent EAT has exactly two function and two name entries' ($pe.exportFunctionCount -eq 2 -and $pe.exportNameCount -eq 2)
        $actualExportNames = @($pe.exports | ForEach-Object { $_.name } | Sort-Object)
        Add-Check 'Independent export names exactly match REA.5 V1 names' (($actualExportNames -join '|') -eq 'ShnCompileHlslV1|ShnGetShaderCompilerCapabilitiesV1')
        Add-Check 'Both export ordinals and executable RVAs independently parsed' (@($pe.exports | Where-Object { $_.ordinal -gt 0 -and $_.rva -match '^0x[0-9A-F]{8}$' -and $_.section -eq '.text' }).Count -eq 2)
        $forbiddenImports = @($pe.normalImports + $pe.delayImports | Where-Object { $_ -match '(?i)d3dcompiler' })
        Add-Check 'Independent normal and delay import tables exclude D3DCompiler' ($forbiddenImports.Count -eq 0) ('normal=' + ($pe.normalImports -join ',') + '; delay=' + ($pe.delayImports -join ','))
        Add-Check 'Primary import inventory agrees with independent PE parser' (($report.compiler_probe.pe.normalImports -join '|') -eq ($pe.normalImports -join '|') -and ($report.compiler_probe.pe.delayImports -join '|') -eq ($pe.delayImports -join '|'))
        $compilerHead = (& git -C $compiler rev-parse HEAD).Trim()
        Add-Check 'Independent verifier checked pinned Compiler checkout' ($compilerHead -eq '915ca1cfd9b6bd2644744a6964cdb5319ebf4e67')
        $expectedBlobs = [ordered]@{
            'Stage0/SharnouCompiler.ps1'='23d0dd2a99093f25abae5cc4bf1829f7f0e6a469'
            'Tools/SharnouPEVerify.ps1'='42e547b1059e53e4b0ea0887bba7bfe9cddbbbec'
            'Tests/Test-PeDllExports.ps1'='a70e34cba094497484c706a4df9dd3f3e9baa7ff'
            'Tests/Test-PeDllHostInvocation.ps1'='edf838ad48246b7468e1469bea575866e8c56198'
            'Tests/Test-StringPointerLengthAbi.ps1'='2493ace307478e5bdbef105caf002d1b021253ae'
            'Test.ps1'='699eb04aefdf1149aa5807107ce351f8c2aae676'
            'Tests/Test-Stage7A.ps1'='80d8df1c9a6da7c8fb6f2b414c2929f07ba44804'
        }
        foreach ($sourcePath in $expectedBlobs.Keys) {
            $actualBlob = (& git -C $compiler rev-parse ('HEAD:' + $sourcePath)).Trim()
            Add-Check ('Pinned Compiler source blob: ' + $sourcePath) ($actualBlob -eq $expectedBlobs[$sourcePath]) $actualBlob
        }
        $verifierPath = Join-Path $compiler 'Tools/SharnouPEVerify.ps1'
        & $verifierPath -Path $dllPath -ImageKind DynamicLibrary | Out-Null
        Add-Check 'Sharnou PE verifier accepts downloaded candidate DLL' ($? -eq $true)
        $forbiddenFixtureTokens = Select-String -LiteralPath $fixturePath -Pattern 'D3DCompile|D3DCompiler_47\.dll|LoadLibrary|GetProcAddress' -AllMatches
        Add-Check 'Fixture contains no original DLL delegation or dynamic-loader names' ($null -eq $forbiddenFixtureTokens)
        $candidateBinaries = @(Get-ChildItem -LiteralPath $candidate -File -Recurse | Where-Object { $_.Extension -in @('.dll', '.exe') })
        Add-Check 'Candidate archive includes only the Sharnou-owned named DLL binary' ($candidateBinaries.Count -eq 1 -and $candidateBinaries[0].Name -eq 'SharnouShaderCompiler.dll')
    }
} catch {
    $failures.Add('Independent package review exception: ' + $_.Exception.Message)
}
$passedChecks = 0
foreach ($item in $checks) { if ($item.passed) { $passedChecks++ } }
$disposition = if ($failures.Count -eq 0) { 'PASS_STRUCTURAL_AND_RUNTIME_PACKAGE_REVIEW_PENDING_FINAL_DISPOSITION' } else { 'FAIL_INDEPENDENT_PACKAGE_REVIEW' }
$review = [ordered]@{
    schema='sharnou-rea6-independent-package-review/2'
    review_disposition=$disposition
    checks=$checks.ToArray()
    check_count=$checks.Count
    passed=$passedChecks
    failed=$failures.Count
    failures=$failures.ToArray()
    milestone_acceptance=$false
    implementation_qualified=$false
}
New-Item -ItemType Directory -Path (Split-Path -Parent $out) -Force | Out-Null
[IO.File]::WriteAllText($out, ($review | ConvertTo-Json -Depth 25) + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false)))
Write-Host ('REA6.0 independent review: ' + $disposition + '; checks=' + $checks.Count + '; failures=' + $failures.Count)
if ($failures.Count -ne 0) { exit 1 }
)
        $expectedEngineProductBaseSha = '2d96f2525d7d57cb4ba0a141af34af666472c701'
        $engineRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
        $actualEngineHead = (& git -C $engineRoot rev-parse HEAD).Trim()
        Add-Check 'Independent verifier checked exact Engine gate checkout' ($actualEngineHead -eq $EngineHead)
        & git -C $engineRoot merge-base --is-ancestor $expectedEngineProductBaseSha $EngineHead
        $engineBaseAncestor = ($LASTEXITCODE -eq 0)
        Add-Check 'Accepted E4 product source is an ancestor of the gate head' ($engineBaseAncestor -and $report.engine_product_base_sha -eq $expectedEngineProductBaseSha)
        $engineChangedFiles = @(& git -C $engineRoot diff --name-only ($expectedEngineProductBaseSha + '...' + $EngineHead))
        $engineScopePass = $true
        foreach ($changedPath in $engineChangedFiles) {
            $allowed = ($changedPath -eq '.github/workflows/dg-0-2c1-rea6-compiler-capability.yml' -or $changedPath -eq 'docs/Implementation/REA6-Sharnou-Shader-Compiler-Implementation.md' -or $changedPath.StartsWith('tests/rea6/'))
            if (-not $allowed) { $engineScopePass = $false }
        }
        Add-Check 'Engine qualification delta contains only gate workflow, documentation and tests' ($engineScopePass -and $report.engine_qualification_delta_allowlist_passed -and (($engineChangedFiles -join '|') -eq (@($report.engine_qualification_delta_files) -join '|')))
        Add-Check 'Windows Server 2022 AMD64 runner identity' ($report.runner.os -eq 'Windows' -and $report.runner.architecture -eq 'X64' -and $report.runner.windows_build -eq 20348 -and $report.runner.is64BitProcess)
        $expectedSuites = @{ 'pe-dll-exports'=26; 'pe-dll-host-invocation'=33; 'string-pointer-length-abi'=11; 'stage7a'=23 }
        foreach ($suite in $report.inherited_suites) {
            $expectedPasses = $expectedSuites[[string]$suite.name]
            Add-Check ('Inherited suite: ' + $suite.name) ($null -ne $expectedPasses -and $suite.succeeded -and $suite.passed -eq $expectedPasses -and $suite.failed -eq 0 -and $suite.exitCode -eq 0) ('passed=' + $suite.passed + '; failed=' + $suite.failed + '; exit=' + $suite.exitCode)
        }
        Add-Check 'All four inherited suites are present' ($report.inherited_suites.Count -eq 4)
        Add-Check 'Primary report records exact-head capability pass' ($report.status -eq 'PASS_REA6_0_EXACT_HEAD_COMPILER_AND_EXPORT_ABI')
        Add-Check 'Primary report has no diagnostic failures' ($report.diagnostics.Count -eq 0)
        Add-Check 'Actual candidate DLL hash and bytes match report' ((Get-Hash $dllPath) -eq $report.compiler_probe.output_sha256 -and [int64](Get-Item -LiteralPath $dllPath).Length -eq [int64]$report.compiler_probe.output_bytes)
        Add-Check 'Fixture hash matches primary report' ((Get-Hash $fixturePath) -eq $report.compiler_probe.fixture_sha256)
        $runtime = $report.compiler_probe.runtime
        $runtimePass = ($runtime.loaded -and $runtime.compileExportResolved -and $runtime.capabilitiesExportResolved -and $runtime.compileResult -eq -31 -and $runtime.capabilitiesResult -eq 58 -and $runtime.zeroCapacityResult -eq 56 -and $runtime.outputByteAfterWrite -eq 90 -and $runtime.outputByteAfterZeroCapacity -eq 17 -and $runtime.requestPointerAbove4GiB -and $runtime.responsePointerAbove4GiB -and $runtime.freed)
        Add-Check 'Live Win64 calls prove both exports, signed EAX, caller buffer, capacity and unload' $runtimePass ('compile=' + $runtime.compileResult + '; capabilities=' + $runtime.capabilitiesResult + '; zero-capacity=' + $runtime.zeroCapacityResult)
        $pe = Inspect-PeBytes $dllPath
        Add-Check 'Independent raw PE identity is AMD64 PE32+ DLL' ($pe.machine -eq '0x8664' -and $pe.optionalHeader -eq '0x020B' -and $pe.isDll)
        Add-Check 'Independent EAT has exactly two function and two name entries' ($pe.exportFunctionCount -eq 2 -and $pe.exportNameCount -eq 2)
        $actualExportNames = @($pe.exports | ForEach-Object { $_.name } | Sort-Object)
        Add-Check 'Independent export names exactly match REA.5 V1 names' (($actualExportNames -join '|') -eq 'ShnCompileHlslV1|ShnGetShaderCompilerCapabilitiesV1')
        Add-Check 'Both export ordinals and executable RVAs independently parsed' (@($pe.exports | Where-Object { $_.ordinal -gt 0 -and $_.rva -match '^0x[0-9A-F]{8}$' -and $_.section -eq '.text' }).Count -eq 2)
        $forbiddenImports = @($pe.normalImports + $pe.delayImports | Where-Object { $_ -match '(?i)d3dcompiler' })
        Add-Check 'Independent normal and delay import tables exclude D3DCompiler' ($forbiddenImports.Count -eq 0) ('normal=' + ($pe.normalImports -join ',') + '; delay=' + ($pe.delayImports -join ','))
        Add-Check 'Primary import inventory agrees with independent PE parser' (($report.compiler_probe.pe.normalImports -join '|') -eq ($pe.normalImports -join '|') -and ($report.compiler_probe.pe.delayImports -join '|') -eq ($pe.delayImports -join '|'))
        $compilerHead = (& git -C $compiler rev-parse HEAD).Trim()
        Add-Check 'Independent verifier checked pinned Compiler checkout' ($compilerHead -eq '915ca1cfd9b6bd2644744a6964cdb5319ebf4e67')
        $expectedBlobs = [ordered]@{
            'Stage0/SharnouCompiler.ps1'='23d0dd2a99093f25abae5cc4bf1829f7f0e6a469'
            'Tools/SharnouPEVerify.ps1'='42e547b1059e53e4b0ea0887bba7bfe9cddbbbec'
            'Tests/Test-PeDllExports.ps1'='a70e34cba094497484c706a4df9dd3f3e9baa7ff'
            'Tests/Test-PeDllHostInvocation.ps1'='edf838ad48246b7468e1469bea575866e8c56198'
            'Tests/Test-StringPointerLengthAbi.ps1'='2493ace307478e5bdbef105caf002d1b021253ae'
            'Test.ps1'='699eb04aefdf1149aa5807107ce351f8c2aae676'
            'Tests/Test-Stage7A.ps1'='80d8df1c9a6da7c8fb6f2b414c2929f07ba44804'
        }
        foreach ($sourcePath in $expectedBlobs.Keys) {
            $actualBlob = (& git -C $compiler rev-parse ('HEAD:' + $sourcePath)).Trim()
            Add-Check ('Pinned Compiler source blob: ' + $sourcePath) ($actualBlob -eq $expectedBlobs[$sourcePath]) $actualBlob
        }
        $verifierPath = Join-Path $compiler 'Tools/SharnouPEVerify.ps1'
        & $verifierPath -Path $dllPath -ImageKind DynamicLibrary | Out-Null
        Add-Check 'Sharnou PE verifier accepts downloaded candidate DLL' ($? -eq $true)
        $forbiddenFixtureTokens = Select-String -LiteralPath $fixturePath -Pattern 'D3DCompile|D3DCompiler_47\.dll|LoadLibrary|GetProcAddress' -AllMatches
        Add-Check 'Fixture contains no original DLL delegation or dynamic-loader names' ($null -eq $forbiddenFixtureTokens)
        $candidateBinaries = @(Get-ChildItem -LiteralPath $candidate -File -Recurse | Where-Object { $_.Extension -in @('.dll', '.exe') })
        Add-Check 'Candidate archive includes only the Sharnou-owned named DLL binary' ($candidateBinaries.Count -eq 1 -and $candidateBinaries[0].Name -eq 'SharnouShaderCompiler.dll')
    }
} catch {
    $failures.Add('Independent package review exception: ' + $_.Exception.Message)
}
$passedChecks = 0
foreach ($item in $checks) { if ($item.passed) { $passedChecks++ } }
$disposition = if ($failures.Count -eq 0) { 'PASS_STRUCTURAL_AND_RUNTIME_PACKAGE_REVIEW_PENDING_FINAL_DISPOSITION' } else { 'FAIL_INDEPENDENT_PACKAGE_REVIEW' }
$review = [ordered]@{
    schema='sharnou-rea6-independent-package-review/2'
    review_disposition=$disposition
    checks=$checks.ToArray()
    check_count=$checks.Count
    passed=$passedChecks
    failed=$failures.Count
    failures=$failures.ToArray()
    milestone_acceptance=$false
    implementation_qualified=$false
}
New-Item -ItemType Directory -Path (Split-Path -Parent $out) -Force | Out-Null
[IO.File]::WriteAllText($out, ($review | ConvertTo-Json -Depth 25) + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false)))
Write-Host ('REA6.0 independent review: ' + $disposition + '; checks=' + $checks.Count + '; failures=' + $failures.Count)
if ($failures.Count -ne 0) { exit 1 }
)
        $expectedEngineProductBaseSha = '2d96f2525d7d57cb4ba0a141af34af666472c701'
        $engineRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
        $actualEngineHead = (& git -C $engineRoot rev-parse HEAD).Trim()
        $engineOrigin = (& git -C $engineRoot remote get-url origin 2>$null).Trim()
        Add-Check 'Independent verifier checked Sharnou Engine repository identity' ($engineOrigin -match 'Sharnou/Sharnou-Engine')
        Add-Check 'Independent verifier checked exact Engine gate checkout' ($actualEngineHead -eq $EngineHead)
        & git -C $engineRoot merge-base --is-ancestor $expectedEngineProductBaseSha $EngineHead
        $engineBaseAncestor = ($LASTEXITCODE -eq 0)
        Add-Check 'Accepted E4 product source is an ancestor of the gate head' ($engineBaseAncestor -and $report.engine_product_base_sha -eq $expectedEngineProductBaseSha)
        $engineChangedFiles = @(& git -C $engineRoot diff --name-only ($expectedEngineProductBaseSha + '...' + $EngineHead))
        $engineDiffExitCode = $LASTEXITCODE
        Add-Check 'Independent Engine source delta query succeeds' ($engineDiffExitCode -eq 0)
        $engineScopePass = $true
        foreach ($changedPath in $engineChangedFiles) {
            $allowed = ($changedPath -eq '.github/workflows/dg-0-2c1-rea6-compiler-capability.yml' -or $changedPath -eq 'docs/Implementation/REA6-Sharnou-Shader-Compiler-Implementation.md' -or $changedPath.StartsWith('tests/rea6/'))
            if (-not $allowed) { $engineScopePass = $false }
        }
        Add-Check 'Engine qualification delta contains only gate workflow, documentation and tests' ($engineScopePass -and $report.engine_qualification_delta_allowlist_passed -and (($engineChangedFiles -join '|') -eq (@($report.engine_qualification_delta_files) -join '|')))
        Add-Check 'Windows Server 2022 AMD64 runner identity' ($report.runner.os -eq 'Windows' -and $report.runner.architecture -eq 'X64' -and $report.runner.windows_build -eq 20348 -and $report.runner.is64BitProcess)
        $expectedSuites = @{ 'pe-dll-exports'=26; 'pe-dll-host-invocation'=33; 'string-pointer-length-abi'=11; 'stage7a'=23 }
        foreach ($suite in $report.inherited_suites) {
            $expectedPasses = $expectedSuites[[string]$suite.name]
            Add-Check ('Inherited suite: ' + $suite.name) ($null -ne $expectedPasses -and $suite.succeeded -and $suite.passed -eq $expectedPasses -and $suite.failed -eq 0 -and $suite.exitCode -eq 0) ('passed=' + $suite.passed + '; failed=' + $suite.failed + '; exit=' + $suite.exitCode)
        }
        Add-Check 'All four inherited suites are present' ($report.inherited_suites.Count -eq 4)
        Add-Check 'Primary report records exact-head capability pass' ($report.status -eq 'PASS_REA6_0_EXACT_HEAD_COMPILER_AND_EXPORT_ABI')
        Add-Check 'Primary report has no diagnostic failures' ($report.diagnostics.Count -eq 0)
        Add-Check 'Actual candidate DLL hash and bytes match report' ((Get-Hash $dllPath) -eq $report.compiler_probe.output_sha256 -and [int64](Get-Item -LiteralPath $dllPath).Length -eq [int64]$report.compiler_probe.output_bytes)
        Add-Check 'Fixture hash matches primary report' ((Get-Hash $fixturePath) -eq $report.compiler_probe.fixture_sha256)
        $runtime = $report.compiler_probe.runtime
        $runtimePass = ($runtime.loaded -and $runtime.compileExportResolved -and $runtime.capabilitiesExportResolved -and $runtime.compileResult -eq -31 -and $runtime.capabilitiesResult -eq 58 -and $runtime.zeroCapacityResult -eq 56 -and $runtime.outputByteAfterWrite -eq 90 -and $runtime.outputByteAfterZeroCapacity -eq 17 -and $runtime.requestPointerAbove4GiB -and $runtime.responsePointerAbove4GiB -and $runtime.freed)
        Add-Check 'Live Win64 calls prove both exports, signed EAX, caller buffer, capacity and unload' $runtimePass ('compile=' + $runtime.compileResult + '; capabilities=' + $runtime.capabilitiesResult + '; zero-capacity=' + $runtime.zeroCapacityResult)
        $pe = Inspect-PeBytes $dllPath
        Add-Check 'Independent raw PE identity is AMD64 PE32+ DLL' ($pe.machine -eq '0x8664' -and $pe.optionalHeader -eq '0x020B' -and $pe.isDll)
        Add-Check 'Independent EAT has exactly two function and two name entries' ($pe.exportFunctionCount -eq 2 -and $pe.exportNameCount -eq 2)
        $actualExportNames = @($pe.exports | ForEach-Object { $_.name } | Sort-Object)
        Add-Check 'Independent export names exactly match REA.5 V1 names' (($actualExportNames -join '|') -eq 'ShnCompileHlslV1|ShnGetShaderCompilerCapabilitiesV1')
        Add-Check 'Both export ordinals and executable RVAs independently parsed' (@($pe.exports | Where-Object { $_.ordinal -gt 0 -and $_.rva -match '^0x[0-9A-F]{8}$' -and $_.section -eq '.text' }).Count -eq 2)
        $forbiddenImports = @($pe.normalImports + $pe.delayImports | Where-Object { $_ -match '(?i)d3dcompiler' })
        Add-Check 'Independent normal and delay import tables exclude D3DCompiler' ($forbiddenImports.Count -eq 0) ('normal=' + ($pe.normalImports -join ',') + '; delay=' + ($pe.delayImports -join ','))
        Add-Check 'Primary import inventory agrees with independent PE parser' (($report.compiler_probe.pe.normalImports -join '|') -eq ($pe.normalImports -join '|') -and ($report.compiler_probe.pe.delayImports -join '|') -eq ($pe.delayImports -join '|'))
        $compilerHead = (& git -C $compiler rev-parse HEAD).Trim()
        Add-Check 'Independent verifier checked pinned Compiler checkout' ($compilerHead -eq '915ca1cfd9b6bd2644744a6964cdb5319ebf4e67')
        $expectedBlobs = [ordered]@{
            'Stage0/SharnouCompiler.ps1'='23d0dd2a99093f25abae5cc4bf1829f7f0e6a469'
            'Tools/SharnouPEVerify.ps1'='42e547b1059e53e4b0ea0887bba7bfe9cddbbbec'
            'Tests/Test-PeDllExports.ps1'='a70e34cba094497484c706a4df9dd3f3e9baa7ff'
            'Tests/Test-PeDllHostInvocation.ps1'='edf838ad48246b7468e1469bea575866e8c56198'
            'Tests/Test-StringPointerLengthAbi.ps1'='2493ace307478e5bdbef105caf002d1b021253ae'
            'Test.ps1'='699eb04aefdf1149aa5807107ce351f8c2aae676'
            'Tests/Test-Stage7A.ps1'='80d8df1c9a6da7c8fb6f2b414c2929f07ba44804'
        }
        foreach ($sourcePath in $expectedBlobs.Keys) {
            $actualBlob = (& git -C $compiler rev-parse ('HEAD:' + $sourcePath)).Trim()
            Add-Check ('Pinned Compiler source blob: ' + $sourcePath) ($actualBlob -eq $expectedBlobs[$sourcePath]) $actualBlob
        }
        $verifierPath = Join-Path $compiler 'Tools/SharnouPEVerify.ps1'
        & $verifierPath -Path $dllPath -ImageKind DynamicLibrary | Out-Null
        Add-Check 'Sharnou PE verifier accepts downloaded candidate DLL' ($? -eq $true)
        $forbiddenFixtureTokens = Select-String -LiteralPath $fixturePath -Pattern 'D3DCompile|D3DCompiler_47\.dll|LoadLibrary|GetProcAddress' -AllMatches
        Add-Check 'Fixture contains no original DLL delegation or dynamic-loader names' ($null -eq $forbiddenFixtureTokens)
        $candidateBinaries = @(Get-ChildItem -LiteralPath $candidate -File -Recurse | Where-Object { $_.Extension -in @('.dll', '.exe') })
        Add-Check 'Candidate archive includes only the Sharnou-owned named DLL binary' ($candidateBinaries.Count -eq 1 -and $candidateBinaries[0].Name -eq 'SharnouShaderCompiler.dll')
    }
} catch {
    $failures.Add('Independent package review exception: ' + $_.Exception.Message)
}
$passedChecks = 0
foreach ($item in $checks) { if ($item.passed) { $passedChecks++ } }
$disposition = if ($failures.Count -eq 0) { 'PASS_STRUCTURAL_AND_RUNTIME_PACKAGE_REVIEW_PENDING_FINAL_DISPOSITION' } else { 'FAIL_INDEPENDENT_PACKAGE_REVIEW' }
$review = [ordered]@{
    schema='sharnou-rea6-independent-package-review/2'
    review_disposition=$disposition
    checks=$checks.ToArray()
    check_count=$checks.Count
    passed=$passedChecks
    failed=$failures.Count
    failures=$failures.ToArray()
    milestone_acceptance=$false
    implementation_qualified=$false
}
New-Item -ItemType Directory -Path (Split-Path -Parent $out) -Force | Out-Null
[IO.File]::WriteAllText($out, ($review | ConvertTo-Json -Depth 25) + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false)))
Write-Host ('REA6.0 independent review: ' + $disposition + '; checks=' + $checks.Count + '; failures=' + $failures.Count)
if ($failures.Count -ne 0) { exit 1 }
)
        $expectedEngineProductBaseSha = '2d96f2525d7d57cb4ba0a141af34af666472c701'
        $engineRoot = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
        $actualEngineHead = (& git -C $engineRoot rev-parse HEAD).Trim()
        Add-Check 'Independent verifier checked exact Engine gate checkout' ($actualEngineHead -eq $EngineHead)
        & git -C $engineRoot merge-base --is-ancestor $expectedEngineProductBaseSha $EngineHead
        $engineBaseAncestor = ($LASTEXITCODE -eq 0)
        Add-Check 'Accepted E4 product source is an ancestor of the gate head' ($engineBaseAncestor -and $report.engine_product_base_sha -eq $expectedEngineProductBaseSha)
        $engineChangedFiles = @(& git -C $engineRoot diff --name-only ($expectedEngineProductBaseSha + '...' + $EngineHead))
        $engineScopePass = $true
        foreach ($changedPath in $engineChangedFiles) {
            $allowed = ($changedPath -eq '.github/workflows/dg-0-2c1-rea6-compiler-capability.yml' -or $changedPath -eq 'docs/Implementation/REA6-Sharnou-Shader-Compiler-Implementation.md' -or $changedPath.StartsWith('tests/rea6/'))
            if (-not $allowed) { $engineScopePass = $false }
        }
        Add-Check 'Engine qualification delta contains only gate workflow, documentation and tests' ($engineScopePass -and $report.engine_qualification_delta_allowlist_passed -and (($engineChangedFiles -join '|') -eq (@($report.engine_qualification_delta_files) -join '|')))
        Add-Check 'Windows Server 2022 AMD64 runner identity' ($report.runner.os -eq 'Windows' -and $report.runner.architecture -eq 'X64' -and $report.runner.windows_build -eq 20348 -and $report.runner.is64BitProcess)
        $expectedSuites = @{ 'pe-dll-exports'=26; 'pe-dll-host-invocation'=33; 'string-pointer-length-abi'=11; 'stage7a'=23 }
        foreach ($suite in $report.inherited_suites) {
            $expectedPasses = $expectedSuites[[string]$suite.name]
            Add-Check ('Inherited suite: ' + $suite.name) ($null -ne $expectedPasses -and $suite.succeeded -and $suite.passed -eq $expectedPasses -and $suite.failed -eq 0 -and $suite.exitCode -eq 0) ('passed=' + $suite.passed + '; failed=' + $suite.failed + '; exit=' + $suite.exitCode)
        }
        Add-Check 'All four inherited suites are present' ($report.inherited_suites.Count -eq 4)
        Add-Check 'Primary report records exact-head capability pass' ($report.status -eq 'PASS_REA6_0_EXACT_HEAD_COMPILER_AND_EXPORT_ABI')
        Add-Check 'Primary report has no diagnostic failures' ($report.diagnostics.Count -eq 0)
        Add-Check 'Actual candidate DLL hash and bytes match report' ((Get-Hash $dllPath) -eq $report.compiler_probe.output_sha256 -and [int64](Get-Item -LiteralPath $dllPath).Length -eq [int64]$report.compiler_probe.output_bytes)
        Add-Check 'Fixture hash matches primary report' ((Get-Hash $fixturePath) -eq $report.compiler_probe.fixture_sha256)
        $runtime = $report.compiler_probe.runtime
        $runtimePass = ($runtime.loaded -and $runtime.compileExportResolved -and $runtime.capabilitiesExportResolved -and $runtime.compileResult -eq -31 -and $runtime.capabilitiesResult -eq 58 -and $runtime.zeroCapacityResult -eq 56 -and $runtime.outputByteAfterWrite -eq 90 -and $runtime.outputByteAfterZeroCapacity -eq 17 -and $runtime.requestPointerAbove4GiB -and $runtime.responsePointerAbove4GiB -and $runtime.freed)
        Add-Check 'Live Win64 calls prove both exports, signed EAX, caller buffer, capacity and unload' $runtimePass ('compile=' + $runtime.compileResult + '; capabilities=' + $runtime.capabilitiesResult + '; zero-capacity=' + $runtime.zeroCapacityResult)
        $pe = Inspect-PeBytes $dllPath
        Add-Check 'Independent raw PE identity is AMD64 PE32+ DLL' ($pe.machine -eq '0x8664' -and $pe.optionalHeader -eq '0x020B' -and $pe.isDll)
        Add-Check 'Independent EAT has exactly two function and two name entries' ($pe.exportFunctionCount -eq 2 -and $pe.exportNameCount -eq 2)
        $actualExportNames = @($pe.exports | ForEach-Object { $_.name } | Sort-Object)
        Add-Check 'Independent export names exactly match REA.5 V1 names' (($actualExportNames -join '|') -eq 'ShnCompileHlslV1|ShnGetShaderCompilerCapabilitiesV1')
        Add-Check 'Both export ordinals and executable RVAs independently parsed' (@($pe.exports | Where-Object { $_.ordinal -gt 0 -and $_.rva -match '^0x[0-9A-F]{8}$' -and $_.section -eq '.text' }).Count -eq 2)
        $forbiddenImports = @($pe.normalImports + $pe.delayImports | Where-Object { $_ -match '(?i)d3dcompiler' })
        Add-Check 'Independent normal and delay import tables exclude D3DCompiler' ($forbiddenImports.Count -eq 0) ('normal=' + ($pe.normalImports -join ',') + '; delay=' + ($pe.delayImports -join ','))
        Add-Check 'Primary import inventory agrees with independent PE parser' (($report.compiler_probe.pe.normalImports -join '|') -eq ($pe.normalImports -join '|') -and ($report.compiler_probe.pe.delayImports -join '|') -eq ($pe.delayImports -join '|'))
        $compilerHead = (& git -C $compiler rev-parse HEAD).Trim()
        Add-Check 'Independent verifier checked pinned Compiler checkout' ($compilerHead -eq '915ca1cfd9b6bd2644744a6964cdb5319ebf4e67')
        $expectedBlobs = [ordered]@{
            'Stage0/SharnouCompiler.ps1'='23d0dd2a99093f25abae5cc4bf1829f7f0e6a469'
            'Tools/SharnouPEVerify.ps1'='42e547b1059e53e4b0ea0887bba7bfe9cddbbbec'
            'Tests/Test-PeDllExports.ps1'='a70e34cba094497484c706a4df9dd3f3e9baa7ff'
            'Tests/Test-PeDllHostInvocation.ps1'='edf838ad48246b7468e1469bea575866e8c56198'
            'Tests/Test-StringPointerLengthAbi.ps1'='2493ace307478e5bdbef105caf002d1b021253ae'
            'Test.ps1'='699eb04aefdf1149aa5807107ce351f8c2aae676'
            'Tests/Test-Stage7A.ps1'='80d8df1c9a6da7c8fb6f2b414c2929f07ba44804'
        }
        foreach ($sourcePath in $expectedBlobs.Keys) {
            $actualBlob = (& git -C $compiler rev-parse ('HEAD:' + $sourcePath)).Trim()
            Add-Check ('Pinned Compiler source blob: ' + $sourcePath) ($actualBlob -eq $expectedBlobs[$sourcePath]) $actualBlob
        }
        $verifierPath = Join-Path $compiler 'Tools/SharnouPEVerify.ps1'
        & $verifierPath -Path $dllPath -ImageKind DynamicLibrary | Out-Null
        Add-Check 'Sharnou PE verifier accepts downloaded candidate DLL' ($? -eq $true)
        $forbiddenFixtureTokens = Select-String -LiteralPath $fixturePath -Pattern 'D3DCompile|D3DCompiler_47\.dll|LoadLibrary|GetProcAddress' -AllMatches
        Add-Check 'Fixture contains no original DLL delegation or dynamic-loader names' ($null -eq $forbiddenFixtureTokens)
        $candidateBinaries = @(Get-ChildItem -LiteralPath $candidate -File -Recurse | Where-Object { $_.Extension -in @('.dll', '.exe') })
        Add-Check 'Candidate archive includes only the Sharnou-owned named DLL binary' ($candidateBinaries.Count -eq 1 -and $candidateBinaries[0].Name -eq 'SharnouShaderCompiler.dll')
    }
} catch {
    $failures.Add('Independent package review exception: ' + $_.Exception.Message)
}
$passedChecks = 0
foreach ($item in $checks) { if ($item.passed) { $passedChecks++ } }
$disposition = if ($failures.Count -eq 0) { 'PASS_STRUCTURAL_AND_RUNTIME_PACKAGE_REVIEW_PENDING_FINAL_DISPOSITION' } else { 'FAIL_INDEPENDENT_PACKAGE_REVIEW' }
$review = [ordered]@{
    schema='sharnou-rea6-independent-package-review/2'
    review_disposition=$disposition
    checks=$checks.ToArray()
    check_count=$checks.Count
    passed=$passedChecks
    failed=$failures.Count
    failures=$failures.ToArray()
    milestone_acceptance=$false
    implementation_qualified=$false
}
New-Item -ItemType Directory -Path (Split-Path -Parent $out) -Force | Out-Null
[IO.File]::WriteAllText($out, ($review | ConvertTo-Json -Depth 25) + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false)))
Write-Host ('REA6.0 independent review: ' + $disposition + '; checks=' + $checks.Count + '; failures=' + $failures.Count)
if ($failures.Count -ne 0) { exit 1 }
