[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$SourceRoot,
    [Parameter(Mandatory=$true)][string]$PhaseAArtifactZip,
    [Parameter(Mandatory=$true)][string]$EvidenceRoot,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{40}$')][string]$EngineHead
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$culture=[Globalization.CultureInfo]::InvariantCulture
[Threading.Thread]::CurrentThread.CurrentCulture=$culture
[Threading.Thread]::CurrentThread.CurrentUICulture=$culture

function Get-Sha256File([string]$Path) {
    $sha=[Security.Cryptography.SHA256]::Create()
    $stream=[IO.File]::OpenRead($Path)
    try { return ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-','').ToLowerInvariant() }
    finally { $stream.Dispose(); $sha.Dispose() }
}
function Get-Sha256Bytes([byte[]]$Bytes) {
    $sha=[Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant() }
    finally { $sha.Dispose() }
}
function Read-U32([byte[]]$Bytes,[int]$Offset,[string]$Label) {
    if($Offset -lt 0 -or ([uint64]$Offset+4) -gt [uint64]$Bytes.Length){ throw "BOUNDS:$Label" }
    return [BitConverter]::ToUInt32($Bytes,$Offset)
}
function Verify-ZipArchive([string]$Path) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $archive=[IO.Compression.ZipFile]::OpenRead($Path)
    try {
        $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
        $count=0
        foreach($entry in $archive.Entries){
            $name=$entry.FullName
            if($name.Contains('\') -or [string]::IsNullOrWhiteSpace($name) -or $name.StartsWith('/') -or $name -match '^[A-Za-z]:' -or $name -match '(^|/)\.\.(/|$)'){ throw "ZIP_UNSAFE_PATH:$name" }
            if(-not $seen.Add($name)){ throw "ZIP_DUPLICATE_PATH:$name" }
            if($name.EndsWith('/')){ continue }
            $stream=$entry.Open()
            try {
                $buffer=New-Object byte[] 65536
                while($stream.Read($buffer,0,$buffer.Length) -gt 0) { }
            } finally { $stream.Dispose() }
            $count++
        }
        return $count
    } finally { $archive.Dispose() }
}
function Verify-ClosedManifest([string]$Root,[string]$ManifestName,[string]$ManifestRelativePath=$ManifestName) {
    $manifestPath=Join-Path $Root $ManifestRelativePath
    if(-not(Test-Path -LiteralPath $manifestPath -PathType Leaf)){ throw "MANIFEST_MISSING:$ManifestName" }
    $expected=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach($line in [IO.File]::ReadAllLines($manifestPath,[Text.Encoding]::UTF8)) {
        if([string]::IsNullOrWhiteSpace($line)){ continue }
        $parts=$line.Split([char]9)
        if($parts.Length -ne 3 -or $parts[0] -notmatch '^[0-9a-f]{64}$'){ throw "MANIFEST_ROW_SHAPE:$ManifestName" }
        [long]$size=0
        if(-not [long]::TryParse($parts[1],[ref]$size) -or $size -lt 0){ throw "MANIFEST_ROW_SIZE:$ManifestName" }
        $relative=$parts[2].Replace('\','/')
        if($relative.StartsWith('/') -or $relative -match '(^|/)\.\.(/|$)' -or $expected.ContainsKey($relative)){ throw "MANIFEST_UNSAFE_OR_DUPLICATE_PATH:$relative" }
        $expected.Add($relative,[pscustomobject]@{sha=$parts[0];bytes=$size})
    }
    $rootFull=[IO.Path]::GetFullPath($Root).TrimEnd([IO.Path]::DirectorySeparatorChar)
    $actual=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($item in (Get-ChildItem -LiteralPath $Root -File -Recurse -Force)) {
        if([IO.Path]::GetFullPath($item.FullName) -ceq [IO.Path]::GetFullPath($manifestPath)){ continue }
        if(($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){ throw 'MANIFEST_REPARSE_POINT' }
        $relative=$item.FullName.Substring($rootFull.Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\','/')
        if(-not $actual.Add($relative)){ throw "MANIFEST_ACTUAL_DUPLICATE:$relative" }
    }
    $missing=[Collections.Generic.List[string]]::new()
    foreach($relative in $expected.Keys){ if(-not $actual.Contains($relative)){ $missing.Add($relative) } }
    $extra=[Collections.Generic.List[string]]::new()
    foreach($relative in $actual){ if(-not $expected.ContainsKey($relative)){ $extra.Add($relative) } }
    if($missing.Count -ne 0 -or $extra.Count -ne 0 -or $actual.Count -ne $expected.Count) {
        throw "MANIFEST_CLOSURE:$ManifestName expected=$($expected.Count) actual=$($actual.Count) missing=$($missing -join ',') extra=$($extra -join ',')"
    }
    foreach($relative in $expected.Keys){
        $path=Join-Path $Root ($relative.Replace('/',[IO.Path]::DirectorySeparatorChar))
        if(-not(Test-Path -LiteralPath $path -PathType Leaf)){ throw "MANIFEST_MISSING_FILE:$relative" }
        if((Get-Item -LiteralPath $path).Length -ne $expected[$relative].bytes -or (Get-Sha256File $path) -cne $expected[$relative].sha){ throw "MANIFEST_FILE_IDENTITY:$relative" }
    }
    return $expected.Count
}
function Get-ShexChunk([byte[]]$Container) {
    if($Container.Length -lt 52 -or [Text.Encoding]::ASCII.GetString($Container,0,4) -cne 'DXBC'){ throw 'DXBC_MAGIC' }
    if((Read-U32 $Container 20 'container-version') -ne 1){ throw 'DXBC_CONTAINER_VERSION' }
    if((Read-U32 $Container 24 'container-total') -ne $Container.Length){ throw 'DXBC_TOTAL_SIZE' }
    $count=Read-U32 $Container 28 'chunk-count'
    if($count -ne 5){ throw 'DXBC_CHUNK_COUNT' }
    $tableEnd=[uint64]32+([uint64]$count*4)
    if($tableEnd -gt [uint64]$Container.Length){ throw 'DXBC_OFFSET_TABLE' }
    $seen=@{}
    $ranges=[Collections.Generic.List[object]]::new()
    $shexChunk=$null
    for($index=0;$index -lt $count;$index++){
        $offset=Read-U32 $Container (32+4*$index) 'chunk-offset'
        if(($offset % 4) -ne 0 -or [uint64]$offset -lt $tableEnd -or ([uint64]$offset+8) -gt [uint64]$Container.Length){ throw 'DXBC_CHUNK_OFFSET' }
        $tag=[Text.Encoding]::ASCII.GetString($Container,[int]$offset,4)
        if($seen.ContainsKey($tag)){ throw "DXBC_DUPLICATE_CHUNK:$tag" }
        $seen[$tag]=$true
        $length=Read-U32 $Container ([int]$offset+4) 'chunk-length'
        $end=[uint64]$offset+8+[uint64]$length
        if($end -gt [uint64]$Container.Length){ throw "DXBC_CHUNK_BOUNDS:$tag" }
        $ranges.Add([pscustomobject]@{start=[uint64]$offset;end=$end;tag=$tag})
        if($tag -ceq 'SHEX'){
            $payload=New-Object byte[] ([int]$length)
            [Array]::Copy($Container,[int]$offset+8,$payload,0,[int]$length)
            $shexChunk=[pscustomobject]@{chunk_offset=[int]$offset;payload_offset=([int]$offset+8);bytes=$payload}
        }
    }
    $actualTags=(@($seen.Keys | Sort-Object -CaseSensitive) -join '|')
    if($actualTags -cne 'ISGN|OSGN|RDEF|SHEX|STAT'){ throw 'DXBC_CHUNK_SET' }
    $sorted=@($ranges | Sort-Object start)
    if($sorted.Count -ne 5 -or $sorted[0].start -ne $tableEnd -or $sorted[$sorted.Count-1].end -ne $Container.Length){ throw 'DXBC_CHUNK_COVERAGE' }
    for($i=1;$i -lt $sorted.Count;$i++){ if($sorted[$i].start -ne $sorted[$i-1].end){ throw 'DXBC_CHUNK_GAP_OR_OVERLAP' } }
    if($null -eq $shexChunk){ throw 'SHEX_MISSING' }
    return $shexChunk
}
function Parse-Shex([byte[]]$Bytes,[string]$FixtureId,[int]$ExpectedProgramType,[int]$ExpectedInstructionCount,[hashtable]$OpcodeNames) {
    if($Bytes.Length -lt 12 -or ($Bytes.Length % 4) -ne 0){ throw 'SHEX_ALIGNMENT_OR_SIZE' }
    $count=[int]($Bytes.Length/4)
    $words=[uint32[]]::new($count)
    for($i=0;$i -lt $count;$i++){ $words[$i]=[BitConverter]::ToUInt32($Bytes,$i*4) }
    if([uint64]$words[1] -ne [uint64]$count){ throw 'SHEX_DECLARED_LENGTH' }
    $programType=[int](($words[0] -shr 16) -band 0xffff)
    $major=[int](($words[0] -shr 4) -band 0x0f)
    $minor=[int]($words[0] -band 0x0f)
    if($programType -ne $ExpectedProgramType -or $major -ne 5 -or $minor -ne 0){ throw 'SHEX_VERSION_OR_STAGE' }
    $instructions=[Collections.Generic.List[object]]::new()
    $canonical=[Collections.Generic.List[string]]::new()
    $canonical.Add(("P|{0}|{1}|{2}|{3}|{4}" -f $programType,$major,$minor,$words[1],$count))
    $cursor=2
    while($cursor -lt $count){
        $raw=[uint32]$words[$cursor]
        $opcode=[int]($raw -band [uint32]0x7ff)
        $controlBits=[uint32](($raw -shr 11) -band [uint32]0x1fff)
        $extended=(($raw -band [uint32]2147483648) -ne 0)
        if($opcode -eq 53){ throw 'CUSTOM_DATA_NOT_OBSERVED_IN_FROZEN_PROFILE' }
        $instructionLength=[int](($raw -shr 24) -band [uint32]0x7f)
        if($instructionLength -lt 1){ throw "INSTRUCTION_LENGTH_ZERO:$cursor" }
        if($instructionLength -gt ($count-$cursor)){ throw "INSTRUCTION_LENGTH_OVERRUN:$cursor" }
        $end=$cursor+$instructionLength
        $extensionTokens=[Collections.Generic.List[string]]::new()
        if($extended){
            $extensionCursor=$cursor+1
            $more=$true
            while($more){
                if($extensionCursor -ge $end){ throw "EXTENDED_OPCODE_TRUNCATED:$cursor" }
                $extensionRaw=[uint32]$words[$extensionCursor]
                $extensionTokens.Add(('0x{0:x8}' -f $extensionRaw))
                $more=(($extensionRaw -band [uint32]2147483648) -ne 0)
                $extensionCursor++
            }
        }
        $nameKey=[string]$opcode
        if(-not $OpcodeNames.ContainsKey($nameKey)){ throw "OPCODE_NOT_IN_FROZEN_PROFILE:$opcode" }
        $name=[string]$OpcodeNames[$nameKey]
        $row=[ordered]@{
            token_index=$cursor
            token_byte_offset=($cursor*4)
            container_byte_offset=($cursor*4)
            raw_opcode_token=('0x{0:x8}' -f $raw)
            opcode_id=$opcode
            opcode_name=$name
            declared_length_dwords=$instructionLength
            control_bits=('0x{0:x}' -f $controlBits)
            extended_opcode_present=$extended
            extended_opcode_tokens=$extensionTokens.ToArray()
            end_token_exclusive=$end
            consumed_dwords=$instructionLength
        }
        $instructions.Add([pscustomobject]$row)
        $canonical.Add(("I|{0}|{1}|0x{2:x8}|{3}|{4}|{5}|0x{6:x}|{7}" -f $cursor,($cursor*4),$raw,$opcode,$name,$instructionLength,$controlBits,($extensionTokens -join ',')))
        $cursor=$end
    }
    if($cursor -ne $count){ throw 'SHEX_TRAILING_DWORDS' }
    if($instructions.Count -ne $ExpectedInstructionCount){ throw "INSTRUCTION_COUNT:$($instructions.Count)" }
    if($instructions[$instructions.Count-1].opcode_id -ne 62){ throw 'SHEX_FINAL_RET_MISSING' }
    $tokenWords=[Collections.Generic.List[object]]::new()
    for($i=0;$i -lt $count;$i++){
        $tokenWords.Add([pscustomobject]@{token_index=$i;byte_offset=$i*4;raw=('0x{0:x8}' -f $words[$i])})
        $canonical.Add(("T|{0}|0x{1:x8}" -f $i,$words[$i]))
    }
    return [pscustomobject]@{
        fixture_id=$FixtureId
        program_type=$programType
        shader_model=("$major.$minor")
        version_token=('0x{0:x8}' -f $words[0])
        declared_dwords=[int]$words[1]
        actual_dwords=$count
        instructions=$instructions.ToArray()
        instruction_count=$instructions.Count
        token_words=$tokenWords.ToArray()
        unique_opcode_ids=@($instructions | Select-Object -ExpandProperty opcode_id -Unique | Sort-Object)
        extended_instruction_count=@($instructions | Where-Object {$_.extended_opcode_present}).Count
        canonical_rows=$canonical.ToArray()
        words=$words
    }
}
function Convert-WordsToBytes([uint32[]]$Words) {
    $bytes=[byte[]]::new($Words.Length*4)
    for($i=0;$i -lt $Words.Length;$i++){ [Buffer]::BlockCopy([BitConverter]::GetBytes($Words[$i]),0,$bytes,$i*4,4) }
    return ,$bytes
}
function Assert-Reject([string]$Name,[string]$ExpectedPrefix,[scriptblock]$Action,[Collections.Generic.List[object]]$Results) {
    try {
        & $Action | Out-Null
    } catch {
        $message=$_.Exception.Message
        if(-not $message.StartsWith($ExpectedPrefix,[StringComparison]::Ordinal)){ throw "MUTATION_WRONG_DISPOSITION:${Name}:$message" }
        $Results.Add([pscustomobject]@{name=$Name;expected=$ExpectedPrefix;actual=$message;passed=$true})
        return
    }
    throw "MUTATION_ACCEPTED:$Name"
}
$matrixPath=Join-Path $PSScriptRoot 'REA6.2-0C-A-Token-Corpus.json'
$matrix=Get-Content -LiteralPath $matrixPath -Raw -Encoding UTF8 | ConvertFrom-Json
if($matrix.schema -ne 'sharnou-rea6-2-0c-a-shex-corpus/1' -or $matrix.fixtures.Count -ne 3){ throw 'CORPUS_MATRIX_SCHEMA' }
$sourceRoot=[IO.Path]::GetFullPath($SourceRoot)
$phaseAZipPath=[IO.Path]::GetFullPath($PhaseAArtifactZip)
if((Get-Item -LiteralPath $phaseAZipPath).Length -ne 105260 -or (Get-Sha256File $phaseAZipPath) -cne '57c8cd4ceb779396e51c5fca7602b73a2415bf1a2ba05658f793cc58d2a30a33'){ throw 'PHASE_A_OUTER_ARTIFACT_IDENTITY' }
$phaseAZipEntries=Verify-ZipArchive $phaseAZipPath
if($phaseAZipEntries -ne 41){ throw "PHASE_A_OUTER_ZIP_ENTRY_COUNT:$phaseAZipEntries" }
$phaseARows=Verify-ClosedManifest $sourceRoot 'evidence-manifest.tsv'
if($phaseARows -ne 40){ throw "PHASE_A_MANIFEST_ENTRY_COUNT:$phaseARows" }
$phaseAReportPath=Join-Path $sourceRoot 'PrimaryReport.json'
$phaseAReport=Get-Content -LiteralPath $phaseAReportPath -Raw -Encoding UTF8 | ConvertFrom-Json
if($phaseAReport.schema -ne 'sharnou-rea6-2-0a-primary-report/1' -or
   $phaseAReport.status -ne 'PASS_REA6_2_0A_PRIMARY' -or
   $phaseAReport.engine_gate_head -ne $matrix.accepted_phase_a_artifact.accepted_gate_head -or
   $phaseAReport.accepted_engine_product_base -ne $matrix.accepted_product_base -or
   $phaseAReport.compiler_head -ne $matrix.compiler_pin -or
   $phaseAReport.input_archive.artifact_id -ne 16123193446 -or
   $phaseAReport.input_archive.sha256 -ne '52fdefeb533268d85efde000eca3d64e8deeecd76466b41c0984e1a03be875f5'){ throw 'PHASE_A_REPORT_IDENTITY' }
$embeddedArchive=Join-Path $sourceRoot 'input/REA4-runtime-evidence.zip'
if(-not(Test-Path -LiteralPath $embeddedArchive -PathType Leaf) -or
   (Get-Item -LiteralPath $embeddedArchive).Length -ne 44111 -or
   (Get-Sha256File $embeddedArchive) -cne '52fdefeb533268d85efde000eca3d64e8deeecd76466b41c0984e1a03be875f5'){ throw 'REA4_EMBEDDED_ARCHIVE_IDENTITY' }
$innerZipEntries=Verify-ZipArchive $embeddedArchive
if($innerZipEntries -ne 34){ throw "REA4_INNER_ZIP_ENTRY_COUNT:$innerZipEntries" }
$innerRoot=Join-Path ([IO.Path]::GetTempPath()) ('rea62c-a-inner-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $innerRoot -Force | Out-Null
try {
    Expand-Archive -LiteralPath $embeddedArchive -DestinationPath $innerRoot -Force
    $innerManifestRelative='Build/Evidence/DG-0.2C.1/REA.4/evidence-manifest.tsv'
    $innerRows=Verify-ClosedManifest $innerRoot $innerManifestRelative $innerManifestRelative
    if($innerRows -ne 33){ throw "REA4_INNER_MANIFEST_ENTRY_COUNT:$innerRows" }
} finally {
    if(Test-Path -LiteralPath $innerRoot){ Remove-Item -LiteralPath $innerRoot -Recurse -Force }
}
$opcodeNames=@{}
foreach($property in $matrix.opcode_names.PSObject.Properties){ $opcodeNames[$property.Name]=$property.Value }
$fixtureResults=[Collections.Generic.List[object]]::new()
$mutationResults=[Collections.Generic.List[object]]::new()
$fixtureRoot=Join-Path $sourceRoot $matrix.fixture_root
foreach($fixture in $matrix.fixtures){
    $path=Join-Path $fixtureRoot $fixture.file
    if(-not(Test-Path -LiteralPath $path -PathType Leaf)){ throw "FIXTURE_MISSING:$($fixture.id)" }
    $container=[IO.File]::ReadAllBytes($path)
    if($container.Length -ne $fixture.bytes -or (Get-Sha256Bytes $container) -cne $fixture.sha256){ throw "FIXTURE_IDENTITY:$($fixture.id)" }
    $chunk=Get-ShexChunk $container
    if($chunk.chunk_offset -ne $fixture.shex_chunk_offset -or
       $chunk.payload_offset -ne $fixture.shex_payload_offset -or
       $chunk.bytes.Length -ne $fixture.shex_bytes){ throw "SHEX_CHUNK_COORDINATE:$($fixture.id)" }
    if((Get-Sha256Bytes $chunk.bytes) -cne $fixture.shex_sha256){ throw "SHEX_DIGEST:$($fixture.id)" }
    $parsed=Parse-Shex $chunk.bytes $fixture.id ([int]$fixture.program_type) ([int]$fixture.instruction_count) $opcodeNames
    if($parsed.version_token -cne $fixture.version_token -or $parsed.actual_dwords -ne $fixture.shex_dwords){ throw "SHEX_PROGRAM_IDENTITY:$($fixture.id)" }
    foreach($instruction in $parsed.instructions){ $instruction.container_byte_offset=$chunk.payload_offset+$instruction.token_byte_offset }
    $parsed | Add-Member -NotePropertyName dxbc_bytes -NotePropertyValue $container.Length
    $parsed | Add-Member -NotePropertyName dxbc_sha256 -NotePropertyValue $fixture.sha256
    $parsed | Add-Member -NotePropertyName shex_chunk_offset -NotePropertyValue $chunk.chunk_offset
    $parsed | Add-Member -NotePropertyName shex_payload_offset -NotePropertyValue $chunk.payload_offset
    $parsed | Add-Member -NotePropertyName shex_bytes -NotePropertyValue $chunk.bytes.Length
    $parsed | Add-Member -NotePropertyName shex_sha256 -NotePropertyValue $fixture.shex_sha256
    $fixtureResults.Add($parsed)

    $words=[uint32[]]$parsed.words
    $bad=[uint32[]]$words.Clone()
    $bad[1]=[uint32]($bad.Length-1)
    Assert-Reject "$($fixture.id)-declared-length" 'SHEX_DECLARED_LENGTH' { Parse-Shex (Convert-WordsToBytes $bad) $fixture.id ([int]$fixture.program_type) ([int]$fixture.instruction_count) $opcodeNames } $mutationResults

    $bad=[uint32[]]$words.Clone()
    $bad[0]=[uint32]0
    Assert-Reject "$($fixture.id)-wrong-stage-version" 'SHEX_VERSION_OR_STAGE' { Parse-Shex (Convert-WordsToBytes $bad) $fixture.id ([int]$fixture.program_type) ([int]$fixture.instruction_count) $opcodeNames } $mutationResults

    $bad=[uint32[]]$words.Clone()
    $bad[2]=[uint32]($bad[2] -band [uint32]2164260863)
    Assert-Reject "$($fixture.id)-zero-instruction-length" 'INSTRUCTION_LENGTH_ZERO' { Parse-Shex (Convert-WordsToBytes $bad) $fixture.id ([int]$fixture.program_type) ([int]$fixture.instruction_count) $opcodeNames } $mutationResults

    $bad=[uint32[]]$words.Clone()
    $bad[2]=[uint32](($bad[2] -band [uint32]2164260863) -bor [uint32]0x7f000000)
    Assert-Reject "$($fixture.id)-instruction-overrun" 'INSTRUCTION_LENGTH_OVERRUN' { Parse-Shex (Convert-WordsToBytes $bad) $fixture.id ([int]$fixture.program_type) ([int]$fixture.instruction_count) $opcodeNames } $mutationResults

    if($fixture.id -eq 'baseline-ps-001'){
        $sample=$parsed.instructions | Where-Object { $_.opcode_id -eq 69 -and $_.extended_opcode_present } | Select-Object -First 1
        if($null -eq $sample -or $sample.extended_opcode_tokens.Count -ne 2){ throw 'EXTENDED_OPCODE_SAMPLE_NOT_FOUND' }
        $bad=[uint32[]]$words.Clone()
        $index=[int]$sample.token_index
        $bad[$index]=[uint32](($bad[$index] -band [uint32]2164260863) -bor [uint32]0x01000000)
        Assert-Reject 'baseline-ps-001-extended-chain-truncated' 'EXTENDED_OPCODE_TRUNCATED' { Parse-Shex (Convert-WordsToBytes $bad) $fixture.id ([int]$fixture.program_type) ([int]$fixture.instruction_count) $opcodeNames } $mutationResults
    }
}
$expectedMutations=13
if($fixtureResults.Count -ne 3 -or $mutationResults.Count -ne $expectedMutations){ throw "PRIMARY_FIXTURE_OR_MUTATION_COUNT:$($fixtureResults.Count):$($mutationResults.Count)" }
$totalInstructions=[int](($fixtureResults | Measure-Object -Property instruction_count -Sum).Sum)
if($totalInstructions -ne 44){ throw "PRIMARY_TOTAL_INSTRUCTIONS:$totalInstructions" }

New-Item -ItemType Directory -Path $EvidenceRoot -Force | Out-Null
$evidence=[IO.Path]::GetFullPath($EvidenceRoot)
$fixtureOutput=Join-Path $evidence 'Fixtures'
New-Item -ItemType Directory -Path $fixtureOutput -Force | Out-Null
$provenance=Join-Path $evidence 'Provenance'
New-Item -ItemType Directory -Path $provenance -Force | Out-Null
Copy-Item -LiteralPath $phaseAZipPath -Destination (Join-Path $provenance 'phaseA-outer-artifact-16428164852.zip') -Force

foreach($fixture in $matrix.fixtures){
    Copy-Item -LiteralPath (Join-Path $fixtureRoot $fixture.file) -Destination (Join-Path $fixtureOutput $fixture.file) -Force
}
$pixelFixture=$fixtureResults | Where-Object {$_.fixture_id -eq 'baseline-ps-001'} | Select-Object -First 1
$pixelExtended=$pixelFixture.instructions | Where-Object {$_.extended_opcode_present} | Select-Object -First 1
if($null -eq $pixelExtended -or ($pixelExtended.extended_opcode_tokens -join '|') -cne '0x800000c2|0x00155543'){ throw 'EXTENDED_OPCODE_RAW_SAMPLE_MISMATCH' }
$report=[ordered]@{
    schema='sharnou-rea6-2-0c-a-primary-report/1'
    status='PASS_REA6_2_0C_A_PRIMARY'
    disposition='PENDING_INDEPENDENT_DOWNLOADED_PACKAGE_REVIEW'
    engine_gate_head=$EngineHead
    accepted_phase_a_artifact=$matrix.accepted_phase_a_artifact
    accepted_engine_product_base=$matrix.accepted_product_base
    compiler_pin=$matrix.compiler_pin
    phase_a_outer_artifact_sha256=(Get-Sha256File $phaseAZipPath)
    phase_a_outer_zip_entries=$phaseAZipEntries
    phase_a_manifest_entries=$phaseARows
    rea4_inner_zip_entries=$innerZipEntries
    rea4_inner_manifest_entries=$innerRows
    fixture_count=$fixtureResults.Count
    total_instruction_count=$totalInstructions
    mutation_cases=$mutationResults.Count
    mutation_passed=@($mutationResults | Where-Object {$_.passed}).Count
    mutation_failed=0
    mutation_results=$mutationResults.ToArray()
    fixtures=$fixtureResults.ToArray()
    sample_extended_chain=[ordered]@{
        fixture_id='baseline-ps-001'
        token_index=$pixelExtended.token_index
        expected_raw_tokens=@('0x800000c2','0x00155543')
    }
    scope='Frozen SM5.0 fixture identity, SHEX program headers, exact token words, instruction boundaries, opcode IDs, length/control bits, and raw extended-opcode tokens. Operand semantics are not qualified.'
}
$reportPath=Join-Path $evidence 'PrimaryReport.json'
$report | ConvertTo-Json -Depth 80 | Set-Content -LiteralPath $reportPath -Encoding UTF8
$fixtureResults | ConvertTo-Json -Depth 80 | Set-Content -LiteralPath (Join-Path $evidence 'InstructionBoundaries.json') -Encoding UTF8
$mutationResults | ConvertTo-Json -Depth 30 | Set-Content -LiteralPath (Join-Path $evidence 'MutationResults.json') -Encoding UTF8
$readme=@"
REA6.2-0C-A primary SHEX corpus and instruction-boundary inventory.
Engine exact gate head: $EngineHead
Accepted Phase-A artifact ID: $($matrix.accepted_phase_a_artifact.id)
Phase-A manifest entries independently rechecked: $phaseARows
Frozen fixtures: $($fixtureResults.Count)
Instruction boundaries: $totalInstructions
Malformed boundary mutations rejected: $($mutationResults.Count)/$($mutationResults.Count)
Operand decoding is not included.
"@
[IO.File]::WriteAllText((Join-Path $evidence 'README.txt'),$readme,[Text.Encoding]::UTF8)
Copy-Item -LiteralPath $PSCommandPath -Destination (Join-Path $evidence 'Invoke-Rea62CA.ps1') -Force
Copy-Item -LiteralPath $matrixPath -Destination (Join-Path $evidence 'REA6.2-0C-A-Token-Corpus.json') -Force
$manifestPath=Join-Path $evidence 'evidence-manifest.tsv'
$manifestRows=[Collections.Generic.List[string]]::new()
$evidenceFull=$evidence.TrimEnd([IO.Path]::DirectorySeparatorChar)
Get-ChildItem -LiteralPath $evidence -File -Recurse | Sort-Object FullName | ForEach-Object {
    $relative=$_.FullName.Substring($evidenceFull.Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\','/')
    $manifestRows.Add((Get-Sha256File $_.FullName)+[string][char]9+$_.Length+[string][char]9+$relative)
}
[IO.File]::WriteAllLines($manifestPath,$manifestRows,[Text.Encoding]::UTF8)
Write-Host "REA6.2-0C-A primary PASS; fixtures=$($fixtureResults.Count); instructions=$totalInstructions; mutations=$($mutationResults.Count); Phase-A files=$phaseARows"
