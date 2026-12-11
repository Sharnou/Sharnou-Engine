[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$PackageRoot,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{40}$')][string]$EngineHead,
    [Parameter(Mandatory=$true)][string]$ReviewOutput
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'

function Hash-File([string]$Path) {
    $sha=[Security.Cryptography.SHA256]::Create()
    $stream=[IO.File]::OpenRead($Path)
    try { return ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace('-','').ToLowerInvariant() }
    finally { $stream.Dispose(); $sha.Dispose() }
}
function Verify-PrimaryPackage([string]$Root) {
    $manifestPath=Join-Path $Root 'evidence-manifest.tsv'
    if(-not(Test-Path -LiteralPath $manifestPath -PathType Leaf)){ throw 'PRIMARY_MANIFEST_MISSING' }
    $expected=@{}
    foreach($line in [IO.File]::ReadAllLines($manifestPath,[Text.Encoding]::UTF8)){
        if([string]::IsNullOrWhiteSpace($line)){continue}
        $parts=$line.Split([char]9)
        if($parts.Length -ne 3 -or $parts[0] -notmatch '^[0-9a-f]{64}$'){throw 'PRIMARY_MANIFEST_ROW_SHAPE'}
        [long]$bytes=0
        if(-not [long]::TryParse($parts[1],[ref]$bytes) -or $bytes -lt 0){throw 'PRIMARY_MANIFEST_ROW_SIZE'}
        $relative=$parts[2].Replace('\','/')
        if($relative.StartsWith('/') -or $relative -match '(^|/)\.\.(/|$)' -or $expected.ContainsKey($relative)){throw 'PRIMARY_MANIFEST_PATH'}
        $expected[$relative]=[pscustomobject]@{sha=$parts[0];bytes=$bytes}
    }
    $rootFull=[IO.Path]::GetFullPath($Root).TrimEnd([IO.Path]::DirectorySeparatorChar)
    $actual=@(Get-ChildItem -LiteralPath $Root -File -Recurse -Force | Where-Object {
        $_.FullName -ne [IO.Path]::GetFullPath($manifestPath)
    } | ForEach-Object {
        if(($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'PRIMARY_PACKAGE_REPARSE_POINT'}
        $_.FullName.Substring($rootFull.Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\','/')
    } | Sort-Object -CaseSensitive)
    $wanted=@($expected.Keys | Sort-Object -CaseSensitive)
    if(($actual -join '|') -cne ($wanted -join '|')){throw 'PRIMARY_PACKAGE_CLOSURE'}
    foreach($relative in $expected.Keys){
        $path=Join-Path $Root ($relative.Replace('/',[IO.Path]::DirectorySeparatorChar))
        if((Get-Item -LiteralPath $path).Length -ne $expected[$relative].bytes -or (Hash-File $path) -cne $expected[$relative].sha){throw "PRIMARY_PACKAGE_IDENTITY:$relative"}
    }
    return $expected.Count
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
function Verify-ClosedManifest([string]$Root,[string]$Name) {
    $manifest=Join-Path $Root $Name
    if(-not(Test-Path -LiteralPath $manifest -PathType Leaf)){ throw "MANIFEST_MISSING:$Name" }
    $expected=@{}
    foreach($line in [IO.File]::ReadAllLines($manifest,[Text.Encoding]::UTF8)){
        if([string]::IsNullOrWhiteSpace($line)){continue}
        $parts=$line.Split([char]9)
        if($parts.Length -ne 3 -or $parts[0] -notmatch '^[0-9a-f]{64}
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public static class Rea62CAIndependent
{
    static readonly Dictionary<int,string> Names = new Dictionary<int,string> {
        {0,"ADD"},{16,"DP3"},{18,"ELSE"},{21,"ENDIF"},{31,"IF"},
        {49,"LT"},{50,"MAD"},{52,"MAX"},{54,"MOV"},{56,"MUL"},
        {62,"RET"},{68,"RSQ"},{69,"SAMPLE"},{88,"DCL_RESOURCE"},
        {89,"DCL_CONSTANT_BUFFER"},{90,"DCL_SAMPLER"},{95,"DCL_INPUT"},
        {98,"DCL_INPUT_PS"},{101,"DCL_OUTPUT"},{103,"DCL_OUTPUT_SIV"},
        {104,"DCL_TEMPS"},{106,"DCL_GLOBAL_FLAGS"}
    };

    static uint U32(byte[] data, int offset, string name) {
        if (offset < 0 || (ulong)offset + 4UL > (ulong)data.Length)
            throw new InvalidDataException("BOUNDS:" + name);
        return BitConverter.ToUInt32(data, offset);
    }

    static string Hash(byte[] data) {
        using (SHA256 sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "").ToLowerInvariant();
    }

    sealed class Chunk {
        public uint Start;
        public uint End;
        public string Tag;
        public byte[] Payload;
    }

    static byte[] ExtractShex(byte[] container, out uint chunkOffset, out uint payloadOffset) {
        chunkOffset = 0;
        payloadOffset = 0;
        if (container == null || container.Length < 52 || Encoding.ASCII.GetString(container,0,4) != "DXBC")
            throw new InvalidDataException("DXBC_MAGIC");
        if (U32(container,20,"header-version") != 1 || U32(container,24,"total-size") != (uint)container.Length)
            throw new InvalidDataException("DXBC_HEADER_PROFILE");
        uint count = U32(container,28,"chunk-count");
        if (count != 5) throw new InvalidDataException("DXBC_CHUNK_COUNT");
        ulong tableEnd = 32UL + (ulong)count * 4UL;
        List<Chunk> chunks = new List<Chunk>();
        HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);
        for (int i=0; i<(int)count; i++) {
            uint offset = U32(container,32+4*i,"chunk-offset");
            if ((offset & 3U) != 0 || (ulong)offset < tableEnd || (ulong)offset+8UL > (ulong)container.Length)
                throw new InvalidDataException("DXBC_CHUNK_OFFSET");
            string tag = Encoding.ASCII.GetString(container,(int)offset,4);
            if (!seen.Add(tag)) throw new InvalidDataException("DXBC_DUPLICATE_CHUNK");
            uint size = U32(container,(int)offset+4,"chunk-size");
            ulong end = (ulong)offset + 8UL + (ulong)size;
            if (end > (ulong)container.Length) throw new InvalidDataException("DXBC_CHUNK_BOUNDS");
            byte[] payload = new byte[checked((int)size)];
            Buffer.BlockCopy(container,(int)offset+8,payload,0,payload.Length);
            chunks.Add(new Chunk { Start=offset, End=checked((uint)end), Tag=tag, Payload=payload });
            if (tag == "SHEX") {
                chunkOffset=offset;
                payloadOffset=offset+8;
            }
        }
        string[] required = new string[] {"ISGN","OSGN","RDEF","SHEX","STAT"};
        if (!seen.SetEquals(required)) throw new InvalidDataException("DXBC_CHUNK_SET");
        chunks.Sort((a,b)=>a.Start.CompareTo(b.Start));
        if (chunks.Count == 0 || chunks[0].Start != (uint)tableEnd || chunks[chunks.Count-1].End != (uint)container.Length)
            throw new InvalidDataException("DXBC_CHUNK_COVERAGE");
        for (int i=1;i<chunks.Count;i++) if (chunks[i].Start != chunks[i-1].End)
            throw new InvalidDataException("DXBC_CHUNK_GAP_OR_OVERLAP");
        Chunk shex = chunks.First(c=>c.Tag=="SHEX");
        if ((shex.Payload.Length & 3) != 0) throw new InvalidDataException("SHEX_ALIGNMENT");
        return shex.Payload;
    }

    public static string[] Parse(byte[] container, int expectedStage, int expectedInstructions, out uint chunkOffset, out uint payloadOffset) {
        byte[] shex = ExtractShex(container,out chunkOffset,out payloadOffset);
        uint[] words = new uint[shex.Length/4];
        for (int i=0;i<words.Length;i++) words[i]=BitConverter.ToUInt32(shex,i*4);
        return ParseProgram(words,expectedStage,expectedInstructions);
    }
    public static byte[] GetShexBytes(byte[] container) {
        uint chunkOffset, payloadOffset;
        return ExtractShex(container,out chunkOffset,out payloadOffset);
    }

    public static string[] ParseProgram(uint[] words, int expectedStage, int expectedInstructions) {
        if (words == null || words.Length < 3) throw new InvalidDataException("SHEX_TOO_SHORT");
        if (words[1] != (uint)words.Length) throw new InvalidDataException("SHEX_DECLARED_LENGTH");
        uint version = words[0];
        int stage = (int)(version >> 16);
        int major = (int)((version >> 4) & 15U);
        int minor = (int)(version & 15U);
        if (stage != expectedStage || major != 5 || minor != 0)
            throw new InvalidDataException("SHEX_VERSION_OR_STAGE");
        List<string> rows = new List<string>();
        rows.Add(String.Format(CultureInfo.InvariantCulture,"P|{0}|{1}|{2}|{3}|{4}",stage,major,minor,words[1],words.Length));
        int cursor=2, instructionCount=0;
        while (cursor < words.Length) {
            uint raw=words[cursor];
            int opcode=(int)(raw & 0x7ffU);
            uint controls=(raw >> 11) & 0x1fffU;
            bool extended=(raw & 0x80000000U) != 0;
            if (opcode == 53) throw new InvalidDataException("CUSTOM_DATA_NOT_OBSERVED_IN_FROZEN_PROFILE");
            int length=(int)((raw >> 24) & 0x7fU);
            if (length < 1) throw new InvalidDataException("INSTRUCTION_LENGTH_ZERO");
            if (length > words.Length-cursor) throw new InvalidDataException("INSTRUCTION_LENGTH_OVERRUN");
            int end=cursor+length;
            int extensionCursor=cursor+1;
            List<string> extensions=new List<string>();
            if (extended) {
                bool more=true;
                while (more) {
                    if (extensionCursor >= end) throw new InvalidDataException("EXTENDED_OPCODE_TRUNCATED");
                    uint extension=words[extensionCursor++];
                    extensions.Add(String.Format(CultureInfo.InvariantCulture,"0x{0:x8}",extension));
                    more=(extension & 0x80000000U) != 0;
                }
            }
            string name;
            if (!Names.TryGetValue(opcode,out name)) throw new InvalidDataException("OPCODE_NOT_IN_FROZEN_PROFILE:"+opcode);
            rows.Add(String.Format(CultureInfo.InvariantCulture,"I|{0}|{1}|0x{2:x8}|{3}|{4}|{5}|0x{6:x}|{7}",
                cursor,cursor*4,raw,opcode,name,length,controls,String.Join(",",extensions)));
            cursor=end;
            instructionCount++;
        }
        if (cursor != words.Length) throw new InvalidDataException("SHEX_TRAILING_DWORDS");
        if (instructionCount != expectedInstructions) throw new InvalidDataException("INSTRUCTION_COUNT");
        if (instructionCount == 0 || (words[words.Length-1] & 0x7ffU) != 62U)
            throw new InvalidDataException("SHEX_FINAL_RET_MISSING");
        for (int i=0;i<words.Length;i++)
            rows.Add(String.Format(CultureInfo.InvariantCulture,"T|{0}|0x{1:x8}",i,words[i]));
        return rows.ToArray();
    }

    static void MustReject(string name, string expected, Func<uint[],string[]> action, uint[] mutated, List<string> outcomes) {
        try { action(mutated); }
        catch (Exception ex) {
            if (!ex.Message.StartsWith(expected,StringComparison.Ordinal))
                throw new InvalidDataException("MUTATION_WRONG_REASON:"+name+":"+ex.Message);
            outcomes.Add(name+"|"+expected+"|"+ex.Message);
            return;
        }
        throw new InvalidDataException("MUTATION_ACCEPTED:"+name);
    }

    public static string[] ReplayMutations(byte[] shexBytes, int stage, int instructions, string fixtureId) {
        uint[] original=new uint[shexBytes.Length/4];
        for(int i=0;i<original.Length;i++) original[i]=BitConverter.ToUInt32(shexBytes,i*4);
        List<string> results=new List<string>();
        uint[] m=(uint[])original.Clone();m[1]=(uint)(m.Length-1);
        MustReject(fixtureId+"-declared-length","SHEX_DECLARED_LENGTH",w=>ParseProgram(w,stage,instructions),m,results);
        m=(uint[])original.Clone();m[0]=0;
        MustReject(fixtureId+"-wrong-stage-version","SHEX_VERSION_OR_STAGE",w=>ParseProgram(w,stage,instructions),m,results);
        m=(uint[])original.Clone();m[2]&=0x80ffffffU;
        MustReject(fixtureId+"-zero-instruction-length","INSTRUCTION_LENGTH_ZERO",w=>ParseProgram(w,stage,instructions),m,results);
        m=(uint[])original.Clone();m[2]=(m[2]&0x80ffffffU)|0x7f000000U;
        MustReject(fixtureId+"-instruction-overrun","INSTRUCTION_LENGTH_OVERRUN",w=>ParseProgram(w,stage,instructions),m,results);
        if(fixtureId=="baseline-ps-001"){
            int sample=-1;
            for(int i=2;i<original.Length;){
                uint raw=original[i];int op=(int)(raw&0x7ffU);int len=(int)((raw>>24)&0x7fU);
                if(op==69 && (raw&0x80000000U)!=0){sample=i;break;}
                i+=len;
            }
            if(sample<0) throw new InvalidDataException("SAMPLE_EXTENDED_OPCODE_NOT_FOUND");
            m=(uint[])original.Clone();m[sample]=(m[sample]&0x80ffffffU)|0x01000000U;
            MustReject(fixtureId+"-extended-chain-truncated","EXTENDED_OPCODE_TRUNCATED",w=>ParseProgram(w,stage,instructions),m,results);
        }
        return results.ToArray();
    }
}
'@
Add-Type -TypeDefinition $referenceSource -Language CSharp

$root=[IO.Path]::GetFullPath($PackageRoot)
$manifestRows=Verify-PrimaryPackage $root
$reportPath=Join-Path $root 'PrimaryReport.json'
$primary=Get-Content -LiteralPath $reportPath -Raw -Encoding UTF8 | ConvertFrom-Json
$matrix=Get-Content -LiteralPath (Join-Path $PSScriptRoot 'REA6.2-0C-A-Token-Corpus.json') -Raw -Encoding UTF8 | ConvertFrom-Json
if($primary.schema -ne 'sharnou-rea6-2-0c-a-primary-report/1' -or
   $primary.status -ne 'PASS_REA6_2_0C_A_PRIMARY' -or
   $primary.engine_gate_head -ne $EngineHead -or
   $primary.fixture_count -ne 3 -or
   $primary.total_instruction_count -ne 44 -or
   $primary.mutation_cases -ne 13 -or
   $primary.mutation_failed -ne 0 -or
   $primary.phase_a_outer_zip_entries -ne 41 -or
   $primary.phase_a_manifest_entries -ne 40 -or
   $primary.rea4_inner_zip_entries -ne 34 -or
   $primary.rea4_inner_manifest_entries -ne 33){ throw 'PRIMARY_REPORT_IDENTITY_OR_COUNTERS' }

# Independently re-open the original immutable Phase-A artifact included in the primary package.
$phaseAOuter=Join-Path $root 'Provenance/phaseA-outer-artifact-16428164852.zip'
if(-not(Test-Path -LiteralPath $phaseAOuter -PathType Leaf) -or
   (Get-Item -LiteralPath $phaseAOuter).Length -ne $matrix.accepted_phase_a_artifact.bytes -or
   (Hash-File $phaseAOuter) -cne $matrix.accepted_phase_a_artifact.sha256){ throw 'PHASE_A_OUTER_ARTIFACT_IDENTITY' }
if((Verify-ZipArchive $phaseAOuter) -ne 41){ throw 'PHASE_A_OUTER_ZIP_CRC_OR_ENTRY_COUNT' }
$phaseARoot=Join-Path ([IO.Path]::GetTempPath()) ('rea62c-a-review-phasea-'+[guid]::NewGuid().ToString('N'))
$phaseAInnerRoot=Join-Path ([IO.Path]::GetTempPath()) ('rea62c-a-review-rea4-'+[guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $phaseARoot -Force | Out-Null
try {
    Expand-Archive -LiteralPath $phaseAOuter -DestinationPath $phaseARoot -Force
    if((Verify-ClosedManifest $phaseARoot 'evidence-manifest.tsv') -ne 40){ throw 'PHASE_A_MANIFEST_CLOSURE' }
    $phaseAReport=Get-Content -LiteralPath (Join-Path $phaseARoot 'PrimaryReport.json') -Raw -Encoding UTF8 | ConvertFrom-Json
    if($phaseAReport.status -ne 'PASS_REA6_2_0A_PRIMARY' -or
       $phaseAReport.engine_gate_head -ne $matrix.accepted_phase_a_artifact.accepted_gate_head -or
       $phaseAReport.input_archive.artifact_id -ne 16123193446 -or
       $phaseAReport.input_archive.sha256 -ne '52fdefeb533268d85efde000eca3d64e8deeecd76466b41c0984e1a03be875f5'){ throw 'PHASE_A_REPORT_SOURCE_BINDING' }
    $rea4=Join-Path $phaseARoot 'input/REA4-runtime-evidence.zip'
    if((Get-Item -LiteralPath $rea4).Length -ne 44111 -or (Hash-File $rea4) -cne '52fdefeb533268d85efde000eca3d64e8deeecd76466b41c0984e1a03be875f5'){ throw 'REA4_ARCHIVE_IDENTITY' }
    if((Verify-ZipArchive $rea4) -ne 34){ throw 'REA4_ZIP_CRC_OR_ENTRY_COUNT' }
    New-Item -ItemType Directory -Path $phaseAInnerRoot -Force | Out-Null
    Expand-Archive -LiteralPath $rea4 -DestinationPath $phaseAInnerRoot -Force
    $innerManifestRoot=Join-Path $phaseAInnerRoot 'Build/Evidence/DG-0.2C.1/REA.4'
    if((Verify-ClosedManifest $innerManifestRoot 'evidence-manifest.tsv') -ne 33){ throw 'REA4_MANIFEST_CLOSURE' }
} finally {
    if(Test-Path -LiteralPath $phaseARoot){Remove-Item -LiteralPath $phaseARoot -Recurse -Force}
    if(Test-Path -LiteralPath $phaseAInnerRoot){Remove-Item -LiteralPath $phaseAInnerRoot -Recurse -Force}
}
$fixtures=[Collections.Generic.List[object]]::new()
$checks=[Collections.Generic.List[object]]::new()
$totalMutations=0
foreach($fixture in $primary.fixtures){
    $file=Join-Path $root ('Fixtures/'+$fixture.fixture_id+'.code.bin')
    if(-not(Test-Path -LiteralPath $file -PathType Leaf)){ throw "PRIMARY_FIXTURE_FILE_MISSING:$($fixture.fixture_id)" }
    $bytes=[IO.File]::ReadAllBytes($file)
    if($bytes.Length -ne $fixture.dxbc_bytes -or (Hash-File $file) -cne $fixture.dxbc_sha256){ throw "PRIMARY_FIXTURE_IDENTITY:$($fixture.fixture_id)" }
    $shexBytes=[Rea62CAIndependent]::GetShexBytes($bytes)
    if($shexBytes.Length -ne $fixture.shex_bytes -or (Hash-Bytes $shexBytes) -cne $fixture.shex_sha256){ throw "INDEPENDENT_SHEX_HASH:$($fixture.fixture_id)" }
    $stage=[int]$fixture.program_type
    [uint32]$chunkOffset=0
    [uint32]$payloadOffset=0
    $rows=[Rea62CAIndependent]::Parse($bytes,$stage,[int]$fixture.instruction_count,[ref]$chunkOffset,[ref]$payloadOffset)
    if($chunkOffset -ne $fixture.shex_chunk_offset -or $payloadOffset -ne $fixture.shex_payload_offset){ throw "INDEPENDENT_SHEX_CHUNK_COORDINATE:$($fixture.fixture_id)" }
    $expectedRows=@($fixture.canonical_rows)
    if(($rows -join [Environment]::NewLine) -cne ($expectedRows -join [Environment]::NewLine)){ throw "INDEPENDENT_CANONICAL_DISCREPANCY:$($fixture.fixture_id)" }
    $shexBytes=[Rea62CAIndependent]::GetShexBytes($bytes)
    if((Hash-File $file) -cne $fixture.dxbc_sha256){ throw "INDEPENDENT_FIXTURE_HASH:$($fixture.fixture_id)" }
    $mutations=[Rea62CAIndependent]::ReplayMutations(
        $shexBytes,
        $stage,[int]$fixture.instruction_count,$fixture.fixture_id
    )
    if($fixture.fixture_id -eq 'baseline-ps-001'){
        # The independent parser also verifies the exact raw extension-chain bytes in the primary token ledger.
        $extended=@($fixture.instructions | Where-Object {$_.extended_opcode_present})
        if($extended.Count -ne 1 -or ($extended[0].extended_opcode_tokens -join '|') -cne '0x800000c2|0x00155543'){ throw 'INDEPENDENT_EXTENDED_CHAIN_DISCREPANCY' }
    }
    $instructionRows=@($rows | Where-Object {$_ -like 'I|*'})
    $tokenRows=@($rows | Where-Object {$_ -like 'T|*'})
    if($instructionRows.Count -ne $fixture.instruction_count -or $tokenRows.Count -ne $fixture.actual_dwords){ throw "INDEPENDENT_ROW_COUNTS:$($fixture.fixture_id)" }
    $fixtures.Add([pscustomobject]@{
        fixture_id=$fixture.fixture_id
        instruction_count=$instructionRows.Count
        token_count=$tokenRows.Count
        canonical_rows=$rows
        mutation_results=$mutations
    })
    $totalMutations += $mutations.Count
    $checks.Add([pscustomobject]@{name="$($fixture.fixture_id)-independent-bytecode-parse";passed=$true;detail="$($instructionRows.Count) instruction spans and $($tokenRows.Count) DWORD entries matched"})
}
if($fixtures.Count -ne 3 -or $totalMutations -ne 13){ throw "INDEPENDENT_COUNTS:$($fixtures.Count):$totalMutations" }
$review=[ordered]@{
    schema='sharnou-rea6-2-0c-a-independent-report/1'
    review_disposition='PASS_INDEPENDENT_REA6_2_0C_A_BOUNDARY_REVIEW'
    engine_gate_head=$EngineHead
    primary_report_sha256=(Hash-File $reportPath)
    primary_manifest_entries=$manifestRows
    fixture_count=$fixtures.Count
    instruction_count=(@($fixtures | Measure-Object -Property instruction_count -Sum).Sum)
    mutation_cases=$totalMutations
    discrepancy_count=0
    failed=0
    checks=$checks.ToArray()
    fixtures=$fixtures.ToArray()
    independent_implementation='Separate C# DXBC/SHEX reader and instruction-boundary decoder; it does not invoke or import the primary PowerShell parser.'
}
$outDir=[IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($ReviewOutput))
[IO.Directory]::CreateDirectory($outDir)|Out-Null
$review|ConvertTo-Json -Depth 80|Set-Content -LiteralPath $ReviewOutput -Encoding UTF8
$manifestPath=Join-Path $outDir 'evidence-manifest.tsv'
$manifestRowsOut=[Collections.Generic.List[string]]::new()
$manifestFull=[IO.Path]::GetFullPath($manifestPath)
$reviewFull=[IO.Path]::GetFullPath($ReviewOutput)
Get-ChildItem -LiteralPath $outDir -File -Recurse | Where-Object {$_.FullName -ne $manifestFull} | ForEach-Object {
    $relative=$_.FullName.Substring($outDir.TrimEnd([IO.Path]::DirectorySeparatorChar).Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\','/')
    $manifestRowsOut.Add((Hash-File $_.FullName)+[string][char]9+$_.Length+[string][char]9+$relative)
}
if($manifestRowsOut.Count -ne 1 -or $manifestRowsOut[0].Split([char]9)[2] -cne 'IndependentReport.json'){ throw 'INDEPENDENT_MANIFEST_CARDINALITY' }
$parts=$manifestRowsOut[0].Split([char]9)
if($parts.Length -ne 3 -or [long]$parts[1] -ne (Get-Item -LiteralPath $reviewFull).Length -or $parts[0] -cne (Hash-File $reviewFull)){ throw 'INDEPENDENT_MANIFEST_IDENTITY' }
[IO.File]::WriteAllLines($manifestPath,$manifestRowsOut,[Text.Encoding]::UTF8)
$readback=@([IO.File]::ReadAllLines($manifestPath,[Text.Encoding]::UTF8) | Where-Object {-not [string]::IsNullOrWhiteSpace($_)})
if($readback.Count -ne 1 -or $readback[0] -cne $manifestRowsOut[0]){ throw 'INDEPENDENT_MANIFEST_READBACK' }
$payload=@(Get-ChildItem -LiteralPath $outDir -File -Recurse | Where-Object {$_.FullName -ne $manifestFull})
if($payload.Count -ne 1 -or [IO.Path]::GetFullPath($payload[0].FullName) -cne $reviewFull){ throw 'INDEPENDENT_PACKAGE_EXTRA_OR_MISSING_FILE' }
Write-Host "REA6.2-0C-A independent review PASS; fixtures=$($fixtures.Count); instructions=$($review.instruction_count); mutations=$totalMutations; manifestRows=$($readback.Count)"
){throw "MANIFEST_ROW_SHAPE:$Name"}
        [long]$bytes=0
        if(-not [long]::TryParse($parts[1],[ref]$bytes) -or $bytes -lt 0){throw "MANIFEST_ROW_SIZE:$Name"}
        $relative=$parts[2].Replace('\','/')
        if($relative.StartsWith('/') -or $relative -match '(^|/)\.\.(/|$)' -or $expected.ContainsKey($relative)){throw "MANIFEST_PATH:$relative"}
        $expected[$relative]=[pscustomobject]@{sha=$parts[0];bytes=$bytes}
    }
    $rootFull=[IO.Path]::GetFullPath($Root).TrimEnd([IO.Path]::DirectorySeparatorChar)
    $actual=@(Get-ChildItem -LiteralPath $Root -File -Recurse -Force | Where-Object {
        $_.FullName -ne [IO.Path]::GetFullPath($manifest)
    } | ForEach-Object {
        $_.FullName.Substring($rootFull.Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\','/')
    } | Sort-Object -CaseSensitive)
    if(($actual -join '|') -cne (@($expected.Keys|Sort-Object -CaseSensitive) -join '|')){throw "MANIFEST_CLOSURE:$Name"}
    foreach($relative in $expected.Keys){
        $path=Join-Path $Root ($relative.Replace('/',[IO.Path]::DirectorySeparatorChar))
        if((Get-Item -LiteralPath $path).Length -ne $expected[$relative].bytes -or (Hash-File $path) -cne $expected[$relative].sha){throw "MANIFEST_IDENTITY:$relative"}
    }
    return $expected.Count
}
function Hash-Bytes([byte[]]$Bytes){
    $sha=[Security.Cryptography.SHA256]::Create()
    try{return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant()}
    finally{$sha.Dispose()}
}

$referenceSource=@'
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;

public static class Rea62CAIndependent
{
    static readonly Dictionary<int,string> Names = new Dictionary<int,string> {
        {0,"ADD"},{16,"DP3"},{18,"ELSE"},{21,"ENDIF"},{31,"IF"},
        {49,"LT"},{50,"MAD"},{52,"MAX"},{54,"MOV"},{56,"MUL"},
        {62,"RET"},{68,"RSQ"},{69,"SAMPLE"},{88,"DCL_RESOURCE"},
        {89,"DCL_CONSTANT_BUFFER"},{90,"DCL_SAMPLER"},{95,"DCL_INPUT"},
        {98,"DCL_INPUT_PS"},{101,"DCL_OUTPUT"},{103,"DCL_OUTPUT_SIV"},
        {104,"DCL_TEMPS"},{106,"DCL_GLOBAL_FLAGS"}
    };

    static uint U32(byte[] data, int offset, string name) {
        if (offset < 0 || (ulong)offset + 4UL > (ulong)data.Length)
            throw new InvalidDataException("BOUNDS:" + name);
        return BitConverter.ToUInt32(data, offset);
    }

    static string Hash(byte[] data) {
        using (SHA256 sha = SHA256.Create())
            return BitConverter.ToString(sha.ComputeHash(data)).Replace("-", "").ToLowerInvariant();
    }

    sealed class Chunk {
        public uint Start;
        public uint End;
        public string Tag;
        public byte[] Payload;
    }

    static byte[] ExtractShex(byte[] container, out uint chunkOffset, out uint payloadOffset) {
        chunkOffset = 0;
        payloadOffset = 0;
        if (container == null || container.Length < 52 || Encoding.ASCII.GetString(container,0,4) != "DXBC")
            throw new InvalidDataException("DXBC_MAGIC");
        if (U32(container,20,"header-version") != 1 || U32(container,24,"total-size") != (uint)container.Length)
            throw new InvalidDataException("DXBC_HEADER_PROFILE");
        uint count = U32(container,28,"chunk-count");
        if (count != 5) throw new InvalidDataException("DXBC_CHUNK_COUNT");
        ulong tableEnd = 32UL + (ulong)count * 4UL;
        List<Chunk> chunks = new List<Chunk>();
        HashSet<string> seen = new HashSet<string>(StringComparer.Ordinal);
        for (int i=0; i<(int)count; i++) {
            uint offset = U32(container,32+4*i,"chunk-offset");
            if ((offset & 3U) != 0 || (ulong)offset < tableEnd || (ulong)offset+8UL > (ulong)container.Length)
                throw new InvalidDataException("DXBC_CHUNK_OFFSET");
            string tag = Encoding.ASCII.GetString(container,(int)offset,4);
            if (!seen.Add(tag)) throw new InvalidDataException("DXBC_DUPLICATE_CHUNK");
            uint size = U32(container,(int)offset+4,"chunk-size");
            ulong end = (ulong)offset + 8UL + (ulong)size;
            if (end > (ulong)container.Length) throw new InvalidDataException("DXBC_CHUNK_BOUNDS");
            byte[] payload = new byte[checked((int)size)];
            Buffer.BlockCopy(container,(int)offset+8,payload,0,payload.Length);
            chunks.Add(new Chunk { Start=offset, End=checked((uint)end), Tag=tag, Payload=payload });
            if (tag == "SHEX") {
                chunkOffset=offset;
                payloadOffset=offset+8;
            }
        }
        string[] required = new string[] {"ISGN","OSGN","RDEF","SHEX","STAT"};
        if (!seen.SetEquals(required)) throw new InvalidDataException("DXBC_CHUNK_SET");
        chunks.Sort((a,b)=>a.Start.CompareTo(b.Start));
        if (chunks.Count == 0 || chunks[0].Start != (uint)tableEnd || chunks[chunks.Count-1].End != (uint)container.Length)
            throw new InvalidDataException("DXBC_CHUNK_COVERAGE");
        for (int i=1;i<chunks.Count;i++) if (chunks[i].Start != chunks[i-1].End)
            throw new InvalidDataException("DXBC_CHUNK_GAP_OR_OVERLAP");
        Chunk shex = chunks.First(c=>c.Tag=="SHEX");
        if ((shex.Payload.Length & 3) != 0) throw new InvalidDataException("SHEX_ALIGNMENT");
        return shex.Payload;
    }

    public static string[] Parse(byte[] container, int expectedStage, int expectedInstructions, out uint chunkOffset, out uint payloadOffset) {
        byte[] shex = ExtractShex(container,out chunkOffset,out payloadOffset);
        uint[] words = new uint[shex.Length/4];
        for (int i=0;i<words.Length;i++) words[i]=BitConverter.ToUInt32(shex,i*4);
        return ParseProgram(words,expectedStage,expectedInstructions);
    }
    public static byte[] GetShexBytes(byte[] container) {
        uint chunkOffset, payloadOffset;
        return ExtractShex(container,out chunkOffset,out payloadOffset);
    }

    public static string[] ParseProgram(uint[] words, int expectedStage, int expectedInstructions) {
        if (words == null || words.Length < 3) throw new InvalidDataException("SHEX_TOO_SHORT");
        if (words[1] != (uint)words.Length) throw new InvalidDataException("SHEX_DECLARED_LENGTH");
        uint version = words[0];
        int stage = (int)(version >> 16);
        int major = (int)((version >> 4) & 15U);
        int minor = (int)(version & 15U);
        if (stage != expectedStage || major != 5 || minor != 0)
            throw new InvalidDataException("SHEX_VERSION_OR_STAGE");
        List<string> rows = new List<string>();
        rows.Add(String.Format(CultureInfo.InvariantCulture,"P|{0}|{1}|{2}|{3}|{4}",stage,major,minor,words[1],words.Length));
        int cursor=2, instructionCount=0;
        while (cursor < words.Length) {
            uint raw=words[cursor];
            int opcode=(int)(raw & 0x7ffU);
            uint controls=(raw >> 11) & 0x1fffU;
            bool extended=(raw & 0x80000000U) != 0;
            if (opcode == 53) throw new InvalidDataException("CUSTOM_DATA_NOT_OBSERVED_IN_FROZEN_PROFILE");
            int length=(int)((raw >> 24) & 0x7fU);
            if (length < 1) throw new InvalidDataException("INSTRUCTION_LENGTH_ZERO");
            if (length > words.Length-cursor) throw new InvalidDataException("INSTRUCTION_LENGTH_OVERRUN");
            int end=cursor+length;
            int extensionCursor=cursor+1;
            List<string> extensions=new List<string>();
            if (extended) {
                bool more=true;
                while (more) {
                    if (extensionCursor >= end) throw new InvalidDataException("EXTENDED_OPCODE_TRUNCATED");
                    uint extension=words[extensionCursor++];
                    extensions.Add(String.Format(CultureInfo.InvariantCulture,"0x{0:x8}",extension));
                    more=(extension & 0x80000000U) != 0;
                }
            }
            string name;
            if (!Names.TryGetValue(opcode,out name)) throw new InvalidDataException("OPCODE_NOT_IN_FROZEN_PROFILE:"+opcode);
            rows.Add(String.Format(CultureInfo.InvariantCulture,"I|{0}|{1}|0x{2:x8}|{3}|{4}|{5}|0x{6:x}|{7}",
                cursor,cursor*4,raw,opcode,name,length,controls,String.Join(",",extensions)));
            cursor=end;
            instructionCount++;
        }
        if (cursor != words.Length) throw new InvalidDataException("SHEX_TRAILING_DWORDS");
        if (instructionCount != expectedInstructions) throw new InvalidDataException("INSTRUCTION_COUNT");
        if (instructionCount == 0 || (words[words.Length-1] & 0x7ffU) != 62U)
            throw new InvalidDataException("SHEX_FINAL_RET_MISSING");
        for (int i=0;i<words.Length;i++)
            rows.Add(String.Format(CultureInfo.InvariantCulture,"T|{0}|0x{1:x8}",i,words[i]));
        return rows.ToArray();
    }

    static void MustReject(string name, string expected, Func<uint[],string[]> action, uint[] mutated, List<string> outcomes) {
        try { action(mutated); }
        catch (Exception ex) {
            if (!ex.Message.StartsWith(expected,StringComparison.Ordinal))
                throw new InvalidDataException("MUTATION_WRONG_REASON:"+name+":"+ex.Message);
            outcomes.Add(name+"|"+expected+"|"+ex.Message);
            return;
        }
        throw new InvalidDataException("MUTATION_ACCEPTED:"+name);
    }

    public static string[] ReplayMutations(byte[] shexBytes, int stage, int instructions, string fixtureId) {
        uint[] original=new uint[shexBytes.Length/4];
        for(int i=0;i<original.Length;i++) original[i]=BitConverter.ToUInt32(shexBytes,i*4);
        List<string> results=new List<string>();
        uint[] m=(uint[])original.Clone();m[1]=(uint)(m.Length-1);
        MustReject(fixtureId+"-declared-length","SHEX_DECLARED_LENGTH",w=>ParseProgram(w,stage,instructions),m,results);
        m=(uint[])original.Clone();m[0]=0;
        MustReject(fixtureId+"-wrong-stage-version","SHEX_VERSION_OR_STAGE",w=>ParseProgram(w,stage,instructions),m,results);
        m=(uint[])original.Clone();m[2]&=0x80ffffffU;
        MustReject(fixtureId+"-zero-instruction-length","INSTRUCTION_LENGTH_ZERO",w=>ParseProgram(w,stage,instructions),m,results);
        m=(uint[])original.Clone();m[2]=(m[2]&0x80ffffffU)|0x7f000000U;
        MustReject(fixtureId+"-instruction-overrun","INSTRUCTION_LENGTH_OVERRUN",w=>ParseProgram(w,stage,instructions),m,results);
        if(fixtureId=="baseline-ps-001"){
            int sample=-1;
            for(int i=2;i<original.Length;){
                uint raw=original[i];int op=(int)(raw&0x7ffU);int len=(int)((raw>>24)&0x7fU);
                if(op==69 && (raw&0x80000000U)!=0){sample=i;break;}
                i+=len;
            }
            if(sample<0) throw new InvalidDataException("SAMPLE_EXTENDED_OPCODE_NOT_FOUND");
            m=(uint[])original.Clone();m[sample]=(m[sample]&0x80ffffffU)|0x01000000U;
            MustReject(fixtureId+"-extended-chain-truncated","EXTENDED_OPCODE_TRUNCATED",w=>ParseProgram(w,stage,instructions),m,results);
        }
        return results.ToArray();
    }
}
'@
Add-Type -TypeDefinition $referenceSource -Language CSharp

$root=[IO.Path]::GetFullPath($PackageRoot)
$manifestRows=Verify-PrimaryPackage $root
$reportPath=Join-Path $root 'PrimaryReport.json'
$primary=Get-Content -LiteralPath $reportPath -Raw -Encoding UTF8 | ConvertFrom-Json
if($primary.schema -ne 'sharnou-rea6-2-0c-a-primary-report/1' -or
   $primary.status -ne 'PASS_REA6_2_0C_A_PRIMARY' -or
   $primary.engine_gate_head -ne $EngineHead -or
   $primary.fixture_count -ne 3 -or
   $primary.total_instruction_count -ne 44 -or
   $primary.mutation_cases -ne 13 -or
   $primary.mutation_failed -ne 0){ throw 'PRIMARY_REPORT_IDENTITY_OR_COUNTERS' }
$fixtures=[Collections.Generic.List[object]]::new()
$checks=[Collections.Generic.List[object]]::new()
$totalMutations=0
foreach($fixture in $primary.fixtures){
    $file=Join-Path $root ('Fixtures/'+$fixture.fixture_id+'.code.bin')
    if(-not(Test-Path -LiteralPath $file -PathType Leaf)){ throw "PRIMARY_FIXTURE_FILE_MISSING:$($fixture.fixture_id)" }
    $bytes=[IO.File]::ReadAllBytes($file)
    if($bytes.Length -ne $fixture.dxbc_bytes -or (Hash-File $file) -cne $fixture.dxbc_sha256){ throw "PRIMARY_FIXTURE_IDENTITY:$($fixture.fixture_id)" }
    $stage=[int]$fixture.program_type
    [uint32]$chunkOffset=0
    [uint32]$payloadOffset=0
    $rows=[Rea62CAIndependent]::Parse($bytes,$stage,[int]$fixture.instruction_count,[ref]$chunkOffset,[ref]$payloadOffset)
    if($chunkOffset -ne $fixture.shex_chunk_offset -or $payloadOffset -ne $fixture.shex_payload_offset){ throw "INDEPENDENT_SHEX_CHUNK_COORDINATE:$($fixture.fixture_id)" }
    $expectedRows=@($fixture.canonical_rows)
    if(($rows -join [Environment]::NewLine) -cne ($expectedRows -join [Environment]::NewLine)){ throw "INDEPENDENT_CANONICAL_DISCREPANCY:$($fixture.fixture_id)" }
    $shexBytes=[Rea62CAIndependent]::GetShexBytes($bytes)
    if((Hash-File $file) -cne $fixture.dxbc_sha256){ throw "INDEPENDENT_FIXTURE_HASH:$($fixture.fixture_id)" }
    $mutations=[Rea62CAIndependent]::ReplayMutations(
        $shexBytes,
        $stage,[int]$fixture.instruction_count,$fixture.fixture_id
    )
    if($fixture.fixture_id -eq 'baseline-ps-001'){
        # The independent parser also verifies the exact raw extension-chain bytes in the primary token ledger.
        $extended=@($fixture.instructions | Where-Object {$_.extended_opcode_present})
        if($extended.Count -ne 1 -or ($extended[0].extended_opcode_tokens -join '|') -cne '0x800000c2|0x00155543'){ throw 'INDEPENDENT_EXTENDED_CHAIN_DISCREPANCY' }
    }
    $instructionRows=@($rows | Where-Object {$_ -like 'I|*'})
    $tokenRows=@($rows | Where-Object {$_ -like 'T|*'})
    if($instructionRows.Count -ne $fixture.instruction_count -or $tokenRows.Count -ne $fixture.actual_dwords){ throw "INDEPENDENT_ROW_COUNTS:$($fixture.fixture_id)" }
    $fixtures.Add([pscustomobject]@{
        fixture_id=$fixture.fixture_id
        instruction_count=$instructionRows.Count
        token_count=$tokenRows.Count
        canonical_rows=$rows
        mutation_results=$mutations
    })
    $totalMutations += $mutations.Count
    $checks.Add([pscustomobject]@{name="$($fixture.fixture_id)-independent-bytecode-parse";passed=$true;detail="$($instructionRows.Count) instruction spans and $($tokenRows.Count) DWORD entries matched"})
}
if($fixtures.Count -ne 3 -or $totalMutations -ne 13){ throw "INDEPENDENT_COUNTS:$($fixtures.Count):$totalMutations" }
$review=[ordered]@{
    schema='sharnou-rea6-2-0c-a-independent-report/1'
    review_disposition='PASS_INDEPENDENT_REA6_2_0C_A_BOUNDARY_REVIEW'
    engine_gate_head=$EngineHead
    primary_report_sha256=(Hash-File $reportPath)
    primary_manifest_entries=$manifestRows
    fixture_count=$fixtures.Count
    instruction_count=(@($fixtures | Measure-Object -Property instruction_count -Sum).Sum)
    mutation_cases=$totalMutations
    discrepancy_count=0
    failed=0
    checks=$checks.ToArray()
    fixtures=$fixtures.ToArray()
    independent_implementation='Separate C# DXBC/SHEX reader and instruction-boundary decoder; it does not invoke or import the primary PowerShell parser.'
}
$outDir=[IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($ReviewOutput))
[IO.Directory]::CreateDirectory($outDir)|Out-Null
$review|ConvertTo-Json -Depth 80|Set-Content -LiteralPath $ReviewOutput -Encoding UTF8
$manifestPath=Join-Path $outDir 'evidence-manifest.tsv'
$manifestRowsOut=[Collections.Generic.List[string]]::new()
$manifestFull=[IO.Path]::GetFullPath($manifestPath)
$reviewFull=[IO.Path]::GetFullPath($ReviewOutput)
Get-ChildItem -LiteralPath $outDir -File -Recurse | Where-Object {$_.FullName -ne $manifestFull} | ForEach-Object {
    $relative=$_.FullName.Substring($outDir.TrimEnd([IO.Path]::DirectorySeparatorChar).Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\','/')
    $manifestRowsOut.Add((Hash-File $_.FullName)+[string][char]9+$_.Length+[string][char]9+$relative)
}
if($manifestRowsOut.Count -ne 1 -or $manifestRowsOut[0].Split([char]9)[2] -cne 'IndependentReport.json'){ throw 'INDEPENDENT_MANIFEST_CARDINALITY' }
$parts=$manifestRowsOut[0].Split([char]9)
if($parts.Length -ne 3 -or [long]$parts[1] -ne (Get-Item -LiteralPath $reviewFull).Length -or $parts[0] -cne (Hash-File $reviewFull)){ throw 'INDEPENDENT_MANIFEST_IDENTITY' }
[IO.File]::WriteAllLines($manifestPath,$manifestRowsOut,[Text.Encoding]::UTF8)
$readback=@([IO.File]::ReadAllLines($manifestPath,[Text.Encoding]::UTF8) | Where-Object {-not [string]::IsNullOrWhiteSpace($_)})
if($readback.Count -ne 1 -or $readback[0] -cne $manifestRowsOut[0]){ throw 'INDEPENDENT_MANIFEST_READBACK' }
$payload=@(Get-ChildItem -LiteralPath $outDir -File -Recurse | Where-Object {$_.FullName -ne $manifestFull})
if($payload.Count -ne 1 -or [IO.Path]::GetFullPath($payload[0].FullName) -cne $reviewFull){ throw 'INDEPENDENT_PACKAGE_EXTRA_OR_MISSING_FILE' }
Write-Host "REA6.2-0C-A independent review PASS; fixtures=$($fixtures.Count); instructions=$($review.instruction_count); mutations=$totalMutations; manifestRows=$($readback.Count)"
