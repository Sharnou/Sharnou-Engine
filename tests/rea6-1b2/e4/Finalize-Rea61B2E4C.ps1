[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$EngineRoot,
    [Parameter(Mandatory=$true)][string]$PlanningRoot,
    [Parameter(Mandatory=$true)][string]$EvidenceRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

$Repo='Sharnou/Sharnou-Engine'
$EngineBase='8913099892c2e88aeb18813b726f5a2a7f5990b6'
$EngineSha='2d96f2525d7d57cb4ba0a141af34af666472c701'
$CompilerSha='915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
$PlanSha='007222812010201e049ecd21b9dcbdaac3ede1c5'
$E4SpecBlob='7f6d2683bb83f441208d24b35478d58f6ac2674d'
$E4MatrixBlob='c8c93fd57c31d6c201c4e6fcb95580a5dc19c3b7'
$B3SpecBlob='eb16f110f83c299bd8eaa92b0dfd08f618ae330a'
$B3MatrixBlob='551363299b5e5f34b09d7b19ed4857d865a8f646'
$PrimaryRun=48562144600
$PrimaryJob=149207079063
$PrimaryArtifact=16411349477
$PrimaryArtifactName='REA6.1B.2-E4-A-primary-48562144600'
$PrimaryArtifactBytes=119464
$PrimaryArtifactSha='1533def7e10f798c3d075c1746355ea0f99f450240ecf67d6cb2ebd8d138d7d5'
$PrimaryCandidateSha='ec79724f1c8d64e3ffe1e6f3ae38d9087f4ee286b5dff0829cf4a3b7032667d2'
$IndependentRun=48574959899
$IndependentJob=149252838299
$IndependentReviewerSha='3a8414aee983ad6f46698337e92d42757c3457ae'
$IndependentArtifact=16420160721
$IndependentArtifactName='REA6.1B.2-E4-B-independent-48574959899-attempt-1'
$IndependentArtifactBytes=919061
$IndependentArtifactSha='a702e389b8a4bb70f16af6dd85b59987c27eb5f51024853448138b2cb222a8fb'
$IndependentReviewSha='09eb8b8eb1e0c5b46d6e484cfe55ce14cfaae4e51eacec4e4f9514c73ec0a1a6'
$DllSha='00d27b7e3f1719bafff28c3b8c8a1598595aa0aa90f4b53d5216704448598d7f'
$DllBytes=73216
$ExportName='Lexer'
$Compiler='Sharnou/Compiler@'+$CompilerSha
$EvidenceRoot=[IO.Path]::GetFullPath($EvidenceRoot)
$EngineRoot=[IO.Path]::GetFullPath($EngineRoot)
$PlanningRoot=[IO.Path]::GetFullPath($PlanningRoot)
$Root=Join-Path $EvidenceRoot 'E4-C'
$ArtifactsRoot=Join-Path $Root 'artifacts'
$PackageRoot=Join-Path $Root 'package'
$OutZip=Join-Path $Root 'REA6.1B.2-E4-C-Final-Acceptance.zip'
$Utf8=[Text.UTF8Encoding]::new($false)
$Checks=[Collections.Generic.List[object]]::new()
New-Item -ItemType Directory -Path $ArtifactsRoot,$PackageRoot -Force | Out-Null

if (-not ('SharnouE4CByteArray' -as [type])) {
    Add-Type -TypeDefinition @'
using System;
public static class SharnouE4CByteArray {
    public static bool Equal(byte[] a, byte[] b) {
        if (Object.ReferenceEquals(a,b)) return true;
        if (a == null || b == null || a.Length != b.Length) return false;
        for (int i=0;i<a.Length;i++) if (a[i] != b[i]) return false;
        return true;
    }
}
'@
}
function WriteJsonFile([string]$Directory,[string]$Name,[object]$Value) {
    $Target=Join-Path $Directory $Name
    [IO.File]::WriteAllText($Target,($Value|ConvertTo-Json -Depth 48),$Utf8)
}
function WriteBytes([string]$Target,[byte[]]$Bytes) {
    [IO.File]::WriteAllBytes($Target,$Bytes)
}

function Check([string]$Name,[bool]$Passed,[string]$Detail='') {
    $Checks.Add([pscustomobject]@{name=$Name;passed=$Passed;detail=$Detail})
    if(-not $Passed){throw "E4-C check failed: $Name :: $Detail"}
}
function HashBytes([byte[]]$Bytes) {
    $Sha=[Security.Cryptography.SHA256]::Create()
    try{return ([BitConverter]::ToString($Sha.ComputeHash($Bytes))).Replace('-','').ToLowerInvariant()}
    finally{$Sha.Dispose()}
}
function HashFile([string]$Path) { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant() }
function U16([byte[]]$B,[int]$O){if($O-lt 0 -or ($O+2)-gt $B.Length){throw "ZIP/PE U16 bounds $O"};return [BitConverter]::ToUInt16($B,$O)}
function U32([byte[]]$B,[int]$O){if($O-lt 0 -or ($O+4)-gt $B.Length){throw "ZIP/PE U32 bounds $O"};return [BitConverter]::ToUInt32($B,$O)}
function Crc32([byte[]]$Bytes) {
    [uint32]$C=4294967295
    foreach($V in $Bytes){
        $C=$C -bxor [uint32]$V
        for($Bit=0;$Bit-lt 8;$Bit++){
            if(($C-band 1)-ne 0){$C=($C-shr 1)-bxor [uint32]3988292384}
            else{$C=$C-shr 1}
        }
    }
    return [uint32]($C -bxor [uint32]4294967295)
}
function ReadZip([string]$Path) {
    [byte[]]$Raw=[IO.File]::ReadAllBytes($Path)
    $Start=[Math]::Max(0,$Raw.Length-65557);$Eocd=-1
    for($I=$Raw.Length-22;$I-ge $Start;$I--){if((U32 $Raw $I)-eq 0x06054B50){$Eocd=$I;break}}
    if($Eocd-lt 0){throw "ZIP EOCD missing: $Path"}
    if((U16 $Raw ($Eocd+4))-ne 0 -or (U16 $Raw ($Eocd+6))-ne 0){throw 'Multi-disk ZIP is prohibited.'}
    $Count=[int](U16 $Raw ($Eocd+10));$CentralSize=[int](U32 $Raw ($Eocd+12));$CentralOffset=[int](U32 $Raw ($Eocd+16))
    if($Count-eq 65535 -or $CentralSize-eq -1 -or $CentralOffset-eq -1){throw 'ZIP64 not supported by bounded E4-C package verifier.'}
    if($CentralOffset-lt 0 -or ($CentralOffset+$CentralSize)-gt $Eocd){throw 'ZIP central directory bounds invalid.'}
    $Meta=@{};$Cursor=$CentralOffset
    for($I=0;$I-lt $Count;$I++){
        if((U32 $Raw $Cursor)-ne 0x02014B50){throw "ZIP central record $I signature invalid."}
        $Flags=U16 $Raw ($Cursor+8);$Method=U16 $Raw ($Cursor+10)
        $Crc=[uint32](U32 $Raw ($Cursor+16));$Compressed=[uint32](U32 $Raw ($Cursor+20));$Uncompressed=[uint32](U32 $Raw ($Cursor+24))
        $NameLength=[int](U16 $Raw ($Cursor+28));$ExtraLength=[int](U16 $Raw ($Cursor+30));$CommentLength=[int](U16 $Raw ($Cursor+32))
        if(($Compressed-eq [uint32]::MaxValue)-or($Uncompressed-eq [uint32]::MaxValue)){throw 'ZIP64 entry rejected.'}
        $RecordBytes=46+$NameLength+$ExtraLength+$CommentLength
        if($NameLength-le 0 -or ($Cursor+$RecordBytes)-gt ($CentralOffset+$CentralSize)){throw "ZIP central record $I is truncated."}
        if(($Flags-band 1)-ne 0){throw 'Encrypted ZIP members are prohibited.'}
        if($Method-notin @(0,8)){throw "Unsupported ZIP compression method $Method."}
        $Name=[Text.Encoding]::UTF8.GetString($Raw,$Cursor+46,$NameLength).Replace('\','/')
        if($Name.StartsWith('/') -or $Name-match '^[A-Za-z]:' -or @($Name.Split('/')|Where-Object{$_-eq '..'}).Count){throw "Unsafe ZIP path: $Name"}
        if($Meta.ContainsKey($Name)){throw "Duplicate ZIP central path: $Name"}
        $Meta[$Name]=[pscustomobject]@{crc32=$Crc;compressed_bytes=$Compressed;uncompressed_bytes=$Uncompressed;method=$Method;directory=$Name.EndsWith('/')}
        $Cursor+=$RecordBytes
    }
    if(($Cursor-$CentralOffset)-ne $CentralSize){throw 'ZIP central-directory size did not reconcile.'}
    $Zip=[IO.Compression.ZipFile]::OpenRead($Path)
    try{
        if($Zip.Entries.Count-ne $Count){throw 'ZIP central/decompressor entry counts differ.'}
        $Map=@{}
        foreach($Entry in $Zip.Entries){
            $Name=$Entry.FullName.Replace('\','/')
            if(-not $Meta.ContainsKey($Name)){throw "ZIP entry absent from central metadata: $Name"}
            $M=$Meta[$Name]
            $Stream=$Entry.Open();$Memory=[IO.MemoryStream]::new()
            try{$Stream.CopyTo($Memory);[byte[]]$Data=$Memory.ToArray()}finally{$Stream.Dispose();$Memory.Dispose()}
            if($Data.Length-ne $M.uncompressed_bytes -or (Crc32 $Data)-ne $M.crc32){throw "ZIP CRC32/size mismatch: $Name"}
            if($M.directory){
                if($Data.Length-ne 0){throw "Nonempty ZIP directory entry: $Name"}
            }else{
                if($Map.ContainsKey($Name)){throw "Duplicate ZIP file payload: $Name"}
                $Map[$Name]=$Data
            }
        }
        return [pscustomobject]@{entries=$Map;central_entry_count=$Count;file_count=$Map.Count;directory_count=@($Meta.Values|Where-Object{$_.directory}).Count;sha256=(HashBytes $Raw);bytes=$Raw.Length}
    }finally{$Zip.Dispose()}
}
function VerifyClosedManifest([hashtable]$Map,[string]$ManifestName,[int]$RequiredRows) {
    if(-not $Map.ContainsKey($ManifestName)){throw "Closed manifest missing: $ManifestName"}
    $Rows=@([Text.Encoding]::UTF8.GetString([byte[]]$Map[$ManifestName]) -split '\r?\n'|Where-Object{$_})
    if($Rows.Count-ne $RequiredRows){throw "Manifest row count mismatch: expected=$RequiredRows actual=$($Rows.Count)"}
    $Seen=@{}
    foreach($Row in $Rows){
        $P=$Row -split ([string][char]9),3
        if($P.Count-ne 3 -or $P[0]-notmatch '^[0-9a-f]{64}$' -or $P[1]-notmatch '^\d+$'){throw "Malformed manifest row: $Row"}
        $Name=$P[2].Replace('\','/')
        if($Name.StartsWith('/') -or $Name-match '^[A-Za-z]:' -or @($Name.Split('/')|Where-Object{$_-eq '..'}).Count){throw "Unsafe manifest path: $Name"}
        if($Seen.ContainsKey($Name) -or -not $Map.ContainsKey($Name)){throw "Duplicate/missing manifest member: $Name"}
        [byte[]]$Data=$Map[$Name]
        if($Data.Length-ne [int64]$P[1] -or (HashBytes $Data)-ne $P[0]){throw "Manifest digest/size mismatch: $Name"}
        $Seen[$Name]=$true
    }
    $Payload=@($Map.Keys|Where-Object{$_ -cne $ManifestName})
    if($Payload.Count-ne $Seen.Count){throw 'Manifest does not enumerate the exact payload file set.'}
    foreach($Name in $Payload){if(-not $Seen.ContainsKey($Name)){throw "Unmanifested payload file: $Name"}}
    return $Rows.Count
}
function FetchArtifact([long]$Id,[string]$Name,[long]$Bytes,[string]$Sha,[long]$ExpectedRunId,[string]$Target) {
    if(-not $env:GITHUB_TOKEN){throw 'GITHUB_TOKEN required for exact artifact retrieval.'}
    $Headers=@{Authorization="Bearer $env:GITHUB_TOKEN";Accept='application/vnd.github+json';'X-GitHub-Api-Version'='2022-11-28'}
    $Base='https://api.github.com/repos/'+$Repo
    $Meta=Invoke-RestMethod -Uri "$Base/actions/artifacts/$Id" -Headers $Headers
    if($Meta.id-ne $Id -or $Meta.name-cne $Name -or $Meta.expired -or $Meta.size_in_bytes-ne $Bytes -or (($Meta.digest-replace '^sha256:','')-cne $Sha) -or $Meta.workflow_run.id-ne $ExpectedRunId){throw "Artifact metadata identity mismatch: $Id"}
    Invoke-WebRequest -Uri $Meta.archive_download_url -Headers $Headers -OutFile $Target
    if((Get-Item -LiteralPath $Target).Length-ne $Bytes -or (HashFile $Target)-cne $Sha){throw "Downloaded outer artifact digest/size mismatch: $Id"}
    return [pscustomobject]@{id=$Id;name=$Name;bytes=$Bytes;sha256=$Sha;expires_at=$Meta.expires_at;workflow_run_id=$Meta.workflow_run.id;workflow_head_sha=$Meta.workflow_run.head_sha}
}
function GetWorkflowRun([long]$RunId,[string]$ExpectedHead,[long]$ExpectedJobId) {
    $Headers=@{Authorization="Bearer $env:GITHUB_TOKEN";Accept='application/vnd.github+json';'X-GitHub-Api-Version'='2022-11-28'}
    $Base='https://api.github.com/repos/'+$Repo
    $Run=Invoke-RestMethod -Uri "$Base/actions/runs/$RunId" -Headers $Headers
    if($Run.id-ne $RunId -or $Run.status-cne 'completed' -or $Run.conclusion-cne 'success' -or $Run.head_sha-cne $ExpectedHead){throw "Workflow run status/head mismatch: $RunId"}
    $JobDoc=Invoke-RestMethod -Uri "$Base/actions/runs/$RunId/jobs?per_page=100" -Headers $Headers
    $Job=@($JobDoc.jobs|Where-Object{$_.id-eq $ExpectedJobId})
    if($Job.Count-ne 1 -or $Job[0].status-cne 'completed' -or $Job[0].conclusion-cne 'success'){throw "Workflow job missing/not successful: $ExpectedJobId"}
    return [pscustomobject]@{run_id=$RunId;head_sha=$Run.head_sha;branch=$Run.head_branch;status=$Run.status;conclusion=$Run.conclusion;created_at=$Run.created_at;updated_at=$Run.updated_at;job_id=$ExpectedJobId;job_name=$Job[0].name;job_conclusion=$Job[0].conclusion}
}
function ReadJson([hashtable]$Map,[string]$Name) {
    if(-not $Map.ContainsKey($Name)){throw "Required JSON missing: $Name"}
    return ([Text.Encoding]::UTF8.GetString([byte[]]$Map[$Name])|ConvertFrom-Json)
}
function Get-CanonicalPopulation([string]$Lane) {
    switch($Lane){
        'B2_CORPUS' {return 'frozen-corpus-vector'}
        'B2_SHORT_CAPACITY' {return 'positive-one-byte-short'}
        'EXTENSION' {return 'matrix-extension-vector'}
        'TRANSPORT' {return 'transport-precedence-vector'}
        'HIGH_ADDRESS' {return 'high-address-pointer-vector'}
        'MAX_TOKEN_SHORT_CAPACITY' {return 'maximum-token-one-byte-short'}
        default {throw "Unknown E4 lane: $Lane"}
    }
}
function Test-ModeTag([string]$Lane,[string]$PrimaryMode,[string]$IndependentMode) {
    switch($Lane){
        'B2_CORPUS' {return ($PrimaryMode -in @('single','exact') -and $IndependentMode -eq 'exact')}
        'B2_SHORT_CAPACITY' {return ($PrimaryMode -eq 'single' -and $IndependentMode -eq 'one-byte-short')}
        'EXTENSION' {return ($PrimaryMode -in @('single','exact') -and $IndependentMode -eq 'exact')}
        'TRANSPORT' {return ($PrimaryMode -eq 'single' -and $IndependentMode -eq 'single')}
        'HIGH_ADDRESS' {return ($PrimaryMode -eq 'exact' -and $IndependentMode -eq 'exact')}
        'MAX_TOKEN_SHORT_CAPACITY' {return ($PrimaryMode -eq 'single' -and $IndependentMode -eq 'single')}
        default {return $false}
    }
}
function CreateEvidenceZip([string]$SourceRoot,[string]$ZipPath) {
    $Manifest=Join-Path $SourceRoot 'e4c-evidence-manifest.tsv'
    if(Test-Path $Manifest){Remove-Item $Manifest -Force}
    $Prefix=$SourceRoot.TrimEnd('\','/')+[IO.Path]::DirectorySeparatorChar
    $Rows=[Collections.Generic.List[string]]::new()
    foreach($File in (Get-ChildItem -LiteralPath $SourceRoot -File -Recurse|Sort-Object FullName)){
        if($File.FullName-eq $Manifest){continue}
        $Rel=$File.FullName.Substring($Prefix.Length).Replace('\','/')
        if($Rel.StartsWith('/') -or @($Rel.Split('/')|Where-Object{$_-eq '..'}).Count){throw "Unsafe finalizer evidence path: $Rel"}
        $Rows.Add(('{0}{1}{2}{1}{3}' -f (HashFile $File.FullName),[char]9,$File.Length,$Rel))
    }
    [IO.File]::WriteAllLines($Manifest,[string[]]$Rows.ToArray(),$Utf8)
    if(Test-Path $ZipPath){Remove-Item $ZipPath -Force}
    [IO.Compression.ZipFile]::CreateFromDirectory($SourceRoot,$ZipPath,[IO.Compression.CompressionLevel]::Optimal,$false)
    $Read=ReadZip $ZipPath
    $Count=VerifyClosedManifest $Read.entries 'e4c-evidence-manifest.tsv' $Rows.Count
    return [pscustomobject]@{path=$ZipPath;bytes=(Get-Item $ZipPath).Length;sha256=(HashFile $ZipPath);manifest_rows=$Count;crc_entries=$Read.central_entry_count}
}
try {
    $Head=(git.exe -C $EngineRoot rev-parse HEAD).Trim()
    $PlanHead=(git.exe -C $PlanningRoot rev-parse HEAD).Trim()
    Check 'E4-A source checkout is the exact accepted E4-A Engine SHA' ($Head-ceq $EngineSha) $Head
    Check 'Planning snapshot is the exact reviewed planning commit' ($PlanHead-ceq $PlanSha) $PlanHead
    git.exe -C $EngineRoot merge-base --is-ancestor $EngineBase $Head
    $MergeBaseExit=$LASTEXITCODE
    Check 'Accepted E3 base is an ancestor of the source under review' ($MergeBaseExit-eq 0) $EngineBase
    Check 'E4 specification blob identity is pinned in planning checkout' ((git.exe -C $PlanningRoot rev-parse HEAD:docs/Implementation/REA6.1B.2-E4-Integrated-Lexer-Qualification.md).Trim()-ceq $E4SpecBlob) $E4SpecBlob
    Check 'E4 machine matrix blob identity is pinned in planning checkout' ((git.exe -C $PlanningRoot rev-parse HEAD:tests/rea6-1b2/e4/REA6.1B.2-E4-Qualification-Matrix.json).Trim()-ceq $E4MatrixBlob) $E4MatrixBlob
    Check 'B3 future spec and matrix identities are pinned in planning checkout' (((git.exe -C $PlanningRoot rev-parse HEAD:docs/Implementation/REA6.1B.3-Preprocessor-Qualification-Gate.md).Trim()-ceq $B3SpecBlob) -and ((git.exe -C $PlanningRoot rev-parse HEAD:tests/rea6-1b2/b3/REA6.1B.3-Preprocessor-Qualification-Matrix.json).Trim()-ceq $B3MatrixBlob)) "$B3SpecBlob/$B3MatrixBlob"

    $PrimaryRunEvidence=GetWorkflowRun $PrimaryRun $EngineSha $PrimaryJob
    $IndependentRunEvidence=GetWorkflowRun $IndependentRun $IndependentReviewerSha $IndependentJob
    Check 'E4-A primary workflow and exact job completed successfully on Engine source SHA' ($PrimaryRunEvidence.conclusion-eq 'success' -and $PrimaryRunEvidence.head_sha-ceq $EngineSha) "$PrimaryRun/$PrimaryJob"
    Check 'E4-B independent workflow and exact reviewer job completed successfully on separate reviewer-code SHA' ($IndependentRunEvidence.conclusion-eq 'success' -and $IndependentRunEvidence.head_sha-ceq $IndependentReviewerSha) "$IndependentRun/$IndependentJob"

    $PrimaryArtifactPath=Join-Path $ArtifactsRoot 'E4-A-primary.zip'
    $IndependentArtifactPath=Join-Path $ArtifactsRoot 'E4-B-independent.zip'
    $PrimaryArtifactEvidence=FetchArtifact $PrimaryArtifact $PrimaryArtifactName $PrimaryArtifactBytes $PrimaryArtifactSha $PrimaryRun $PrimaryArtifactPath
    $IndependentArtifactEvidence=FetchArtifact $IndependentArtifact $IndependentArtifactName $IndependentArtifactBytes $IndependentArtifactSha $IndependentRun $IndependentArtifactPath
    [byte[]]$RawPrimaryArtifact=[IO.File]::ReadAllBytes($PrimaryArtifactPath)
    [byte[]]$RawIndependentArtifact=[IO.File]::ReadAllBytes($IndependentArtifactPath)
    $PrimaryOuter=ReadZip $PrimaryArtifactPath
    Check 'E4-A Actions artifact outer ZIP contains only its expected candidate package' ($PrimaryOuter.entries.Count-eq 1 -and $PrimaryOuter.entries.ContainsKey('E4A-Primary-Candidate.zip')) ("files="+$PrimaryOuter.entries.Count)
    [byte[]]$PrimaryPackageBytes=[byte[]]$PrimaryOuter.entries['E4A-Primary-Candidate.zip']
    Check 'E4-A nested primary candidate package SHA-256 matches recorded identity' ((HashBytes $PrimaryPackageBytes)-ceq $PrimaryCandidateSha) $PrimaryCandidateSha
    $PrimaryPackagePath=Join-Path $ArtifactsRoot 'E4A-Primary-Candidate.zip'
    [IO.File]::WriteAllBytes($PrimaryPackagePath,$PrimaryPackageBytes)
    $PrimaryPackage=ReadZip $PrimaryPackagePath
    $PrimaryManifestRows=VerifyClosedManifest $PrimaryPackage.entries 'evidence-manifest.tsv' 109
    $IndependentOuter=ReadZip $IndependentArtifactPath
    Check 'E4-B Actions artifact contains the exact independent review package' $IndependentOuter.entries.ContainsKey('E4B-Independent-Review.zip') 'immutable inner review package'
    [byte[]]$IndependentPackageBytes=[byte[]]$IndependentOuter.entries['E4B-Independent-Review.zip']
    Check 'E4-B nested review package SHA-256 matches recorded identity' ((HashBytes $IndependentPackageBytes)-ceq $IndependentReviewSha) $IndependentReviewSha
    $IndependentPackagePath=Join-Path $ArtifactsRoot 'E4B-Independent-Review.zip'
    [IO.File]::WriteAllBytes($IndependentPackagePath,$IndependentPackageBytes)
    $IndependentPackage=ReadZip $IndependentPackagePath
    $IndependentManifestRows=VerifyClosedManifest $IndependentPackage.entries 'e4b-review-manifest.tsv' 283

    $PrimaryReport=ReadJson $PrimaryPackage.entries 'PrimaryReport.json'
    $IndependentReport=ReadJson $IndependentPackage.entries 'IndependentReviewReport.json'
    $PrimaryPe=ReadJson $PrimaryPackage.entries 'pe-runtime-independence-audit.json'
    $IndependentPe=ReadJson $IndependentPackage.entries 'independent-pe-unwind-audit.json'
    $PrimarySuites=ReadJson $PrimaryPackage.entries 'compiler-suite-results.json'
    $IndependentSuites=ReadJson $IndependentPackage.entries 'compiler-suite-results.json'
    $PrimarySuitePassed=0;$PrimarySuiteExpected=0;$PrimarySuiteFailed=0
    foreach($Suite in $PrimarySuites){$PrimarySuitePassed+=[int]$Suite.passed;$PrimarySuiteExpected+=[int]$Suite.expected;$PrimarySuiteFailed+=[int]$Suite.failed;if($Suite.exitCode-ne 0 -or -not $Suite.passedAll){throw "Primary Compiler suite failed: $($Suite.name)"}}
    $IndependentSuitePassed=0;$IndependentSuiteRequired=0;$IndependentSuiteFailed=0
    foreach($Suite in $IndependentSuites){$IndependentSuitePassed+=[int]$Suite.passed;$IndependentSuiteRequired+=[int]$Suite.required;$IndependentSuiteFailed+=[int]$Suite.failed;if($Suite.failed-ne 0){throw "Independent Compiler suite failed: $($Suite.suite)"}}
    $PrimaryLedger=@(ReadJson $PrimaryPackage.entries 'native-call-ledger.json')
    $IndependentLedger=@(ReadJson $IndependentPackage.entries 'independent-replay-ledger.json')
    Check 'Primary and independent reports have their normative schemas and successful dispositions' ($PrimaryReport.schema-eq 'sharnou-rea61b2-e4a-primary-report/1' -and $PrimaryReport.disposition-eq 'PRIMARY_QUALIFICATION_PASS_PENDING_E4_B_INDEPENDENT_REVIEW' -and $IndependentReport.schema-eq 'sharnou-rea61b2-e4b-independent-report/1' -and $IndependentReport.disposition-eq 'ACCEPT_E4_B_INDEPENDENT_REPLAY') 'both report schemas and pass dispositions'
    Check 'Primary Engine SHA equals independent source_under_review_sha' ($PrimaryReport.engine_head-ceq $EngineSha -and $IndependentReport.engine_head-ceq $EngineSha -and $IndependentReport.source_under_review_sha-ceq $EngineSha) "$($PrimaryReport.engine_head)/$($IndependentReport.source_under_review_sha)"
    Check 'Reviewer-code SHA is distinct provenance and matches the E4-B workflow HEAD' ($IndependentReport.reviewer_code_sha-ceq $IndependentReviewerSha -and $IndependentRunEvidence.head_sha-ceq $IndependentReviewerSha) $IndependentReviewerSha
    Check 'Both reports pin the exact accepted Engine base and Sharnou Compiler commit' ($PrimaryReport.accepted_e3_base-ceq $EngineBase -and $IndependentReport.accepted_e3_base-ceq $EngineBase -and $PrimaryReport.compiler_head-ceq $CompilerSha -and $IndependentReport.compiler_head-ceq $CompilerSha) "$EngineBase/$CompilerSha"
    Check 'Primary artifact identity is independently bound by the reviewer report' ($IndependentReport.primary_artifact_id-eq $PrimaryArtifact -and $IndependentReport.primary_artifact_outer_sha256-ceq $PrimaryArtifactSha -and $IndependentReport.primary_package_sha256-ceq $PrimaryCandidateSha) 'exact E4-A artifact and package'
    $PrimaryObservationKeys=@($PrimaryLedger|ForEach-Object{([string]$_.lane)+'|'+([string]$_.case_id)}|Sort-Object -Unique)
    $IndependentObservationKeys=@($IndependentLedger|ForEach-Object{([string]$_.lane)+'|'+([string]$_.case_id)}|Sort-Object -Unique)
    Check 'Primary and independent ledgers each contain 48 unique ordered lane/case observations' ($PrimaryLedger.Count-eq 48 -and $IndependentLedger.Count-eq 48 -and $PrimaryObservationKeys.Count-eq 48 -and $IndependentObservationKeys.Count-eq 48) "$($PrimaryLedger.Count)/$($IndependentLedger.Count); unique=$($PrimaryObservationKeys.Count)/$($IndependentObservationKeys.Count)"
    Check 'Both suites report Compiler 93/93' ($PrimaryReport.compiler_regressions-ceq '93/93' -and $IndependentReport.compiler_regressions-ceq '93/93') '93/93 on both independent Windows jobs'
    Check 'Both source and runtime audit reports identify the same 73,216-byte zero-import Sharnou.dll' ($PrimaryReport.dll.sha256-ceq $DllSha -and $PrimaryReport.dll.bytes-eq $DllBytes -and $PrimaryReport.pe_audit.normal_imports-eq 0 -and $PrimaryReport.pe_audit.delay_imports-eq 0 -and $PrimaryReport.pe_audit.bound_imports-eq 0 -and $PrimaryReport.pe_audit.export_name-ceq $ExportName -and $IndependentReport.dll_sha256-ceq $DllSha -and $IndependentReport.dll_bytes-eq $DllBytes -and $IndependentReport.product_import_count-eq 0 -and $IndependentReport.export-ceq $ExportName) $DllSha
    Check 'Independent PE/unwind audit reports PASS and zero runtime imports' ($IndependentReport.runtime_independence-ceq 'PASS' -and $IndependentReport.pe_unwind_audit-ceq 'PASS' -and $IndependentReport.product_import_count-eq 0 -and $PrimaryReport.product_import_count-eq 0 -and $PrimaryPe.imported_modules.Count-eq 0) 'actual candidate PE and independently downloaded PE'
    Check 'Primary and independent compiler regression reports have zero failed suites' ($PrimarySuiteFailed-eq 0 -and $PrimarySuiteExpected-eq 93 -and $PrimarySuitePassed-eq 93 -and $IndependentSuiteFailed-eq 0 -and $IndependentSuiteRequired-eq 93 -and $IndependentSuitePassed-eq 93) '93/93 each'
    Check 'Primary and independent per-lane call counts match the 48-case population' ($PrimaryReport.primary_calls_required-eq 48 -and $PrimaryReport.primary_calls_completed-eq 48 -and $PrimaryReport.primary_calls_passed-eq 48 -and $IndependentReport.native_calls_required-eq 48 -and $IndependentReport.native_calls_completed-eq 48 -and $IndependentReport.native_calls_passed-eq 48) '48+48=96 planned observations'
    Check 'Both reports have zero native failures and unexplained discrepancies' ($PrimaryReport.failed_checks-eq 0 -and $PrimaryReport.discrepancy_count-eq 0 -and $IndependentReport.failed_checks-eq 0 -and $IndependentReport.discrepancy_count-eq 0) 'zero failures/discrepancies'

    $Canonical=@{
        B2_CORPUS='frozen-corpus-vector'
        B2_SHORT_CAPACITY='positive-one-byte-short'
        EXTENSION='matrix-extension-vector'
        TRANSPORT='transport-precedence-vector'
        HIGH_ADDRESS='high-address-pointer-vector'
        MAX_TOKEN_SHORT_CAPACITY='maximum-token-one-byte-short'
    }
    $ModeA=@{
        B2_CORPUS=@('single','exact')
        B2_SHORT_CAPACITY=@('single')
        EXTENSION=@('single','exact')
        TRANSPORT=@('single')
        HIGH_ADDRESS=@('exact')
        MAX_TOKEN_SHORT_CAPACITY=@('single')
    }
    $ModeB=@{
        B2_CORPUS=@('exact')
        B2_SHORT_CAPACITY=@('one-byte-short')
        EXTENSION=@('exact')
        TRANSPORT=@('single')
        HIGH_ADDRESS=@('exact')
        MAX_TOKEN_SHORT_CAPACITY=@('single')
    }
    $Reconciled=[Collections.Generic.List[object]]::new()
    for($Index=0;$Index-lt 48;$Index++){
        $A=$PrimaryLedger[$Index];$B=$IndependentLedger[$Index]
        $Lane=[string]$A.lane
        if(-not $Canonical.ContainsKey($Lane) -or $B.lane-cne $Lane){throw "Lane mismatch or unsupported lane at call $($Index+1)"}
        $AOut=$A.output_path.Replace('\','/');$BOut=$B.output_path.Replace('\','/')
        $AIn=$A.input_path.Replace('\','/');$BIn=$B.source_path.Replace('\','/')
        $ModeOkay=($A.mode -in $ModeA[$Lane]) -and ($B.mode -in $ModeB[$Lane])
        $InputBytes=[byte[]]$PrimaryPackage.entries[$AIn]
        $IndependentInput=[byte[]]$IndependentPackage.entries[$BIn]
        $OutputBytes=[byte[]]$PrimaryPackage.entries[$AOut]
        $IndependentOutput=[byte[]]$IndependentPackage.entries[$BOut]
        $ChecksForCall=[ordered]@{
            sequence=($A.index-eq ($Index+1) -and $B.index-eq ($Index+1))
            case_id=($A.case_id-ceq $B.case_id)
            mode_tags_valid_for_population=$ModeOkay
            input_length=($A.input_bytes-eq $B.source_bytes -and $InputBytes.Length-eq $A.input_bytes)
            input_sha256=($A.input_sha256-ceq $B.source_sha256 -and (HashBytes $InputBytes)-ceq $A.input_sha256)
            capacity=($A.output_capacity-eq $B.capacity)
            transport=($A.transport_return-eq $B.native_return -and $A.expected_transport_return-eq $B.expected_return -and $A.transport_return-eq $A.expected_transport_return)
            expected_token_count=($A.expected_token_count-eq $B.expected_token_count)
            expected_token_sha256=($A.expected_token_sha256-ceq $B.expected_token_sha256)
            written_length=($A.expected_written_length-eq $B.expected_written_length)
            actual_output_length=($OutputBytes.Length-eq $B.output_bytes -and $OutputBytes.Length-eq $A.output_file_bytes)
            output_sha256=((HashBytes $OutputBytes)-ceq $A.output_sha256 -and $A.output_sha256-ceq $B.output_sha256)
            input_bytes_identical=([SharnouE4CByteArray]::Equal([byte[]]$InputBytes,[byte[]]$IndependentInput))
            response_bytes_identical=([SharnouE4CByteArray]::Equal([byte[]]$OutputBytes,[byte[]]$IndependentOutput))
            source_immutable=([bool]$A.source_immutable -and [bool]$B.source_immutable)
            input_guards=([bool]$A.input_guard_preserved -and [bool]$B.input_guard_untouched)
            output_guards=([bool]$A.output_guard_preserved -and [bool]$B.output_guard_untouched)
            unused_tail=([bool]$A.unused_output_tail_untouched -and [bool]$B.unused_tail_untouched)
            zero_span_sentinels=([bool]$A.zero_length_input_sentinel_untouched -and [bool]$B.zero_length_input_sentinel_untouched -and [bool]$A.zero_capacity_output_sentinel_untouched -and [bool]$B.zero_capacity_output_sentinel_untouched)
            primary_pass=([bool]$A.passed)
            independent_pass=([bool]$B.passed)
            high_address=if($Lane-eq 'HIGH_ADDRESS'){[bool]$A.input_pointer_above_4gib -and [bool]$A.output_pointer_above_4gib -and [bool]$B.non_null_pointers_above_4gib}else{$true}
        }
        $Failures=@($ChecksForCall.Keys|Where-Object{-not [bool]$ChecksForCall[$_]})
        $Reconciled.Add([pscustomobject]@{
            sequence=$Index+1
            case_id=$A.case_id
            lane=$Lane
            canonical_population=$Canonical[$Lane]
            primary_mode=$A.mode
            independent_mode=$B.mode
            input_sha256=$A.input_sha256
            output_sha256=$A.output_sha256
            output_bytes=$A.output_file_bytes
            primary_record_sha256=(HashBytes ([Text.Encoding]::UTF8.GetBytes(($A|ConvertTo-Json -Compress -Depth 20))))
            independent_record_sha256=(HashBytes ([Text.Encoding]::UTF8.GetBytes(($B|ConvertTo-Json -Compress -Depth 20))))
            checks=$ChecksForCall
            discrepancy_count=$Failures.Count
            discrepancies=$Failures
            passed=($Failures.Count-eq 0)
        })
    }
    $FailedRows=@($Reconciled|Where-Object{-not $_.passed})
    Check '48 primary and 48 independent observations reconcile one-to-one on source, capacity, return, outputs and guards' ($Reconciled.Count-eq 48 -and $FailedRows.Count-eq 0) ("rows=$($Reconciled.Count); discrepancies=$($FailedRows.Count)")
    Check 'All 48 original input files are byte-identical in primary and independent evidence' (@($Reconciled|Where-Object{-not $_.checks.input_bytes_identical}).Count-eq 0) '48/48'
    Check 'All 48 complete output spans are byte-identical including untouched tails' (@($Reconciled|Where-Object{-not $_.checks.response_bytes_identical}).Count-eq 0) '48/48'
    Check 'Primary and independent native call counts sum to exactly 96' ($PrimaryLedger.Count+$IndependentLedger.Count-eq 96) '48+48=96'

    $Final=[ordered]@{
        schema='sharnou-rea61b2-e4-c-final-acceptance/1'
        disposition='ACCEPT_E4_C_B2_AGGREGATE'
        milestone='REA6.1B.2-E4-C'
        engine_source_sha=$EngineSha
        accepted_e3_base=$EngineBase
        compiler_sha=$CompilerSha
        primary_workflow=$PrimaryRunEvidence
        primary_artifact=$PrimaryArtifactEvidence
        independent_workflow=$IndependentRunEvidence
        independent_artifact=$IndependentArtifactEvidence
        primary_package_sha256=$PrimaryCandidateSha
        independent_review_package_sha256=$IndependentReviewSha
        dll=@{filename='Sharnou.dll';bytes=$DllBytes;sha256=$DllSha;export=$ExportName;normal_imports=0;delay_imports=0;bound_imports=0;clr_directory_zero=$true;tls_directory_zero=$true;iat_directory_zero=$true;import_directory_zero=$true;unwind_records=13}
        compiler_regressions='93/93'
        primary_calls=48
        independent_replays=48
        total_observations=96
        reconciled_calls=$Reconciled.Count
        discrepancy_count=$FailedRows.Count
        reconciled_ledger=$Reconciled.ToArray()
        discrepancies=$FailedRows
        checks=$Checks.ToArray()
        check_count=$Checks.Count
        passed=@($Checks|Where-Object{$_.passed}).Count
        failed=0
        e3_aggregate_accepted=$true
        b2_aggregate_accepted=$true
        b3_authorized=$false
        b4_authorized=$false
        production_dll_replaced=$false
        production_source_changed=$false
        pr_created=$false
        merged=$false
        release_created=$false
        branch_promoted=$false
    }
    WriteJsonFile $PackageRoot 'E4-C-Final-Decision.json' $Final
    WriteJsonFile $PackageRoot 'E4-C-Workflow-and-Artifact-Register.json' @{
        primary_artifact=$PrimaryArtifactEvidence
        independent_artifact=$IndependentArtifactEvidence
        primary_inner_package_sha256=$PrimaryCandidateSha
        independent_inner_package_sha256=$IndependentReviewSha
        primary_workflow=$PrimaryRunEvidence
        independent_workflow=$IndependentRunEvidence
        reviewer_code_sha=$IndependentReviewerSha
        same_engine_source_sha=$EngineSha
        same_workflow_run_required=$false
    }
    WriteJsonFile $PackageRoot 'E4-C-Reconciled-96-Observation-Ledger.json' @{
        schema='sharnou-rea61b2-e4-c-reconciled-observations/1'
        primary_count=48
        independent_count=48
        total=96
        source_sha=$EngineSha
        records=$Reconciled.ToArray()
    }
    WriteJsonFile $PackageRoot 'E4-C-Primary-Report.json' $PrimaryReport
    WriteJsonFile $PackageRoot 'E4-C-Independent-Report.json' $IndependentReport
    WriteJsonFile $PackageRoot 'E4-C-Primary-PE-Audit.json' $PrimaryPe
    WriteJsonFile $PackageRoot 'E4-C-Independent-PE-Unwind-Audit.json' $IndependentPe
    WriteBytes (Join-Path $PackageRoot 'E4-A-Primary-Artifact.zip') ([byte[]]$RawPrimaryArtifact)
    WriteBytes (Join-Path $PackageRoot 'E4-B-Independent-Artifact.zip') ([byte[]]$RawIndependentArtifact)
    $Archive=CreateEvidenceZip $PackageRoot $OutZip
    Write-Host ("E4-C ACCEPT: checks={0}/{0}, observations=96, discrepancy_count=0, source={1}" -f $Checks.Count,$EngineSha)
    Write-Host ("E4_C_ARTIFACT={0}" -f $Archive.path)
}
catch{
    $Failure=[ordered]@{
        schema='sharnou-rea61b2-e4-c-final-acceptance/1'
        disposition='REVISE_E4_C_FINAL_RECONCILIATION'
        milestone='REA6.1B.2-E4-C'
        engine_source_sha=$EngineSha
        error=[string]$_.Exception.Message
        exception_type=$_.Exception.GetType().FullName
        script_line=[int]$_.InvocationInfo.ScriptLineNumber
        checks=$Checks.ToArray()
        check_count=$Checks.Count
        passed=@($Checks|Where-Object{$_.passed}).Count
        failed=1
        e3_aggregate_accepted=$true
        b2_aggregate_accepted=$false
        b3_authorized=$false
    }
    try{WriteJsonFile $PackageRoot 'E4-C-Failure.json' $Failure}catch{}
    Write-Error ("E4-C final reconciliation failed: "+$_.Exception.Message)
    exit 1
}
