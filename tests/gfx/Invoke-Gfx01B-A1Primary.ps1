[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$CompilerRoot,
    [Parameter(Mandatory=$true)][string]$FixturePath,
    [Parameter(Mandatory=$true)][string]$EvidenceRoot,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{40}$')][string]$EngineHead
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
$culture=[Globalization.CultureInfo]::InvariantCulture
[Threading.Thread]::CurrentThread.CurrentCulture=$culture
[Threading.Thread]::CurrentThread.CurrentUICulture=$culture
$ExpectedCompilerHead='915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
$ExpectedStage0Blob='23d0dd2a99093f25abae5cc4bf1829f7f0e6a469'

function Hash-File([string]$Path) {
    $Sha=[Security.Cryptography.SHA256]::Create()
    $Stream=[IO.File]::OpenRead($Path)
    try{return ([BitConverter]::ToString($Sha.ComputeHash($Stream))).Replace('-','').ToLowerInvariant()}
    finally{$Stream.Dispose();$Sha.Dispose()}
}
$CompilerRoot=[IO.Path]::GetFullPath($CompilerRoot)
$FixturePath=[IO.Path]::GetFullPath($FixturePath)
$EvidenceRoot=[IO.Path]::GetFullPath($EvidenceRoot)
$Stage0=Join-Path $CompilerRoot 'Stage0/SharnouCompiler.ps1'
$PeVerifier=Join-Path $CompilerRoot 'Tools/SharnouPEVerify.ps1'
if(-not(Test-Path -LiteralPath $Stage0 -PathType Leaf) -or -not(Test-Path -LiteralPath $PeVerifier -PathType Leaf)){throw 'PINNED_COMPILER_STAGE0_OR_PE_VERIFIER_MISSING'}
if(-not(Test-Path -LiteralPath $FixturePath -PathType Leaf)){throw 'SHARNOU_FIXTURE_MISSING'}
$CompilerHead=(& git -C $CompilerRoot rev-parse HEAD).Trim()
if($LASTEXITCODE -ne 0 -or $CompilerHead -cne $ExpectedCompilerHead){throw "COMPILER_HEAD_MISMATCH:$CompilerHead"}
$Stage0Blob=(& git -C $CompilerRoot rev-parse 'HEAD:Stage0/SharnouCompiler.ps1').Trim()
if($LASTEXITCODE -ne 0 -or $Stage0Blob -cne $ExpectedStage0Blob){throw "STAGE0_GIT_BLOB_MISMATCH:$Stage0Blob"}
$Stage0Sha=Hash-File $Stage0
$FixtureSha=Hash-File $FixturePath
if(Test-Path -LiteralPath $EvidenceRoot){Remove-Item -LiteralPath $EvidenceRoot -Recurse -Force}
New-Item -ItemType Directory -Path $EvidenceRoot -Force|Out-Null
$BuildRoot=Join-Path $EvidenceRoot 'Build'
$Logs=Join-Path $EvidenceRoot 'Logs'
$Sources=Join-Path $EvidenceRoot 'Sources'
New-Item -ItemType Directory -Path $BuildRoot,$Logs,$Sources -Force|Out-Null
$Exe=Join-Path $BuildRoot 'SharnouGfx01SolidClear.exe'
$CompilerLog=Join-Path $Logs 'Stage0-Compiler.log'
$PeAuditLog=Join-Path $Logs 'Independent-PowerShell-PE-Audit.log'
$PeReport=Join-Path $EvidenceRoot 'PEReport.json'
$OldExactHead=$env:SHARNOU_EXACT_HEAD_SHA
try {
    $env:SHARNOU_EXACT_HEAD_SHA=$EngineHead
    $Invocation='Stage0/SharnouCompiler.ps1 -Source "'+$FixturePath+'" -Output "'+$Exe+'" -OutputKind Executable'
    [IO.File]::WriteAllText((Join-Path $EvidenceRoot 'CompilerInvocation.txt'),$Invocation,[Text.Encoding]::UTF8)
    try {
        & $Stage0 -Source $FixturePath -Output $Exe -OutputKind Executable *>&1 | Tee-Object -FilePath $CompilerLog
    } catch {
        ($_|Out-String)|Add-Content -LiteralPath $CompilerLog
        throw
    }
} finally {
    if($null -eq $OldExactHead){Remove-Item Env:SHARNOU_EXACT_HEAD_SHA -ErrorAction SilentlyContinue}
    else{$env:SHARNOU_EXACT_HEAD_SHA=$OldExactHead}
}
if(-not(Test-Path -LiteralPath $Exe -PathType Leaf)){throw 'STAGE0_COMPILER_DID_NOT_EMIT_EXE'}
$SidecarSuffixes=@('.nc3b3a.json','.unwindinfo.bin','.unwindinfo.json','.unwind-linkmap.json')
$Sidecars=[Collections.Generic.List[object]]::new()
foreach($Suffix in $SidecarSuffixes) {
    $Sidecar=$Exe+$Suffix
    if(-not(Test-Path -LiteralPath $Sidecar -PathType Leaf)){throw "STAGE0_REQUIRED_SIDECAR_MISSING:$Suffix"}
    $Sidecars.Add([pscustomobject]@{path=[IO.Path]::GetFileName($Sidecar);bytes=(Get-Item -LiteralPath $Sidecar).Length;sha256=(Hash-File $Sidecar)})
}
$Ownership=Get-Content -LiteralPath ($Exe+'.nc3b3a.json') -Raw -Encoding UTF8|ConvertFrom-Json
$Unwind=Get-Content -LiteralPath ($Exe+'.unwindinfo.json') -Raw -Encoding UTF8|ConvertFrom-Json
$LinkMap=Get-Content -LiteralPath ($Exe+'.unwind-linkmap.json') -Raw -Encoding UTF8|ConvertFrom-Json
$AuditScript=Join-Path $PSScriptRoot 'Inspect-Gfx01B-A1Pe.ps1'
if(-not(Test-Path -LiteralPath $AuditScript -PathType Leaf)){throw 'INDEPENDENT_PE_AUDITOR_MISSING'}
try {
    & $AuditScript -ImagePath $Exe -ReportPath $PeReport *>&1 | Tee-Object -FilePath $PeAuditLog
} catch {
    ($_|Out-String)|Add-Content -LiteralPath $PeAuditLog
    throw
}
$Pe=Get-Content -LiteralPath $PeReport -Raw -Encoding UTF8|ConvertFrom-Json
if($Pe.image_sha256 -cne (Hash-File $Exe)){throw 'PE_AUDIT_IMAGE_HASH_BINDING'}
if(($Pe.imported_dlls -join '|') -cne 'D3D11.DLL|DXGI.DLL|KERNEL32.DLL|USER32.DLL'){throw 'PE_AUDIT_IMPORT_DLL_SET'}
if($Pe.d3dcompiler_import_present -or $Pe.dynamic_loader_imports_present){throw 'PE_AUDIT_FORBIDDEN_DEPENDENCY'}
Copy-Item -LiteralPath $FixturePath -Destination (Join-Path $Sources 'Gfx01NativeD3D11SolidClear.sharnou') -Force
Copy-Item -LiteralPath $Stage0 -Destination (Join-Path $Sources 'SharnouCompiler.Stage0.ps1') -Force
Copy-Item -LiteralPath $AuditScript -Destination (Join-Path $Sources 'Inspect-Gfx01B-A1Pe.ps1') -Force
$Report=[ordered]@{
    schema='sharnou-gfx-0-1b-a1-primary-report/1'
    status='PASS_GFX_0_1B_A1_PRIMARY'
    disposition='PENDING_INDEPENDENT_DOWNLOADED_PACKAGE_REVIEW'
    engine_repository='Sharnou/Sharnou-Engine'
    engine_gate_head=$EngineHead
    compiler_repository='Sharnou/Sharnou-Compiler'
    compiler_head=$CompilerHead
    stage0_path='Stage0/SharnouCompiler.ps1'
    stage0_git_blob=$Stage0Blob
    stage0_file_sha256=$Stage0Sha
    fixture_sha256=$FixtureSha
    fixture_bytes=(Get-Item -LiteralPath $FixturePath).Length
    compiler_cli='Stage0/SharnouCompiler.ps1 -Source <fixture.sharnou> -Output <output.exe> -OutputKind Executable'
    powershell_version=$PSVersionTable.PSVersion.ToString()
    runner_os=[Environment]::OSVersion.VersionString
    output_executable=[ordered]@{name=[IO.Path]::GetFileName($Exe);bytes=(Get-Item -LiteralPath $Exe).Length;sha256=(Hash-File $Exe)}
    stage0_ownership_ledger=[ordered]@{schema_version=$Ownership.schema_version;text_sha256=$Ownership.text_sha256;text_size_bytes=$Ownership.text_size_bytes;function_count=@($Ownership.functions).Count;leaf_range_count=@($Ownership.leaf_ranges).Count}
    stage0_unwind=[ordered]@{schema=$Unwind.schema;records=@($Unwind.records).Count;function_count=@($Unwind.functions).Count}
    stage0_exception_link_map=[ordered]@{schema=$LinkMap.schema;function_count=@($LinkMap.functions).Count}
    pe_report_sha256=(Hash-File $PeReport)
    pe_import_dlls=$Pe.imported_dlls
    pe_import_descriptors=$Pe.import_descriptor_count
    pe_d3dcompiler_import_present=$false
    pe_dynamic_loader_imports_present=$false
    runtime_executed=$false
    hardware_adapter_qualified=$false
    sidecars=$Sidecars.ToArray()
}
$Report|ConvertTo-Json -Depth 40|Set-Content -LiteralPath (Join-Path $EvidenceRoot 'PrimaryReport.json') -Encoding UTF8
$Manifest=[Collections.Generic.List[string]]::new()
$RootFull=$EvidenceRoot.TrimEnd([IO.Path]::DirectorySeparatorChar)
Get-ChildItem -LiteralPath $EvidenceRoot -File -Recurse|Sort-Object FullName|ForEach-Object{
    $Relative=$_.FullName.Substring($RootFull.Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\','/')
    $Manifest.Add((Hash-File $_.FullName)+[string][char]9+$_.Length+[string][char]9+$Relative)
}
[IO.File]::WriteAllLines((Join-Path $EvidenceRoot 'evidence-manifest.tsv'),$Manifest,[Text.Encoding]::UTF8)
Write-Host "GFX-0.1B-A1 PRIMARY PASS; exe=$($Report.output_executable.sha256); manifestRows=$($Manifest.Count); imports=$($Pe.imported_dlls -join ',')"
