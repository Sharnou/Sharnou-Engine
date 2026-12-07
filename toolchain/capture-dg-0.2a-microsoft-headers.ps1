[CmdletBinding()]
param([string]$OutputDirectory = ".\Build\Evidence\DG-0.2A")
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$script:LogLines = [System.Collections.Generic.List[string]]::new()
$script:NL = [Environment]::NewLine

function Log([string]$Message) {
    $line = "[{0}] {1}" -f [DateTime]::UtcNow.ToString("o"), $Message
    $script:LogLines.Add($line)
    Write-Host $line
}
function Sha256([byte[]]$Bytes) {
    $alg = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($alg.ComputeHash($Bytes))).Replace("-", "").ToLowerInvariant() }
    finally { $alg.Dispose() }
}
function WriteText([string]$Path, [string]$Text) {
    $parent = Split-Path -Parent $Path
    if ($parent -and !(Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    [System.IO.File]::WriteAllText($Path, $Text, [System.Text.UTF8Encoding]::new($false))
}
function Get-PropertyValue($Object, [string]$Name) {
    $property = $Object.PSObject.Properties[$Name]
    if ($null -ne $property) { return $property.Value }
    return $null
}
function Extract([string]$Id,[string]$Header,[string]$Text,[string]$Pattern,[string]$Description) {
    $found = [regex]::Matches($Text,$Pattern)
    if ($found.Count -eq 0) {
        Log "UNRESOLVED extraction: $Id not found in $Header"
        return [pscustomobject]@{id=$Id;header=$Header;description=$Description;extraction="NOT_FOUND";line_start=$null;line_end=$null;sha256_utf8=$null;text=$null}
    }
    $records = @()
    foreach ($m in $found) {
        $raw = $m.Value.TrimEnd()
        $prefix = $Text.Substring(0,$m.Index)
        $start = ([regex]::Matches($prefix,[string][char]10)).Count + 1
        $end = $start + ([regex]::Matches($raw,[string][char]10)).Count
        $records += [pscustomobject]@{id=$Id;header=$Header;description=$Description;extraction="EXACT_REGEX_MATCH";line_start=$start;line_end=$end;sha256_utf8=(Sha256 ([System.Text.Encoding]::UTF8.GetBytes($raw)));text=$raw}
        Log "EXTRACTED $Id from $Header lines $start-$end"
    }
    return $records
}

$startUtc=[DateTime]::UtcNow
$out=[System.IO.Path]::GetFullPath($OutputDirectory)
$headerOut=Join-Path $out "Headers"
New-Item -ItemType Directory -Path $headerOut -Force | Out-Null
Log "DG-0.2A Microsoft header capture started; source files are read-only."
Log "No SDK installation, restore, compiler, linker, COM call, or D3DCompiler function invocation."

$pf86=[Environment]::GetEnvironmentVariable("ProgramFiles(x86)")
if ([string]::IsNullOrWhiteSpace($pf86)) { throw "ProgramFiles(x86) is not defined." }
$includeRoot=Join-Path $pf86 "Windows Kits\10\Include"
if (!(Test-Path -LiteralPath $includeRoot -PathType Container)) { throw "Preinstalled Windows Kits include root missing: $includeRoot" }

$required=@("d3dcompiler.h","d3dcommon.h","d3d11shader.h")
$candidates=@()
foreach ($dir in Get-ChildItem -LiteralPath $includeRoot -Directory) {
    if ($dir.Name -notmatch '^\d+\.\d+\.\d+\.\d+$') { continue }
    $um=Join-Path $dir.FullName "um"; $paths=@{}; $ok=$true
    foreach ($name in $required) {
        $p=Join-Path $um $name; $paths[$name]=$p
        if (!(Test-Path -LiteralPath $p -PathType Leaf)) { $ok=$false }
    }
    if ($ok) { $candidates += [pscustomobject]@{version=([version]$dir.Name);version_text=$dir.Name;directory=$dir.FullName;files=$paths} }
}
$candidates=@($candidates | Sort-Object -Property @{Expression={$_.version};Descending=$true})
if ($candidates.Count -eq 0) { throw "No preinstalled SDK version contains all three required UM headers." }
$selected=$candidates[0]
Log "Selected SDK include version $($selected.version_text) from $($selected.directory)\um"

$registry=@()
foreach ($root in @("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*","HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*")) {
    $items = @(Get-ItemProperty -Path $root -ErrorAction SilentlyContinue)
    foreach ($item in $items) {
        $displayName = Get-PropertyValue $item "DisplayName"
        if ($displayName -match "Windows Software Development Kit|Windows SDK") {
            $registry += [pscustomobject]@{
                display_name=$displayName
                display_version=(Get-PropertyValue $item "DisplayVersion")
                publisher=(Get-PropertyValue $item "Publisher")
                install_location=(Get-PropertyValue $item "InstallLocation")
                install_date=(Get-PropertyValue $item "InstallDate")
                registry_path=(Get-PropertyValue $item "PSPath")
            }
        }
    }
}
Log "Captured $($registry.Count) Windows SDK registry product records."

$os=Get-CimInstance Win32_OperatingSystem
$cs=Get-CimInstance Win32_ComputerSystem
if ($os.BuildNumber -ne "20348") { Log "WARNING: capture runner build $($os.BuildNumber) differs from DG-0.1 target build 20348." }
$runner=[pscustomobject]@{
    runner_os=$env:RUNNER_OS;runner_arch=$env:RUNNER_ARCH;image_os=$env:ImageOS;image_version=$env:ImageVersion
    github_run_id=$env:GITHUB_RUN_ID;github_run_attempt=$env:GITHUB_RUN_ATTEMPT;github_sha=$env:GITHUB_SHA;github_ref=$env:GITHUB_REF
    os_caption=$os.Caption;os_version=$os.Version;os_build=$os.BuildNumber;os_architecture=$os.OSArchitecture
    manufacturer=$cs.Manufacturer;model=$cs.Model
    runner_image_release_url="https://github.com/actions/runner-images/releases/tag/win22%2F20261129.381"
}

$files=@();$texts=@{}
$destDir=Join-Path $headerOut $selected.version_text
New-Item -ItemType Directory -Path $destDir -Force | Out-Null
foreach ($name in $required) {
    $source=$selected.files[$name];$copy=Join-Path $destDir $name
    $bytes=[System.IO.File]::ReadAllBytes($source)
    [System.IO.File]::WriteAllBytes($copy,$bytes)
    $texts[$name]=[System.IO.File]::ReadAllText($source)
    $files += [pscustomobject]@{
        header=$name;sdk_include_version=$selected.version_text;source_path=$source
        evidence_copy="Headers/$($selected.version_text)/$name";byte_length=$bytes.Length;sha256=(Sha256 $bytes)
        reparse_point=[bool]([System.IO.File]::GetAttributes($source) -band [System.IO.FileAttributes]::ReparsePoint)
    }
    Log "PINNED $name bytes=$($bytes.Length) sha256=$($files[-1].sha256)"
}

# Capture the SDK's COM declaration/macro headers needed to interpret the
# ID3DInclude and ID3D11ShaderReflection source forms without a foreign mirror.
$supportHeaderNames=@("combaseapi.h","unknwnbase.h","unknwn.h","rpcndr.h","guiddef.h","wtypesbase.h","objbase.h")
$supportDirectory=Join-Path $headerOut (Join-Path $selected.version_text "Support")
New-Item -ItemType Directory -Path $supportDirectory -Force | Out-Null
$supportHeaderRecords=@()
foreach ($name in $supportHeaderNames) {
    $foundFile=Get-ChildItem -LiteralPath $selected.directory -Filter $name -File -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $foundFile) {
        Log "SUPPORT HEADER NOT FOUND on runner: $name"
        continue
    }
    $source=$foundFile.FullName
    $copy=Join-Path $supportDirectory $name
    $bytes=[System.IO.File]::ReadAllBytes($source)
    [System.IO.File]::WriteAllBytes($copy,$bytes)
    $texts[$name]=[System.IO.File]::ReadAllText($source)
    $record=[pscustomobject]@{
        header=$name;sdk_include_version=$selected.version_text;source_path=$source
        evidence_copy="Headers/$($selected.version_text)/Support/$name";byte_length=$bytes.Length;sha256=(Sha256 $bytes)
        reparse_point=[bool]([System.IO.File]::GetAttributes($source) -band [System.IO.FileAttributes]::ReparsePoint)
    }
    $supportHeaderRecords += $record
    $files += $record
    Log "PINNED SUPPORT $name bytes=$($bytes.Length) sha256=$($record.sha256)"
}

$versionHashes=@()
foreach ($candidate in $candidates) {
    $v=[ordered]@{sdk_include_version=$candidate.version_text;headers=@()}
    foreach ($name in $required) {
        $b=[System.IO.File]::ReadAllBytes($candidate.files[$name])
        $v.headers += [pscustomobject]@{header=$name;byte_length=$b.Length;sha256=(Sha256 $b)}
    }
    $versionHashes += [pscustomobject]$v
}

$compiler=$texts["d3dcompiler.h"];$common=$texts["d3dcommon.h"];$shader=$texts["d3d11shader.h"]
$extracts=[System.Collections.Generic.List[object]]::new()
$functionSpecs=@(
    @("D3DPreprocess",'(?ms)\bHRESULT\s+WINAPI\s+D3DPreprocess\s*\(.*?\)\s*;'),
    @("D3DCompile",'(?ms)\bHRESULT\s+WINAPI\s+D3DCompile\s*\(.*?\)\s*;'),
    @("D3DReflect",'(?ms)\bHRESULT\s+WINAPI\s+D3DReflect\s*\(.*?\)\s*;'),
    @("D3DGetBlobPart",'(?ms)\bHRESULT\s+WINAPI\s+D3DGetBlobPart\s*\(.*?\)\s*;'),
    @("D3DStripShader",'(?ms)\bHRESULT\s+WINAPI\s+D3DStripShader\s*\(.*?\)\s*;'),
    @("D3DDisassemble",'(?ms)\bHRESULT\s+WINAPI\s+D3DDisassemble\s*\(.*?\)\s*;')
)
foreach ($pair in $functionSpecs) {
    foreach ($record in (Extract $pair[0] "d3dcompiler.h" $compiler $pair[1] "$($pair[0]) exact function prototype")) { $extracts.Add($record) }
}
$other=@(
    @("D3D_BLOB_PART","d3dcompiler.h",$compiler,'(?ms)\btypedef\s+enum\s+D3D_BLOB_PART\s*\{.*?\}\s*D3D_BLOB_PART\s*;'),
    @("D3DCOMPILER_STRIP_FLAGS","d3dcompiler.h",$compiler,'(?ms)\btypedef\s+enum\s+D3DCOMPILER_STRIP_FLAGS\s*\{.*?\}\s*D3DCOMPILER_STRIP_FLAGS\s*;'),
    @("D3D_INCLUDE_TYPE","d3dcommon.h",$common,'(?ms)typedef\s+enum\s+_D3D_INCLUDE_TYPE\s*\{.*?\}\s*D3D_INCLUDE_TYPE\s*;'),
    @("D3D_SHADER_MACRO","d3dcommon.h",$common,'(?ms)typedef\s+struct\s+_D3D_SHADER_MACRO\s*\{.*?\}\s*D3D_SHADER_MACRO\s*;'),
    @("ID3D10Blob","d3dcommon.h",$common,'(?ms)MIDL_INTERFACE\s*\("[^"]+"\)\s*ID3D10Blob\s*:\s*public\s+IUnknown\s*\{.*?\};'),
    @("ID3DBlob_alias","d3dcommon.h",$common,'(?m)^\s*typedef\s+(?:interface\s+)?ID3D10Blob\s+ID3DBlob\s*;\s*$'),
    @("ID3DInclude","d3dcommon.h",$common,'(?ms)typedef\s+interface\s+ID3DInclude\s+ID3DInclude\s*;.*?DECLARE_INTERFACE\(ID3DInclude\)\s*\{.*?\};\s*typedef\s+ID3DInclude\*\s+LPD3DINCLUDE\s*;'),
    @("ID3D11ShaderReflection_UUID","d3d11shader.h",$shader,'(?m)^interface\s+DECLSPEC_UUID\("(?<iid>[^"]+)"\)\s+ID3D11ShaderReflection\s*;\s*$'),
    @("IID_ID3D11ShaderReflection","d3d11shader.h",$shader,'(?ms)DEFINE_GUID\s*\(\s*IID_ID3D11ShaderReflection\s*,.*?\);'),
    @("ID3D11ShaderReflection","d3d11shader.h",$shader,'(?ms)DECLARE_INTERFACE_\s*\(\s*ID3D11ShaderReflection\s*,\s*IUnknown\s*\)\s*\{.*?\};'),
    @("D3D_COMPILE_STANDARD_FILE_INCLUDE","d3dcompiler.h",$compiler,'(?m)^\s*#\s*define\s+D3D_COMPILE_STANDARD_FILE_INCLUDE[^\r\n]*')
)
foreach ($pair in $other) {
    foreach ($record in (Extract $pair[0] $pair[1] $pair[2] $pair[3] "$($pair[0]) supporting declaration")) { $extracts.Add($record) }
}
$flags=@($compiler -split "\r?\n" | Where-Object {$_ -match '^\s*#\s*define\s+(D3DCOMPILE_[A-Z0-9_]+|D3D_DISASM_[A-Z0-9_]+)\b'})
$flagText=$flags -join $script:NL
$extracts.Add([pscustomobject]@{
    id="D3DCompile_and_D3DDisassemble_flag_macros";header="d3dcompiler.h";description="D3DCOMPILE and D3D_DISASM macro lines"
    extraction=$(if($flags.Count){"EXACT_LINE_FILTER"}else{"NOT_FOUND"});line_start=$null;line_end=$null
    sha256_utf8=$(if($flags.Count){Sha256 ([System.Text.Encoding]::UTF8.GetBytes($flagText))}else{$null})
    text=$(if($flags.Count){$flagText}else{$null})
})
Log "Captured $($flags.Count) compile/disassembly flag macro lines."

if ($texts.ContainsKey("combaseapi.h")) {
    $macroRecord=Extract "DECLARE_INTERFACE_macro_definitions" "combaseapi.h" $texts["combaseapi.h"] '(?ms)#define\s+DECLARE_INTERFACE\(iface\).*?(?=\r?\n\s*#define\s+DECLARE_INTERFACE_IID)'
    foreach ($record in $macroRecord) { $extracts.Add($record) }
}
if ($texts.ContainsKey("unknwnbase.h")) {
    $macroRecord=Extract "DECLARE_INTERFACE_base_macro_definitions" "unknwnbase.h" $texts["unknwnbase.h"] '(?ms)#define\s+DECLARE_INTERFACE\(iface\).*?(?=\r?\n\s*#define\s+DECLARE_INTERFACE_IID)'
    foreach ($record in $macroRecord) { $extracts.Add($record) }
}

$missing=@($extracts | Where-Object {$_.extraction -eq "NOT_FOUND"} | Select-Object -ExpandProperty id -Unique)
$missingFunctions=@($functionSpecs | Where-Object {$missing -contains $_[0]} | ForEach-Object {$_[0]})
$declarations=[pscustomobject]@{
    schema="sharnou-dg-0.2a-declarations/1";status="SOURCE_CAPTURED_PENDING_SEMANTIC_RECONCILIATION"
    sdk_include_version=$selected.version_text;source_directory=$selected.directory
    target_binary=[pscustomobject]@{dll="D3DCompiler_47.dll";sha256="e37a92636c21318c95894fa24d779db124f8923f4e77b2f35714275cf81a32f7";os="Windows Server 2022 Datacenter AMD64 build 20348 UBR 5870"}
    missing_functions=$missingFunctions;missing_extractions=$missing;extracted_blocks=@($extracts)
    negative_scope=@("No D3DCompiler invocation","No COM method dispatch","No ID3DInclude callback invocation","No runtime source/import/executable changes")
}
$provenance=[pscustomobject]@{
    schema="sharnou-dg-0.2a-header-provenance/1";status="CAPTURED_PENDING_ORIGIN_REVIEW"
    captured_utc=$startUtc.ToString("o");source_family="Microsoft Windows SDK UM headers"
    sdk_include_version=$selected.version_text;sdk_source_path=$selected.directory;header_subdirectory="um"
    registry_observations=$registry;runner_image=$runner;candidate_header_sets=@($versionHashes);selected_headers=@($files)
    limitations=@(
        "Original header bytes are preserved and SHA-256 pinned.",
        "Source came from the preinstalled Windows SDK tree on the recorded Windows Server 2022 hosted runner.",
        "No SDK was installed or modified.",
        "Header files are not individually Authenticode-signed; verify SDK product registration and runner image manifest.",
        "Capture does not itself qualify declaration equivalence, enum semantics, IID, or ABI."
    )
}

$diff=[System.Text.StringBuilder]::new()
[void]$diff.AppendLine("# DG-0.2A exact header extraction")
[void]$diff.AppendLine()
[void]$diff.AppendLine("Status: SOURCE CAPTURED; SEMANTIC RECONCILIATION PENDING. Not ACCEPT.")
[void]$diff.AppendLine("SDK include version: $($selected.version_text)")
[void]$diff.AppendLine("Source path: $($selected.directory)\um")
[void]$diff.AppendLine("Runner: $($runner.os_caption) build $($runner.os_build), architecture $($runner.runner_arch)")
[void]$diff.AppendLine("Workflow run: $($runner.github_run_id), source SHA $($runner.github_sha)")
foreach ($id in @("D3DPreprocess","D3DCompile","D3DReflect","D3DGetBlobPart","D3DStripShader","D3DDisassemble")) {
    $item=@($extracts | Where-Object {$_.id -eq $id} | Select-Object -First 1)
    [void]$diff.AppendLine()
    [void]$diff.AppendLine("## $id")
    if ($item.Count -and $item[0].text) {
        [void]$diff.AppendLine("Lines $($item[0].line_start)-$($item[0].line_end); block SHA-256 $($item[0].sha256_utf8)")
        [void]$diff.AppendLine($item[0].text)
    } else { [void]$diff.AppendLine("UNRESOLVED: prototype extraction absent.") }
    [void]$diff.AppendLine("Semantic comparison against Microsoft Learn remains pending.")
}
[void]$diff.AppendLine()
[void]$diff.AppendLine("Raw header bytes are preserved under Headers/<SDK-version>/. Extracted text is byte-span traceable to those files.")
$unresolved=[System.Text.StringBuilder]::new()
[void]$unresolved.AppendLine("# DG-0.2A unresolved items")
[void]$unresolved.AppendLine()
[void]$unresolved.AppendLine("Disposition: DEFER pending provenance and declaration review. DG-0.2B is not authorized.")
[void]$unresolved.AppendLine()
[void]$unresolved.AppendLine("Missing extraction IDs: $($missing -join ', ')")
[void]$unresolved.AppendLine()
[void]$unresolved.AppendLine("Required: verify all six parameter sequences, constness, pointer depth, direction, SAL annotations and optionality; extract and independently compare the exact IID; verify ID3DInclude and ID3DBlob declarations; reconcile enum and macro values; validate Microsoft SDK origin; re-hash all evidence.")
[void]$unresolved.AppendLine()
[void]$unresolved.AppendLine("No ABI/vtable validation, API/COM/callback invocation, SDK installation/tool execution, or Engine runtime change is claimed.")

$hashLines=[System.Collections.Generic.List[string]]::new()
$hashLines.Add("DG-0.2A source capture SHA-256 manifest")
$hashLines.Add("SDK include version: $($selected.version_text)")
$hashLines.Add("Source directory: $($selected.directory)\um")
foreach ($file in $files) {$hashLines.Add(("{0}  {1}  ({2} bytes)" -f $file.sha256,$file.evidence_copy,$file.byte_length))}
foreach ($item in $extracts) {if($item.sha256_utf8){$hashLines.Add(("{0}  extraction:{1}:{2}-{3}" -f $item.sha256_utf8,$item.id,$item.line_start,$item.line_end))}}

WriteText (Join-Path $out "DG-0.2A-Declarations.json") ($declarations | ConvertTo-Json -Depth 30)
WriteText (Join-Path $out "DG-0.2A-HeaderProvenance.json") ($provenance | ConvertTo-Json -Depth 20)
WriteText (Join-Path $out "DG-0.2A-DeclarationDiff.md") $diff.ToString()
WriteText (Join-Path $out "DG-0.2A-Unresolved.md") $unresolved.ToString()
WriteText (Join-Path $out "DG-0.2A-Hashes.txt") (($hashLines -join $script:NL)+$script:NL)
Log "Source capture complete: $($files.Count) raw headers; $($extracts.Count) extraction records; missing=$($missing.Count)."
Log "Disposition remains DEFER. No D3DCompiler export, COM method or callback was invoked; no Engine runtime file changed."
WriteText (Join-Path $out "DG-0.2A-Run.log") (($script:LogLines -join $script:NL)+$script:NL)
if ($missingFunctions.Count -gt 0) { throw "One or more of the six API prototype blocks were not extracted: $($missingFunctions -join ', ')" }
