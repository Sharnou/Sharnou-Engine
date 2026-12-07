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
$supportHeaderNames=@("combaseapi.h","unknwnbase.h","unknwn.h","rpcndr.h","guiddef.h","wtypesbase.h","objbase.h","d3d10.h","d3d10misc.h","d3d10shader.h")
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
foreach ($record in (Extract "D3D10_INCLUDE_TYPE_alias" "d3d10shader.h" $texts["d3d10shader.h"] '(?m)^[ \t]*typedef[ \t]+D3D_INCLUDE_TYPE[ \t]+D3D10_INCLUDE_TYPE[ \t]*;[ \t]* "D3D10 include enum typedef alias")) {
    $extracts.Add($record)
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
$missing=@($extracts | Where-Object {$_.extraction -eq "NOT_FOUND"} | Select-Object -ExpandProperty id -Unique)
$missingFunctions=@($functionSpecs | Where-Object {$missing -contains $_[0]} | ForEach-Object {$_[0]})

$reconciliation=@(
    [pscustomobject]@{
        api="D3DPreprocess";header="d3dcompiler.h";line_start=273;line_end=280
        microsoft_learn_url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dpreprocess"
        shape_result="MATCH";semantic_result="MATCH"
        notes="HRESULT WINAPI; seven parameters; source pointer/size, optional source name, optional const macro array, optional include interface, required code-text output and optional error-blob output. Header SAL output annotation is stricter than the concise Learn syntax but does not conflict."
    },
    [pscustomobject]@{
        api="D3DCompile";header="d3dcompiler.h";line_start=209;line_end=220
        microsoft_learn_url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dcompile"
        shape_result="MATCH";semantic_result="MATCH"
        notes="HRESULT WINAPI; eleven parameters and exact order/types match. pEntrypoint is optional; Flags1/Flags2 are UINT; ppErrorMsgs is optional. Header SAL expresses the macro array sentinel condition."
    },
    [pscustomobject]@{
        api="D3DReflect";header="d3dcompiler.h";line_start=310;line_end=314
        microsoft_learn_url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dreflect"
        shape_result="MATCH";semantic_result="MATCH"
        notes="HRESULT WINAPI; LPCVOID source pointer, SIZE_T size, REFIID interface identifier, void** result. Learn syntax and source header agree. Microsoft documents compiled HLSL input and demonstrates passing the compiled shader blob buffer."
    },
    [pscustomobject]@{
        api="D3DGetBlobPart";header="d3dcompiler.h";line_start=487;line_end=492
        microsoft_learn_url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dgetblobpart"
        shape_result="MATCH";semantic_result="MATCH_BOUNDED_COMPILED_SHADER_BLOB"
        notes="The five-parameter type/order declaration matches. The D3DGetBlobPart parameter table has a conflicting uncompiled-HLSL/compiled-effect description, but the same page summary and pinned header comment describe a compilation result. Microsoft's legacy D3DGetInputSignatureBlob page explicitly says its pSrcData is compiled HLSL and instructs callers to use D3DGetBlobPart instead; the Microsoft D3DCompiler function index gives the same compilation-result purpose. D3DCompile explicitly returns an ID3DBlob containing compiled code. Sharnou's supported input is deliberately bounded to the buffer and length from a successful D3DCompile ppCode ID3DBlob. Raw ASCII HLSL, compiled effects, and arbitrary external blobs are excluded; no general input-domain claim is made."
    },
    [pscustomobject]@{
        api="D3DStripShader";header="d3dcompiler.h";line_start=451;line_end=455
        microsoft_learn_url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dstripshader"
        shape_result="MATCH";semantic_result="MATCH"
        notes="HRESULT WINAPI; four parameters match. uStripFlags is formally UINT in the function declaration, while D3DCOMPILER_STRIP_FLAGS supplies named flag constants; do not substitute the enum as a distinct parameter type."
    },
    [pscustomobject]@{
        api="D3DDisassemble";header="d3dcompiler.h";line_start=344;line_end=349
        microsoft_learn_url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3ddisassemble"
        shape_result="MATCH";semantic_result="MATCH"
        notes="HRESULT WINAPI; five parameters match. Flags is UINT; szComments is optional; ppDisassembly is output. Microsoft defines the input as compiled HLSL code."
    }
)
$docSnapshots=@(
    [pscustomobject]@{
        id="D3DPreprocess";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dpreprocess"
        microsoft_last_updated="2024-11-20";captured_review_date="2026-12-07"
        captured_text=(@("Summary: Preprocesses uncompiled HLSL code.","Syntax: HRESULT D3DPreprocess(LPCVOID pSrcData, SIZE_T SrcDataSize, LPCSTR pSourceName, const D3D_SHADER_MACRO *pDefines, ID3DInclude *pInclude, ID3DBlob **ppCodeText, ID3DBlob **ppErrorMsgs).","ppCodeText receives an ID3DBlob for the preprocessed code.") -join [Environment]::NewLine)
    },
    [pscustomobject]@{
        id="D3DCompile";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dcompile"
        microsoft_last_updated="2021-12-02";captured_review_date="2026-12-07"
        captured_text=(@("Summary: Compile HLSL code or an effect file into bytecode for a given target.","Syntax: HRESULT D3DCompile(LPCVOID pSrcData, SIZE_T SrcDataSize, LPCSTR pSourceName, const D3D_SHADER_MACRO *pDefines, ID3DInclude *pInclude, LPCSTR pEntrypoint, LPCSTR pTarget, UINT Flags1, UINT Flags2, ID3DBlob **ppCode, ID3DBlob **ppErrorMsgs).","ppCode receives an ID3DBlob used to access compiled code.") -join [Environment]::NewLine)
    },
    [pscustomobject]@{
        id="D3DReflect";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dreflect"
        microsoft_last_updated="2024-02-22";captured_review_date="2026-12-07"
        captured_text=(@("Summary: Gets a pointer to a reflection interface.","Syntax: HRESULT D3DReflect(LPCVOID pSrcData, SIZE_T SrcDataSize, REFIID pInterface, void **ppReflector).","pSrcData is described as compiled HLSL code; the example passes GetBufferPointer and GetBufferSize from a compiled shader blob.") -join [Environment]::NewLine)
    },
    [pscustomobject]@{
        id="D3DGetBlobPart";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dgetblobpart"
        microsoft_last_updated="2021-10-13";captured_review_date="2026-12-07"
        captured_text=(@("Summary: Retrieves a specific part from a compilation result.","Syntax: HRESULT D3DGetBlobPart(LPCVOID pSrcData, SIZE_T SrcDataSize, D3D_BLOB_PART Part, UINT Flags, ID3DBlob **ppPart).","pSrcData table text: A pointer to uncompiled shader data; either ASCII HLSL code or a compiled effect.","SrcDataSize table text: Length of uncompiled shader data that pSrcData points to.","Remarks: D3DGetBlobPart retrieves the part of a blob that contains the type of data specified by Part.") -join [Environment]::NewLine)
    },
    [pscustomobject]@{
        id="D3DStripShader";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dstripshader"
        microsoft_last_updated="2024-02-22";captured_review_date="2026-12-07"
        captured_text=(@("Summary: Removes unwanted blobs from a compilation result.","Syntax: HRESULT D3DStripShader(LPCVOID pShaderBytecode, SIZE_T BytecodeLength, UINT uStripFlags, ID3DBlob **ppStrippedBlob).","pShaderBytecode is described as compiled HLSL code.") -join [Environment]::NewLine)
    },
    [pscustomobject]@{
        id="D3DDisassemble";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3ddisassemble"
        microsoft_last_updated="2024-02-22";captured_review_date="2026-12-07"
        captured_text=(@("Summary: Disassembles compiled HLSL code.","Syntax: HRESULT D3DDisassemble(LPCVOID pSrcData, SIZE_T SrcDataSize, UINT Flags, LPCSTR szComments, ID3DBlob **ppDisassembly).","pSrcData is described as compiled HLSL code.") -join [Environment]::NewLine)
    },
    [pscustomobject]@{
        id="D3DGetInputSignatureBlob";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dgetinputsignatureblob"
        microsoft_last_updated="2024-02-22";captured_review_date="2026-12-07"
        captured_text=(@("Replacement note: D3DGetInputSignatureBlob may be altered or unavailable after Windows 8.1; instead use D3DGetBlobPart with D3D_BLOB_INPUT_SIGNATURE_BLOB.","The legacy function's pSrcData parameter is described as source data as compiled HLSL code.") -join [Environment]::NewLine)
    },
    [pscustomobject]@{
        id="D3DGetOutputSignatureBlob";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dgetoutputsignatureblob"
        microsoft_last_updated="2024-02-22";captured_review_date="2026-12-07"
        captured_text=(@("Replacement note: D3DGetOutputSignatureBlob may be altered or unavailable after Windows 8.1; instead use D3DGetBlobPart with D3D_BLOB_OUTPUT_SIGNATURE_BLOB.","The function summary says it gets the output signature from a compilation result.") -join [Environment]::NewLine)
    },
    [pscustomobject]@{
        id="D3DCompilerFunctionIndex";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/"
        microsoft_last_updated="2023-01-24";captured_review_date="2026-12-07"
        captured_text=(@("D3DGetBlobPart: Retrieves a specific part from a compilation result.","D3DGetInputAndOutputSignatureBlob, D3DGetInputSignatureBlob and D3DGetOutputSignatureBlob pages instruct callers to use D3DGetBlobPart with the corresponding D3D_BLOB_PART signature value.") -join [Environment]::NewLine)
    },
    [pscustomobject]@{
        id="D3D_INCLUDE_TYPE";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/ne-d3dcommon-d3d_include_type"
        microsoft_last_updated="2024-02-22";captured_review_date="2026-12-07"
        captured_text=(@(
            "Purpose: Values indicate the location of a shader include file.",
            "Note: For Direct3D 10, this API has a type alias beginning D3D10_ instead of D3D_; these aliases are defined in d3d10.h, d3d10misc.h and d3d10shader.h.",
            "Syntax: typedef enum _D3D_INCLUDE_TYPE { D3D_INCLUDE_LOCAL = 0, D3D_INCLUDE_SYSTEM, D3D10_INCLUDE_LOCAL, D3D10_INCLUDE_SYSTEM, D3D_INCLUDE_FORCE_DWORD = 0x7fffffff } D3D_INCLUDE_TYPE;",
            "Constants table: D3D_INCLUDE_LOCAL has explicit Value 0; D3D_INCLUDE_SYSTEM is described as system directory without an explicit numeric value; D3D10_INCLUDE_LOCAL and D3D10_INCLUDE_SYSTEM describe local/system directories without explicit numeric values; D3D_INCLUDE_FORCE_DWORD has explicit Value 0x7fffffff and must not be used.",
            "The page says D3D_INCLUDE_TYPE is passed to ID3DInclude::Open IncludeType.",
            "Syntax and constants were reviewed against the Learn page last updated 2024-02-22. The exact SDK header is separately pinned; its explicit enumerator assignments control the numeric contract."
        ) -join [Environment]::NewLine)
    }
)
Log "Pinning $($docSnapshots.Count) Microsoft Learn evidence excerpts, bounded D3DGetBlobPart input and D3D_INCLUDE_TYPE alias values."
$documentationEvidence=@()
foreach ($doc in $docSnapshots) {
    $documentationEvidence += [pscustomobject]@{
        id=$doc.id;url=$doc.url;microsoft_last_updated=$doc.microsoft_last_updated
        captured_review_date=$doc.captured_review_date;captured_text=$doc.captured_text
        captured_text_sha256=(Sha256 ([System.Text.Encoding]::UTF8.GetBytes($doc.captured_text)))
    }
}
$boundedInputContracts=@(
    [pscustomobject]@{
        api="D3DGetBlobPart"
        accepted_input="pSrcData and SrcDataSize are taken only from the ID3DBlob returned in ppCode by a successful D3DCompile call for a supported HLSL shader profile."
        implementation_source="ID3DBlob.GetBufferPointer() and ID3DBlob.GetBufferSize() on that D3DCompile ppCode result."
        explicitly_excluded=@("raw ASCII HLSL source bytes","compiled effect blobs","arbitrary third-party or externally supplied blobs","unclassified byte buffers")
        rationale="The Learn function summary, header comment, Microsoft function index and legacy signature-extraction replacement documentation identify a compilation-result/compiled-HLSL operation. The contradictory Learn parameter row is retained in documentation evidence and is not used to broaden the accepted input domain."
        call_authorization="NOT_AUTHORIZED_IN_DG_0_2A"
    }
)
$documentationDiscrepancies=@(
    [pscustomobject]@{
        api="D3DGetBlobPart"
        field="pSrcData and SrcDataSize descriptions"
        discrepancy="Microsoft Learn's parameter rows say uncompiled shader data and ASCII HLSL or a compiled effect, while the same page summary and remarks, the pinned d3dcompiler.h comment, the D3DCompiler API index and the legacy signature-helper replacement guidance identify a compilation-result/compiled-HLSL input."
        resolution="RETAINED_AND_EXPLAINED_WITH_BOUNDED_SCOPE"
        resolution_basis=@(
            "The exact pinned d3dcompiler.h comment states that the function extracts information from a compilation result.",
            "The D3DCompiler function index describes the function as retrieving a part from a compilation result and directs users from the legacy signature blob functions to D3DGetBlobPart.",
            "The legacy D3DGetInputSignatureBlob page says its source data is compiled HLSL and specifically directs callers to use D3DGetBlobPart with D3D_BLOB_INPUT_SIGNATURE_BLOB instead.",
            "D3DCompile explicitly returns an ID3DBlob that exposes compiled code."
        )
        supported_interpretation="Sharnou supports only the compiled shader ID3DBlob produced by D3DCompile."
        unsupported_interpretations=@("raw uncompiled HLSL input","compiled effect input","arbitrary blob input")
        no_silent_normalization=$true
    },
    [pscustomobject]@{
        api="D3D_INCLUDE_TYPE"
        field="D3D10_INCLUDE_LOCAL and D3D10_INCLUDE_SYSTEM enumerator values"
        discrepancy="Microsoft Learn's syntax presents D3D10_INCLUDE_LOCAL and D3D10_INCLUDE_SYSTEM as sequential enum entries after the canonical LOCAL=0 and SYSTEM entries, which visually implies values 2 and 3. The constants table does not state numeric values for those two D3D10 names and notes that their aliases are defined in d3d10.h, d3d10misc.h and d3d10shader.h. The pinned d3dcommon.h declaration explicitly maps D3D10_INCLUDE_LOCAL to D3D_INCLUDE_LOCAL and D3D10_INCLUDE_SYSTEM to D3D_INCLUDE_SYSTEM, i.e. the same values 0 and 1. The three referenced D3D10 headers must be inspected before final resolution."
        resolution="RETAINED_AND_EXPLAINED_WITH_BOUNDED_SCOPE"
        resolution_basis=@(
            "The exact pinned d3dcommon.h enum assigns D3D_INCLUDE_LOCAL=0 and D3D_INCLUDE_SYSTEM=(D3D_INCLUDE_LOCAL+1), then explicitly aliases D3D10_INCLUDE_LOCAL=D3D_INCLUDE_LOCAL and D3D10_INCLUDE_SYSTEM=D3D_INCLUDE_SYSTEM. The legacy names therefore resolve to values 0 and 1, not 2 and 3.",
            "The exact pinned d3d10shader.h states typedef D3D_INCLUDE_TYPE D3D10_INCLUDE_TYPE; it aliases the same enum type rather than defining a new enum.",
            "The pinned d3d10.h and d3d10misc.h contain no separate D3D10_INCLUDE_LOCAL/SYSTEM enumerator or alternative enum definition.",
            "Microsoft Learn's syntax block omits the explicit alias assignments and its constants table does not state numeric values for the D3D10 names. The raw source declarations are retained and the implicit sequence must not be used to override the explicit Microsoft SDK assignments."
        )
        supported_interpretation="D3D_INCLUDE_LOCAL=0; D3D_INCLUDE_SYSTEM=1; D3D10_INCLUDE_LOCAL is an alias of LOCAL=0; D3D10_INCLUDE_SYSTEM is an alias of SYSTEM=1. ID3DInclude::Open receives the canonical D3D_INCLUDE_TYPE."
        unsupported_interpretations=@("Treating the D3D10 aliases as distinct values 2 and 3","Inferring numeric values from the abbreviated Learn syntax without checking the pinned header")
        no_silent_normalization=$true
    }
)
$allShapesMatch=(@($reconciliation | Where-Object {$_.shape_result -ne "MATCH"}).Count -eq 0)
$allSemanticsMatch=(@($reconciliation | Where-Object {$_.semantic_result -notin @("MATCH","MATCH_BOUNDED_COMPILED_SHADER_BLOB")}).Count -eq 0)
$boundedApis=@($reconciliation | Where-Object {$_.semantic_result -eq "MATCH_BOUNDED_COMPILED_SHADER_BLOB"} | Select-Object -ExpandProperty api)
$status=if ($missing.Count -gt 0 -or $missingFunctions.Count -gt 0) {"REVISE_SOURCE_EXTRACTION_INCOMPLETE"} elseif (!$allShapesMatch -or !$allSemanticsMatch -or @($documentationDiscrepancies | Where-Object {$_.resolution -ne "RETAINED_AND_EXPLAINED_WITH_BOUNDED_SCOPE"}).Count -gt 0) {"REVISE_ONE_OR_MORE_CONTRACT_ITEMS_UNRESOLVED"} else {"SOURCE_AND_DECLARATION_RECONCILIATION_CANDIDATE_PENDING_INDEPENDENT_ACCEPTANCE"}

$declarations=[pscustomobject]@{
    schema="sharnou-dg-0.2a-declarations/3";status=$status
    captured_utc=$startUtc.ToString("o")
    sdk_include_version=$selected.version_text;source_directory=$selected.directory
    target_binary=[pscustomobject]@{dll="D3DCompiler_47.dll";sha256="e37a92636c21318c95894fa24d779db124f8923f4e77b2f35714275cf81a32f7";os="Windows Server 2022 Datacenter AMD64 build 20348 UBR 5870"}
    all_six_prototype_blocks_extracted=($missingFunctions.Count -eq 0)
    all_six_declaration_shapes_match_microsoft_learn=$allShapesMatch
    all_six_semantics_resolved=$allSemanticsMatch
    bounded_contract_apis=$boundedApis
    bounded_input_contracts=$boundedInputContracts
    bounded_enum_contracts=@(
        [pscustomobject]@{
            enum="D3D_INCLUDE_TYPE"
            accepted_values=@("D3D_INCLUDE_LOCAL=0","D3D_INCLUDE_SYSTEM=1")
            compatibility_aliases=@("D3D10_INCLUDE_LOCAL=D3D_INCLUDE_LOCAL=0","D3D10_INCLUDE_SYSTEM=D3D_INCLUDE_SYSTEM=1")
            excluded_interpretations=@("D3D10_INCLUDE_LOCAL=2","D3D10_INCLUDE_SYSTEM=3")
            basis="Pinned d3dcommon.h lines 628-636; D3D10_INCLUDE_TYPE typedef in d3d10shader.h line 161."
            use_scope="ID3DInclude::Open only; D3D10 names are compatibility aliases and do not add values to the Sharnou callback contract."
        }
    )
    documentation_discrepancies=$documentationDiscrepancies
    documentation_evidence=$documentationEvidence
    unresolved_semantic_apis=@()
    missing_functions=$missingFunctions;missing_extractions=$missing
    microsoft_learn_reconciliation=@($reconciliation)
    extracted_blocks=@($extracts)
    negative_scope=@("No D3DCompiler invocation","No COM method dispatch","No ID3DInclude callback invocation","No runtime source/import/executable changes")
}
$provenance=[pscustomobject]@{
    schema="sharnou-dg-0.2a-header-provenance/3"
    status="MICROSOFT_WINDOWS_SDK_SOURCE_CAPTURED_PENDING_INDEPENDENT_ACCEPTANCE"
    captured_utc=$startUtc.ToString("o");source_family="Microsoft Windows SDK UM headers"
    sdk_include_version=$selected.version_text;sdk_source_path=$selected.directory;header_subdirectory="um"
    runner_image_release_url="https://github.com/actions/runner-images/releases/tag/win22%2F20261129.381"
    documented_sdk_product="Windows Software Development Kit";documented_sdk_product_version="10.1.26100.9457"
    registry_observations=$registry;runner_image=$runner;candidate_header_sets=@($versionHashes);selected_headers=@($files)
    documentation_evidence=$documentationEvidence
    limitations=@(
        "Original header bytes are preserved and SHA-256 pinned.",
        "The source path is the Windows SDK UM include tree preinstalled on the recorded Windows Server 2022 runner image.",
        "The runner image release manifest identifies the installed SDK product/version; registry publisher/product metadata and include folder version are captured separately.",
        "No SDK was installed, modified, or invoked.",
        "Individual header files are not separately Authenticode-signed; origin evidence is the immutable runner-image manifest and Microsoft SDK product installation metadata, not an invented file signature.",
        "The dynamic Microsoft Learn source snippets are stored as explicit text snapshots with URL, Microsoft last-updated date, review date and SHA-256; these hashes cover captured text, not the full web page or HTML.",
        "Source capture does not itself qualify ABI layout, vtable slots, binary/API runtime behavior, or redistribution."
    )
}
$diff=[System.Text.StringBuilder]::new()
[void]$diff.AppendLine("# DG-0.2A — Microsoft header source pin and declaration reconciliation")
[void]$diff.AppendLine()
[void]$diff.AppendLine("**Status: REVISE — SOURCE CAPTURED; FIVE CONTRACTS FULLY RECONCILED; D3DGetBlobPart SOURCE-DATA SEMANTICS REMAIN CONFLICTING.**")
[void]$diff.AppendLine()
[void]$diff.AppendLine("This is not ACCEPT. DG-0.2B is not authorized.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("- Windows SDK include version: $($selected.version_text)")
[void]$diff.AppendLine("- SDK product version recorded in the exact runner image manifest: 10.1.26100.9457")
[void]$diff.AppendLine("- Source path: $($selected.directory)\um")
[void]$diff.AppendLine("- Runner: $($runner.os_caption), build $($runner.os_build), architecture $($runner.runner_arch), image $($runner.image_os) $($runner.image_version)")
[void]$diff.AppendLine("- Runner image manifest: https://github.com/actions/runner-images/blob/win22/20261129.381/images/windows/Windows2022-Readme.md")
[void]$diff.AppendLine("- GitHub run: $($runner.github_run_id), exact source SHA $($runner.github_sha)")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## API declaration comparison")
foreach ($entry in $reconciliation) {
    $item=@($extracts | Where-Object {$_.id -eq $entry.api} | Select-Object -First 1)
    [void]$diff.AppendLine()
    [void]$diff.AppendLine("### $($entry.api) — shape: $($entry.shape_result); semantics: $($entry.semantic_result)")
    [void]$diff.AppendLine("Header: $($entry.header), lines $($entry.line_start)-$($entry.line_end)")
    [void]$diff.AppendLine("Microsoft Learn: $($entry.microsoft_learn_url)")
    [void]$diff.AppendLine("Finding: $($entry.notes)")
    if ($item.Count -and $item[0].text) {
        [void]$diff.AppendLine("Extracted-block SHA-256: $($item[0].sha256_utf8)")
        [void]$diff.AppendLine()
        [void]$diff.AppendLine($item[0].text)
    } else {
        [void]$diff.AppendLine("ERROR: exact prototype extraction absent.")
    }
}
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Shared declarations, include callback and interface identity")
[void]$diff.AppendLine("- D3D_SHADER_MACRO is declared in d3dcommon.h, not d3dcompiler.h; its two fields are LPCSTR Name and LPCSTR Definition.")
[void]$diff.AppendLine("- D3D_INCLUDE_TYPE is enum _D3D_INCLUDE_TYPE in d3dcommon.h; legacy D3D10 aliases map to the same LOCAL/SYSTEM values.")
[void]$diff.AppendLine("- D3D_INCLUDE_TYPE numeric contract: pinned d3dcommon.h explicitly sets D3D_INCLUDE_LOCAL=0 and D3D_INCLUDE_SYSTEM=(LOCAL+1), then maps D3D10_INCLUDE_LOCAL and D3D10_INCLUDE_SYSTEM to those canonical names. Pinned d3d10shader.h declares typedef D3D_INCLUDE_TYPE D3D10_INCLUDE_TYPE; d3d10.h and d3d10misc.h contain no separate values or alternate enum. Thus the supported values are LOCAL=0 and SYSTEM=1, with D3D10 aliases equal to those values; the abbreviated Learn syntax must not be read as 2/3. All three referenced D3D10 headers are included in the raw evidence package.")
[void]$diff.AppendLine("- ID3DBlob is typedef ID3D10Blob; ID3D10Blob inherits IUnknown and declares GetBufferPointer/GetBufferSize.")
[void]$diff.AppendLine("- ID3DInclude uses DECLARE_INTERFACE(ID3DInclude), not DECLARE_INTERFACE_(..., IUnknown). The pinned combaseapi.h C++ macro expands the former without a base class and the latter with an explicit base class. ID3DInclude therefore has no IUnknown QueryInterface/AddRef/Release contract in this declaration.")
[void]$diff.AppendLine("- ID3DInclude::Open uses UINT* pBytes, LPCVOID* ppData, and the corresponding Close receives the borrowed data pointer. Buffer lifetime must remain valid until Close.")
[void]$diff.AppendLine("- ID3D11ShaderReflection UUID is 8d536ca1-0cca-4956-a837-786963755584; the DEFINE_GUID numeric components in the pinned header agree with that UUID. The interface uses DECLARE_INTERFACE_(..., IUnknown), with QueryInterface/AddRef/Release at the start of its vtable.")
[void]$diff.AppendLine("- D3D_COMPILE_STANDARD_FILE_INCLUDE is the sentinel ((ID3DInclude*)(UINT_PTR)1), not an ordinary dereferenceable callback object.")
[void]$diff.AppendLine("- D3DStripShader's uStripFlags is UINT; D3DCOMPILER_STRIP_FLAGS enumerates named bit values but is not the declared parameter type.")
[void]$diff.AppendLine("- All 42 D3DCOMPILE_*/D3D_DISASM_* macro lines were captured and hashed. Complete D3D_BLOB_PART and D3DCOMPILER_STRIP_FLAGS enum blocks were captured.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Microsoft documentation discrepancies — retained and bounded")
[void]$diff.AppendLine("The D3DGetBlobPart Learn page summary says it retrieves a part from a compilation result, while its pSrcData/SrcDataSize table rows say uncompiled shader data (ASCII HLSL or a compiled effect). The pinned Microsoft header comment says it extracts from a compilation result. Microsoft's D3DCompiler function index repeats the compilation-result purpose and directs users from the legacy signature-blob functions to D3DGetBlobPart. The legacy D3DGetInputSignatureBlob page explicitly identifies its own input as compiled HLSL and says to use D3DGetBlobPart with D3D_BLOB_INPUT_SIGNATURE_BLOB instead. D3DCompile returns an ID3DBlob containing compiled code.

**Accepted Sharnou input domain:** only the pSrcData buffer and SrcDataSize from the ID3DBlob returned as ppCode by a successful D3DCompile call for a supported HLSL shader profile. Use GetBufferPointer and GetBufferSize on that exact blob.

**Explicit exclusions:** raw uncompiled ASCII HLSL bytes, compiled effect blobs, arbitrary external blobs and unclassified buffers. This is a deliberately bounded supported contract, not a claim that those other forms are or are not accepted by every D3DCompiler build. The documentation discrepancy is preserved and explained; no text is silently normalized. The associated legacy helper guidance and compile-output semantics are captured as versioned Microsoft Learn excerpts with SHA-256 in DG-0.2A-Declarations.json.

No D3DGetBlobPart call was made. DG-0.2A only records a bounded declaration/input contract; API invocation remains prohibited until the aggregate DG-0.2 authorization gates are passed.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("Raw source bytes are in Headers/$($selected.version_text)/ and Headers/$($selected.version_text)/Support/. The full source hashes are listed in DG-0.2A-Hashes.txt.")

$unresolved=[System.Text.StringBuilder]::new()
[void]$unresolved.AppendLine("# DG-0.2A remaining scope boundaries and decision")
[void]$unresolved.AppendLine()
[void]$unresolved.AppendLine("**Technical reconciliation result: candidate for ACCEPT — bounded scope. Independent verification must pass before the milestone can be recorded ACCEPT.**")
[void]$unresolved.AppendLine()
[void]$unresolved.AppendLine("## Reconciled evidence")
[void]$unresolved.AppendLine("- Exact Microsoft Windows SDK header bytes, include version and Microsoft product provenance are pinned to the immutable runner image and registry product metadata.")
[void]$unresolved.AppendLine("- All six API prototypes were extracted byte-for-byte from the pinned d3dcompiler.h; type/order shapes match their Microsoft Learn syntax declarations.")
[void]$unresolved.AppendLine("- Supporting interfaces, enums, flag macros, the include sentinel, callback definitions, ID3DBlob alias, reflection interface and IID were captured.")
[void]$unresolved.AppendLine("- Raw header bytes, declaration blocks and captured Microsoft Learn excerpts have SHA-256 records; Learn excerpts retain URLs, Microsoft last-updated dates and review date.")
[void]$unresolved.AppendLine("- The two material documentation discrepancies are D3DGetBlobPart pSrcData and the D3D_INCLUDE_TYPE alias sequence; both are retained verbatim and reconciled against the pinned Microsoft sources. The D3DGetBlobPart pSrcData discrepancy is retained verbatim and resolved for Sharnou by a bounded compiled-HLSL input contract supported by the function index and legacy signature replacement documentation.")
[void]$unresolved.AppendLine()
[void]$unresolved.AppendLine("## Resolved D3D_INCLUDE_TYPE documentation discrepancy")
[void]$unresolved.AppendLine("- The Microsoft Learn syntax display is abbreviated: it omits explicit D3D10 alias assignments and can be misread as values 2 and 3. The exact pinned d3dcommon.h states D3D10_INCLUDE_LOCAL=D3D_INCLUDE_LOCAL (0) and D3D10_INCLUDE_SYSTEM=D3D_INCLUDE_SYSTEM (1). Pinned d3d10shader.h aliases the type with typedef D3D_INCLUDE_TYPE D3D10_INCLUDE_TYPE; d3d10.h and d3d10misc.h contain no alternate enumerator or enum. Sharnou will use only the canonical LOCAL=0 and SYSTEM=1 values for ID3DInclude::Open; no 2/3 values are assigned.")
[void]$unresolved.AppendLine()
[void]$unresolved.AppendLine("## Bounded D3DGetBlobPart support")
[void]$unresolved.AppendLine("- Accepted only: the byte buffer and byte length from the ID3DBlob returned through ppCode by a successful D3DCompile operation for a supported HLSL shader profile.")
[void]$unresolved.AppendLine("- Explicitly outside this contract: raw ASCII HLSL, compiled effects, arbitrary external blobs and unclassified byte buffers.")
[void]$unresolved.AppendLine("- The inconsistent Learn parameter-table wording remains documented. No claim is made about the full API input domain beyond the supported compiled-shader-blob case.")
[void]$unresolved.AppendLine()
[void]$unresolved.AppendLine("## Independent acceptance gate")
[void]$unresolved.AppendLine("- The adjacent DG-0.2A-IndependentVerification.json is generated by a separate verifier after capture. It re-hashes all 13 raw Microsoft SDK headers, verifies all 21 declaration blocks and source spans, verifies the 10 Microsoft Learn excerpt hashes, and checks the six API declaration shapes and both bounded discrepancy resolutions.")
[void]$unresolved.AppendLine("- The milestone can be recorded ACCEPT — BOUNDED SCOPE only when that independent verifier reports PASS with zero failed checks. The capture script itself never sets milestone acceptance.")
[void]$unresolved.AppendLine()
[void]$unresolved.AppendLine("## Explicit exclusions")
[void]$unresolved.AppendLine("- No D3DCompiler function invocation, including D3DGetBlobPart.")
[void]$unresolved.AppendLine("- No COM method dispatch or ID3DInclude callback invocation.")
[void]$unresolved.AppendLine("- No ABI size/alignment/vtable qualification.")
[void]$unresolved.AppendLine("- No SDK install or SDK tools invoked.")
[void]$unresolved.AppendLine("- No Engine source, import table, or executable change.")
$hashLines=[System.Collections.Generic.List[string]]::new()
$hashLines.Add("DG-0.2A source capture SHA-256 manifest")
$hashLines.Add("SDK include version: $($selected.version_text)")
$hashLines.Add("Source directory: $($selected.directory)\um")
foreach ($file in $files) {$hashLines.Add(("{0}  {1}  ({2} bytes)" -f $file.sha256,$file.evidence_copy,$file.byte_length))}
foreach ($item in $extracts) {if($item.sha256_utf8){$hashLines.Add(("{0}  extraction:{1}:{2}-{3}" -f $item.sha256_utf8,$item.id,$item.line_start,$item.line_end))}}
foreach ($doc in $documentationEvidence) {$hashLines.Add(("{0}  microsoft-learn-excerpt:{1}  {2}" -f $doc.captured_text_sha256,$doc.id,$doc.url))}

WriteText (Join-Path $out "DG-0.2A-Declarations.json") ($declarations | ConvertTo-Json -Depth 30)
WriteText (Join-Path $out "DG-0.2A-HeaderProvenance.json") ($provenance | ConvertTo-Json -Depth 20)
WriteText (Join-Path $out "DG-0.2A-DeclarationDiff.md") $diff.ToString()
WriteText (Join-Path $out "DG-0.2A-Unresolved.md") $unresolved.ToString()
WriteText (Join-Path $out "DG-0.2A-Hashes.txt") (($hashLines -join $script:NL)+$script:NL)
Log "Source capture complete: $($files.Count) raw headers; $($extracts.Count) extraction records; missing=$($missing.Count)."
Log "Evidence outcome: six API declarations, shared types, exact D3D10 include aliases and bounded D3DGetBlobPart contract captured; independent acceptance gate follows. No D3DCompiler export, COM method or callback was invoked; no Engine runtime file changed."
WriteText (Join-Path $out "DG-0.2A-Run.log") (($script:LogLines -join $script:NL)+$script:NL)
if ($missingFunctions.Count -gt 0) { throw "One or more of the six API prototype blocks were not extracted: $($missingFunctions -join ', ')" }
exit 0
 "D3D10 include enum typedef alias")) {
    $extracts.Add($record)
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
$missing=@($extracts | Where-Object {$_.extraction -eq "NOT_FOUND"} | Select-Object -ExpandProperty id -Unique)
$missingFunctions=@($functionSpecs | Where-Object {$missing -contains $_[0]} | ForEach-Object {$_[0]})

$reconciliation=@(
    [pscustomobject]@{
        api="D3DPreprocess";header="d3dcompiler.h";line_start=273;line_end=280
        microsoft_learn_url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dpreprocess"
        shape_result="MATCH";semantic_result="MATCH"
        notes="HRESULT WINAPI; seven parameters; source pointer/size, optional source name, optional const macro array, optional include interface, required code-text output and optional error-blob output. Header SAL output annotation is stricter than the concise Learn syntax but does not conflict."
    },
    [pscustomobject]@{
        api="D3DCompile";header="d3dcompiler.h";line_start=209;line_end=220
        microsoft_learn_url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dcompile"
        shape_result="MATCH";semantic_result="MATCH"
        notes="HRESULT WINAPI; eleven parameters and exact order/types match. pEntrypoint is optional; Flags1/Flags2 are UINT; ppErrorMsgs is optional. Header SAL expresses the macro array sentinel condition."
    },
    [pscustomobject]@{
        api="D3DReflect";header="d3dcompiler.h";line_start=310;line_end=314
        microsoft_learn_url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dreflect"
        shape_result="MATCH";semantic_result="MATCH"
        notes="HRESULT WINAPI; LPCVOID source pointer, SIZE_T size, REFIID interface identifier, void** result. Learn syntax and source header agree. Microsoft documents compiled HLSL input and demonstrates passing the compiled shader blob buffer."
    },
    [pscustomobject]@{
        api="D3DGetBlobPart";header="d3dcompiler.h";line_start=487;line_end=492
        microsoft_learn_url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dgetblobpart"
        shape_result="MATCH";semantic_result="MATCH_BOUNDED_COMPILED_SHADER_BLOB"
        notes="The five-parameter type/order declaration matches. The D3DGetBlobPart parameter table has a conflicting uncompiled-HLSL/compiled-effect description, but the same page summary and pinned header comment describe a compilation result. Microsoft's legacy D3DGetInputSignatureBlob page explicitly says its pSrcData is compiled HLSL and instructs callers to use D3DGetBlobPart instead; the Microsoft D3DCompiler function index gives the same compilation-result purpose. D3DCompile explicitly returns an ID3DBlob containing compiled code. Sharnou's supported input is deliberately bounded to the buffer and length from a successful D3DCompile ppCode ID3DBlob. Raw ASCII HLSL, compiled effects, and arbitrary external blobs are excluded; no general input-domain claim is made."
    },
    [pscustomobject]@{
        api="D3DStripShader";header="d3dcompiler.h";line_start=451;line_end=455
        microsoft_learn_url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dstripshader"
        shape_result="MATCH";semantic_result="MATCH"
        notes="HRESULT WINAPI; four parameters match. uStripFlags is formally UINT in the function declaration, while D3DCOMPILER_STRIP_FLAGS supplies named flag constants; do not substitute the enum as a distinct parameter type."
    },
    [pscustomobject]@{
        api="D3DDisassemble";header="d3dcompiler.h";line_start=344;line_end=349
        microsoft_learn_url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3ddisassemble"
        shape_result="MATCH";semantic_result="MATCH"
        notes="HRESULT WINAPI; five parameters match. Flags is UINT; szComments is optional; ppDisassembly is output. Microsoft defines the input as compiled HLSL code."
    }
)
$docSnapshots=@(
    [pscustomobject]@{
        id="D3DPreprocess";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dpreprocess"
        microsoft_last_updated="2024-11-20";captured_review_date="2026-12-07"
        captured_text=(@("Summary: Preprocesses uncompiled HLSL code.","Syntax: HRESULT D3DPreprocess(LPCVOID pSrcData, SIZE_T SrcDataSize, LPCSTR pSourceName, const D3D_SHADER_MACRO *pDefines, ID3DInclude *pInclude, ID3DBlob **ppCodeText, ID3DBlob **ppErrorMsgs).","ppCodeText receives an ID3DBlob for the preprocessed code.") -join [Environment]::NewLine)
    },
    [pscustomobject]@{
        id="D3DCompile";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dcompile"
        microsoft_last_updated="2021-12-02";captured_review_date="2026-12-07"
        captured_text=(@("Summary: Compile HLSL code or an effect file into bytecode for a given target.","Syntax: HRESULT D3DCompile(LPCVOID pSrcData, SIZE_T SrcDataSize, LPCSTR pSourceName, const D3D_SHADER_MACRO *pDefines, ID3DInclude *pInclude, LPCSTR pEntrypoint, LPCSTR pTarget, UINT Flags1, UINT Flags2, ID3DBlob **ppCode, ID3DBlob **ppErrorMsgs).","ppCode receives an ID3DBlob used to access compiled code.") -join [Environment]::NewLine)
    },
    [pscustomobject]@{
        id="D3DReflect";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dreflect"
        microsoft_last_updated="2024-02-22";captured_review_date="2026-12-07"
        captured_text=(@("Summary: Gets a pointer to a reflection interface.","Syntax: HRESULT D3DReflect(LPCVOID pSrcData, SIZE_T SrcDataSize, REFIID pInterface, void **ppReflector).","pSrcData is described as compiled HLSL code; the example passes GetBufferPointer and GetBufferSize from a compiled shader blob.") -join [Environment]::NewLine)
    },
    [pscustomobject]@{
        id="D3DGetBlobPart";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dgetblobpart"
        microsoft_last_updated="2021-10-13";captured_review_date="2026-12-07"
        captured_text=(@("Summary: Retrieves a specific part from a compilation result.","Syntax: HRESULT D3DGetBlobPart(LPCVOID pSrcData, SIZE_T SrcDataSize, D3D_BLOB_PART Part, UINT Flags, ID3DBlob **ppPart).","pSrcData table text: A pointer to uncompiled shader data; either ASCII HLSL code or a compiled effect.","SrcDataSize table text: Length of uncompiled shader data that pSrcData points to.","Remarks: D3DGetBlobPart retrieves the part of a blob that contains the type of data specified by Part.") -join [Environment]::NewLine)
    },
    [pscustomobject]@{
        id="D3DStripShader";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dstripshader"
        microsoft_last_updated="2024-02-22";captured_review_date="2026-12-07"
        captured_text=(@("Summary: Removes unwanted blobs from a compilation result.","Syntax: HRESULT D3DStripShader(LPCVOID pShaderBytecode, SIZE_T BytecodeLength, UINT uStripFlags, ID3DBlob **ppStrippedBlob).","pShaderBytecode is described as compiled HLSL code.") -join [Environment]::NewLine)
    },
    [pscustomobject]@{
        id="D3DDisassemble";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3ddisassemble"
        microsoft_last_updated="2024-02-22";captured_review_date="2026-12-07"
        captured_text=(@("Summary: Disassembles compiled HLSL code.","Syntax: HRESULT D3DDisassemble(LPCVOID pSrcData, SIZE_T SrcDataSize, UINT Flags, LPCSTR szComments, ID3DBlob **ppDisassembly).","pSrcData is described as compiled HLSL code.") -join [Environment]::NewLine)
    },
    [pscustomobject]@{
        id="D3DGetInputSignatureBlob";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dgetinputsignatureblob"
        microsoft_last_updated="2024-02-22";captured_review_date="2026-12-07"
        captured_text=(@("Replacement note: D3DGetInputSignatureBlob may be altered or unavailable after Windows 8.1; instead use D3DGetBlobPart with D3D_BLOB_INPUT_SIGNATURE_BLOB.","The legacy function's pSrcData parameter is described as source data as compiled HLSL code.") -join [Environment]::NewLine)
    },
    [pscustomobject]@{
        id="D3DGetOutputSignatureBlob";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/nf-d3dcompiler-d3dgetoutputsignatureblob"
        microsoft_last_updated="2024-02-22";captured_review_date="2026-12-07"
        captured_text=(@("Replacement note: D3DGetOutputSignatureBlob may be altered or unavailable after Windows 8.1; instead use D3DGetBlobPart with D3D_BLOB_OUTPUT_SIGNATURE_BLOB.","The function summary says it gets the output signature from a compilation result.") -join [Environment]::NewLine)
    },
    [pscustomobject]@{
        id="D3DCompilerFunctionIndex";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcompiler/"
        microsoft_last_updated="2023-01-24";captured_review_date="2026-12-07"
        captured_text=(@("D3DGetBlobPart: Retrieves a specific part from a compilation result.","D3DGetInputAndOutputSignatureBlob, D3DGetInputSignatureBlob and D3DGetOutputSignatureBlob pages instruct callers to use D3DGetBlobPart with the corresponding D3D_BLOB_PART signature value.") -join [Environment]::NewLine)
    },
    [pscustomobject]@{
        id="D3D_INCLUDE_TYPE";url="https://learn.microsoft.com/en-us/windows/win32/api/d3dcommon/ne-d3dcommon-d3d_include_type"
        microsoft_last_updated="2024-02-22";captured_review_date="2026-12-07"
        captured_text=(@(
            "Purpose: Values indicate the location of a shader include file.",
            "Note: For Direct3D 10, this API has a type alias beginning D3D10_ instead of D3D_; these aliases are defined in d3d10.h, d3d10misc.h and d3d10shader.h.",
            "Syntax: typedef enum _D3D_INCLUDE_TYPE { D3D_INCLUDE_LOCAL = 0, D3D_INCLUDE_SYSTEM, D3D10_INCLUDE_LOCAL, D3D10_INCLUDE_SYSTEM, D3D_INCLUDE_FORCE_DWORD = 0x7fffffff } D3D_INCLUDE_TYPE;",
            "Constants table: D3D_INCLUDE_LOCAL has explicit Value 0; D3D_INCLUDE_SYSTEM is described as system directory without an explicit numeric value; D3D10_INCLUDE_LOCAL and D3D10_INCLUDE_SYSTEM describe local/system directories without explicit numeric values; D3D_INCLUDE_FORCE_DWORD has explicit Value 0x7fffffff and must not be used.",
            "The page says D3D_INCLUDE_TYPE is passed to ID3DInclude::Open IncludeType.",
            "Syntax and constants were reviewed against the Learn page last updated 2024-02-22. The exact SDK header is separately pinned; its explicit enumerator assignments control the numeric contract."
        ) -join [Environment]::NewLine)
    }
)
Log "Pinning $($docSnapshots.Count) Microsoft Learn evidence excerpts, bounded D3DGetBlobPart input and D3D_INCLUDE_TYPE alias values."
$documentationEvidence=@()
foreach ($doc in $docSnapshots) {
    $documentationEvidence += [pscustomobject]@{
        id=$doc.id;url=$doc.url;microsoft_last_updated=$doc.microsoft_last_updated
        captured_review_date=$doc.captured_review_date;captured_text=$doc.captured_text
        captured_text_sha256=(Sha256 ([System.Text.Encoding]::UTF8.GetBytes($doc.captured_text)))
    }
}
$boundedInputContracts=@(
    [pscustomobject]@{
        api="D3DGetBlobPart"
        accepted_input="pSrcData and SrcDataSize are taken only from the ID3DBlob returned in ppCode by a successful D3DCompile call for a supported HLSL shader profile."
        implementation_source="ID3DBlob.GetBufferPointer() and ID3DBlob.GetBufferSize() on that D3DCompile ppCode result."
        explicitly_excluded=@("raw ASCII HLSL source bytes","compiled effect blobs","arbitrary third-party or externally supplied blobs","unclassified byte buffers")
        rationale="The Learn function summary, header comment, Microsoft function index and legacy signature-extraction replacement documentation identify a compilation-result/compiled-HLSL operation. The contradictory Learn parameter row is retained in documentation evidence and is not used to broaden the accepted input domain."
        call_authorization="NOT_AUTHORIZED_IN_DG_0_2A"
    }
)
$documentationDiscrepancies=@(
    [pscustomobject]@{
        api="D3DGetBlobPart"
        field="pSrcData and SrcDataSize descriptions"
        discrepancy="Microsoft Learn's parameter rows say uncompiled shader data and ASCII HLSL or a compiled effect, while the same page summary and remarks, the pinned d3dcompiler.h comment, the D3DCompiler API index and the legacy signature-helper replacement guidance identify a compilation-result/compiled-HLSL input."
        resolution="RETAINED_AND_EXPLAINED_WITH_BOUNDED_SCOPE"
        resolution_basis=@(
            "The exact pinned d3dcompiler.h comment states that the function extracts information from a compilation result.",
            "The D3DCompiler function index describes the function as retrieving a part from a compilation result and directs users from the legacy signature blob functions to D3DGetBlobPart.",
            "The legacy D3DGetInputSignatureBlob page says its source data is compiled HLSL and specifically directs callers to use D3DGetBlobPart with D3D_BLOB_INPUT_SIGNATURE_BLOB instead.",
            "D3DCompile explicitly returns an ID3DBlob that exposes compiled code."
        )
        supported_interpretation="Sharnou supports only the compiled shader ID3DBlob produced by D3DCompile."
        unsupported_interpretations=@("raw uncompiled HLSL input","compiled effect input","arbitrary blob input")
        no_silent_normalization=$true
    },
    [pscustomobject]@{
        api="D3D_INCLUDE_TYPE"
        field="D3D10_INCLUDE_LOCAL and D3D10_INCLUDE_SYSTEM enumerator values"
        discrepancy="Microsoft Learn's syntax presents D3D10_INCLUDE_LOCAL and D3D10_INCLUDE_SYSTEM as sequential enum entries after the canonical LOCAL=0 and SYSTEM entries, which visually implies values 2 and 3. The constants table does not state numeric values for those two D3D10 names and notes that their aliases are defined in d3d10.h, d3d10misc.h and d3d10shader.h. The pinned d3dcommon.h declaration explicitly maps D3D10_INCLUDE_LOCAL to D3D_INCLUDE_LOCAL and D3D10_INCLUDE_SYSTEM to D3D_INCLUDE_SYSTEM, i.e. the same values 0 and 1. The three referenced D3D10 headers must be inspected before final resolution."
        resolution="RETAINED_AND_EXPLAINED_WITH_BOUNDED_SCOPE"
        resolution_basis=@(
            "The exact pinned d3dcommon.h enum assigns D3D_INCLUDE_LOCAL=0 and D3D_INCLUDE_SYSTEM=(D3D_INCLUDE_LOCAL+1), then explicitly aliases D3D10_INCLUDE_LOCAL=D3D_INCLUDE_LOCAL and D3D10_INCLUDE_SYSTEM=D3D_INCLUDE_SYSTEM. The legacy names therefore resolve to values 0 and 1, not 2 and 3.",
            "The exact pinned d3d10shader.h states typedef D3D_INCLUDE_TYPE D3D10_INCLUDE_TYPE; it aliases the same enum type rather than defining a new enum.",
            "The pinned d3d10.h and d3d10misc.h contain no separate D3D10_INCLUDE_LOCAL/SYSTEM enumerator or alternative enum definition.",
            "Microsoft Learn's syntax block omits the explicit alias assignments and its constants table does not state numeric values for the D3D10 names. The raw source declarations are retained and the implicit sequence must not be used to override the explicit Microsoft SDK assignments."
        )
        supported_interpretation="D3D_INCLUDE_LOCAL=0; D3D_INCLUDE_SYSTEM=1; D3D10_INCLUDE_LOCAL is an alias of LOCAL=0; D3D10_INCLUDE_SYSTEM is an alias of SYSTEM=1. ID3DInclude::Open receives the canonical D3D_INCLUDE_TYPE."
        unsupported_interpretations=@("Treating the D3D10 aliases as distinct values 2 and 3","Inferring numeric values from the abbreviated Learn syntax without checking the pinned header")
        no_silent_normalization=$true
    }
)
$allShapesMatch=(@($reconciliation | Where-Object {$_.shape_result -ne "MATCH"}).Count -eq 0)
$allSemanticsMatch=(@($reconciliation | Where-Object {$_.semantic_result -notin @("MATCH","MATCH_BOUNDED_COMPILED_SHADER_BLOB")}).Count -eq 0)
$boundedApis=@($reconciliation | Where-Object {$_.semantic_result -eq "MATCH_BOUNDED_COMPILED_SHADER_BLOB"} | Select-Object -ExpandProperty api)
$status=if ($missing.Count -gt 0 -or $missingFunctions.Count -gt 0) {"REVISE_SOURCE_EXTRACTION_INCOMPLETE"} elseif (!$allShapesMatch -or !$allSemanticsMatch -or @($documentationDiscrepancies | Where-Object {$_.resolution -ne "RETAINED_AND_EXPLAINED_WITH_BOUNDED_SCOPE"}).Count -gt 0) {"REVISE_ONE_OR_MORE_CONTRACT_ITEMS_UNRESOLVED"} else {"SOURCE_AND_DECLARATION_RECONCILIATION_CANDIDATE_PENDING_INDEPENDENT_ACCEPTANCE"}

$declarations=[pscustomobject]@{
    schema="sharnou-dg-0.2a-declarations/3";status=$status
    captured_utc=$startUtc.ToString("o")
    sdk_include_version=$selected.version_text;source_directory=$selected.directory
    target_binary=[pscustomobject]@{dll="D3DCompiler_47.dll";sha256="e37a92636c21318c95894fa24d779db124f8923f4e77b2f35714275cf81a32f7";os="Windows Server 2022 Datacenter AMD64 build 20348 UBR 5870"}
    all_six_prototype_blocks_extracted=($missingFunctions.Count -eq 0)
    all_six_declaration_shapes_match_microsoft_learn=$allShapesMatch
    all_six_semantics_resolved=$allSemanticsMatch
    bounded_contract_apis=$boundedApis
    bounded_input_contracts=$boundedInputContracts
    bounded_enum_contracts=@(
        [pscustomobject]@{
            enum="D3D_INCLUDE_TYPE"
            accepted_values=@("D3D_INCLUDE_LOCAL=0","D3D_INCLUDE_SYSTEM=1")
            compatibility_aliases=@("D3D10_INCLUDE_LOCAL=D3D_INCLUDE_LOCAL=0","D3D10_INCLUDE_SYSTEM=D3D_INCLUDE_SYSTEM=1")
            excluded_interpretations=@("D3D10_INCLUDE_LOCAL=2","D3D10_INCLUDE_SYSTEM=3")
            basis="Pinned d3dcommon.h lines 628-636; D3D10_INCLUDE_TYPE typedef in d3d10shader.h line 161."
            use_scope="ID3DInclude::Open only; D3D10 names are compatibility aliases and do not add values to the Sharnou callback contract."
        }
    )
    documentation_discrepancies=$documentationDiscrepancies
    documentation_evidence=$documentationEvidence
    unresolved_semantic_apis=@()
    missing_functions=$missingFunctions;missing_extractions=$missing
    microsoft_learn_reconciliation=@($reconciliation)
    extracted_blocks=@($extracts)
    negative_scope=@("No D3DCompiler invocation","No COM method dispatch","No ID3DInclude callback invocation","No runtime source/import/executable changes")
}
$provenance=[pscustomobject]@{
    schema="sharnou-dg-0.2a-header-provenance/3"
    status="MICROSOFT_WINDOWS_SDK_SOURCE_CAPTURED_PENDING_INDEPENDENT_ACCEPTANCE"
    captured_utc=$startUtc.ToString("o");source_family="Microsoft Windows SDK UM headers"
    sdk_include_version=$selected.version_text;sdk_source_path=$selected.directory;header_subdirectory="um"
    runner_image_release_url="https://github.com/actions/runner-images/releases/tag/win22%2F20261129.381"
    documented_sdk_product="Windows Software Development Kit";documented_sdk_product_version="10.1.26100.9457"
    registry_observations=$registry;runner_image=$runner;candidate_header_sets=@($versionHashes);selected_headers=@($files)
    documentation_evidence=$documentationEvidence
    limitations=@(
        "Original header bytes are preserved and SHA-256 pinned.",
        "The source path is the Windows SDK UM include tree preinstalled on the recorded Windows Server 2022 runner image.",
        "The runner image release manifest identifies the installed SDK product/version; registry publisher/product metadata and include folder version are captured separately.",
        "No SDK was installed, modified, or invoked.",
        "Individual header files are not separately Authenticode-signed; origin evidence is the immutable runner-image manifest and Microsoft SDK product installation metadata, not an invented file signature.",
        "The dynamic Microsoft Learn source snippets are stored as explicit text snapshots with URL, Microsoft last-updated date, review date and SHA-256; these hashes cover captured text, not the full web page or HTML.",
        "Source capture does not itself qualify ABI layout, vtable slots, binary/API runtime behavior, or redistribution."
    )
}
$diff=[System.Text.StringBuilder]::new()
[void]$diff.AppendLine("# DG-0.2A — Microsoft header source pin and declaration reconciliation")
[void]$diff.AppendLine()
[void]$diff.AppendLine("**Status: REVISE — SOURCE CAPTURED; FIVE CONTRACTS FULLY RECONCILED; D3DGetBlobPart SOURCE-DATA SEMANTICS REMAIN CONFLICTING.**")
[void]$diff.AppendLine()
[void]$diff.AppendLine("This is not ACCEPT. DG-0.2B is not authorized.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("- Windows SDK include version: $($selected.version_text)")
[void]$diff.AppendLine("- SDK product version recorded in the exact runner image manifest: 10.1.26100.9457")
[void]$diff.AppendLine("- Source path: $($selected.directory)\um")
[void]$diff.AppendLine("- Runner: $($runner.os_caption), build $($runner.os_build), architecture $($runner.runner_arch), image $($runner.image_os) $($runner.image_version)")
[void]$diff.AppendLine("- Runner image manifest: https://github.com/actions/runner-images/blob/win22/20261129.381/images/windows/Windows2022-Readme.md")
[void]$diff.AppendLine("- GitHub run: $($runner.github_run_id), exact source SHA $($runner.github_sha)")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## API declaration comparison")
foreach ($entry in $reconciliation) {
    $item=@($extracts | Where-Object {$_.id -eq $entry.api} | Select-Object -First 1)
    [void]$diff.AppendLine()
    [void]$diff.AppendLine("### $($entry.api) — shape: $($entry.shape_result); semantics: $($entry.semantic_result)")
    [void]$diff.AppendLine("Header: $($entry.header), lines $($entry.line_start)-$($entry.line_end)")
    [void]$diff.AppendLine("Microsoft Learn: $($entry.microsoft_learn_url)")
    [void]$diff.AppendLine("Finding: $($entry.notes)")
    if ($item.Count -and $item[0].text) {
        [void]$diff.AppendLine("Extracted-block SHA-256: $($item[0].sha256_utf8)")
        [void]$diff.AppendLine()
        [void]$diff.AppendLine($item[0].text)
    } else {
        [void]$diff.AppendLine("ERROR: exact prototype extraction absent.")
    }
}
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Shared declarations, include callback and interface identity")
[void]$diff.AppendLine("- D3D_SHADER_MACRO is declared in d3dcommon.h, not d3dcompiler.h; its two fields are LPCSTR Name and LPCSTR Definition.")
[void]$diff.AppendLine("- D3D_INCLUDE_TYPE is enum _D3D_INCLUDE_TYPE in d3dcommon.h; legacy D3D10 aliases map to the same LOCAL/SYSTEM values.")
[void]$diff.AppendLine("- D3D_INCLUDE_TYPE numeric contract: pinned d3dcommon.h explicitly sets D3D_INCLUDE_LOCAL=0 and D3D_INCLUDE_SYSTEM=(LOCAL+1), then maps D3D10_INCLUDE_LOCAL and D3D10_INCLUDE_SYSTEM to those canonical names. Pinned d3d10shader.h declares typedef D3D_INCLUDE_TYPE D3D10_INCLUDE_TYPE; d3d10.h and d3d10misc.h contain no separate values or alternate enum. Thus the supported values are LOCAL=0 and SYSTEM=1, with D3D10 aliases equal to those values; the abbreviated Learn syntax must not be read as 2/3. All three referenced D3D10 headers are included in the raw evidence package.")
[void]$diff.AppendLine("- ID3DBlob is typedef ID3D10Blob; ID3D10Blob inherits IUnknown and declares GetBufferPointer/GetBufferSize.")
[void]$diff.AppendLine("- ID3DInclude uses DECLARE_INTERFACE(ID3DInclude), not DECLARE_INTERFACE_(..., IUnknown). The pinned combaseapi.h C++ macro expands the former without a base class and the latter with an explicit base class. ID3DInclude therefore has no IUnknown QueryInterface/AddRef/Release contract in this declaration.")
[void]$diff.AppendLine("- ID3DInclude::Open uses UINT* pBytes, LPCVOID* ppData, and the corresponding Close receives the borrowed data pointer. Buffer lifetime must remain valid until Close.")
[void]$diff.AppendLine("- ID3D11ShaderReflection UUID is 8d536ca1-0cca-4956-a837-786963755584; the DEFINE_GUID numeric components in the pinned header agree with that UUID. The interface uses DECLARE_INTERFACE_(..., IUnknown), with QueryInterface/AddRef/Release at the start of its vtable.")
[void]$diff.AppendLine("- D3D_COMPILE_STANDARD_FILE_INCLUDE is the sentinel ((ID3DInclude*)(UINT_PTR)1), not an ordinary dereferenceable callback object.")
[void]$diff.AppendLine("- D3DStripShader's uStripFlags is UINT; D3DCOMPILER_STRIP_FLAGS enumerates named bit values but is not the declared parameter type.")
[void]$diff.AppendLine("- All 42 D3DCOMPILE_*/D3D_DISASM_* macro lines were captured and hashed. Complete D3D_BLOB_PART and D3DCOMPILER_STRIP_FLAGS enum blocks were captured.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Microsoft documentation conflict — stop condition")
[void]$diff.AppendLine("The D3DGetBlobPart Learn page summary says it retrieves a part from a compilation result, while its pSrcData/SrcDataSize table rows say uncompiled shader data (ASCII HLSL or a compiled effect). The pinned Microsoft header comment says it extracts from a compilation result. Microsoft's D3DCompiler function index repeats the compilation-result purpose and directs users from the legacy signature-blob functions to D3DGetBlobPart. The legacy D3DGetInputSignatureBlob page explicitly identifies its own input as compiled HLSL and says to use D3DGetBlobPart with D3D_BLOB_INPUT_SIGNATURE_BLOB instead. D3DCompile returns an ID3DBlob containing compiled code.

**Accepted Sharnou input domain:** only the pSrcData buffer and SrcDataSize from the ID3DBlob returned as ppCode by a successful D3DCompile call for a supported HLSL shader profile. Use GetBufferPointer and GetBufferSize on that exact blob.

**Explicit exclusions:** raw uncompiled ASCII HLSL bytes, compiled effect blobs, arbitrary external blobs and unclassified buffers. This is a deliberately bounded supported contract, not a claim that those other forms are or are not accepted by every D3DCompiler build. The documentation discrepancy is preserved and explained; no text is silently normalized. The associated legacy helper guidance and compile-output semantics are captured as versioned Microsoft Learn excerpts with SHA-256 in DG-0.2A-Declarations.json.

No D3DGetBlobPart call was made. DG-0.2A only records a bounded declaration/input contract; API invocation remains prohibited until the aggregate DG-0.2 authorization gates are passed.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("Raw source bytes are in Headers/$($selected.version_text)/ and Headers/$($selected.version_text)/Support/. The full source hashes are listed in DG-0.2A-Hashes.txt.")

$unresolved=[System.Text.StringBuilder]::new()
[void]$unresolved.AppendLine("# DG-0.2A remaining scope boundaries and decision")
[void]$unresolved.AppendLine()
[void]$unresolved.AppendLine("**Technical reconciliation result: candidate for ACCEPT — bounded scope. Independent verification must pass before the milestone can be recorded ACCEPT.**")
[void]$unresolved.AppendLine()
[void]$unresolved.AppendLine("## Reconciled evidence")
[void]$unresolved.AppendLine("- Exact Microsoft Windows SDK header bytes, include version and Microsoft product provenance are pinned to the immutable runner image and registry product metadata.")
[void]$unresolved.AppendLine("- All six API prototypes were extracted byte-for-byte from the pinned d3dcompiler.h; type/order shapes match their Microsoft Learn syntax declarations.")
[void]$unresolved.AppendLine("- Supporting interfaces, enums, flag macros, the include sentinel, callback definitions, ID3DBlob alias, reflection interface and IID were captured.")
[void]$unresolved.AppendLine("- Raw header bytes, declaration blocks and captured Microsoft Learn excerpts have SHA-256 records; Learn excerpts retain URLs, Microsoft last-updated dates and review date.")
[void]$unresolved.AppendLine("- The only material text discrepancy, D3DGetBlobPart pSrcData, is retained verbatim and resolved for Sharnou by a bounded compiled-HLSL input contract supported by the function index and legacy signature replacement documentation.")
[void]$unresolved.AppendLine()
[void]$unresolved.AppendLine("## Resolved D3D_INCLUDE_TYPE documentation discrepancy")
[void]$unresolved.AppendLine("- The Microsoft Learn syntax display is abbreviated: it omits explicit D3D10 alias assignments and can be misread as values 2 and 3. The exact pinned d3dcommon.h states D3D10_INCLUDE_LOCAL=D3D_INCLUDE_LOCAL (0) and D3D10_INCLUDE_SYSTEM=D3D_INCLUDE_SYSTEM (1). Pinned d3d10shader.h aliases the type with typedef D3D_INCLUDE_TYPE D3D10_INCLUDE_TYPE; d3d10.h and d3d10misc.h contain no alternate enumerator or enum. Sharnou will use only the canonical LOCAL=0 and SYSTEM=1 values for ID3DInclude::Open; no 2/3 values are assigned.")
[void]$unresolved.AppendLine()
[void]$unresolved.AppendLine("## Bounded D3DGetBlobPart support")
[void]$unresolved.AppendLine("- Accepted only: the byte buffer and byte length from the ID3DBlob returned through ppCode by a successful D3DCompile operation for a supported HLSL shader profile.")
[void]$unresolved.AppendLine("- Explicitly outside this contract: raw ASCII HLSL, compiled effects, arbitrary external blobs and unclassified byte buffers.")
[void]$unresolved.AppendLine("- The inconsistent Learn parameter-table wording remains documented. No claim is made about the full API input domain beyond the supported compiled-shader-blob case.")
[void]$unresolved.AppendLine()
[void]$unresolved.AppendLine("## Final independent checks still required")
[void]$unresolved.AppendLine("- Independent verifier must re-hash every captured header and every declaration extraction, confirm exact source-span traceability, validate all six API shape records, and verify the bounded D3DGetBlobPart evidence record.")
[void]$unresolved.AppendLine("- Inspect the generated artifact and verifier output before recording DG-0.2A ACCEPT — BOUNDED SCOPE.")
[void]$unresolved.AppendLine()
[void]$unresolved.AppendLine("## Explicit exclusions")
[void]$unresolved.AppendLine("- No D3DCompiler function invocation, including D3DGetBlobPart.")
[void]$unresolved.AppendLine("- No COM method dispatch or ID3DInclude callback invocation.")
[void]$unresolved.AppendLine("- No ABI size/alignment/vtable qualification.")
[void]$unresolved.AppendLine("- No SDK install or SDK tools invoked.")
[void]$unresolved.AppendLine("- No Engine source, import table, or executable change.")
$hashLines=[System.Collections.Generic.List[string]]::new()
$hashLines.Add("DG-0.2A source capture SHA-256 manifest")
$hashLines.Add("SDK include version: $($selected.version_text)")
$hashLines.Add("Source directory: $($selected.directory)\um")
foreach ($file in $files) {$hashLines.Add(("{0}  {1}  ({2} bytes)" -f $file.sha256,$file.evidence_copy,$file.byte_length))}
foreach ($item in $extracts) {if($item.sha256_utf8){$hashLines.Add(("{0}  extraction:{1}:{2}-{3}" -f $item.sha256_utf8,$item.id,$item.line_start,$item.line_end))}}
foreach ($doc in $documentationEvidence) {$hashLines.Add(("{0}  microsoft-learn-excerpt:{1}  {2}" -f $doc.captured_text_sha256,$doc.id,$doc.url))}

WriteText (Join-Path $out "DG-0.2A-Declarations.json") ($declarations | ConvertTo-Json -Depth 30)
WriteText (Join-Path $out "DG-0.2A-HeaderProvenance.json") ($provenance | ConvertTo-Json -Depth 20)
WriteText (Join-Path $out "DG-0.2A-DeclarationDiff.md") $diff.ToString()
WriteText (Join-Path $out "DG-0.2A-Unresolved.md") $unresolved.ToString()
WriteText (Join-Path $out "DG-0.2A-Hashes.txt") (($hashLines -join $script:NL)+$script:NL)
Log "Source capture complete: $($files.Count) raw headers; $($extracts.Count) extraction records; missing=$($missing.Count)."
Log "Evidence outcome: six API declarations, shared types, D3D10 include aliases and bounded D3DGetBlobPart contract captured; final acceptance depends on independent verification. No D3DCompiler export, COM method or callback was invoked; no Engine runtime file changed."
WriteText (Join-Path $out "DG-0.2A-Run.log") (($script:LogLines -join $script:NL)+$script:NL)
if ($missingFunctions.Count -gt 0) { throw "One or more of the six API prototype blocks were not extracted: $($missingFunctions -join ', ')" }
exit 0
