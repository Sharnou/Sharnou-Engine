[CmdletBinding()]
param([string]$OutputDirectory = ".\Build\Evidence\DG-0.2B.1")

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$script:LogLines = [System.Collections.Generic.List[string]]::new()
$script:NL = [Environment]::NewLine

function Log([string]$Message) {
    $line = "[{0}] {1}" -f [DateTime]::UtcNow.ToString("o"), $Message
    $script:LogLines.Add($line)
    Write-Host $line
}
function HashBytes([byte[]]$Bytes) {
    $alg = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($alg.ComputeHash($Bytes))).Replace("-", "").ToLowerInvariant() }
    finally { $alg.Dispose() }
}
function WriteText([string]$Path,[string]$Text) {
    $parent=Split-Path -Parent $Path
    if ($parent -and !(Test-Path -LiteralPath $parent)) { New-Item -ItemType Directory -Path $parent -Force | Out-Null }
    [System.IO.File]::WriteAllText($Path,$Text,[System.Text.UTF8Encoding]::new($false))
}
function Get-Property($Object,[string]$Name) {
    $p=$Object.PSObject.Properties[$Name]
    if ($null -ne $p) { return $p.Value }
    return $null
}
function Get-FirstHeader([string]$Root,[string]$Name,[string]$PreferredFolder) {
    $all=@(Get-ChildItem -LiteralPath $Root -Filter $Name -File -Recurse -ErrorAction SilentlyContinue)
    if ($all.Count -eq 0) { return $null }
    $preferred=@($all | Where-Object {$_.FullName -match [regex]::Escape([System.IO.Path]::DirectorySeparatorChar+$PreferredFolder+[System.IO.Path]::DirectorySeparatorChar)})
    if ($preferred.Count -gt 0) { return ($preferred | Sort-Object FullName | Select-Object -First 1) }
    return ($all | Sort-Object FullName | Select-Object -First 1)
}
function Get-SourceBlock([string]$Name,[string]$Pattern,$HeaderRecords,$RawTextMap) {
    foreach ($header in $HeaderRecords) {
        $text=$RawTextMap[[string]$header.header]
        if ([string]::IsNullOrEmpty($text)) { continue }
        $m=[regex]::Match($text,$Pattern)
        if ($m.Success) {
            $prefix=$text.Substring(0,$m.Index)
            $lineStart=([regex]::Matches($prefix,[string][char]10)).Count+1
            $block=$m.Value.TrimEnd()
            $lineEnd=$lineStart+([regex]::Matches($block,[string][char]10)).Count
            $lines=$text -split "`r?`n"
            $priorStart=[Math]::Max(0,$lineStart-24)
            $priorEnd=[Math]::Max(0,$lineStart-2)
            $conditional=@()
            if($lineStart -gt 1){
                $conditional=@($lines[$priorStart..$priorEnd] | Where-Object {$_ -match '^\s*#\s*(if|ifdef|ifndef|elif|else|endif)\b'})
            }
            return [pscustomobject]@{
                id=$Name;header=$header.header;source_relative_path=$header.source_relative_path
                extraction="EXACT_REGEX_MATCH";line_start=$lineStart;line_end=$lineEnd
                conditional_context=$conditional
                text=$block;sha256_utf8=(HashBytes ([System.Text.Encoding]::UTF8.GetBytes($block)))
            }
        }
    }
    return [pscustomobject]@{
        id=$Name;header=$null;source_relative_path=$null;extraction="NOT_FOUND"
        line_start=$null;line_end=$null;text=$null;sha256_utf8=$null
    }
}
function Get-Context([string]$Name,[string]$Token,[string]$HeaderName,[string]$Text,[int]$Before=5,[int]$After=9) {
    $lines=$Text -split "\r?\n"
    $hit=-1
    for($i=0;$i -lt $lines.Length;$i++){if($lines[$i] -match $Token){$hit=$i;break}}
    if($hit -lt 0){return [pscustomobject]@{id=$Name;header=$HeaderName;extraction="NOT_FOUND";line_start=$null;line_end=$null;text=$null;sha256_utf8=$null}}
    $first=[Math]::Max(0,$hit-$Before);$last=[Math]::Min($lines.Length-1,$hit+$After)
    $raw=$lines[$first..$last] -join $script:NL
    return [pscustomobject]@{
        id=$Name;header=$HeaderName;extraction="TOKEN_CONTEXT";line_start=($first+1);line_end=($last+1)
        text=$raw;sha256_utf8=(HashBytes ([System.Text.Encoding]::UTF8.GetBytes($raw)))
    }
}

$started=[DateTime]::UtcNow
$out=[System.IO.Path]::GetFullPath($OutputDirectory)
$headersOut=Join-Path $out "Headers"
New-Item -ItemType Directory -Path $headersOut -Force | Out-Null
Log "DG-0.2B.1 source capture started; read-only Microsoft Windows SDK header inspection."
Log "No SDK installation, package restore, compiler, linker, COM call, D3DCompiler call or runtime probe."

if ($env:RUNNER_ARCH -ne "X64") { throw "B.1 requires the X64 Windows hosted runner; observed $env:RUNNER_ARCH." }
$os=Get-CimInstance -ClassName Win32_OperatingSystem
if ($os.BuildNumber -ne "20348") { throw "B.1 pins the Windows Server 2022 build 20348 runner; observed $($os.BuildNumber)." }

$pf86=[Environment]::GetEnvironmentVariable("ProgramFiles(x86)")
if ([string]::IsNullOrWhiteSpace($pf86)) { throw "ProgramFiles(x86) is not defined." }
$includeRoot=Join-Path $pf86 "Windows Kits\10\Include"
$sdkVersion="10.0.26100.0"
$sdkRoot=Join-Path $includeRoot $sdkVersion
if (!(Test-Path -LiteralPath $sdkRoot -PathType Container)) { throw "Exact SDK include version $sdkVersion is not installed in the immutable runner image." }
Log "Selected exact Windows SDK include version $sdkVersion; no other SDK version substituted."

$required=@(
    [pscustomobject]@{name="basetsd.h";folder="shared"},
    [pscustomobject]@{name="minwindef.h";folder="shared"},
    [pscustomobject]@{name="windef.h";folder="shared"},
    [pscustomobject]@{name="winnt.h";folder="shared"},
    [pscustomobject]@{name="winerror.h";folder="shared"},
    [pscustomobject]@{name="guiddef.h";folder="shared"},
    [pscustomobject]@{name="d3dcompiler.h";folder="um"},
    [pscustomobject]@{name="d3dcommon.h";folder="um"},
    [pscustomobject]@{name="d3d11shader.h";folder="um"}
)
$optionalNames=@(
    "sal.h","specstrings.h","wtypesbase.h","rpcndr.h","combaseapi.h","unknwnbase.h","unknwn.h",
    "d3d10.h","d3d10misc.h","d3d10shader.h","pshpack1.h","pshpack2.h","pshpack4.h",
    "pshpack8.h","pshpack16.h","poppack.h"
)
$selected=@()
$missingRequired=@()
foreach($item in $required){
    $file=Get-FirstHeader -Root $sdkRoot -Name $item.name -PreferredFolder $item.folder
    if($null -eq $file){$missingRequired += $item.name;Log "MISSING REQUIRED HEADER $($item.name)";continue}
    $selected += [pscustomobject]@{name=$item.name;file=$file;required=$true}
}
foreach($name in $optionalNames){
    $file=Get-FirstHeader -Root $sdkRoot -Name $name -PreferredFolder "shared"
    if($null -ne $file -and @($selected | Where-Object {$_.name -eq $name}).Count -eq 0){
        $selected += [pscustomobject]@{name=$name;file=$file;required=$false}
    }
}
if($missingRequired.Count -gt 0){throw "Required Microsoft SDK header set incomplete: $($missingRequired -join ', ')"}

$registry=@()
foreach($root in @("HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*","HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*")){
    foreach($item in @(Get-ItemProperty -Path $root -ErrorAction SilentlyContinue)){
        $display=Get-Property $item "DisplayName"
        if($display -match "Windows Software Development Kit|Windows SDK"){
            $registry += [pscustomobject]@{
                display_name=$display;display_version=(Get-Property $item "DisplayVersion")
                publisher=(Get-Property $item "Publisher");install_location=(Get-Property $item "InstallLocation")
                install_date=(Get-Property $item "InstallDate");registry_path=(Get-Property $item "PSPath")
            }
        }
    }
}
$sdkProduct=@($registry | Where-Object {$_.display_name -eq "Windows Software Development Kit - Windows 10.0.26100.9457" -and $_.publisher -eq "Microsoft Corporation"})
$runner=[pscustomobject]@{
    runner_os=$env:RUNNER_OS;runner_arch=$env:RUNNER_ARCH;image_os=$env:ImageOS;image_version=$env:ImageVersion
    github_run_id=$env:GITHUB_RUN_ID;github_run_attempt=$env:GITHUB_RUN_ATTEMPT;github_sha=$env:GITHUB_SHA;github_ref=$env:GITHUB_REF
    os_caption=$os.Caption;os_version=$os.Version;os_build=$os.BuildNumber;os_architecture=$os.OSArchitecture
    runner_image_release_url="https://github.com/actions/runner-images/releases/tag/win22%2F20261129.381"
}
if($sdkProduct.Count -lt 1){Log "WARNING: exact Microsoft SDK product registry record not found; provenance verifier will DEFER."}
else{Log "Microsoft SDK product provenance matched: $($sdkProduct[0].display_name)"}

$headerRecords=@()
$textMap=@{}
foreach($entry in $selected){
    $source=$entry.file.FullName
    $relative=$source.Substring($sdkRoot.Length).TrimStart([char]'\',[char]'/')
    $destRelative=$relative.Replace('\',[System.IO.Path]::DirectorySeparatorChar)
    $dest=Join-Path $headersOut $destRelative
    $parent=Split-Path -Parent $dest
    New-Item -ItemType Directory -Path $parent -Force | Out-Null
    $bytes=[System.IO.File]::ReadAllBytes($source)
    [System.IO.File]::WriteAllBytes($dest,$bytes)
    $record=[pscustomobject]@{
        header=$entry.name;required=$entry.required;source_relative_path=$relative
        evidence_copy=("Headers/"+$relative.Replace('\','/'));byte_length=$bytes.Length
        sha256=(HashBytes $bytes);source_reparse_point=[bool]([System.IO.File]::GetAttributes($source) -band [System.IO.FileAttributes]::ReparsePoint)
        selection_reason="Preferred SDK subdirectory $($entry.file.Directory.Name); exact file path retained."
    }
    $headerRecords += $record
    $textMap[$entry.name]=[System.IO.File]::ReadAllText($source)
    Log "PINNED $relative bytes=$($bytes.Length) sha256=$($record.sha256)"
}

$typedefNames=@(
    "CHAR","BYTE","WORD","SHORT","USHORT","INT","UINT","LONG","ULONG","DWORD","BOOL","HRESULT",
    "INT8","INT16","INT32","INT64","UINT8","UINT16","UINT32","UINT64",
    "SIZE_T","SSIZE_T","INT_PTR","UINT_PTR","LONG_PTR","ULONG_PTR","DWORD_PTR",
    "LPCSTR","LPCVOID","LPVOID","GUID"
)
$typedefRecords=@()
foreach($name in $typedefNames){
    $pattern='(?ms)\btypedef\b(?:(?!;).)*?\b'+[regex]::Escape($name)+'\b(?:(?!;).)*?;'
    $record=Get-SourceBlock -Name $name -Pattern $pattern -HeaderRecords $headerRecords -RawTextMap $textMap
    $typedefRecords += $record
    if($record.extraction -eq "NOT_FOUND"){Log "UNRESOLVED TYPEDEF $name"}else{Log "EXTRACTED TYPEDEF $name from $($record.header) lines $($record.line_start)-$($record.line_end)"}
}

$specialSpecs=@(
    [pscustomobject]@{id="GUID_struct";pattern='(?ms)\btypedef\s+struct\s+_GUID\s*\{.*?\}\s*GUID\s*;'},
    [pscustomobject]@{id="D3D_SHADER_MACRO";pattern='(?ms)\btypedef\s+struct\s+_?D3D_SHADER_MACRO\s*\{.*?\}\s*D3D_SHADER_MACRO\s*;'},
    [pscustomobject]@{id="D3D_BLOB_PART";pattern='(?ms)\btypedef\s+enum\s+D3D_BLOB_PART\s*\{.*?\}\s*D3D_BLOB_PART\s*;'},
    [pscustomobject]@{id="D3D_INCLUDE_TYPE";pattern='(?ms)\btypedef\s+enum\s+_D3D_INCLUDE_TYPE\s*\{.*?\}\s*D3D_INCLUDE_TYPE\s*;'},
    [pscustomobject]@{id="D3DCOMPILER_STRIP_FLAGS";pattern='(?ms)\btypedef\s+enum\s+D3DCOMPILER_STRIP_FLAGS\s*\{.*?\}\s*D3DCOMPILER_STRIP_FLAGS\s*;'}
)
$specialRecords=@()
foreach($spec in $specialSpecs){
    $record=Get-SourceBlock -Name $spec.id -Pattern $spec.pattern -HeaderRecords $headerRecords -RawTextMap $textMap
    $specialRecords += $record
    if($record.extraction -eq "NOT_FOUND"){Log "UNRESOLVED SPECIAL DECLARATION $($spec.id)"}else{Log "EXTRACTED SPECIAL $($spec.id) from $($record.header) lines $($record.line_start)-$($record.line_end)"}
}

$functionSpecs=@(
    [pscustomobject]@{id="D3DPreprocess";pattern='(?ms)HRESULT\s+WINAPI\s+D3DPreprocess\s*\(.*?\)\s*;'},
    [pscustomobject]@{id="D3DCompile";pattern='(?ms)HRESULT\s+WINAPI\s+D3DCompile\s*\(.*?\)\s*;'},
    [pscustomobject]@{id="D3DReflect";pattern='(?ms)HRESULT\s+WINAPI\s+D3DReflect\s*\(.*?\)\s*;'},
    [pscustomobject]@{id="D3DGetBlobPart";pattern='(?ms)HRESULT\s+WINAPI\s+D3DGetBlobPart\s*\(.*?\)\s*;'},
    [pscustomobject]@{id="D3DStripShader";pattern='(?ms)HRESULT\s+WINAPI\s+D3DStripShader\s*\(.*?\)\s*;'},
    [pscustomobject]@{id="D3DDisassemble";pattern='(?ms)HRESULT\s+WINAPI\s+D3DDisassemble\s*\(.*?\)\s*;'}
)
$functionRecords=@()
foreach($spec in $functionSpecs){
    $record=Get-SourceBlock -Name $spec.id -Pattern $spec.pattern -HeaderRecords $headerRecords -RawTextMap $textMap
    $functionRecords += $record
    if($record.extraction -eq "NOT_FOUND"){Log "UNRESOLVED API PROTOTYPE $($spec.id)"}else{Log "EXTRACTED API PROTOTYPE $($spec.id) from $($record.header) lines $($record.line_start)-$($record.line_end)"}
}

$refiidRecord=Get-SourceBlock -Name "REFIID_C_AND_CPP_FORMS" -Pattern '(?ms)#ifndef _REFIID_DEFINED\s*#define _REFIID_DEFINED\s*#ifdef __cplusplus\s*#define REFIID const IID &\s*#else\s*#define REFIID const IID \* __MIDL_CONST\s*#endif\s*#endif' -HeaderRecords $headerRecords -RawTextMap $textMap
$packRecords=@()
foreach($header in $headerRecords){
    $source=$textMap[[string]$header.header]
    if([string]::IsNullOrEmpty($source)){continue}
    $lines=$source -split "\r?\n"
    for($i=0;$i -lt $lines.Length;$i++){
        if($lines[$i] -match '^\s*#\s*pragma\s+pack|^\s*#\s*include\s*[<"].*(?:pshpack|poppack)|\bDECLSPEC_ALIGN\s*\(|__declspec\s*\(\s*align'){
            $first=[Math]::Max(0,$i-2);$last=[Math]::Min($lines.Length-1,$i+2)
            $raw=$lines[$first..$last] -join $script:NL
            $packRecords += [pscustomobject]@{
                header=$header.header;line_start=($first+1);line_end=($last+1);directive_line=($i+1)
                text=$raw;sha256_utf8=(HashBytes ([System.Text.Encoding]::UTF8.GetBytes($raw)))
            }
        }
    }
}
Log "Captured $($packRecords.Count) packing/alignment directive contexts."

$docs=@(
    [pscustomobject]@{
        id="Windows-LLP64-Abstract-Data-Model"
        url="https://learn.microsoft.com/en-us/windows/win32/winprog64/abstract-data-models"
        last_updated="2022-03-25"
        rule_summary="The Microsoft 64-bit Windows data model is LLP64: pointers and pointer-precision types are 64-bit, while ordinary int and long remain 32-bit. This is a paraphrased rule summary, not a verbatim quotation."
        verified_excerpt="only pointers expand to 64 bits; all other basic data types (integer and long) remain 32 bits in length."
    },
    [pscustomobject]@{
        id="Microsoft-x64-Type-and-Storage-Layout"
        url="https://learn.microsoft.com/en-us/cpp/build/x64-software-conventions?view=msvc-170"
        last_updated="2025-06-25"
        rule_summary="The Microsoft x64 scalar table assigns 1 byte to char/unsigned char, 2 bytes to short/unsigned short, 4 bytes to int/long and unsigned variants, and 8 bytes to __int64 and pointers. Enums are 32-bit integers. Aggregate alignment is the maximum member alignment; members are aligned individually and total size is a multiple of aggregate alignment. Paraphrased summary, not verbatim quotation."
        verified_excerpt="Enums are constant integers and are treated as 32-bit integers."
    },
    [pscustomobject]@{
        id="Microsoft-x64-Struct-Pack-Default"
        url="https://learn.microsoft.com/en-us/cpp/build/reference/zp-struct-member-alignment?view=msvc-170"
        last_updated="2025-10-03"
        rule_summary="Microsoft documents /Zp16 as the x64 default, says Windows SDK headers assume platform-default alignment and warns against changing it with /Zp or #pragma pack. Member alignment is limited by the pack boundary. Paraphrased summary, not verbatim quotation."
        verified_excerpt="16 | Packs structures on 16-byte boundaries (default for x64 and ARM64EC)."
    },
    [pscustomobject]@{
        id="MSVC-Char-Signed-By-Default"
        url="https://learn.microsoft.com/en-us/cpp/c-language/data-type-specifiers-and-equivalents?view=msvc-170"
        last_updated="2021-08-03"
        rule_summary="Microsoft C/C++ documentation treats plain char as signed by default and equates char with signed char, unless the /J option changes the default."
        verified_excerpt="It also assumes that the char type is signed by default. Throughout this documentation, char is equivalent to signed char."
    },
    [pscustomobject]@{
        id="MSVC-J-Char-Unsigned-Override"
        url="https://learn.microsoft.com/en-us/cpp/build/reference/j-default-char-type-is-unsigned?view=msvc-170"
        last_updated="2021-08-03"
        rule_summary="Microsoft documents /J as the option that changes default char from signed char to unsigned char; B.1 excludes this non-default override."
        verified_excerpt="Changes the default char type from signed char to unsigned char"
    }
)
foreach($doc in $docs){
    $doc | Add-Member -NotePropertyName summary_sha256 -NotePropertyValue (HashBytes ([System.Text.Encoding]::UTF8.GetBytes($doc.rule_summary)))
    $doc | Add-Member -NotePropertyName verified_excerpt_sha256 -NotePropertyValue (HashBytes ([System.Text.Encoding]::UTF8.GetBytes($doc.verified_excerpt)))
}
Log "Pinned five first-party Microsoft LLP64/x64 layout, packing and char-signedness rule excerpts."

$scalarSpecs=@(
    @{name="CHAR";canonical="char";width=1;signedness="signed by default under MSVC; /J override to unsigned explicitly excluded by B.1 baseline";alignment=1},
    @{name="BYTE";canonical="unsigned char";width=1;signedness="unsigned";alignment=1},
    @{name="WORD";canonical="unsigned short";width=2;signedness="unsigned";alignment=2},
    @{name="SHORT";canonical="short";width=2;signedness="signed";alignment=2},
    @{name="USHORT";canonical="unsigned short";width=2;signedness="unsigned";alignment=2},
    @{name="INT";canonical="int";width=4;signedness="signed";alignment=4},
    @{name="UINT";canonical="unsigned int";width=4;signedness="unsigned";alignment=4},
    @{name="LONG";canonical="long";width=4;signedness="signed";alignment=4},
    @{name="ULONG";canonical="unsigned long";width=4;signedness="unsigned";alignment=4},
    @{name="DWORD";canonical="unsigned long";width=4;signedness="unsigned";alignment=4},
    @{name="BOOL";canonical="int";width=4;signedness="signed";alignment=4},
    @{name="HRESULT";canonical="LONG";width=4;signedness="signed";alignment=4},
    @{name="INT8";canonical="signed char";width=1;signedness="signed";alignment=1},
    @{name="INT16";canonical="short";width=2;signedness="signed";alignment=2},
    @{name="INT32";canonical="int";width=4;signedness="signed";alignment=4},
    @{name="INT64";canonical="__int64";width=8;signedness="signed";alignment=8},
    @{name="UINT8";canonical="unsigned char";width=1;signedness="unsigned";alignment=1},
    @{name="UINT16";canonical="unsigned short";width=2;signedness="unsigned";alignment=2},
    @{name="UINT32";canonical="unsigned int";width=4;signedness="unsigned";alignment=4},
    @{name="UINT64";canonical="unsigned __int64";width=8;signedness="unsigned";alignment=8},
    @{name="SIZE_T";canonical="ULONG_PTR";width=8;signedness="unsigned";alignment=8},
    @{name="SSIZE_T";canonical="LONG_PTR";width=8;signedness="signed";alignment=8},
    @{name="INT_PTR";canonical="__int64";width=8;signedness="signed";alignment=8},
    @{name="UINT_PTR";canonical="unsigned __int64";width=8;signedness="unsigned";alignment=8},
    @{name="LONG_PTR";canonical="__int64";width=8;signedness="signed";alignment=8},
    @{name="ULONG_PTR";canonical="unsigned __int64";width=8;signedness="unsigned";alignment=8},
    @{name="DWORD_PTR";canonical="ULONG_PTR";width=8;signedness="unsigned";alignment=8},
    @{name="LPCSTR";canonical="pointer to const CHAR";width=8;signedness="pointer";alignment=8},
    @{name="LPCVOID";canonical="pointer to const void";width=8;signedness="pointer";alignment=8},
    @{name="LPVOID";canonical="pointer to void";width=8;signedness="pointer";alignment=8},
    @{name="GUID";canonical="struct _GUID";width=16;signedness="aggregate";alignment=4}
)
$scalarRecords=@()
foreach($spec in $scalarSpecs){
    $source=@($typedefRecords | Where-Object {$_.id -eq $spec.name} | Select-Object -First 1)
    $scalarRecords += [pscustomobject]@{
        name=$spec.name;canonical_type=$spec.canonical;width_bytes=$spec.width;signedness=$spec.signedness
        alignment_bytes=$spec.alignment;source_evidence_found=($source.Count -gt 0 -and $source[0].extraction -eq "EXACT_REGEX_MATCH")
        source_header=$(if($source.Count -gt 0){$source[0].header}else{$null})
        source_block_sha256=$(if($source.Count -gt 0){$source[0].sha256_utf8}else{$null})
        conditional_context=$(if($source.Count -gt 0){$source[0].conditional_context}else{@()})
    }
}

$layouts=@(
    [pscustomobject]@{
        type="GUID";source_declaration="GUID_struct";size_bytes=16;alignment_bytes=4
        pack_boundary_assumption=16;internal_padding_bytes=0;tail_padding_bytes=0
        members=@(
            [pscustomobject]@{name="Data1";declared_type="unsigned long";signedness="unsigned";size_bytes=4;alignment_bytes=4;offset_bytes=0;padding_before=0},
            [pscustomobject]@{name="Data2";declared_type="unsigned short";signedness="unsigned";size_bytes=2;alignment_bytes=2;offset_bytes=4;padding_before=0},
            [pscustomobject]@{name="Data3";declared_type="unsigned short";signedness="unsigned";size_bytes=2;alignment_bytes=2;offset_bytes=6;padding_before=0},
            [pscustomobject]@{name="Data4";declared_type="unsigned char[8]";signedness="unsigned";size_bytes=8;alignment_bytes=1;offset_bytes=8;padding_before=0}
        )
        derivation="Offsets are sequentially aligned to each member alignment. Aggregate alignment is max(4,2,2,1)=4. Raw member end is byte 16, already divisible by 4; no tail padding."
    },
    [pscustomobject]@{
        type="D3D_SHADER_MACRO";source_declaration="D3D_SHADER_MACRO";size_bytes=16;alignment_bytes=8
        pack_boundary_assumption=16;internal_padding_bytes=0;tail_padding_bytes=0
        members=@(
            [pscustomobject]@{name="Name";declared_type="LPCSTR";signedness="pointer to const CHAR";size_bytes=8;alignment_bytes=8;offset_bytes=0;padding_before=0},
            [pscustomobject]@{name="Definition";declared_type="LPCSTR";signedness="pointer to const CHAR";size_bytes=8;alignment_bytes=8;offset_bytes=8;padding_before=0}
        )
        derivation="Both members are 8-byte pointers. Aggregate alignment is 8; both offsets are naturally aligned and raw end 16 is divisible by 8; no padding."
    }
)

$enumContracts=@(
    [pscustomobject]@{
        name="D3D_BLOB_PART";size_bytes=4;alignment_bytes=4;signedness="signed 32-bit int";basis="Microsoft x64 ABI enum representation."
        source_block="D3D_BLOB_PART"
        values=@(
            [pscustomobject]@{name="D3D_BLOB_INPUT_SIGNATURE_BLOB";value=0;expression="implicit initial enumerator"},
            [pscustomobject]@{name="D3D_BLOB_OUTPUT_SIGNATURE_BLOB";value=1;expression="implicit successor"},
            [pscustomobject]@{name="D3D_BLOB_INPUT_AND_OUTPUT_SIGNATURE_BLOB";value=2;expression="implicit successor"},
            [pscustomobject]@{name="D3D_BLOB_PATCH_CONSTANT_SIGNATURE_BLOB";value=3;expression="implicit successor"},
            [pscustomobject]@{name="D3D_BLOB_ALL_SIGNATURE_BLOB";value=4;expression="implicit successor"},
            [pscustomobject]@{name="D3D_BLOB_DEBUG_INFO";value=5;expression="implicit successor"},
            [pscustomobject]@{name="D3D_BLOB_LEGACY_SHADER";value=6;expression="implicit successor"},
            [pscustomobject]@{name="D3D_BLOB_XNA_PREPASS_SHADER";value=7;expression="implicit successor"},
            [pscustomobject]@{name="D3D_BLOB_XNA_SHADER";value=8;expression="implicit successor"},
            [pscustomobject]@{name="D3D_BLOB_PDB";value=9;expression="implicit successor"},
            [pscustomobject]@{name="D3D_BLOB_PRIVATE_DATA";value=10;expression="implicit successor"},
            [pscustomobject]@{name="D3D_BLOB_ROOT_SIGNATURE";value=11;expression="implicit successor"},
            [pscustomobject]@{name="D3D_BLOB_DEBUG_NAME";value=12;expression="implicit successor"},
            [pscustomobject]@{name="D3D_BLOB_TEST_ALTERNATE_SHADER";value=32768;expression="0x8000"},
            [pscustomobject]@{name="D3D_BLOB_TEST_COMPILE_DETAILS";value=32769;expression="implicit successor"},
            [pscustomobject]@{name="D3D_BLOB_TEST_COMPILE_PERF";value=32770;expression="implicit successor"},
            [pscustomobject]@{name="D3D_BLOB_TEST_COMPILE_REPORT";value=32771;expression="implicit successor"}
        )
    },
    [pscustomobject]@{
        name="D3D_INCLUDE_TYPE";size_bytes=4;alignment_bytes=4;signedness="signed 32-bit int";basis="Microsoft x64 ABI enum representation."
        source_block="D3D_INCLUDE_TYPE"
        values=@(
            [pscustomobject]@{name="D3D_INCLUDE_LOCAL";value=0;expression="0"},
            [pscustomobject]@{name="D3D_INCLUDE_SYSTEM";value=1;expression="(D3D_INCLUDE_LOCAL + 1)"},
            [pscustomobject]@{name="D3D10_INCLUDE_LOCAL";value=0;expression="D3D_INCLUDE_LOCAL";alias_of="D3D_INCLUDE_LOCAL"},
            [pscustomobject]@{name="D3D10_INCLUDE_SYSTEM";value=1;expression="D3D_INCLUDE_SYSTEM";alias_of="D3D_INCLUDE_SYSTEM"},
            [pscustomobject]@{name="D3D_INCLUDE_FORCE_DWORD";value=2147483647;expression="0x7fffffff"}
        )
    },
    [pscustomobject]@{
        name="D3DCOMPILER_STRIP_FLAGS";size_bytes=4;alignment_bytes=4;signedness="signed 32-bit int";basis="Microsoft x64 ABI enum representation."
        source_block="D3DCOMPILER_STRIP_FLAGS"
        values=@(
            [pscustomobject]@{name="D3DCOMPILER_STRIP_REFLECTION_DATA";value=1;expression="0x00000001"},
            [pscustomobject]@{name="D3DCOMPILER_STRIP_DEBUG_INFO";value=2;expression="0x00000002"},
            [pscustomobject]@{name="D3DCOMPILER_STRIP_TEST_BLOBS";value=4;expression="0x00000004"},
            [pscustomobject]@{name="D3DCOMPILER_STRIP_PRIVATE_DATA";value=8;expression="0x00000008"},
            [pscustomobject]@{name="D3DCOMPILER_STRIP_ROOT_SIGNATURE";value=16;expression="0x00000010"},
            [pscustomobject]@{name="D3DCOMPILER_STRIP_FORCE_DWORD";value=2147483647;expression="0x7fffffff"}
        )
        function_parameter_note="D3DStripShader declares uStripFlags as UINT, not D3DCOMPILER_STRIP_FLAGS."
    }
)

$typedefMissing=@($typedefRecords | Where-Object {$_.extraction -eq "NOT_FOUND"} | Select-Object -ExpandProperty id)
$specialMissing=@($specialRecords | Where-Object {$_.extraction -eq "NOT_FOUND"} | Select-Object -ExpandProperty id)
$functionMissing=@($functionRecords | Where-Object {$_.extraction -eq "NOT_FOUND"} | Select-Object -ExpandProperty id)
$layoutSourcesComplete=($typedefMissing.Count -eq 0 -and $specialMissing.Count -eq 0 -and $functionMissing.Count -eq 0 -and $refiidRecord.extraction -ne "NOT_FOUND" -and @($scalarRecords | Where-Object {!$_.source_evidence_found}).Count -eq 0)
$typeDefinitions=[pscustomobject]@{
    schema="sharnou-dg-0.2b1-type-definitions/1";status=$(if($layoutSourcesComplete){"SOURCE_CAPTURED_PENDING_INDEPENDENT_VERIFICATION"}else{"SOURCE_CAPTURE_INCOMPLETE"})
    source_sha=$env:GITHUB_SHA;sdk_include_version=$sdkVersion
    target_platform="Windows Server 2022 AMD64; LLP64; 64-bit pointers"
    plain_char_contract="CHAR is typedef char; Microsoft C/C++ treats plain char as signed by default (equivalent to signed char). The /J option changes it to unsigned char; B.1 fixes the default-signed baseline and explicitly excludes /J."
    scalar_types=$scalarRecords;typedef_source_blocks=@($typedefRecords)
    special_declarations=@($specialRecords);function_declarations=@($functionRecords);refiid_source_context=$refiidRecord
    pointer_forms=@(
        [pscustomobject]@{spelling="LPCVOID";resolved_form="const void *";width_bytes=8;alignment_bytes=8;source_api_ids=@("D3DPreprocess","D3DCompile","D3DReflect","D3DGetBlobPart","D3DStripShader","D3DDisassemble")},
        [pscustomobject]@{spelling="LPCSTR";resolved_form="const CHAR *";width_bytes=8;alignment_bytes=8;source_api_ids=@("D3DPreprocess","D3DCompile","D3DDisassemble")},
        [pscustomobject]@{spelling="CONST D3D_SHADER_MACRO*";resolved_form="pointer to const D3D_SHADER_MACRO";width_bytes=8;alignment_bytes=8;source_api_ids=@("D3DPreprocess","D3DCompile")},
        [pscustomobject]@{spelling="ID3DInclude*";resolved_form="interface pointer";width_bytes=8;alignment_bytes=8;source_api_ids=@("D3DPreprocess","D3DCompile")},
        [pscustomobject]@{spelling="ID3DBlob**";resolved_form="pointer to interface pointer";width_bytes=8;alignment_bytes=8;source_api_ids=@("D3DPreprocess","D3DCompile","D3DDisassemble","D3DStripShader","D3DGetBlobPart")},
        [pscustomobject]@{spelling="void**";resolved_form="pointer to void pointer";width_bytes=8;alignment_bytes=8;source_api_ids=@("D3DReflect")},
        [pscustomobject]@{spelling="REFIID";resolved_form="C++ const IID reference / C const IID pointer";width_bytes=8;alignment_bytes=8;source_api_ids=@("D3DReflect")}
    )
    enum_contracts=$enumContracts
    missing_typedefs=$typedefMissing;missing_special_declarations=$specialMissing
    no_compiler_probe=$true;no_runtime_calls=$true
}
$layoutCalculations=[pscustomobject]@{
    schema="sharnou-dg-0.2b1-layout-calculations/1";status=$(if($layoutSourcesComplete){"CALCULATED_PENDING_INDEPENDENT_VERIFICATION"}else{"CALCULATION_SOURCE_INCOMPLETE"})
    architecture="AMD64";data_model="LLP64";pointer_bytes=8;long_bytes=4;int_bytes=4
    enum_bytes=4;enum_alignment_bytes=4;enum_signedness="signed 32-bit int"
    by_value_aggregate_types=@();by_value_aggregate_analysis="The six captured WINAPI prototypes contain no GUID or D3D_SHADER_MACRO aggregate passed or returned by value; D3D_SHADER_MACRO appears through CONST D3D_SHADER_MACRO*, and result interfaces appear through pointer-to-pointer or void** forms."
    by_value_analysis_source_api_ids=@("D3DPreprocess","D3DCompile","D3DReflect","D3DGetBlobPart","D3DStripShader","D3DDisassemble")
    default_x64_pack_boundary=16;pack_source="Microsoft /Zp page; Windows SDK assumes platform-default packing."
    layout_rule_summary="For x64 aggregates, aggregate alignment is max member alignment; each member is placed at its natural alignment subject to active packing; final size is a multiple of aggregate alignment."
    structs=$layouts;enum_contracts=$enumContracts
    limitations=@("No compiler-generated sizeof/offsetof output was used.","The derived layouts are bounded to the exact GUID and D3D_SHADER_MACRO declarations in the pinned SDK source.","Any unsupported pack directive or altered compilation packing setting is outside this contract and requires DEFER.")
}
$provenance=[pscustomobject]@{
    schema="sharnou-dg-0.2b1-source-provenance/1";status="MICROSOFT_SDK_SOURCE_CAPTURED"
    captured_utc=$started.ToString("o");sdk_include_version=$sdkVersion
    sdk_product_registry=$registry;matched_microsoft_sdk_product=$sdkProduct
    runner_image=$runner;runner_image_release_url="https://github.com/actions/runner-images/releases/tag/win22%2F20261129.381"
    selected_headers=$headerRecords;packing_directives=$packRecords
    microsoft_rule_summaries=@($docs | ForEach-Object {
        [pscustomobject]@{id=$_.id;url=$_.url;last_updated=$_.last_updated;rule_summary=$_.rule_summary;rule_summary_sha256=$_.summary_sha256;verified_excerpt=$_.verified_excerpt;verified_excerpt_sha256=$_.verified_excerpt_sha256}
    })
    source_capture_limits=@(
        "Header files are captured from the preinstalled Microsoft Windows SDK include tree; no SDK was installed or modified.",
        "Raw source bytes and SHA-256 are preserved. Individual headers are not separately Authenticode-signed.",
        "The x64 default /Zp16 rule is taken from Microsoft's platform-specific /Zp documentation; generic older documentation can state a different default for other targets. Target aggregates in this bounded scope have maximum natural member alignment of 8 or less.",
        "No C/C++ compiler, linker, C++ shim, COM method or API function was invoked."
    )
}
$diff=[System.Text.StringBuilder]::new()
[void]$diff.AppendLine("# DG-0.2B.1 — source and primitive-layout capture")
[void]$diff.AppendLine()
[void]$diff.AppendLine("**Status:** SOURCE-CAPTURE CANDIDATE; independent layout verification pending. This is not ACCEPT.")
[void]$diff.AppendLine("Source SHA: $env:GITHUB_SHA")
[void]$diff.AppendLine("SDK include: $sdkVersion; runner OS: $($os.Caption) build $($os.BuildNumber), architecture $($env:RUNNER_ARCH)")
[void]$diff.AppendLine("Pinned headers: $($headerRecords.Count); required source declarations missing: $($typedefMissing.Count+$specialMissing.Count)")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Type graph and source declarations")
foreach($record in $typedefRecords){
    [void]$diff.AppendLine()
    [void]$diff.AppendLine("### $($record.id)")
    if($record.extraction -eq "NOT_FOUND"){[void]$diff.AppendLine("NOT FOUND in captured Microsoft headers.")}
    else{[void]$diff.AppendLine("Header $($record.header), lines $($record.line_start)-$($record.line_end), SHA-256 $($record.sha256_utf8)");[void]$diff.AppendLine($record.text)}
}
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Special declarations")
foreach($record in $specialRecords){
    [void]$diff.AppendLine()
    [void]$diff.AppendLine("### $($record.id)")
    if($record.extraction -eq "NOT_FOUND"){[void]$diff.AppendLine("NOT FOUND.")}
    else{[void]$diff.AppendLine("Header $($record.header), lines $($record.line_start)-$($record.line_end), SHA-256 $($record.sha256_utf8)");[void]$diff.AppendLine($record.text)}
}
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Struct layout calculations")
foreach($layout in $layouts){
    [void]$diff.AppendLine()
    [void]$diff.AppendLine("### $($layout.type): size $($layout.size_bytes), alignment $($layout.alignment_bytes)")
    foreach($member in $layout.members){[void]$diff.AppendLine("- $($member.name): $($member.declared_type), offset $($member.offset_bytes), size $($member.size_bytes), alignment $($member.alignment_bytes), padding-before $($member.padding_before)")}
    [void]$diff.AppendLine($layout.derivation)
}
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Packing and alignment")
[void]$diff.AppendLine("Microsoft x64 platform documentation states the default /Zp boundary is 16 and that Windows SDK headers assume platform-default alignment. All relevant pragma/align source contexts are in SourceProvenance.json. The two derived aggregates have natural maximum field alignments of 4 and 8, so their computed member offsets/total sizes are not enlarged by a 16-byte cap.")
[void]$diff.AppendLine()
[void]$diff.AppendLine("## Microsoft source rule summaries")
foreach($doc in $docs){[void]$diff.AppendLine("- $($doc.id) — $($doc.url), last updated $($doc.last_updated), summary SHA-256 $($doc.summary_sha256), exact excerpt SHA-256 $($doc.verified_excerpt_sha256)")}
[void]$diff.AppendLine()
[void]$diff.AppendLine("No function call frames, vtable offsets, API invocation or runtime behavior is qualified by B.1.")

$unresolved=[System.Text.StringBuilder]::new()
[void]$unresolved.AppendLine("# DG-0.2B.1 unresolved items")
[void]$unresolved.AppendLine()
if($layoutSourcesComplete){[void]$unresolved.AppendLine("Source capture complete; independent source/layout verification is still required before acceptance.")}else{[void]$unresolved.AppendLine("**Disposition: REVISE / DEFER.** Source capture is incomplete; missing declarations prevent acceptance.")}
[void]$unresolved.AppendLine()
[void]$unresolved.AppendLine("Missing typedefs: $($typedefMissing -join ', ')")
[void]$unresolved.AppendLine("Missing special declarations: $($specialMissing -join ', ')")
if($refiidRecord.extraction -eq "NOT_FOUND"){[void]$unresolved.AppendLine("REFIID C/C++ conditional source form was not captured.")}
if($sdkProduct.Count -lt 1){[void]$unresolved.AppendLine("Exact Microsoft SDK registry product provenance is not independently established.")}
[void]$unresolved.AppendLine()
[void]$unresolved.AppendLine("No ABI call frame, vtable, runtime API behavior, OS compatibility, redistribution or loader safety is claimed.")
[void]$unresolved.AppendLine()

$hashLines=[System.Collections.Generic.List[string]]::new()
$hashLines.Add("DG-0.2B.1 raw source and extraction SHA-256 manifest")
$hashLines.Add("SDK include: $sdkVersion")
foreach($header in $headerRecords){$hashLines.Add(("{0}  {1}  ({2} bytes)" -f $header.sha256,$header.evidence_copy,$header.byte_length))}
foreach($record in $typedefRecords){if($record.sha256_utf8){$hashLines.Add(("{0}  typedef:{1}:{2}-{3}" -f $record.sha256_utf8,$record.id,$record.line_start,$record.line_end))}}
foreach($record in $specialRecords){if($record.sha256_utf8){$hashLines.Add(("{0}  special:{1}:{2}-{3}" -f $record.sha256_utf8,$record.id,$record.line_start,$record.line_end))}}
foreach($doc in $docs){
    $hashLines.Add(("{0}  microsoft-rule-summary:{1}  {2}" -f $doc.summary_sha256,$doc.id,$doc.url))
    $hashLines.Add(("{0}  microsoft-rule-excerpt:{1}  {2}" -f $doc.verified_excerpt_sha256,$doc.id,$doc.url))
}
WriteText (Join-Path $out "DG-0.2B.1-TypeDefinitions.json") ($typeDefinitions | ConvertTo-Json -Depth 30)
WriteText (Join-Path $out "DG-0.2B.1-LayoutCalculations.json") ($layoutCalculations | ConvertTo-Json -Depth 30)
WriteText (Join-Path $out "DG-0.2B.1-SourceProvenance.json") ($provenance | ConvertTo-Json -Depth 30)
WriteText (Join-Path $out "DG-0.2B.1-DeclarationDiff.md") $diff.ToString()
WriteText (Join-Path $out "DG-0.2B.1-Unresolved.md") $unresolved.ToString()
WriteText (Join-Path $out "DG-0.2B.1-Hashes.txt") (($hashLines -join $script:NL)+$script:NL)
Log "Source capture complete: headers=$($headerRecords.Count); typedefs=$($typedefRecords.Count); special=$($specialRecords.Count); missing=$($typedefMissing.Count+$specialMissing.Count)."
Log "Disposition: pending independent verifier. No compiler, D3DCompiler API, COM method, callback or runtime probe was invoked."
WriteText (Join-Path $out "DG-0.2B.1-Run.log") (($script:LogLines -join $script:NL)+$script:NL)
if(!$layoutSourcesComplete -or $sdkProduct.Count -lt 1){throw "B.1 source capture incomplete or provenance unresolved."}
