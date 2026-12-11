[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$PackageRoot,
    [Parameter(Mandatory=$true)][string]$CompilerRoot,
    [Parameter(Mandatory=$true)][ValidatePattern('^[0-9a-f]{40}$')][string]$EngineHead,
    [Parameter(Mandatory=$true)][string]$ReviewOutput
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
function Hash-File([string]$Path) {
    $S=[Security.Cryptography.SHA256]::Create()
    $F=[IO.File]::OpenRead($Path)
    try{return ([BitConverter]::ToString($S.ComputeHash($F))).Replace('-','').ToLowerInvariant()}
    finally{$F.Dispose();$S.Dispose()}
}
function Verify-ClosedPackage([string]$Root) {
    $Manifest=Join-Path $Root 'evidence-manifest.tsv'
    if(-not(Test-Path -LiteralPath $Manifest -PathType Leaf)){throw 'PRIMARY_MANIFEST_MISSING'}
    $Expected=[Collections.Generic.Dictionary[string,object]]::new([StringComparer]::Ordinal)
    foreach($Line in [IO.File]::ReadAllLines($Manifest,[Text.Encoding]::UTF8)){
        if([string]::IsNullOrWhiteSpace($Line)){continue}
        $Parts=$Line.Split([char]9)
        if($Parts.Length -ne 3 -or $Parts[0] -notmatch '^[0-9a-f]{64}$'){throw 'PRIMARY_MANIFEST_ROW_SHAPE'}
        [long]$Bytes=0
        if(-not [long]::TryParse($Parts[1],[ref]$Bytes) -or $Bytes -lt 0){throw 'PRIMARY_MANIFEST_ROW_SIZE'}
        $Relative=$Parts[2].Replace('\','/')
        if($Relative.StartsWith('/') -or $Relative -match '(^|/)\.\.(/|$)' -or $Expected.ContainsKey($Relative)){throw "PRIMARY_MANIFEST_PATH:$Relative"}
        $Expected.Add($Relative,[pscustomobject]@{sha=$Parts[0];bytes=$Bytes})
    }
    $RootFull=[IO.Path]::GetFullPath($Root).TrimEnd([IO.Path]::DirectorySeparatorChar)
    $Actual=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach($File in (Get-ChildItem -LiteralPath $Root -File -Recurse -Force)){
        if([IO.Path]::GetFullPath($File.FullName) -ceq [IO.Path]::GetFullPath($Manifest)){continue}
        if(($File.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0){throw 'PRIMARY_PACKAGE_REPARSE_POINT'}
        $Relative=$File.FullName.Substring($RootFull.Length).TrimStart([IO.Path]::DirectorySeparatorChar).Replace('\','/')
        if(-not $Actual.Add($Relative)){throw "PRIMARY_ACTUAL_DUPLICATE:$Relative"}
    }
    foreach($Relative in $Expected.Keys){
        if(-not $Actual.Contains($Relative)){throw "PRIMARY_PACKAGE_MISSING:$Relative"}
        $Path=Join-Path $Root ($Relative.Replace('/',[IO.Path]::DirectorySeparatorChar))
        if((Get-Item -LiteralPath $Path).Length -ne $Expected[$Relative].bytes -or (Hash-File $Path) -cne $Expected[$Relative].sha){throw "PRIMARY_PACKAGE_HASH_OR_SIZE:$Relative"}
    }
    foreach($Relative in $Actual){if(-not $Expected.ContainsKey($Relative)){throw "PRIMARY_PACKAGE_EXTRA:$Relative"}}
    if($Actual.Count -ne $Expected.Count){throw 'PRIMARY_PACKAGE_CLOSURE_COUNT'}
    return $Expected.Count
}

$ReferenceSource=@'
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
public static class Gfx01B1PeReference
{
    static ushort U16(byte[] b,int o,string n){if(o<0||(ulong)o+2>(ulong)b.Length)throw new InvalidDataException("PE_BOUNDS:"+n);return BitConverter.ToUInt16(b,o);}
    static uint U32(byte[] b,int o,string n){if(o<0||(ulong)o+4>(ulong)b.Length)throw new InvalidDataException("PE_BOUNDS:"+n);return BitConverter.ToUInt32(b,o);}
    static ulong U64(byte[] b,int o,string n){if(o<0||(ulong)o+8>(ulong)b.Length)throw new InvalidDataException("PE_BOUNDS:"+n);return BitConverter.ToUInt64(b,o);}
    sealed class Section { public string Name; public uint VA,RawSize,RawPointer,Flags,VirtualSize; }
    static int Map(uint rva,uint size,List<Section> sections,int fileSize,string name){
        foreach(Section s in sections){ulong start=s.VA,end=start+s.RawSize;if(rva>=start&&(ulong)rva<=end&&(ulong)size<=end-rva){ulong off=(ulong)s.RawPointer+((ulong)rva-start);if(off+size>(ulong)fileSize)throw new InvalidDataException("PE_RVA_FILE_RANGE:"+name);return (int)off;}}
        throw new InvalidDataException("PE_RVA_UNBACKED:"+name);
    }
    static string Z(byte[] b,uint rva,List<Section> sections,string name){
        StringBuilder sb=new StringBuilder();
        for(uint i=0;i<512;i++){int o=Map(checked(rva+i),1,sections,b.Length,name);byte v=b[o];if(v==0)return sb.ToString();if(v>127)throw new InvalidDataException("PE_NON_ASCII:"+name);sb.Append((char)v);}
        throw new InvalidDataException("PE_STRING_UNTERMINATED:"+name);
    }
    static string Hex(uint v){return "0x"+v.ToString("x8",CultureInfo.InvariantCulture);}
    public static string[] Parse(byte[] b){
        if(b==null||b.Length<256||b[0]!=0x4d||b[1]!=0x5a)throw new InvalidDataException("DOS_SIGNATURE");
        int pe=checked((int)U32(b,0x3c,"e_lfanew"));
        if(pe<0||Encoding.ASCII.GetString(b,pe,2)!="PE"||b[pe+2]!=0||b[pe+3]!=0)throw new InvalidDataException("PE_SIGNATURE");
        ushort machine=U16(b,pe+4,"machine"),sc=U16(b,pe+6,"section-count"),optSize=U16(b,pe+20,"optional-size");
        if(machine!=0x8664)throw new InvalidDataException("PE_NOT_AMD64");
        if(sc<1||sc>32)throw new InvalidDataException("PE_SECTION_COUNT");
        int opt=pe+24;if((ulong)opt+optSize>(ulong)b.Length||optSize<112)throw new InvalidDataException("PE_OPTIONAL_RANGE");
        ushort magic=U16(b,opt,"optional-magic");if(magic!=0x20b)throw new InvalidDataException("PE_NOT_PE32PLUS");
        uint entry=U32(b,opt+16,"entry"),sizeImage=U32(b,opt+56,"size-image"),sizeHeaders=U32(b,opt+60,"size-headers");
        ulong imageBase=U64(b,opt+24,"image-base");ushort subsystem=U16(b,opt+68,"subsystem");
        uint dirCount=U32(b,opt+108,"dir-count");int dirStart=opt+112;
        if(dirCount>16||(ulong)dirStart+(ulong)dirCount*8>(ulong)opt+optSize)throw new InvalidDataException("PE_DIR_RANGE");
        List<Section> sections=new List<Section>();int st=opt+optSize;
        if((ulong)st+(ulong)sc*40>(ulong)b.Length)throw new InvalidDataException("PE_SECTION_TABLE");
        for(int i=0;i<sc;i++){int o=st+i*40;Section s=new Section();s.Name=Encoding.ASCII.GetString(b,o,8).Trim('\0');s.VirtualSize=U32(b,o+8,"vs");s.VA=U32(b,o+12,"va");s.RawSize=U32(b,o+16,"rs");s.RawPointer=U32(b,o+20,"rp");s.Flags=U32(b,o+36,"flags");if(s.RawSize>0&&(ulong)s.RawPointer+s.RawSize>(ulong)b.Length)throw new InvalidDataException("PE_SECTION_RAW:"+s.Name);sections.Add(s);}
        Section entrySection=sections.FirstOrDefault(s=>entry>=s.VA&&(ulong)entry<(ulong)s.VA+s.VirtualSize&&(s.Flags&0x20000000U)!=0);
        if(entrySection==null)throw new InvalidDataException("PE_ENTRY_NOT_EXECUTABLE");
        uint importRva=0,importSize=0;var dirs=new Dictionary<int,Tuple<uint,uint>>();
        foreach(int idx in new int[]{0,1,2,3,4,5,6,9,10,11,12,13,14}){uint r=0,z=0;if(idx<dirCount){r=U32(b,dirStart+idx*8,"dir-rva");z=U32(b,dirStart+idx*8+4,"dir-size");}dirs[idx]=Tuple.Create(r,z);if(idx==1){importRva=r;importSize=z;}}
        if(importRva==0||importSize<40)throw new InvalidDataException("IMPORT_DIRECTORY_MISSING");
        List<string> rows=new List<string>();
        rows.Add(String.Format(CultureInfo.InvariantCulture,"H|{0}|{1}|{2}|{3}|{4}|{5}|{6}",machine,magic,entry,imageBase,subsystem,sizeImage,sizeHeaders));
        foreach(Section s in sections)rows.Add(String.Format(CultureInfo.InvariantCulture,"S|{0}|{1}|{2}|{3}|{4}|{5}|{6}",s.Name,s.VirtualSize,s.VA,s.RawSize,s.RawPointer,s.Flags,Hex(s.Flags)));
        foreach(var kv in dirs.OrderBy(x=>x.Key))rows.Add(String.Format(CultureInfo.InvariantCulture,"D|{0}|{1}|{2}",kv.Key,kv.Value.Item1,kv.Value.Item2));
        HashSet<string> dlls=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        List<string> all=new List<string>();bool terminated=false;int descriptors=0;
        for(int di=0;di<64;di++){
            ulong rel=(ulong)di*20;if(rel+20>importSize)throw new InvalidDataException("IMPORT_TERMINATOR_OUTSIDE_DIR");
            int o=Map(checked(importRva+(uint)rel),20,sections,b.Length,"import-desc");
            uint oft=U32(b,o,"oft"),time=U32(b,o+4,"time"),fw=U32(b,o+8,"fw"),name=U32(b,o+12,"name"),ft=U32(b,o+16,"ft");
            if((oft|time|fw|name|ft)==0){terminated=true;break;}
            if(name==0||ft==0)throw new InvalidDataException("IMPORT_DESCRIPTOR_FIELD_ZERO");
            string dll=Z(b,name,sections,"dll");dlls.Add(dll);
            uint lookup=oft!=0?oft:ft;bool thunkEnd=false;
            for(int ti=0;ti<4096;ti++){
                ulong tr=(ulong)lookup+(ulong)ti*8;if(tr>UInt32.MaxValue)throw new InvalidDataException("THUNK_RVA_OVERFLOW");
                ulong value=U64(b,Map((uint)tr,8,sections,b.Length,"thunk"),"thunk-value");
                if(value==0){thunkEnd=true;break;}
                string fn;
                if((value&0x8000000000000000UL)!=0)fn="#ORDINAL:"+((ushort)(value&0xffff)).ToString(CultureInfo.InvariantCulture);
                else {if(value>UInt32.MaxValue)throw new InvalidDataException("IMPORT_NAME_RVA_OVERFLOW");uint nr=(uint)value;Map(nr,2,sections,b.Length,"hint");fn=Z(b,checked(nr+2),sections,"function");}
                all.Add(dll+"!"+fn);
            }
            if(!thunkEnd)throw new InvalidDataException("IMPORT_THUNK_TERMINATOR");
            descriptors++;
        }
        if(!terminated)throw new InvalidDataException("IMPORT_DESCRIPTOR_TERMINATOR");
        string[] expected={"D3D11.DLL","DXGI.DLL","KERNEL32.DLL","USER32.DLL"};
        string[] actual=dlls.Select(x=>x.ToUpperInvariant()).OrderBy(x=>x,StringComparer.Ordinal).ToArray();
        if(!actual.SequenceEqual(expected))throw new InvalidDataException("IMPORT_DLL_SET:"+String.Join(",",actual));
        string[] required={"D3D11.DLL!D3D11CreateDeviceAndSwapChain","DXGI.DLL!CreateDXGIFactory","USER32.DLL!CreateWindowExA","KERNEL32.DLL!QueryPerformanceCounter"};
        foreach(string item in required)if(!all.Contains(item,StringComparer.OrdinalIgnoreCase))throw new InvalidDataException("REQUIRED_IMPORT_MISSING:"+item);
        string[] forbidden={"D3DCompile","D3DPreprocess","D3DReflect","D3DDisassemble","D3DGetBlobPart","D3DStripShader","LoadLibraryA","LoadLibraryW","LoadLibraryExA","LoadLibraryExW","GetProcAddress"};
        foreach(string item in forbidden)if(all.Any(x=>x.EndsWith("!"+item,StringComparison.OrdinalIgnoreCase)))throw new InvalidDataException("FORBIDDEN_IMPORT:"+item);
        foreach(int idx in new int[]{9,11,13,14})if(dirs[idx].Item1!=0||dirs[idx].Item2!=0)throw new InvalidDataException("UNEXPECTED_DIRECTORY:"+idx);
        rows.Add("T|"+descriptors+"|"+String.Join(",",actual));
        foreach(string item in all.OrderBy(x=>x,StringComparer.OrdinalIgnoreCase))rows.Add("I|"+item.ToUpperInvariant());
        return rows.ToArray();
    }
}
'@
Add-Type -TypeDefinition $ReferenceSource -Language CSharp
$Root=[IO.Path]::GetFullPath($PackageRoot)
$ManifestCount=Verify-ClosedPackage $Root
$ReportPath=Join-Path $Root 'PrimaryReport.json'
$Primary=Get-Content -LiteralPath $ReportPath -Raw -Encoding UTF8|ConvertFrom-Json
if($Primary.schema -ne 'sharnou-gfx-0-1b-a1-primary-report/1' -or
   $Primary.status -ne 'PASS_GFX_0_1B_A1_PRIMARY' -or
   $Primary.engine_gate_head -ne $EngineHead -or
   $Primary.compiler_head -ne '915ca1cfd9b6bd2644744a6964cdb5319ebf4e67' -or
   $Primary.stage0_git_blob -ne '23d0dd2a99093f25abae5cc4bf1829f7f0e6a469'){throw 'PRIMARY_REPORT_IDENTITY'}
$CompilerRoot=[IO.Path]::GetFullPath($CompilerRoot)
$CompilerHead=(& git -C $CompilerRoot rev-parse HEAD).Trim()
$Blob=(& git -C $CompilerRoot rev-parse 'HEAD:Stage0/SharnouCompiler.ps1').Trim()
if($CompilerHead -cne $Primary.compiler_head -or $Blob -cne $Primary.stage0_git_blob){throw 'INDEPENDENT_COMPILER_SOURCE_PIN'}
$Stage0=Join-Path $CompilerRoot 'Stage0/SharnouCompiler.ps1'
if((Hash-File $Stage0) -cne $Primary.stage0_file_sha256){throw 'INDEPENDENT_STAGE0_FILE_HASH'}
$Exe=Join-Path $Root 'Build/SharnouGfx01SolidClear.exe'
if(-not(Test-Path -LiteralPath $Exe -PathType Leaf) -or (Hash-File $Exe) -cne $Primary.output_executable.sha256){throw 'INDEPENDENT_EXE_HASH'}
$Canonical=[Gfx01B1PeReference]::Parse([IO.File]::ReadAllBytes($Exe))
$PeReport=Get-Content -LiteralPath (Join-Path $Root 'PEReport.json') -Raw -Encoding UTF8|ConvertFrom-Json
if($PeReport.image_sha256 -cne $Primary.output_executable.sha256 -or
   $Primary.pe_report_sha256 -cne (Hash-File (Join-Path $Root 'PEReport.json')) -or
   $PeReport.machine -ne 'AMD64' -or
   $PeReport.optional_header -ne 'PE32+' -or
   (($PeReport.imported_dlls -join '|') -cne 'D3D11.DLL|DXGI.DLL|KERNEL32.DLL|USER32.DLL') -or
   $PeReport.import_descriptor_terminator -ne $true){throw 'PRIMARY_PE_REPORT_BINDING'}
if(($Canonical -join [Environment]::NewLine) -cne (@($PeReport.canonical_rows) -join [Environment]::NewLine)){throw 'INDEPENDENT_PE_CANONICAL_DISCREPANCY'}
$SidecarNames=@('SharnouGfx01SolidClear.exe.nc3b3a.json','SharnouGfx01SolidClear.exe.unwindinfo.bin','SharnouGfx01SolidClear.exe.unwindinfo.json','SharnouGfx01SolidClear.exe.unwind-linkmap.json')
foreach($Name in $SidecarNames){
    $SidecarPath=Join-Path $Root "Build/$Name"
    if(-not(Test-Path -LiteralPath $SidecarPath -PathType Leaf)){throw "SIDECAR_MISSING:$Name"}
    $SidecarRecord=@($Primary.sidecars|Where-Object{$_.path -ceq $Name})
    if($SidecarRecord.Count -ne 1 -or $SidecarRecord[0].bytes -ne (Get-Item -LiteralPath $SidecarPath).Length -or $SidecarRecord[0].sha256 -cne (Hash-File $SidecarPath)){throw "SIDECAR_IDENTITY:$Name"}
}
$Checks=@(
    [pscustomobject]@{name='closed-primary-manifest';passed=$true;detail="$ManifestCount payload rows matched exact bytes and hashes"},
    [pscustomobject]@{name='pinned-compiler-and-stage0-blob';passed=$true;detail="Compiler $CompilerHead; Stage0 blob $Blob"},
    [pscustomobject]@{name='independent-pe32plus-parse';passed=$true;detail="$($Canonical.Count) canonical PE/import rows parsed from actual downloaded executable"},
    [pscustomobject]@{name='required-sharnou-sidecars';passed=$true;detail='Ownership, unwind metadata, and final link map are present'}
)
$Review=[ordered]@{
    schema='sharnou-gfx-0-1b-a1-independent-report/1'
    review_disposition='PASS_INDEPENDENT_GFX_0_1B_A1_PE_REVIEW'
    engine_gate_head=$EngineHead
    primary_report_sha256=(Hash-File $ReportPath)
    primary_manifest_entries=$ManifestCount
    compiler_head=$CompilerHead
    stage0_git_blob=$Blob
    executable_sha256=$Primary.output_executable.sha256
    executable_bytes=$Primary.output_executable.bytes
    canonical_pe_import_rows=$Canonical
    check_count=$Checks.Count
    failed=0
    checks=$Checks
}
$OutDir=[IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($ReviewOutput))
[IO.Directory]::CreateDirectory($OutDir)|Out-Null
$Review|ConvertTo-Json -Depth 40|Set-Content -LiteralPath $ReviewOutput -Encoding UTF8
$ManifestPath=Join-Path $OutDir 'evidence-manifest.tsv'
$Sha=Hash-File $ReviewOutput
$Size=(Get-Item -LiteralPath $ReviewOutput).Length
[IO.File]::WriteAllText($ManifestPath,$Sha+[char]9+$Size+[char]9+'IndependentReport.json',[Text.Encoding]::UTF8)
Write-Host "Independent GFX-0.1B-A1 PE review PASS; manifestRows=1; canonicalRows=$($Canonical.Count)"
