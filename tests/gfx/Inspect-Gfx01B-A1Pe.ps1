[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$ImagePath,
    [Parameter(Mandatory=$true)][string]$ReportPath
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$culture=[Globalization.CultureInfo]::InvariantCulture
[Threading.Thread]::CurrentThread.CurrentCulture=$culture
[Threading.Thread]::CurrentThread.CurrentUICulture=$culture

function R16([byte[]]$B,[int]$O,[string]$N) {
    if($O -lt 0 -or ([uint64]$O+2) -gt [uint64]$B.Length){throw "PE_BOUNDS:$N"}
    [BitConverter]::ToUInt16($B,$O)
}
function R32([byte[]]$B,[int]$O,[string]$N) {
    if($O -lt 0 -or ([uint64]$O+4) -gt [uint64]$B.Length){throw "PE_BOUNDS:$N"}
    [BitConverter]::ToUInt32($B,$O)
}
function R64([byte[]]$B,[int]$O,[string]$N) {
    if($O -lt 0 -or ([uint64]$O+8) -gt [uint64]$B.Length){throw "PE_BOUNDS:$N"}
    [BitConverter]::ToUInt64($B,$O)
}
function RvaOffset([uint64]$Rva,[uint64]$Length,[object[]]$Sections,[int]$FileLength,[string]$Name) {
    foreach($S in $Sections) {
        $Start=[uint64]$S.virtual_address
        $Raw=[uint64]$S.raw_size
        if($Rva -ge $Start -and $Rva -le ($Start+$Raw) -and $Length -le (($Start+$Raw)-$Rva)) {
            $Offset=[uint64]$S.raw_pointer+($Rva-$Start)
            if($Offset+$Length -gt [uint64]$FileLength){throw "PE_RVA_FILE_RANGE:$Name"}
            return [int]$Offset
        }
    }
    throw "PE_RVA_UNBACKED:$Name rva=$Rva length=$Length"
}
function AsciiZ([byte[]]$B,[uint64]$Rva,[object[]]$Sections,[string]$Name) {
    $Builder=[Text.StringBuilder]::new()
    for($I=0;$I -lt 512;$I++) {
        $Offset=RvaOffset ($Rva+[uint64]$I) 1 $Sections $B.Length $Name
        $V=$B[$Offset]
        if($V -eq 0){return $Builder.ToString()}
        if($V -gt 127){throw "PE_NON_ASCII:$Name"}
        [void]$Builder.Append([char]$V)
    }
    throw "PE_STRING_UNTERMINATED:$Name"
}
function Directory([byte[]]$B,[int]$Start,[uint32]$Count,[int]$Index) {
    if($Index -ge $Count){return [pscustomobject]@{rva=[uint32]0;size=[uint32]0}}
    [pscustomobject]@{rva=(R32 $B ($Start+$Index*8) "dir-$Index-rva");size=(R32 $B ($Start+$Index*8+4) "dir-$Index-size")}
}

$Path=[IO.Path]::GetFullPath($ImagePath)
$B=[IO.File]::ReadAllBytes($Path)
if($B.Length -lt 0x100 -or $B[0] -ne 0x4d -or $B[1] -ne 0x5a){throw 'PE_DOS_SIGNATURE'}
$Pe=[int](R32 $B 0x3c 'e_lfanew')
if($Pe -lt 0 -or ([uint64]$Pe+24) -gt [uint64]$B.Length){throw 'PE_HEADER_RANGE'}
if($B[$Pe] -ne 0x50 -or $B[$Pe+1] -ne 0x45 -or $B[$Pe+2] -ne 0 -or $B[$Pe+3] -ne 0){throw 'PE_SIGNATURE'}
$Machine=R16 $B ($Pe+4) 'machine'
$SectionCount=R16 $B ($Pe+6) 'section-count'
$TimeStamp=R32 $B ($Pe+8) 'timestamp'
$OptionalSize=R16 $B ($Pe+20) 'optional-size'
$Optional=$Pe+24
if($Machine -ne 0x8664){throw ("PE_MACHINE_NOT_AMD64:0x{0:x4}" -f $Machine)}
if($SectionCount -lt 1 -or $SectionCount -gt 32){throw "PE_SECTION_COUNT:$SectionCount"}
if($OptionalSize -lt 112 -or ([uint64]$Optional+[uint64]$OptionalSize) -gt [uint64]$B.Length){throw 'PE_OPTIONAL_HEADER_RANGE'}
$Magic=R16 $B $Optional 'optional-magic'
if($Magic -ne 0x20b){throw ("PE_OPTIONAL_MAGIC_NOT_PE32PLUS:0x{0:x4}" -f $Magic)}
$Entry=R32 $B ($Optional+16) 'entry-rva'
$ImageBase=R64 $B ($Optional+24) 'image-base'
$SizeOfImage=R32 $B ($Optional+56) 'size-of-image'
$SizeOfHeaders=R32 $B ($Optional+60) 'size-of-headers'
$Subsystem=R16 $B ($Optional+68) 'subsystem'
$DllChars=R16 $B ($Optional+70) 'dll-characteristics'
$DirCount=R32 $B ($Optional+108) 'directory-count'
$DirStart=$Optional+112
if($DirCount -gt 16 -or ([uint64]$DirStart+[uint64]$DirCount*8) -gt ([uint64]$Optional+[uint64]$OptionalSize)){throw 'PE_DIRECTORY_TABLE_RANGE'}

$SectionTable=$Optional+$OptionalSize
if(([uint64]$SectionTable+[uint64]$SectionCount*40) -gt [uint64]$B.Length){throw 'PE_SECTION_TABLE_RANGE'}
$Sections=[Collections.Generic.List[object]]::new()
for($I=0;$I -lt $SectionCount;$I++) {
    $O=$SectionTable+$I*40
    $Name=[Text.Encoding]::ASCII.GetString($B,$O,8).Trim([char[]]@(0))
    $VirtualSize=R32 $B ($O+8) "section-$I-virtual-size"
    $VirtualAddress=R32 $B ($O+12) "section-$I-virtual-address"
    $RawSize=R32 $B ($O+16) "section-$I-raw-size"
    $RawPointer=R32 $B ($O+20) "section-$I-raw-pointer"
    $Characteristics=R32 $B ($O+36) "section-$I-characteristics"
    if($RawSize -gt 0 -and ([uint64]$RawPointer+[uint64]$RawSize) -gt [uint64]$B.Length){throw "PE_SECTION_RAW_RANGE:$Name"}
    $Sections.Add([pscustomobject]@{
        name=$Name;virtual_size=$VirtualSize;virtual_address=$VirtualAddress
        raw_size=$RawSize;raw_pointer=$RawPointer;characteristics=('0x{0:x8}' -f $Characteristics)
    })
}
$EntrySection=$null
foreach($S in $Sections) {
    $Flags=[uint32]::Parse($S.characteristics.Substring(2),[Globalization.NumberStyles]::HexNumber)
    if($Entry -ge $S.virtual_address -and [uint64]$Entry -lt ([uint64]$S.virtual_address+[uint64]$S.virtual_size) -and (($Flags -band [uint32]0x20000000) -ne 0)){$EntrySection=$S;break}
}
if($null -eq $EntrySection){throw 'PE_ENTRY_NOT_IN_EXECUTABLE_SECTION'}

$DirectoryNames=@{0='export';1='import';2='resource';3='exception';4='security';5='base_relocation';6='debug';9='tls';10='load_config';11='bound_import';12='iat';13='delay_import';14='clr'}
$Dirs=[ordered]@{}
foreach($Index in @(0,1,2,3,4,5,6,9,10,11,12,13,14)){
    $D=Directory $B $DirStart $DirCount $Index
    $Dirs[$DirectoryNames[$Index]]=[pscustomobject]@{rva=$D.rva;size=$D.size}
}
$Imp=$Dirs.import
if($Imp.rva -eq 0 -or $Imp.size -lt 40){throw 'PE_IMPORT_DIRECTORY_MISSING'}
$Imports=[Collections.Generic.List[object]]::new()
$Terminated=$false
for($DescriptorIndex=0;$DescriptorIndex -lt 64;$DescriptorIndex++){
    $Relative=[uint64]$DescriptorIndex*20
    if($Relative+20 -gt [uint64]$Imp.size){throw 'PE_IMPORT_TERMINATOR_OUTSIDE_DIRECTORY'}
    $O=RvaOffset ([uint64]$Imp.rva+$Relative) 20 $Sections $B.Length 'import-descriptor'
    $OriginalThunk=R32 $B $O 'original-thunk'
    $ImportTime=R32 $B ($O+4) 'import-time'
    $Forwarder=R32 $B ($O+8) 'import-forwarder'
    $NameRva=R32 $B ($O+12) 'import-name-rva'
    $FirstThunk=R32 $B ($O+16) 'first-thunk'
    if(($OriginalThunk -bor $ImportTime -bor $Forwarder -bor $NameRva -bor $FirstThunk) -eq 0){$Terminated=$true;break}
    if($NameRva -eq 0 -or $FirstThunk -eq 0){throw 'PE_IMPORT_DESCRIPTOR_FIELD_ZERO'}
    $Dll=AsciiZ $B $NameRva $Sections 'import-dll-name'
    $Lookup=if($OriginalThunk -ne 0){[uint64]$OriginalThunk}else{[uint64]$FirstThunk}
    $Names=[Collections.Generic.List[string]]::new()
    for($ThunkIndex=0;$ThunkIndex -lt 4096;$ThunkIndex++){
        $ThunkOffset=RvaOffset ($Lookup+[uint64]$ThunkIndex*8) 8 $Sections $B.Length 'import-thunk'
        $Thunk=R64 $B $ThunkOffset 'import-thunk-value'
        if($Thunk -eq 0){break}
        if(($Thunk -band [uint64]9223372036854775808) -ne 0){
            $Names.Add(("#ORDINAL:{0}" -f [uint16]($Thunk -band [uint64]65535)))
        }else{
            if($Thunk -gt [uint64]4294967295){throw 'PE_IMPORT_NAME_RVA_OVERFLOW'}
            $null=RvaOffset $Thunk 2 $Sections $B.Length 'import-hint'
            $Names.Add((AsciiZ $B ($Thunk+2) $Sections 'import-function'))
        }
        if($ThunkIndex -eq 4095){throw 'PE_IMPORT_THUNK_TERMINATOR_MISSING'}
    }
    $Imports.Add([pscustomobject]@{dll=$Dll;original_first_thunk=$OriginalThunk;first_thunk=$FirstThunk;names=$Names.ToArray()})
}
if(-not $Terminated){throw 'PE_IMPORT_DESCRIPTOR_TERMINATOR_MISSING'}
$DllNames=@($Imports|ForEach-Object{$_.dll.ToUpperInvariant()}|Sort-Object -Unique)
$ExpectedDlls=@('D3D11.DLL','DXGI.DLL','KERNEL32.DLL','USER32.DLL')
if(($DllNames -join '|') -cne ($ExpectedDlls -join '|')){throw "PE_IMPORT_DLL_SET_MISMATCH:$($DllNames -join ',')"}
$AllNames=@($Imports|ForEach-Object{$_.names}|ForEach-Object{[string]$_})
$Required=@('D3D11CreateDeviceAndSwapChain','CreateDXGIFactory','CreateWindowExA','ShowWindow','UpdateWindow','PeekMessageA','TranslateMessage','DispatchMessageA','DestroyWindow','QueryPerformanceCounter','QueryPerformanceFrequency')
foreach($Name in $Required){if($Name -notin $AllNames){throw "PE_REQUIRED_IMPORT_MISSING:$Name"}}
$Forbidden=@('D3DCompile','D3DPreprocess','D3DReflect','D3DDisassemble','D3DGetBlobPart','D3DStripShader','LoadLibraryA','LoadLibraryW','LoadLibraryExA','LoadLibraryExW','GetProcAddress')
foreach($Name in $Forbidden){if($Name -in $AllNames){throw "PE_FORBIDDEN_IMPORT_PRESENT:$Name"}}
foreach($Name in @('delay_import','bound_import','tls','clr')){if($Dirs[$Name].rva -ne 0 -or $Dirs[$Name].size -ne 0){throw "PE_UNEXPECTED_DIRECTORY:$Name"}}

$Canonical=[Collections.Generic.List[string]]::new()
$Canonical.Add(("H|{0}|{1}|{2}|{3}|{4}|{5}|{6}" -f $Machine,$Magic,$Entry,$ImageBase,$Subsystem,$SizeOfImage,$SizeOfHeaders))
foreach($S in $Sections){
    $Flags=[uint32]::Parse($S.characteristics.Substring(2),[Globalization.NumberStyles]::HexNumber)
    $Canonical.Add(("S|{0}|{1}|{2}|{3}|{4}|{5}|{6}" -f $S.name,$S.virtual_size,$S.virtual_address,$S.raw_size,$S.raw_pointer,$Flags,$S.characteristics))
}
foreach($Index in @(0,1,2,3,4,5,6,9,10,11,12,13,14)){
    $D=Directory $B $DirStart $DirCount $Index
    $Canonical.Add(("D|{0}|{1}|{2}" -f $Index,$D.rva,$D.size))
}
$Pairs=[Collections.Generic.List[string]]::new()
foreach($Descriptor in $Imports){foreach($Function in $Descriptor.names){$Pairs.Add($Descriptor.dll.ToUpperInvariant()+'!'+$Function.ToUpperInvariant())}}
$SortedPairs=[string[]]$Pairs.ToArray()
[Array]::Sort($SortedPairs,[StringComparer]::Ordinal)
$Canonical.Add(("T|{0}|{1}" -f $Imports.Count,($DllNames -join ',')))
foreach($Pair in $SortedPairs){$Canonical.Add('I|'+$Pair)}
$Sha=(Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash.ToLowerInvariant()
$Report=[ordered]@{
    schema='sharnou-gfx-0-1b-a1-pe-report/1'
    disposition='PASS_STATIC_PE_IMPORT_AUDIT_PENDING_INDEPENDENT_REVIEW'
    image_name=[IO.Path]::GetFileName($Path)
    image_bytes=$B.Length
    image_sha256=$Sha
    machine='AMD64'
    machine_value=('0x{0:x4}' -f $Machine)
    optional_header='PE32+'
    optional_magic=('0x{0:x4}' -f $Magic)
    pe_offset=$Pe
    timestamp=$TimeStamp
    entry_point_rva=$Entry
    entry_point_section=$EntrySection.name
    image_base=('0x{0:x16}' -f $ImageBase)
    size_of_image=$SizeOfImage
    size_of_headers=$SizeOfHeaders
    subsystem=$Subsystem
    dll_characteristics=('0x{0:x4}' -f $DllChars)
    section_count=$SectionCount
    sections=$Sections.ToArray()
    import_descriptor_count=$Imports.Count
    import_descriptors=$Imports.ToArray()
    imported_dlls=$DllNames
    import_names=$AllNames
    import_descriptor_terminator=$Terminated
    data_directories=$Dirs
    canonical_rows=$Canonical.ToArray()
    dynamic_loader_imports_present=$false
    d3dcompiler_import_present=$false
}
$ReportPath=[IO.Path]::GetFullPath($ReportPath)
[IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($ReportPath))|Out-Null
$Report|ConvertTo-Json -Depth 40|Set-Content -LiteralPath $ReportPath -Encoding UTF8
Write-Host "PASS: AMD64 PE32+; importDescriptors=$($Imports.Count); DLLs=$($DllNames -join ','); SHA-256=$Sha"
