[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$EngineRoot,
    [Parameter(Mandatory=$true)][string]$CompilerRoot,
    [Parameter(Mandatory=$true)][string]$EvidenceRoot
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$EngineRoot = [IO.Path]::GetFullPath($EngineRoot)
$CompilerRoot = [IO.Path]::GetFullPath($CompilerRoot)
$EvidenceRoot = [IO.Path]::GetFullPath($EvidenceRoot)
$script:head = [string]$env:GITHUB_SHA
$script:base = '8913099892c2e88aeb18813b726f5a2a7f5990b6'
$script:compiler = '915ca1cfd9b6bd2644744a6964cdb5319ebf4e67'
$script:export = 'Lexer'
$script:pageGuardFaults = @()
$e35 = Join-Path $EngineRoot 'tests/rea6-1b2/e3-5'
. (Join-Path $e35 'REA6.1B.2-E3.5-B.Core.ps1')
. (Join-Path $e35 'REA6.1B.2-E3.5-B.Matrix.ps1')
$script:export = 'Lexer'

function GitValue([string]$Root,[string[]]$Arguments) {
    $value = & git -C $Root @Arguments
    if ($LASTEXITCODE -ne 0) { throw "git failed: $($Arguments -join ' ')" }
    return ([string]$value).Trim()
}
function VerifyFrozenPins {
    if ($env:RUNNER_OS -ne 'Windows' -or $env:RUNNER_ARCH -ne 'X64' -or
        -not [Environment]::Is64BitOperatingSystem -or -not [Environment]::Is64BitProcess -or
        [Environment]::OSVersion.Version.Build -ne 20348) {
        throw 'Requires pre-provisioned Windows Server 2022 AMD64.'
    }
    if (-not $script:head -or $script:head -notmatch '^[a-f0-9]{40}$') { throw 'Malformed GITHUB_SHA.' }
    $engineHead = GitValue $EngineRoot @('rev-parse','HEAD')
    if ($engineHead -ne $script:head) { throw 'Engine checkout does not equal GITHUB_SHA.' }
    & git -C $EngineRoot merge-base --is-ancestor $script:base $engineHead
    if ($LASTEXITCODE -ne 0) { throw 'E4-A branch is not a descendant of accepted E3 Aggregate.' }

    $enginePins = [ordered]@{
        'docs/Implementation/REA6.1B.2-Byte-Lexer-Specification.md'='9dda2201278926827ca2eb70adc452b47baa0b13'
        'tests/rea6-1b2/REA6.1B.2-Lexer-Contract.json'='f337576204d06726cddb3a6cef5f7a3b48c770b2'
        'tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json'='02a0ee8daa291e560890ebfb3e25865205bb5bec'
        'tests/rea6-1b2/REA6.1B.2-Response-Envelope-v1.json'='757bcec391ad4409bad00b2b11bb3bd1aec3bc92'
        'docs/Implementation/REA6.1-HLSL-Subset-Specification.md'='fee60c7f72d451c6480a6faa586cd744534c8882'
        'tests/rea6-1b2/e3-5/REA6.1B.2-E3.5-Lexer-Response-Probe.sharnou'='e378cfb55afb80235c96c005eb5993a8992a658c'
        'tests/rea4/engine_shader.hlsl'='33bd48b65d01a6c2755c857b1afd29d98df137de'
        'tests/rea4/macro_probe.hlsl'='778cbdb5e91ea18b4f92c50c772e7059941b3508'
    }
    $engineRows = [Collections.Generic.List[object]]::new()
    foreach ($path in $enginePins.Keys) {
        $actual = GitValue $EngineRoot @('rev-parse',('HEAD:'+$path))
        if ($actual -ne $enginePins[$path]) { throw "Frozen Engine input changed: $path" }
        $engineRows.Add([pscustomobject]@{path=$path;blob=$actual})
    }

    $compilerHead = GitValue $CompilerRoot @('rev-parse','HEAD')
    if ($compilerHead -ne $script:compiler) { throw "Compiler pin mismatch: $compilerHead" }
    $compilerPins = [ordered]@{
        'README.md'='cb43aaddc6a11438e74e8bd93deca5118f38e215'
        'Stage0/SharnouCompiler.ps1'='23d0dd2a99093f25abae5cc4bf1829f7f0e6a469'
        'Tools/SharnouPEVerify.ps1'='42e547b1059e53e4b0ea0887bba7bfe9cddbbbec'
        'Tests/Test-PeDllExports.ps1'='a70e34cba094497484c706a4df9dd3f3e9baa7ff'
        'Tests/Test-PeDllHostInvocation.ps1'='edf838ad48246b7468e1469bea575866e8c56198'
        'Tests/Test-StringPointerLengthAbi.ps1'='2493ace307478e5bdbef105caf002d1b021253ae'
        'Test.ps1'='699eb04aefdf1149aa5807107ce351f8c2aae676'
    }
    $compilerRows = [Collections.Generic.List[object]]::new()
    foreach ($path in $compilerPins.Keys) {
        $actual = GitValue $CompilerRoot @('rev-parse',('HEAD:'+$path))
        if ($actual -ne $compilerPins[$path]) { throw "Pinned Compiler input changed: $path" }
        $compilerRows.Add([pscustomobject]@{path=$path;blob=$actual})
    }
    return [pscustomobject]@{
        engine_head=$engineHead;accepted_e3_base=$script:base;compiler_head=$compilerHead
        engine_inputs=$engineRows.ToArray();compiler_inputs=$compilerRows.ToArray()
        ancestry_verified=$true
    }
}

function SaveE4Input([string]$Root,[string]$Relative,[byte[]]$Bytes) {
    $null = SaveInput $Root $Relative $Bytes
    return $Relative
}
function AddE4Success([Collections.Generic.List[object]]$List,[string]$Lane,[string]$Id,[byte[]]$Source,[string]$InputPath,[object]$Response) {
    AddCall $List $Lane $Id 'exact' $Source $InputPath ([int]$Response.bytes.Length) 0 $Response.bytes ([int]$Response.bytes.Length) 'b2_success' ([int]$Response.token_count) ([string]$Response.token_sha256) ([uint32[]]$Response.header)
}
function AddE4Header([Collections.Generic.List[object]]$List,[string]$Lane,[string]$Id,[byte[]]$Source,[string]$InputPath,[int]$Capacity,[int]$Return,[uint32[]]$Fields,[bool]$NullInput=$false,[bool]$NullOutput=$false) {
    if ($Return -eq 0) {
        [byte[]]$written = Header $Fields
        $writtenLength=36
        $class='header'
    } else {
        [byte[]]$written=$null
        $writtenLength=0
        $class='no-write'
    }
    AddCall $List $Lane $Id 'single' $Source $InputPath $Capacity $Return $written $writtenLength $class 0 '' $Fields $NullInput $NullOutput
}

function BuildE4Matrix([string]$Root,[object]$Matrix) {
    foreach ($directory in @('inputs/b2','inputs/extensions','inputs/transport')) {
        New-Item -ItemType Directory -Path (Join-Path $Root $directory) -Force | Out-Null
    }
    $calls=[Collections.Generic.List[object]]::new()
    $positives=[Collections.Generic.List[object]]::new()
    $inputById=@{}
    $corpus=ReadJson (Join-Path $EngineRoot 'tests/rea6-1b2/REA6.1B.2-Lexer-Corpus.json')
    if ($corpus.schema -ne 'sharnou-rea6-1b2-byte-lexer-corpus/1' -or $corpus.cases.Count -ne 22) {
        throw 'Frozen B.2 corpus count/schema mismatch.'
    }

    foreach ($vector in $corpus.cases) {
        switch ([string]$vector.source.kind) {
            'frozen' {
                if ($vector.source.id -eq 'engine_hlsl') {
                    $path=Join-Path $EngineRoot 'tests/rea4/engine_shader.hlsl'
                    $sha=[string]$Matrix.immutable_inputs.engine_shader_fixture.sha256
                    $length=[int]$Matrix.immutable_inputs.engine_shader_fixture.bytes
                } elseif ($vector.source.id -eq 'macro_hlsl') {
                    $path=Join-Path $EngineRoot 'tests/rea4/macro_probe.hlsl'
                    $sha=[string]$Matrix.immutable_inputs.macro_shader_fixture.sha256
                    $length=[int]$Matrix.immutable_inputs.macro_shader_fixture.bytes
                } else { throw "Unknown frozen fixture: $($vector.source.id)" }
                [byte[]]$source=ReadBytes $path
                if ($source.Length -ne $length -or (HashBytes $source) -ne $sha) { throw "Fixture bytes changed: $path" }
            }
            'inline_ascii' {
                $text=[string]$vector.source.text
                foreach ($character in $text.ToCharArray()) { if ([int]$character -gt 127) { throw "Non-ASCII vector $($vector.id)" } }
                [byte[]]$source=[Text.Encoding]::ASCII.GetBytes($text)
            }
            'hex_bytes' { [byte[]]$source=FromHex ([string]$vector.source.hex) }
            default { throw "Unknown corpus source kind: $($vector.source.kind)" }
        }
        $relative="inputs/b2/$($vector.id).bin"
        $null=SaveE4Input $Root $relative $source
        $inputById[[string]$vector.id]=$source
        if ($vector.class -eq 'token_success') {
            $count=[int]$vector.expected.token_count_including_eof
            $length=36+24*$count
            [uint32[]]$header=@(827082835,36,0,$count,0,0,0,0,0)
            $positives.Add([pscustomobject]@{
                id=[string]$vector.id;source=$source;path=$relative;response_length=$length
                token_count=$count;token_sha256=[string]$vector.expected.token_record_sha256;header=$header
            })
            AddCall $calls 'B2_CORPUS' ([string]$vector.id) 'exact' $source $relative $length 0 $null $length 'b2_success' $count ([string]$vector.expected.token_record_sha256) $header
        } elseif ($vector.class -eq 'lexical_rejection') {
            $diagnostics=@{
                'SHN_LEX_INVALID_CHARACTER'=1
                'SHN_LEX_INVALID_NUMBER'=2
                'SHN_LEX_UNTERMINATED_COMMENT'=3
                'SHN_LEX_NON_ASCII_SOURCE'=4
            }
            $diagnostic=[string]$vector.expected.diagnostic
            if (-not $diagnostics.ContainsKey($diagnostic)) { throw "Unknown diagnostic: $diagnostic" }
            [uint32[]]$header=@(827082835,36,1,0,[int]$diagnostics[$diagnostic],
                [int]$vector.expected.byte_offset,[int]$vector.expected.byte_length,
                [int]$vector.expected.line,[int]$vector.expected.column)
            AddE4Header $calls 'B2_CORPUS' ([string]$vector.id) $source $relative 36 0 $header
        } else { throw "Unknown corpus class: $($vector.class)" }
    }

    [uint32[]]$status2=@(827082835,36,2,0,0,0,0,0,0)
    foreach ($item in $positives) {
        AddE4Header $calls 'B2_SHORT_CAPACITY' $item.id $item.source $item.path ($item.response_length-1) 0 $status2
    }

    foreach ($extension in $Matrix.extension_vectors) {
        switch ([string]$extension.input.kind) {
            'zero_length_counted_span' { [byte[]]$source=[byte[]]::new(0) }
            'ascii_hex' { [byte[]]$source=FromHex ([string]$extension.input.hex) }
            'generated_comment' {
                [byte[]]$prefix=FromHex ([string]$extension.input.prefix_hex)
                [byte]$fill=[Convert]::ToByte([string]$extension.input.filler_byte_hex,16)
                [byte[]]$source=[byte[]]::new($prefix.Length+[int]$extension.input.filler_count)
                [Array]::Copy($prefix,0,$source,0,$prefix.Length)
                for ($i=$prefix.Length;$i -lt $source.Length;$i++) { $source[$i]=$fill }
            }
            'generated_identifiers' {
                [byte[]]$source=[Text.Encoding]::ASCII.GetBytes(([string]$extension.input.repeated_ascii * [int]$extension.input.repeat_count))
            }
            default { throw "Unknown extension source kind: $($extension.input.kind)" }
        }
        if ($null -ne $extension.input.PSObject.Properties['total_bytes'] -and $source.Length -ne [int]$extension.input.total_bytes) {
            throw "Generated extension length mismatch: $($extension.id)"
        }
        $relative="inputs/extensions/$($extension.id).bin"
        $null=SaveE4Input $Root $relative $source
        $inputById[[string]$extension.id]=$source
        if ([int]$extension.expected.status -eq 0) {
            if ($null -ne $extension.expected.PSObject.Properties['records']) {
                $tokens=[Collections.Generic.List[object]]::new()
                foreach ($record in $extension.expected.records) {
                    $tokens.Add([pscustomobject]@{
                        kind=[int]$record[0];offset=[int]$record[2];length=[int]$record[3]
                        line=[int]$record[4];column=[int]$record[5]
                    })
                }
                $response=SuccessResponse $tokens.ToArray()
                if ($response.token_sha256 -ne [string]$extension.expected.token_record_sha256 -or
                    $response.bytes.Length -ne [int]$extension.expected.response_bytes) {
                    throw "Extension expected record digest/length mismatch: $($extension.id)"
                }
                AddE4Success $calls 'EXTENSION' ([string]$extension.id) $source $relative $response
            } elseif ($extension.id -eq 'MAX_TOKEN_COUNT_EXACT') {
                [uint32[]]$header=@(827082835,36,0,100000,0,0,0,0,0)
                AddCall $calls 'EXTENSION' ([string]$extension.id) 'exact' $source $relative 2400036 0 $null 2400036 'b2_success' 100000 ([string]$extension.expected.token_record_sha256) $header
            } else { throw "Missing expected token records: $($extension.id)" }
        } else {
            AddE4Header $calls 'EXTENSION' ([string]$extension.id) $source $relative 36 0 $status2
        }
    }

    foreach ($transport in $Matrix.capacity_and_transport_cases) {
        switch ([string]$transport.id) {
            'NULL_INPUT_POINTER' {
                [byte[]]$source=[byte[]]::new(0);$relative='inputs/transport/NULL_INPUT_POINTER.bin'
                $null=SaveE4Input $Root $relative $source
                AddE4Header $calls 'TRANSPORT' $transport.id $source $relative 60 -1 $null -NullInput $true
            }
            'NULL_OUTPUT_POINTER' {
                [byte[]]$source=[Text.Encoding]::ASCII.GetBytes('a');$relative='inputs/transport/NULL_OUTPUT_POINTER.bin'
                $null=SaveE4Input $Root $relative $source
                AddE4Header $calls 'TRANSPORT' $transport.id $source $relative 60 -1 $null -NullOutput $true
            }
            'BOTH_POINTERS_NULL' {
                [byte[]]$source=[byte[]]::new(0);$relative='inputs/transport/BOTH_POINTERS_NULL.bin'
                $null=SaveE4Input $Root $relative $source
                AddE4Header $calls 'TRANSPORT' $transport.id $source $relative 35 -1 $null -NullInput $true -NullOutput $true
            }
            'CAPACITY_BELOW_HEADER' {
                [byte[]]$source=[Text.Encoding]::ASCII.GetBytes('a');$relative='inputs/transport/CAPACITY_BELOW_HEADER.bin'
                $null=SaveE4Input $Root $relative $source
                AddE4Header $calls 'TRANSPORT' $transport.id $source $relative 35 -2 $null
            }
            'CAPACITY_HEADER_ONLY_FOR_SUCCESS' {
                [byte[]]$source=[Text.Encoding]::ASCII.GetBytes('a');$relative='inputs/transport/CAPACITY_HEADER_ONLY_FOR_SUCCESS.bin'
                $null=SaveE4Input $Root $relative $source
                AddE4Header $calls 'TRANSPORT' $transport.id $source $relative 36 0 $status2
            }
            default { }
        }
    }

    foreach ($high in $Matrix.high_address_cases) {
        if ($high.id -eq 'HIGH_SOURCE_POINTER') { [byte[]]$source=[Text.Encoding]::ASCII.GetBytes('a') }
        elseif ($high.id -eq 'HIGH_OUTPUT_POINTER') { [byte[]]$source=[byte[]]::new(0) }
        else { throw "Unknown high-address vector: $($high.id)" }
        $relative="inputs/extensions/$($high.id).bin"
        $null=SaveE4Input $Root $relative $source
        $tokens=[Collections.Generic.List[object]]::new()
        foreach ($record in $high.expected.records) {
            $tokens.Add([pscustomobject]@{
                kind=[int]$record[0];offset=[int]$record[2];length=[int]$record[3]
                line=[int]$record[4];column=[int]$record[5]
            })
        }
        $response=SuccessResponse $tokens.ToArray()
        if ($response.token_sha256 -ne [string]$high.expected.token_record_sha256 -or
            $response.bytes.Length -ne [int]$high.expected.response_bytes) {
            throw "High-address expected response mismatch: $($high.id)"
        }
        AddE4Success $calls 'HIGH_ADDRESS' ([string]$high.id) $source $relative $response
    }

    [byte[]]$maxTokenSource=$inputById['MAX_TOKEN_COUNT_EXACT']
    $relative='inputs/extensions/MAX_TOKEN_ONE_BYTE_SHORT.bin'
    $null=SaveE4Input $Root $relative $maxTokenSource
    AddE4Header $calls 'MAX_TOKEN_SHORT_CAPACITY' 'MAX_TOKEN_ONE_BYTE_SHORT' $maxTokenSource $relative 2400035 0 $status2

    if ($calls.Count -ne 48 -or $calls.Count -ne [int]$Matrix.planned_native_observations.primary_calls) {
        throw "E4 case matrix count is not 48: $($calls.Count)"
    }
    $summary=@($calls | ForEach-Object {
        [pscustomobject]@{
            lane=$_.lane;case_id=$_.case_id;mode=$_.mode;input_path=$_.input_path
            input_sha256=$_.input_sha256;input_bytes=$_.input_length;capacity=$_.capacity
            expected_return=$_.expected_return;expected_written_length=$_.expected_written_length
            expected_class=$_.expected_class;expected_token_count=$_.expected_token_count
            expected_token_sha256=$_.expected_token_sha256;expected_header_fields=$_.expected_header_fields
            null_input=$_.null_input;null_output=$_.null_output
        }
    })
    WriteJson (Join-Path $Root 'prepared-48-call-matrix.json') $summary
    return [pscustomobject]@{cases=$calls.ToArray();positive_cases=$positives.ToArray()}
}

function U16([byte[]]$Bytes,[int]$Offset) { return [BitConverter]::ToUInt16($Bytes,$Offset) }
function U32At([byte[]]$Bytes,[int]$Offset) { return [BitConverter]::ToUInt32($Bytes,$Offset) }
function RvaOffset([uint64]$Rva,[uint64]$Size,[object[]]$Sections,[int]$FileSize) {
    foreach ($section in $Sections) {
        if ($Rva -ge [uint64]$section.rva -and ($Rva+$Size) -le ([uint64]$section.rva+[uint64]$section.raw_size)) {
            $offset=[uint64]$section.raw_pointer+($Rva-[uint64]$section.rva)
            if (($offset+$Size) -gt [uint64]$FileSize) { throw 'PE RVA is beyond the file.' }
            return [int]$offset
        }
    }
    throw 'PE RVA is not backed by raw section bytes.'
}
function AsciiZ([byte[]]$Bytes,[uint64]$Rva,[object[]]$Sections) {
    $offset=RvaOffset $Rva 1 $Sections $Bytes.Length
    $section=$null
    foreach ($candidate in $Sections) {
        if ($Rva -ge [uint64]$candidate.rva -and $Rva -lt ([uint64]$candidate.rva+[uint64]$candidate.raw_size)) { $section=$candidate; break }
    }
    if ($null -eq $section) { throw 'PE string is not inside a section.' }
    $end=[int]([uint64]$section.raw_pointer+[uint64]$section.raw_size)
    $builder=[Text.StringBuilder]::new()
    for ($i=$offset;$i -lt $end;$i++) {
        if ($Bytes[$i] -eq 0) { return $builder.ToString() }
        if ($Bytes[$i] -gt 127) { throw 'PE string is not ASCII.' }
        $null=$builder.Append([char]$Bytes[$i])
    }
    throw 'Unterminated PE string.'
}
function AuditE4Pe([string]$DllPath) {
    [byte[]]$bytes=ReadBytes $DllPath
    if ($bytes.Length -lt 0x400 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) { throw 'Candidate is not a valid MZ image.' }
    $pe=[int](U32At $bytes 0x3c)
    if ($pe -lt 0 -or ($pe+24) -gt $bytes.Length -or $bytes[$pe] -ne 0x50 -or $bytes[$pe+1] -ne 0x45 -or $bytes[$pe+2] -ne 0 -or $bytes[$pe+3] -ne 0) { throw 'Invalid PE signature.' }
    if ((U16 $bytes ($pe+4)) -ne 0x8664) { throw 'Candidate is not AMD64.' }
    if (((U16 $bytes ($pe+22)) -band 0x2000) -eq 0) { throw 'IMAGE_FILE_DLL flag missing.' }
    $sectionCount=[int](U16 $bytes ($pe+6));$optionalSize=[int](U16 $bytes ($pe+20));$optional=$pe+24
    if ((U16 $bytes $optional) -ne 0x20B -or $optionalSize -lt 240) { throw 'Candidate is not PE32+.' }
    if ((U32At $bytes ($optional+108)) -lt 16) { throw 'PE data directory array is incomplete.' }
    $directories=@{}
    foreach ($index in 0..15) {
        $directories[$index]=[pscustomobject]@{rva=[uint64](U32At $bytes ($optional+112+8*$index));size=[uint64](U32At $bytes ($optional+116+8*$index))}
    }
    foreach ($index in @(1,9,11,12,13,14)) {
        if ($directories[$index].rva -ne 0 -or $directories[$index].size -ne 0) { throw "Forbidden data directory $index is nonzero." }
    }
    $sectionTable=$optional+$optionalSize
    $sections=[Collections.Generic.List[object]]::new()
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    for ($index=0;$index -lt $sectionCount;$index++) {
        $offset=$sectionTable+40*$index
        if (($offset+40) -gt $bytes.Length) { throw 'Truncated section table.' }
        $name=[Text.Encoding]::ASCII.GetString($bytes,$offset,8).Trim([char[]]@([char]0))
        if (-not $seen.Add($name)) { throw "Duplicate PE section $name." }
        $sections.Add([pscustomobject]@{
            name=$name;virtual_size=[uint64](U32At $bytes ($offset+8))
            rva=[uint64](U32At $bytes ($offset+12))
            raw_size=[uint64](U32At $bytes ($offset+16))
            raw_pointer=[uint64](U32At $bytes ($offset+20))
        })
    }
    $text=@($sections | Where-Object {$_.name -eq '.text'})
    $idata=@($sections | Where-Object {$_.name -eq '.idata'})
    $edata=@($sections | Where-Object {$_.name -eq '.edata'})
    if ($text.Count -ne 1 -or $idata.Count -ne 1 -or $edata.Count -ne 1) { throw 'Expected one .text, .idata and .edata section.' }
    $idataOffset=[int]$idata[0].raw_pointer
    for ($i=0;$i -lt [int]$idata[0].raw_size;$i++) {
        if ($bytes[$idataOffset+$i] -ne 0) { throw '.idata contains nonzero bytes.' }
    }
    if ($directories[0].rva -eq 0 -or $directories[0].size -lt 40) { throw 'Export directory missing.' }
    $exportOffset=RvaOffset $directories[0].rva 40 $sections.ToArray() $bytes.Length
    $moduleRva=[uint64](U32At $bytes ($exportOffset+12))
    $ordinalBase=[uint64](U32At $bytes ($exportOffset+16))
    $functionCount=[int](U32At $bytes ($exportOffset+20))
    $nameCount=[int](U32At $bytes ($exportOffset+24))
    $functionTable=[uint64](U32At $bytes ($exportOffset+28))
    $nameTable=[uint64](U32At $bytes ($exportOffset+32))
    $ordinalTable=[uint64](U32At $bytes ($exportOffset+36))
    if ($ordinalBase -ne 1 -or $functionCount -ne 1 -or $nameCount -ne 1) { throw 'DLL must have exactly one named export.' }
    $moduleName=AsciiZ $bytes $moduleRva $sections.ToArray()
    if ($moduleName -cne 'Sharnou.dll') { throw "Export module identity mismatch: $moduleName" }
    $nameOffset=RvaOffset $nameTable 4 $sections.ToArray() $bytes.Length
    $ordinalOffset=RvaOffset $ordinalTable 2 $sections.ToArray() $bytes.Length
    $functionOffset=RvaOffset $functionTable 4 $sections.ToArray() $bytes.Length
    $nameRva=[uint64](U32At $bytes $nameOffset)
    $exportName=AsciiZ $bytes $nameRva $sections.ToArray()
    $ordinal=[int](U16 $bytes $ordinalOffset)
    $functionRva=[uint64](U32At $bytes ($functionOffset+4*$ordinal))
    if ($exportName -cne 'Lexer' -or $ordinal -ne 0) { throw 'The one named export must be Lexer.' }
    if ($functionRva -lt $text[0].rva -or $functionRva -ge ($text[0].rva+$text[0].virtual_size)) { throw 'Lexer RVA is not executable-backed or is forwarded.' }
    $entryRva=[uint64](U32At $bytes ($optional+16))
    if ($entryRva -lt $text[0].rva -or $entryRva -ge ($text[0].rva+$text[0].virtual_size)) { throw 'DLL entrypoint is outside .text.' }
    $entryOffset=RvaOffset $entryRva 6 $sections.ToArray() $bytes.Length
    [byte[]]$entry=@(0xB8,0x01,0x00,0x00,0x00,0xC3)
    for ($i=0;$i -lt 6;$i++) { if ($bytes[$entryOffset+$i] -ne $entry[$i]) { throw 'DllMain is not the inert loader-safe stub.' } }
    return [pscustomobject]@{
        architecture='AMD64';pe32_plus=$true;image_is_dll=$true;filename=[IO.Path]::GetFileName($DllPath)
        export_module='Sharnou.dll';export_count=1;export_name='Lexer';export_rva=$functionRva
        imported_modules=@();normal_imports=0;delay_imports=0;bound_imports=0
        import_directory_zero=$true;tls_directory_zero=$true;bound_import_directory_zero=$true
        iat_directory_zero=$true;delay_import_directory_zero=$true;clr_directory_zero=$true
        idata_present=$true;idata_all_zero=$true;tls_callbacks_absent=$true;entrypoint_inert=$true
        file_bytes=$bytes.Length;sha256=(HashBytes $bytes)
    }
}

function AuditE4Source([string]$SourcePath) {
    $source=[IO.File]::ReadAllText($SourcePath)
    $canonical=$source.Replace('export fn Lexer(string input_source, string output_response)','export fn SharnouRea61B2LexerResponseV1(string input_source, string output_response)')
    $canonical=$canonical.Replace([string][char]13+[string][char]10,[string][char]10)
    $canonicalHash=HashBytes ([Text.UTF8Encoding]::new($false).GetBytes($canonical))
    if ($canonicalHash -ne '7af321afac465b0813e9e51da450effc219209fa953afc2c13d18038cf622dbc') {
        throw 'E4 scanner differs from accepted E3.5 source beyond the export rename.'
    }
    if (([regex]::Matches($source,'(?m)^\s*export\s+fn\s+')).Count -ne 1 -or
        -not $source.Contains('export fn Lexer(string input_source, string output_response)')) {
        throw 'One public Lexer export with exact source declaration is required.'
    }
    if (([regex]::Matches($source,'sh_string_is_null\(')).Count -ne 2) { throw 'Both pointer slots must be checked exactly once.' }
    $inputNull=$source.IndexOf('sh_string_is_null(input_source)')
    $outputNull=$source.IndexOf('sh_string_is_null(output_response)')
    $inputLength=$source.IndexOf('sh_string_length(input_source)')
    $outputLength=$source.IndexOf('sh_string_length(output_response)')
    $pointerGuard=$source.IndexOf('if (pointer_is_null == 1)')
    $capacityGuard=$source.IndexOf('if (output_capacity < 36)')
    if ($inputNull -lt 0 -or $outputNull -lt 0 -or $inputLength -le $inputNull -or
        $outputLength -le $outputNull -or $pointerGuard -le $outputNull -or $capacityGuard -le $outputLength) {
        throw 'Null-pointer and capacity precedence not established by source order.'
    }
    foreach ($required in @(
        'ReaE35ScanPreflight(input_source, output_response)',
        'ReaE35ScanDiagnostic(input_source, output_response)',
        'ReaE35ScanEmit(input_source, output_response)',
        '1048576','100000','4194304','token_offset = 36 + output_offset'
    )) {
        if (-not $source.Contains($required)) { throw "Frozen lexer invariant missing: $required" }
    }
    $definitions=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($match in [regex]::Matches($source,'(?m)^\s*(?:export\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(')) {
        [void]$definitions.Add($match.Groups[1].Value)
    }
    $allowed=@('if','while','sh_span_read_u8_at','sh_span_write_u8','sh_string_is_null','sh_string_length')
    $calls=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($match in [regex]::Matches($source,'\b([A-Za-z_][A-Za-z0-9_]*)\s*\(')) { [void]$calls.Add($match.Groups[1].Value) }
    $external=@($calls | Where-Object {(-not $definitions.Contains($_)) -and ($allowed -cnotcontains $_)})
    if ($external.Count -ne 0) { throw "External source call(s) are not allowed: $($external -join ',')" }
    $builtins=@([regex]::Matches($source,'\b(sh_[A-Za-z0-9_]+)\s*\(') | ForEach-Object {$_.Groups[1].Value} | Sort-Object -Unique)
    $expected=@('sh_span_read_u8_at','sh_span_write_u8','sh_string_is_null','sh_string_length')
    if (($builtins -join ',') -ne ($expected -join ',')) { throw "Unexpected Sharnou builtins: $($builtins -join ',')" }
    if ($source -match '(?i)\b(LoadLibraryW|GetProcAddress|LdrLoadDll|syscall|sysenter|CreateFile|CreateProcess|VirtualAlloc|kernel32\.dll|ntdll\.dll|D3DCompiler_47)\b') {
        throw 'Prohibited dynamic loading, direct OS service or external module reference found.'
    }
    if ($source -match 'sh_span_write_u8\s*\(\s*input_source') {
        throw 'Lexer writes to caller-owned source bytes.'
    }
    return [pscustomobject]@{
        source_sha256=(HashFile $SourcePath);canonical_e35_seed_sha256=$canonicalHash
        export='Lexer';signature='int32 Lexer(String input_source, String output_response)'
        public_export_count=1;sharnou_builtins=$builtins;unresolved_external_calls=@()
        null_precedence_verified=$true;two_pass_behavior_present=$true
        source_is_read_only=$true;caller_pointers_retained=$false
        dynamic_loading_absent=$true;direct_syscalls_absent=$true
    }
}

function CreateE4Package([string]$Root,[string]$ZipPath) {
    $manifest=Join-Path $Root 'evidence-manifest.tsv'
    if (Test-Path $manifest) { Remove-Item $manifest -Force }
    $prefix=$Root.TrimEnd([char[]]@('\','/'))+[IO.Path]::DirectorySeparatorChar
    $rows=[Collections.Generic.List[string]]::new()
    foreach ($file in (Get-ChildItem -LiteralPath $Root -File -Recurse | Sort-Object FullName)) {
        if ($file.FullName -eq $manifest) { continue }
        $relative=$file.FullName.Substring($prefix.Length).Replace('\','/')
        if ($relative.StartsWith('/') -or @($relative.Split('/') | Where-Object {$_ -eq '..'}).Count) { throw "Unsafe package path $relative" }
        $rows.Add(('{0}{1}{2}{1}{3}' -f (HashFile $file.FullName),[char]9,$file.Length,$relative))
    }
    [IO.File]::WriteAllLines($manifest,[string[]]$rows.ToArray(),$utf8)
    if (Test-Path $ZipPath) { Remove-Item $ZipPath -Force }
    [IO.Compression.ZipFile]::CreateFromDirectory($Root,$ZipPath,[IO.Compression.CompressionLevel]::Optimal,$false)
    $map=ReadZip (ReadBytes $ZipPath)
    $count=CheckManifest $map 'evidence-manifest.tsv' $rows.Count
    return [pscustomobject]@{path=$ZipPath;bytes=(Get-Item $ZipPath).Length;sha256=(HashFile $ZipPath);manifest_rows=$count}
}

try {
    New-Item -ItemType Directory -Path $EvidenceRoot -Force | Out-Null
    $identity=VerifyFrozenPins
    $runtime=[ordered]@{
        os=[Runtime.InteropServices.RuntimeInformation]::OSDescription
        windows_build=[Environment]::OSVersion.Version.Build
        architecture=$env:RUNNER_ARCH
        process_64bit=[Environment]::Is64BitProcess
        powershell_version=$PSVersionTable.PSVersion.ToString()
        powershell_edition=$PSVersionTable.PSEdition
        runtime_description=[Runtime.InteropServices.RuntimeInformation]::FrameworkDescription
        dotnet_environment_version=[Environment]::Version.ToString()
        preinstalled_runtime_only=$true;downloads_or_installs=0;external_toolchain=$false
    }
    WriteJson (Join-Path $EvidenceRoot 'runner-runtime.json') $runtime

    $candidate=Join-Path $EvidenceRoot 'candidate'
    if (Test-Path $candidate) { Remove-Item $candidate -Recurse -Force }
    New-Item -ItemType Directory -Path $candidate -Force | Out-Null
    foreach ($directory in @('inputs','responses','compiler-logs','source')) {
        New-Item -ItemType Directory -Path (Join-Path $candidate $directory) -Force | Out-Null
    }
    $sourcePath=Join-Path $EngineRoot 'tests/rea6-1b2/e4/Sharnou-E4A-Lexer.sharnou'
    $dllPath=Join-Path $candidate 'Sharnou.dll'
    $compilerScript=Join-Path $CompilerRoot 'Stage0/SharnouCompiler.ps1'
    $peVerifier=Join-Path $CompilerRoot 'Tools/SharnouPEVerify.ps1'
    if (-not (Test-Path $sourcePath -PathType Leaf) -or -not (Test-Path $compilerScript -PathType Leaf) -or -not (Test-Path $peVerifier -PathType Leaf)) {
        throw 'Missing E4 source or pinned Sharnou bootstrap/verifier.'
    }

    Copy-Item -LiteralPath $sourcePath -Destination (Join-Path $candidate 'source/Sharnou-E4A-Lexer.sharnou')
    $sourceAudit=AuditE4Source $sourcePath
    WriteJson (Join-Path $candidate 'source-audit.json') $sourceAudit
    WriteJson (Join-Path $candidate 'frozen-input-identities.json') $identity

    $matrixPath=Join-Path $EngineRoot 'tests/rea6-1b2/e4/REA6.1B.2-E4-Qualification-Matrix.json'
    $matrix=ReadJson $matrixPath
    if ($matrix.schema -ne 'sharnou-rea61b2-e4-qualification-matrix/1' -or
        $matrix.base.engine_commit -ne $script:base -or
        $matrix.authority.e4_authorized -ne $true -or
        $matrix.planned_native_observations.primary_calls -ne 48) {
        throw 'E4 matrix authority, accepted baseline or 48-case plan mismatch.'
    }
    Copy-Item -LiteralPath $matrixPath -Destination (Join-Path $candidate 'E4-Qualification-Matrix.json')

    $buildLog=Join-Path $candidate 'compiler-logs/sharnou-compiler-build.log'
    & $compilerScript -Source $sourcePath -Output $dllPath -OutputKind DynamicLibrary *> $buildLog
    if (-not (Test-Path $dllPath -PathType Leaf)) { throw 'Pinned Sharnou bootstrap did not emit Sharnou.dll.' }
    $verifyLog=Join-Path $candidate 'compiler-logs/sharnou-pe-verifier.log'
    & $peVerifier -Path $dllPath -ImageKind DynamicLibrary *> $verifyLog
    $peAudit=AuditE4Pe $dllPath
    WriteJson (Join-Path $candidate 'pe-runtime-independence-audit.json') $peAudit
    if ((HashFile $dllPath) -ne $peAudit.sha256) { throw 'PE audit hash diverges from exact DLL bytes.' }
    Check 'Actual Sharnou.dll has one Lexer export and zero product imports' ($peAudit.export_name -eq 'Lexer' -and $peAudit.imported_modules.Count -eq 0 -and $peAudit.idata_all_zero)

    RunSuite 'pe-dll-exports' 'Tests/Test-PeDllExports.ps1' 26 $CompilerRoot $candidate
    RunSuite 'pe-dll-host-invocation' 'Tests/Test-PeDllHostInvocation.ps1' 33 $CompilerRoot $candidate
    RunSuite 'string-pointer-length-abi' 'Tests/Test-StringPointerLengthAbi.ps1' 11 $CompilerRoot $candidate
    RunSuite 'stage7a' 'Test.ps1' 23 $CompilerRoot $candidate
    $suiteTotal=0
    foreach ($suite in $script:suites) { $suiteTotal += [int]$suite.passed }
    Check 'Pinned Compiler regression suites pass 93/93' ($suiteTotal -eq 93 -and $script:suites.Count -eq 4) "$suiteTotal/93"
    WriteJson (Join-Path $candidate 'compiler-suite-results.json') $script:suites.ToArray()

    $matrixCases=BuildE4Matrix $candidate $matrix
    Check 'E4 primary case matrix has exactly 48 rows' ($matrixCases.cases.Count -eq 48)

    $delegateType=NewDelegateType
    $parameters=$delegateType.GetMethod('Invoke').GetParameters()
    Check 'Typed delegate matches [IntPtr,u32,IntPtr,u32] and Int32 return' (
        $delegateType.GetMethod('Invoke').ReturnType -eq [int] -and
        $parameters.Count -eq 4 -and
        $parameters[0].ParameterType -eq [IntPtr] -and
        $parameters[1].ParameterType -eq [UInt32] -and
        $parameters[2].ParameterType -eq [IntPtr] -and
        $parameters[3].ParameterType -eq [UInt32]
    )
    $script:module=[Runtime.InteropServices.NativeLibrary]::Load([IO.Path]::GetFullPath($dllPath))
    if ($script:module -eq [IntPtr]::Zero) { throw 'Windows loader failed to load the candidate DLL.' }
    $exportAddress=[Runtime.InteropServices.NativeLibrary]::GetExport($script:module,'Lexer')
    if ($exportAddress -eq [IntPtr]::Zero) { throw 'Windows loader failed to resolve Lexer.' }
    $script:delegate=[Runtime.InteropServices.Marshal]::GetDelegateForFunctionPointer($exportAddress,$delegateType)
    Check 'Typed Win64 delegate invokes the actual Sharnou.dll export' ($script:module -ne [IntPtr]::Zero -and $exportAddress -ne [IntPtr]::Zero)

    $index=0
    foreach ($call in $matrixCases.cases) {
        $index++
        $row=InvokeCase $call $index $candidate
        $script:ledger.Add($row)
    }
    Check 'All 48 native calls passed' ($index -eq 48 -and $script:ledger.Count -eq 48)
    Check 'All call-level source, guard, tail and disjoint-range invariants passed' (@($script:ledger | Where-Object {
        -not $_.passed -or -not $_.source_immutable -or -not $_.input_guard_preserved -or
        -not $_.output_guard_preserved -or -not $_.unused_output_tail_untouched -or
        -not $_.input_output_ranges_disjoint
    }).Count -eq 0)
    $unique=@(@($script:ledger | ForEach-Object {$_.input_pointer,$_.output_pointer} | Where-Object {$_ -ne 'NULL'}) | Sort-Object -Unique)
    $expected=@($script:ledger | Where-Object {$_.input_pointer -ne 'NULL'}).Count + @($script:ledger | Where-Object {$_.output_pointer -ne 'NULL'}).Count
    Check 'Every non-null input and output span uses a fresh unique pointer' ($unique.Count -eq $expected)

    $lanes=[ordered]@{
        b2_corpus=@($script:ledger | Where-Object {$_.lane -eq 'B2_CORPUS'}).Count
        positive_short=@($script:ledger | Where-Object {$_.lane -eq 'B2_SHORT_CAPACITY'}).Count
        extensions=@($script:ledger | Where-Object {$_.lane -eq 'EXTENSION'}).Count
        transport=@($script:ledger | Where-Object {$_.lane -eq 'TRANSPORT'}).Count
        high_address=@($script:ledger | Where-Object {$_.lane -eq 'HIGH_ADDRESS'}).Count
        max_token_short=@($script:ledger | Where-Object {$_.lane -eq 'MAX_TOKEN_SHORT_CAPACITY'}).Count
    }
    if ($lanes.b2_corpus -ne 22 -or $lanes.positive_short -ne 10 -or $lanes.extensions -ne 8 -or
        $lanes.transport -ne 5 -or $lanes.high_address -ne 2 -or $lanes.max_token_short -ne 1) {
        throw "E4 lane arithmetic mismatch: $($lanes | ConvertTo-Json -Compress)"
    }

    WriteJson (Join-Path $candidate 'native-call-ledger.json') $script:ledger.ToArray()
    WriteJson (Join-Path $candidate 'checks.json') $script:checks.ToArray()
    WriteJson (Join-Path $candidate 'lane-counts.json') $lanes
    $dllIdentity=[ordered]@{
        filename='Sharnou.dll';bytes=(Get-Item $dllPath).Length
        sha256=(HashFile $dllPath);export='Lexer'
    }
    $report=[ordered]@{
        schema='sharnou-rea61b2-e4a-primary-report/1'
        disposition='PRIMARY_QUALIFICATION_PASS_PENDING_E4_B_INDEPENDENT_REVIEW'
        engine_head=$script:head;accepted_e3_base=$script:base
        compiler_head=$identity.compiler_head;runner=$runtime
        dll=$dllIdentity;export_abi='int32 Lexer(String input_source, String output_response)'
        source_audit=$sourceAudit;pe_audit=$peAudit
        compiler_regressions='93/93';primary_calls_required=48
        primary_calls_completed=$index;primary_calls_passed=$index
        independent_calls_required=48;independent_calls_completed=0
        lane_counts=$lanes;checks=$script:checks.ToArray()
        check_count=$script:checks.Count;passed_checks=@($script:checks | Where-Object {$_.passed}).Count
        failed_checks=0;discrepancy_count=0
        b2_aggregate_accepted=$false;b3_authorized=$false
        external_toolchain_used=$false;runtime_downloads_or_installs=0
        product_import_count=0
    }
    WriteJson (Join-Path $candidate 'PrimaryReport.json') $report
    $package=CreateE4Package $candidate (Join-Path $EvidenceRoot 'E4A-Primary-Candidate.zip')
    $summary=[ordered]@{
        disposition=$report.disposition;engine_head=$script:head
        candidate_package=$package.path;candidate_bytes=$package.bytes
        candidate_sha256=$package.sha256;manifest_rows=$package.manifest_rows
        primary_calls=48;compiler_regressions='93/93';failed=0
    }
    WriteJson (Join-Path $EvidenceRoot 'E4A-Execution-Summary.json') $summary
    Write-Host "E4-A primary completed: 48/48; Compiler 93/93; package $($package.sha256)"
}
catch {
    $failure=[ordered]@{
        schema='sharnou-rea61b2-e4a-runner-failure/1';disposition='REVISE_OR_DEFER'
        phase='E4-A';error=[string]$_.Exception.Message
        exception_type=$_.Exception.GetType().FullName
        script_line=[int]$_.InvocationInfo.ScriptLineNumber
        engine_head=$script:head;native_invocations=$script:ledger.Count
        passed_checks=@($script:checks | Where-Object {$_.passed}).Count
        checks=$script:checks.ToArray()
    }
    try { WriteJson (Join-Path $EvidenceRoot 'E4A-Failure.json') $failure } catch {}
    Write-Error ("E4-A primary failed: " + $_.Exception.Message)
    exit 1
}
finally {
    if ($script:module -ne [IntPtr]::Zero) {
        try { [Runtime.InteropServices.NativeLibrary]::Free($script:module) } catch {}
    }
    foreach ($span in $script:allocations) {
        try {
            if ($span.allocator -eq 'VirtualAlloc') {
                [Sharnou.E35B.PageGuard]::VirtualFree($span.base,[UIntPtr]::Zero,0x8000) | Out-Null
            } else {
                [Runtime.InteropServices.Marshal]::FreeHGlobal($span.base)
            }
        } catch {}
    }
}
