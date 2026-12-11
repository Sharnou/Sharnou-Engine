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

